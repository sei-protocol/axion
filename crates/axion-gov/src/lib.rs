//! sei-chain's governance contracts for Giga networks that set
//! `evm_governance`: gov, params and upgrade, and staking on networks that
//! also set `evm_staking`. Distribution is opt-in via `evm_distribution`.

#[cfg(test)]
#[path = "../tests/common/mod.rs"]
mod common;

pub mod abi;
pub mod distribution;
mod goprint;
pub mod gov;
pub mod params;
pub mod solstorage;
pub mod staking;
pub mod upgrade;

use alloy_primitives::Address;
use axion_engine::{BlockFees, Env, HookError, NativeCall, NativeOutcome, NativeState, Natives};

pub use upgrade::Upgrades;

/// The governance contracts, run as [`Natives`].
#[derive(Debug)]
pub struct Governance {
    pub genesis: gov::Genesis,
    pub electorate: gov::Electorate,
    pub upgrades: Upgrades,
    /// The genesis staking writes at the chain's first block, when staking runs.
    pub staking: Option<staking::Genesis>,
    pub distribution: Option<distribution::Genesis>,
    validator_creation_disabled: bool,
    addresses: Vec<Address>,
}

/// The longest end-block failure logged, in bytes.
const MAX_FAILURE_LENGTH: usize = 1024;

impl Governance {
    pub fn new(genesis: gov::Genesis, electorate: gov::Electorate, upgrades: Upgrades) -> Self {
        Self {
            genesis,
            electorate,
            upgrades,
            staking: None,
            distribution: None,
            validator_creation_disabled: false,
            addresses: vec![gov::ADDRESS, params::ADDRESS, upgrade::ADDRESS],
        }
    }

    /// These contracts with staking, which starts from `genesis`.
    pub fn with_staking(mut self, genesis: staking::Genesis) -> Self {
        self.staking = Some(genesis);
        self.addresses.push(staking::ADDRESS);
        self.addresses.sort_unstable();
        self
    }

    /// Enable staking rewards from the first block of a staking network.
    pub fn with_distribution(mut self, genesis: distribution::Genesis) -> Self {
        self.distribution = Some(genesis);
        self.addresses.push(distribution::ADDRESS);
        self.addresses.sort_unstable();
        self
    }

    /// Disable live validator creation independently of the staking parameter.
    pub fn without_validator_creation(mut self) -> Self {
        self.validator_creation_disabled = true;
        self
    }

    /// Binds this governance instance to the active epoch's `protocol_version`
    /// and the already-committed `next_protocol_version` of `current_epoch + 1`.
    #[cfg(feature = "zero-downtime-upgrades")]
    pub fn for_protocol_version(
        &self,
        protocol_version: u64,
        next_protocol_version: u64,
    ) -> BlockGovernance<'_> {
        BlockGovernance {
            inner: self,
            protocol_version,
            next_protocol_version,
        }
    }

    fn begin_block_at(
        &self,
        env: &Env,
        state: &mut dyn NativeState,
        protocol_version: u64,
    ) -> Result<(), HookError> {
        let notices = upgrade::begin_block_with_version(
            &self.upgrades,
            state,
            env.number,
            false,
            protocol_version,
        )?;
        for notice in notices {
            eprintln!("block {}: upgrade: {notice}", env.number);
        }
        // Gov writes its genesis at the end of the chain's first block, so a
        // block that begins before gov has params is the first.
        if let Some(genesis) = &self.distribution {
            if self.staking.is_none() {
                return Err("evm_distribution requires evm_staking".into());
            }
            if !params::has_gov(state) && !params::has_distribution(state) {
                distribution::write_genesis(state, genesis, env.time_nanos)?;
            }
            // An imported snapshot may have been produced under different
            // rules even when the local store was just created.
            let mut store = distribution::storage::DistributionStore::new(state);
            if store.tracks_collected_fees() != genesis.track_collected_fees
                || store.settlement_offset() != genesis.settlement_offset
                || (genesis.settlement_offset.is_some()
                    && store.production_window() != genesis.production_window)
                || (genesis.production_window.is_some()
                    && store.participation()? != genesis.participation)
            {
                return Err("distribution fee tracking differs from genesis".into());
            }
        }
        if let Some(genesis) = &self.staking {
            if !params::has_gov(state) && !params::has_staking(state) {
                staking::write_genesis_with_distribution(
                    staking_block(env),
                    state,
                    genesis,
                    self.distribution.is_some(),
                )?;
            }
            if let Some(offset) = self.distribution.as_ref().and_then(|d| d.settlement_offset) {
                distribution::storage::DistributionStore::new(state)
                    .begin_deferred(env, genesis, offset)?;
            }
        }
        Ok(())
    }

    fn end_block_at(
        &self,
        env: &Env,
        state: &mut dyn NativeState,
        fees: BlockFees,
        protocol_version: u64,
    ) -> Result<(), HookError> {
        gov::write_genesis(state, &self.genesis, env.number)?;
        let current_epoch = env.epoch.unwrap_or(0);
        for failure in gov::end_block_with_protocol(
            &self.electorate,
            state,
            env.number,
            env.time_nanos,
            current_epoch,
            protocol_version,
        ) {
            let kind = if failure.degraded {
                "over stored data"
            } else {
                ""
            };
            log_failure(env.number, "gov", kind, failure.message);
        }
        // Settle against the bonded set that served this epoch, before staking
        // applies staged changes and runs the distribution hooks.
        if self.needs_tip_total() {
            distribution::end_block_collected(state, env, fees)?;
        } else if self.distribution.is_some() {
            for failure in distribution::end_block(state, env, fees.gas_used)? {
                log_failure(env.number, "distribution", "over stored data", failure);
            }
        }
        if self.staking.is_some() {
            for failure in staking::end_block_with_distribution(
                state,
                staking_block(env),
                self.distribution.is_some(),
            )? {
                log_failure(env.number, "staking", "", failure);
            }
        }
        Ok(())
    }
}

#[cfg(feature = "zero-downtime-upgrades")]
pub struct BlockGovernance<'a> {
    inner: &'a Governance,
    protocol_version: u64,
    next_protocol_version: u64,
}

#[cfg(feature = "zero-downtime-upgrades")]
impl Natives for BlockGovernance<'_> {
    fn addresses(&self) -> &[Address] {
        self.inner.addresses()
    }

    fn required_gas(&self, address: Address, input: &[u8]) -> u64 {
        if self.protocol_version == 0 {
            if address == upgrade::ADDRESS && upgrade::is_zero_downtime_method(input) {
                return upgrade::UNKNOWN_METHOD_GAS;
            }
            if address == gov::ADDRESS && gov::is_zero_downtime_method(input) {
                return gov::UNKNOWN_METHOD_GAS;
            }
        }
        self.inner.required_gas(address, input)
    }

    fn run(&self, call: &NativeCall<'_>, state: &mut dyn NativeState) -> NativeOutcome {
        if self.protocol_version == 0 {
            if call.address == upgrade::ADDRESS && upgrade::is_zero_downtime_method(call.input) {
                return NativeOutcome::Halt("unknown upgrade method".into());
            }
            if call.address == gov::ADDRESS && gov::is_zero_downtime_method(call.input) {
                return NativeOutcome::Halt("unknown gov method".into());
            }
        }
        self.inner.run(call, state)
    }

    fn begin_block(&self, env: &Env, state: &mut dyn NativeState) -> Result<(), HookError> {
        self.inner.begin_block_at(env, state, self.protocol_version)
    }

    fn needs_tip_total(&self) -> bool {
        self.inner.needs_tip_total()
    }

    fn end_block(
        &self,
        env: &Env,
        state: &mut dyn NativeState,
        fees: BlockFees,
    ) -> Result<(), HookError> {
        let ref_version = if self.protocol_version == 0 {
            0
        } else {
            self.next_protocol_version
        };
        self.inner.end_block_at(env, state, fees, ref_version)
    }
}

/// The block staking's hooks see.
fn staking_block(env: &Env) -> staking::Block {
    staking::Block {
        number: env.number,
        now: env.time_nanos,
        gas_limit: env.gas_limit,
        epoch: env.epoch,
        closing_epoch: env.closing_epoch,
    }
}

/// Logs an end-block failure, truncated to [`MAX_FAILURE_LENGTH`] bytes.
fn log_failure(number: u64, contract: &str, kind: &str, mut message: String) {
    if message.len() > MAX_FAILURE_LENGTH {
        let mut end = MAX_FAILURE_LENGTH;
        while !message.is_char_boundary(end) {
            end -= 1;
        }
        message.truncate(end);
    }
    eprintln!("block {number}: {contract} end block failure {kind}: {message}");
}

impl Natives for Governance {
    fn addresses(&self) -> &[Address] {
        &self.addresses
    }

    fn required_gas(&self, address: Address, input: &[u8]) -> u64 {
        match address {
            gov::ADDRESS => gov::required_gas(input),
            params::ADDRESS => params::required_gas(input),
            upgrade::ADDRESS => upgrade::required_gas(input),
            staking::ADDRESS if self.staking.is_some() => staking::required_gas(input),
            distribution::ADDRESS if self.distribution.is_some() => {
                distribution::required_gas(input)
            }
            _ => 0,
        }
    }

    fn run(&self, call: &NativeCall<'_>, state: &mut dyn NativeState) -> NativeOutcome {
        let settlement_offset = self.distribution.as_ref().and_then(|d| d.settlement_offset);
        match call.address {
            gov::ADDRESS => {
                gov::run_with_settlement(&self.electorate, call, state, settlement_offset)
            }
            params::ADDRESS if !params::has_gov(state) => {
                NativeOutcome::Halt("params start after the first block".into())
            }
            params::ADDRESS => params::run(call, state),
            upgrade::ADDRESS => upgrade::run(call, state),
            staking::ADDRESS if self.staking.is_some() => staking::run_with_creation_policy(
                call,
                state,
                self.validator_creation_disabled,
                self.distribution.is_some(),
            ),
            distribution::ADDRESS if self.distribution.is_some() => {
                // Older deferred chains must still halt on the new selector.
                // Read the genesis flag without adding a metered storage read.
                let deferred = settlement_offset.is_some();
                let paged_exits = deferred
                    && self
                        .distribution
                        .as_ref()
                        .is_some_and(|d| d.production_window.is_some());
                distribution::run_with_settlement(call, state, deferred, paged_exits)
            }
            _ => NativeOutcome::Halt("unknown governance contract".into()),
        }
    }

    fn begin_block(&self, env: &Env, state: &mut dyn NativeState) -> Result<(), HookError> {
        self.begin_block_at(env, state, 0)
    }

    fn needs_tip_total(&self) -> bool {
        self.distribution
            .as_ref()
            .is_some_and(|d| d.track_collected_fees)
    }

    fn end_block(
        &self,
        env: &Env,
        state: &mut dyn NativeState,
        fees: BlockFees,
    ) -> Result<(), HookError> {
        self.end_block_at(env, state, fees, 0)
    }
}
