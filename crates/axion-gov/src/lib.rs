//! sei-chain's governance contracts for Giga networks that set
//! `evm_governance`: gov, params and upgrade, and staking on networks that
//! also set `evm_staking`.

pub mod abi;
mod goprint;
pub mod gov;
pub mod params;
pub mod solstorage;
pub mod staking;
pub mod upgrade;

use alloy_primitives::Address;
use axion_engine::{Env, HookError, NativeCall, NativeOutcome, NativeState, Natives};

pub use upgrade::Upgrades;

/// The governance contracts, run as [`Natives`].
#[derive(Debug)]
pub struct Governance {
    pub genesis: gov::Genesis,
    pub electorate: gov::Electorate,
    pub upgrades: Upgrades,
    /// The genesis staking writes at the chain's first block, when staking runs.
    pub staking: Option<staking::Genesis>,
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

    /// Disable live validator creation independently of the staking parameter.
    pub fn without_validator_creation(mut self) -> Self {
        self.validator_creation_disabled = true;
        self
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
            _ => 0,
        }
    }

    fn run(&self, call: &NativeCall<'_>, state: &mut dyn NativeState) -> NativeOutcome {
        match call.address {
            gov::ADDRESS => gov::run(&self.electorate, call, state),
            params::ADDRESS if !params::has_gov(state) => {
                NativeOutcome::Halt("params start after the first block".into())
            }
            params::ADDRESS => params::run(call, state),
            upgrade::ADDRESS => upgrade::run(call, state),
            staking::ADDRESS if self.staking.is_some() => {
                staking::run_with_creation_policy(call, state, self.validator_creation_disabled)
            }
            _ => NativeOutcome::Halt("unknown governance contract".into()),
        }
    }

    fn begin_block(&self, env: &Env, state: &mut dyn NativeState) -> Result<(), HookError> {
        let notices = upgrade::begin_block(&self.upgrades, state, env.number, false)?;
        for notice in notices {
            eprintln!("block {}: upgrade: {notice}", env.number);
        }
        // Gov writes its genesis at the end of the chain's first block, so a
        // block that begins before gov has params is the first.
        if let Some(genesis) = &self.staking {
            if !params::has_gov(state) && !params::has_staking(state) {
                staking::write_genesis(staking_block(env), state, genesis)?;
            }
        }
        Ok(())
    }

    fn end_block(&self, env: &Env, state: &mut dyn NativeState) -> Result<(), HookError> {
        gov::write_genesis(state, &self.genesis, env.number)?;
        for failure in gov::end_block(&self.electorate, state, env.number, env.time_nanos) {
            let kind = if failure.degraded {
                "over stored data"
            } else {
                ""
            };
            log_failure(env.number, "gov", kind, failure.message);
        }
        if self.staking.is_some() {
            for failure in staking::end_block(state, staking_block(env)) {
                log_failure(env.number, "staking", "", failure);
            }
        }
        Ok(())
    }
}
