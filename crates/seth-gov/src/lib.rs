//! sei-chain's governance contracts for Giga networks that set
//! `evm_governance`: gov, params and upgrade.
//!
//! Staking is inactive. Calls to its address use ordinary EVM execution.

pub mod abi;
mod goprint;
pub mod gov;
pub mod params;
pub mod solstorage;
pub mod staking;
pub mod upgrade;

use alloy_primitives::Address;
use seth_engine::{Env, HookError, NativeCall, NativeOutcome, NativeState, Natives};

pub use upgrade::Upgrades;

/// The governance contracts, run as [`Natives`].
#[derive(Debug)]
pub struct Governance {
    pub genesis: gov::Genesis,
    pub electorate: gov::Electorate,
    pub upgrades: Upgrades,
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
            addresses: vec![gov::ADDRESS, params::ADDRESS, upgrade::ADDRESS],
        }
    }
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
            _ => NativeOutcome::Halt("unknown governance contract".into()),
        }
    }

    fn begin_block(&self, env: &Env, state: &mut dyn NativeState) -> Result<(), HookError> {
        let notices = upgrade::begin_block(&self.upgrades, state, env.number, false)?;
        for notice in notices {
            eprintln!("block {}: upgrade: {notice}", env.number);
        }
        Ok(())
    }

    fn end_block(&self, env: &Env, state: &mut dyn NativeState) -> Result<(), HookError> {
        gov::write_genesis(state, &self.genesis, env.number)?;
        for failure in gov::end_block(&self.electorate, state, env.number, env.time_nanos) {
            let mut message = failure.message;
            if message.len() > MAX_FAILURE_LENGTH {
                let mut end = MAX_FAILURE_LENGTH;
                while !message.is_char_boundary(end) {
                    end -= 1;
                }
                message.truncate(end);
            }
            let kind = if failure.degraded {
                "over stored data"
            } else {
                ""
            };
            eprintln!(
                "block {}: gov end block failure {kind}: {message}",
                env.number
            );
        }
        Ok(())
    }
}
