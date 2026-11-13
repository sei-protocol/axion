//! sei-chain's governance contracts for Giga networks that set
//! `evm_governance`: params and upgrade, and later gov.

pub mod abi;
mod goprint;
pub mod params;
pub mod solstorage;
pub mod upgrade;

use alloy_primitives::Address;
use seth_engine::{Env, NativeCall, NativeOutcome, NativeState, Natives};

pub use upgrade::Upgrades;

/// The governance contracts, run as [`Natives`].
pub struct Governance {
    pub upgrades: Upgrades,
    addresses: Vec<Address>,
}

impl Governance {
    pub fn new(upgrades: Upgrades) -> Self {
        Self {
            upgrades,
            addresses: vec![params::ADDRESS, upgrade::ADDRESS],
        }
    }
}

impl Natives for Governance {
    fn addresses(&self) -> &[Address] {
        &self.addresses
    }

    fn required_gas(&self, address: Address, input: &[u8]) -> u64 {
        match address {
            params::ADDRESS => params::required_gas(input),
            upgrade::ADDRESS => upgrade::required_gas(input),
            _ => 0,
        }
    }

    fn run(&self, call: &NativeCall<'_>, state: &mut dyn NativeState) -> NativeOutcome {
        match call.address {
            params::ADDRESS => params::run(call, state),
            upgrade::ADDRESS => upgrade::run(call, state),
            _ => NativeOutcome::Halt("unknown governance contract".into()),
        }
    }

    fn begin_block(&self, env: &Env, state: &mut dyn NativeState) -> Result<(), String> {
        let notices = upgrade::begin_block(&self.upgrades, state, env.number, false)
            .map_err(|halt| halt.to_string())?;
        for notice in notices {
            eprintln!("block {}: upgrade: {notice}", env.number);
        }
        Ok(())
    }
}
