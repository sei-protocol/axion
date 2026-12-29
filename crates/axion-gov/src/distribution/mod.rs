//! Distribution at 0x1007. The epoch's fees and scheduled release fund
//! commission and delegation rewards, held in escrow until withdrawal.

mod allocation;
mod calls;
mod claims;
mod deferred;
mod endblock;
mod f1;
pub(crate) mod hooks;
pub mod mint;
mod participation;
mod production;
pub mod storage;

use alloy_primitives::{address, keccak256, Address};
use axion_engine::{HookError, NativeState};

use crate::params;

pub use allocation::weighted_share;
pub(crate) use calls::run_with_settlement;
pub use calls::{required_gas, run};
pub use deferred::pending_escrow;
pub use endblock::end_block;
pub(crate) use endblock::end_block_collected;
pub use participation::{Participation, ParticipationRoad, VerifiedVote};
pub use production::Production;
pub use storage::ReleasePeriod;

pub const ADDRESS: Address = address!("0000000000000000000000000000000000001007");
/// Every Giga road pays both base fees and tips to this account.
pub const FEE_COLLECTOR: Address = address!("27f7b8b8b5a4e71e8e9aa671f4e4031e3773303f");

/// Keep the deferred DAO separate from the funds backing protocol claims.
pub(crate) fn validate_deferred_dao(dao: Address) -> Result<(), String> {
    if [
        FEE_COLLECTOR,
        pending_escrow(),
        escrow(),
        crate::gov::escrow(),
        crate::staking::bonded_escrow(),
        crate::staking::not_bonded_escrow(),
        crate::staking::staged_escrow(),
    ]
    .contains(&dao)
    {
        return Err("the deferred DAO cannot be the fee collector or an escrow".into());
    }
    Ok(())
}

/// The balance backing all outstanding validator and delegation claims.
pub fn escrow() -> Address {
    let mut preimage = b"sei.evmonly.escrow".to_vec();
    preimage.extend_from_slice(ADDRESS.as_slice());
    preimage.extend_from_slice(b"distribution");
    Address::from_slice(&keccak256(preimage)[12..])
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Genesis {
    pub params: params::Distribution,
    pub release_schedule: Vec<ReleasePeriod>,
    /// Account for tips from executed transactions instead of sweeping the collector.
    pub track_collected_fees: bool,
    /// Road offset in the next epoch, counted from zero. None pays at close.
    pub settlement_offset: Option<u64>,
    /// Roads per production opportunity. The epoch's last window may be shorter.
    pub production_window: Option<u64>,
    /// Opt into proof-based settlement from genesis. None retains full credit.
    pub participation: Option<Participation>,
}

impl Genesis {
    fn validate_schedule(&self) -> Result<(), String> {
        if self.settlement_offset.is_some() && !self.track_collected_fees {
            return Err("settlement_offset requires track_collected_fees".into());
        }
        if let Some(window) = self.production_window {
            if window == 0 {
                return Err("production_window must be positive".into());
            }
            if self.settlement_offset.is_none() {
                return Err("production_window requires settlement_offset".into());
            }
        }
        if let Some(params) = self.participation {
            if self.production_window.is_none() {
                return Err("participation requires production_window".into());
            }
            params.validate(self.settlement_offset.unwrap_or_default())?;
        }
        Ok(())
    }

    /// Check against the epoch length of the network that will execute the roads.
    pub fn validate_epoch_length(&self, epoch_length: u64) -> Result<(), String> {
        self.validate_schedule()?;
        if self.settlement_offset.is_some_and(|n| n >= epoch_length) {
            return Err("settlement_offset must be less than epoch.epoch_length".into());
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<(), String> {
        self.validate_schedule()?;
        self.params.validate()?;
        if self.settlement_offset.is_some() {
            validate_deferred_dao(self.params.dao_address)?;
        }
        if !self.release_schedule.is_empty() {
            mint::check_schedule(&self.release_schedule)?;
        }
        Ok(())
    }
}

/// Runs before staking initialises the validators and self-delegations.
pub fn write_genesis(
    state: &mut dyn NativeState,
    genesis: &Genesis,
    now: u64,
) -> Result<(), HookError> {
    genesis.validate()?;
    params::write_distribution(state, &genesis.params)?;
    if genesis.track_collected_fees {
        // Freeze the first DAO before any governance changes. Epoch zero
        // starts with no collected tips, regardless of the initial alloc.
        let mut store = storage::DistributionStore::new(state);
        store.start_fee_tracking(genesis.params.dao_address);
        if let Some(offset) = genesis.settlement_offset {
            store.start_deferred(offset);
            if let Some(window) = genesis.production_window {
                store.set_production_window(window, genesis.participation);
            }
        }
    }
    if !genesis.release_schedule.is_empty() {
        mint::write_release_schedule(state, &genesis.release_schedule, now)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
