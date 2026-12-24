//! The existing Giga fee and distribution transitions, run after governance
//! and before staking applies its changes to the bonded set.

use alloy_primitives::U256;
use axion_engine::{Env, HookError, NativeState};

use super::{escrow, storage::DistributionStore, FEE_COLLECTOR};
use crate::{
    params,
    staking::{self, dec::Wide},
};

const DEGRADED: &str = "stored data does not add up";

enum SettlementError {
    Retry(String),
    BalanceOverflow,
}

/// Base fees leave each block. An unsuccessful settlement reverts to the
/// post-base-fee snapshot, leaving the collector and mint cursor for retry
/// at the next epoch close. A balance overflow fails the whole block, as
/// it does when the native state rejects a credit.
pub fn end_block(
    state: &mut dyn NativeState,
    env: &Env,
    gas_used: u64,
) -> Result<Vec<String>, HookError> {
    if !params::has_distribution(state) {
        return Ok(Vec::new());
    }
    let mut store = DistributionStore::new(state);
    if store.epoch_dao().is_zero() {
        let dao = store.params().dao_address;
        store.set_epoch_dao(dao);
        store.set_next_settlement_epoch(env.epoch.or(env.closing_epoch).unwrap_or_default());
    }
    let mut failures = Vec::new();
    if let Err(err) = store.send_base_fees(env.base_fee, gas_used) {
        failures.push(format!(
            "{DEGRADED}: block {}'s base fees stay in the fee collector: {err}",
            env.number
        ));
    }
    if let Some(epoch) = env.closing_epoch {
        if epoch >= store.next_settlement_epoch() {
            let snapshot = store.s.state.snapshot();
            match store.settle(env.time_nanos) {
                Ok(warnings) => {
                    store.set_next_settlement_epoch(epoch.wrapping_add(1));
                    failures.extend(warnings);
                }
                Err(SettlementError::Retry(err)) => {
                    store.s.state.revert_to(snapshot);
                    failures.push(format!("{DEGRADED}: epoch {epoch} not settled: {err}"));
                }
                Err(SettlementError::BalanceOverflow) => {
                    store.s.state.revert_to(snapshot);
                    return Err("mint would overflow the fee collector's balance".into());
                }
            }
            let dao = store.params().dao_address;
            store.set_epoch_dao(dao);
        }
    }
    Ok(failures)
}

impl DistributionStore<'_> {
    fn send_base_fees(&mut self, base_fee: U256, gas_used: u64) -> Result<(), String> {
        let Some(fees) = base_fee.checked_mul(U256::from(gas_used)) else {
            let held = self.s.state.balance(FEE_COLLECTOR);
            let amount = Wide::from(base_fee) * Wide::from(gas_used);
            return Err(format!(
                "balance is less than the transfer: {FEE_COLLECTOR} holds {held}, sending {amount}"
            ));
        };
        let dao = self.epoch_dao();
        self.transfer(FEE_COLLECTOR, dao, fees)
    }

    fn settle(&mut self, now: u64) -> Result<Vec<String>, SettlementError> {
        // Match sei-chain: the entire collector balance after base fees
        // (including plain transfers) counts as the epoch's tips.
        let tips = self.s.state.balance(FEE_COLLECTOR);
        let mut failures = Vec::new();
        let minted = self.mint(now).unwrap_or_else(|err| {
            failures.push(format!("{DEGRADED}: nothing minted: {err}"));
            Wide::ZERO
        });
        let committee = staking::bonded_validators(self.s.state).map_err(SettlementError::Retry)?;
        let total: Wide = committee.iter().map(|m| Wide::from(m.power)).sum();
        let funded = minted + Wide::from(tips);
        if funded > Wide::from(U256::MAX) {
            return Err(SettlementError::BalanceOverflow);
        }
        let pool = funded - Wide::from(tips >> 1);
        let mut credited = U256::ZERO;
        if !total.is_zero() {
            for m in committee {
                let share = (pool * Wide::from(m.power) / total).to::<U256>();
                let val = m.operator;
                let credit = self
                    .validator_stake(val)
                    .and_then(|v| self.allocate(val, share, v.commission_rate));
                match credit {
                    Ok(()) => credited += share,
                    Err(err) => failures.push(format!(
                        "{DEGRADED}: {val}'s share of {share} goes to the DAO: {err}"
                    )),
                }
            }
        }
        self.s.state.add_balance(FEE_COLLECTOR, minted.to::<U256>());
        self.transfer(FEE_COLLECTOR, escrow(), credited)
            .map_err(SettlementError::Retry)?;
        let dao = self.epoch_dao();
        let remaining = self.s.state.balance(FEE_COLLECTOR);
        self.transfer(FEE_COLLECTOR, dao, remaining)
            .map_err(SettlementError::Retry)?;
        Ok(failures)
    }
}
