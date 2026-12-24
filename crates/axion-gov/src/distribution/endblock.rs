//! Giga fee and distribution transitions, run after governance
//! and before staking applies its changes to the bonded set.

use alloy_primitives::{Address, U256};
use axion_engine::{BlockFees, Env, HookError, NativeState};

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

struct Allocation {
    minted: U256,
    credited: U256,
    warnings: Vec<String>,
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

/// Account for actual charges only. The epoch cursor is also the key of
/// the open tip counter. A failed close must never merge two epochs.
pub(crate) fn end_block_collected(
    state: &mut dyn NativeState,
    env: &Env,
    fees: BlockFees,
) -> Result<(), HookError> {
    let epoch = env.epoch.ok_or("tracked fees require a source epoch")?;
    if env.coinbase != FEE_COLLECTOR || env.closing_epoch.is_some_and(|e| e != epoch) {
        return Err("invalid fee collector or closing epoch".into());
    }
    let block_tips = fees.tips.ok_or("missing block tip total")?;
    let mut store = DistributionStore::new(state);
    let open = store.next_settlement_epoch();
    // Only an empty close may repeat. Silently accepting new charges
    // against a settled epoch would strand them in the collector.
    if epoch < open && env.closing_epoch.is_some() && fees.gas_used == 0 && block_tips.is_zero() {
        return Ok(());
    }
    if epoch != open || store.epoch_dao().is_zero() {
        return Err(format!("distribution has no open account for epoch {epoch}").into());
    }
    let tips = store
        .epoch_tips()
        .checked_add(block_tips)
        .ok_or("epoch tip total overflow")?;
    let base = env
        .base_fee
        .checked_mul(U256::from(fees.gas_used))
        .ok_or("block base fee overflow")?;
    let required = tips
        .checked_add(base)
        .ok_or("collected fee total overflow")?;
    if store.s.state.balance(FEE_COLLECTOR) < required {
        return Err("fee collector cannot cover base fees and accrued tips".into());
    }
    let snapshot = store.s.state.snapshot();
    let result = store.apply_fees(env, base, tips);
    if result.is_err() {
        store.s.state.revert_to(snapshot);
    }
    result
}

impl DistributionStore<'_> {
    fn apply_fees(&mut self, env: &Env, base: U256, tips: U256) -> Result<(), HookError> {
        let dao = self.epoch_dao();
        if dao != FEE_COLLECTOR && !base.is_zero() {
            self.s
                .state
                .balance(dao)
                .checked_add(base)
                .ok_or("DAO balance overflow")?;
        }
        self.transfer(FEE_COLLECTOR, dao, base)?;
        let Some(epoch) = env.closing_epoch else {
            self.set_epoch_tips(tips);
            return Ok(());
        };
        let next = epoch.checked_add(1).ok_or("distribution epoch overflow")?;
        let (recipient, rewards, dao_share) = if let Some(delay) = self.settlement_offset() {
            let pool = self.reserve(env, epoch, delay, tips)?;
            (super::pending_escrow(), pool, tips >> 1)
        } else {
            let allocation =
                self.allocate_epoch(env.time_nanos, tips)
                    .map_err(|error| match error {
                        SettlementError::Retry(reason) => reason,
                        SettlementError::BalanceOverflow => "epoch tips plus mint overflow".into(),
                    })?;
            // Retrying a failed allocation later would mix two reward pools.
            if let Some(reason) = allocation.warnings.into_iter().next() {
                return Err(format!("epoch {epoch} not settled: {reason}").into());
            }
            (
                escrow(),
                allocation.credited,
                tips + allocation.minted - allocation.credited,
            )
        };

        // Only the measured tips leave the collector. Credit the release
        // directly to avoid sweeping or overflowing an unrelated deposit.
        if !tips.is_zero() && !self.s.state.sub_balance(FEE_COLLECTOR, tips) {
            return Err("cannot debit collected tips".into());
        }
        self.credit(recipient, rewards)?;
        self.credit(dao, dao_share)?;
        self.set_epoch_tips(U256::ZERO);
        self.set_next_settlement_epoch(next);
        let next_dao = self.params().dao_address;
        if next_dao.is_zero() {
            return Err("missing DAO for next epoch".into());
        }
        self.set_epoch_dao(next_dao);
        Ok(())
    }

    pub(super) fn credit(&mut self, recipient: Address, amount: U256) -> Result<(), String> {
        if !amount.is_zero() {
            self.s
                .state
                .balance(recipient)
                .checked_add(amount)
                .ok_or("distribution balance overflow")?;
            self.s.state.add_balance(recipient, amount);
        }
        Ok(())
    }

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
        let allocation = self.allocate_epoch(now, tips)?;
        self.s.state.add_balance(FEE_COLLECTOR, allocation.minted);
        self.transfer(FEE_COLLECTOR, escrow(), allocation.credited)
            .map_err(SettlementError::Retry)?;
        let dao = self.epoch_dao();
        let remaining = self.s.state.balance(FEE_COLLECTOR);
        self.transfer(FEE_COLLECTOR, dao, remaining)
            .map_err(SettlementError::Retry)?;
        Ok(allocation.warnings)
    }

    fn allocate_epoch(&mut self, now: u64, tips: U256) -> Result<Allocation, SettlementError> {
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
        Ok(Allocation {
            minted: minted.to::<U256>(),
            credited,
            warnings: failures,
        })
    }
}
