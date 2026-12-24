//! One open source epoch and at most one closed pool. The existing fee
//! cursor advances at close. The payment cursor advances at settlement.

use alloy_primitives::{keccak256, Address, U256};
use axion_engine::Env;

use super::{allocation, escrow, storage::DistributionStore, ADDRESS};
use crate::{
    params,
    solstorage::{array_data, map_address, map_u64, offset, slot},
    staking::{self, dec::ONE},
};

const SOURCES: u64 = 15;
const NEXT_PAYMENT: u64 = 16;
const DUE: u64 = 17;
const POOL: u64 = 18;
const DAO: u64 = 19;

/// Funds here back the sealed pool only. A deposit cannot increase its size.
pub fn pending_escrow() -> Address {
    let mut preimage = b"sei.evmonly.escrow".to_vec();
    preimage.extend_from_slice(ADDRESS.as_slice());
    preimage.extend_from_slice(b"distribution.pending");
    Address::from_slice(&keccak256(preimage)[12..])
}

pub(super) fn source(epoch: u64) -> U256 {
    map_u64(slot(SOURCES), epoch)
}

pub(super) fn source_validator(epoch: u64, op: Address) -> U256 {
    map_address(source(epoch), op)
}

impl DistributionStore<'_> {
    pub(super) fn start_deferred(&mut self, delay: u64) {
        self.set_settlement_offset(delay);
        for key in NEXT_PAYMENT..=DAO {
            self.s.set_u256(slot(key), U256::ZERO);
        }
        self.s.set_u256(source(0), U256::ZERO);
    }

    /// The validator list and denominator are frozen before transactions.
    /// Bonding runs at the end of the genesis road, after distribution.
    fn freeze(&mut self, epoch: u64, genesis: &staking::Genesis) -> Result<(), String> {
        let members = if epoch == 0 {
            genesis
                .validators
                .iter()
                .map(|v| (v.operator, v.consensus_pubkey))
                .collect::<Vec<_>>()
        } else {
            staking::bonded_validators(self.s.state)?
                .into_iter()
                .map(|v| (v.operator, v.consensus_pubkey))
                .collect()
        };
        if members.is_empty() || members.len() > params::MAX_BONDED_VALIDATORS as usize {
            return Err("invalid source committee size".into());
        }
        let root = source(epoch);
        let mut total = U256::ZERO;
        for (i, (op, key)) in members.iter().enumerate() {
            let stake = self.validator_stake(*op)?;
            if stake.tokens.is_zero()
                || stake.delegator_shares.is_zero()
                || stake.commission_rate > ONE
                || key.is_zero()
            {
                return Err(format!("invalid source validator {op}"));
            }
            total = total
                .checked_add(stake.tokens)
                .ok_or("source stake overflow")?;
            let base = map_address(root, *op);
            self.s
                .set_address_at(offset(array_data(root), i as u64), 0, *op);
            self.s.set_u256(base, stake.tokens);
            self.s.set_u256(offset(base, 1), stake.commission_rate);
            self.s.set_word(offset(base, 2), key.0);
            self.s.set_u256(offset(base, 3), stake.delegator_shares);
            let slashes = self.slash_event_count(*op)?;
            self.s.set_u64(offset(base, 4), 0, slashes);
        }
        self.s.set_u64(root, 0, members.len() as u64);
        self.s.set_u256(offset(root, 1), total);
        Ok(())
    }

    pub(super) fn payment_cursor(&mut self) -> u64 {
        self.s.u64(slot(NEXT_PAYMENT), 0)
    }

    /// Only staking changes after close and before payment need a checkpoint.
    pub(super) fn pending_source(&mut self, op: Address) -> Option<u64> {
        if self.s.u64(slot(DUE), 0) == 0 || self.s.u256(slot(POOL)).is_zero() {
            return None;
        }
        let epoch = self.payment_cursor();
        (!self.s.u256(source_validator(epoch, op)).is_zero()).then_some(epoch)
    }

    pub(super) fn reserve(
        &mut self,
        env: &Env,
        epoch: u64,
        delay: u64,
        tips: U256,
    ) -> Result<U256, String> {
        if self.payment_cursor() != epoch || self.s.u64(slot(DUE), 0) != 0 {
            return Err("unsettled reward pool at epoch close".into());
        }
        if self.s.u64(source(epoch), 0) == 0 {
            return Err("missing source stake snapshot".into());
        }
        self.require_closed_production(epoch)?;
        let due = env
            .number
            .checked_add(1)
            .and_then(|n| n.checked_add(delay))
            .ok_or("settlement height overflow")?;
        let minted = self.mint(env.time_nanos)?;
        let rewards = minted + staking::dec::Wide::from(tips - (tips >> 1));
        if rewards > staking::dec::Wide::from(U256::MAX) {
            return Err("pending pool overflow".into());
        }
        let dao = self.epoch_dao();
        let pool = rewards.to();
        self.s.set_address_at(slot(DAO), 0, dao);
        self.s.set_u256(slot(POOL), pool);
        self.s.set_u64(slot(DUE), 0, due);
        Ok(pool)
    }

    pub(crate) fn begin_deferred(
        &mut self,
        env: &Env,
        genesis: &staking::Genesis,
        delay: u64,
    ) -> Result<(), String> {
        let epoch = env.epoch.ok_or("missing settlement epoch")?;
        if self.next_settlement_epoch() != epoch {
            return Err("unexpected source epoch".into());
        }
        let payment = self.payment_cursor();
        let due = self.s.u64(slot(DUE), 0);
        let frozen = self.s.u64(source(epoch), 0) != 0;
        if payment == epoch && due == 0 && frozen {
            return Ok(());
        }
        let snapshot = self.s.state.snapshot();
        let result = (|| {
            if epoch == 0 && payment == 0 && due == 0 && !params::has_gov(self.s.state) {
                return self.freeze(0, genesis);
            }
            if payment.checked_add(1) != Some(epoch) || due < env.number || due == 0 {
                return Err("missing or overdue reward settlement".into());
            }
            if env.number.checked_add(delay) == Some(due) {
                self.freeze(epoch, genesis)?;
            } else if !frozen {
                return Err("missing current stake snapshot".into());
            }
            if env.number == due {
                self.settle_pending(payment)?;
            } else if env.closing_epoch.is_some() {
                return Err("settlement is outside the following epoch".into());
            }
            Ok(())
        })();
        if result.is_err() {
            self.s.state.revert_to(snapshot);
        }
        result
    }

    fn settle_pending(&mut self, epoch: u64) -> Result<(), String> {
        self.require_closed_production(epoch)?;
        let tracking = self.production_window().is_some();
        let participation = if tracking {
            self.participation()?
        } else {
            None
        };
        let root = source(epoch);
        let count = self.s.u64(root, 0);
        let total = self.s.u256(offset(root, 1));
        let pool = self.s.u256(slot(POOL));
        let dao = self.s.address_at(slot(DAO), 0);
        if count == 0
            || count > u64::from(params::MAX_BONDED_VALIDATORS)
            || total.is_zero()
            || dao.is_zero()
        {
            return Err("invalid pending reward snapshot".into());
        }
        let mut remainder = pool;
        let mut stake_left = total;
        for i in 0..count {
            let entry = offset(array_data(root), i);
            let op = self.s.address_at(entry, 0);
            let base = map_address(root, op);
            let stake = self.s.u256(base);
            let rate = self.s.u256(offset(base, 1));
            let key = self.s.word(offset(base, 2));
            if op.is_zero() || stake.is_zero() || key == [0; 32] {
                return Err("missing source validator".into());
            }
            stake_left = stake_left
                .checked_sub(stake)
                .ok_or("source stake mismatch")?;
            let amount = if let Some(params) = participation {
                let amount =
                    self.participation_share(epoch, key.into(), pool, stake, total, params)?;
                self.clear_voter(epoch, key.into());
                amount
            } else {
                allocation::share(pool, stake, total)
            };
            remainder = remainder.checked_sub(amount).ok_or("pool overspent")?;
            self.publish_rewards(epoch, op, stake, rate, amount, dao)?;
            if tracking {
                self.clear_producer(epoch, key.into());
            }
            self.s.set_u256(entry, U256::ZERO);
            for j in 0..5 {
                self.s.set_u256(offset(base, j), U256::ZERO);
            }
        }
        if !stake_left.is_zero() {
            return Err("incomplete source stake".into());
        }
        let reserve = pending_escrow();
        if !pool.is_zero()
            && (self.s.state.balance(reserve) < pool || !self.s.state.sub_balance(reserve, pool))
        {
            return Err("pending reward escrow underfunded".into());
        }
        self.credit(escrow(), pool - remainder)?;
        self.credit(dao, remainder)?;
        if tracking {
            self.clear_production(epoch);
        }
        if participation.is_some() {
            self.clear_participation(epoch);
        }
        self.s.set_u256(root, U256::ZERO);
        self.s.set_u256(offset(root, 1), U256::ZERO);
        for key in DUE..=DAO {
            self.s.set_u256(slot(key), U256::ZERO);
        }
        self.s.set_u64(slot(NEXT_PAYMENT), 0, epoch + 1);
        Ok(())
    }
}
