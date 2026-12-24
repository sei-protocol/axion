//! Lazy F1 correction for positions changed after a source epoch closed.
//! The first change records its old exposure, including zero for entrants.
//! Settlement publishes one increment per validator. On the next withdrawal
//! or mutation, skip that increment on the new stake and pay it on the old.

use alloy_primitives::{Address, U256};

use super::{
    escrow,
    f1::{reward_ratio, Published},
    storage::DistributionStore,
};
use crate::{
    solstorage::{address_key, map_address, map_u64, member_address, offset, slot, Set},
    staking::{
        self,
        dec::{Wide, ONE},
    },
};

// Per (operator, owner): source epoch + 1 (zero means absent), old stake.
const EXPOSURE: u64 = 20;
// Per (operator, epoch): references and publication period, unclaimed source stake, ratio,
// remaining wei reserved for these claims and the source DAO.
const INCREMENT: u64 = 21;
// Per owner: operators with checkpoints, including exited delegations.
const OWNERS: u64 = 22;
// Per operator: separate from F1 balances retired on validator removal.
const RESERVED: u64 = 24;

fn exposure(op: Address, owner: Address) -> U256 {
    map_address(map_address(slot(EXPOSURE), op), owner)
}

fn increment(op: Address, epoch: u64) -> U256 {
    map_u64(map_address(slot(INCREMENT), op), epoch)
}

fn checkpoints(owner: Address) -> Set {
    Set {
        base: map_address(slot(OWNERS), owner),
    }
}

fn earned(stake: U256, delta: U256) -> Result<U256, String> {
    let amount = Wide::from(stake) * Wide::from(delta) / Wide::from(ONE);
    if amount > Wide::from(U256::MAX) {
        return Err("deferred entitlement overflow".into());
    }
    Ok(amount.to())
}

impl DistributionStore<'_> {
    /// A staking hook runs before the writes, and only on the real state.
    /// Multiple changes at one close all refer to the first exposure.
    pub(super) fn before_change(
        &mut self,
        height: u64,
        op: Address,
        owner: Address,
        existing: bool,
    ) -> Result<(), String> {
        let key = exposure(op, owner);
        let id = self.s.u64(key, 0);
        let old_stake = if existing {
            let stake = staking::delegation_tokens(self.s.state, owner, op)
                .ok_or("missing old delegation")?;
            self.withdraw_claim(height, op, owner, false)?;
            stake
        } else {
            // A former delegator can come back before collecting the exit.
            if id != 0 && id <= self.payment_cursor() {
                self.withdraw_claim(height, op, owner, false)?;
            }
            let tokens = self.validator_stake(op)?.tokens;
            self.increment_validator_period(op, tokens)?;
            U256::ZERO
        };
        let Some(epoch) = self.pending_source(op) else {
            return Ok(());
        };
        if id == epoch + 1 {
            return Ok(());
        }
        let record = increment(op, epoch);
        let refs = self
            .s
            .u64(record, 0)
            .checked_add(1)
            .ok_or("too many changed positions")?;
        let stake = self
            .s
            .u256(offset(record, 1))
            .checked_add(old_stake)
            .ok_or("changed stake overflow")?;
        self.s.set_u64(record, 0, refs);
        self.s.set_u256(offset(record, 1), stake);
        self.s.set_u64(key, 0, epoch + 1);
        self.s.set_u256(offset(key, 1), old_stake);
        checkpoints(owner).add(&mut self.s, address_key(op));
        Ok(())
    }

    pub(super) fn publish_rewards(
        &mut self,
        epoch: u64,
        op: Address,
        tokens: U256,
        rate: U256,
        amount: U256,
        dao: Address,
    ) -> Result<(), String> {
        let cur = self.current_rewards(op);
        if cur.period == 0 || cur.period == u64::MAX || !cur.rewards.is_zero() {
            return Err("invalid deferred F1 period".into());
        }
        self.total_outstanding(op)?
            .checked_add(amount)
            .ok_or("outstanding reward overflow")?;
        if self.accumulated_commission(op) > self.outstanding_rewards(op) {
            return Err("commission exceeds outstanding rewards".into());
        }
        self.allocate(op, amount, rate)?;
        let rewards = self.current_rewards(op).rewards;
        let delta = reward_ratio(rewards, tokens);
        let start = self
            .historical_rewards(op, cur.period - 1)
            .cumulative_reward_ratio;
        if delta + Wide::from(start) > Wide::from(U256::MAX) {
            return Err("deferred F1 ratio overflow".into());
        }
        let published = self.increment_validator_period(op, tokens)?;
        let record = increment(op, epoch);
        if self.s.u64(record, 0) != 0 {
            let changed = self.s.u256(offset(record, 1));
            if changed > tokens {
                return Err("changed positions exceed source stake".into());
            }
            // Sum of floors cannot exceed the floor of the sum. Keep this
            // amount independent of the live validator's eventual removal.
            let reserved = earned(changed, delta.to())?;
            self.take_outstanding(op, reserved)?;
            let key = map_address(slot(RESERVED), op);
            let total = self
                .s
                .u256(key)
                .checked_add(reserved)
                .ok_or("deferred claim overflow")?;
            self.s.set_u256(key, total);
            self.s.set_u64(record, 8, published);
            self.s.set_u256(offset(record, 2), delta.to());
            self.s.set_u256(offset(record, 3), reserved);
            self.s.set_address_at(offset(record, 4), 0, dao);
        }
        Ok(())
    }

    pub(super) fn total_outstanding(&mut self, op: Address) -> Result<U256, String> {
        self.outstanding_rewards(op)
            .checked_add(self.s.u256(map_address(slot(RESERVED), op)))
            .ok_or_else(|| "outstanding reward overflow".into())
    }

    pub(super) fn add_exited(&mut self, owner: Address, operators: &mut Vec<Address>) {
        let set = checkpoints(owner);
        for i in 0..set.len(&mut self.s) {
            if self.s.state.failed() {
                break;
            }
            let op = member_address(set.at(&mut self.s, i));
            if self.starting_info(op, owner).previous_period == 0 {
                operators.push(op);
            }
        }
    }

    /// A pending checkpoint must survive withdrawals of earlier periods.
    fn claim(&mut self, op: Address, owner: Address) -> Result<Claim, String> {
        let key = exposure(op, owner);
        let id = self.s.u64(key, 0);
        let live = self.starting_info(op, owner).previous_period != 0;
        if id == 0 && !live {
            return Err(format!("delegation has no starting info: {owner} to {op}"));
        }
        let mut claim = Claim {
            live,
            ..Default::default()
        };
        if id != 0 && id <= self.payment_cursor() {
            let record = increment(op, id - 1);
            claim.record = Some(record);
            claim.skip = Published {
                period: self.s.u64(record, 8),
                delta: self.s.u256(offset(record, 2)),
            };
            claim.stake = self.s.u256(offset(key, 1));
            claim.paid = earned(claim.stake, claim.skip.delta)?;
            if self.s.u64(record, 0) == 0
                || claim.skip.period == 0
                || claim.paid > self.s.u256(offset(record, 3))
            {
                return Err("invalid deferred entitlement".into());
            }
        }
        Ok(claim)
    }

    pub(super) fn claimable(
        &mut self,
        height: u64,
        op: Address,
        owner: Address,
    ) -> Result<U256, String> {
        let claim = self.claim(op, owner)?;
        if !claim.live {
            return Ok(claim.paid);
        }
        self.live_rewards(height, op, owner, Some(claim.skip))?
            .checked_add(claim.paid)
            .ok_or_else(|| "claim overflow".into())
    }

    pub(super) fn withdraw_claim(
        &mut self,
        height: u64,
        op: Address,
        owner: Address,
        restart: bool,
    ) -> Result<U256, String> {
        let claim = self.claim(op, owner)?;
        let mut paid = U256::ZERO;
        if claim.live {
            paid = self.withdraw_live(height, op, owner, Some(claim.skip))?;
            if restart {
                self.initialize_delegation(height, op, owner)?;
            }
        }
        let Some(record) = claim.record else {
            return Ok(paid);
        };
        let refs = self
            .s
            .u64(record, 0)
            .checked_sub(1)
            .ok_or("missing claim reference")?;
        let stake_left = self
            .s
            .u256(offset(record, 1))
            .checked_sub(claim.stake)
            .ok_or("claim exceeds remaining exposure")?;
        let mut left = self
            .s
            .u256(offset(record, 3))
            .checked_sub(claim.paid)
            .ok_or("claim exceeds reserve")?;
        let payee = self.withdraw_address(owner);
        self.transfer(escrow(), payee, claim.paid)?;
        let mut released = claim.paid;
        // Entrants still need to skip the increment, but they have no
        // entitlement and must not delay returning the rounding remainder.
        if stake_left.is_zero() && !left.is_zero() {
            let dao = self.s.address_at(offset(record, 4), 0);
            self.transfer(escrow(), dao, left)?;
            released += left;
            left = U256::ZERO;
        }
        if refs == 0 {
            if !stake_left.is_zero() {
                return Err("missing source claim reference".into());
            }
            for i in 0..5 {
                self.s.set_u256(offset(record, i), U256::ZERO);
            }
        } else {
            self.s.set_u64(record, 0, refs);
            self.s.set_u256(offset(record, 1), stake_left);
            self.s.set_u256(offset(record, 3), left);
        }
        let key = map_address(slot(RESERVED), op);
        let remaining = self
            .s
            .u256(key)
            .checked_sub(released)
            .ok_or("missing reserved rewards")?;
        self.s.set_u256(key, remaining);
        let key = exposure(op, owner);
        self.s.set_u256(key, U256::ZERO);
        self.s.set_u256(offset(key, 1), U256::ZERO);
        checkpoints(owner).remove(&mut self.s, address_key(op));
        paid.checked_add(claim.paid)
            .ok_or_else(|| "claim overflow".into())
    }
}

#[derive(Default)]
struct Claim {
    live: bool,
    record: Option<U256>,
    skip: Published,
    stake: U256,
    paid: U256,
}
