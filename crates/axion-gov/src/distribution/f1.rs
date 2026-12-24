//! F1 reward accounting. An open period accumulates wei until a stake
//! change or withdrawal converts them to a cumulative reward per token.

use alloy_primitives::{Address, U256};

use super::escrow;
use super::storage::{CurrentRewards, DistributionStore, HistoricalRewards, StartingInfo};
use crate::staking::{
    self,
    dec::{Wide, ONE},
};

const ERR_REFERENCE_COUNT: &str = "historical rewards reference count out of range";
const ERR_FRACTION: &str = "rate or fraction outside zero to one";

/// The F1 increment paid separately on the position's source exposure.
#[derive(Clone, Copy, Default)]
pub(super) struct Published {
    pub period: u64,
    pub delta: U256,
}

struct Position {
    owner: Address,
    info: StartingInfo,
    tokens: U256,
    current_stake: U256,
}

pub(super) fn reward_ratio(rewards: U256, tokens: U256) -> Wide {
    Wide::from(rewards) * Wide::from(ONE) / Wide::from(tokens)
}

fn rewards_between(start: U256, end: Wide, stake: U256) -> Result<Wide, String> {
    let rise = end
        .checked_sub(Wide::from(start))
        .ok_or_else(|| format!("rewards would be negative: ratio falls from {start} to {end}"))?;
    Ok(rise * Wide::from(stake) / Wide::from(ONE))
}

fn mul_fraction(amount: U256, fraction: U256) -> Result<U256, String> {
    if fraction > ONE {
        return Err(format!("{ERR_FRACTION}: {fraction}"));
    }
    Ok((Wide::from(amount) * Wide::from(fraction) / Wide::from(ONE)).to())
}

impl DistributionStore<'_> {
    pub(crate) fn validator_stake(
        &mut self,
        val: Address,
    ) -> Result<staking::ValidatorStake, String> {
        staking::read_validator_stake(self.s.state, val)
            .ok_or_else(|| format!("no validator: {val}"))
    }

    fn delegation_tokens(&mut self, val: Address, delegator: Address) -> Result<U256, String> {
        staking::delegation_tokens(self.s.state, delegator, val)
            .ok_or_else(|| format!("no delegation: {delegator} to {val}"))
    }

    fn open_period(&mut self, val: Address) -> Result<CurrentRewards, String> {
        let cur = self.current_rewards(val);
        if cur.period == 0 {
            return Err(format!("validator has no distribution records: {val}"));
        }
        Ok(cur)
    }

    pub(crate) fn initialize_validator(&mut self, val: Address) {
        self.set_historical_rewards(
            val,
            0,
            HistoricalRewards {
                cumulative_reward_ratio: U256::ZERO,
                reference_count: 1,
            },
        );
        self.set_current_rewards(
            val,
            CurrentRewards {
                rewards: U256::ZERO,
                period: 1,
            },
        );
        self.set_accumulated_commission(val, U256::ZERO);
        self.set_outstanding_rewards(val, U256::ZERO);
    }

    /// Split commission from a funded validator share. A fractional wei of
    /// commission stays with delegators.
    pub(super) fn allocate(
        &mut self,
        val: Address,
        amount: U256,
        rate: U256,
    ) -> Result<(), String> {
        let mut cur = self.open_period(val)?;
        let commission = mul_fraction(amount, rate)?;
        cur.rewards = cur.rewards.wrapping_add(amount - commission);
        self.set_current_rewards(val, cur);
        let accumulated = self.accumulated_commission(val).wrapping_add(commission);
        self.set_accumulated_commission(val, accumulated);
        let outstanding = self.outstanding_rewards(val).wrapping_add(amount);
        self.set_outstanding_rewards(val, outstanding);
        Ok(())
    }

    /// Close the current period and retain a reference to it from the new one.
    pub(crate) fn increment_validator_period(
        &mut self,
        val: Address,
        tokens: U256,
    ) -> Result<u64, String> {
        let cur = self.open_period(val)?;
        let delta = if tokens.is_zero() {
            self.take_outstanding(val, cur.rewards)?;
            self.retire(cur.rewards)?;
            Wide::ZERO
        } else {
            reward_ratio(cur.rewards, tokens)
        };
        let previous = self
            .historical_rewards(val, cur.period - 1)
            .cumulative_reward_ratio;
        self.decrement_reference_count(val, cur.period - 1)?;
        // As in the Go store, narrow only at the uint256 storage boundary.
        self.set_historical_rewards(
            val,
            cur.period,
            HistoricalRewards {
                cumulative_reward_ratio: (delta + Wide::from(previous)).wrapping_to(),
                reference_count: 1,
            },
        );
        self.set_current_rewards(
            val,
            CurrentRewards {
                rewards: U256::ZERO,
                period: cur.period.wrapping_add(1),
            },
        );
        Ok(cur.period)
    }

    fn increment_reference_count(&mut self, val: Address, period: u64) -> Result<(), String> {
        let mut h = self.historical_rewards(val, period);
        if h.reference_count > 2 {
            return Err(format!(
                "{ERR_REFERENCE_COUNT}: {val} period {period} has {}",
                h.reference_count
            ));
        }
        h.reference_count += 1;
        self.set_historical_rewards(val, period, h);
        Ok(())
    }

    fn decrement_reference_count(&mut self, val: Address, period: u64) -> Result<(), String> {
        let mut h = self.historical_rewards(val, period);
        if h.reference_count == 0 {
            return Err(format!(
                "{ERR_REFERENCE_COUNT}: {val} period {period} has none"
            ));
        }
        h.reference_count -= 1;
        if h.reference_count == 0 {
            self.delete_historical_rewards(val, period);
        } else {
            self.set_historical_rewards(val, period, h);
        }
        Ok(())
    }

    pub(crate) fn initialize_delegation(
        &mut self,
        height: u64,
        val: Address,
        delegator: Address,
    ) -> Result<(), String> {
        let previous_period = self.open_period(val)?.period - 1;
        let stake = self.delegation_tokens(val, delegator)?;
        self.increment_reference_count(val, previous_period)?;
        self.set_starting_info(
            val,
            delegator,
            StartingInfo {
                previous_period,
                height,
                stake,
            },
        );
        Ok(())
    }

    fn first_slash_event_at(&mut self, val: Address, count: u64, height: u64) -> u64 {
        let (mut lo, mut hi) = (0, count);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if self.slash_event(val, mid).height < height {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        lo
    }

    /// Each slash closes a segment, changing the stake for later segments.
    /// Periods decide entitlement even for delegations started in this block.
    fn delegation_rewards(
        &mut self,
        val: Address,
        position: &Position,
        deferred: Option<Published>,
        ending_period: u64,
        ending_ratio: Wide,
        height: u64,
    ) -> Result<Wide, String> {
        let info = position.info;
        let skip = deferred.unwrap_or_default();
        let mut rewards = Wide::ZERO;
        let (mut period, mut stake) = (info.previous_period, info.stake);
        // A slash can close a segment between restart and publication.
        // Only the segment (from, to] containing the increment includes it.
        let adjusted_start = |start: U256, from, to| {
            start
                .checked_add(if from < skip.period && skip.period <= to {
                    skip.delta
                } else {
                    U256::ZERO
                })
                .ok_or("starting reward ratio overflow")
        };
        let count = self.slash_event_count(val)?;
        let first = self.first_slash_event_at(val, count, info.height);
        // A withdrawal between a slash and settlement can restart F1
        // after the event but before its credit. Only the last preceding
        // slash can receive a new credit after that restart.
        let begin = if deferred.is_some() {
            first.saturating_sub(1)
        } else {
            first
        };
        for i in begin..count {
            if self.s.state.failed() {
                break;
            }
            let event = self.slash_event(val, i);
            if event.height > height {
                break;
            }
            if deferred.is_some() {
                rewards +=
                    self.slash_rewards(val, position.owner, i, info.previous_period, skip.period)?;
            }
            if i < first || event.validator_period <= period {
                continue;
            }
            let start = self.historical_rewards(val, period).cumulative_reward_ratio;
            let end = self
                .historical_rewards(val, event.validator_period)
                .cumulative_reward_ratio;
            rewards += rewards_between(
                adjusted_start(start, period, event.validator_period)?,
                Wide::from(end),
                stake,
            )?;
            let retained = ONE
                .checked_sub(event.fraction)
                .ok_or_else(|| format!("{ERR_FRACTION}: -{}", event.fraction - ONE))?;
            stake = mul_fraction(stake, retained)?;
            period = event.validator_period;
        }
        if period > ending_period {
            return Err(format!(
                "starting period is after ending period: {period} after {ending_period}"
            ));
        }
        // Rounding slashes and converting the current shares can differ.
        let start = self.historical_rewards(val, period).cumulative_reward_ratio;
        Ok(rewards
            + rewards_between(
                adjusted_start(start, period, ending_period)?,
                ending_ratio,
                stake.min(position.current_stake),
            )?)
    }

    fn position(&mut self, val: Address, delegator: Address) -> Result<Position, String> {
        let info = self.starting_info(val, delegator);
        if info.previous_period == 0 {
            return Err(format!(
                "delegation has no starting info: {delegator} to {val}"
            ));
        }
        let tokens = self.validator_stake(val)?.tokens;
        let current_stake = self.delegation_tokens(val, delegator)?;
        Ok(Position {
            owner: delegator,
            info,
            tokens,
            current_stake,
        })
    }

    /// Query the open period as if it had been closed, without changing it.
    pub fn pending_rewards(
        &mut self,
        height: u64,
        val: Address,
        delegator: Address,
    ) -> Result<U256, String> {
        if self.settlement_offset().is_some() {
            return self.claimable(height, val, delegator);
        }
        self.live_rewards(height, val, delegator, None)
    }

    pub(super) fn live_rewards(
        &mut self,
        height: u64,
        val: Address,
        delegator: Address,
        skip: Option<Published>,
    ) -> Result<U256, String> {
        let position = self.position(val, delegator)?;
        let cur = self.open_period(val)?;
        let mut ratio = if position.tokens.is_zero() {
            Wide::ZERO
        } else {
            reward_ratio(cur.rewards, position.tokens)
        };
        ratio += Wide::from(
            self.historical_rewards(val, cur.period - 1)
                .cumulative_reward_ratio,
        );
        let owed = self.delegation_rewards(val, &position, skip, cur.period, ratio, height)?;
        if skip.is_some() {
            return self.backed_rewards(val, owed);
        }
        Ok(owed.wrapping_to())
    }

    /// Pay and forget a delegation's start. A continuing delegation is
    /// initialised again by the caller after any change to its shares.
    pub(crate) fn withdraw_delegation_rewards(
        &mut self,
        height: u64,
        val: Address,
        delegator: Address,
    ) -> Result<U256, String> {
        self.withdraw_live(height, val, delegator, None)
    }

    pub(super) fn withdraw_live(
        &mut self,
        height: u64,
        val: Address,
        delegator: Address,
        skip: Option<Published>,
    ) -> Result<U256, String> {
        let position = self.position(val, delegator)?;
        let period = self.increment_validator_period(val, position.tokens)?;
        let ratio = self.historical_rewards(val, period).cumulative_reward_ratio;
        let owed =
            self.delegation_rewards(val, &position, skip, period, Wide::from(ratio), height)?;
        let paid = if skip.is_some() {
            self.backed_rewards(val, owed)?
        } else {
            owed.min(Wide::from(self.outstanding_rewards(val)))
                .to::<U256>()
        };
        self.take_outstanding(val, paid)?;
        let payee = self.withdraw_address(delegator);
        self.transfer(escrow(), payee, paid)?;
        self.decrement_reference_count(val, position.info.previous_period)?;
        self.delete_starting_info(val, delegator);
        Ok(paid)
    }

    // Deferred claims have separate backing. A shortfall must never
    // consume commission, pay a partial claim or discard a checkpoint.
    fn backed_rewards(&mut self, val: Address, owed: Wide) -> Result<U256, String> {
        let available = self
            .outstanding_rewards(val)
            .checked_sub(self.accumulated_commission(val))
            .ok_or("commission exceeds outstanding rewards")?;
        if owed > Wide::from(available) {
            return Err("unfunded delegation rewards".into());
        }
        Ok(owed.to())
    }

    pub(super) fn withdraw_validator_commission(&mut self, val: Address) -> Result<U256, String> {
        let commission = self.accumulated_commission(val);
        if commission.is_zero() {
            return Err(format!("no validator commission to withdraw: {val}"));
        }
        self.take_outstanding(val, commission)?;
        self.set_accumulated_commission(val, U256::ZERO);
        let payee = self.withdraw_address(val);
        self.transfer(escrow(), payee, commission)?;
        Ok(commission)
    }

    /// After the last delegation leaves, pay commission, retire the remainder
    /// and release the last open period and slash-event references.
    pub(crate) fn remove_validator(&mut self, val: Address) -> Result<(), String> {
        let cur = self.open_period(val)?;
        let commission = self.accumulated_commission(val);
        self.take_outstanding(val, commission)?;
        let payee = self.withdraw_address(val);
        self.transfer(escrow(), payee, commission)?;
        let leftover = self.outstanding_rewards(val);
        self.retire(leftover)?;
        for i in 0..self.slash_event_count(val)? {
            if self.s.state.failed() {
                break;
            }
            let period = self.slash_event(val, i).validator_period;
            self.delete_historical_rewards(val, period);
        }
        self.delete_slash_events(val)?;
        self.delete_historical_rewards(val, cur.period - 1);
        self.delete_current_rewards(val);
        self.set_accumulated_commission(val, U256::ZERO);
        self.set_outstanding_rewards(val, U256::ZERO);
        Ok(())
    }

    pub(super) fn take_outstanding(&mut self, val: Address, amount: U256) -> Result<(), String> {
        let held = self.outstanding_rewards(val);
        let left = held.checked_sub(amount).ok_or_else(||
            format!("outstanding rewards are less than what is taken from them: {val} holds {held}, taking {amount}"))?;
        self.set_outstanding_rewards(val, left);
        Ok(())
    }

    pub(super) fn transfer(
        &mut self,
        from: Address,
        to: Address,
        amount: U256,
    ) -> Result<(), String> {
        if amount.is_zero() {
            return Ok(());
        }
        // Preflight the debit. Underflow would otherwise fail the whole block.
        let held = self.s.state.balance(from);
        if held < amount || !self.s.state.sub_balance(from, amount) {
            return Err(format!(
                "balance is less than the transfer: {from} holds {held}, sending {amount}"
            ));
        }
        self.s.state.add_balance(to, amount);
        Ok(())
    }

    fn retire(&mut self, amount: U256) -> Result<(), String> {
        let mut dao = self.epoch_dao();
        if dao.is_zero() {
            dao = self.params().dao_address;
        }
        if dao.is_zero() {
            let total = self.community_pool().wrapping_add(amount);
            self.set_community_pool(total);
            return Ok(());
        }
        self.transfer(escrow(), dao, amount)
    }
}
