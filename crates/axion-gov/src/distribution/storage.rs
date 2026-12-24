//! Storage at 0x1007, matching sei-chain's DistributionStorage.sol. Monetary
//! amounts are in wei. Rates and cumulative reward ratios have 18 decimals.

use alloy_primitives::{Address, U256};
use axion_engine::NativeState;

use super::{mint::MAX_RELEASE_PERIODS, ADDRESS};
use crate::params;
use crate::solstorage::{array_data, map_address, map_u64, offset, slot, Store};

const COMMUNITY_POOL: u64 = 0;
// Slot 1 is the legacy previous proposer.
const OUTSTANDING_REWARDS: u64 = 2;
const WITHDRAW_ADDRESS: u64 = 3;
const STARTING_INFO: u64 = 4;
const HISTORICAL_REWARDS: u64 = 5;
const CURRENT_REWARDS: u64 = 6;
const ACCUMULATED_COMMISSION: u64 = 7;
const SLASH_EVENTS: u64 = 8;
const EPOCH: u64 = 9;
const RELEASE_SCHEDULE: u64 = 10;
const MINT: u64 = 11;
// Mint occupies slots 11 and 12. Only tracked networks write this extension.
const EPOCH_TIPS: u64 = 13;
const FEE_ACCOUNTING: u64 = 14;
const COLLECTED_FEES_V1: U256 = U256::from_be_bytes(*b"axion.distribution.track_fees.v1");
// The low eight bytes encode the zero-based settlement offset.
const DEFERRED_V1: U256 = U256::from_be_bytes(*b"axion.deferred.rewards.1\0\0\0\0\0\0\0\0");

// Deferred mode uses the eight reserved slots after a slash for up to
// two source epochs whose settlement windows include the event.
const SLASH_EVENT_SLOTS: u64 = 10;
const MAX_SLASH_EVENTS: u64 = 1 << 32;
const ERR_SLASH_EVENTS: &str = "invalid stored slash events";

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HistoricalRewards {
    pub cumulative_reward_ratio: U256,
    pub reference_count: u32,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CurrentRewards {
    pub rewards: U256,
    pub period: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StartingInfo {
    pub previous_period: u64,
    pub height: u64,
    pub stake: U256,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SlashEvent {
    pub height: u64,
    pub validator_period: u64,
    pub fraction: U256,
}

/// A release of `amount` wei between two Unix timestamps in nanoseconds.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReleasePeriod {
    pub start_time: u64,
    pub end_time: u64,
    pub amount: U256,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MintState {
    pub period_end: u64,
    pub last_mint_time: u64,
    pub remaining: U256,
}

pub struct DistributionStore<'s> {
    pub s: Store<'s>,
}

fn starting_info_base(val: Address, delegator: Address) -> U256 {
    map_address(map_address(slot(STARTING_INFO), val), delegator)
}

fn historical_base(val: Address, period: u64) -> U256 {
    map_u64(map_address(slot(HISTORICAL_REWARDS), val), period)
}

fn slash_base(val: Address, index: u64) -> U256 {
    offset(
        array_data(map_address(slot(SLASH_EVENTS), val)),
        index * SLASH_EVENT_SLOTS,
    )
}

/// A slash can fall between freeze and settlement for both the open
/// and pending epochs. They are consecutive, so parity separates them.
pub(super) fn slash_credit(val: Address, index: u64, epoch: u64) -> U256 {
    offset(slash_base(val, index), 2 + 4 * (epoch % 2))
}

impl<'s> DistributionStore<'s> {
    pub fn new(state: &'s mut dyn NativeState) -> Self {
        Self {
            s: Store {
                state,
                address: ADDRESS,
            },
        }
    }

    fn clear(&mut self, base: U256, count: u64) {
        for i in 0..count {
            self.s.set_u256(offset(base, i), U256::ZERO);
        }
    }

    pub fn params(&mut self) -> params::Distribution {
        params::read_distribution(self.s.state)
    }

    pub fn epoch_dao(&mut self) -> Address {
        self.s.address_at(slot(EPOCH), 0)
    }

    pub fn set_epoch_dao(&mut self, dao: Address) {
        self.s.set_address_at(slot(EPOCH), 0, dao);
    }

    pub fn next_settlement_epoch(&mut self) -> u64 {
        self.s.u64(slot(EPOCH), 20)
    }

    pub fn set_next_settlement_epoch(&mut self, epoch: u64) {
        self.s.set_u64(slot(EPOCH), 20, epoch);
    }

    // Keep the format marker separate from the counter, which can be zero,
    // and from the epoch word, whose spare bytes belong to legacy allocs.
    pub(crate) fn tracks_collected_fees(&mut self) -> bool {
        self.s.u256(slot(FEE_ACCOUNTING)) == COLLECTED_FEES_V1 || self.settlement_offset().is_some()
    }

    pub(crate) fn settlement_offset(&mut self) -> Option<u64> {
        let tag = self.s.u256(slot(FEE_ACCOUNTING));
        (tag & !U256::from(u64::MAX) == DEFERRED_V1).then(|| tag.wrapping_to())
    }

    pub(super) fn set_settlement_offset(&mut self, n: u64) {
        self.s
            .set_u256(slot(FEE_ACCOUNTING), DEFERRED_V1 | U256::from(n));
    }

    pub(super) fn start_fee_tracking(&mut self, dao: Address) {
        self.set_epoch_dao(dao);
        self.set_next_settlement_epoch(0);
        self.s.set_u256(slot(FEE_ACCOUNTING), COLLECTED_FEES_V1);
        self.set_epoch_tips(U256::ZERO);
    }

    /// Tips held in the collector for `next_settlement_epoch`.
    pub fn epoch_tips(&mut self) -> U256 {
        self.s.u256(slot(EPOCH_TIPS))
    }

    pub(super) fn set_epoch_tips(&mut self, tips: U256) {
        self.s.set_u256(slot(EPOCH_TIPS), tips);
    }

    pub fn community_pool(&mut self) -> U256 {
        self.s.u256(slot(COMMUNITY_POOL))
    }

    pub fn set_community_pool(&mut self, amount: U256) {
        self.s.set_u256(slot(COMMUNITY_POOL), amount);
    }

    pub fn outstanding_rewards(&mut self, val: Address) -> U256 {
        self.s.u256(map_address(slot(OUTSTANDING_REWARDS), val))
    }

    pub fn set_outstanding_rewards(&mut self, val: Address, amount: U256) {
        self.s
            .set_u256(map_address(slot(OUTSTANDING_REWARDS), val), amount);
    }

    pub fn withdraw_address(&mut self, delegator: Address) -> Address {
        let payee = self
            .s
            .address_at(map_address(slot(WITHDRAW_ADDRESS), delegator), 0);
        if payee.is_zero() {
            delegator
        } else {
            payee
        }
    }

    pub fn set_withdraw_address(&mut self, delegator: Address, payee: Address) {
        let stored = if payee == delegator {
            Address::ZERO
        } else {
            payee
        };
        self.s
            .set_address_at(map_address(slot(WITHDRAW_ADDRESS), delegator), 0, stored);
    }

    pub fn starting_info(&mut self, val: Address, delegator: Address) -> StartingInfo {
        let base = starting_info_base(val, delegator);
        StartingInfo {
            previous_period: self.s.u64(base, 0),
            height: self.s.u64(base, 8),
            stake: self.s.u256(offset(base, 1)),
        }
    }

    pub fn set_starting_info(&mut self, val: Address, delegator: Address, info: StartingInfo) {
        let base = starting_info_base(val, delegator);
        self.s.set_u64(base, 0, info.previous_period);
        self.s.set_u64(base, 8, info.height);
        self.s.set_u256(offset(base, 1), info.stake);
    }

    pub fn delete_starting_info(&mut self, val: Address, delegator: Address) {
        self.clear(starting_info_base(val, delegator), 2);
    }

    pub fn historical_rewards(&mut self, val: Address, period: u64) -> HistoricalRewards {
        let base = historical_base(val, period);
        HistoricalRewards {
            cumulative_reward_ratio: self.s.u256(base),
            reference_count: self.s.u32(offset(base, 1), 0),
        }
    }

    pub fn set_historical_rewards(&mut self, val: Address, period: u64, h: HistoricalRewards) {
        let base = historical_base(val, period);
        self.s.set_u256(base, h.cumulative_reward_ratio);
        self.s.set_u32(offset(base, 1), 0, h.reference_count);
    }

    pub fn delete_historical_rewards(&mut self, val: Address, period: u64) {
        self.clear(historical_base(val, period), 2);
    }

    pub fn current_rewards(&mut self, val: Address) -> CurrentRewards {
        let base = map_address(slot(CURRENT_REWARDS), val);
        CurrentRewards {
            rewards: self.s.u256(base),
            period: self.s.u64(offset(base, 1), 0),
        }
    }

    pub fn set_current_rewards(&mut self, val: Address, c: CurrentRewards) {
        let base = map_address(slot(CURRENT_REWARDS), val);
        self.s.set_u256(base, c.rewards);
        self.s.set_u64(offset(base, 1), 0, c.period);
    }

    pub fn delete_current_rewards(&mut self, val: Address) {
        self.clear(map_address(slot(CURRENT_REWARDS), val), 2);
    }

    pub fn accumulated_commission(&mut self, val: Address) -> U256 {
        self.s.u256(map_address(slot(ACCUMULATED_COMMISSION), val))
    }

    pub fn set_accumulated_commission(&mut self, val: Address, amount: U256) {
        self.s
            .set_u256(map_address(slot(ACCUMULATED_COMMISSION), val), amount);
    }

    pub fn slash_event_count(&mut self, val: Address) -> Result<u64, String> {
        let n = self.s.u256(map_address(slot(SLASH_EVENTS), val));
        if n > U256::from(MAX_SLASH_EVENTS) {
            return Err(ERR_SLASH_EVENTS.into());
        }
        Ok(n.to())
    }

    /// Caller has checked the index against the bounded stored length.
    pub(super) fn slash_event(&mut self, val: Address, index: u64) -> SlashEvent {
        let base = slash_base(val, index);
        SlashEvent {
            height: self.s.u64(base, 0),
            validator_period: self.s.u64(base, 8),
            fraction: self.s.u256(offset(base, 1)),
        }
    }

    pub fn append_slash_event(&mut self, val: Address, event: SlashEvent) -> Result<(), String> {
        let n = self.slash_event_count(val)?;
        if n == MAX_SLASH_EVENTS {
            return Err(ERR_SLASH_EVENTS.into());
        }
        let base = slash_base(val, n);
        if self.settlement_offset().is_some() {
            self.clear(offset(base, 2), SLASH_EVENT_SLOTS - 2);
        }
        self.s.set_u64(base, 0, event.height);
        self.s.set_u64(base, 8, event.validator_period);
        self.s.set_u256(offset(base, 1), event.fraction);
        self.s
            .set_u256(map_address(slot(SLASH_EVENTS), val), U256::from(n + 1));
        Ok(())
    }

    pub(super) fn delete_slash_events(&mut self, val: Address) -> Result<(), String> {
        let n = self.slash_event_count(val)?;
        for i in 0..n {
            if self.s.state.failed() {
                break;
            }
            self.clear(slash_base(val, i), SLASH_EVENT_SLOTS);
        }
        self.s
            .set_u256(map_address(slot(SLASH_EVENTS), val), U256::ZERO);
        Ok(())
    }

    pub(super) fn has_schedule(&mut self) -> bool {
        !self.s.u256(slot(RELEASE_SCHEDULE)).is_zero()
    }

    pub fn release_schedule(&mut self) -> Result<Vec<ReleasePeriod>, String> {
        let n = self.s.u256(slot(RELEASE_SCHEDULE));
        if n > U256::from(MAX_RELEASE_PERIODS) {
            return Err(format!(
                "invalid stored token release schedule: {n} periods"
            ));
        }
        let data = array_data(slot(RELEASE_SCHEDULE));
        Ok((0..n.to::<u64>())
            .map(|i| {
                let base = offset(data, 2 * i);
                ReleasePeriod {
                    start_time: self.s.u64(base, 0),
                    end_time: self.s.u64(base, 8),
                    amount: self.s.u256(offset(base, 1)),
                }
            })
            .collect())
    }

    pub(super) fn set_release_schedule(&mut self, periods: &[ReleasePeriod]) {
        let data = array_data(slot(RELEASE_SCHEDULE));
        for (i, p) in periods.iter().enumerate() {
            let base = offset(data, 2 * i as u64);
            self.s.set_u64(base, 0, p.start_time);
            self.s.set_u64(base, 8, p.end_time);
            self.s.set_u256(offset(base, 1), p.amount);
        }
        self.s
            .set_u256(slot(RELEASE_SCHEDULE), U256::from(periods.len()));
    }

    pub fn mint_state(&mut self) -> MintState {
        let base = slot(MINT);
        MintState {
            period_end: self.s.u64(base, 0),
            last_mint_time: self.s.u64(base, 8),
            remaining: self.s.u256(offset(base, 1)),
        }
    }

    pub(super) fn set_mint_state(&mut self, m: MintState) {
        let base = slot(MINT);
        self.s.set_u64(base, 0, m.period_end);
        self.s.set_u64(base, 8, m.last_mint_time);
        self.s.set_u256(offset(base, 1), m.remaining);
    }
}
