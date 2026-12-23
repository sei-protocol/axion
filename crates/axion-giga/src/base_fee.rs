//! The base fee: each road's cursor row schedules the base fees of the
//! roads after it, and the params contract's `evm` subspace sets the rules.

use std::cmp::Ordering;

use alloy_primitives::{hex, U256, U512};
use axion_executor::{StateReadError, View};
use axion_gov::params::{self, Evm};

/// `COINBASE` of every road, which every fee is paid to.
pub const FEE_COLLECTOR: [u8; 20] = hex!("27f7b8b8b5a4e71e8e9aa671f4e4031e3773303f");

const ONE: U256 = U256::from_limbs([1_000_000_000_000_000_000, 0, 0, 0]);

/// How the base fee moves from one road to the next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rules {
    max_increase: U256,
    max_decrease: U256,
    min_base_fee: U256,
    lag: usize,
}

impl Rules {
    pub fn of(evm: &Evm) -> Self {
        Rules {
            max_increase: evm.max_increase,
            max_decrease: evm.max_decrease,
            min_base_fee: evm.min_fee_per_gas / ONE,
            lag: evm.base_fee_lag as usize,
        }
    }

    /// The rules of the params `view` holds, or of the genesis params before
    /// they are written.
    pub fn on(view: View<'_>) -> Result<Self, StateReadError> {
        let mut failed = None;
        let evm = params::read_evm(|slot| {
            view.storage(&params::ADDRESS.into_array(), &slot.to_be_bytes())
                .unwrap_or_else(|e| {
                    failed.get_or_insert(e);
                    [0; 32]
                })
        });
        match failed {
            Some(e) => Err(e),
            None => Ok(Self::of(&evm.unwrap_or_else(Evm::genesis))),
        }
    }

    /// The schedule before the first road: the minimum base fee for it, the
    /// road before it and each of the `lag` roads after it.
    pub fn genesis_schedule() -> Vec<U256> {
        let rules = Self::of(&Evm::genesis());
        vec![rules.min_base_fee; rules.lag + 1]
    }

    /// The schedule a road with `scheduled` before it leaves after using
    /// `used` of `limit` gas. `scheduled` holds at least two fees.
    pub fn schedule(&self, scheduled: &[U256], used: u64, limit: u64) -> Vec<U256> {
        let mut fees = scheduled[1..].to_vec();
        if fees.len() > self.lag {
            return fees;
        }
        while fees.len() < self.lag {
            fees.push(self.hold(fees[fees.len() - 1]));
        }
        fees.push(self.next(fees[fees.len() - 1], used, limit));
        fees
    }

    /// The base fee after a road at `fee` that used `used` of `limit` gas.
    pub fn next(&self, fee: U256, used: u64, limit: u64) -> U256 {
        self.hold(self.adjust(fee, used, limit))
    }

    fn hold(&self, fee: U256) -> U256 {
        fee.max(self.min_base_fee)
    }

    fn adjust(&self, fee: U256, used: u64, limit: u64) -> U256 {
        if limit == 0 {
            return fee;
        }
        let doubled = 2 * u128::from(used.min(limit));
        let limit = u128::from(limit);
        match doubled.cmp(&limit) {
            Ordering::Greater => match scale(fee, self.max_increase, doubled - limit, limit) {
                Some(change) => fee.saturating_add(change.max(U256::from(1))),
                None => U256::MAX,
            },
            Ordering::Less => match scale(fee, self.max_decrease, limit - doubled, limit) {
                Some(change) => fee.saturating_sub(change),
                None => U256::ZERO,
            },
            Ordering::Equal => fee,
        }
    }
}

/// `fee * adjustment * share / (limit * 1e18)` rounded down, or `None` when
/// it exceeds `U256::MAX`. A stored adjustment is at most 1e18 and `share`
/// at most `limit`, so `adjustment * share` cannot overflow.
fn scale(fee: U256, adjustment: U256, share: u128, limit: u128) -> Option<U256> {
    let product = U512::from(fee) * U512::from(adjustment * U256::from(share));
    let quotient = product / U512::from(U256::from(limit) * ONE);
    let (low, high) = quotient.as_limbs().split_at(4);
    high.iter()
        .all(|&limb| limb == 0)
        .then(|| U256::from_limbs_slice(low))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn genesis_schedules_the_minimum() {
        let gwei = U256::from(1_000_000_000u64);
        assert_eq!(Rules::genesis_schedule(), vec![gwei; 3]);
        let rules = Rules::of(&Evm::genesis());
        assert_eq!(
            rules.next(gwei, 30_000_000, 30_000_000),
            U256::from(1_006_000_000u64)
        );
        assert_eq!(rules.next(U256::MAX, 30_000_000, 30_000_000), U256::MAX);
        assert_eq!(rules.next(gwei, 0, 30_000_000), gwei);
    }
}
