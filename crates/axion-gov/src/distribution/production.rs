//! Production is measured from verified canonical lane advances. The current
//! epoch and its sealed predecessor are the only counters kept in state.
//! The snapshot owns the denominator. Only the V2 profile uses it for pay.

use alloy_primitives::{B256, U256};
use axion_engine::{Env, HookError, NativeState};

use super::{deferred::source, storage::DistributionStore, Participation};
use crate::solstorage::{array_data, map_address, map_u64, map_word, offset, slot};

const WINDOW: u64 = 25;
const COUNTS: u64 = 26;
// Spare storage on older chains is not an activation signal.
const PRODUCTION_V1: U256 = U256::from_be_bytes(*b"axion.production.window1\0\0\0\0\0\0\0\0");
const PRODUCTION_V2: U256 = U256::from_be_bytes(*b"axion.production.window2\0\0\0\0\0\0\0\0");

// An epoch stores (roads, opportunities, closed). A member stores
// (completed, last window numbered from one, present) under its consensus key.
fn counts(epoch: u64) -> U256 {
    map_u64(slot(COUNTS), epoch)
}

/// Metadata from the verified road, supplied separately from its transactions.
pub struct Production<'a> {
    pub road_in_epoch: u64,
    /// The registry's sorted consensus keys on the first road only.
    pub committee: Option<Vec<[u8; 32]>>,
    pub producers: &'a [[u8; 32]],
}

impl Production<'_> {
    /// The source has just been frozen, before any transaction executes.
    pub fn record(&self, state: &mut dyn NativeState, env: &Env) -> Result<(), HookError> {
        let mut st = DistributionStore::new(state);
        let epoch = env.epoch.ok_or("production road outside an epoch")?;
        let window = st
            .production_window()
            .ok_or("production tracking disabled")?;
        let root = counts(epoch);
        let index = self.road_in_epoch;
        let roads = index.checked_add(1).ok_or("production road overflow")?;
        if st.next_settlement_epoch() != epoch || st.s.u64(root, 0) != index || st.s.bool(root, 16)
        {
            return Err("out-of-order production road".into());
        }
        if index == 0 {
            let committee = self
                .committee
                .as_deref()
                .ok_or("missing production committee")?;
            st.bind_committee(epoch, committee)?;
        }
        let number = index / window + 1;
        for &key in self.producers {
            let entry = map_word(root, B256::from(key));
            if !st.s.bool(entry, 16) {
                return Err("producer outside the source committee".into());
            }
            if st.s.u64(entry, 8) != number {
                let completed = st.s.u64(entry, 0);
                if completed >= number {
                    return Err("invalid production count".into());
                }
                st.s.set_u64(entry, 0, completed + 1);
                st.s.set_u64(entry, 8, number);
            }
        }
        // Entering a window creates one common opportunity even if every
        // lane is quiet. The final partial window needs no special rounding.
        let closed = u64::from(env.closing_epoch == Some(epoch));
        st.s.set_u256(root, U256::from_limbs([roads, number, closed, 0]));
        Ok(())
    }
}

impl DistributionStore<'_> {
    pub(super) fn set_production_window(&mut self, window: u64, params: Option<Participation>) {
        let tag = if let Some(params) = params {
            self.set_participation(params);
            PRODUCTION_V2
        } else {
            PRODUCTION_V1
        };
        self.s.set_u256(slot(WINDOW), tag | U256::from(window));
    }

    pub(crate) fn production_window(&mut self) -> Option<u64> {
        let tag = self.s.u256(slot(WINDOW));
        let n = tag.wrapping_to::<u64>();
        let version = tag & !U256::from(u64::MAX);
        (n != 0 && (version == PRODUCTION_V1 || version == PRODUCTION_V2)).then_some(n)
    }

    pub(super) fn uses_participation(&mut self) -> bool {
        self.s.u256(slot(WINDOW)) & !U256::from(u64::MAX) == PRODUCTION_V2
    }

    pub(super) fn production_roads(&mut self, epoch: u64) -> u64 {
        self.s.u64(counts(epoch), 0)
    }

    // Check the actual serving committee, including epoch one, before
    // admitting any credit. Bonded staking order need not be key order.
    fn bind_committee(&mut self, epoch: u64, committee: &[[u8; 32]]) -> Result<(), String> {
        self.check_committee(epoch, committee)?;
        let root = counts(epoch);
        for &key in committee {
            self.s
                .set_u256(map_word(root, B256::from(key)), U256::ONE << 128);
        }
        Ok(())
    }

    pub(super) fn check_committee(
        &mut self,
        epoch: u64,
        committee: &[[u8; 32]],
    ) -> Result<(), String> {
        let snapshot = source(epoch);
        let len = self.s.u64(snapshot, 0);
        if len == 0 || len != committee.len() as u64 {
            return Err("production committee size differs from source".into());
        }
        let mut keys = Vec::with_capacity(committee.len());
        for i in 0..len {
            let op = self.s.address_at(offset(array_data(snapshot), i), 0);
            keys.push(self.s.word(offset(map_address(snapshot, op), 2)));
        }
        keys.sort_unstable();
        if keys != committee || keys.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err("production committee differs from source".into());
        }
        Ok(())
    }

    /// (Completed windows, common opportunities) for an open or pending source.
    pub fn production(&mut self, epoch: u64, key: B256) -> Option<(u64, u64)> {
        let root = counts(epoch);
        let entry = map_word(root, key);
        self.s
            .bool(entry, 16)
            .then(|| (self.s.u64(entry, 0), self.s.u64(root, 8)))
    }

    pub(super) fn require_closed_production(&mut self, epoch: u64) -> Result<(), String> {
        if self.production_window().is_some() && !self.s.bool(counts(epoch), 16) {
            return Err("unsealed production window".into());
        }
        Ok(())
    }

    pub(super) fn clear_producer(&mut self, epoch: u64, key: B256) {
        self.s.set_u256(map_word(counts(epoch), key), U256::ZERO);
    }

    pub(super) fn clear_production(&mut self, epoch: u64) {
        self.s.set_u256(counts(epoch), U256::ZERO);
    }
}
