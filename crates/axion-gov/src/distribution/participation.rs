//! Source-epoch votes from canonical lane payloads. Finalize exactly one
//! opportunity as its inclusive grace period expires. A commit certificate
//! can be assembled across several roads. Execution needs no AppQC.
use std::collections::BTreeMap;

use alloy_primitives::{B256, U256};
use axion_engine::{Env, HookError, NativeState};
use serde::Deserialize;

use super::{allocation, storage::DistributionStore};
use crate::{
    params::MAX_BONDED_VALIDATORS,
    solstorage::{array_data, map_u64, map_word, offset, slot},
};

const PARAMS: u64 = 27;
const EPOCHS: u64 = 28;
const ROADS: u64 = 29;

// Packed epoch words hold (first height, roads, finalized, total power).
// Its sorted keys occupy the dynamic array. Each key maps to
// (committee power, consensus credits, execution credits, sorted index).
fn epoch_slot(epoch: u64) -> U256 {
    map_u64(slot(EPOCHS), epoch)
}

// A road holds (epoch, present, 128-bit voter mask), header hash, app hash.
// Only members whose bit is set have a vote word. Each word holds at most
// three distinct commit views, their count in the low two bits of limb 3
// and the app vote in the next bit. One signer cannot fill another's slots.
const APP: u64 = 4;
const VIEW_COUNT_MASK: u64 = 3;
const _: () = assert!(MAX_BONDED_VALIDATORS <= 128);

fn road_slot(road: u64) -> U256 {
    map_u64(slot(ROADS), road)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Participation {
    /// Production, consensus and execution respectively.
    pub activity_weights: [u32; 3],
    /// Inclusive distance to the last road accepting commit and app votes.
    pub evidence_grace: u64,
}

impl Participation {
    pub(super) fn validate(self, delay: u64) -> Result<(), String> {
        if self.activity_weights.contains(&0) {
            return Err("activity_weights must all be positive".into());
        }
        if !(1..=256).contains(&self.evidence_grace) || self.evidence_grace > delay {
            return Err("evidence_grace must be in 1..=256 and at most settlement_offset".into());
        }
        Ok(())
    }
}

/// The caller verifies the source-epoch signature and chain binding. This
/// layer checks canonical commitments, membership, view quorums and deadlines.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifiedVote {
    pub key: [u8; 32],
    pub road: u64,
    pub epoch: u64,
    /// Some for a commit vote, None for an application vote.
    pub view: Option<u64>,
    pub commitment: [u8; 32],
}

pub struct ParticipationRoad {
    pub height: u64,
    pub header_hash: [u8; 32],
    pub parent_app_hash: [u8; 32],
    /// Present only on the epoch's first road, in serving committee order.
    pub committee: Option<Vec<([u8; 32], u64)>>,
    pub votes: Vec<VerifiedVote>,
}

impl ParticipationRoad {
    /// Called once after production tracking, before user transactions.
    pub fn record(
        &self,
        state: &mut dyn NativeState,
        env: &Env,
        params: Participation,
    ) -> Result<(), HookError> {
        let mut st = DistributionStore::new(state);
        let epoch = env.epoch.ok_or("participation outside an epoch")?;
        let count = st.production_roads(epoch);
        if self.height != env.number
            || epoch != st.next_settlement_epoch()
            || count == 0
            || st.participation()? != Some(params)
        {
            return Err("inconsistent participation road".into());
        }
        let root = epoch_slot(epoch);
        if count == 1 {
            let members = self
                .committee
                .as_deref()
                .ok_or("missing participation committee")?;
            st.bind_voting_power(epoch, self.height, members)?;
        } else if self.committee.is_some() {
            return Err("unexpected participation committee".into());
        }
        let first = st.s.u64(root, 0);
        let seen = st.s.u64(root, 8);
        if first.checked_add(seen) != Some(self.height) || seen != count - 1 {
            return Err("out-of-order participation road".into());
        }
        st.s.set_u64(root, 8, count);

        // Even the last road of the previous epoch gets its exact app hash
        // here. Never include a road's own post-state hash in its writes.
        if epoch != 0 || seen != 0 {
            let previous = road_slot(self.height.checked_sub(1).ok_or("missing parent")?);
            if st.s.u64(previous, 8) != 1 {
                return Err("missing participation parent".into());
            }
            st.s.set_word(offset(previous, 2), self.parent_app_hash);
        }
        let current = road_slot(self.height);
        st.s.set_u256(current, U256::from_limbs([epoch, 1, 0, 0]));
        st.s.set_word(offset(current, 1), self.header_hash);

        let grace = params.evidence_grace;
        for vote in &self.votes {
            if vote.road < self.height && self.height - vote.road <= grace {
                st.observe(vote);
            }
        }
        // A genesis height may be non-zero. Grace fits in one epoch, so
        // only the current and immediately preceding sources can be open.
        if epoch != 0 || seen >= grace {
            let height = self
                .height
                .checked_sub(grace)
                .ok_or("invalid expiry height")?;
            let source = if height < first { epoch - 1 } else { epoch };
            st.finalize_votes(source, height)?;
        }
        Ok(())
    }
}

impl DistributionStore<'_> {
    pub(super) fn set_participation(&mut self, params: Participation) {
        let [p, c, a] = params.activity_weights;
        self.s.set_u256(
            slot(PARAMS),
            U256::from_limbs([
                params.evidence_grace,
                u64::from(p) | (u64::from(c) << 32),
                u64::from(a),
                0,
            ]),
        );
    }

    pub(crate) fn participation(&mut self) -> Result<Option<Participation>, String> {
        if !self.uses_participation() {
            return Ok(None);
        }
        let [evidence_grace, pair, execution, reserved] = *self.s.u256(slot(PARAMS)).as_limbs();
        if execution > u64::from(u32::MAX) || reserved != 0 {
            return Err("invalid participation parameters".into());
        }
        let params = Participation {
            evidence_grace,
            activity_weights: [pair as u32, (pair >> 32) as u32, execution as u32],
        };
        params.validate(self.settlement_offset().unwrap_or_default())?;
        Ok(Some(params))
    }

    fn bind_voting_power(
        &mut self,
        epoch: u64,
        height: u64,
        members: &[([u8; 32], u64)],
    ) -> Result<(), String> {
        let root = epoch_slot(epoch);
        if members.len() > MAX_BONDED_VALIDATORS as usize || !self.s.u256(root).is_zero() {
            return Err("invalid participation committee".into());
        }
        self.check_committee(epoch, &members.iter().map(|m| m.0).collect::<Vec<_>>())?;
        let mut total = 0u64;
        for (index, &(key, power)) in members.iter().enumerate() {
            if power == 0 {
                return Err("zero participation power".into());
            }
            total = total
                .checked_add(power)
                .ok_or("participation power overflow")?;
            self.s.set_word(offset(array_data(root), index as u64), key);
            self.s.set_u256(
                map_word(root, key.into()),
                U256::from_limbs([power, 0, 0, index as u64]),
            );
        }
        self.s
            .set_u256(root, U256::from_limbs([height, 0, 0, total]));
        Ok(())
    }

    fn observe(&mut self, vote: &VerifiedVote) {
        let road = road_slot(vote.road);
        let meta = self.s.u256(road);
        let [epoch, present, _, _] = *meta.as_limbs();
        let hash_slot = if vote.view.is_some() { 1 } else { 2 };
        if present != 1
            || epoch != vote.epoch
            || self.s.word(offset(road, hash_slot)) != vote.commitment
        {
            return;
        }
        let root = epoch_slot(epoch);
        let member = map_word(root, vote.key.into());
        let [power, _, _, index] = *self.s.u256(member).as_limbs();
        if index >= u64::from(MAX_BONDED_VALIDATORS)
            || power == 0
            || self.s.word(offset(array_data(root), index)) != vote.key
        {
            return;
        }
        let bit = U256::ONE << (128 + index);
        let entry = map_word(road, vote.key.into());
        let mut word = if meta & bit == U256::ZERO {
            self.s.set_u256(road, meta | bit);
            [0; 4]
        } else {
            *self.s.u256(entry).as_limbs()
        };
        if let Some(view) = vote.view {
            let n = (word[3] & VIEW_COUNT_MASK) as usize;
            if n == 3 || word[..n].contains(&view) {
                return;
            }
            word[n] = view;
            word[..=n].sort_unstable();
            word[3] += 1;
        } else {
            if word[3] & APP != 0 {
                return;
            }
            word[3] |= APP;
        }
        self.s.set_u256(entry, U256::from_limbs(word));
    }

    fn finalize_votes(&mut self, epoch: u64, height: u64) -> Result<(), String> {
        let root = epoch_slot(epoch);
        let road = road_slot(height);
        let [first, seen, finalized, total] = *self.s.u256(root).as_limbs();
        let [source, present, lo, hi] = *self.s.u256(road).as_limbs();
        if source != epoch
            || present != 1
            || total == 0
            || finalized >= seen
            || first.checked_add(finalized) != Some(height)
        {
            return Err("invalid participation deadline".into());
        }
        let mut mask = u128::from(lo) | (u128::from(hi) << 64);
        let mut voters = Vec::with_capacity(mask.count_ones() as usize);
        let mut powers = BTreeMap::<u64, u64>::new();
        while mask != 0 {
            let index = u64::from(mask.trailing_zeros());
            mask &= mask - 1;
            let key = self.s.word(offset(array_data(root), index));
            let member = map_word(root, key.into());
            let counts = *self.s.u256(member).as_limbs();
            let entry = map_word(road, key.into());
            let word = *self.s.u256(entry).as_limbs();
            if counts[0] == 0 || counts[3] != index || !(1..8).contains(&word[3]) {
                return Err("invalid stored voter".into());
            }
            let views = &word[..(word[3] & VIEW_COUNT_MASK) as usize];
            if views.windows(2).any(|pair| pair[0] >= pair[1]) {
                return Err("invalid stored commit views".into());
            }
            for &view in views {
                let power = powers.entry(view).or_default();
                *power = power.checked_add(counts[0]).ok_or("view power overflow")?;
            }
            voters.push((member, counts, word));
            self.s.set_u256(entry, U256::ZERO);
        }

        // Exact CommitQC threshold of the source committee. Each validator
        // earns at most one credit across all views that reached quorum.
        let quorum = total - (total - 1) / 3;
        for (member, mut counts, word) in voters {
            let views = &word[..(word[3] & VIEW_COUNT_MASK) as usize];
            let commit = views.iter().any(|v| powers[v] >= quorum);
            let app = word[3] & APP != 0;
            if counts[1] > finalized || counts[2] > finalized {
                return Err("participation exceeds finalized opportunities".into());
            }
            if commit || app {
                counts[1] += u64::from(commit);
                counts[2] += u64::from(app);
                self.s.set_u256(member, U256::from_limbs(counts));
            }
        }
        self.s.set_u64(root, 16, finalized + 1);
        for i in 0..3 {
            self.s.set_u256(offset(road, i), U256::ZERO);
        }
        Ok(())
    }

    /// Finalized (consensus, execution) credits for an open or pending epoch.
    pub fn attestations(&mut self, epoch: u64, key: B256) -> Option<(u64, u64)> {
        let member = map_word(epoch_slot(epoch), key);
        let [power, commits, apps, _] = *self.s.u256(member).as_limbs();
        (power != 0).then_some((commits, apps))
    }

    pub(super) fn participation_share(
        &mut self,
        epoch: u64,
        key: B256,
        pool: U256,
        stake: U256,
        total: U256,
        params: Participation,
    ) -> Result<U256, String> {
        let root = epoch_slot(epoch);
        let roads = self.production_roads(epoch);
        if roads == 0 || self.s.u64(root, 8) != roads || self.s.u64(root, 16) != roads {
            return Err("incomplete participation evidence".into());
        }
        let (produced, windows) = self.production(epoch, key).ok_or("missing producer")?;
        let (consensus, execution) = self.attestations(epoch, key).ok_or("missing voter")?;
        allocation::weighted_share(
            pool,
            stake,
            total,
            params.activity_weights,
            [produced, consensus, execution],
            [windows, roads, roads],
        )
    }

    pub(super) fn clear_voter(&mut self, epoch: u64, key: B256) {
        let root = epoch_slot(epoch);
        let member = map_word(root, key);
        let index = self.s.u64(member, 24);
        self.s.set_u256(offset(array_data(root), index), U256::ZERO);
        self.s.set_u256(member, U256::ZERO);
    }

    pub(super) fn clear_participation(&mut self, epoch: u64) {
        self.s.set_u256(epoch_slot(epoch), U256::ZERO);
    }
}
