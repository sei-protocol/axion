//! Enters epochs and hands over the held lanes under the state lock.
//! Keeps lanes still needed by committed roads; callers persist the new consensus record.
use super::state::State;
use super::votes::vote_header;
use super::{lane_id, other, Node};
use crate::consensus::{Consensus, Step};
use axion_p2p::autobahn::CommitQc;
use axion_p2p::follow::Epochs;
use axion_p2p::verify::Epoch;
use std::io::Result;
use std::sync::{Arc, PoisonError};

/// Logs that the node is in `epoch`, at startup or on entering it.
pub(super) fn log_entered(epoch: &Epoch) {
    tracing::info!(
        target: "axion_validator::node",
        epoch = epoch.index,
        first_road = epoch.first_road,
        members = epoch.committee.members().len(),
        "entered the epoch"
    );
}

/// The lanes held in `epoch`: its committee's, and those of `previous`, whose
/// last roads may still need their blocks, as sei-tendermint keeps the lanes
/// of both epochs its anchor retains.
pub(super) fn held_lanes(previous: Option<&Epoch>, epoch: &Epoch) -> Vec<([u8; 32], u64)> {
    let mut lanes: Vec<_> = epoch
        .committee
        .members()
        .iter()
        .map(|m| (m.key, m.joined))
        .collect();
    for m in previous.map_or(&[][..], |e| e.committee.members()) {
        if epoch.committee.member(&m.key).is_none() {
            lanes.push((m.key, m.joined));
        }
    }
    lanes
}

/// The lanes [`held_lanes`] gives and, as sei-tendermint keeps the two
/// epochs of its anchor, those of the epoch of `anchor`, the last road with
/// an AppQC, and of the epoch after that one.
pub(super) fn restored_lanes<E: Epochs + ?Sized>(
    epochs: &E,
    anchor: u64,
    previous: Option<&Epoch>,
    epoch: &Epoch,
) -> Vec<([u8; 32], u64)> {
    let first = epochs.epoch(anchor);
    let next = first.as_ref().and_then(|e| epochs.epoch(e.next_road));
    let mut lanes = held_lanes(previous, epoch);
    for m in [first, next]
        .iter()
        .flatten()
        .flat_map(|e| e.committee.members())
    {
        if !lanes.contains(&(m.key, m.joined)) {
            lanes.push((m.key, m.joined));
        }
    }
    lanes
}

/// The first lane `lanes` names for each validator, the one a member holds.
pub(super) fn per_validator(lanes: &[([u8; 32], u64)]) -> Vec<([u8; 32], u64)> {
    let mut first: Vec<([u8; 32], u64)> = Vec::with_capacity(lanes.len());
    for &(key, joined) in lanes {
        if first.iter().all(|(k, _)| *k != key) {
            first.push((key, joined));
        }
    }
    first
}

impl Node {
    /// Moves consensus to `epoch`, resuming after `committed`. The caller
    /// persists the record of the road it then decides.
    pub(super) fn enter(
        &self,
        st: &mut State,
        epoch: Epoch,
        committed: Option<CommitQc>,
    ) -> Result<()> {
        if epoch.index != st.epoch.index {
            self.hand_over_lanes(st, &epoch)?;
        }
        st.consensus = Consensus::new(
            self.seed,
            epoch.clone(),
            self.genesis.clone(),
            self.view_timeout,
            committed,
            None,
        )
        .map_err(other)?;
        let ahead = st.app.enter(epoch.clone());
        let qcs = st.app.finalise(st.consensus.index());
        self.keep_app_qcs(st, qcs);
        for v in ahead {
            let qc = st.app.push(&v).ok().flatten();
            self.keep_app_qcs(st, qc);
        }
        let revote = epoch.index != st.epoch.index;
        *self
            .committee
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Arc::new(epoch.committee.clone());
        log_entered(&epoch);
        st.heard.retain(|k, h| {
            h.connections > 0
                || h.inbound_serving.strong_count() > 0
                || epoch.committee.member(k).is_some()
        });
        st.tally.limits = epoch.committee.lane_limits();
        st.lanes.set_buffer(st.tally.limits.buffer());
        st.epoch = epoch;
        if revote {
            self.revote(st);
        }
        Ok(())
    }

    /// Holds the lanes of `epoch`, of the epoch it follows and of the anchor's
    /// two epochs, dropping the rest with their blocks and votes. A new lane
    /// starts empty at block 0. Leaving the committee queues this member's
    /// unfinalised transactions again.
    pub(super) fn hand_over_lanes(&self, st: &mut State, epoch: &Epoch) -> Result<()> {
        let lanes = restored_lanes(&*self.epochs, st.anchor, Some(&st.epoch), epoch);
        self.hold_lanes(st, &lanes)?;
        let own = |e: &Epoch| e.committee.member(&self.key).map(|m| m.joined);
        if own(&st.epoch).is_some_and(|j| own(epoch) != Some(j)) {
            st.produced.clear();
            self.lock_mempool().unseal();
        }
        Ok(())
    }

    /// Drops the lanes of an epoch the anchor has left, once an AppQC moves
    /// it into a later epoch.
    pub(super) fn retire_lanes(&self, st: &mut State) -> Result<()> {
        let anchor = self.lock_served().last_app_qc_road();
        let Some(anchor) = anchor.filter(|r| *r >= st.anchor_next) else {
            return Ok(());
        };
        st.anchor = anchor;
        st.anchor_next = self.epochs.epoch(anchor).map_or(u64::MAX, |e| e.next_road);
        let lanes = restored_lanes(&*self.epochs, anchor, None, &st.epoch);
        self.hold_lanes(st, &lanes)
    }

    /// Holds the first lane `retained` names for each validator, dropping the
    /// blocks, votes and tallies of every other lane, and of a lane held
    /// before under an earlier joining. The logs of all of `retained` stay
    /// on disk.
    pub(super) fn hold_lanes(&self, st: &mut State, retained: &[([u8; 32], u64)]) -> Result<()> {
        let lanes = per_validator(retained);
        let ids: Vec<_> = lanes
            .iter()
            .map(|(key, joined)| lane_id(key, *joined))
            .collect();
        let new = st.lanes.set(ids.iter().cloned()).map_err(other)?;
        self.lock_blocks().set(retained)?;
        let kept: Vec<_> = lanes
            .iter()
            .map(|(key, _)| *key)
            .filter(|key| !new.contains(key))
            .collect();
        st.tally.retain(&kept);
        st.syncing.retain(|key, _| kept.contains(key));
        st.lane_votes.retain(|v| {
            vote_header(v)
                .and_then(|h| h.lane_id.as_ref())
                .is_some_and(|id| ids.contains(id))
        });
        Ok(())
    }

    /// Enters a later epoch and applies a CommitQC already verified for it.
    pub(super) fn leap(&self, st: &mut State, epoch: Epoch, qc: CommitQc) -> Result<Option<Step>> {
        self.enter(st, epoch, None)?;
        Ok(st.consensus.on_commit_qc(qc).ok())
    }
}
