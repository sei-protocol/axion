//! Applies consensus steps and advances the durable CommitQC frontier.
//! Under the state lock, it queues writes before sends and prunes only after sync.
use super::state::State;
use super::votes::vote_header;
use super::{lane_of, other, ConsensusKind, Node, KEEP_QCS};
use crate::consensus::{Consensus, Out, Step};
use crate::persisted::Inner;
use crate::persister::Point;
use crate::stats::{ProposalStage, Stats};
use axion_p2p::autobahn::{
    Block, CommitQc, Consensus as Msg, ConsensusMsg, Hash, LaneQc, RoadBlockHeader,
};
use axion_p2p::hot;
use axion_p2p::verify::{block_header_hash, lane_range, last_lane_qc};
use prost::Message;
use std::io::Result;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::Arc;
use std::time::Instant;

/// Refused consensus messages kept to retry in the next epoch.
const KEEP_REFUSED: usize = 256;

/// The most roads committed ahead of the CommitQC log's sync before one is
/// synced in place.
const MAX_UNSYNCED_ROADS: u64 = 64;

/// What a CommitQC prunes from a lane: its member, the first block kept
/// and that block's parent.
pub(super) type Prune = ([u8; 32], u64, Option<Hash>);

pub(super) fn road_of(qc: &CommitQc) -> Option<u64> {
    qc.vote.as_ref()?.header.as_ref()?.index
}

/// Keeps a peer's message until consensus is no longer held, in place of
/// any message of the same kind it sent before.
fn keep_waiting(st: &mut State, from: [u8; 32], m: ConsensusMsg) {
    st.waiting
        .retain(|(f, w)| *f != from || ConsensusKind::of(w) != ConsensusKind::of(&m));
    st.waiting.push_back((from, m));
}

/// Hands a peer's consensus message to `c`.
fn consensus_step(c: &mut Consensus, m: ConsensusMsg) -> Option<axion_p2p::verify::Result<Step>> {
    Some(match m.t? {
        Msg::Proposal(p) => c.on_proposal(p),
        Msg::PrepareVote(v) => c.on_prepare_vote(v),
        Msg::CommitVote(v) => c.on_commit_vote(v),
        Msg::TimeoutVote(v) => c.on_timeout_vote(v),
        Msg::TimeoutQc(q) => c.on_timeout_qc(q),
    })
}

fn voted_header(step: &Step) -> Option<&RoadBlockHeader> {
    step.send.iter().find_map(|o| match o {
        Out::Prepare(v) => v.msg.as_ref()?.header.as_ref(),
        _ => None,
    })
}

impl Node {
    /// Queues what `step` changed to persist, then its messages to send once
    /// it is durable. A CommitQC is synced before the record for the road
    /// after it, which a restart keeps only once that CommitQC is on disk.
    pub(super) fn apply_consensus_step(&self, st: &mut State, step: Step) -> Result<()> {
        let epoch = st.epoch.index;
        let elapsed = st.view_started.elapsed();
        if let Some(qc) = step.committed {
            if road_of(&qc) == Some(st.view_recorded.index) {
                let view_num = qc.vote.as_ref().and_then(|v| v.view_number);
                if let Some(&started) = view_num.and_then(|n| st.view_starts.get(&n)) {
                    self.stats.proposal_latency[ProposalStage::CommitQc as usize]
                        .observe(started.elapsed());
                }
            }
            self.committed(st, qc)?;
        }
        // Entering an epoch stores its own record; the old epoch's is stale.
        let entered = st.epoch.index != epoch;
        if let Some(inner) = step.persist.filter(|_| !entered) {
            self.persister.store(inner)?;
        }
        for o in step.send {
            let t = match o {
                Out::Prepare(v) => {
                    Stats::bump(&self.stats.prepare_votes);
                    self.stats.proposal_latency[ProposalStage::PrepareVote as usize]
                        .observe(elapsed);
                    Msg::PrepareVote(v)
                }
                Out::Commit(v) => {
                    Stats::bump(&self.stats.commit_votes);
                    self.stats.proposal_latency[ProposalStage::PrepareQc as usize].observe(elapsed);
                    Msg::CommitVote(v)
                }
                Out::Timeout(v) => {
                    Stats::bump(&self.stats.timeout_votes);
                    Msg::TimeoutVote(v)
                }
                Out::TimeoutQc(q) => Msg::TimeoutQc(q),
            };
            self.persister.send(ConsensusMsg { t: Some(t) })?;
        }
        let view = st.consensus.view();
        if view != st.view_recorded {
            let now = Instant::now();
            if view.index != st.view_recorded.index {
                st.view_starts.clear();
            }
            st.view_recorded = view;
            st.view_started = now;
            st.view_starts.entry(view.number).or_insert(now);
        }
        self.bump(st);
        if entered {
            for (from, m) in std::mem::take(&mut st.refused) {
                if st.held.is_some() {
                    keep_waiting(st, from, m);
                } else if let Some(Ok(step)) = consensus_step(&mut st.consensus, m) {
                    self.apply_consensus_step(st, step)?;
                }
            }
        }
        Ok(())
    }

    /// Records a finalised road and drops the lane blocks and votes it passed.
    pub(super) fn committed(&self, st: &mut State, qc: CommitQc) -> Result<()> {
        let index = road_of(&qc).ok_or_else(|| other("CommitQC without a road"))?;
        if st.held.is_none() {
            let now = Instant::now();
            st.held = Some(st.pace.reserve(now)).filter(|&at| at > now);
        }
        let (missed, synced) = self.append_commit(st, index, &qc)?;
        self.queue_and_prune_committed_road(st, index, &qc, missed)?;
        self.synced(st, synced)?;
        let now = Instant::now();
        let view_num = qc
            .vote
            .as_ref()
            .and_then(|v| v.view_number)
            .unwrap_or_default();
        if let Some(prev) = st.last_commit.replace(now) {
            self.stats.commit_interval[usize::from(view_num > 0)]
                .observe(now.saturating_duration_since(prev));
        }
        let leader = st.epoch.committee.leader(index, view_num);
        *st.leader_commits.entry(leader).or_default() += 1;
        if st.qcs.len() == KEEP_QCS {
            st.qcs.pop_front();
        }
        st.qcs.push_back(qc);
        self.kept_qcs.send_replace(index + 1);
        Stats::bump(&self.stats.roads);
        self.stats.road.store(index, Relaxed);
        let qcs = st.app.finalise(index + 1);
        self.keep_app_qcs(st, qcs);
        self.retire_lanes(st)?;
        if index + 1 == st.epoch.next_road {
            let road = index + 1;
            let next = self
                .epochs
                .epoch(road)
                .ok_or_else(|| other(format!("no committee for road {road}")))?;
            self.enter(st, next, st.qcs.back().cloned())?;
            self.persister.store(Inner {
                index: Some(road),
                ..Inner::default()
            })?;
        }
        Ok(())
    }

    /// Return the first missed road and the exclusive upper bound on durable commits.
    fn append_commit(&self, st: &mut State, index: u64, qc: &CommitQc) -> Result<(u64, u64)> {
        // Roads the committee finalised while this member caught up.
        let missed = st.commits.next().filter(|n| *n < index).unwrap_or(index);
        self.persister.at(Point::CommitAppend)?;
        let record = qc.encode_to_vec();
        if st.commits.next().is_some_and(|n| n != index) {
            st.commits.replace(index, &record)?;
            return Ok((missed, index + 1));
        }
        st.commits.append(index, &record)?;
        let synced = if index >= st.synced.saturating_add(MAX_UNSYNCED_ROADS) {
            st.commits.sync()?;
            index + 1
        } else {
            self.persister
                .sync_commits(index + 1, st.commits.syncer())?;
            st.synced
        };
        st.commits.prune(index.saturating_sub(KEEP_QCS as u64))?;
        Ok((missed, synced))
    }

    /// Forget votes now, but leave the disk prunes queued until the CommitQC is durable.
    /// Return blocks needed for catch-up to charge after accounting for the new road.
    pub(super) fn prune_finalised_lanes(
        &self,
        st: &mut State,
        index: u64,
        qc: &CommitQc,
        keep_pruned: bool,
    ) -> Result<Vec<(Hash, Block)>> {
        let header = qc.vote.as_ref().and_then(|v| v.header.as_ref());
        let mut dropped = Vec::new();
        let mut prunes = Vec::with_capacity(st.epoch.committee.members().len());
        for m in st.epoch.committee.members() {
            let (_, next, last) = lane_range(header, (m.key, m.joined)).map_err(other)?;
            let parent = (last != Hash::default()).then_some(last);
            if keep_pruned {
                st.lanes
                    .prune_keeping(&m.key, next, parent, |h, b| dropped.push((h, b)));
            } else {
                st.lanes.prune(&m.key, next, parent);
            }
            if m.key == self.key {
                while let Some(&(_, made, _)) = st.produced.front().filter(|(n, _, _)| *n < next) {
                    st.produced.pop_front();
                    self.lock_mempool().finalise(index);
                    let elapsed = made.elapsed();
                    Stats::bump(&self.stats.lane_blocks_final);
                    Stats::add(&self.stats.lane_final_nanos, elapsed);
                    self.stats.lane_final.observe(elapsed);
                }
            }
            prunes.push((m.key, next, st.lanes.parent_of_first(&m.key)));
            st.tally.prune(m.key, next);
            st.lane_votes.retain(|v| {
                let h = vote_header(v);
                h.and_then(lane_of) != Some(m.key)
                    || h.and_then(|h| h.block_number).is_some_and(|n| n >= next)
            });
            st.overdue.retain(|(lane, n)| *lane != m.key || *n >= next);
            st.sent_qcs.retain(|(lane, n)| *lane != m.key || *n >= next);
        }
        st.unpruned.push_back((index, prunes));
        Ok(dropped)
    }

    /// Serves the roads, and drops the lane blocks, of the CommitQCs before
    /// road `next`, now on disk. A restart resumes after the newest CommitQC
    /// on disk, so it needs the blocks the newer ones passed.
    fn synced(&self, st: &mut State, next: u64) -> Result<()> {
        st.synced = st.synced.max(next);
        let mut newest = None;
        while st
            .unpruned
            .front()
            .is_some_and(|(road, _)| *road < st.synced)
        {
            newest = st.unpruned.pop_front();
        }
        for (key, first, parent) in newest.map(|(_, p)| p).unwrap_or_default() {
            self.lock_blocks().prune(&key, first, parent)?;
        }
        self.serve_known(st);
        Ok(())
    }

    /// Serves each road once its CommitQC is on disk, and fails once the
    /// persister does.
    pub(super) async fn serve_synced(self: Arc<Self>) -> Result<()> {
        let mut synced = self.persister.synced();
        loop {
            synced.changed().await.map_err(|_| self.persister.error())?;
            let next = *synced.borrow_and_update();
            self.synced(&mut self.lock(), next)?;
        }
    }
}

impl Drop for Node {
    /// Serves the roads whose CommitQCs the persister syncs as it stops.
    fn drop(&mut self) {
        self.persister.close();
        let next = *self.persister.synced().borrow();
        if let Err(e) = self.synced(&mut self.lock(), next) {
            eprintln!("error: synced roads are not served: {e}");
        }
    }
}

impl Node {
    /// Lets consensus take up its road and hands it what came meanwhile.
    pub(super) fn release(&self, st: &mut State) -> Result<()> {
        st.held = None;
        let now = Instant::now();
        st.view_recorded = st.consensus.view();
        st.view_started = now;
        st.view_starts.clear();
        st.view_starts.insert(st.view_recorded.number, now);
        for (from, m) in std::mem::take(&mut st.waiting) {
            self.dispatch_or_hold(st, from, m)?;
        }
        self.bump(st);
        Ok(())
    }

    /// Hands a peer's message to consensus, or keeps it while consensus is held.
    pub(super) fn dispatch_or_hold(
        &self,
        st: &mut State,
        from: [u8; 32],
        msg: ConsensusMsg,
    ) -> Result<()> {
        if st.held.is_some() {
            keep_waiting(st, from, msg);
            return Ok(());
        }
        match consensus_step(&mut st.consensus, msg.clone()) {
            Some(Ok(step)) => {
                if let (Some(Msg::Proposal(p)), Some(header)) = (&msg.t, voted_header(&step)) {
                    for m in st.epoch.committee.members() {
                        let Ok((first, next, hash)) = lane_range(Some(header), (m.key, m.joined))
                        else {
                            continue;
                        };
                        if first < next {
                            if let Some(h) = last_lane_qc(p, m).and_then(LaneQc::header) {
                                st.tally.hear(m.key, h, hash);
                            }
                        }
                    }
                    // The same flag enables TipVotes checks in full lane-range
                    // verification. TimeoutQC reproposals skip those checks.
                    if hot::enabled() {
                        for h in &p.tip_headers {
                            if let (Some(lane), Ok(hash)) = (lane_of(h), block_header_hash(h)) {
                                st.tally.hear(lane, h, hash);
                            }
                        }
                    }
                }
                self.apply_consensus_step(st, step)?
            }
            Some(Err(_)) => {
                // Verification errors can be retried on epoch entry.
                if st.refused.len() == KEEP_REFUSED {
                    st.refused.pop_front();
                }
                st.refused.push_back((from, msg));
            }
            None => {}
        }
        Ok(())
    }
}
