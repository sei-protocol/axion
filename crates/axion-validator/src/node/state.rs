//! Holds mutable consensus state, its timed lock guard, and change notifications.
//! Code that needs both state and lane blocks or the mempool takes state first.
use super::commits::Prune;
use super::serving::Unserved;
use super::tally::Tally;
use super::tick::Pace;
use super::{Heard, Node};
use crate::app::AppVotes;
use crate::blocks::Blocks;
use crate::consensus::Consensus;
use crate::lanes::Lanes;
use crate::mempool::Mempool;
use crate::served::Served;
use crate::stats::LockTimes;
use crate::tips::Tips;
use axion_p2p::autobahn::{Block, CommitQc, ConsensusMsg, Hash, LaneQc, SignedAppVote};
use axion_p2p::giga::LaneVote;
use axion_p2p::verify::{Committee, Epoch, View};
use axion_wal::Log;
use prost::Message;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, MutexGuard, PoisonError};
use std::time::Instant;
use tokio::sync::oneshot;

/// The consensus state, locked, timing how long it is held when its
/// acquisition was sampled.
pub(super) struct Locked<'a> {
    state: MutexGuard<'a, State>,
    since: Option<Instant>,
    times: &'a LockTimes,
}

impl std::ops::Deref for Locked<'_> {
    type Target = State;

    fn deref(&self) -> &State {
        &self.state
    }
}

impl std::ops::DerefMut for Locked<'_> {
    fn deref_mut(&mut self) -> &mut State {
        &mut self.state
    }
}

impl Drop for Locked<'_> {
    fn drop(&mut self) {
        if let Some(since) = self.since {
            self.times.held(since.elapsed());
        }
    }
}

pub(super) struct State {
    /// The epoch of the road being decided.
    pub(super) epoch: Epoch,
    pub(super) consensus: Consensus,
    /// None selects the default policy for the road being proposed.
    pub(super) max_road_bytes: Option<u64>,
    #[cfg(all(feature = "pq", feature = "sedna"))]
    pub(super) sedna_height: Option<u64>,
    pub(super) commits: Log,
    /// The road before which every CommitQC is on disk.
    pub(super) synced: u64,
    /// What each CommitQC not yet on disk prunes, by road, applied once it is.
    pub(super) unpruned: VecDeque<(u64, Vec<Prune>)>,
    /// The latest CommitQCs, oldest first.
    pub(super) qcs: VecDeque<CommitQc>,
    pub(super) lanes: Lanes,
    pub(super) tally: Tally,
    pub(super) app: AppVotes,
    /// The last road finalised when the member opened.
    pub(super) opened: u64,
    /// Finalised roads not yet handed to `served`, oldest first.
    pub(super) unserved: VecDeque<Unserved>,
    /// The encoded size of the lane blocks `unserved` holds.
    pub(super) unserved_bytes: usize,
    /// The lane blocks waiting in `unserved` encode to at most this many bytes.
    pub(super) max_unserved_bytes: usize,
    /// Recently pruned lane blocks kept by header hash while an earlier road
    /// in `unserved` still lacks its FullCommitQC. Shares `max_unserved_bytes`
    /// with `unserved_bytes`.
    pub(super) pruned_blocks: HashMap<Hash, Block>,
    pub(super) pruned_order: VecDeque<Hash>,
    pub(super) pruned_bytes: usize,
    /// Roads whose FullCommitQC is currently being fetched by a peer task.
    pub(super) fill_qcs: HashSet<u64>,
    /// `(road, offset)` lane blocks currently being fetched by a peer task.
    pub(super) fill_blocks: HashSet<(u64, usize)>,
    /// This member's votes for the lane blocks it holds, and the LaneQCs of
    /// its own lane that it sends every member.
    pub(super) lane_votes: Vec<LaneVote>,
    /// When this member signed each vote it sent to the lane's owner alone,
    /// by lane and block number, oldest first.
    pub(super) unsettled: VecDeque<(Instant, LaneVote)>,
    /// The blocks, by lane and number, whose vote went to every member
    /// because no LaneQC came within a view timeout.
    pub(super) overdue: HashSet<([u8; 32], u64)>,
    /// The lane and block number of each LaneQC sent to every member.
    pub(super) sent_qcs: HashSet<([u8; 32], u64)>,
    /// This member's votes for the roads without an AppQC, to serve peers
    /// that connect.
    pub(super) app_votes: VecDeque<SignedAppVote>,
    /// Own lane blocks not yet finalised, by number, with when each was made
    /// and whether its LaneQC wait has already been recorded.
    pub(super) produced: VecDeque<(u64, Instant, bool)>,
    /// When the last CommitQC was applied, for commit-to-commit interval.
    pub(super) last_commit: Option<Instant>,
    /// When consensus entered `view_recorded`, for proposal stage latency.
    pub(super) view_started: Instant,
    /// The view `view_started` belongs to.
    pub(super) view_recorded: View,
    /// Start times of views entered for `view_recorded.index`, so a late
    /// CommitQC for an earlier view of the same road is timed from its own start.
    pub(super) view_starts: HashMap<u64, Instant>,
    /// Roads committed, by the view's leader.
    pub(super) leader_commits: HashMap<[u8; 32], u64>,
    /// Views timed out locally, by the view's leader.
    pub(super) leader_timeouts: HashMap<[u8; 32], u64>,
    /// The last road with an AppQC when the lanes held were last set.
    pub(super) anchor: u64,
    /// The first road after the epoch of `anchor`.
    pub(super) anchor_next: u64,
    /// The own lane block written but not yet synced, which is not served.
    pub(super) unsynced: Option<u64>,
    /// Per peer lane, ends when the last block written to it is synced. A sync
    /// waits for the one before it, so a failed sync fails the next.
    pub(super) syncing: HashMap<[u8; 32], oneshot::Receiver<()>>,
    /// Peers' messages this epoch's consensus refused, oldest first. Some
    /// may be for the next epoch, which peers can reach first.
    pub(super) refused: VecDeque<([u8; 32], ConsensusMsg)>,
    /// By peer, the consensus messages heard and connections open.
    pub(super) heard: HashMap<[u8; 32], Heard>,
    pub(super) pace: Pace,
    /// When consensus may take up the road it moved to, if not yet.
    pub(super) held: Option<Instant>,
    /// Peers' messages that came while consensus was held, oldest first.
    pub(super) waiting: VecDeque<([u8; 32], ConsensusMsg)>,
    /// Peers' lane votes for the next epoch, oldest first.
    pub(super) early_votes: VecDeque<LaneVote>,
    /// By lane, the LaneQC of the next epoch for the highest block a peer
    /// sent one for. Not verified until this member enters that epoch.
    pub(super) early_qcs: HashMap<[u8; 32], LaneQc>,
    /// The tip votes of a post-quantum committee.
    pub(super) tips: Tips,
}

impl State {
    pub(super) fn keep_pruned(&mut self, hash: Hash, block: Block) {
        let size = block.encoded_len();
        if self.unserved_bytes.saturating_add(size) > self.max_unserved_bytes
            || self.pruned_blocks.contains_key(&hash)
        {
            return;
        }
        while self
            .unserved_bytes
            .saturating_add(self.pruned_bytes)
            .saturating_add(size)
            > self.max_unserved_bytes
        {
            let Some(oldest) = self.pruned_order.pop_front() else {
                return;
            };
            if let Some(old) = self.pruned_blocks.remove(&oldest) {
                self.pruned_bytes -= old.encoded_len();
            }
        }
        self.pruned_bytes += size;
        self.pruned_order.push_back(hash);
        self.pruned_blocks.insert(hash, block);
        if self.pruned_order.len() > self.pruned_blocks.len().saturating_mul(2) + 64 {
            self.pruned_order
                .retain(|h| self.pruned_blocks.contains_key(h));
        }
    }

    pub(super) fn trim_pruned(&mut self) {
        while self.unserved_bytes.saturating_add(self.pruned_bytes) > self.max_unserved_bytes {
            let Some(oldest) = self.pruned_order.pop_front() else {
                break;
            };
            if let Some(old) = self.pruned_blocks.remove(&oldest) {
                self.pruned_bytes -= old.encoded_len();
            }
        }
        if self.pruned_blocks.is_empty() {
            self.pruned_order.clear();
        }
    }

    pub(super) fn take_pruned(&mut self, hash: &Hash) -> Option<Block> {
        let block = self.pruned_blocks.remove(hash)?;
        self.pruned_bytes -= block.encoded_len();
        if self.pruned_blocks.is_empty() {
            self.pruned_order.clear();
        }
        Some(block)
    }

    pub(super) fn clear_pruned(&mut self) {
        self.pruned_blocks.clear();
        self.pruned_order.clear();
        self.pruned_bytes = 0;
    }
}

impl Node {
    pub(super) fn lock(&self) -> Locked<'_> {
        let times = &self.stats.state_lock;
        let asked = times.sample().then(Instant::now);
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let since = asked.map(|asked| {
            let now = Instant::now();
            times.waited(now - asked);
            now
        });
        Locked {
            state,
            since,
            times,
        }
    }

    pub(super) fn lock_served(&self) -> MutexGuard<'_, Served> {
        self.served.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(super) fn lock_mempool(&self) -> MutexGuard<'_, Mempool> {
        self.mempool.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(super) fn lock_blocks(&self) -> MutexGuard<'_, Blocks> {
        self.blocks.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The committee of the road being decided.
    pub(super) fn committee(&self) -> Arc<Committee> {
        self.committee
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Wakes what waits on the state, and what waits on this member's lane
    /// only once it moved.
    pub(super) fn bump(&self, st: &State) {
        self.changed.send_modify(|n| *n += 1);
        let own = (st.lanes.next(&self.key), st.unsynced);
        self.own_lane
            .send_if_modified(|was| std::mem::replace(was, own) != own);
        self.publish_unserved_front(st);
        let view = Some(st.consensus.view());
        self.view
            .send_if_modified(|was| std::mem::replace(was, view) != view);
    }
}
