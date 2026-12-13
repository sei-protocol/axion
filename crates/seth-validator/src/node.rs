//! A committee member at work: drives [`Consensus`], its lane and the lane
//! votes over the committee RPCs, and persists what it signs before sending it.
//! Executing finalised roads is the caller's; it hands each app hash to
//! [`Node::app_vote`] once the road is durable. The member moves from one
//! epoch to the next as consensus finalises the last road of each.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::future::Future;
use std::io::{Error, ErrorKind, Result};
use std::path::PathBuf;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, Weak};
use std::time::{Duration, Instant, SystemTime};

use alloy_primitives::U256;
use prost::Message;
use seth_p2p::autobahn::{
    self, AppProposal, AppQc, Block, BlockHeader, CommitQc, Consensus as Msg, ConsensusMsg,
    FullCommitQc, Hash, LaneBlockPos, LaneId, LaneQc, PublicKey, RoadBlockHeader, Signature,
    SignedAppVote, SignedBlock, SignedTipVote, Timestamp,
};
use seth_p2p::follow::Epochs;
use seth_p2p::giga::{self, AppVote, LaneProposal, LaneVote};
use seth_p2p::mux::Mux;
use seth_p2p::serve::{self, Routed, Votes};
use seth_p2p::verify::{
    app_vote_signer, block_header_hash, lane_range, lane_vote_signer, last_lane_qc,
    tip_vote_signer, verify_app_qc, verify_block, verify_commit_qc, verify_full_commit_qc,
    verify_lane_qc, verify_lane_vote, Committee, Epoch, LaneLimits, View,
};
use seth_p2p::{ed25519, hot, serve::Validator};
use seth_wal::{Log, Syncer};
use tokio::sync::{broadcast, oneshot, watch, Semaphore};

use crate::app::{self, AppVotes};
use crate::blocks::{hex, Blocks, Stored};
use crate::consensus::{Consensus, Out, Step};
use crate::lanes::{Lanes, Pushed};
use crate::mempool::{Limits, Mempool, Refused, Tx};
use crate::persisted::{Inner, Persisted};
use crate::persister::{Persister, Point};
use crate::served::{self, Found, Served};
use crate::stats::{LockTimes, Signed, Stats};
use crate::tips::Tips;

const SEGMENT_SIZE: u64 = 64 << 20;
/// CommitQCs kept to serve peers catching up.
const KEEP_QCS: usize = 256;
/// As in sei-tendermint's data state: the most finalised roads without an
/// AppQC, and lane blocks in them, a member holds before it stops producing
/// lane blocks and proposing. It always takes two roads.
const MAX_ROAD_BLOCKS: u64 = 100;
/// The most finalised roads that wait for `served` behind one with an
/// unknown header or a missing lane block, before that one is given up.
const MAX_UNSERVED: usize = 1024;
/// How long a member waits for a peer to give it a road it could not serve.
const ASK_PEER: Duration = Duration::from_secs(2);
/// How long a member waits before asking a peer for that road again.
const ASK_RETRY: Duration = Duration::from_secs(1);
/// Refused consensus messages kept to retry in the next epoch.
const KEEP_REFUSED: usize = 256;
/// The roads a member may take part in back to back before
/// `road_interval` paces it.
const PACE_BURST: u32 = 5;
/// Peers' lane votes for the next epoch kept until this member enters it.
const KEEP_EARLY_VOTES: usize = 4096;
/// How often at most a timed out view is logged.
const TIMEOUT_LOG_EVERY: Duration = Duration::from_secs(30);
/// The most roads committed ahead of the CommitQC log's sync before one is
/// synced in place.
const MAX_UNSYNCED_ROADS: u64 = 64;
/// The most served roads decoded concurrently for peer requests.
const MAX_SERVED_READS: usize = 8;
static SERVED_READS: ServedReads = ServedReads::new();

/// What a CommitQC prunes from a lane: its member, the first block kept
/// and that block's parent.
type Prune = ([u8; 32], u64, Option<Hash>);

pub struct Config {
    pub seed: [u8; 32],
    /// Where the consensus record, CommitQCs and lane blocks are kept.
    pub dir: PathBuf,
    /// The committee of each road.
    pub epochs: Arc<dyn Epochs + Send + Sync>,
    /// The road to decide first when none is committed yet.
    pub start: u64,
    /// The timestamp the first road may carry.
    pub genesis: Timestamp,
    pub view_timeout: Duration,
    /// Whether this member sends a lane vote to the lane's owner alone, and
    /// sends every member the LaneQCs of its own lane (specs 02 §2.9).
    pub lane_votes_to_owner: bool,
    /// The least time between two roads this member takes part in, after a
    /// burst of [`PACE_BURST`]. Zero sets no limit.
    pub road_interval: Duration,
    pub limits: Limits,
    /// The most transactions the mempool holds.
    pub mempool: usize,
    /// How often the member tries to propose and to produce a lane block.
    pub tick: Duration,
    /// The most bytes the finalised roads kept in memory to serve nodes
    /// outside the committee may encode to.
    pub served_bytes: usize,
    /// The most finalised roads kept on disk to serve nodes outside the
    /// committee.
    pub served_disk_roads: u64,
    /// The most bytes the finalised roads kept on disk may take.
    pub served_disk_bytes: u64,
}

impl Config {
    fn served_limits(&self) -> served::Limits {
        served::Limits {
            memory_bytes: self.served_bytes,
            disk_roads: self.served_disk_roads,
            disk_bytes: self.served_disk_bytes,
        }
    }
}

/// What verifying a peer's vote before the state lock against `committee`
/// found; it stands, either way, only while that is still the current
/// committee.
struct Checked<T> {
    committee: Arc<Committee>,
    signed: seth_p2p::verify::Result<T>,
}

/// The votes for one lane's blocks: who voted per block number, and the weight,
/// signatures and header behind each header hash.
type LaneVotes = BTreeMap<
    u64,
    (
        HashSet<[u8; 32]>,
        HashMap<Hash, (u64, Vec<Signature>, BlockHeader)>,
    ),
>;

#[derive(Default)]
struct Tally {
    limits: LaneLimits,
    lanes: HashMap<[u8; 32], (u64, LaneVotes)>,
    /// The LaneQCs formed on each lane, by block number.
    qcs: HashMap<[u8; 32], BTreeMap<u64, LaneQc>>,
}

impl Tally {
    fn push(
        &mut self,
        lane: [u8; 32],
        signer: [u8; 32],
        weight: u64,
        need: u64,
        vote: Vote,
        hash: Hash,
    ) -> Option<&LaneQc> {
        let Vote { header, sig, vote } = vote;
        let n = header.block_number.unwrap_or_default();
        let (first, votes) = self.lanes.entry(lane).or_default();
        if n < *first || n - *first >= self.limits.buffer() {
            return None;
        }
        let (signers, by_hash) = votes.entry(n).or_default();
        if !signers.insert(signer) {
            return None;
        }
        let (w, sigs, _) = by_hash
            .entry(hash)
            .or_insert_with(|| (0, Vec::new(), header.clone()));
        *w += weight;
        sigs.push(sig.clone());
        if *w < need {
            return None;
        }
        match self.qcs.entry(lane).or_default().entry(n) {
            Entry::Vacant(e) => Some(e.insert(LaneQc {
                sigs: sigs.clone(),
                vote: Some(vote.clone()),
            })),
            Entry::Occupied(_) => None,
        }
    }

    /// Whether block `n` of `lane` is in the window of blocks votes count for.
    fn in_window(&self, lane: &[u8; 32], n: u64) -> bool {
        let first = self.lanes.get(lane).map_or(0, |(first, _)| *first);
        n >= first && n - first < self.limits.buffer()
    }

    /// Whether a LaneQC is held for block `n` of `lane`.
    fn has_qc(&self, lane: &[u8; 32], n: u64) -> bool {
        (self.qcs.get(lane)).is_some_and(|qcs| qcs.contains_key(&n))
    }

    /// Keeps a verified LaneQC for block `n` of `lane` that a peer sent.
    fn take(&mut self, lane: [u8; 32], n: u64, qc: &LaneQc) {
        if self.in_window(&lane, n) {
            let qcs = self.qcs.entry(lane).or_default();
            qcs.entry(n).or_insert_with(|| qc.clone());
        }
    }

    /// Whether block `n` of `lane` is finalised.
    fn finalised(&self, lane: &[u8; 32], n: u64) -> bool {
        n < self.lanes.get(lane).map_or(0, |(first, _)| *first)
    }

    /// The LaneQC held for block `n` of `lane`, or else for a later block,
    /// with the number of its block.
    fn qc_from(&self, lane: &[u8; 32], n: u64) -> Option<(u64, &LaneQc)> {
        let (at, qc) = self.qcs.get(lane)?.range(n..).next()?;
        Some((*at, qc))
    }

    /// The highest LaneQC on each lane that a proposal may extend it to.
    fn usable(&self) -> HashMap<[u8; 32], LaneQc> {
        let mut out = HashMap::new();
        for (lane, qcs) in &self.qcs {
            let first = self.lanes.get(lane).map_or(0, |(f, _)| *f);
            if let Some((_, qc)) = qcs
                .range(..first.saturating_add(self.limits.range()))
                .next_back()
            {
                out.insert(*lane, qc.clone());
            }
        }
        out
    }

    /// Drops every vote and LaneQC, keeping each lane's window.
    fn clear(&mut self) {
        for (_, votes) in self.lanes.values_mut() {
            votes.clear();
        }
        self.qcs.clear();
    }

    /// Records `header`, with hash `hash`, from a verified LaneQC a proposal
    /// carries.
    fn hear(&mut self, lane: [u8; 32], header: &BlockHeader, hash: Hash) {
        let n = header.block_number.unwrap_or_default();
        let (first, votes) = self.lanes.entry(lane).or_default();
        if n < *first || n - *first >= self.limits.buffer() {
            return;
        }
        let (_, by_hash) = votes.entry(n).or_default();
        by_hash
            .entry(hash)
            .or_insert_with(|| (0, Vec::new(), header.clone()));
    }

    /// The header of block `n` on `lane` with hash `hash`, if a vote or a
    /// LaneQC gave it.
    fn header(&self, lane: &[u8; 32], n: u64, hash: &Hash) -> Option<&BlockHeader> {
        let (_, votes) = self.lanes.get(lane)?;
        if let Some((.., h)) = votes.get(&n).and_then(|(_, by_hash)| by_hash.get(hash)) {
            return Some(h);
        }
        let qc = self.qcs.get(lane)?.get(&n)?.header()?;
        (block_header_hash(qc).ok()? == *hash).then_some(qc)
    }

    /// Drops the lanes not in `keys`.
    fn retain(&mut self, keys: &[[u8; 32]]) {
        self.lanes.retain(|k, _| keys.contains(k));
        self.qcs.retain(|k, _| keys.contains(k));
    }

    fn prune(&mut self, lane: [u8; 32], first: u64) {
        let (f, votes) = self.lanes.entry(lane).or_default();
        *f = first.max(*f);
        votes.retain(|n, _| *n >= first);
        if let Some(qcs) = self.qcs.get_mut(&lane) {
            qcs.retain(|n, _| *n >= first);
        }
    }
}

/// What this member has heard from a peer.
#[derive(Clone, Debug, Default)]
pub struct Heard {
    /// Consensus messages received, by `kind`.
    pub messages: [u64; 5],
    /// When the last consensus message came.
    pub last: Option<Instant>,
    /// Outbound connections and the occupied inbound slot, if any.
    pub connections: u32,
    inbound: Option<watch::Sender<()>>,
    /// The gate shared by an inbound session and its replacements.
    inbound_serving: Weak<tokio::sync::Mutex<()>>,
    /// Its signatures that failed lately.
    pub bad_signatures: BadSignatures,
}

/// More signatures by members than this failing within a second, from one
/// peer, close the connection the last came on.
const BAD_SIGNATURES: f64 = 8.0;

/// A peer's failed signatures, in a bucket draining `BAD_SIGNATURES` a
/// second.
#[derive(Clone, Debug, Default)]
pub struct BadSignatures {
    held: f64,
    last: Option<Instant>,
}

impl BadSignatures {
    /// Adds one that failed at `now`; false once the bucket overflows.
    fn add(&mut self, now: Instant) -> bool {
        let drained = self.last.map_or(0.0, |t| {
            now.saturating_duration_since(t).as_secs_f64() * BAD_SIGNATURES
        });
        self.held = (self.held - drained).max(0.0) + 1.0;
        self.last = Some(now);
        self.held <= BAD_SIGNATURES
    }
}

/// Closes a peer's connection in `Heard` when dropped.
struct Connected<'a> {
    node: &'a Node,
    peer: [u8; 32],
    inbound: Option<watch::Sender<()>>,
}

impl Drop for Connected<'_> {
    fn drop(&mut self) {
        {
            let mut state = self.node.lock();
            let Some(h) = state.heard.get_mut(&self.peer) else {
                return;
            };
            if let Some(cancel) = &self.inbound {
                if !h.inbound.as_ref().is_some_and(|i| i.same_channel(cancel)) {
                    return;
                }
                h.inbound = None;
            }
            h.connections -= 1;
        }
        self.node.changed.send_modify(|n| *n += 1);
    }
}

/// The consensus state, locked, timing how long it is held when its
/// acquisition was sampled.
struct Locked<'a> {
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

struct State {
    /// The epoch of the road being decided.
    epoch: Epoch,
    consensus: Consensus,
    commits: Log,
    /// The road before which every CommitQC is on disk.
    synced: u64,
    /// What each CommitQC not yet on disk prunes, by road, applied once it is.
    unpruned: VecDeque<(u64, Vec<Prune>)>,
    /// The latest CommitQCs, oldest first.
    qcs: VecDeque<CommitQc>,
    lanes: Lanes,
    tally: Tally,
    app: AppVotes,
    /// The last road finalised when the member opened.
    opened: u64,
    /// Finalised roads not yet handed to `served`, oldest first.
    unserved: VecDeque<Unserved>,
    /// The encoded size of the lane blocks `unserved` holds.
    unserved_bytes: usize,
    /// The lane blocks waiting in `unserved` encode to at most this many bytes.
    max_unserved_bytes: usize,
    /// This member's votes for the lane blocks it holds, and the LaneQCs of
    /// its own lane that it sends every member.
    lane_votes: Vec<LaneVote>,
    /// When this member signed each vote it sent to the lane's owner alone,
    /// by lane and block number, oldest first.
    unsettled: VecDeque<(Instant, LaneVote)>,
    /// The blocks, by lane and number, whose vote went to every member
    /// because no LaneQC came within a view timeout.
    overdue: HashSet<([u8; 32], u64)>,
    /// The lane and block number of each LaneQC sent to every member.
    sent_qcs: HashSet<([u8; 32], u64)>,
    /// This member's votes for the roads without an AppQC, to serve peers
    /// that connect.
    app_votes: VecDeque<SignedAppVote>,
    /// Own lane blocks not yet finalised, by number, with when each was made.
    produced: VecDeque<(u64, Instant)>,
    /// The last road with an AppQC when the lanes held were last set.
    anchor: u64,
    /// The first road after the epoch of `anchor`.
    anchor_next: u64,
    /// The own lane block written but not yet synced, which is not served.
    unsynced: Option<u64>,
    /// Per peer lane, ends when the last block written to it is synced. A sync
    /// waits for the one before it, so a failed sync fails the next.
    syncing: HashMap<[u8; 32], oneshot::Receiver<()>>,
    /// Peers' messages this epoch's consensus refused, oldest first. Some
    /// may be for the next epoch, which peers can reach first.
    refused: VecDeque<([u8; 32], ConsensusMsg)>,
    /// By peer, the consensus messages heard and connections open.
    heard: HashMap<[u8; 32], Heard>,
    pace: Pace,
    /// When consensus may take up the road it moved to, if not yet.
    held: Option<Instant>,
    /// Peers' messages that came while consensus was held, oldest first.
    waiting: VecDeque<([u8; 32], ConsensusMsg)>,
    /// Peers' lane votes for the next epoch, oldest first.
    early_votes: VecDeque<LaneVote>,
    /// By lane, the LaneQC of the next epoch for the highest block a peer
    /// sent one for. Not verified until this member enters that epoch.
    early_qcs: HashMap<[u8; 32], LaneQc>,
    /// The tip votes of a post-quantum committee.
    tips: Tips,
}

/// Paces the roads a member takes part in as sei-chain's consensus does,
/// with `rate.NewLimiter(rate.Every(interval), PACE_BURST)`.
struct Pace {
    interval: Duration,
    /// When the next turn is due once the burst is spent.
    due: Option<Instant>,
}

impl Pace {
    /// Takes a turn asked for at `now`, returning when it may start.
    fn reserve(&mut self, now: Instant) -> Instant {
        if self.interval.is_zero() {
            return now;
        }
        let due = self.due.map_or(now, |d| d.max(now));
        self.due = Some(due + self.interval);
        due.checked_sub(self.interval * (PACE_BURST - 1))
            .map_or(now, |at| at.max(now))
    }
}

pub struct Node {
    seed: [u8; 32],
    key: [u8; 32],
    epochs: Arc<dyn Epochs + Send + Sync>,
    genesis: Timestamp,
    view_timeout: Duration,
    lane_votes_to_owner: bool,
    tick: Duration,
    state: Mutex<State>,
    /// The committee of the road being decided, apart from `state` so routing
    /// a sender never waits for consensus. Replaced while `state` is held, as
    /// consensus enters the epoch.
    committee: RwLock<Arc<Committee>>,
    /// Apart from `state`, so admission does not wait for consensus. Taken
    /// after `state` when both are held.
    mempool: Mutex<Mempool>,
    /// Each lane's blocks on disk. Taken only under the state lock, and kept
    /// past it to append, so blocks are appended in the order the state took
    /// them. Lock order: the state lock, then this one. Nothing takes the
    /// state lock while holding it.
    blocks: Mutex<Blocks>,
    stats: Stats,
    /// Bumped whenever the state changes, waking whatever waits on it.
    changed: watch::Sender<u64>,
    /// The road after the newest CommitQC in `State::qcs`, so that peers
    /// waiting for a later one take the lock only once it is kept.
    kept_qcs: watch::Sender<u64>,
    /// This member's next lane block and the one not yet synced, so that
    /// peers waiting for one of its blocks take the lock only once they move.
    own_lane: watch::Sender<(Option<u64>, Option<u64>)>,
    /// The road at the front of `State::unserved` and whether it is complete,
    /// so that tasks fetching its missing blocks take the lock only once it
    /// moves.
    unserved_front: watch::Sender<Option<(u64, bool)>>,
    /// Consensus's current view, so that a peer's proposal for it has its
    /// signatures checked before the lock is taken.
    view: watch::Sender<Option<View>>,
    out: broadcast::Sender<ConsensusMsg>,
    /// Writes the consensus record and CommitQCs and sends consensus
    /// messages, apart from `state` so that no disk sync holds it.
    persister: Persister,
    lane_votes: broadcast::Sender<Routed>,
    app_votes: broadcast::Sender<SignedAppVote>,
    /// Apart from `state`, so nodes outside the committee do not contend
    /// with consensus for it.
    served: Mutex<Served>,
    /// Bumped whenever a road or AppQC is added to `served`.
    served_changed: watch::Sender<u64>,
}

/// The parts of a lane vote a LaneQC is built from.
struct Vote<'a> {
    header: &'a BlockHeader,
    sig: &'a Signature,
    vote: &'a autobahn::LaneVote,
}

/// The header `v` votes for or certifies.
fn vote_header(v: &LaneVote) -> Option<&BlockHeader> {
    match &v.lane_qc {
        Some(qc) => qc.header(),
        None => v.lane_vote.as_ref()?.msg.as_ref()?.header.as_ref(),
    }
}

fn other(e: impl ToString) -> Error {
    Error::other(e.to_string())
}

fn lane_id(key: &[u8; 32], joined: u64) -> LaneId {
    LaneId {
        validator: Some(PublicKey {
            ed25519: Some(key.to_vec()),
        }),
        joined: Some(joined),
    }
}

fn lane_of(h: &BlockHeader) -> Option<[u8; 32]> {
    h.lane_id
        .as_ref()?
        .validator
        .as_ref()?
        .ed25519
        .as_deref()?
        .try_into()
        .ok()
}

/// The header hash of block `next - 1` on `lane`, read back from what the
/// lane `stored` or else from the last of `qcs` whose range for it ends at
/// `next` with a hash.
fn restored_parent(
    stored: &Stored,
    qcs: &VecDeque<CommitQc>,
    lane: ([u8; 32], u64),
    next: u64,
) -> Result<Option<Hash>> {
    if let Some(h) = stored.parent(next)? {
        return Ok(Some(h));
    }
    let mut ranges = Vec::with_capacity(qcs.len());
    for qc in qcs.iter().rev() {
        ranges.push(lane_range(qc_header(qc), lane).map_err(other)?);
    }
    Ok(ranges
        .into_iter()
        .skip_while(|(_, n, _)| *n != next)
        .take_while(|(_, n, _)| *n == next)
        .map(|(.., last)| last)
        .find(|last| *last != Hash::default()))
}

fn qc_header(qc: &CommitQc) -> Option<&seth_p2p::autobahn::RoadBlockHeader> {
    qc.vote.as_ref()?.header.as_ref()
}

/// The first road that a reopened member has finalised but not served, as
/// [`Node::requeue`] counts it.
fn first_unserved(qcs: &VecDeque<CommitQc>, served: Option<u64>) -> u64 {
    let Some(last) = qcs.back().and_then(road_of) else {
        return 0;
    };
    let first = qcs.front().and_then(road_of).unwrap_or(last);
    served
        .unwrap_or(first)
        .max((last + 1).saturating_sub(MAX_UNSERVED as u64))
}

/// The next block that `qcs` finalise on `lane`, and the first block of
/// that lane the roads from `unserved` on hold, which a reopened member
/// keeps to serve them.
fn restored_range(
    qcs: &VecDeque<CommitQc>,
    lane: ([u8; 32], u64),
    unserved: u64,
) -> Result<(u64, u64)> {
    let mut next = 0;
    let mut from = None;
    let id = lane_id(&lane.0, lane.1);
    for qc in qcs {
        let header = qc_header(qc);
        next = next.max(lane_range(header, lane).map_err(other)?.1);
        if from.is_none() && road_of(qc).is_some_and(|r| r >= unserved) {
            from = header
                .into_iter()
                .flat_map(|h| &h.lane_ranges)
                .find(|r| r.lane_id.as_ref() == Some(&id))
                .and_then(|r| r.first);
        }
    }
    Ok((next, from.unwrap_or(next).min(next)))
}

/// A finalised road on its way to `served`: the lane blocks of it held here,
/// by header position, and its FullCommitQC once every header in it is known.
struct Unserved {
    index: u64,
    full: Option<FullCommitQc>,
    blocks: Vec<Option<Block>>,
}

impl Unserved {
    /// Whether every header and lane block of the road is held.
    fn complete(&self) -> bool {
        self.full.is_some() && self.blocks.iter().all(Option::is_some)
    }
}

/// Road `qc` with the headers and lane blocks of it that `st` holds. A header
/// comes from a held block, a lane vote or a LaneQC, each walked back from the
/// hash its lane range ends on.
impl Unserved {
    fn bytes(&self) -> usize {
        self.blocks.iter().flatten().map(Message::encoded_len).sum()
    }
}

fn served_road(st: &State, epoch: &Epoch, index: u64, qc: &CommitQc) -> Unserved {
    let header = qc.vote.as_ref().and_then(|v| v.header.as_ref());
    let (mut headers, mut blocks, mut known) = (Vec::new(), Vec::new(), true);
    for m in epoch.committee.members() {
        let Ok((first, next, last)) = lane_range(header, (m.key, m.joined)) else {
            known = false;
            continue;
        };
        let mut lane = Vec::new();
        let mut want = Some(last);
        for n in (first..next).rev() {
            let hashed = |h: &BlockHeader| block_header_hash(h).ok() == want;
            let block = st
                .lanes
                .block(&m.key, n)
                .and_then(|b| b.msg.clone())
                .filter(|b| b.header.as_ref().is_some_and(hashed));
            let found = block
                .as_ref()
                .and_then(|b| b.header.clone())
                .or_else(|| want.and_then(|w| st.tally.header(&m.key, n, &w).cloned()));
            want = found
                .as_ref()
                .and_then(|h| h.parent_hash.as_deref()?.try_into().ok());
            lane.push((found, block));
        }
        for (h, b) in lane.into_iter().rev() {
            known &= h.is_some();
            headers.push(h.unwrap_or_default());
            blocks.push(b);
        }
    }
    let full = FullCommitQc {
        qc: Some(qc.clone()),
        headers,
    };
    let full = (known && verify_full_commit_qc(&full, epoch).is_ok()).then_some(full);
    Unserved {
        index,
        full,
        blocks,
    }
}

/// Whether `st` has room for another finalised road: fewer than
/// [`MAX_ROAD_BLOCKS`] roads from the first without an AppQC and at most
/// the committee's lane buffer in them, or fewer than two such roads. The
/// count starts no earlier than the road a member opens at, as it holds no
/// votes for the roads before.
fn has_room(st: &State) -> bool {
    room(st, st.consensus.index())
}

/// Whether `st` has room for road `index`, as in [`has_room`].
fn room(st: &State, index: u64) -> bool {
    let from = st.app.next().max(st.opened);
    let unchecked = index.saturating_sub(from);
    if !(2..MAX_ROAD_BLOCKS).contains(&unchecked) {
        return unchecked < 2;
    }
    // Each verified range counts once, even if its blocks have not arrived.
    let lane_blocks: u64 = st
        .qcs
        .iter()
        .filter(|q| road_of(q).is_some_and(|r| r >= from))
        .filter_map(|q| q.vote.as_ref()?.header.as_ref())
        .flat_map(|h| &h.lane_ranges)
        .map(|r| {
            r.next
                .unwrap_or_default()
                .saturating_sub(r.first.unwrap_or_default())
        })
        .sum();
    let c = &st.epoch.committee;
    lane_blocks <= c.members().len() as u64 * c.lane_limits().buffer()
}

fn vote_road(v: &SignedAppVote) -> u64 {
    v.msg
        .as_ref()
        .and_then(|m| m.road_index)
        .unwrap_or_default()
}

fn road_of(qc: &CommitQc) -> Option<u64> {
    qc.vote.as_ref()?.header.as_ref()?.index
}

/// Logs that the node is in `epoch`, at startup or on entering it.
fn log_entered(epoch: &Epoch) {
    tracing::info!(
        epoch = epoch.index,
        first_road = epoch.first_road,
        members = epoch.committee.members().len(),
        "entered the epoch"
    );
}

/// The lanes held in `epoch`: its committee's, and those of `previous`, whose
/// last roads may still need their blocks, as sei-tendermint keeps the lanes
/// of both epochs its anchor retains.
fn held_lanes(previous: Option<&Epoch>, epoch: &Epoch) -> Vec<([u8; 32], u64)> {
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
fn restored_lanes<E: Epochs + ?Sized>(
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
fn per_validator(lanes: &[([u8; 32], u64)]) -> Vec<([u8; 32], u64)> {
    let mut first: Vec<([u8; 32], u64)> = Vec::with_capacity(lanes.len());
    for &(key, joined) in lanes {
        if first.iter().all(|(k, _)| *k != key) {
            first.push((key, joined));
        }
    }
    first
}

/// Keeps a peer's message until consensus is no longer held, in place of
/// any message of the same kind it sent before.
fn keep_waiting(st: &mut State, from: [u8; 32], m: ConsensusMsg) {
    st.waiting
        .retain(|(f, w)| *f != from || kind(w) != kind(&m));
    st.waiting.push_back((from, m));
}

/// Hands a peer's consensus message to `c`.
fn take(c: &mut Consensus, m: ConsensusMsg) -> Option<seth_p2p::verify::Result<Step>> {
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

pub(crate) fn kind(m: &ConsensusMsg) -> usize {
    match m.t {
        Some(Msg::Proposal(_)) => 0,
        Some(Msg::PrepareVote(_)) => 1,
        Some(Msg::CommitVote(_)) => 2,
        Some(Msg::TimeoutVote(_)) => 3,
        Some(Msg::TimeoutQc(_)) | None => 4,
    }
}

impl Node {
    /// Opens the member's records in `cfg.dir` and resumes where it stopped.
    pub fn open(cfg: Config) -> Result<Arc<Self>> {
        let key = ed25519::public(&cfg.seed);
        let consensus_dir = cfg.dir.join("consensus");
        seth_wal::log::create_dir(&consensus_dir)?;
        let (persisted, inner) = Persisted::open(&consensus_dir)?;
        let (commits, records) = Log::open(&cfg.dir.join("commits"), SEGMENT_SIZE)?;
        let served = Served::open(&cfg.dir.join("served"), cfg.served_limits())?;
        let mut qcs = VecDeque::new();
        for (_, r) in records.into_iter().rev().take(KEEP_QCS) {
            qcs.push_front(CommitQc::decode(&r[..]).map_err(other)?);
        }
        let committed = qcs.back().cloned();
        let kept_qcs = committed.as_ref().and_then(road_of).map_or(0, |r| r + 1);
        let road = committed
            .as_ref()
            .and_then(road_of)
            .map_or(cfg.start, |r| r + 1);
        let epoch = cfg
            .epochs
            .epoch(road)
            .ok_or_else(|| other(format!("no committee for road {road}")))?;
        log_entered(&epoch);
        let anchor = served.app_qc_roads().last().copied().unwrap_or(cfg.start);
        let retained = restored_lanes(&*cfg.epochs, anchor, None, &epoch);
        let members = per_validator(&retained);
        let anchor_next = cfg.epochs.epoch(anchor).map_or(0, |e| e.next_road);
        let mut lanes = Lanes::new(
            cfg.seed,
            members
                .iter()
                .map(|(key, joined)| (lane_id(key, *joined), 0)),
        )
        .map_err(other)?;
        let (mut blocks, held) = Blocks::open(&cfg.dir.join("lanes"), &retained)?;
        let limits = epoch.committee.lane_limits();
        lanes.set_buffer(limits.buffer());
        let mut tally = Tally {
            limits,
            ..Default::default()
        };
        let unserved = first_unserved(&qcs, served.next());
        let mut finalised = Vec::with_capacity(members.len());
        for (&lane, (_, stored)) in members.iter().zip(&held) {
            let (next, from) = restored_range(&qcs, lane, unserved)?;
            // A log that starts past `from` misses the blocks before it, so the
            // lane is kept from its first stored block for those to replay.
            let from = stored
                .first()
                .map_or(from, |first| from.max(first).min(next));
            // As seid's producer does after a restart, a lane block whose
            // parent nothing names chains to zero; receivers hold no
            // predecessor to check it against by then.
            let parent = restored_parent(stored, &qcs, lane, next)?.unwrap_or_else(|| {
                if next > 0 && lane.0 == key {
                    tracing::warn!(
                        missing = next - 1,
                        block = next,
                        lane = hex(&lane.0),
                        "no stored block, CommitQC or saved parent names the missing block, so the block chains to a zero parent"
                    );
                }
                Hash::default()
            });
            let from_parent = match from == next {
                true => Some(parent),
                false => restored_parent(stored, &qcs, lane, from)?,
            };
            lanes.prune(&lane.0, from, from_parent);
            blocks.prune(&lane.0, from, from_parent)?;
            tally.prune(lane.0, next);
            finalised.push((lane.0, next, parent));
        }
        let mut lane_votes = Vec::new();
        for b in held.into_iter().flat_map(|(_, l)| l.blocks) {
            if lanes.push(b.clone()).map_err(other)? == Pushed::Added {
                let header = b.msg.and_then(|b| b.header).unwrap_or_default();
                let lane = lane_of(&header);
                let n = header.block_number.unwrap_or_default();
                if finalised
                    .iter()
                    .any(|(k, next, _)| Some(*k) == lane && n >= *next)
                {
                    lane_votes.push(lanes.vote(&header, epoch.index));
                }
            }
        }
        let consensus = Consensus::new(
            cfg.seed,
            epoch.clone(),
            cfg.genesis.clone(),
            cfg.view_timeout,
            committed,
            inner,
        )
        .map_err(other)?;
        let synced = commits.next().unwrap_or(0);
        let out = broadcast::channel(1024).0;
        let persister = Persister::start(persisted, synced, out.clone())?;
        let mut app = AppVotes::new(epoch.clone(), epoch.first_road, consensus.index());
        // The votes for the roads before the restart are gone, so count from
        // the AppQCs served: a road before the first never gets one here, and
        // without them the first road without one would trail the tip.
        let served_app_qcs = served.app_qc_roads();
        if let Some(&first) = served_app_qcs.first() {
            app.prune(first);
            served_app_qcs.into_iter().for_each(|r| app.settle(r));
        }
        let opened = consensus.index().saturating_sub(1);
        let committee = RwLock::new(Arc::new(epoch.committee.clone()));
        let state = State {
            epoch,
            consensus,
            commits,
            synced,
            unpruned: VecDeque::new(),
            qcs,
            lanes,
            tally,
            opened,
            app,
            unserved: VecDeque::new(),
            unserved_bytes: 0,
            max_unserved_bytes: cfg.served_bytes,
            lane_votes: Vec::new(),
            unsettled: VecDeque::new(),
            overdue: HashSet::new(),
            sent_qcs: HashSet::new(),
            app_votes: VecDeque::new(),
            refused: VecDeque::new(),
            heard: HashMap::new(),
            pace: Pace {
                interval: cfg.road_interval,
                due: None,
            },
            held: None,
            waiting: VecDeque::new(),
            early_votes: VecDeque::new(),
            early_qcs: HashMap::new(),
            tips: Tips::default(),
            produced: VecDeque::new(),
            unsynced: None,
            syncing: HashMap::new(),
            anchor,
            anchor_next,
        };
        let node = Arc::new(Self {
            seed: cfg.seed,
            key,
            epochs: cfg.epochs,
            genesis: cfg.genesis,
            view_timeout: cfg.view_timeout,
            lane_votes_to_owner: cfg.lane_votes_to_owner,
            tick: cfg.tick,
            state: Mutex::new(state),
            committee,
            mempool: Mutex::new(Mempool::new(cfg.limits, cfg.mempool)),
            blocks: Mutex::new(blocks),
            stats: Stats::default(),
            changed: watch::channel(0).0,
            kept_qcs: watch::channel(kept_qcs).0,
            own_lane: watch::channel((None, None)).0,
            unserved_front: watch::channel(None).0,
            view: watch::channel(None).0,
            out,
            persister,
            lane_votes: broadcast::channel(4096).0,
            app_votes: broadcast::channel(1024).0,
            served: Mutex::new(served),
            served_changed: watch::channel(0).0,
        });
        {
            let mut st = node.lock();
            for v in lane_votes {
                node.vote(&mut st, v);
            }
            node.requeue(&mut st);
            for (key, next, parent) in finalised {
                st.lanes.prune(&key, next, Some(parent));
            }
            let step = st.consensus.resume().map_err(other)?;
            node.handle(&mut st, step)?;
        }
        node.keep_app_qcs(&node.lock(), None);
        Ok(node)
    }

    /// Keeps new AppQCs to serve, and serves past the roads `st` has moved
    /// past without one.
    fn keep_app_qcs(&self, st: &State, qcs: impl IntoIterator<Item = AppQc>) {
        let mut served = self.lock_served();
        let mut changed = served.skip_app_qcs(st.app.next());
        for qc in qcs {
            if let Some(road) = qc.vote.as_ref().and_then(|v| v.road_index) {
                served.push_app_qc(road, qc);
                changed = true;
            }
        }
        drop(served);
        if changed {
            self.served_changed.send_modify(|n| *n += 1);
        }
    }

    /// Waits until `get` finds what it looks for among the served roads.
    async fn served<T>(&self, get: impl Fn(&Served) -> Option<T>) -> Result<T> {
        loop {
            let mut changed = self.served_changed.subscribe();
            let found = get(&self.lock_served());
            if let Some(t) = found {
                return Ok(t);
            }
            changed.changed().await.map_err(other)?;
        }
    }

    /// Hands `served` the finalised roads whose headers and lane blocks are
    /// all held, in order. An incomplete road holds back the ones after it,
    /// until more than [`MAX_UNSERVED`] wait and it is not served at all.
    fn serve_known(&self, st: &mut State) {
        let mut added = false;
        // A road waits for its CommitQC to be on disk, so that the served
        // log never runs ahead of the commits log a restart resumes from.
        let unsynced = st.synced..st.commits.next().unwrap_or(0);
        while let Some(u) = st.unserved.front().filter(|u| !unsynced.contains(&u.index)) {
            if !u.complete() {
                if st.unserved.len() <= MAX_UNSERVED && st.unserved_bytes <= st.max_unserved_bytes {
                    break;
                }
                tracing::warn!(
                    road = u.index,
                    epoch = ?self.epochs.epoch(u.index).map(|e| e.index),
                    "not served: a lane block in it is missing"
                );
            }
            let u = st.unserved.pop_front().expect("a road is waiting");
            st.unserved_bytes -= u.bytes();
            let complete = u.complete();
            let Some(full) = u.full.filter(|_| complete) else {
                continue;
            };
            if let Err(e) = self.lock_served().push_road(u.index, full, u.blocks) {
                tracing::warn!(
                    road = u.index,
                    epoch = ?self.epochs.epoch(u.index).map(|e| e.index),
                    error = %e,
                    "not written to the served log"
                );
            }
            added = true;
        }
        if added {
            self.served_changed.send_modify(|n| *n += 1);
        }
    }

    fn lock(&self) -> Locked<'_> {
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

    fn lock_served(&self) -> MutexGuard<'_, Served> {
        self.served.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn lock_mempool(&self) -> MutexGuard<'_, Mempool> {
        self.mempool.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn lock_blocks(&self) -> MutexGuard<'_, Blocks> {
        self.blocks.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The committee of the road being decided.
    fn committee(&self) -> Arc<Committee> {
        self.committee
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The road being decided.
    pub fn index(&self) -> u64 {
        self.lock().consensus.index()
    }

    /// What this member has done since it opened.
    pub fn stats(&self) -> &Stats {
        &self.stats
    }

    /// The transactions waiting in this member's mempool, and those it has
    /// taken since it opened.
    pub fn mempool_counts(&self) -> (usize, u64) {
        let mempool = self.lock_mempool();
        (mempool.len(), mempool.admitted())
    }

    /// The mempool's [`Mempool::depths`].
    pub fn mempool_depths(&self) -> (usize, usize, usize) {
        self.lock_mempool().depths()
    }

    /// The first road without an AppQC, and whether there is room to
    /// finalise another road before more AppQCs form.
    pub fn app_progress(&self) -> (u64, bool) {
        let st = self.lock();
        (st.app.next(), has_room(&st))
    }

    /// The epoch, road and number of the view consensus is in.
    pub fn view(&self) -> (u64, u64, u64) {
        let view = self.lock().consensus.view();
        (view.epoch, view.index, view.number)
    }

    /// By peer, the consensus messages heard and connections open.
    pub fn heard(&self) -> Vec<([u8; 32], Heard)> {
        let st = self.lock();
        st.heard.iter().map(|(k, h)| (*k, h.clone())).collect()
    }

    /// The finalised roads waiting for their lane blocks before this member
    /// serves them, and the encoded size of the blocks they hold.
    pub fn unserved(&self) -> (usize, usize) {
        let st = self.lock();
        (st.unserved.len(), st.unserved_bytes)
    }

    /// Whether `key` is in the committee of the road being decided.
    pub fn is_member(&self, key: &[u8; 32]) -> bool {
        self.committee().member(key).is_some()
    }

    /// The member whose lane sequences `sender`'s transactions, unless it is
    /// this one.
    pub fn evm_shard(&self, sender: &[u8; 20]) -> Option<[u8; 32]> {
        let owner = self.committee().evm_shard(sender);
        (owner != self.key).then_some(owner)
    }

    /// Queues a transaction for this member's lane. `executed` and `balance`
    /// are its sender's nonce and balance in the state that executed the
    /// roads below `next`, and `replaces` whether SIP-5 is active in it, which
    /// lets a transaction replace queued ones.
    pub fn submit(
        &self,
        tx: Tx,
        executed: u64,
        balance: U256,
        next: u64,
        replaces: bool,
    ) -> std::result::Result<(), Refused> {
        let mut mempool = self.lock_mempool();
        if mempool.stale(next) {
            return Err(Refused::Stale);
        }
        mempool.set_replaces(replaces);
        mempool.insert(tx, executed, balance)
    }

    /// [`Self::submit`] for one sender's whole batch `txs`, queued together
    /// or not at all.
    pub fn submit_batch(
        &self,
        txs: Vec<Tx>,
        executed: u64,
        balance: U256,
        next: u64,
        replaces: bool,
    ) -> std::result::Result<(), Refused> {
        let mut mempool = self.lock_mempool();
        if mempool.stale(next) {
            return Err(Refused::Stale);
        }
        mempool.set_replaces(replaces);
        mempool.insert_batch(txs, executed, balance)
    }

    /// The next nonce of `sender`, whose nonce is `executed` in the state that
    /// executed the roads below `next`, counting its transactions in this
    /// member's lane. `None` if that state is older than the pool's.
    pub fn pending_nonce(&self, sender: &[u8; 20], executed: u64, next: u64) -> Option<u64> {
        let mut mempool = self.lock_mempool();
        (!mempool.stale(next)).then(|| mempool.next_nonce(sender, executed))
    }

    /// Records that `road` executed, where `nonce` gives a sender's nonce in
    /// executed state.
    pub fn executed(&self, road: u64, nonce: impl Fn(&[u8; 20]) -> u64) {
        self.lock_mempool().executed(road, nonce);
    }

    /// Records an executed road using fallible reads from its state, where
    /// `pays` tells whether a sender's balance covers a cost.
    pub fn try_executed<E>(
        &self,
        road: u64,
        nonce: impl Fn(&[u8; 20]) -> std::result::Result<u64, E>,
        pays: impl Fn(&[u8; 20], &[u8; 32]) -> std::result::Result<bool, E>,
    ) -> std::result::Result<(), E> {
        self.lock_mempool().try_executed(road, nonce, pays)
    }

    /// Syncs every AppQC this member has kept to disk, returning the first
    /// road from `from` on with none there: a restart counts from those
    /// AppQCs, so the roads executed from that road on need votes again
    /// after one.
    pub fn sync_app_qcs(&self, from: u64) -> Result<u64> {
        let synced = self.lock_served().sync_app_qcs(from)?;
        synced
            .recv()
            .ok()
            .flatten()
            .ok_or_else(|| Error::other("AppQCs not synced to the served log"))
    }

    /// Signs and sends this member's app vote for the executed, durable `road`.
    pub fn app_vote(&self, road: u64, app_hash: Hash) {
        let Some(epoch) = self.epochs.epoch(road) else {
            return;
        };
        let v = app::vote(&self.seed, epoch.index, road, app_hash);
        Stats::bump(&self.stats.app_votes);
        let mut st = self.lock();
        let qc = st.app.push(&v).ok().flatten();
        self.keep_app_qcs(&st, qc);
        let checked = st.app.next();
        while st.app_votes.front().is_some_and(|v| vote_road(v) < checked) {
            st.app_votes.pop_front();
        }
        st.app_votes.push_back(v.clone());
        let _ = self.app_votes.send(v);
    }

    /// Queues what `step` changed to persist, then its messages to send once
    /// it is durable. A CommitQC is synced before the record for the road
    /// after it, which a restart keeps only once that CommitQC is on disk.
    fn handle(&self, st: &mut State, step: Step) -> Result<()> {
        let epoch = st.epoch.index;
        if let Some(qc) = step.committed {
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
                    Msg::PrepareVote(v)
                }
                Out::Commit(v) => {
                    Stats::bump(&self.stats.commit_votes);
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
        self.bump(st);
        if entered {
            for (from, m) in std::mem::take(&mut st.refused) {
                if st.held.is_some() {
                    keep_waiting(st, from, m);
                } else if let Some(Ok(step)) = take(&mut st.consensus, m) {
                    self.handle(st, step)?;
                }
            }
        }
        Ok(())
    }

    /// Records a finalised road and drops the lane blocks and votes it passed.
    fn committed(&self, st: &mut State, qc: CommitQc) -> Result<()> {
        let index = road_of(&qc).ok_or_else(|| other("CommitQC without a road"))?;
        if st.held.is_none() {
            let now = Instant::now();
            st.held = Some(st.pace.reserve(now)).filter(|&at| at > now);
        }
        // Roads the committee finalised while this member caught up.
        let missed = st.commits.next().filter(|n| *n < index).unwrap_or(index);
        let cleared = st.commits.next().is_some_and(|n| n != index);
        if cleared {
            st.commits.clear()?;
        }
        self.persister.at(Point::CommitAppend)?;
        st.commits.append(index, &qc.encode_to_vec())?;
        // A cleared log keeps nothing on disk until this CommitQC is synced.
        let synced = if cleared || index >= st.synced.saturating_add(MAX_UNSYNCED_ROADS) {
            st.commits.sync()?;
            index + 1
        } else {
            self.persister
                .sync_commits(index + 1, st.commits.syncer())?;
            st.synced
        };
        st.commits.prune(index.saturating_sub(KEEP_QCS as u64))?;
        let missed = missed.max(index.saturating_sub(MAX_UNSERVED as u64));
        st.unserved.extend((missed..index).map(|index| Unserved {
            index,
            full: None,
            blocks: Vec::new(),
        }));
        let road = served_road(st, &st.epoch, index, &qc);
        if !road.complete() {
            tracing::debug!(road = index, "waits for a lane block from another member");
        }
        st.unserved_bytes += road.bytes();
        st.unserved.push_back(road);
        let header = qc.vote.as_ref().and_then(|v| v.header.as_ref());
        let mut prunes = Vec::with_capacity(st.epoch.committee.members().len());
        for m in st.epoch.committee.members() {
            let (_, next, last) = lane_range(header, (m.key, m.joined)).map_err(other)?;
            let parent = (last != Hash::default()).then_some(last);
            st.lanes.prune(&m.key, next, parent);
            if m.key == self.key {
                while let Some(&(_, made)) = st.produced.front().filter(|(n, _)| *n < next) {
                    st.produced.pop_front();
                    self.lock_mempool().finalise(index);
                    Stats::bump(&self.stats.lane_blocks_final);
                    Stats::add(&self.stats.lane_final_nanos, made.elapsed());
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
        self.synced(st, synced)?;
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

    /// Moves consensus to `epoch`, resuming after `committed`. The caller
    /// persists the record of the road it then decides.
    fn enter(&self, st: &mut State, epoch: Epoch, committed: Option<CommitQc>) -> Result<()> {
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
    fn hand_over_lanes(&self, st: &mut State, epoch: &Epoch) -> Result<()> {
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
    fn retire_lanes(&self, st: &mut State) -> Result<()> {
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
    fn hold_lanes(&self, st: &mut State, retained: &[([u8; 32], u64)]) -> Result<()> {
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

    /// Drops the lane votes counted so far, votes again, in the current
    /// epoch, for every block this member voted for, and counts the peers'
    /// votes kept for this epoch.
    fn revote(&self, st: &mut State) {
        st.tally.clear();
        st.tips.clear();
        let index = st.epoch.index;
        st.unsettled.clear();
        st.overdue.clear();
        st.sent_qcs.clear();
        for v in std::mem::take(&mut st.lane_votes) {
            if let Some(header) = vote_header(&v).filter(|_| v.lane_qc.is_none()) {
                let v = st.lanes.vote(header, index);
                self.vote(st, v);
            }
        }
        for v in std::mem::take(&mut st.early_votes) {
            self.count(st, &v, None);
        }
        for (lane, qc) in std::mem::take(&mut st.early_qcs) {
            let n = qc.header().and_then(|h| h.block_number).unwrap_or_default();
            if Self::wants_lane_qc(st, &qc, lane, n) && verify_lane_qc(&qc, &st.epoch).is_ok() {
                st.tally.take(lane, n, &qc);
            }
        }
    }

    /// Whether a LaneQC for block `n` of `lane` is one to verify and keep:
    /// the lane is the current committee's, the block is one votes count
    /// for, and no LaneQC is held for it.
    fn wants_lane_qc(st: &State, qc: &LaneQc, lane: [u8; 32], n: u64) -> bool {
        let joined = qc.header().and_then(|h| h.lane_id.as_ref()?.joined);
        let member = st.epoch.committee.member(&lane);
        member.is_some_and(|m| Some(m.joined) == joined)
            && st.tally.in_window(&lane, n)
            && !st.tally.has_qc(&lane, n)
    }

    /// Keeps a LaneQC of the next epoch until this member enters it: for
    /// each validator of the current committee, the one for the highest
    /// block.
    fn keep_early_qc(st: &mut State, qc: &LaneQc, lane: [u8; 32], n: u64) {
        if st.epoch.committee.member(&lane).is_none() {
            return;
        }
        let number = |qc: &LaneQc| qc.header().and_then(|h| h.block_number).unwrap_or_default();
        if st.early_qcs.get(&lane).is_none_or(|held| number(held) < n) {
            st.early_qcs.insert(lane, qc.clone());
        }
    }

    /// Enters a later epoch and applies a CommitQC already verified for it.
    fn leap(&self, st: &mut State, epoch: Epoch, qc: CommitQc) -> Result<Option<Step>> {
        self.enter(st, epoch, None)?;
        Ok(st.consensus.on_commit_qc(qc).ok())
    }

    /// Counts and serves this member's own lane vote.
    fn vote(&self, st: &mut State, v: LaneVote) {
        if hot::enabled() {
            if let Some((lane, header)) = vote_header(&v).and_then(|h| Some((lane_of(h)?, h))) {
                st.tips.hold(lane, header);
            }
            // At most one tip vote a tick, however many blocks come.
            if st.tips.sent.is_none_or(|at| at.elapsed() >= self.tick) {
                self.tip_vote(st);
            }
            return;
        }
        self.count(st, &v, None);
        let to = self.owner_alone(st, &v);
        if to.is_some() {
            st.unsettled.push_back((Instant::now(), v.clone()));
        }
        st.lane_votes.push(v.clone());
        let _ = self.lane_votes.send((v, to.map(|(lane, _)| lane)));
    }

    /// The lane and block number of `v` when it goes to the lane's owner
    /// alone, or `None` when it goes to every member.
    fn owner_alone(&self, st: &State, v: &LaneVote) -> Option<([u8; 32], u64)> {
        if !self.lane_votes_to_owner || v.lane_qc.is_some() {
            return None;
        }
        let header = vote_header(v)?;
        let at = (lane_of(header)?, header.block_number.unwrap_or_default());
        (!st.overdue.contains(&at)).then_some(at)
    }

    /// For each vote that went to its lane's owner alone a view timeout ago
    /// and whose block is not finalised, sends every member the LaneQC held
    /// for the block, or the vote when none is, and keeps it for members
    /// that connect later. A leader then holds the LaneQC or can form it,
    /// also when the owner sent its LaneQC to only some members. A LaneQC
    /// is sent once, so the votes one LaneQC covers send it once together.
    fn send_overdue(&self, st: &mut State) {
        let now = Instant::now();
        while (st.unsettled.front())
            .is_some_and(|(at, _)| now.duration_since(*at) >= self.view_timeout)
        {
            let Some((_, vote)) = st.unsettled.pop_front() else {
                break;
            };
            let Some(header) = vote_header(&vote) else {
                continue;
            };
            let Some(lane) = lane_of(header) else {
                continue;
            };
            let n = header.block_number.unwrap_or_default();
            if st.tally.finalised(&lane, n) {
                continue;
            }
            let Some((at, qc)) = st.tally.qc_from(&lane, n) else {
                st.overdue.insert((lane, n));
                let _ = self.lane_votes.send((vote, None));
                continue;
            };
            let qc = qc.clone();
            self.send_lane_qc(st, lane, at, qc);
        }
    }

    /// Sends every member the LaneQC for block `n` of `lane` and keeps it
    /// for members that connect later, unless it was sent before.
    fn send_lane_qc(&self, st: &mut State, lane: [u8; 32], n: u64, qc: LaneQc) {
        if !st.sent_qcs.insert((lane, n)) {
            return;
        }
        let v = LaneVote {
            lane_vote: None,
            lane_qc: Some(qc),
            tip_vote: None,
        };
        st.lane_votes.push(v.clone());
        let _ = self.lane_votes.send((v, None));
    }

    /// On a post-quantum committee, signs and serves this member's tip vote
    /// if it holds a block its last one does not cover. The newest vote
    /// stands for those before it.
    fn tip_vote(&self, st: &mut State) {
        let member = st.epoch.committee.member(&self.key).is_some();
        if !hot::enabled() || !st.tips.due || !member {
            return;
        }
        let v = LaneVote {
            lane_vote: None,
            lane_qc: None,
            tip_vote: Some(st.tips.vote(&self.seed, self.key, &st.epoch)),
        };
        st.lane_votes = vec![v.clone()];
        let _ = self.lane_votes.send((v, None));
    }

    /// Takes a peer's tip vote for the current epoch.
    fn take_tip_vote(&self, peer: [u8; 32], v: &SignedTipVote) -> Result<()> {
        let epoch = self.lock().epoch.clone();
        let signed = tip_vote_signer(v, &epoch);
        let mut st = self.lock();
        if st.epoch.index != epoch.index {
            return Ok(());
        }
        match signed {
            Ok(signer) => st.tips.take(signer, v),
            Err(e) if e.is_bad_signature() => self.refuse(&mut st, peer, Signed::LaneVote)?,
            Err(_) => {}
        }
        Ok(())
    }

    /// Counts a lane vote for a committee lane and keeps one for the next
    /// epoch until this member enters it; any other is dropped.
    fn count(&self, st: &mut State, v: &LaneVote, checked: Option<Checked<([u8; 32], Hash)>>) {
        let c = &st.epoch.committee;
        let Some(s) = &v.lane_vote else {
            return;
        };
        let Some(vote) = &s.msg else {
            return;
        };
        if vote.epoch_index == Some(st.epoch.index + 1) {
            if st.early_votes.len() == KEEP_EARLY_VOTES {
                st.early_votes.pop_front();
            }
            st.early_votes.push_back(v.clone());
            return;
        }
        let (Some(header), Some(sig)) = (&vote.header, &s.sig) else {
            return;
        };
        let Some(lane) = lane_of(header) else {
            return;
        };
        let joined = header.lane_id.as_ref().and_then(|l| l.joined);
        if c.member(&lane).is_none_or(|m| Some(m.joined) != joined) {
            return;
        }
        let verified = match self.current(checked) {
            Some(Err(_)) => return,
            Some(Ok(k)) if vote.epoch_index == Some(st.epoch.index) => Ok(k),
            _ => verify_lane_vote(s, &st.epoch),
        };
        let Ok((signer, hash)) = verified else {
            return;
        };
        let weight = c.member(&signer).map_or(0, |m| m.weight);
        let vote = Vote { header, sig, vote };
        let qc = (st.tally)
            .push(lane, signer, weight, c.faulty() + 1, vote, hash)
            .filter(|_| lane == self.key && self.lane_votes_to_owner)
            .cloned();
        if let Some(qc) = qc {
            let n = header.block_number.unwrap_or_default();
            self.send_lane_qc(st, lane, n, qc);
        }
    }

    /// Takes the LaneQC a lane's owner formed from the votes sent to it
    /// alone, from any peer and whether or not this member sends its own
    /// votes that way. A member that sent every member its vote for the
    /// block or an earlier one of the lane sends them the LaneQC too, since
    /// its sender may have left others without it.
    fn take_lane_qc(&self, peer: [u8; 32], qc: &LaneQc) -> Result<()> {
        let Some(header) = qc.header() else {
            return Ok(());
        };
        let Some(lane) = lane_of(header) else {
            return Ok(());
        };
        let n = header.block_number.unwrap_or_default();
        let epoch = {
            let mut st = self.lock();
            if qc.vote.as_ref().and_then(|v| v.epoch_index) == Some(st.epoch.index + 1) {
                Self::keep_early_qc(&mut st, qc, lane, n);
                return Ok(());
            }
            if !Self::wants_lane_qc(&st, qc, lane, n) {
                return Ok(());
            }
            st.epoch.clone()
        };
        let verified = verify_lane_qc(qc, &epoch);
        let mut st = self.lock();
        if st.epoch.index != epoch.index {
            return Ok(());
        }
        match verified {
            Ok(_) => {
                st.tally.take(lane, n, qc);
                if st.overdue.iter().any(|(l, at)| *l == lane && *at <= n) {
                    self.send_lane_qc(&mut st, lane, n, qc.clone());
                }
            }
            Err(e) if e.is_bad_signature() => self.refuse(&mut st, peer, Signed::LaneVote)?,
            Err(_) => {}
        }
        Ok(())
    }

    /// Writes the held `block` to disk, returning its header and what syncs
    /// it. Both run without the state lock, before `voted` is called.
    fn write(blocks: &mut Blocks, block: &SignedBlock) -> Result<(BlockHeader, Syncer)> {
        let header = block
            .msg
            .as_ref()
            .and_then(|b| b.header.clone())
            .unwrap_or_default();
        let lane = lane_of(&header).ok_or_else(|| other("block without a lane"))?;
        let n = header.block_number.unwrap_or_default();
        blocks.append(&lane, n, block)?;
        let sync = blocks
            .syncer(&lane)
            .expect("the lane's log was appended to");
        Ok((header, sync))
    }

    /// Syncs a written block to disk on a blocking thread.
    async fn sync(sync: Syncer) -> Result<()> {
        tokio::task::spawn_blocking(move || sync.sync())
            .await
            .map_err(other)?
    }

    /// Votes for the synced block `header`, unless it is no longer held.
    fn voted(&self, st: &mut State, header: &BlockHeader) {
        let lane = lane_of(header).expect("a written block has a lane");
        let n = header.block_number.unwrap_or_default();
        let held = st
            .lanes
            .block(&lane, n)
            .and_then(|b| b.msg.as_ref()?.header.as_ref());
        if held == Some(header) {
            let v = st.lanes.vote(header, st.epoch.index);
            self.vote(st, v);
        }
        self.bump(st);
    }

    /// Wakes what waits on the state, and what waits on this member's lane
    /// only once it moved.
    fn bump(&self, st: &State) {
        self.changed.send_modify(|n| *n += 1);
        let own = (st.lanes.next(&self.key), st.unsynced);
        self.own_lane
            .send_if_modified(|was| std::mem::replace(was, own) != own);
        let front = st.unserved.front().map(|u| (u.index, u.complete()));
        self.unserved_front
            .send_if_modified(|was| std::mem::replace(was, front) != front);
        let view = Some(st.consensus.view());
        self.view
            .send_if_modified(|was| std::mem::replace(was, view) != view);
    }

    /// Votes for a written block once it is synced to disk.
    async fn hold(&self, (header, sync): (BlockHeader, Syncer)) -> Result<()> {
        Self::sync(sync).await?;
        let mut st = self.lock();
        if lane_of(&header) == Some(self.key) {
            st.unsynced = None;
        }
        self.voted(&mut st, &header);
        Ok(())
    }

    /// Proposes, produces lane blocks and times views out until an error.
    pub async fn run(self: Arc<Self>) -> Result<()> {
        tokio::try_join!(
            self.clone().tick_loop(),
            self.clone().timer(),
            self.clone().serve_synced()
        )?;
        Ok(())
    }

    /// Serves each road once its CommitQC is on disk, and fails once the
    /// persister does.
    async fn serve_synced(self: Arc<Self>) -> Result<()> {
        let mut synced = self.persister.synced();
        loop {
            synced.changed().await.map_err(|_| self.persister.error())?;
            let next = *synced.borrow_and_update();
            self.synced(&mut self.lock(), next)?;
        }
    }

    async fn tick_loop(self: Arc<Self>) -> Result<()> {
        let mut tick = tokio::time::interval(self.tick);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut views = self.view.subscribe();
        let mut available_since = None;
        loop {
            // A view entered on a TimeoutQC is proposed in at once, as its
            // road has already waited out a view.
            let ticked = tokio::select! {
                _ = tick.tick() => true,
                r = views.changed() => {
                    r.map_err(other)?;
                    if views.borrow_and_update().is_none_or(|v| v.number == 0) {
                        continue;
                    }
                    false
                }
            };
            let written = {
                let mut guard = self.lock();
                let st = &mut *guard;
                if ticked {
                    self.send_overdue(st);
                }
                let payload = if !ticked {
                    None
                } else if !st.lanes.has_capacity()
                    || st.epoch.committee.member(&self.key).is_none()
                    || !has_room(st)
                {
                    available_since = None;
                    None
                } else {
                    // Time waiting for lane capacity does not fill a partial block.
                    let since = available_since.get_or_insert_with(Instant::now);
                    self.lock_mempool().seal_ready(
                        since.elapsed() >= st.pace.interval,
                        st.tally.limits.buffer(),
                    )
                };
                if let Some(payload) = payload {
                    available_since = Some(Instant::now());
                    let block = st.lanes.produce(payload).map_err(other)?;
                    let header = block.msg.as_ref().and_then(|b| b.header.as_ref());
                    let n = header.and_then(|h| h.block_number).unwrap_or_default();
                    st.unsynced = Some(n);
                    st.produced.push_back((n, Instant::now()));
                    let mut blocks = self.lock_blocks();
                    drop(guard);
                    if blocks.rolls_next(&self.key) {
                        self.persister.at(Point::LaneRoll)?;
                    }
                    self.persister.at(Point::LaneAppend)?;
                    let written = Self::write(&mut blocks, &block)?;
                    Stats::bump(&self.stats.lane_blocks);
                    Some(written)
                } else {
                    None
                }
            };
            if let Some(written) = written {
                self.hold(written).await?;
            }
            let mut st = self.lock();
            let st = &mut *st;
            self.tip_vote(st);
            if st.held.is_some_and(|at| at <= Instant::now()) {
                self.release(st)?;
            }
            if st.held.is_some() {
                continue;
            }
            if !has_room(st) {
                continue;
            }
            let (mut cuts, tip_votes) = if hot::enabled() {
                let first = |lane: &[u8; 32]| st.tally.lanes.get(lane).map_or(0, |(f, _)| *f);
                st.tips.cuts(&st.epoch, &st.lanes, first)
            } else {
                Default::default()
            };
            let qcs = if hot::enabled() {
                cuts.iter().map(|(k, cut)| (*k, cut.qc.clone())).collect()
            } else {
                st.tally.usable()
            };
            if let Some(mut p) = st
                .consensus
                .propose(SystemTime::now(), &qcs)
                .map_err(other)?
            {
                // The tip votes and headers that certify the LaneQCs taken.
                let lanes = p.lane_qcs.iter().filter_map(|q| lane_of(q.header()?));
                let headers = lanes.filter_map(|lane| cuts.remove(&lane));
                p.tip_headers = headers.flat_map(|cut| cut.headers).collect();
                if hot::enabled() && !p.lane_qcs.is_empty() {
                    p.tip_votes = tip_votes;
                }
                Stats::bump(&self.stats.proposals);
                let step = st.consensus.on_proposal(p.clone()).map_err(other)?;
                self.handle(st, step)?;
                self.persister.send(ConsensusMsg {
                    t: Some(Msg::Proposal(p)),
                })?;
            }
        }
    }

    /// Whether this member, connected to a quorum, has no connection to the
    /// leader of a view it has not yet timed out. Waiting out the view timeout
    /// for a leader it cannot hear from only stalls the road.
    fn leader_unreachable(&self, st: &State) -> bool {
        let leader = st.consensus.leader();
        let connected = |key: &[u8; 32]| st.heard.get(key).is_some_and(|h| h.connections > 0);
        let committee = &st.epoch.committee;
        let reached: u64 = committee
            .members()
            .iter()
            .filter(|m| m.key == self.key || connected(&m.key))
            .map(|m| m.weight)
            .sum();
        leader != self.key
            && !st.consensus.timed_out()
            && !connected(&leader)
            && reached >= committee.quorum()
    }

    async fn timer(self: Arc<Self>) -> Result<()> {
        // Views can time out every few seconds while consensus is stuck, so
        // one line stands for those since the last.
        let mut logged: Option<Instant> = None;
        let mut unlogged = 0u64;
        loop {
            let mut changed = self.changed.subscribe();
            let (view, held, unreachable) = {
                let st = self.lock();
                (
                    st.consensus.view(),
                    st.held.is_some(),
                    self.leader_unreachable(&st),
                )
            };
            // A view's timer starts once consensus takes up its road.
            if held {
                changed.changed().await.map_err(other)?;
                continue;
            }
            let deadline = tokio::time::sleep(if unreachable {
                Duration::ZERO
            } else {
                self.view_timeout
            });
            tokio::pin!(deadline);
            loop {
                tokio::select! {
                    _ = &mut deadline => {
                        let mut st = self.lock();
                        if st.consensus.view() == view {
                            // Taken first: this member's vote may end the view.
                            let v = st.consensus.summary();
                            let step = st.consensus.on_view_timeout(view).map_err(other)?;
                            // Its timer runs again while the view lasts, but
                            // only the first run votes; later ones resend it.
                            if step.persist.is_some() {
                                Stats::bump(&self.stats.views_timed_out);
                                unlogged += 1;
                            }
                            if unlogged > 0 && logged.is_none_or(|t| t.elapsed() >= TIMEOUT_LOG_EVERY) {
                                tracing::warn!(
                                    road = v.view.index,
                                    view = v.view.number,
                                    leader = hex(&v.leader),
                                    proposal = v.proposal,
                                    prepares = v.prepares,
                                    commits = v.commits,
                                    timeouts = v.timeouts,
                                    quorum = v.quorum,
                                    timed_out = unlogged,
                                    "view timed out"
                                );
                                logged = Some(Instant::now());
                                unlogged = 0;
                            }
                            self.handle(&mut st, step)?;
                        }
                        break;
                    }
                    r = changed.changed() => {
                        r.map_err(other)?;
                        let st = self.lock();
                        if st.consensus.view() != view {
                            break;
                        }
                        if self.leader_unreachable(&st) {
                            deadline.as_mut().reset(tokio::time::Instant::now());
                        }
                    }
                }
            }
        }
    }

    /// Talks to the committee member `peer` over a client mux until the
    /// connection fails: sends it this member's consensus messages and takes
    /// its lane blocks, lane and app votes and CommitQCs.
    pub async fn run_peer(self: Arc<Self>, mux: Mux, peer: [u8; 32]) -> Result<()> {
        let member = *self
            .lock()
            .epoch
            .committee
            .member(&peer)
            .ok_or_else(|| other("peer is not in the committee"))?;
        self.lock().heard.entry(peer).or_default().connections += 1;
        let _connected = Connected {
            node: &self,
            peer,
            inbound: None,
        };
        let r = tokio::try_join!(
            self.send_to(&mux),
            self.take_blocks(&mux, lane_id(&peer, member.joined), peer),
            self.take_lane_votes(&mux, peer),
            self.take_app_votes(&mux, peer),
            self.take_app_qcs(&mux),
            self.take_commit_qcs(&mux, peer),
            self.fill_from(&mux),
        )
        .map(drop);
        self.ended(r)
    }

    /// Passes on how a connection to a peer ended, counting it if this
    /// member refused the peer.
    fn ended(&self, r: Result<()>) -> Result<()> {
        if r.as_ref().is_err_and(seth_p2p::serve::is_refused) {
            Stats::bump(&self.stats.closed_bad_signatures);
        }
        r
    }

    /// Fills in, from the member on `mux`, the first incomplete finalised
    /// road: its FullCommitQC, and the lane blocks of it missing here that
    /// the member holds. A peer that cannot is asked again later.
    async fn fill_from(&self, mux: &Mux) -> Result<()> {
        loop {
            let (index, full, held) = self.incomplete_road().await?;
            let asked = self.ask(mux, index, full, &held).await;
            if asked.is_err()
                || self
                    .lock()
                    .unserved
                    .front()
                    .is_some_and(|u| u.index == index)
            {
                tokio::time::sleep(ASK_RETRY).await;
            }
        }
    }

    /// Waits for an incomplete finalised road to reach the front of
    /// `unserved`, returning it and which of its blocks are held.
    async fn incomplete_road(&self) -> Result<(u64, Option<FullCommitQc>, Vec<bool>)> {
        let mut front = self.unserved_front.subscribe();
        loop {
            front.borrow_and_update();
            let found = {
                let st = self.lock();
                let u = st.unserved.front().filter(|u| !u.complete());
                u.map(|u| {
                    let held = u.blocks.iter().map(Option::is_some).collect();
                    (u.index, u.full.clone(), held)
                })
            };
            if let Some(found) = found {
                return Ok(found);
            }
            front.changed().await.map_err(other)?;
        }
    }

    /// Asks the member on `mux` for the lane blocks of road `index` not
    /// `held`, and for its FullCommitQC unless `full` is known here, keeping
    /// each block as it arrives. Each request has [`ASK_PEER`] to be answered.
    async fn ask(
        &self,
        mux: &Mux,
        index: u64,
        full: Option<FullCommitQc>,
        held: &[bool],
    ) -> Result<()> {
        let full = match full {
            Some(full) => full,
            None => self.ask_full_commit_qc(mux, index).await?,
        };
        for (offset, h) in full.headers.iter().enumerate() {
            let Ok(want) = block_header_hash(h) else {
                continue;
            };
            if held.get(offset).copied().unwrap_or(false) {
                continue;
            }
            let started = Instant::now();
            let got = tokio::time::timeout(ASK_PEER, giga::get_block(mux, index, offset as u64));
            let got = got.await.map_err(other).and_then(|got| got);
            Stats::bump(&self.stats.fetches);
            Stats::add(&self.stats.fetch_nanos, started.elapsed());
            match got {
                Ok(Some(b)) if verify_block(&b, &want).is_ok() => {
                    self.keep_block(index, full.headers.len(), offset, b);
                }
                Ok(_) => Stats::bump(&self.stats.fetch_misses),
                Err(e) => {
                    Stats::bump(&self.stats.fetch_failures);
                    return Err(e);
                }
            }
        }
        let mut st = self.lock();
        if let Some(u) = st.unserved.front_mut().filter(|u| u.index == index) {
            u.blocks.resize(full.headers.len(), None);
            u.full.get_or_insert(full);
        }
        self.serve_known(&mut st);
        Ok(())
    }

    /// Asks the member on `mux` for road `index`'s FullCommitQC, from the
    /// roads it serves.
    async fn ask_full_commit_qc(&self, mux: &Mux, index: u64) -> Result<FullCommitQc> {
        let full = tokio::time::timeout(ASK_PEER, async {
            giga::stream_full_commit_qcs(mux, index)
                .await?
                .recv_msg::<FullCommitQc>()
                .await
        });
        let full = full.await.map_err(other)??;
        let epoch = self
            .epochs
            .epoch(index)
            .ok_or_else(|| other(format!("no committee for road {index}")))?;
        let road = verify_full_commit_qc(&full, &epoch).map_err(other)?;
        if road.index() != index {
            return Err(other(format!(
                "asked for road {index}, got {}",
                road.index()
            )));
        }
        Ok(full)
    }

    /// Keeps lane block `b`, at `offset` among the `len` headers of road
    /// `index`, if that road still waits for a header or lane block.
    fn keep_block(&self, index: u64, len: usize, offset: usize, b: Block) {
        let st = &mut *self.lock();
        let Some(u) = st
            .unserved
            .front_mut()
            .filter(|u| u.index == index && !u.complete())
        else {
            return;
        };
        u.blocks.resize(len, None);
        let size = b.encoded_len();
        if let Some(old) = u.blocks[offset].replace(b) {
            st.unserved_bytes -= old.encoded_len();
        }
        st.unserved_bytes += size;
    }

    /// Queues the roads of the commits log after the last one `served` holds,
    /// as a restart drops the roads that were waiting to be served.
    fn requeue(&self, st: &mut State) {
        let Some(last) = st.qcs.back().and_then(road_of) else {
            return;
        };
        let first = st.qcs.front().and_then(road_of).unwrap_or(last);
        let next = self.lock_served().next().unwrap_or(first);
        let from = next.max((last + 1).saturating_sub(MAX_UNSERVED as u64));
        let mut epoch: Option<Epoch> = None;
        for index in from..=last {
            let road = match st.qcs.iter().find(|q| road_of(q) == Some(index)) {
                Some(qc) => {
                    if epoch.as_ref().is_none_or(|e| index >= e.next_road) {
                        epoch = self.epochs.epoch(index);
                    }
                    served_road(st, epoch.as_ref().unwrap_or(&st.epoch), index, qc)
                }
                None => Unserved {
                    index,
                    full: None,
                    blocks: Vec::new(),
                },
            };
            st.unserved_bytes += road.bytes();
            st.unserved.push_back(road);
        }
        self.serve_known(st);
    }

    async fn take_lane_votes(&self, mux: &Mux, peer: [u8; 32]) -> Result<()> {
        let s = giga::stream_lane_votes(mux).await?;
        loop {
            self.take_lane_vote(peer, &s.recv_msg::<LaneVote>().await?)?;
        }
    }

    fn take_lane_vote(&self, peer: [u8; 32], v: &LaneVote) -> Result<()> {
        if hot::enabled() {
            return v
                .tip_vote
                .as_ref()
                .map_or(Ok(()), |v| self.take_tip_vote(peer, v));
        }
        match (&v.lane_vote, &v.lane_qc) {
            (Some(_), None) => {}
            (None, Some(qc)) => return self.take_lane_qc(peer, qc),
            _ => return Err(other("a lane vote message without one vote or LaneQC")),
        }
        let checked = self.check_lane_vote(v);
        let mut st = self.lock();
        if self.bad_signature(&checked) {
            self.refuse(&mut st, peer, Signed::LaneVote)?;
        }
        self.count(&mut st, v, checked);
        Ok(())
    }

    /// Verifies a peer's lane vote for the current epoch before the state
    /// lock is taken, so that `count` need not.
    fn check_lane_vote(&self, v: &LaneVote) -> Option<Checked<([u8; 32], Hash)>> {
        let committee = self.committee();
        let s = v.lane_vote.as_ref()?;
        let epoch = (*self.view.borrow())?.epoch;
        if s.msg.as_ref().and_then(|m| m.epoch_index) != Some(epoch) {
            return None;
        }
        let signed = lane_vote_signer(s, &committee);
        Some(Checked { committee, signed })
    }

    async fn take_app_votes(&self, mux: &Mux, peer: [u8; 32]) -> Result<()> {
        let s = giga::stream_app_votes(mux).await?;
        loop {
            if let Some(v) = s.recv_msg::<AppVote>().await?.app_vote {
                self.take_app_vote(peer, &v)?;
            }
        }
    }

    fn take_app_vote(&self, peer: [u8; 32], v: &SignedAppVote) -> Result<()> {
        let checked = self.check_app_vote(v);
        let mut st = self.lock();
        if self.bad_signature(&checked) {
            self.refuse(&mut st, peer, Signed::AppVote)?;
        }
        self.count_app_vote(&mut st, v, checked);
        Ok(())
    }

    fn count_app_vote(
        &self,
        st: &mut State,
        v: &SignedAppVote,
        checked: Option<Checked<([u8; 32], AppProposal)>>,
    ) {
        let qc = st.app.push_signed(v, self.current(checked)).ok().flatten();
        self.keep_app_qcs(st, qc);
    }

    /// Verifies a peer's app vote for the current epoch before the state lock
    /// is taken, so that `AppVotes` need not.
    fn check_app_vote(&self, v: &SignedAppVote) -> Option<Checked<([u8; 32], AppProposal)>> {
        let epoch = (*self.view.borrow())?.epoch;
        if v.msg.as_ref().and_then(|m| m.epoch_index) != Some(epoch) {
            return None;
        }
        let committee = self.committee();
        let signed = app_vote_signer(v, &committee);
        Some(Checked { committee, signed })
    }

    /// What `checked` found, if it was verified against the committee still
    /// current. Called under the state lock, which entering an epoch holds
    /// while it replaces the committee.
    fn current<T>(&self, checked: Option<Checked<T>>) -> Option<seth_p2p::verify::Result<T>> {
        checked
            .filter(|k| self.is_current(&k.committee))
            .map(|k| k.signed)
    }

    fn is_current(&self, c: &Arc<Committee>) -> bool {
        Arc::ptr_eq(
            c,
            &self
                .committee
                .read()
                .unwrap_or_else(PoisonError::into_inner),
        )
    }

    /// Whether `checked` found a member's signature that failed, against the
    /// committee still current. Called under the state lock.
    fn bad_signature<T>(&self, checked: &Option<Checked<T>>) -> bool {
        checked.as_ref().is_some_and(|k| {
            k.signed
                .as_ref()
                .is_err_and(seth_p2p::verify::Error::is_bad_signature)
                && self.is_current(&k.committee)
        })
    }

    /// Counts a failed signature `peer` sent in a `what`, failing once more
    /// than `BAD_SIGNATURES` have within a second so that the connection it
    /// came on closes. The peer may connect again.
    fn refuse(&self, st: &mut State, peer: [u8; 32], what: Signed) -> Result<()> {
        Stats::bump(&self.stats.bad_signatures[what as usize]);
        let heard = st.heard.entry(peer).or_default();
        if heard.bad_signatures.add(Instant::now()) {
            return Ok(());
        }
        Err(seth_p2p::serve::refused(format!(
            "more than {BAD_SIGNATURES} bad signatures within a second"
        )))
    }

    /// Takes the AppQCs the member on `mux` serves, so a member that missed
    /// the votes for a road still moves past it.
    async fn take_app_qcs(&self, mux: &Mux) -> Result<()> {
        let next = self.lock().app.next();
        let s = giga::stream_app_qcs(mux, next).await?;
        loop {
            let qc = s.recv_msg::<AppQc>().await?;
            self.take_app_qc(qc);
        }
    }

    /// Drops the app votes for a peer's AppQC's road, once verified against
    /// its epoch, and keeps the AppQC to serve.
    fn take_app_qc(&self, qc: AppQc) {
        let Some(road) = qc.vote.as_ref().and_then(|v| v.road_index) else {
            return;
        };
        let Some(epoch) = self.epochs.epoch(road) else {
            return;
        };
        let mut st = self.lock();
        if road < st.app.next() || verify_app_qc(&qc, &epoch).is_err() {
            return;
        }
        st.app.settle(road);
        self.keep_app_qcs(&st, Some(qc));
    }

    async fn take_commit_qcs(&self, mux: &Mux, peer: [u8; 32]) -> Result<()> {
        let s = giga::stream_commit_qcs(mux).await?;
        loop {
            self.take_commit_qc(peer, s.recv_msg::<CommitQc>().await?)?;
        }
    }

    /// Takes a peer's CommitQC. Unlike votes, it is verified under the state
    /// lock: every peer sends the same one, and the first to verify it
    /// leaves its signatures remembered for the rest.
    fn take_commit_qc(&self, peer: [u8; 32], qc: CommitQc) -> Result<()> {
        let mut st = self.lock();
        let step = match road_of(&qc) {
            Some(road) if road >= st.epoch.next_road => {
                let Some(epoch) = self.epochs.epoch(road) else {
                    return Ok(());
                };
                match verify_commit_qc(&qc, &epoch) {
                    Err(e) if e.is_bad_signature() => {
                        self.refuse(&mut st, peer, Signed::CommitQc)?;
                        None
                    }
                    Err(_) => None,
                    Ok(_) => self.leap(&mut st, epoch, qc)?,
                }
            }
            _ => match st.consensus.on_commit_qc(qc) {
                Ok(step) => Some(step),
                Err(e) if e.is_bad_signature() => {
                    self.refuse(&mut st, peer, Signed::CommitQc)?;
                    None
                }
                Err(_) => None,
            },
        };
        if let Some(step) = step {
            self.handle(&mut st, step)?;
        }
        Ok(())
    }

    async fn send_to(&self, mux: &Mux) -> Result<()> {
        let mut out = self.out.subscribe();
        let s = giga::consensus(mux).await?;
        loop {
            for m in self.persister.last() {
                s.send_msg(&m).await?;
            }
            loop {
                match out.recv().await {
                    Ok(m) => s.send_msg(&m).await?,
                    Err(broadcast::error::RecvError::Lagged(_)) => break,
                    Err(broadcast::error::RecvError::Closed) => return Ok(()),
                }
            }
        }
    }

    /// Takes `peer`'s lane blocks. The peer ends the stream at a block it no
    /// longer holds, so it is reopened once a commit moves the lane past it.
    async fn take_blocks(self: &Arc<Self>, mux: &Mux, lane: LaneId, peer: [u8; 32]) -> Result<()> {
        loop {
            let first = self.lock().lanes.next(&peer).unwrap_or_default();
            let s = giga::stream_lane_proposals(mux, lane.clone(), first).await?;
            while let Ok(m) = s.recv_msg::<LaneProposal>().await {
                if let Some(block) = m.lane_proposal {
                    self.take_block(block).await?;
                }
            }
            loop {
                let mut changed = self.changed.subscribe();
                if self.lock().lanes.next(&peer).unwrap_or_default() > first {
                    break;
                }
                changed.changed().await.map_err(other)?;
            }
        }
    }

    /// Holds a peer's lane block once the blocks before it are held. Its sync
    /// and vote run on their own task, which a dropped peer stream cannot cancel.
    async fn take_block(self: &Arc<Self>, block: SignedBlock) -> Result<()> {
        let checked = Lanes::check(block).map_err(|e| {
            if !e.is_bad_signature() {
                return other(e);
            }
            Stats::bump(&self.stats.bad_signatures[Signed::LaneBlock as usize]);
            seth_p2p::serve::refused(e.to_string())
        })?;
        loop {
            let mut changed = self.changed.subscribe();
            let written = {
                let mut st = self.lock();
                match st.lanes.push_checked(&checked).map_err(other)? {
                    Pushed::Added => {
                        let header = checked.block().msg.as_ref().and_then(|b| b.header.as_ref());
                        let lane = header
                            .and_then(lane_of)
                            .ok_or_else(|| other("block without a lane"))?;
                        let (done, synced) = oneshot::channel();
                        let before = st.syncing.insert(lane, synced);
                        let mut blocks = self.lock_blocks();
                        drop(st);
                        if blocks.rolls_next(&lane) {
                            self.persister.at(Point::LaneRoll)?;
                        }
                        self.persister.at(Point::LaneAppend)?;
                        Some((Self::write(&mut blocks, checked.block())?, before, done))
                    }
                    Pushed::Dropped => return Ok(()),
                    Pushed::Later => None,
                }
            };
            if let Some((written, before, done)) = written {
                let node = self.clone();
                tokio::spawn(async move {
                    if let Some(before) = before {
                        let _ = before.await;
                    }
                    if let Err(e) = node.hold(written).await {
                        tracing::warn!(error = %e, "lane block not held");
                    }
                    drop(done);
                });
                return Ok(());
            }
            changed.changed().await.map_err(other)?;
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

impl Validator for Node {
    async fn lane_proposal(&self, lane: &LaneId, number: u64) -> Result<Option<SignedBlock>> {
        let joined = self
            .lock()
            .epoch
            .committee
            .member(&self.key)
            .map_or(0, |m| m.joined);
        if *lane != lane_id(&self.key, joined) {
            return Ok(None);
        }
        let mut own = self.own_lane.subscribe();
        loop {
            {
                own.borrow_and_update();
                let st = self.lock();
                if st.unsynced != Some(number) {
                    if let Some(b) = st.lanes.block(&self.key, number) {
                        return Ok(Some(b.clone()));
                    }
                    if st.lanes.next(&self.key).is_some_and(|n| number < n) {
                        return Ok(None);
                    }
                }
            }
            own.changed().await.map_err(other)?;
        }
    }

    fn lane_votes(&self) -> Votes<Routed> {
        let new = self.lane_votes.subscribe();
        let st = self.lock();
        let route = |v: &LaneVote| (v.clone(), self.owner_alone(&st, v).map(|(lane, _)| lane));
        Votes {
            held: st.lane_votes.iter().map(route).collect(),
            new,
        }
    }

    fn app_votes(&self) -> Votes<SignedAppVote> {
        let new = self.app_votes.subscribe();
        Votes {
            held: self.lock().app_votes.iter().cloned().collect(),
            new,
        }
    }

    async fn commit_qc(&self, next: u64) -> Result<CommitQc> {
        let mut kept = self.kept_qcs.subscribe();
        loop {
            if *kept.borrow_and_update() > next {
                let st = self.lock();
                if let Some(q) = st
                    .qcs
                    .iter()
                    .find(|q| road_of(q).is_some_and(|i| i >= next))
                {
                    return Ok(q.clone());
                }
            }
            kept.changed().await.map_err(other)?;
        }
    }

    async fn push(&self, from: [u8; 32], msg: ConsensusMsg) -> Result<()> {
        if let Some(Msg::Proposal(_)) = msg.t {
            self.persister.at(Point::Proposal)?;
        }
        let view = *self.view.borrow();
        let checked = msg.t.as_ref().zip(view).map(|(m, view)| {
            let committee = self.committee();
            let signed = seth_p2p::verify::check_signatures(m, &committee, view);
            Checked { committee, signed }
        });
        let mut st = self.lock();
        if self.bad_signature(&checked) {
            self.refuse(&mut st, from, Signed::Consensus)?;
        }
        let heard = st.heard.entry(from).or_default();
        heard.messages[kind(&msg)] += 1;
        heard.last = Some(Instant::now());
        self.deliver(&mut st, from, msg)
    }
}

impl Node {
    /// Lets consensus take up its road and hands it what came meanwhile.
    fn release(&self, st: &mut State) -> Result<()> {
        st.held = None;
        for (from, m) in std::mem::take(&mut st.waiting) {
            self.deliver(st, from, m)?;
        }
        self.bump(st);
        Ok(())
    }

    /// Hands a peer's message to consensus, or keeps it while consensus is held.
    fn deliver(&self, st: &mut State, from: [u8; 32], msg: ConsensusMsg) -> Result<()> {
        if st.held.is_some() {
            keep_waiting(st, from, msg);
            return Ok(());
        }
        // A message for a past view, or a bad one, changes nothing.
        match take(&mut st.consensus, msg.clone()) {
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
                    // Only a post-quantum committee has its tip headers verified.
                    if hot::enabled() {
                        for h in &p.tip_headers {
                            if let (Some(lane), Ok(hash)) = (lane_of(h), block_header_hash(h)) {
                                st.tally.hear(lane, h, hash);
                            }
                        }
                    }
                }
                self.handle(st, step)?
            }
            Some(Err(_)) => {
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

impl serve::Data for Node {
    async fn full_commit_qc(&self, next: u64) -> Result<FullCommitQc> {
        // A road pruned while it is read moves the window on, so look again.
        for _ in 0..3 {
            match self.served(|s| s.full_commit_qc(next)).await? {
                Found::Held(qc) => return Ok(qc),
                Found::OnDisk(disk, index) => {
                    if let Some(road) = read_served(disk, index).await {
                        return Ok(road.qc.clone());
                    }
                }
            }
        }
        self.served(|s| s.held_full_commit_qc(next).cloned()).await
    }

    async fn app_qc(&self, next: u64) -> Result<AppQc> {
        self.served(|s| s.app_qc(next).cloned()).await
    }

    async fn block(&self, pos: &LaneBlockPos) -> Result<Option<Block>> {
        let (Some(index), Some(offset)) = (pos.index, pos.offset) else {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "lane block position without a road or offset",
            ));
        };
        let found = self.lock_served().block(index, offset);
        match found {
            Some(Found::Held(b)) => return Ok(Some(b)),
            Some(Found::OnDisk(disk, index)) => {
                let road = read_served(disk, index).await;
                return Ok(road.and_then(|r| r.block(offset).cloned()));
            }
            None => {}
        }
        // Peers fill a road from the blocks each holds before any serves it.
        let st = self.lock();
        let u = st.unserved.iter().find(|u| u.index == index);
        let b = u.and_then(|u| u.blocks.get(usize::try_from(offset).ok()?)?.clone());
        Ok(b)
    }
}

/// Reads served road `index` from `disk` on a blocking thread.
async fn read_served(disk: Arc<served::Disk>, index: u64) -> Option<Arc<served::Road>> {
    SERVED_READS
        .decode(move || disk.road(index))
        .await
        .flatten()
}

struct ServedReads(Semaphore);

impl ServedReads {
    const fn new() -> Self {
        Self(Semaphore::const_new(MAX_SERVED_READS))
    }

    async fn decode<T: Send + 'static>(
        &'static self,
        decode: impl FnOnce() -> T + Send + 'static,
    ) -> Option<T> {
        let permit = self.0.acquire().await.ok()?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            decode()
        })
        .await
        .ok()
    }
}

/// Serves a node outside the committee on a server mux.
pub async fn serve_node(mux: &Mux, node: Arc<Node>) -> Result<()> {
    serve::serve(mux, node).await
}

/// Serves the committee member `from` on a server mux.
pub async fn serve(mux: &Mux, from: [u8; 32], node: Arc<Node>) -> Result<()> {
    serve_with_transport(mux, from, node, std::future::pending()).await
}

/// Serves a committee member and drives its transport for the same lifetime.
pub async fn serve_with_transport(
    mux: &Mux,
    from: [u8; 32],
    node: Arc<Node>,
    transport: impl Future<Output = Result<()>>,
) -> Result<()> {
    let (cancel, mut cancelled) = watch::channel(());
    let serving = {
        let mut state = node.lock();
        let heard = state.heard.entry(from).or_default();
        if let Some(old) = heard.inbound.replace(cancel.clone()) {
            let _ = old.send(());
        } else {
            heard.connections += 1;
        }
        heard.inbound_serving.upgrade().unwrap_or_else(|| {
            let serving = Arc::new(tokio::sync::Mutex::new(()));
            heard.inbound_serving = Arc::downgrade(&serving);
            serving
        })
    };
    let _connected = Connected {
        node: &node,
        peer: from,
        inbound: Some(cancel),
    };
    let r = tokio::select! {
        biased;
        _ = cancelled.changed() => Ok(()),
        r = async {
            let _serving = serving.lock().await;
            tokio::select! {
                r = serve::serve_validator(mux, from, node.clone()) => r,
                r = transport => r,
            }
        } => r,
    };
    node.ended(r)
}

#[cfg(test)]
mod tests {
    mod crash_matrix;
    mod crash_one;
    use super::*;
    use crate::persister::park_forever;
    use seth_p2p::autobahn::FullTimeoutVote;
    use seth_p2p::giga::{client_config, server_config};
    use seth_p2p::secret::SecretConnection;
    use seth_p2p::verify::{Committee, Member};
    use tokio::task::JoinHandle;

    #[test]
    fn caps_concurrent_served_road_decodes() {
        use std::future::Future;
        use std::task::{Context, Poll, Waker};

        let runtime = tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(9)
            .build()
            .unwrap();
        static READS: ServedReads = ServedReads::new();
        let (started, starts) = std::sync::mpsc::channel();
        let mut releases = Vec::new();
        let mut requests = Vec::new();
        let mut cx = Context::from_waker(Waker::noop());

        {
            let _runtime = runtime.enter();
            for _ in 0..9 {
                let (release, wait) = std::sync::mpsc::channel::<()>();
                let started = started.clone();
                let mut request = Box::pin(READS.decode(move || {
                    started.send(()).unwrap();
                    let _ = wait.recv();
                }));
                assert_eq!(request.as_mut().poll(&mut cx), Poll::Pending);
                requests.push(request);
                releases.push(release);
            }

            drop(requests.remove(0));
            assert_eq!(
                requests.last_mut().unwrap().as_mut().poll(&mut cx),
                Poll::Pending
            );
        }

        drop(requests);
        drop(releases);
        drop(started);
        assert_eq!(starts.into_iter().count(), 8);
    }

    /// Connects member `from` to `b`, returning its mux and the tasks that
    /// serve the connection.
    async fn dial(from: [u8; 32], b: Arc<Node>) -> (Mux, Vec<JoinHandle<()>>) {
        let (x, y) = tokio::io::duplex(1 << 20);
        let (x, y) = tokio::join!(SecretConnection::new(x), SecretConnection::new(y));
        let (x, y) = (x.unwrap(), y.unwrap());
        let (client, server) = (Mux::new(client_config()), Mux::new(server_config()));
        let (c, s) = (client.clone(), server.clone());
        let tasks = vec![
            tokio::spawn(async move { drop(c.run(x.reader, x.writer).await) }),
            tokio::spawn(async move { drop(s.run(y.reader, y.writer).await) }),
            tokio::spawn(async move { drop(serve(&server, from, b).await) }),
        ];
        (client, tasks)
    }

    /// Connects `a` to `b`, returning the tasks that serve the connection.
    async fn link(a: Arc<Node>, b: Arc<Node>) -> Vec<JoinHandle<()>> {
        let kb = b.key;
        let (client, mut tasks) = dial(a.key, b).await;
        tasks.push(tokio::spawn(
            async move { drop(a.run_peer(client, kb).await) },
        ));
        tasks
    }

    /// Connects a node outside the committee to `member`, returning its mux
    /// and the tasks that serve the connection.
    async fn outsider(member: Arc<Node>) -> (Mux, Vec<JoinHandle<()>>) {
        let (x, y) = tokio::io::duplex(1 << 20);
        let (x, y) = tokio::join!(SecretConnection::new(x), SecretConnection::new(y));
        let (x, y) = (x.unwrap(), y.unwrap());
        let (client, server) = (Mux::new(client_config()), Mux::new(server_config()));
        let (c, s) = (client.clone(), server.clone());
        let tasks = vec![
            tokio::spawn(async move { drop(c.run(x.reader, x.writer).await) }),
            tokio::spawn(async move { drop(s.run(y.reader, y.writer).await) }),
            tokio::spawn(async move { drop(serve_node(&server, member).await) }),
        ];
        (client, tasks)
    }

    /// Links `node` both ways with each of `others` and runs it.
    async fn join(node: &Arc<Node>, others: &[Arc<Node>]) -> Vec<JoinHandle<()>> {
        let mut tasks = Vec::new();
        for o in others.iter().filter(|o| o.key != node.key) {
            tasks.extend(link(node.clone(), o.clone()).await);
            tasks.extend(link(o.clone(), node.clone()).await);
        }
        let n = node.clone();
        tasks.push(tokio::spawn(async move { drop(n.run().await) }));
        tasks
    }

    /// Held by each test running a committee, so they don't starve each other.
    static COMMITTEE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    /// Epochs of `len` roads, all run by one committee.
    #[derive(Clone)]
    struct Every(u64, Committee);

    impl Epochs for Every {
        fn epoch(&self, road: u64) -> Option<Epoch> {
            let index = road / self.0;
            Some(Epoch {
                index,
                first_road: index * self.0,
                next_road: (index + 1) * self.0,
                committee: self.1.clone(),
            })
        }
    }

    struct Net {
        epochs: Arc<Every>,
        genesis: Timestamp,
        seeds: Vec<[u8; 32]>,
        dirs: Vec<PathBuf>,
        _temp: Option<tempfile::TempDir>,
        pace: Duration,
        view_timeout: Duration,
        /// Whether each member sends its lane votes to the lane's owner alone.
        to_owner: [bool; 4],
        served_bytes: usize,
        served_disk_roads: u64,
    }

    impl Net {
        fn new() -> Self {
            Self::with_epochs(1 << 20)
        }

        /// A committee whose epochs are `len` roads long.
        fn with_epochs(len: u64) -> Self {
            let seeds: Vec<[u8; 32]> = (1..=4).map(|i| [i; 32]).collect();
            let members = seeds
                .iter()
                .map(|s| Member {
                    key: ed25519::public(s),
                    joined: 0,
                    weight: 1,
                })
                .collect();
            let now = SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap();
            Self {
                epochs: Arc::new(Every(len, Committee::new(members).unwrap())),
                genesis: Timestamp {
                    seconds: Some(now.as_secs() as i64),
                    nanos: Some(0),
                },
                dirs: Vec::new(),
                _temp: None,
                seeds,
                pace: Duration::ZERO,
                view_timeout: Duration::from_secs(2),
                to_owner: [false; 4],
                served_bytes: usize::MAX,
                served_disk_roads: u64::MAX,
            }
            .in_temp()
        }

        /// Puts the members' directories on tmpfs where there is one: the
        /// members share one disk here, so syncing it for every vote of each
        /// would pace the roads at the disk's rate rather than consensus's.
        fn in_temp(mut self) -> Self {
            let temp = tempfile::tempdir_in("/dev/shm")
                .or_else(|_| tempfile::tempdir())
                .unwrap();
            self.dirs = (0..self.seeds.len())
                .map(|i| temp.path().join(i.to_string()))
                .collect();
            self._temp = Some(temp);
            self
        }

        /// The committee of `with_epochs(len)`, its members' directories
        /// under `base` and its genesis at `seconds`.
        fn at(len: u64, base: &std::path::Path, seconds: i64) -> Self {
            let mut net = Self::with_epochs(len);
            net.dirs = (0..net.seeds.len())
                .map(|i| base.join(i.to_string()))
                .collect();
            net.genesis.seconds = Some(seconds);
            net._temp = None;
            net
        }

        /// Opens member `i` from its directory.
        fn open(&self, i: usize) -> Arc<Node> {
            Node::open(self.config(i)).unwrap()
        }

        fn config(&self, i: usize) -> Config {
            Config {
                seed: self.seeds[i],
                dir: self.dirs[i].clone(),
                epochs: self.epochs.clone(),
                start: 0,
                genesis: self.genesis.clone(),
                view_timeout: self.view_timeout,
                lane_votes_to_owner: self.to_owner[i],
                road_interval: self.pace,
                limits: Limits {
                    txs: 100,
                    gas_wanted: u64::MAX,
                    gas_estimated: u64::MAX,
                },
                mempool: 1000,
                tick: Duration::from_millis(20),
                served_bytes: self.served_bytes,
                served_disk_roads: self.served_disk_roads,
                served_disk_bytes: u64::MAX,
            }
        }
    }

    /// Waits for `n` to finalise `road` or a later one.
    async fn reach(n: &Node, road: u64) -> CommitQc {
        tokio::time::timeout(Duration::from_secs(60), n.commit_qc(road))
            .await
            .unwrap_or_else(|_| panic!("road {road} is finalised"))
            .unwrap()
    }

    /// Where `qc` leaves `lane`: the next block number a road may take.
    fn lane_next(qc: &CommitQc, lane: [u8; 32]) -> u64 {
        let header = qc.vote.as_ref().and_then(|v| v.header.as_ref());
        lane_range(header, (lane, 0)).unwrap().1
    }

    /// Whether the road `qc` finalises takes new blocks from `lane`.
    fn extends(qc: &CommitQc, lane: [u8; 32]) -> bool {
        let header = qc.vote.as_ref().and_then(|v| v.header.as_ref());
        let (first, next, _) = lane_range(header, (lane, 0)).unwrap();
        first < next
    }

    /// Keeps `node`'s mempool fed with distinct transactions.
    fn feed(node: Arc<Node>) -> JoinHandle<()> {
        feed_every(node, Duration::from_millis(100))
    }

    /// Keeps `node`'s mempool fed with a distinct transaction every `every`.
    fn feed_every(node: Arc<Node>, every: Duration) -> JoinHandle<()> {
        tokio::spawn(async move {
            for i in 0u64..=u64::MAX {
                let mut sender = [0; 20];
                sender[..8].copy_from_slice(&i.to_be_bytes());
                let tx = Tx {
                    raw: i.to_be_bytes().to_vec(),
                    sender,
                    nonce: 0,
                    gas_wanted: 21_000,
                    gas_estimated: 21_000,
                    cost: [0; 32],
                    ..Default::default()
                };
                let _ = node.submit(tx, 0, U256::ZERO, node.index(), false);
                tokio::time::sleep(every).await;
            }
        })
    }

    /// Stops the last member of `up` and waits until nothing holds it.
    async fn stop_last(up: &mut Vec<(Arc<Node>, Vec<JoinHandle<()>>)>) {
        let (gone, tasks) = up.pop().unwrap();
        for t in tasks {
            t.abort();
            let _ = t.await;
        }
        // Wake what it still serves, so those tasks see their connections closed.
        while Arc::strong_count(&gone) > 1 {
            gone.changed.send_modify(|n| *n += 1);
            gone.kept_qcs.send_modify(|_| ());
            gone.own_lane.send_modify(|_| ());
            gone.unserved_front.send_modify(|_| ());
            gone.served_changed.send_modify(|n| *n += 1);
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// Opens and runs members `ids`, each linked with the ones before it.
    async fn start(
        net: &Net,
        ids: std::ops::Range<usize>,
    ) -> Vec<(Arc<Node>, Vec<JoinHandle<()>>)> {
        let mut up: Vec<(Arc<Node>, Vec<JoinHandle<()>>)> = Vec::new();
        for i in ids {
            let n = net.open(i);
            let others: Vec<_> = up.iter().map(|(o, _)| o.clone()).collect();
            let tasks = join(&n, &others).await;
            up.push((n, tasks));
        }
        up
    }

    /// Votes for each road `n` finalises, as an executor would.
    fn execute(n: Arc<Node>) -> JoinHandle<()> {
        tokio::spawn(async move {
            let mut next = 0;
            while let Ok(q) = n.commit_qc(next).await {
                let road = road_of(&q).unwrap();
                for r in next..=road {
                    n.executed(r, |_| 1);
                    n.app_vote(r, [5; 32]);
                }
                next = road + 1;
            }
        })
    }

    /// Runs members `ids` under load, each executing what it finalises.
    async fn start_loaded(
        net: &Net,
        ids: std::ops::Range<usize>,
    ) -> Vec<(Arc<Node>, Vec<JoinHandle<()>>)> {
        start_fed(net, ids, Duration::from_millis(100)).await
    }

    /// Runs members `ids`, each fed a transaction every `every` and executing
    /// what it finalises.
    async fn start_fed(
        net: &Net,
        ids: std::ops::Range<usize>,
        every: Duration,
    ) -> Vec<(Arc<Node>, Vec<JoinHandle<()>>)> {
        let mut up = start(net, ids).await;
        for (n, tasks) in &mut up {
            tasks.extend([feed_every(n.clone(), every), execute(n.clone())]);
        }
        up
    }

    /// The roads `n` finalises in ten seconds.
    async fn rate(n: &Node) -> u64 {
        let from = n.index();
        tokio::time::sleep(Duration::from_secs(10)).await;
        n.index() - from
    }

    /// With one of four members down, a view it leads ends as soon as the
    /// others time it out, so they keep finalising at close to the full rate.
    /// Timed, so run alone. Fed fast enough that leaders always have lane
    /// blocks to propose, so the rate counts what the members can finalise
    /// rather than how often transactions arrive.
    #[ignore]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn three_of_four_members_keep_the_full_rate() {
        let _one = COMMITTEE.lock().await;
        let net = Net::new();
        let mut up = start_fed(&net, 0..4, Duration::from_millis(10)).await;
        reach(&up[0].0, 20).await;
        let all = rate(&up[0].0).await;
        stop_last(&mut up).await;
        let three = rate(&up[0].0).await;
        assert!(
            three * 5 >= all * 4,
            "{three} roads with one member down, {all} with all up"
        );
    }

    /// A member back after the others finalised hundreds of roads without it
    /// catches up, and then makes up a quorum with two of them: its consensus
    /// and app votes count again.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_member_back_from_an_outage_rejoins_cleanly() {
        let _one = COMMITTEE.lock().await;
        let net = Net::new();
        let mut up = start_loaded(&net, 0..4).await;
        reach(&up[0].0, 20).await;
        stop_last(&mut up).await;
        reach(&up[0].0, up[0].0.index() + 300).await;
        let back = net.open(3);
        // Its links are each other member's tasks, so stopping one ends them.
        for (o, tasks) in &mut up {
            tasks.extend(link(back.clone(), o.clone()).await);
            tasks.extend(link(o.clone(), back.clone()).await);
        }
        let n = back.clone();
        let _back = [
            tokio::spawn(async move { drop(n.run().await) }),
            feed(back.clone()),
            execute(back.clone()),
        ];
        reach(&back, up[0].0.index() + 3).await;
        stop_last(&mut up).await;
        let head = up[0].0.index();
        reach(&up[0].0, head + 20).await;
        let checked = tokio::time::timeout(Duration::from_secs(30), async {
            while up[0].0.lock().app.next() <= head {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        });
        checked
            .await
            .expect("roads finalised with the member back get AppQCs");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_member_back_after_its_peers_dropped_its_app_qcs_votes_at_once() {
        let _one = COMMITTEE.lock().await;
        let mut net = Net::new();
        net.served_bytes = 1;
        net.served_disk_roads = 64;
        let mut up = start_loaded(&net, 0..4).await;
        reach(&up[0].0, 20).await;
        stop_last(&mut up).await;
        let gone = up[0].0.index();
        while up[0].0.index() < gone + crate::served::KEEP_APP_QCS as u64 + 64 {
            reach(&up[0].0, up[0].0.index() + 100).await;
        }
        let first = up[0].0.lock_served().app_qc(gone).cloned();
        let first = first.and_then(|q| q.vote?.road_index).unwrap();
        assert!(
            first > gone + 1,
            "peers still hold AppQCs from road {first}"
        );
        let back = net.open(3);
        let head = up[0].0.index();
        for (o, tasks) in &mut up {
            tasks.extend(link(back.clone(), o.clone()).await);
            tasks.extend(link(o.clone(), back.clone()).await);
        }
        let n = back.clone();
        let _back = [
            tokio::spawn(async move { drop(n.run().await) }),
            feed(back.clone()),
            execute(back.clone()),
        ];
        let caught_up = tokio::time::timeout(Duration::from_secs(30), async {
            while back.lock().app.next() <= head {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });
        caught_up
            .await
            .expect("the member's roads without an AppQC reach the head");
        let behind = up[0].0.index() - head;
        let max = crate::app::MAX_HELD as u64 / 2;
        assert!(behind < max, "caught up {behind} roads after the head");
        stop_last(&mut up).await;
        let head = up[0].0.index();
        reach(&up[0].0, head + 20).await;
        let checked = tokio::time::timeout(Duration::from_secs(30), async {
            while up[0].0.lock().app.next() <= head {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        });
        checked
            .await
            .expect("roads finalised with the member back get AppQCs");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn members_carry_on_into_later_epochs() {
        let _one = COMMITTEE.lock().await;
        let net = Net::with_epochs(2);
        let up = start(&net, 0..4).await;
        let _feeds: Vec<_> = up.iter().map(|(n, _)| feed(n.clone())).collect();
        for (n, _) in &up {
            let qc = reach(n, 4).await;
            let header = qc.vote.as_ref().and_then(|v| v.header.as_ref()).unwrap();
            assert_eq!(header.epoch_index, Some(header.index.unwrap() / 2));
        }
    }

    #[test]
    fn paces_turns_after_a_burst() {
        let interval = Duration::from_millis(100);
        let mut pace = Pace {
            interval,
            due: None,
        };
        let t = Instant::now();
        let waits: Vec<_> = (0..7).map(|_| pace.reserve(t) - t).collect();
        let burst = vec![Duration::ZERO; PACE_BURST as usize];
        assert_eq!(waits, [burst, vec![interval, interval * 2]].concat());
        let later = t + interval * 20;
        assert_eq!(pace.reserve(later), later);
        let mut free = Pace {
            interval: Duration::ZERO,
            due: None,
        };
        assert!((0..10).all(|_| free.reserve(t) == t));
    }

    #[test]
    fn consensus_waits_out_the_road_interval() {
        let mut net = Net::new();
        net.pace = Duration::from_secs(3600);
        let n = net.open(0);
        let mut st = n.lock();
        let lane_ranges: Vec<_> = net
            .seeds
            .iter()
            .map(|s| seth_p2p::autobahn::LaneRange {
                first: Some(0),
                next: Some(0),
                last_hash: Some(Hash::default().to_vec()),
                lane_id: Some(lane_id(&ed25519::public(s), 0)),
            })
            .collect();
        let qc = |index| CommitQc {
            vote: Some(seth_p2p::autobahn::CommitVote {
                header: Some(seth_p2p::autobahn::RoadBlockHeader {
                    index: Some(index),
                    lane_ranges: lane_ranges.clone(),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        for i in 0..u64::from(PACE_BURST) {
            n.committed(&mut st, qc(i)).unwrap();
            assert!(st.held.is_none());
        }
        n.committed(&mut st, qc(5)).unwrap();
        assert!(st.held.is_some());
        let timeout = || ConsensusMsg {
            t: Some(Msg::TimeoutVote(Default::default())),
        };
        for from in [[1; 32], [1; 32], [2; 32]] {
            n.deliver(&mut st, from, timeout()).unwrap();
        }
        assert_eq!(st.waiting.len(), 2);
        n.release(&mut st).unwrap();
        // Counted where they arrive, so not again when held ones are released.
        assert!(st.heard.is_empty());
        assert!(st.held.is_none() && st.waiting.is_empty());
        assert_eq!(st.refused.len(), 2);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn votes_finalise_lane_blocks_in_later_epochs() {
        let _one = COMMITTEE.lock().await;
        const EPOCH: u64 = 2;
        let net = Net::with_epochs(EPOCH);
        let up = start(&net, 0..4).await;
        let _feeds: Vec<_> = up.iter().map(|(n, _)| feed(n.clone())).collect();
        let (n, lane) = (&up[0].0, up[0].0.key);
        let first = reach(n, 4).await;
        // Empty roads need no new lane block, so wait for a road of a later
        // epoch that itself takes one.
        let moved = async {
            let mut road = (road_of(&first).unwrap() / EPOCH + 1) * EPOCH;
            loop {
                let qc = reach(n, road).await;
                if extends(&qc, lane) {
                    break;
                }
                road = road_of(&qc).unwrap() + 1;
            }
        };
        tokio::time::timeout(Duration::from_secs(60), moved)
            .await
            .expect("a later epoch finalises a lane block");
    }

    /// A peer waiting for a member's next lane block gets it once the member
    /// produces and syncs it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_lane_proposal_waiter_wakes_for_the_next_block() {
        let _one = COMMITTEE.lock().await;
        let net = Net::new();
        let up = start(&net, 0..4).await;
        let n = up[0].0.clone();
        let lane = lane_id(&n.key, 0);
        let waiting = tokio::spawn({
            let n = n.clone();
            async move { n.lane_proposal(&lane, 0).await }
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!waiting.is_finished());
        let tx = Tx {
            raw: vec![7],
            sender: [7; 20],
            nonce: 0,
            gas_wanted: 21_000,
            gas_estimated: 21_000,
            cost: [0; 32],
            ..Default::default()
        };
        assert!(n.submit(tx, 0, U256::ZERO, 0, false).is_ok());
        let block = tokio::time::timeout(Duration::from_secs(10), waiting)
            .await
            .expect("the waiter wakes")
            .unwrap()
            .unwrap()
            .expect("the block is served");
        let header = block.msg.and_then(|b| b.header).unwrap();
        assert_eq!(header.block_number, Some(0));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn four_members_finalise_a_lane_block() {
        let _one = COMMITTEE.lock().await;
        let net = Net::new();
        let up = start(&net, 0..4).await;
        let tx = Tx {
            raw: vec![7],
            sender: [7; 20],
            nonce: 0,
            gas_wanted: 21_000,
            gas_estimated: 21_000,
            cost: [0; 32],
            ..Default::default()
        };
        assert!(up[0].0.submit(tx, 0, U256::ZERO, 0, false).is_ok());
        let lane = up[0].0.key;
        let stats = up[0].0.stats();
        for (n, _) in &up {
            let mut next = 0;
            loop {
                let qc = reach(n, next).await;
                next = road_of(&qc).unwrap() + 1;
                if lane_next(&qc, lane) > 0 {
                    break;
                }
            }
        }
        assert_eq!(stats.lane_blocks.load(Relaxed), 1);
        assert_eq!(stats.lane_blocks_final.load(Relaxed), 1);
        assert!(stats.roads.load(Relaxed) > 0);
    }

    /// Lane blocks finalise when every member sends its lane votes to the
    /// lane's owner alone, and when only two of the four do.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn lane_votes_sent_to_the_owner_alone_finalise_lane_blocks() {
        let _one = COMMITTEE.lock().await;
        for to_owner in [[true; 4], [true, true, false, false]] {
            let mut net = Net::new();
            net.to_owner = to_owner;
            let up = start(&net, 0..4).await;
            for (i, (n, _)) in up.iter().enumerate() {
                let tx = Tx {
                    raw: vec![7],
                    sender: [i as u8; 20],
                    nonce: 0,
                    gas_wanted: 21_000,
                    gas_estimated: 21_000,
                    cost: [0; 32],
                    ..Default::default()
                };
                assert!(n.submit(tx, 0, U256::ZERO, 0, false).is_ok());
            }
            for (n, _) in &up {
                let mut next = 0;
                loop {
                    let qc = reach(n, next).await;
                    next = road_of(&qc).unwrap() + 1;
                    if up.iter().all(|(o, _)| lane_next(&qc, o.key) > 0) {
                        break;
                    }
                }
            }
            for (_, tasks) in up {
                tasks.iter().for_each(JoinHandle::abort);
            }
        }
    }

    /// Votes for `header` as `n` would once it holds the block.
    fn vote_for(n: &Node, header: &BlockHeader) {
        let mut st = n.lock();
        let v = st.lanes.vote(header, st.epoch.index);
        n.vote(&mut st, v);
    }

    /// A vote for a peer's lane goes to that peer alone, and to every member
    /// once a view timeout passes with no LaneQC held for the block.
    #[tokio::test]
    async fn a_vote_its_lane_s_owner_leaves_unanswered_goes_to_every_member() {
        let mut net = Net::new();
        net.to_owner = [true; 4];
        net.view_timeout = Duration::from_millis(50);
        let (n, owner) = (net.open(0), net.open(1));
        let mut sent = n.lane_votes.subscribe();
        vote_for(&n, &lane_header(&owner));
        assert_eq!(sent.try_recv().unwrap().1, Some(owner.key));
        assert_eq!(n.lane_votes().held[0].1, Some(owner.key));
        n.send_overdue(&mut n.lock());
        assert!(sent.try_recv().is_err());

        tokio::time::sleep(net.view_timeout).await;
        n.send_overdue(&mut n.lock());
        let (again, to) = sent.try_recv().unwrap();
        assert_eq!((again.lane_vote.is_some(), to), (true, None));
        assert_eq!(n.lane_votes().held[0].1, None);
        n.send_overdue(&mut n.lock());
        assert!(sent.try_recv().is_err());

        // The owner's vote for its own block goes the same way.
        let mut sent = owner.lane_votes.subscribe();
        vote_for(&owner, &lane_header(&owner));
        assert_eq!(sent.try_recv().unwrap().1, Some(owner.key));
        tokio::time::sleep(net.view_timeout).await;
        owner.send_overdue(&mut owner.lock());
        let (again, to) = sent.try_recv().unwrap();
        assert_eq!((again.lane_vote.is_some(), to), (true, None));
    }

    /// A lane's owner sends every member the LaneQC it forms. A member that
    /// takes it, whichever way it sends its own votes, holds it to propose.
    /// Once a view timeout passes with the block not finalised, it sends
    /// every member that LaneQC and not its vote.
    #[tokio::test]
    async fn a_member_keeps_the_lane_qc_its_owner_sends() {
        let mut net = Net::new();
        net.to_owner = [true, true, false, true];
        net.view_timeout = Duration::from_millis(50);
        let (owner, voter, other) = (net.open(0), net.open(1), net.open(2));
        let header = lane_header(&owner);
        vote_for(&owner, &header);
        vote_for(&voter, &header);
        let vote = voter.lane_votes().held.remove(0).0;
        let mut sent = owner.lane_votes.subscribe();
        owner.take_lane_vote(voter.key, &vote).unwrap();
        let (qc, to) = sent.try_recv().unwrap();
        assert_eq!(
            (qc.lane_vote.is_none(), qc.lane_qc.is_some(), to),
            (true, true, None)
        );

        for n in [&voter, &other] {
            n.take_lane_vote(owner.key, &qc).unwrap();
            assert!(n.lock().tally.usable().contains_key(&owner.key));
        }
        let mut sent = voter.lane_votes.subscribe();
        tokio::time::sleep(net.view_timeout).await;
        voter.send_overdue(&mut voter.lock());
        assert_eq!(sent.try_recv().unwrap(), (qc.clone(), None));
        assert!(sent.try_recv().is_err());
        // A member that connects later gets it too.
        assert!(voter.lane_votes().held.contains(&(qc.clone(), None)));

        // The owner sent its LaneQC already and holds it once.
        let mut sent = owner.lane_votes.subscribe();
        owner.send_overdue(&mut owner.lock());
        assert!(sent.try_recv().is_err());
        let held = owner.lane_votes().held;
        assert_eq!(held.iter().filter(|v| **v == (qc.clone(), None)).count(), 1);
    }

    /// A member whose vote went to every member sends them the LaneQC it
    /// takes later, once, and one that held the LaneQC in time does not.
    #[tokio::test]
    async fn a_lane_qc_taken_after_the_vote_went_to_every_member_goes_too() {
        let mut net = Net::new();
        net.to_owner = [true; 4];
        net.view_timeout = Duration::from_millis(50);
        let (owner, voter, late) = (net.open(0), net.open(1), net.open(2));
        let header = lane_header(&owner);
        for n in [&owner, &voter, &late] {
            vote_for(n, &header);
        }
        let vote = voter.lane_votes().held.remove(0).0;
        let mut sent = owner.lane_votes.subscribe();
        owner.take_lane_vote(voter.key, &vote).unwrap();
        let qc = sent.try_recv().unwrap().0;

        let mut sent = late.lane_votes.subscribe();
        tokio::time::sleep(net.view_timeout).await;
        late.send_overdue(&mut late.lock());
        assert!(sent.try_recv().unwrap().0.lane_vote.is_some());
        for _ in 0..2 {
            late.take_lane_vote(owner.key, &qc).unwrap();
        }
        assert_eq!(sent.try_recv().unwrap(), (qc.clone(), None));
        assert!(sent.try_recv().is_err());
        assert!(late.lane_votes().held.contains(&(qc.clone(), None)));

        let mut sent = voter.lane_votes.subscribe();
        voter.take_lane_vote(owner.key, &qc).unwrap();
        assert!(sent.try_recv().is_err());
    }

    /// A LaneQC of the next epoch is kept until the member enters it.
    #[tokio::test]
    async fn a_lane_qc_of_the_next_epoch_is_kept_until_it_is_entered() {
        let net = Net::new();
        let (owner, voter, n) = (net.open(0), net.open(1), net.open(2));
        let header = lane_header(&owner);
        let index = n.lock().epoch.index;
        let votes = [&owner, &voter].map(|m| m.lock().lanes.vote(&header, index + 1));
        let [a, b] = votes.map(|v| v.lane_vote.unwrap());
        let qc = LaneQc {
            sigs: vec![a.sig.unwrap(), b.sig.unwrap()],
            vote: a.msg,
        };
        n.take_lane_qc(owner.key, &qc).unwrap();
        let mut st = n.lock();
        assert!(!st.tally.usable().contains_key(&owner.key));
        st.epoch.index += 1;
        n.revote(&mut st);
        assert!(st.tally.usable().contains_key(&owner.key));
        assert!(st.early_qcs.is_empty());
    }

    /// A lane vote message must hold a vote or a LaneQC and not both, and a
    /// LaneQC whose signatures fail counts against the peer that sent it.
    #[tokio::test]
    async fn a_lane_vote_message_holds_one_vote_or_one_valid_lane_qc() {
        let net = Net::new();
        let (owner, voter, n) = (net.open(0), net.open(1), net.open(2));
        let header = lane_header(&owner);
        vote_for(&owner, &header);
        vote_for(&voter, &header);
        let vote = voter.lane_votes().held.remove(0).0;
        owner.take_lane_vote(voter.key, &vote).unwrap();
        let mut qc = owner.lock().tally.usable().remove(&owner.key).unwrap();
        let both = LaneVote {
            lane_qc: Some(qc.clone()),
            ..vote
        };
        assert!(n.take_lane_vote(owner.key, &both).is_err());
        assert!(n.take_lane_vote(owner.key, &LaneVote::default()).is_err());

        qc.sigs[0].sig = Some(vec![1; 64]);
        let forged = LaneVote {
            lane_vote: None,
            lane_qc: Some(qc),
            tip_vote: None,
        };
        let before = bad_signatures(&n).0[Signed::LaneVote as usize];
        n.take_lane_vote(owner.key, &forged).unwrap();
        assert_eq!(bad_signatures(&n).0[Signed::LaneVote as usize], before + 1);
        assert!(n.lock().tally.usable().is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_committee_with_nothing_to_do_finalises_empty_roads() {
        let _one = COMMITTEE.lock().await;
        let net = Net::new();
        let up = start(&net, 0..4).await;
        reach(&up[0].0, 0).await;
        let stats = up[0].0.stats();
        let timed_out = stats.views_timed_out.load(Relaxed);
        tokio::time::timeout(Duration::from_secs(30), reach(&up[0].0, 5))
            .await
            .expect("empty roads finalise");
        assert_eq!(stats.lane_blocks.load(Relaxed), 0);
        assert_eq!(stats.views_timed_out.load(Relaxed), timed_out);
    }

    /// With no AppQC, members stop at the roads sei-tendermint's data state
    /// holds, and go on once one forms.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn members_wait_for_an_app_qc_after_a_hundred_roads() {
        let _one = COMMITTEE.lock().await;
        let net = Net::new();
        let up = start(&net, 0..4).await;
        let _feeds: Vec<_> = up.iter().map(|(n, _)| feed(n.clone())).collect();
        reach(&up[0].0, MAX_ROAD_BLOCKS - 2).await;
        tokio::time::sleep(Duration::from_secs(3)).await;
        let held = up.iter().map(|(n, _)| n.index()).max().unwrap();
        assert!(held <= MAX_ROAD_BLOCKS + 1, "finalised up to road {held}");
        for (n, _) in &up[..3] {
            for road in 0..=50 {
                n.app_vote(road, [5; 32]);
            }
        }
        reach(&up[0].0, MAX_ROAD_BLOCKS + 20).await;
    }

    #[test]
    fn members_wait_for_an_app_qc_past_the_aggregate_lane_buffer() {
        use seth_p2p::autobahn::{CommitVote, LaneRange, RoadBlockHeader};
        let net = Net::new();
        let n = net.open(0);
        let qc = |index, first, next| {
            let ranges = net.seeds.iter().map(|s| LaneRange {
                first: Some(first),
                next: Some(next),
                last_hash: Some(vec![0; 32]),
                lane_id: Some(lane_id(&ed25519::public(s), 0)),
            });
            CommitQc {
                vote: Some(CommitVote {
                    header: Some(RoadBlockHeader {
                        index: Some(index),
                        lane_ranges: ranges.collect(),
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            }
        };
        let mut st = n.lock();
        st.epoch.committee = st
            .epoch
            .committee
            .clone()
            .with_lane_limits(LaneLimits::new(4, 8).unwrap());
        st.qcs.extend([qc(0, 0, 4), qc(1, 4, 8), qc(2, 8, 8)]);
        assert!(room(&st, 3));
        st.qcs.push_back(qc(3, 8, 9));
        assert!(!room(&st, 4));
        st.app.prune(1);
        assert!(room(&st, 4));
    }

    /// A reopened member counts the roads without an AppQC from the AppQCs
    /// it served, not from the first road, which no vote would come for.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_reopened_member_counts_from_the_app_qcs_it_served() {
        let _one = COMMITTEE.lock().await;
        let net = Net::new();
        let mut up = start_loaded(&net, 0..4).await;
        let checked = tokio::time::timeout(Duration::from_secs(60), async {
            while up[3].0.lock().app.next() <= MAX_ROAD_BLOCKS {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        });
        checked.await.expect("roads get AppQCs");
        stop_last(&mut up).await;
        let back = net.open(3);
        let next = back.lock().app.next();
        assert!(next > MAX_ROAD_BLOCKS, "counts from road {next}");
    }

    /// Votes for each road `n` finalises from `from` on, as an executor
    /// would, but for `held`, whose vote waits for the four roads after it.
    fn execute_from(n: Arc<Node>, from: u64, held: u64) -> JoinHandle<()> {
        tokio::spawn(async move {
            let mut next = from;
            while let Ok(q) = n.commit_qc(next).await {
                let road = road_of(&q).unwrap();
                for r in next..=road {
                    if r != held {
                        n.app_vote(r, [5; 32]);
                    }
                    if held.checked_add(4) == Some(r) {
                        n.app_vote(held, [5; 32]);
                    }
                }
                next = road + 1;
            }
        })
    }

    /// An AppQC formed after a later road's leaves its road without one on
    /// disk, so a committee restarted together moves past that road only if
    /// each member votes for it again, from the road its sync reports.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_committee_restarted_together_votes_again_for_a_gap_in_its_app_qcs() {
        let _one = COMMITTEE.lock().await;
        let net = Net::new();
        let held = 30;
        let mut up = start(&net, 0..4).await;
        for (n, tasks) in &mut up {
            tasks.extend([feed(n.clone()), execute_from(n.clone(), 0, held)]);
        }
        let formed = tokio::time::timeout(Duration::from_secs(60), async {
            while up.iter().any(|(n, _)| n.lock().app.next() <= held + 4) {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        });
        formed.await.expect("roads get AppQCs");
        // As a follower's save does, from the first road it still holds.
        let from: Vec<_> = up.iter().map(|(n, _)| n.sync_app_qcs(held - 10)).collect();
        while !up.is_empty() {
            stop_last(&mut up).await;
        }
        let mut up = start(&net, 0..4).await;
        for ((n, tasks), from) in up.iter_mut().zip(from) {
            let from = from.unwrap();
            tasks.extend([feed(n.clone()), execute_from(n.clone(), from, u64::MAX)]);
        }
        let head = up[0].0.index();
        let checked = tokio::time::timeout(Duration::from_secs(30), async {
            while up.iter().any(|(n, _)| n.lock().app.next() <= head) {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        });
        checked
            .await
            .expect("the restarted committee forms the AppQC missing on disk");
    }

    /// A member that missed a road's app votes moves past it once a peer
    /// serves its AppQC.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_member_takes_the_app_qcs_its_peers_serve() {
        let _one = COMMITTEE.lock().await;
        let net = Net::new();
        let (n, peer) = (net.open(0), net.open(1));
        let road = 50;
        let epoch = n.epochs.epoch(road).unwrap();
        let mut votes = AppVotes::new(epoch.clone(), road, u64::MAX);
        let qc = net.seeds[..3]
            .iter()
            .find_map(|s| {
                votes
                    .push(&app::vote(s, epoch.index, road, [5; 32]))
                    .unwrap()
            })
            .unwrap();
        peer.keep_app_qcs(&peer.lock(), Some(qc));
        n.lock().app.prune(road);
        let _tasks = link(n.clone(), peer).await;
        let moved = async {
            while n.lock().app.next() <= road {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(10), moved)
            .await
            .expect("the member moves past the road");
    }

    /// A peer's AppQC for a road leaves the votes for the roads before it, so
    /// they still get AppQCs of their own.
    #[tokio::test]
    async fn a_peer_s_app_qc_keeps_the_votes_for_earlier_roads() {
        let _one = COMMITTEE.lock().await;
        let net = Net::new();
        let n = net.open(0);
        let road = 50;
        let epoch = n.epochs.epoch(road).unwrap();
        let vote = |s: &[u8; 32], road: u64| app::vote(s, epoch.index, road, [5; 32]);
        let mut votes = AppVotes::new(epoch.clone(), road, u64::MAX);
        let qc = net.seeds[..3]
            .iter()
            .find_map(|s| votes.push(&vote(s, road)).unwrap())
            .unwrap();
        for s in &net.seeds[..2] {
            assert_eq!(n.lock().app.push(&vote(s, road - 1)).unwrap(), None);
        }
        n.take_app_qc(qc);
        assert_eq!(n.lock().app.signers(road - 1), 2);
        let served = n.lock_served();
        assert_eq!(served.app_qc(road - 1), None);
        assert!(served.app_qc(road).is_some());
    }

    #[tokio::test]
    async fn an_epoch_s_last_roads_get_app_qcs_after_the_next_begins() {
        let _one = COMMITTEE.lock().await;
        let net = Net::with_epochs(100);
        let n = net.open(0);
        let vote = |s: &[u8; 32], road: u64| app::vote(s, road / 100, road, [5; 32]);
        let mut st = n.lock();
        st.app.finalise(100);
        for s in &net.seeds[..2] {
            for road in [98, 99] {
                assert_eq!(st.app.push(&vote(s, road)).unwrap(), None);
            }
        }
        n.enter(&mut st, n.epochs.epoch(100).unwrap(), None)
            .unwrap();
        for road in [98, 99] {
            let qc = st.app.push(&vote(&net.seeds[2], road)).unwrap().unwrap();
            assert_eq!(qc.vote.unwrap().road_index, Some(road));
        }
        st.app.finalise(101);
        for s in &net.seeds[..2] {
            assert_eq!(st.app.push(&vote(s, 100)).unwrap(), None);
        }
        let qc = st.app.push(&vote(&net.seeds[2], 100)).unwrap().unwrap();
        assert_eq!(qc.vote.unwrap().road_index, Some(100));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_peer_vote_for_a_road_not_finalised_counts_at_its_commit_qc() {
        let _one = COMMITTEE.lock().await;
        let net = Net::new();
        let up = start(&net, 0..4).await;
        let _feeds: Vec<_> = up.iter().map(|(n, _)| feed(n.clone())).collect();
        let n = &up[0].0;
        let road = road_of(&reach(n, 1).await).unwrap() + 30;
        for (m, _) in &up[1..] {
            m.app_vote(road, [5; 32]);
        }
        tokio::time::timeout(Duration::from_secs(10), async {
            while n.lock().app.signers(road) < 3 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the peers' votes are held");
        assert!(
            n.index() <= road,
            "the votes are held before road {road} is finalised"
        );
        reach(n, road).await;
        assert_eq!(n.lock().app.signers(road), 0);
        let served = n.lock_served();
        let qc = served.app_qc(road).unwrap();
        assert_eq!(qc.vote.as_ref().unwrap().road_index, Some(road));
    }

    #[tokio::test]
    async fn a_member_serves_its_votes_for_every_road_without_an_app_qc() {
        let n = Net::new().open(0);
        for road in 0..100 {
            n.app_vote(road, [5; 32]);
        }
        assert_eq!(serve::Validator::app_votes(&*n).held.len(), 100);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_node_far_behind_follows_a_member_from_its_roads_on_disk() {
        let _one = COMMITTEE.lock().await;
        let mut net = Net::new();
        net.served_bytes = 1;
        let up = start(&net, 0..4).await;
        for (n, _) in &up {
            n.lock().max_unserved_bytes = usize::MAX;
        }
        let _feeds: Vec<_> = up.iter().map(|(n, _)| feed(n.clone())).collect();
        reach(&up[0].0, 30).await;
        let held = up[0].0.lock_served().held_full_commit_qc(0).cloned();
        let first_held = held.and_then(|f| f.qc.as_ref().and_then(road_of));
        assert!(first_held > Some(0), "road 0 is held in memory");
        let (mux, _tasks) = outsider(up[0].0.clone()).await;
        let mut follower = seth_p2p::follow::Follower::new(mux, (*net.epochs).clone(), 0)
            .await
            .unwrap();
        let mut blocks = 0;
        for road in 0..30 {
            let next = tokio::time::timeout(Duration::from_secs(60), follower.next());
            let b = next.await.expect("road is served").unwrap();
            assert_eq!(b.road.index(), road);
            blocks += b.blocks.len();
        }
        assert!(blocks > 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_node_outside_the_committee_follows_a_member() {
        let _one = COMMITTEE.lock().await;
        let net = Net::new();
        let up = start(&net, 0..4).await;
        let _feeds: Vec<_> = up.iter().map(|(n, _)| feed(n.clone())).collect();
        let (mux, _tasks) = outsider(up[0].0.clone()).await;
        let epochs = (*net.epochs).clone();
        let mut follower = seth_p2p::follow::Follower::new(mux, epochs, 0)
            .await
            .unwrap();
        let mut blocks = 0;
        for road in 0..20 {
            let next = tokio::time::timeout(Duration::from_secs(60), follower.next());
            let b = next.await.expect("road is served").unwrap();
            assert_eq!(b.road.index(), road);
            blocks += b.blocks.len();
        }
        assert!(blocks > 0);

        for (n, _) in &up {
            for road in 0..=3 {
                n.app_vote(road, [5; 32]);
            }
        }
        let qc = serve::Data::app_qc(&*up[0].0, 3);
        let qc = tokio::time::timeout(Duration::from_secs(60), qc).await;
        let vote = qc.expect("AppQC is served").unwrap().vote.unwrap();
        assert_eq!(
            (vote.road_index, vote.app_hash),
            (Some(3), Some([5; 32].to_vec()))
        );
    }

    #[tokio::test]
    async fn votes_for_lanes_outside_the_committee_are_dropped() {
        let net = Net::new();
        let n = net.open(0);
        let mut st = n.lock();
        let mut vote = |key: [u8; 32], joined: u64| {
            let header = BlockHeader {
                lane_id: Some(lane_id(&key, joined)),
                block_number: Some(0),
                parent_hash: Some(vec![0; 32]),
                payload_hash: Some(vec![0; 32]),
            };
            let v = st.lanes.vote(&header, st.epoch.index);
            n.count(&mut st, &v, None);
            st.tally
                .lanes
                .get(&key)
                .is_some_and(|(_, votes)| votes.contains_key(&0))
        };
        assert!(!vote([9; 32], 0));
        assert!(!vote(n.key, 1));
        assert!(vote(n.key, 0));
    }

    #[tokio::test]
    async fn votes_checked_before_the_lock_stand_while_their_committee_is_current() {
        let net = Net::new();
        let (n, peer) = (net.open(0), net.open(1));
        let header = BlockHeader {
            lane_id: Some(lane_id(&n.key, 0)),
            block_number: Some(0),
            parent_hash: Some(vec![0; 32]),
            payload_hash: Some(vec![0; 32]),
        };
        let index = n.lock().epoch.index;
        let good = peer.lock().lanes.vote(&header, index);
        let mut bad = good.clone();
        let sig = bad.lane_vote.as_mut().and_then(|s| s.sig.as_mut()).unwrap();
        sig.sig = Some(vec![0; 64]);
        let signer = (peer.key, block_header_hash(&header).unwrap());
        let stale = Arc::new((*n.committee()).clone());
        fn checked<T>(
            committee: &Arc<Committee>,
            signed: seth_p2p::verify::Result<T>,
        ) -> Option<Checked<T>> {
            Some(Checked {
                committee: committee.clone(),
                signed,
            })
        }
        let signed = |v: &LaneVote| v.lane_vote.clone().unwrap();
        let refused = || lane_vote_signer(&signed(&bad), &n.committee());
        let mut st = n.lock();
        let counted = |st: &State| {
            st.tally
                .lanes
                .get(&n.key)
                .and_then(|(_, votes)| votes.get(&0))
                .is_some_and(|(signers, _)| signers.contains(&peer.key))
        };
        n.count(&mut st, &bad, checked(&stale, Ok(signer)));
        assert!(!counted(&st));
        n.count(&mut st, &good, checked(&n.committee(), refused()));
        assert!(!counted(&st));
        n.count(&mut st, &bad, checked(&n.committee(), Ok(signer)));
        assert!(counted(&st));

        let road = 1;
        let good = |seed: &[u8; 32]| app::vote(seed, index, road, [5; 32]);
        let bad = |seed: &[u8; 32]| {
            let mut v = good(seed);
            v.sig.as_mut().unwrap().sig = Some(vec![0; 64]);
            v
        };
        let signer = |seed: &[u8; 32]| Ok((ed25519::public(seed), good(seed).msg.unwrap()));
        let [_, a, b] = [0, 1, 2].map(|i| net.seeds[i]);
        let refused = || app_vote_signer(&bad(&b), &n.committee());
        n.count_app_vote(&mut st, &bad(&a), checked(&stale, signer(&a)));
        n.count_app_vote(&mut st, &good(&b), checked(&n.committee(), refused()));
        assert_eq!(st.app.signers(road), 0);
        n.count_app_vote(&mut st, &bad(&a), checked(&n.committee(), signer(&a)));
        n.count_app_vote(&mut st, &good(&b), checked(&stale, refused()));
        assert_eq!(st.app.signers(road), 2);
    }

    #[test]
    fn bad_signatures_drain_at_their_rate() {
        let (mut b, t) = (BadSignatures::default(), Instant::now());
        for _ in 0..BAD_SIGNATURES as usize {
            assert!(b.add(t));
        }
        assert!(!b.add(t));
        assert!(b.add(t + Duration::from_millis(250)));
        assert!(!b.add(t + Duration::from_millis(250)));
        assert!(b.add(t + Duration::from_secs(2)));
    }

    #[test]
    fn retains_only_lane_headers_used_to_verify_the_proposal() {
        let net = Net::new();
        let nodes: Vec<_> = (0..4).map(|i| net.open(i)).collect();
        let node = &nodes[0];
        let leader_key = node.lock().consensus.leader();
        let leader = nodes.iter().find(|n| n.key == leader_key).unwrap();
        let header = lane_header(node);
        let mut votes = nodes
            .iter()
            .map(|n| n.lock().lanes.vote(&header, 0).lane_vote.unwrap());
        let first = votes.next().unwrap();
        let qc = LaneQc {
            vote: first.msg,
            sigs: first
                .sig
                .into_iter()
                .chain(votes.map(|v| v.sig.unwrap()))
                .collect(),
        };
        let qcs = HashMap::from([(node.key, qc.clone())]);
        let mut proposal = leader
            .lock()
            .consensus
            .propose(SystemTime::now(), &qcs)
            .unwrap()
            .unwrap();

        let extra = |lane, payload| {
            let mut q = qc.clone();
            let header = q.vote.as_mut().unwrap().header.as_mut().unwrap();
            header.lane_id = Some(lane_id(&lane, 0));
            header.payload_hash = Some(vec![payload; 32]);
            q
        };
        let earlier = extra(node.key, 1);
        let unused = extra(nodes[1].key, 2);
        let outside = extra([99; 32], 3);
        for q in [&earlier, &unused, &outside] {
            proposal.lane_qcs.insert(0, q.clone());
        }
        let mut st = node.lock();
        node.deliver(
            &mut st,
            leader_key,
            ConsensusMsg {
                t: Some(Msg::Proposal(proposal)),
            },
        )
        .unwrap();
        assert_eq!(
            st.tally
                .header(&node.key, 0, &block_header_hash(&header).unwrap()),
            Some(&header)
        );
        for q in [&earlier, &unused, &outside] {
            let h = q.header().unwrap();
            let lane = lane_of(h).unwrap();
            assert!(
                st.tally
                    .header(&lane, 0, &block_header_hash(h).unwrap())
                    .is_none(),
                "retained a header not checked by proposal verification"
            );
        }
    }

    fn lane_header(n: &Node) -> BlockHeader {
        BlockHeader {
            lane_id: Some(lane_id(&n.key, 0)),
            block_number: Some(0),
            parent_hash: Some(vec![0; 32]),
            payload_hash: Some(vec![0; 32]),
        }
    }

    fn bad_signatures(n: &Node) -> ([u64; Signed::NAMES.len()], u64) {
        let s = n.stats();
        (
            s.bad_signatures.each_ref().map(|a| a.load(Relaxed)),
            s.closed_bad_signatures.load(Relaxed),
        )
    }

    /// A member back from a restart votes for a road again with the vote it
    /// signed before, which its peers count once and take without refusing.
    #[tokio::test]
    async fn a_vote_again_after_a_restart_counts_once() {
        let net = Net::new();
        let (n, voter) = (net.open(0), net.open(1));
        let index = n.lock().epoch.index;
        n.view.send_replace(Some(seth_p2p::verify::View {
            epoch: index,
            index: 0,
            number: 0,
        }));
        let signed = app::vote(&net.seeds[1], index, 1, [5; 32]);
        voter.app_vote(1, [5; 32]);
        assert_eq!(voter.app_votes().held, std::slice::from_ref(&signed));
        drop(voter);
        let back = net.open(1);
        back.app_vote(1, [5; 32]);
        let again = back.app_votes().held;
        assert_eq!(again, [signed]);
        let before = bad_signatures(&n);
        for v in [&again[0], &again[0]] {
            n.take_app_vote(back.key, v).unwrap();
        }
        assert_eq!(n.lock().app.signers(1), 1);
        assert_eq!(bad_signatures(&n), before);
    }

    #[tokio::test]
    async fn a_peer_whose_signatures_fail_is_closed() {
        use seth_p2p::autobahn::{
            PrepareVote, PublicKey, RoadBlockHeader, Signature, SignedPrepareVote, Timestamp,
        };
        let net = Net::new();
        let (n, peer) = (net.open(0), net.open(1));
        let index = n.lock().epoch.index;
        n.view.send_replace(Some(seth_p2p::verify::View {
            epoch: index,
            index: 0,
            number: 0,
        }));
        let bad = Some(vec![0; 64]);
        let mut lane = peer.lock().lanes.vote(&lane_header(&n), index);
        lane.lane_vote
            .as_mut()
            .and_then(|s| s.sig.as_mut())
            .unwrap()
            .sig = bad.clone();
        let refused = |r: Result<()>| r.as_ref().is_err_and(seth_p2p::serve::is_refused);
        let taken = (0..64)
            .take_while(|_| !refused(n.take_lane_vote(peer.key, &lane)))
            .count();
        assert!((BAD_SIGNATURES as usize..64).contains(&taken));

        let mut app = app::vote(&net.seeds[1], index, 1, [5; 32]);
        app.sig.as_mut().unwrap().sig = bad.clone();
        assert!((0..64).any(|_| refused(n.take_app_vote(peer.key, &app))));

        let prepare = SignedPrepareVote {
            msg: Some(PrepareVote {
                header: Some(RoadBlockHeader {
                    timestamp: Some(Timestamp {
                        seconds: Some(0),
                        nanos: Some(0),
                    }),
                    lane_ranges: Vec::new(),
                    epoch_index: Some(index),
                    index: Some(0),
                    parent_hash: None,
                }),
                view_number: Some(0),
            }),
            sig: Some(Signature {
                key: Some(PublicKey {
                    ed25519: Some(peer.key.to_vec()),
                }),
                sig: bad,
            }),
        };
        let msg = ConsensusMsg {
            t: Some(Msg::PrepareVote(prepare)),
        };
        let (client, tasks) = dial(peer.key, n.clone()).await;
        let s = seth_p2p::giga::consensus(&client).await.unwrap();
        for _ in 0..64 {
            if s.send_msg(&msg).await.is_err() {
                break;
            }
        }
        let served = tasks.into_iter().nth(2).unwrap();
        tokio::time::timeout(Duration::from_secs(10), served)
            .await
            .unwrap()
            .unwrap();
        let (classes, closed) = bad_signatures(&n);
        assert!(classes[..=Signed::Consensus as usize]
            .iter()
            .all(|&c| c > 0));
        assert_eq!(closed, 1);
    }

    #[tokio::test]
    async fn commit_qcs_and_blocks_whose_signatures_fail_are_refused() {
        use seth_p2p::autobahn::{CommitVote, PublicKey, RoadBlockHeader, Signature, Timestamp};
        let net = Net::new();
        let (n, peer) = (net.open(0), net.open(1));
        let index = n.lock().epoch.index;
        let qc = CommitQc {
            vote: Some(CommitVote {
                header: Some(RoadBlockHeader {
                    timestamp: Some(Timestamp {
                        seconds: Some(0),
                        nanos: Some(0),
                    }),
                    lane_ranges: Vec::new(),
                    epoch_index: Some(index),
                    index: Some(0),
                    parent_hash: None,
                }),
                view_number: Some(0),
            }),
            sigs: vec![Signature {
                key: Some(PublicKey {
                    ed25519: Some(peer.key.to_vec()),
                }),
                sig: Some(vec![0; 64]),
            }],
        };
        let refused = |r: &Result<()>| r.as_ref().is_err_and(seth_p2p::serve::is_refused);
        let mut later = qc.clone();
        let header = later.vote.as_mut().and_then(|v| v.header.as_mut()).unwrap();
        header.epoch_index = Some(index + 1);
        for _ in 0..64 {
            n.take_commit_qc(peer.key, later.clone()).unwrap();
        }
        assert_eq!(bad_signatures(&n).0[Signed::CommitQc as usize], 0);
        let taken = (0..64)
            .take_while(|_| !refused(&n.take_commit_qc(peer.key, qc.clone())))
            .count();
        assert!((BAD_SIGNATURES as usize..64).contains(&taken));

        let block = {
            let mut st = peer.lock();
            let payload = peer.lock_mempool().seal(SystemTime::now());
            st.lanes.produce(payload).unwrap()
        };
        let mut unsigned = block.clone();
        unsigned.sig = None;
        let r = n.take_block(unsigned).await;
        assert!(r.is_err() && !refused(&r));
        let mut forged = block;
        forged.sig.as_mut().unwrap().sig = Some(vec![0; 64]);
        assert!(refused(&n.take_block(forged).await));

        let (classes, _) = bad_signatures(&n);
        assert_eq!(classes[Signed::LaneBlock as usize], 1);
        assert!(classes[Signed::CommitQc as usize] > BAD_SIGNATURES as u64);
    }

    #[tokio::test]
    async fn counts_signature_failures_on_later_epoch_commit_qcs() {
        use seth_p2p::autobahn::{CommitVote, RoadBlockHeader};

        let net = Net::with_epochs(100);
        let n = net.open(0);
        let peer = ed25519::public(&net.seeds[1]);
        let road = n.lock().epoch.next_road;
        let epoch = n.epochs.epoch(road).unwrap();
        let qc = CommitQc {
            vote: Some(CommitVote {
                header: Some(RoadBlockHeader {
                    timestamp: Some(net.genesis.clone()),
                    epoch_index: Some(epoch.index),
                    index: Some(road),
                    ..Default::default()
                }),
                view_number: Some(0),
            }),
            sigs: vec![Signature {
                key: Some(PublicKey {
                    ed25519: Some(peer.to_vec()),
                }),
                sig: Some(vec![0; 64]),
            }],
        };
        assert!(verify_commit_qc(&qc, &epoch)
            .unwrap_err()
            .is_bad_signature());

        n.take_commit_qc(peer, qc).unwrap();

        assert_eq!(bad_signatures(&n).0[Signed::CommitQc as usize], 1);
        assert_eq!(n.lock().epoch.next_road, road);
    }

    /// Votes for other epochs, from signers outside the committee, or found
    /// failing against a committee since replaced count for nothing.
    #[tokio::test]
    async fn a_peer_is_not_closed_for_votes_around_an_epoch_change() {
        let _one = COMMITTEE.lock().await;
        let net = Net::with_epochs(100);
        let (n, peer) = (net.open(0), net.open(1));
        let header = lane_header(&n);
        let outsider = [9; 32];
        for epoch in [0, 1] {
            if epoch == 1 {
                let old = n.committee();
                n.enter(&mut n.lock(), n.epochs.epoch(100).unwrap(), None)
                    .unwrap();
                let mut bad = app::vote(&net.seeds[1], 0, 1, [5; 32]);
                bad.sig.as_mut().unwrap().sig = Some(vec![0; 64]);
                let signed = app_vote_signer(&bad, &old);
                assert!(signed.as_ref().is_err_and(|e| e.is_bad_signature()));
                let _st = n.lock();
                assert!(!n.bad_signature(&Some(Checked {
                    committee: old,
                    signed,
                })));
            }
            n.view.send_replace(Some(seth_p2p::verify::View {
                epoch,
                index: epoch * 100,
                number: 0,
            }));
            for _ in 0..2 * BAD_SIGNATURES as usize {
                for e in epoch.saturating_sub(1)..=epoch + 2 {
                    let v = peer.lock().lanes.vote(&header, e);
                    n.take_lane_vote(peer.key, &v).unwrap();
                }
                for road in [epoch * 100, epoch * 100 + 99, epoch * 100 + 100] {
                    for seed in [&net.seeds[1], &outsider] {
                        let v = app::vote(seed, road / 100, road, [5; 32]);
                        n.take_app_vote(peer.key, &v).unwrap();
                    }
                }
            }
        }
        assert_eq!(bad_signatures(&n), ([0; Signed::NAMES.len()], 0));
    }

    #[tokio::test]
    async fn votes_count_in_their_epoch_and_are_recast_in_the_next() {
        let net = Net::new();
        let (n, peer) = (net.open(0), net.open(1));
        let mut st = n.lock();
        let header = BlockHeader {
            lane_id: Some(lane_id(&n.key, 0)),
            block_number: Some(0),
            parent_hash: Some(vec![0; 32]),
            payload_hash: Some(vec![0; 32]),
        };
        let counted = |st: &State, signer: &[u8; 32]| {
            st.tally
                .lanes
                .get(&n.key)
                .and_then(|(_, votes)| votes.get(&0))
                .is_some_and(|(signers, _)| signers.contains(signer))
        };
        let index = st.epoch.index;
        let early = peer.lock().lanes.vote(&header, index + 1);
        for v in [st.lanes.vote(&header, index + 2), early] {
            n.count(&mut st, &v, None);
            assert!(!counted(&st, &peer.key) && !counted(&st, &n.key));
        }
        let v = st.lanes.vote(&header, index);
        n.vote(&mut st, v);
        assert!(counted(&st, &n.key));

        st.epoch.index += 1;
        n.revote(&mut st);
        assert!(counted(&st, &n.key) && counted(&st, &peer.key));
        let [v] = &st.lane_votes[..] else {
            panic!("{} lane votes", st.lane_votes.len());
        };
        let msg = v.lane_vote.as_ref().and_then(|s| s.msg.as_ref());
        assert_eq!(msg.and_then(|m| m.epoch_index), Some(index + 1));
    }

    #[tokio::test]
    async fn a_peer_block_is_voted_for_after_its_stream_is_dropped() {
        let net = Net::new();
        let (n, peer) = (net.open(0), net.open(1));
        let block = {
            let mut st = peer.lock();
            let payload = peer.lock_mempool().seal(SystemTime::now());
            st.lanes.produce(payload).unwrap()
        };
        let mut changed = n.changed.subscribe();
        let _ = tokio::time::timeout(Duration::ZERO, n.take_block(block)).await;
        let voted = |n: &Node| {
            n.lock()
                .lane_votes
                .iter()
                .any(|v| vote_header(v).and_then(lane_of) == Some(peer.key))
        };
        tokio::time::timeout(Duration::from_secs(10), async {
            while !voted(&n) {
                changed.changed().await.unwrap();
            }
        })
        .await
        .expect("the block is voted for");
    }

    /// Three busy members finalise while the fourth is away, so its views time
    /// out and their lanes run past what one road may take. The fourth then
    /// joins, after the others have pruned the lane blocks it would ask for.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_late_member_catches_up_with_a_busy_lane() {
        let _one = COMMITTEE.lock().await;
        let net = Net::new();
        let up = start(&net, 0..3).await;
        let _feeds: Vec<_> = up.iter().map(|(n, _)| feed(n.clone())).collect();
        let _executors: Vec<_> = up.iter().map(|(n, _)| execute(n.clone())).collect();
        let busy = up[0].0.clone();
        let past = async {
            let mut qc = reach(&busy, 0).await;
            while lane_next(&qc, busy.key) <= 3 * busy.committee().lane_limits().range() {
                qc = reach(&busy, road_of(&qc).unwrap() + 1).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(60), past)
            .await
            .expect("the busy lane runs past what one road may take");
        let late = net.open(3);
        let others: Vec<_> = up.iter().map(|(n, _)| n.clone()).collect();
        let _tasks = join(&late, &others).await;
        let _executor = execute(late.clone());
        reach(&late, busy.index() + 3).await;
    }

    /// A member that missed the lane blocks of earlier roads still serves
    /// every road, in order, as the others finalised it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_late_member_serves_every_road() {
        let _one = COMMITTEE.lock().await;
        let net = Net::new();
        let up = start(&net, 0..3).await;
        let _feeds: Vec<_> = up.iter().map(|(n, _)| feed(n.clone())).collect();
        reach(&up[0].0, 10).await;
        let late = net.open(3);
        let others: Vec<_> = up.iter().map(|(n, _)| n.clone()).collect();
        let _tasks = join(&late, &others).await;
        let (mux, _outsider) = outsider(late.clone()).await;
        let mut lacking = Vec::new();
        let mut _tasks = Vec::new();
        for n in &others {
            let (other, tasks) = outsider(n.clone()).await;
            lacking.push(other);
            _tasks.extend(tasks);
        }
        let epochs = (*net.epochs).clone();
        let follower = seth_p2p::follow::Follower::new(mux, epochs, 0).await;
        let mut follower = follower.unwrap().with_others(lacking);
        for road in 0..10 {
            let next = tokio::time::timeout(Duration::from_secs(60), follower.next());
            let b = next.await.expect("road is served").unwrap();
            assert_eq!(b.road.index(), road);
        }
    }

    /// The first road `node` serves with at least `min` lane blocks, its
    /// FullCommitQC and those blocks.
    async fn served_road_of(node: &Node, min: usize) -> (u64, FullCommitQc, Vec<Option<Block>>) {
        let mut next = 0;
        loop {
            let full = serve::Data::full_commit_qc(node, next).await.unwrap();
            let index = full.qc.as_ref().and_then(road_of).unwrap();
            if full.headers.len() >= min {
                let s = node.lock_served();
                let blocks = (0..full.headers.len() as u64)
                    .map(|o| s.block_now(index, o))
                    .collect::<Vec<_>>();
                assert!(blocks.iter().all(Option::is_some));
                return (index, full, blocks);
            }
            next = index + 1;
        }
    }

    /// Queues road `index` in `node`'s `unserved`, holding the lane blocks of
    /// `blocks` whose offset `keep` accepts.
    fn wait_with(
        node: &Node,
        index: u64,
        full: &FullCommitQc,
        blocks: &[Option<Block>],
        keep: impl Fn(usize) -> bool,
    ) {
        let u = Unserved {
            index,
            full: Some(full.clone()),
            blocks: blocks
                .iter()
                .enumerate()
                .map(|(o, b)| b.clone().filter(|_| keep(o)))
                .collect(),
        };
        let mut st = node.lock();
        st.unserved_bytes += u.bytes();
        st.unserved.push_back(u);
        node.serve_known(&mut st);
    }

    /// Waits until `member` serves road `index` with lane blocks `want`.
    async fn until_served(member: &Node, index: u64, want: &[Option<Block>]) {
        let served = || -> Vec<_> {
            let s = member.lock_served();
            (0..want.len() as u64)
                .map(|o| s.block_now(index, o))
                .collect()
        };
        let filled = async {
            while served() != want {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(10), filled)
            .await
            .expect("the member serves every lane block of the road");
    }

    /// A member that holds a road's headers but none of its lane blocks
    /// serves the road only once a peer has supplied every block.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_member_serves_the_lane_blocks_it_missed() {
        let _one = COMMITTEE.lock().await;
        let net = Net::new();
        let up = start(&net, 0..3).await;
        let _feeds: Vec<_> = up.iter().map(|(n, _)| feed(n.clone())).collect();
        let peer = up[0].0.clone();
        let (index, full, want) = served_road_of(&peer, 1).await;
        let member = net.open(3);
        wait_with(&member, index, &full, &want, |_| false);
        let (mux, _tasks) = dial(member.key, peer).await;
        let m = member.clone();
        let _fill = tokio::spawn(async move { drop(m.fill_from(&mux).await) });
        until_served(&member, index, &want).await;
        let fetches = member.stats.fetches.load(Relaxed);
        assert!(fetches >= want.len() as u64, "{fetches}");
        assert!(member.stats.fetch_nanos.load(Relaxed) > 0);
        assert_eq!(member.stats.fetch_failures.load(Relaxed), 0);
    }

    /// A member that gives up a road with a missing lane block does not
    /// serve it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_member_does_not_serve_a_road_it_gives_up_incomplete() {
        let _one = COMMITTEE.lock().await;
        let net = Net::new();
        let up = start(&net, 0..3).await;
        let _feeds: Vec<_> = up.iter().map(|(n, _)| feed(n.clone())).collect();
        let (index, full, want) = served_road_of(&up[0].0, 1).await;
        let member = net.open(3);
        let mut st = member.lock();
        st.unserved
            .extend((index..=index + MAX_UNSERVED as u64).map(|i| Unserved {
                index: i,
                full: (i == index).then(|| full.clone()),
                blocks: vec![None; want.len()],
            }));
        member.serve_known(&mut st);
        assert_eq!(st.unserved.front().map(|u| u.index), Some(index + 1));
        drop(st);
        assert_eq!(member.unserved(), (MAX_UNSERVED, 0));
        assert_eq!(member.lock_served().next(), None);
    }

    /// A member fills a road from peers that each hold some of its lane
    /// blocks and serve none of it yet.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_member_fills_a_road_from_peers_holding_parts_of_it() {
        let _one = COMMITTEE.lock().await;
        let net = Net::new();
        let up = start(&net, 0..3).await;
        let _feeds: Vec<_> = up.iter().map(|(n, _)| feed(n.clone())).collect();
        let (index, full, want) = served_road_of(&up[0].0, 2).await;
        let member = net.open(3);
        wait_with(&member, index, &full, &want, |_| false);
        let (mut _dirs, mut _tasks) = (Vec::new(), Vec::new());
        for part in 0..2 {
            let dir = tempfile::tempdir().unwrap();
            let peer = Node::open(Config {
                dir: dir.path().to_path_buf(),
                ..net.config(3)
            })
            .unwrap();
            wait_with(&peer, index, &full, &want, |o| o % 2 == part);
            let (mux, tasks) = dial(member.key, peer).await;
            let m = member.clone();
            _tasks.extend(tasks);
            _tasks.push(tokio::spawn(async move { drop(m.fill_from(&mux).await) }));
            _dirs.push(dir);
        }
        until_served(&member, index, &want).await;
    }

    /// A member that stops mid-run and reopens from its records rejoins.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_restarted_member_rejoins() {
        let _one = COMMITTEE.lock().await;
        let net = Net::new();
        let mut up = start(&net, 0..4).await;
        let _feed = feed(up[0].0.clone());
        reach(&up[3].0, 5).await;
        stop_last(&mut up).await;
        let back = net.open(3);
        let held = serve::Data::full_commit_qc(&*back, 0);
        let held = tokio::time::timeout(Duration::from_secs(1), held).await;
        let held = held
            .expect("roads held before the restart are served")
            .unwrap();
        assert_eq!(held.qc.as_ref().and_then(road_of), Some(0));
        let others: Vec<_> = up.iter().map(|(n, _)| n.clone()).collect();
        let _tasks = join(&back, &others).await;
        reach(&back, up[0].0.index() + 3).await;
    }

    /// Members restarted one after another, under load, keep finalising.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn members_restarted_in_turn_keep_finalising() {
        let _one = COMMITTEE.lock().await;
        let net = Net::new();
        let mut members = Vec::new();
        for id in 0..4 {
            let n = net.open(id);
            let mut tasks = join(&n, &[]).await;
            tasks.push(feed(n.clone()));
            members.push(Some((n, tasks)));
        }
        let mut links = Vec::new();
        for a in 0..4 {
            for b in (0..4).filter(|&b| b != a) {
                let (from, to) = (&members[a], &members[b]);
                let (from, to) = (from.as_ref().unwrap(), to.as_ref().unwrap());
                links.push(((a, b), link(from.0.clone(), to.0.clone()).await));
            }
        }
        reach(&members[0].as_ref().unwrap().0, 5).await;
        for round in 0..8 {
            let id = 3 - round % 4;
            let (gone, mut tasks) = members[id].take().unwrap();
            links.retain_mut(|((a, b), t)| {
                let held = *a == id || *b == id;
                if held {
                    tasks.append(t);
                }
                !held
            });
            stop_last(&mut vec![(gone, tasks)]).await;
            let back = net.open(id);
            let mut tasks = join(&back, &[]).await;
            tasks.push(feed(back.clone()));
            for (o, (n, _)) in members
                .iter()
                .enumerate()
                .filter_map(|(o, m)| Some((o, m.as_ref()?)))
            {
                links.push(((id, o), link(back.clone(), n.clone()).await));
                links.push(((o, id), link(n.clone(), back.clone()).await));
            }
            let newest = members.iter().flatten().map(|(n, _)| n.index()).max();
            members[id] = Some((back, tasks));
            for (n, _) in members.iter().flatten() {
                reach(n, newest.unwrap() + 3).await;
            }
        }
    }

    /// A restarted member takes the votes for the finalised roads of its epoch
    /// that it holds no AppQC for.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_restarted_member_takes_app_votes_for_earlier_roads() {
        let _one = COMMITTEE.lock().await;
        let net = Net::new();
        let mut up = start(&net, 0..4).await;
        let _feed = feed(up[0].0.clone());
        reach(&up[3].0, 5).await;
        stop_last(&mut up).await;
        let back = net.open(3);
        assert!(back.lock().consensus.index() > 3);
        for s in &net.seeds[..2] {
            let qc = back.lock().app.push(&app::vote(s, 0, 2, [5; 32]));
            assert_eq!(qc.unwrap(), None);
        }
        let qc = back
            .lock()
            .app
            .push(&app::vote(&net.seeds[2], 0, 2, [5; 32]));
        back.keep_app_qcs(&back.lock(), qc.unwrap());
        let served = serve::Data::app_qc(&*back, 2).await.unwrap();
        assert_eq!(served.vote.unwrap().road_index, Some(2));
        assert!(has_room(&back.lock()));
    }

    /// A member restarted with roads in its commits log beyond its served log
    /// serves them once it is back.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_restarted_member_serves_the_roads_it_had_not() {
        let _one = COMMITTEE.lock().await;
        let net = Net::new();
        let mut up = start(&net, 0..4).await;
        let _feed = feed(up[0].0.clone());
        reach(&up[3].0, 5).await;
        stop_last(&mut up).await;
        std::fs::remove_dir_all(net.config(3).dir.join("served")).unwrap();
        let back = net.open(3);
        let others: Vec<_> = up.iter().map(|(n, _)| n.clone()).collect();
        let _tasks = join(&back, &others).await;
        let held = serve::Data::full_commit_qc(&*back, 2);
        let held = tokio::time::timeout(Duration::from_secs(10), held).await;
        let held = held.expect("road 2 is served").unwrap();
        assert_eq!(held.qc.as_ref().and_then(road_of), Some(2));
    }

    /// Roads waiting behind one whose headers are unknown are given up once
    /// there are too many of them, or their lane blocks hold too many bytes.
    #[tokio::test]
    async fn a_member_gives_up_a_road_that_holds_back_too_many() {
        let _one = COMMITTEE.lock().await;
        let net = Net::new();
        let n = net.open(0);
        let st = &mut *n.lock();
        let waiting = |index, blocks| Unserved {
            index,
            full: None,
            blocks,
        };
        st.unserved
            .extend((0..=MAX_UNSERVED as u64).map(|i| waiting(i, Vec::new())));
        n.serve_known(st);
        assert_eq!(st.unserved.len(), MAX_UNSERVED);
        assert_eq!(st.unserved.front().map(|u| u.index), Some(1));
        let block = Block {
            header: Some(BlockHeader::default()),
            ..Default::default()
        };
        let road = waiting(MAX_UNSERVED as u64 + 1, vec![Some(block)]);
        st.unserved.pop_back();
        st.max_unserved_bytes = road.bytes() - 1;
        st.unserved_bytes += road.bytes();
        st.unserved.push_back(road);
        n.serve_known(st);
        assert_eq!((st.unserved.len(), st.unserved_bytes), (0, 0));
    }

    /// Roads 0 and 1 run `.0`, later ones `.1`.
    struct Changing(Committee, Committee);

    impl Epochs for Changing {
        fn epoch(&self, road: u64) -> Option<Epoch> {
            let index = road.min(2) / 2;
            Some(Epoch {
                index,
                first_road: index * 2,
                next_road: if index == 0 { 2 } else { u64::MAX },
                committee: [&self.0, &self.1][index as usize].clone(),
            })
        }
    }

    #[test]
    fn a_member_restarted_after_an_empty_commit_chains_to_its_last_block() {
        let net = Net::new();
        let key = ed25519::public(&net.seeds[0]);
        let qc = |index, first, next, last: Hash| CommitQc {
            vote: Some(seth_p2p::autobahn::CommitVote {
                header: Some(seth_p2p::autobahn::RoadBlockHeader {
                    index: Some(index),
                    lane_ranges: vec![seth_p2p::autobahn::LaneRange {
                        first: Some(first),
                        next: Some(next),
                        last_hash: Some(last.to_vec()),
                        lane_id: Some(lane_id(&key, 0)),
                    }],
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        let parent = |qcs: &[CommitQc], fresh: bool| {
            if fresh {
                let _ = std::fs::remove_dir_all(net.dirs[0].join("lanes"));
            }
            let dir = net.dirs[0].join("commits");
            let _ = std::fs::remove_dir_all(&dir);
            let (mut commits, _) = Log::open(&dir, SEGMENT_SIZE).unwrap();
            for q in qcs {
                commits
                    .append(road_of(q).unwrap(), &q.encode_to_vec())
                    .unwrap();
            }
            commits.sync().unwrap();
            drop(commits);
            let n = net.open(0);
            let mut st = n.lock();
            let payload = n.lock_mempool().seal(SystemTime::now());
            let block = st.lanes.produce(payload).map(|b| b.msg.unwrap());
            block.map(|b| b.header.unwrap().parent_hash.unwrap())
        };
        let (full, empty) = (qc(1, 0, 3, [7; 32]), qc(2, 3, 3, [0; 32]));
        assert_eq!(parent(&[full, empty.clone()], true).unwrap(), [7; 32]);
        let old_empty = qc(1, 3, 3, [7; 32]);
        assert_eq!(parent(&[old_empty, empty.clone()], true).unwrap(), [7; 32]);
        // The QCs naming the parent have aged out; the saved parent remains.
        assert_eq!(
            parent(std::slice::from_ref(&empty), false).unwrap(),
            [7; 32]
        );
        assert_eq!(
            parent(&[qc(1, 0, 2, [7; 32]), empty], true).unwrap(),
            [0; 32]
        );
    }

    #[test]
    fn a_member_restarted_past_a_lane_change_holds_both_epochs_lanes() {
        let net = Net::new();
        let mut members = net.epochs.1.members().to_vec();
        let dropped = members.pop().unwrap().key;
        let added = ed25519::public(&[9; 32]);
        members.push(Member {
            key: added,
            joined: 1,
            weight: 1,
        });
        let epochs = Changing(net.epochs.1.clone(), Committee::new(members).unwrap());
        let (mut commits, _) = Log::open(&net.dirs[0].join("commits"), SEGMENT_SIZE).unwrap();
        let qc = CommitQc {
            vote: Some(seth_p2p::autobahn::CommitVote {
                header: Some(seth_p2p::autobahn::RoadBlockHeader {
                    index: Some(1),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        commits.append(1, &qc.encode_to_vec()).unwrap();
        commits.sync().unwrap();
        drop(commits);
        let later = Epoch {
            index: 2,
            ..epochs.epoch(2).unwrap()
        };
        let cfg = Config {
            epochs: Arc::new(epochs),
            ..net.config(0)
        };
        let n = Node::open(cfg).unwrap();
        {
            let st = n.lock();
            assert_eq!(st.epoch.index, 1);
            assert_eq!(st.lanes.next(&dropped), Some(0));
            assert_eq!(st.lanes.next(&added), Some(0));
        }
        let lanes = net.dirs[0].join("lanes");
        assert!(lanes.join(hex(&dropped)).exists());
        // With no AppQC, the anchor is still in epoch 0, which has the lane.
        let mut st = n.lock();
        n.hand_over_lanes(&mut st, &later).unwrap();
        assert_eq!(st.lanes.next(&dropped), Some(0));
        assert!(lanes.join(hex(&dropped)).exists());
        let app_qc = AppQc {
            vote: Some(seth_p2p::autobahn::AppProposal {
                road_index: Some(3),
                ..Default::default()
            }),
            ..Default::default()
        };
        n.keep_app_qcs(&st, Some(app_qc));
        n.retire_lanes(&mut st).unwrap();
        assert_eq!(st.lanes.next(&dropped), None);
        assert_eq!(st.lanes.next(&added), Some(0));
        assert!(!lanes.join(hex(&dropped)).exists());
    }

    /// The epoch after the genesis one, which drops the last genesis member,
    /// and the epoch after that, which it rejoins.
    fn away_and_back(net: &Net) -> (Member, Epoch, Epoch) {
        let mut members = net.epochs.1.members().to_vec();
        let back = members.pop().unwrap();
        let away = Epoch {
            index: 1,
            first_road: 2,
            next_road: 4,
            committee: Committee::new(members.clone()).unwrap(),
        };
        members.push(Member { joined: 2, ..back });
        let rejoined = Epoch {
            index: 2,
            first_road: 4,
            next_road: u64::MAX,
            committee: Committee::new(members).unwrap(),
        };
        (back, away, rejoined)
    }

    fn lane_vote(key: &[u8; 32], joined: u64) -> LaneVote {
        LaneVote {
            lane_vote: Some(seth_p2p::autobahn::SignedLaneVote {
                msg: Some(seth_p2p::autobahn::LaneVote {
                    epoch_index: Some(0),
                    header: Some(BlockHeader {
                        lane_id: Some(lane_id(key, joined)),
                        block_number: Some(0),
                        ..Default::default()
                    }),
                }),
                ..Default::default()
            }),
            lane_qc: None,
            tip_vote: None,
        }
    }

    #[test]
    fn a_rejoined_lane_drops_the_votes_of_its_old_lane() {
        let net = Net::new();
        let (back, away, rejoined) = away_and_back(&net);
        let i = (0..4)
            .find(|i| ed25519::public(&net.seeds[*i]) != back.key)
            .unwrap();
        let stays = away.committee.members()[0].key;
        let n = net.open(i);
        let mut st = n.lock();
        n.hand_over_lanes(&mut st, &away).unwrap();
        st.epoch = away;
        st.tally.prune(back.key, 500);
        st.tally.prune(stays, 7);
        st.syncing.insert(back.key, oneshot::channel().1);
        st.lane_votes = vec![lane_vote(&back.key, 0), lane_vote(&stays, 0)];
        n.hand_over_lanes(&mut st, &rejoined).unwrap();
        assert_eq!(st.lanes.next(&back.key), Some(0));
        let first = |k| st.tally.lanes.get(k).map(|(f, _)| *f);
        assert_eq!(first(&back.key), None);
        assert_eq!(first(&stays), Some(7));
        assert!(!st.syncing.contains_key(&back.key));
        assert_eq!(st.lane_votes, vec![lane_vote(&stays, 0)]);
    }

    #[test]
    fn a_rejoined_lane_keeps_its_old_log_while_the_anchor_is_in_its_epoch() {
        let net = Net::new();
        let (back, away, rejoined) = away_and_back(&net);
        let n = net.open(0);
        let mut st = n.lock();
        n.hand_over_lanes(&mut st, &away).unwrap();
        st.epoch = away;
        n.hand_over_lanes(&mut st, &rejoined).unwrap();
        let lanes = net.dirs[0].join("lanes");
        assert!(lanes.join(hex(&back.key)).exists());
        assert!(lanes.join(format!("{}-2", hex(&back.key))).exists());
        assert_eq!(st.lanes.next(&back.key), Some(0));
        n.hold_lanes(&mut st, &held_lanes(None, &rejoined)).unwrap();
        assert!(!lanes.join(hex(&back.key)).exists());
    }

    #[test]
    fn a_member_that_leaves_queues_its_unfinalised_transactions_again() {
        let net = Net::new();
        let (back, away, _) = away_and_back(&net);
        let i = (0..4)
            .find(|i| ed25519::public(&net.seeds[*i]) == back.key)
            .unwrap();
        let n = net.open(i);
        let mut st = n.lock();
        let tx = Tx {
            raw: vec![1],
            sender: [1; 20],
            nonce: 0,
            gas_wanted: 21_000,
            gas_estimated: 21_000,
            cost: [0; 32],
            ..Default::default()
        };
        n.lock_mempool().insert(tx, 0, U256::ZERO).unwrap();
        n.lock_mempool().seal(SystemTime::now());
        st.produced.push_back((0, Instant::now()));
        n.hand_over_lanes(&mut st, &away).unwrap();
        assert!(st.produced.is_empty());
        assert_eq!(n.lock_mempool().len(), 1);
    }

    #[tokio::test]
    async fn counts_what_each_peer_sends_as_it_arrives() {
        let net = Net::new();
        let n = net.open(0);
        let timeout = || ConsensusMsg {
            t: Some(Msg::TimeoutVote(Default::default())),
        };
        for from in [[1; 32], [1; 32], [2; 32]] {
            Validator::push(&*n, from, timeout()).await.unwrap();
        }
        let heard: HashMap<_, _> = n
            .heard()
            .into_iter()
            .map(|(k, h)| (k, h.messages))
            .collect();
        assert_eq!(heard[&[1; 32]], [0, 0, 0, 2, 0]);
        assert_eq!(heard[&[2; 32]], [0, 0, 0, 1, 0]);
    }

    #[tokio::test]
    async fn replaces_inbound_connections_per_member() {
        use std::cell::Cell;
        use std::task::{Context, Poll, Waker};

        let net = Net::new();
        let node = net.open(0);
        let from = ed25519::public(&net.seeds[1]);
        let other = ed25519::public(&net.seeds[2]);
        let mut cx = Context::from_waker(Waker::noop());
        let mux = Mux::new(server_config());
        let (transport, mut closed) = oneshot::channel::<()>();
        let mut first = Box::pin(serve_with_transport(&mux, from, node.clone(), async move {
            let _transport = transport;
            std::future::pending().await
        }));
        assert!(first.as_mut().poll(&mut cx).is_pending());

        let extra = Mux::new(server_config());
        let next_started = Cell::new(false);
        let mut next = Box::pin(serve_with_transport(&extra, from, node.clone(), async {
            next_started.set(true);
            std::future::pending().await
        }));
        let count = || {
            node.heard()
                .into_iter()
                .find(|(key, _)| *key == from)
                .unwrap()
                .1
                .connections
        };
        assert!(next.as_mut().poll(&mut cx).is_pending());
        assert!(!next_started.get());
        assert_eq!(count(), 1);
        let another = Mux::new(server_config());
        let separate_started = Cell::new(false);
        let mut separate = Box::pin(serve_with_transport(&another, other, node.clone(), async {
            separate_started.set(true);
            std::future::pending().await
        }));
        assert!(separate.as_mut().poll(&mut cx).is_pending());
        assert!(separate_started.get());
        assert!(matches!(first.as_mut().poll(&mut cx), Poll::Ready(Ok(()))));
        assert_eq!(closed.try_recv(), Err(oneshot::error::TryRecvError::Closed));
        assert_eq!(count(), 1);
        assert!(next.as_mut().poll(&mut cx).is_pending());
        assert!(next_started.get());
        drop(next);
        assert_eq!(count(), 0);
    }

    #[test]
    fn admits_while_consensus_holds_its_state() {
        let net = Net::new();
        let n = net.open(0);
        let _st = n.lock();
        let (done, admitted) = std::sync::mpsc::channel();
        let node = n.clone();
        std::thread::spawn(move || {
            let tx = Tx {
                raw: vec![1],
                sender: [1; 20],
                nonce: 0,
                gas_wanted: 21_000,
                gas_estimated: 21_000,
                cost: [0; 32],
                ..Default::default()
            };
            node.evm_shard(&[1; 20]);
            let submitted = node.submit(tx, 0, U256::ZERO, 0, false);
            let _ = done.send((submitted, node.pending_nonce(&[1; 20], 0, 0)));
        });
        let admitted = admitted.recv_timeout(Duration::from_secs(10));
        assert_eq!(
            admitted.expect("admitted while the state is held"),
            (Ok(()), Some(1))
        );
    }

    #[tokio::test]
    async fn a_member_restarted_mid_epoch_serves_a_lane_the_epoch_dropped() {
        let net = Net::new();
        let mut members = net.epochs.1.members().to_vec();
        let gone = members.pop().unwrap().key;
        let seed = *net
            .seeds
            .iter()
            .find(|s| ed25519::public(s) == gone)
            .unwrap();
        let epochs = Changing(net.epochs.1.clone(), Committee::new(members).unwrap());
        let mut lane = Lanes::new(seed, [(lane_id(&gone, 0), 0)]).unwrap();
        let (mut blocks, _) = Blocks::open(&net.dirs[0].join("lanes"), &[(gone, 0)]).unwrap();
        // Road 0 finalised and served block 0, which the log no longer holds.
        let mut hashes = Vec::new();
        for n in 0..3 {
            let payload = Mempool::new(net.config(0).limits, 1).seal(SystemTime::now());
            let block = lane.produce(payload).unwrap();
            let header = block.msg.as_ref().and_then(|b| b.header.as_ref()).unwrap();
            hashes.push(block_header_hash(header).unwrap());
            if n == 0 {
                blocks.prune(&gone, 1, Some(hashes[0])).unwrap();
            } else {
                blocks.append(&gone, n, &block).unwrap();
            }
        }
        blocks.sync(&gone).unwrap();
        drop(blocks);
        let qc = |index, lane_ranges| CommitQc {
            vote: Some(seth_p2p::autobahn::CommitVote {
                header: Some(seth_p2p::autobahn::RoadBlockHeader {
                    index: Some(index),
                    lane_ranges,
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        let range = seth_p2p::autobahn::LaneRange {
            first: Some(1),
            next: Some(3),
            last_hash: Some(hashes[2].to_vec()),
            lane_id: Some(lane_id(&gone, 0)),
        };
        let (mut commits, _) = Log::open(&net.dirs[0].join("commits"), SEGMENT_SIZE).unwrap();
        commits
            .append(1, &qc(1, vec![range]).encode_to_vec())
            .unwrap();
        for road in 2..4 {
            commits
                .append(road, &qc(road, vec![]).encode_to_vec())
                .unwrap();
        }
        commits.sync().unwrap();
        drop(commits);
        let epochs = Arc::new(epochs);
        let cfg = Config {
            epochs: epochs.clone(),
            ..net.config(0)
        };
        let n = Node::open(cfg).unwrap();
        assert_eq!(n.lock().epoch.index, 1);
        for offset in 0..2 {
            let pos = LaneBlockPos {
                index: Some(1),
                offset: Some(offset),
            };
            assert!(serve::Data::block(&*n, &pos).await.unwrap().is_some());
        }
        assert_eq!(n.lock().lanes.next(&gone), Some(3));
        // With an AppQC in epoch 1, seid's anchor no longer holds epoch 0.
        let held = restored_lanes(&*epochs, 3, None, &epochs.epoch(4).unwrap());
        assert!(held.iter().all(|(key, _)| *key != gone));
    }

    #[tokio::test]
    async fn a_reopened_lane_keeps_a_log_that_starts_past_its_unserved_road() {
        let net = Net::new();
        let peer = ed25519::public(&net.seeds[1]);
        let mut lane = Lanes::new(net.seeds[1], [(lane_id(&peer, 0), 0)]).unwrap();
        let (mut blocks, _) = Blocks::open(&net.dirs[0].join("lanes"), &[(peer, 0)]).unwrap();
        // Road 0 holds blocks 0 and 1, which this member missed; it then
        // logged blocks 2 and 3.
        let mut hashes = Vec::new();
        for n in 0..4 {
            let payload = Mempool::new(net.config(0).limits, 1).seal(SystemTime::now());
            let block = lane.produce(payload).unwrap();
            let header = block.msg.as_ref().and_then(|b| b.header.as_ref()).unwrap();
            hashes.push(block_header_hash(header).unwrap());
            if n >= 2 {
                blocks.append(&peer, n, &block).unwrap();
            }
        }
        blocks.sync(&peer).unwrap();
        drop(blocks);
        let range = seth_p2p::autobahn::LaneRange {
            first: Some(0),
            next: Some(2),
            last_hash: Some(hashes[1].to_vec()),
            lane_id: Some(lane_id(&peer, 0)),
        };
        let qc = CommitQc {
            vote: Some(seth_p2p::autobahn::CommitVote {
                header: Some(seth_p2p::autobahn::RoadBlockHeader {
                    index: Some(0),
                    lane_ranges: vec![range],
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        let (mut commits, _) = Log::open(&net.dirs[0].join("commits"), SEGMENT_SIZE).unwrap();
        commits.append(0, &qc.encode_to_vec()).unwrap();
        commits.sync().unwrap();
        drop(commits);
        let n = Node::open(net.config(0)).unwrap();
        assert_eq!(n.lock().lanes.next(&peer), Some(4));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn members_carry_on_when_an_epoch_drops_a_lane() {
        let _one = COMMITTEE.lock().await;
        let net = Net::new();
        let old = net.epochs.1.clone();
        let mut members = old.members().to_vec();
        let dropped = members.pop().unwrap().key;
        let epochs = Arc::new(Changing(old, Committee::new(members).unwrap()));
        let (mut nodes, mut tasks) = (Vec::new(), Vec::new());
        for i in 0..4 {
            let cfg = Config {
                epochs: epochs.clone(),
                ..net.config(i)
            };
            let n = Node::open(cfg).unwrap();
            tasks.extend(join(&n, &nodes).await);
            nodes.push(n);
        }
        let _feeds: Vec<_> = nodes.iter().map(|n| feed(n.clone())).collect();
        for n in nodes.iter().filter(|n| n.key != dropped) {
            let qc = reach(n, 6).await;
            let header = qc.vote.as_ref().and_then(|v| v.header.as_ref()).unwrap();
            assert_eq!(header.epoch_index, Some(1));
            let lanes = header.lane_ranges.iter().filter_map(|r| r.lane_id.as_ref());
            let keys: Vec<_> = lanes
                .filter_map(|l| l.validator.as_ref()?.ed25519.clone())
                .collect();
            assert!(!keys.contains(&dropped.to_vec()));
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn routes_by_the_committee_of_the_epoch_entered() {
        let _one = COMMITTEE.lock().await;
        let net = Net::new();
        let old = net.epochs.1.clone();
        let mut members = old.members().to_vec();
        members[0].weight = 5;
        let new = Committee::new(members).unwrap();
        let sender = (0..=u8::MAX)
            .map(|i| [i; 20])
            .find(|s| old.evm_shard(s) != new.evm_shard(s))
            .unwrap();
        let route = |c: &Committee, n: &Node| Some(c.evm_shard(&sender)).filter(|o| *o != n.key);
        let epochs = Arc::new(Changing(old.clone(), new.clone()));
        let (mut nodes, mut tasks) = (Vec::new(), Vec::new());
        for i in 0..4 {
            let cfg = Config {
                epochs: epochs.clone(),
                ..net.config(i)
            };
            let n = Node::open(cfg).unwrap();
            tasks.extend(join(&n, &nodes).await);
            nodes.push(n);
        }
        for n in &nodes {
            assert_eq!(n.evm_shard(&sender), route(&old, n));
        }
        let _feeds: Vec<_> = nodes.iter().map(|n| feed(n.clone())).collect();
        for n in &nodes {
            reach(n, 1).await;
            assert!(n.index() >= 2);
            assert_eq!(n.evm_shard(&sender), route(&new, n));
        }
    }

    /// Has `n` vote to end its current view, returning the vote it queues.
    fn time_out(n: &Node) -> FullTimeoutVote {
        let mut st = n.lock();
        let view = st.consensus.view();
        let step = st.consensus.on_view_timeout(view).unwrap();
        let vote = step.send.iter().find_map(|o| match o {
            Out::Timeout(v) => Some(v.clone()),
            _ => None,
        });
        n.handle(&mut st, step).unwrap();
        vote.expect("a timeout vote")
    }

    /// The timeout vote `n` has sent, if any.
    fn sent_timeout_vote(n: &Node) -> Option<FullTimeoutVote> {
        n.persister.last().into_iter().find_map(|m| match m.t {
            Some(Msg::TimeoutVote(v)) => Some(v),
            _ => None,
        })
    }

    /// Waits until `n` has sent `vote`.
    async fn until_sent(n: &Node, vote: &FullTimeoutVote) {
        let sent = async {
            while sent_timeout_vote(n).as_ref() != Some(vote) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(10), sent)
            .await
            .expect("the vote is sent");
    }

    /// The consensus record on disk in `dir`.
    fn stored(dir: &std::path::Path) -> Option<Inner> {
        Persisted::open(&dir.join("consensus")).unwrap().1
    }

    /// A hook that blocks holds up only the thread it runs on.
    #[tokio::test]
    async fn a_blocked_hook_holds_up_only_its_own_thread() {
        let n = Net::new().open(0);
        let (at_append, blocked) = std::sync::mpsc::channel();
        let (release, released) = std::sync::mpsc::channel::<()>();
        let released = Mutex::new(released);
        n.persister.set_hook(move |p| {
            if p == Point::LaneAppend {
                let _ = at_append.send(());
                let _ = released.lock().unwrap().recv();
            }
            Ok(())
        });
        let m = n.clone();
        let appending = std::thread::spawn(move || m.persister.at(Point::LaneAppend));
        blocked.recv().unwrap();
        let (passed, past) = std::sync::mpsc::channel();
        let m = n.clone();
        std::thread::spawn(move || passed.send(m.persister.at(Point::Proposal).is_ok()));
        assert_eq!(past.recv_timeout(Duration::from_secs(10)), Ok(true));
        drop(release);
        appending.join().unwrap().unwrap();
    }

    /// Once the gate is closed, a thread stops at its next hook point without
    /// running the hook, and a thread whose hook was running stops after it.
    #[tokio::test]
    async fn a_closed_gate_stops_threads_at_their_next_hook_point() {
        let n = Net::new().open(0);
        let (in_hook, running) = std::sync::mpsc::channel();
        let (release, released) = std::sync::mpsc::channel::<()>();
        let released = Mutex::new(released);
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = calls.clone();
        n.persister.set_hook(move |_| {
            counted.fetch_add(1, Relaxed);
            let _ = in_hook.send(());
            let _ = released.lock().unwrap().recv();
            Ok(())
        });
        let (passed, past) = std::sync::mpsc::channel();
        let (m, during) = (n.clone(), passed.clone());
        std::thread::spawn(move || during.send(m.persister.at(Point::Proposal).is_ok()));
        running.recv().unwrap();
        n.persister.gate().close();
        drop(release);
        std::thread::spawn(move || passed.send(n.persister.at(Point::LaneAppend).is_ok()));
        assert!(past.recv_timeout(Duration::from_millis(500)).is_err());
        assert_eq!(calls.load(Relaxed), 1);
    }

    /// While its record is written, a vote waits and the state is free.
    #[tokio::test]
    async fn a_vote_waits_for_its_record_but_not_the_state() {
        let net = Net::new();
        let n = net.open(0);
        let (at_store, stopped) = std::sync::mpsc::channel();
        let (release, released) = std::sync::mpsc::channel::<()>();
        let released = Mutex::new(released);
        n.persister.set_hook(move |p| {
            if p == Point::Store {
                let _ = at_store.send(());
                let _ = released.lock().unwrap().recv();
            }
            Ok(())
        });
        let vote = time_out(&n);
        stopped.recv().unwrap();
        assert!(n.state.try_lock().is_ok());
        assert_eq!(sent_timeout_vote(&n), None);
        drop(release);
        until_sent(&n, &vote).await;
    }

    /// A failed CommitQC sync or record write sends nothing queued behind it,
    /// refuses what is queued later and stops the member, with no vote on disk.
    #[tokio::test]
    async fn a_failed_write_sends_nothing_after_it() {
        for failed in [Point::Sync, Point::Store] {
            let net = Net::new();
            let n = net.open(0);
            n.persister.set_hook(move |p| match p == failed {
                true => Err(Error::other("injected")),
                false => Ok(()),
            });
            {
                let mut st = n.lock();
                n.persister.sync_commits(1, st.commits.syncer()).unwrap();
                let view = st.consensus.view();
                let step = st.consensus.on_view_timeout(view).unwrap();
                let _ = n.handle(&mut st, step);
            }
            let ran = tokio::time::timeout(Duration::from_secs(10), n.clone().run()).await;
            assert!(ran.expect("the member stops").is_err(), "{failed:?}");
            assert_eq!(sent_timeout_vote(&n), None, "{failed:?}");
            assert!(n.persister.send(ConsensusMsg::default()).is_err());
            drop(n);
            let kept = stored(&net.config(0).dir).and_then(|i| i.timeout_vote);
            assert_eq!(kept, None, "{failed:?}");
        }
    }

    /// A road waits to be served, and keeps the lane blocks it passed,
    /// until its CommitQC is on disk, which a member that stops still serves.
    #[tokio::test]
    async fn a_road_is_served_once_its_commit_qc_is_on_disk() {
        let _one = COMMITTEE.lock().await;
        let net = Net::new();
        let mut up = start(&net, 0..4).await;
        let _feed = feed(up[0].0.clone());
        reach(&up[3].0, 2).await;
        let (at_sync, stopped) = std::sync::mpsc::channel();
        let (release, released) = std::sync::mpsc::channel::<()>();
        let pause = Mutex::new(Some((at_sync, released)));
        up[3].0.persister.set_hook(move |p| {
            let paused = pause.lock().unwrap().take_if(|_| p == Point::Sync);
            if let Some((at_sync, released)) = paused {
                let _ = at_sync.send(());
                let _ = released.recv();
            }
            Ok(())
        });
        let paused = async {
            while stopped.try_recv().is_err() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(10), paused)
            .await
            .expect("a CommitQC sync starts");
        let index = {
            let st = up[3].0.lock();
            let index = st.commits.next().unwrap() - 1;
            assert!(st.synced <= index);
            assert!(st.unpruned.iter().any(|(road, _)| *road == index));
            index
        };
        assert!(up[3].0.lock_served().next() <= Some(index));
        let (gone, tasks) = up.pop().unwrap();
        for t in tasks {
            t.abort();
            let _ = t.await;
        }
        while Arc::strong_count(&gone) > 1 {
            gone.changed.send_modify(|n| *n += 1);
            gone.kept_qcs.send_modify(|_| ());
            gone.own_lane.send_modify(|_| ());
            gone.unserved_front.send_modify(|_| ());
            gone.served_changed.send_modify(|n| *n += 1);
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        drop(release);
        drop(gone);
        let cfg = net.config(3);
        let served = Served::open(&cfg.dir.join("served"), cfg.served_limits()).unwrap();
        assert!(served.next() > Some(index));
    }

    /// With SETH_CRASH_DIR set, the half of
    /// `a_member_killed_mid_write_never_equivocates` that is killed: it votes
    /// to end its view, writes the vote to `vote`, and stops for good at the
    /// persister point SETH_CRASH_AT names, after touching `stopped`.
    #[test]
    fn crash_child() {
        let Ok(dir) = std::env::var("SETH_CRASH_DIR") else {
            return;
        };
        let at = match std::env::var("SETH_CRASH_AT").as_deref() {
            Ok("store") => Point::Store,
            _ => Point::Send,
        };
        let dir = PathBuf::from(dir);
        let genesis = std::env::var("SETH_CRASH_GENESIS").unwrap();
        let n = Node::open(crash_config(&dir, genesis.parse().unwrap())).unwrap();
        let stopped = dir.join("stopped");
        let gate = n.persister.gate();
        n.persister.set_hook(move |p| {
            if p == at {
                gate.close();
                std::fs::write(&stopped, []).unwrap();
                park_forever();
            }
            Ok(())
        });
        let vote = time_out(&n);
        std::fs::write(dir.join("vote"), vote.encode_to_vec()).unwrap();
        loop {
            std::thread::park();
        }
    }

    /// Member 0's config in `dir`, with genesis at `seconds`.
    fn crash_config(dir: &std::path::Path, seconds: i64) -> Config {
        let mut cfg = Net::new().config(0);
        cfg.dir = dir.to_owned();
        cfg.genesis.seconds = Some(seconds);
        cfg
    }

    /// A member killed before its record is written has neither sent nor
    /// kept its vote; one killed after, but before the vote is sent, sends
    /// that same vote once restarted and signs no other in the view.
    // Run alone in CI: a child forked mid-spawn holds other tests' log locks
    // until it execs, so their reopen fails.
    #[tokio::test]
    #[ignore = "forks; CI runs it alone"]
    async fn a_member_killed_mid_write_never_equivocates() {
        let genesis = Net::new().genesis.seconds.unwrap();
        for (at, kept) in [("store", false), ("send", true)] {
            let dir = tempfile::tempdir().unwrap();
            let mut child = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["node::tests::crash_child", "--exact", "--nocapture"])
                .env("SETH_CRASH_DIR", dir.path())
                .env("SETH_CRASH_AT", at)
                .env("SETH_CRASH_GENESIS", genesis.to_string())
                .stdout(std::process::Stdio::null())
                .spawn()
                .unwrap();
            let (stopped, vote) = (dir.path().join("stopped"), dir.path().join("vote"));
            let written = async {
                while !stopped.exists() || !vote.exists() {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            };
            tokio::time::timeout(Duration::from_secs(30), written)
                .await
                .expect("the child stops mid-write");
            child.kill().unwrap();
            child.wait().unwrap();
            let vote = FullTimeoutVote::decode(&std::fs::read(vote).unwrap()[..]).unwrap();
            let record = stored(dir.path());
            let kept_vote = record.as_ref().and_then(|i| i.timeout_vote.clone());
            assert_eq!(kept_vote, kept.then(|| vote.clone()), "killed at {at}");
            let n = Node::open(crash_config(dir.path(), genesis)).unwrap();
            if kept {
                until_sent(&n, &vote).await;
                let mut st = n.lock();
                let view = st.consensus.view();
                // A later timeout resends the kept vote and nothing else.
                let step = st.consensus.on_view_timeout(view).unwrap();
                assert!(step.persist.is_none());
                let resent = |o: &Out| matches!(o, Out::Timeout(v) if *v == vote);
                assert!(step.send.iter().any(resent), "the kept vote is not resent");
                let kept_qc = record.and_then(|i| i.timeout_qc);
                for o in step.send {
                    match o {
                        Out::Timeout(v) => assert_eq!(v, vote),
                        Out::TimeoutQc(q) => assert_eq!(Some(q), kept_qc),
                        _ => panic!("sent a vote it did not keep"),
                    }
                }
            }
        }
    }
}
