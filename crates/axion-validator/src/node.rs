//! A committee member at work: drives [`Consensus`], its lane and the lane
//! votes over the committee RPCs, and persists consensus votes before sending
//! them. The caller executes finalised roads and hands each app hash to
//! [`Node::app_vote`] without waiting for recording or a state save. The member
//! moves to the next epoch as consensus finalises the last road of the current one.

use crate::app::{self, AppVotes};
use crate::blocks::Blocks;
use crate::consensus::Consensus;
#[cfg(feature = "sedna")]
use crate::mempool::SednaWire;
use crate::mempool::{Limits, Mempool, Refused, Tx};
use crate::persisted::Persisted;
use crate::persister::Persister;
use crate::served::{self, Served};
use crate::stats::Stats;
use crate::tips::Tips;
use alloy_primitives::U256;
use axion_p2p::autobahn::{
    BlockHeader, CommitQc, Consensus as Msg, ConsensusMsg, Hash, LaneId, PublicKey, SignedAppVote,
    Timestamp,
};
use axion_p2p::ed25519;
use axion_p2p::follow::Epochs;
use axion_p2p::serve::Routed;
use axion_p2p::verify::{Committee, View};
use axion_wal::Log;
use prost::Message;
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{Error, Result};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::{broadcast, watch};

mod commits;
mod epoch;
mod peers;
mod recovery;
mod rewards;
mod serving;
mod state;
mod tally;
mod tick;
mod votes;

use commits::road_of;
use epoch::log_entered;
use state::State;
use tick::{has_room, Pace};

pub use peers::{BadSignatures, Heard};
pub use rewards::RewardConfig;
pub use serving::{serve, serve_node, serve_with_transport};

const SEGMENT_SIZE: u64 = 64 << 20;
/// CommitQCs kept to serve peers catching up.
const KEEP_QCS: usize = 256;
/// Published consensus messages retained for lagging subscribers.
const OUT_CAPACITY: usize = 1024;
/// Local proposal policy for ordinary transactions and evidence. Execution
/// separately debits SIP-5 authorization bytes after reconstruction.
#[cfg(feature = "pq")]
const DEFAULT_MAX_ROAD_BYTES: u64 = 64 << 20;
#[cfg(not(feature = "pq"))]
const DEFAULT_MAX_ROAD_BYTES: u64 = 0;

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
    /// burst of [`tick::PACE_BURST`]. Zero sets no limit.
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

pub struct Node {
    seed: [u8; 32],
    key: [u8; 32],
    epochs: Arc<dyn Epochs + Send + Sync>,
    genesis: Timestamp,
    view_timeout: Duration,
    lane_votes_to_owner: bool,
    production_window: Option<u64>,
    rewards: Option<rewards::Rewards>,
    tick: Duration,
    max_road_gas: u64,
    /// The tick loop and peer tasks both take this lock to make decisions.
    /// Only the persister releases outbound consensus messages after syncing.
    state: Mutex<State>,
    /// The committee of the road being decided, apart from `state` so routing
    /// a sender never waits for consensus. Replaced while `state` is held, as
    /// consensus enters the epoch.
    committee: RwLock<Arc<Committee>>,
    /// Apart from `state`, so admission does not wait for consensus. Taken
    /// after `state` when both are held.
    mempool: Mutex<Mempool>,
    /// A single permit covers every shard waiting for this lane.
    #[cfg(feature = "sedna")]
    sedna_ready: tokio::sync::Notify,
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
    /// Bumped whenever unclaimed catch-up work becomes available in
    /// `State::unserved`.
    fill_changed: watch::Sender<u64>,
    /// Consensus's current view, so that a peer's proposal for it has its
    /// signatures checked before the lock is taken.
    view: watch::Sender<Option<View>>,
    /// Shared, as every stream to every peer receives each message.
    out: broadcast::Sender<Arc<ConsensusMsg>>,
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

fn vote_road(v: &SignedAppVote) -> u64 {
    v.msg
        .as_ref()
        .and_then(|m| m.road_index)
        .unwrap_or_default()
}

/// The kinds of consensus message, each sent on its own stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConsensusKind {
    Proposal,
    PrepareVote,
    CommitVote,
    TimeoutVote,
    TimeoutQc,
}

impl ConsensusKind {
    /// Each one's name, in order.
    pub const NAMES: [&str; 5] = [
        "proposal",
        "prepare_vote",
        "commit_vote",
        "timeout_vote",
        "timeout_qc",
    ];

    /// The kind of `m`; an empty message counts as a timeout QC.
    pub(crate) fn of(m: &ConsensusMsg) -> Self {
        match m.t {
            Some(Msg::Proposal(_)) => Self::Proposal,
            Some(Msg::PrepareVote(_)) => Self::PrepareVote,
            Some(Msg::CommitVote(_)) => Self::CommitVote,
            Some(Msg::TimeoutVote(_)) => Self::TimeoutVote,
            Some(Msg::TimeoutQc(_)) | None => Self::TimeoutQc,
        }
    }
}

/// A short-lived admission guard for one validator lane. Release before
/// verifying signatures or doing any other off-chain work.
#[cfg(feature = "sedna")]
pub struct SednaLane<'a> {
    pub key: [u8; 32],
    pool: std::sync::MutexGuard<'a, Mempool>,
    ready: &'a tokio::sync::Notify,
}

#[cfg(feature = "sedna")]
impl SednaLane<'_> {
    /// Only pending byte-for-byte retries can skip verification.
    pub fn check(
        &mut self,
        wire: &SednaWire,
        next: u64,
        expiry: u64,
        gas: u64,
    ) -> std::result::Result<bool, Refused> {
        self.pool.check_sedna(wire, next, expiry, gas)
    }

    /// Submit a verified bundle, rechecking exact retries and available space.
    pub fn submit(
        &mut self,
        wire: SednaWire,
        next: u64,
        expiry: u64,
        gas: u64,
    ) -> std::result::Result<(), Refused> {
        if self.pool.enqueue_sedna(wire, next, expiry, gas)? {
            self.ready.notify_one();
        }
        Ok(())
    }
}

impl Node {
    /// Opens the member's records in `cfg.dir` and resumes where it stopped.
    pub fn open(cfg: Config) -> Result<Arc<Self>> {
        Self::open_with_production_window(cfg, None)
    }

    /// As [`Self::open`], optionally sealing an idle lane block in each
    /// production window of the epoch. The window is measured in roads.
    pub fn open_with_production_window(
        cfg: Config,
        production_window: Option<u64>,
    ) -> Result<Arc<Self>> {
        Self::open_with_rewards(cfg, production_window, None)
    }

    /// Capture and carry votes only on networks that opt in to scoring.
    pub fn open_with_rewards(
        cfg: Config,
        production_window: Option<u64>,
        rewards: Option<RewardConfig>,
    ) -> Result<Arc<Self>> {
        if production_window == Some(0) {
            return Err(other("production_window must be positive"));
        }
        if let Some(config) = rewards {
            if production_window.is_none() || !(1..=KEEP_QCS as u64).contains(&config.grace) {
                return Err(other("invalid reward evidence configuration"));
            }
        }
        let key = ed25519::public(&cfg.seed);
        let consensus_dir = cfg.dir.join("consensus");
        axion_wal::log::create_dir(&consensus_dir)?;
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
        let recovery::RecoveredLanes {
            lanes,
            blocks,
            tally,
            lane_votes,
            finalised,
            anchor,
            anchor_next,
        } = recovery::restore_lanes(&cfg, key, &epoch, &served, &qcs, rewards.is_some())?;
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
        let out = broadcast::channel(OUT_CAPACITY).0;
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
        let view_recorded = consensus.view();
        let view_started = Instant::now();
        let view_starts = HashMap::from([(view_recorded.number, view_started)]);
        let state = State {
            epoch,
            consensus,
            max_road_bytes: None,
            #[cfg(all(feature = "pq", feature = "sedna"))]
            sedna_height: None,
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
            pruned_blocks: HashMap::new(),
            pruned_order: VecDeque::new(),
            pruned_bytes: 0,
            fill_qcs: HashSet::new(),
            fill_blocks: HashSet::new(),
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
            last_commit: None,
            view_started,
            view_recorded,
            view_starts,
            leader_commits: HashMap::new(),
            leader_timeouts: HashMap::new(),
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
            production_window,
            rewards: rewards.map(|config| rewards::Rewards::new(config, out.subscribe())),
            tick: cfg.tick,
            max_road_gas: cfg.limits.gas_estimated,
            state: Mutex::new(state),
            committee,
            mempool: Mutex::new(Mempool::new(cfg.limits, cfg.mempool)),
            #[cfg(feature = "sedna")]
            sedna_ready: tokio::sync::Notify::new(),
            blocks: Mutex::new(blocks),
            stats: Stats::default(),
            changed: watch::channel(0).0,
            kept_qcs: watch::channel(kept_qcs).0,
            own_lane: watch::channel((None, None)).0,
            unserved_front: watch::channel(None).0,
            fill_changed: watch::channel(0).0,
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
            // Rebuild the serving queue before pruning the blocks its roads need.
            node.requeue(&mut st);
            for (key, next, parent) in finalised {
                st.lanes.prune(&key, next, Some(parent));
            }
            let step = st.consensus.resume().map_err(other)?;
            node.apply_consensus_step(&mut st, step)?;
        }
        node.keep_app_qcs(&node.lock(), None);
        Ok(node)
    }

    /// Overrides the entire local proposal byte policy, including any Sedna
    /// allowance. Zero disables both byte limits.
    pub fn set_max_road_bytes(&self, bytes: u64) {
        self.lock().max_road_bytes = Some(bytes);
    }

    /// Use the network's activation height for local proposal selection.
    /// Explicit byte overrides take precedence, regardless of setter order.
    #[cfg(all(feature = "pq", feature = "sedna"))]
    pub fn set_sedna_proposal_height(&self, height: u64) {
        self.lock().sedna_height = Some(height);
    }

    /// The road being decided.
    pub fn index(&self) -> u64 {
        self.lock().consensus.index()
    }

    /// The road after the last one executed since this member opened, or 0.
    pub fn executed_below(&self) -> u64 {
        self.lock_mempool().executed_below()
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

    /// The mempool's [`Mempool::sedna_stats`].
    #[cfg(feature = "sedna")]
    pub fn sedna_mempool_stats(&self) -> crate::mempool::SednaMempoolStats {
        self.lock_mempool().sedna_stats()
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

    /// Own lane blocks in flight, counted by stage:
    /// `[lane_qc, proposal, prepare_qc, commit_qc]`.
    pub fn lane_blocks_in_flight(&self) -> [usize; 4] {
        let st = self.lock();
        let proposal = st.consensus.proposal_lane_range(&self.key);
        let mut counts = [0usize; 4];
        for &(n, _, qced) in &st.produced {
            if let Some((first, next, prepared)) = proposal {
                if n >= first && n < next {
                    counts[if prepared { 3 } else { 2 }] += 1;
                    continue;
                }
            }
            if qced || st.tally.qc_from(&self.key, n).is_some() {
                counts[1] += 1;
            } else {
                counts[0] += 1;
            }
        }
        counts
    }

    /// Commits and local view timeouts counted by leader key.
    pub fn leader_stats(&self) -> Vec<([u8; 32], u64, u64)> {
        let st = self.lock();
        let mut keys: Vec<[u8; 32]> = st
            .leader_commits
            .keys()
            .chain(st.leader_timeouts.keys())
            .copied()
            .collect();
        keys.sort_unstable();
        keys.dedup();
        keys.into_iter()
            .map(|k| {
                (
                    k,
                    st.leader_commits.get(&k).copied().unwrap_or(0),
                    st.leader_timeouts.get(&k).copied().unwrap_or(0),
                )
            })
            .collect()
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

    /// Acquire once per batch for preflight, then again after verification.
    #[cfg(feature = "sedna")]
    pub fn sedna_lane(&self) -> std::result::Result<SednaLane<'_>, Refused> {
        if !self.is_member(&self.key) {
            return Err(Refused::NotMember);
        }
        Ok(SednaLane {
            key: self.key,
            pool: self.lock_mempool(),
            ready: &self.sedna_ready,
        })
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
    /// `pays` tells whether a sender's balance covers a cost and `gas_limited`
    /// tells whether `(sender, nonce)` was refused for hitting the road gas limit.
    pub fn try_executed<E>(
        &self,
        road: u64,
        nonce: impl Fn(&[u8; 20]) -> std::result::Result<u64, E>,
        pays: impl Fn(&[u8; 20], &[u8; 32]) -> std::result::Result<bool, E>,
        gas_limited: impl Fn(&[u8; 20], u64) -> bool,
    ) -> std::result::Result<(), E> {
        self.lock_mempool()
            .try_executed(road, nonce, pays, gas_limited)
    }

    /// Also release ordinary transactions whose missing predecessors
    /// executed outside this lane. The account reads use the applied head.
    pub fn try_executed_with_senders<E>(
        &self,
        road: u64,
        senders: impl IntoIterator<Item = [u8; 20]>,
        account: impl Fn(&[u8; 20]) -> std::result::Result<(u64, U256), E>,
        nonce: impl Fn(&[u8; 20]) -> std::result::Result<u64, E>,
        pays: impl Fn(&[u8; 20], &[u8; 32]) -> std::result::Result<bool, E>,
        gas_limited: impl Fn(&[u8; 20], u64) -> bool,
    ) -> std::result::Result<(), E> {
        self.lock_mempool().try_executed_with_senders(
            road,
            senders,
            account,
            nonce,
            pays,
            gas_limited,
        )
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

    /// Signs and sends this member's AppHash vote without waiting for the
    /// application's state save. Prepare and commit votes go through the
    /// consensus persister; lane votes follow lane-log sync.
    pub fn app_vote(&self, road: u64, app_hash: Hash) {
        let Some(epoch) = self.epochs.epoch(road) else {
            return;
        };
        let v = app::vote(
            &self.seed,
            epoch.committee.chain_id(),
            epoch.index,
            road,
            app_hash,
        );
        if let Some(rewards) = &self.rewards {
            if epoch.committee.member(&self.key).is_some() {
                rewards.capture_app(self, road, &v);
            }
        }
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
}

#[cfg(test)]
mod tests;
