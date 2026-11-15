//! A committee member at work: drives [`Consensus`], its lane and the lane
//! votes over the committee RPCs, and persists what it signs before sending it.
//! Executing finalised roads is the caller's; it hands each app hash to
//! [`Node::app_vote`] once the road is durable.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::io::{Error, Result};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime};

use prost::Message;
use seth_p2p::autobahn::{
    BlockHeader, CommitQc, Consensus as Msg, ConsensusMsg, Hash, LaneId, LaneQc, PublicKey,
    Signature, SignedAppVote, SignedBlock, SignedBlockHeader, Timestamp,
};
use seth_p2p::giga::{self, AppVote, LaneProposal, LaneVote};
use seth_p2p::mux::Mux;
use seth_p2p::serve::{self, Votes};
use seth_p2p::verify::{lane_range, verify_lane_vote, Epoch};
use seth_p2p::{ed25519, serve::Validator};
use seth_wal::Log;
use tokio::sync::{broadcast, watch};

use crate::app::{self, AppVotes};
use crate::blocks::Blocks;
use crate::consensus::{Consensus, Out, Step};
use crate::lanes::{Lanes, Pushed, BLOCKS_PER_LANE};
use crate::mempool::{Limits, Mempool, Tx};
use crate::persisted::Persisted;

const SEGMENT_SIZE: u64 = 64 << 20;
/// CommitQCs kept to serve peers catching up.
const KEEP_QCS: usize = 256;
/// Own app votes kept to serve peers that reconnect.
const KEEP_APP_VOTES: usize = 64;

pub struct Config {
    pub seed: [u8; 32],
    /// Where the consensus record, CommitQCs and lane blocks are kept.
    pub dir: PathBuf,
    pub epoch: Epoch,
    /// The timestamp the epoch's first road may carry.
    pub genesis: Timestamp,
    pub view_timeout: Duration,
    pub limits: Limits,
    /// The most transactions the mempool holds.
    pub mempool: usize,
    /// How often the member tries to propose and to produce a lane block.
    pub tick: Duration,
}

/// The votes for one lane's blocks: who voted per block number, and the weight
/// and signatures behind each header hash.
type LaneVotes = BTreeMap<u64, (HashSet<[u8; 32]>, HashMap<Hash, (u64, Vec<Signature>)>)>;

#[derive(Default)]
struct Tally {
    lanes: HashMap<[u8; 32], (u64, LaneVotes)>,
    /// The highest LaneQC formed on each lane.
    qcs: HashMap<[u8; 32], LaneQc>,
}

impl Tally {
    fn push(
        &mut self,
        lane: [u8; 32],
        signer: [u8; 32],
        weight: u64,
        need: u64,
        v: &SignedBlockHeader,
        hash: Hash,
    ) {
        let (Some(header), Some(sig)) = (&v.msg, &v.sig) else {
            return;
        };
        let n = header.block_number.unwrap_or_default();
        let (first, votes) = self.lanes.entry(lane).or_default();
        if n < *first || n >= *first + 2 * BLOCKS_PER_LANE {
            return;
        }
        let (signers, by_hash) = votes.entry(n).or_default();
        if !signers.insert(signer) {
            return;
        }
        let (w, sigs) = by_hash.entry(hash).or_default();
        *w += weight;
        sigs.push(sig.clone());
        let higher = self
            .qcs
            .get(&lane)
            .and_then(|q| q.vote.as_ref()?.block_number)
            .is_none_or(|m| n > m);
        if *w >= need && higher {
            let qc = LaneQc {
                vote: Some(header.clone()),
                sigs: sigs.clone(),
            };
            self.qcs.insert(lane, qc);
        }
    }

    fn prune(&mut self, lane: [u8; 32], first: u64) {
        let (f, votes) = self.lanes.entry(lane).or_default();
        *f = first.max(*f);
        votes.retain(|n, _| *n >= first);
        let stale = self
            .qcs
            .get(&lane)
            .and_then(|q| q.vote.as_ref()?.block_number);
        if stale.is_some_and(|n| n < first) {
            self.qcs.remove(&lane);
        }
    }
}

struct State {
    consensus: Consensus,
    persisted: Persisted,
    commits: Log,
    /// The latest CommitQCs, oldest first.
    qcs: VecDeque<CommitQc>,
    lanes: Lanes,
    blocks: Blocks,
    mempool: Mempool,
    tally: Tally,
    app: AppVotes,
    /// This member's votes for the lane blocks it holds.
    lane_votes: Vec<SignedBlockHeader>,
    app_votes: VecDeque<SignedAppVote>,
    /// The latest message of each kind sent, for peers that reconnect.
    last: [Option<ConsensusMsg>; 5],
}

pub struct Node {
    seed: [u8; 32],
    key: [u8; 32],
    epoch: Epoch,
    view_timeout: Duration,
    tick: Duration,
    state: Mutex<State>,
    /// Bumped whenever the state changes, waking whatever waits on it.
    changed: watch::Sender<u64>,
    out: broadcast::Sender<ConsensusMsg>,
    lane_votes: broadcast::Sender<SignedBlockHeader>,
    app_votes: broadcast::Sender<SignedAppVote>,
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

fn road_of(qc: &CommitQc) -> Option<u64> {
    qc.vote.as_ref()?.header.as_ref()?.index
}

fn kind(m: &ConsensusMsg) -> usize {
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
        let mut qcs = VecDeque::new();
        for (_, r) in records.into_iter().rev().take(KEEP_QCS) {
            qcs.push_front(CommitQc::decode(&r[..]).map_err(other)?);
        }
        let committed = qcs.back().cloned();
        let header = committed
            .as_ref()
            .and_then(|q| q.vote.as_ref()?.header.as_ref());
        let members = cfg.epoch.committee.members().to_vec();
        let mut lanes = Lanes::new(
            cfg.seed,
            members.iter().map(|m| (lane_id(&m.key, m.joined), 0)),
        )
        .map_err(other)?;
        let mut tally = Tally::default();
        for m in &members {
            let (_, next, last) = lane_range(header, (m.key, m.joined)).map_err(other)?;
            lanes.prune(&m.key, next, last);
            tally.prune(m.key, next);
        }
        let keys: Vec<_> = members.iter().map(|m| m.key).collect();
        let (blocks, held) = Blocks::open(&cfg.dir.join("lanes"), &keys)?;
        let mut lane_votes = Vec::new();
        for b in held.into_iter().flat_map(|(_, l)| l) {
            if lanes.push(b.clone()).map_err(other)? == Pushed::Added {
                let header = b.msg.and_then(|b| b.header).unwrap_or_default();
                lane_votes.push(lanes.vote(&header));
            }
        }
        let consensus = Consensus::new(
            cfg.seed,
            cfg.epoch.clone(),
            cfg.genesis,
            cfg.view_timeout,
            committed,
            inner,
        )
        .map_err(other)?;
        let app = AppVotes::new(cfg.epoch.clone(), consensus.index().saturating_sub(1));
        let state = State {
            consensus,
            persisted,
            commits,
            qcs,
            lanes,
            blocks,
            mempool: Mempool::new(cfg.limits, cfg.mempool),
            tally,
            app,
            lane_votes: Vec::new(),
            app_votes: VecDeque::new(),
            last: Default::default(),
        };
        let node = Arc::new(Self {
            seed: cfg.seed,
            key,
            epoch: cfg.epoch,
            view_timeout: cfg.view_timeout,
            tick: cfg.tick,
            state: Mutex::new(state),
            changed: watch::channel(0).0,
            out: broadcast::channel(1024).0,
            lane_votes: broadcast::channel(4096).0,
            app_votes: broadcast::channel(1024).0,
        });
        {
            let mut st = node.lock();
            for v in lane_votes {
                node.vote(&mut st, v);
            }
            let step = st.consensus.resume().map_err(other)?;
            node.handle(&mut st, step)?;
        }
        Ok(node)
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The road being decided.
    pub fn index(&self) -> u64 {
        self.lock().consensus.index()
    }

    /// Queues a transaction for this member's lane, or hands it back.
    pub fn submit(&self, tx: Tx) -> std::result::Result<(), Tx> {
        self.lock().mempool.insert(tx)
    }

    /// Signs and sends this member's app vote for the executed, durable `road`.
    pub fn app_vote(&self, road: u64, app_hash: Hash) {
        let v = app::vote(&self.seed, self.epoch.index, road, app_hash);
        let mut st = self.lock();
        let _ = st.app.push(&v);
        if st.app_votes.len() == KEEP_APP_VOTES {
            st.app_votes.pop_front();
        }
        st.app_votes.push_back(v.clone());
        let _ = self.app_votes.send(v);
    }

    /// Persists what `step` changed, then sends its messages.
    fn handle(&self, st: &mut State, step: Step) -> Result<()> {
        if let Some(inner) = &step.persist {
            st.persisted.store(inner)?;
        }
        if let Some(qc) = step.committed {
            self.committed(st, qc)?;
        }
        for o in step.send {
            let t = match o {
                Out::Prepare(v) => Msg::PrepareVote(v),
                Out::Commit(v) => Msg::CommitVote(v),
                Out::Timeout(v) => Msg::TimeoutVote(v),
                Out::TimeoutQc(q) => Msg::TimeoutQc(q),
            };
            self.send(st, ConsensusMsg { t: Some(t) });
        }
        self.changed.send_modify(|n| *n += 1);
        Ok(())
    }

    fn send(&self, st: &mut State, m: ConsensusMsg) {
        st.last[kind(&m)] = Some(m.clone());
        let _ = self.out.send(m);
    }

    /// Records a finalised road and drops the lane blocks and votes it passed.
    fn committed(&self, st: &mut State, qc: CommitQc) -> Result<()> {
        let index = road_of(&qc).ok_or_else(|| other("CommitQC without a road"))?;
        if st.commits.next().is_some_and(|n| n != index) {
            st.commits.clear()?;
        }
        st.commits.append(index, &qc.encode_to_vec())?;
        st.commits.sync()?;
        st.commits.prune(index.saturating_sub(KEEP_QCS as u64))?;
        let header = qc.vote.as_ref().and_then(|v| v.header.as_ref());
        for m in self.epoch.committee.members() {
            let (_, next, last) = lane_range(header, (m.key, m.joined)).map_err(other)?;
            st.lanes.prune(&m.key, next, last);
            st.blocks.prune(&m.key, next)?;
            st.tally.prune(m.key, next);
            st.lane_votes.retain(|v| {
                let h = v.msg.as_ref();
                h.and_then(lane_of) != Some(m.key)
                    || h.and_then(|h| h.block_number).is_some_and(|n| n >= next)
            });
        }
        if st.qcs.len() == KEEP_QCS {
            st.qcs.pop_front();
        }
        st.qcs.push_back(qc);
        Ok(())
    }

    /// Counts and serves this member's own lane vote.
    fn vote(&self, st: &mut State, v: SignedBlockHeader) {
        self.count(st, &v);
        st.lane_votes.push(v.clone());
        let _ = self.lane_votes.send(v);
    }

    fn count(&self, st: &mut State, v: &SignedBlockHeader) {
        let c = &self.epoch.committee;
        let Ok((signer, hash)) = verify_lane_vote(v, c) else {
            return;
        };
        let Some(lane) = v.msg.as_ref().and_then(lane_of) else {
            return;
        };
        let weight = c.member(&signer).map_or(0, |m| m.weight);
        st.tally.push(lane, signer, weight, c.faulty() + 1, v, hash);
    }

    /// Holds and votes for `block`, once it is synced to disk.
    fn hold(&self, st: &mut State, block: &SignedBlock) -> Result<()> {
        let header = block
            .msg
            .as_ref()
            .and_then(|b| b.header.clone())
            .unwrap_or_default();
        let lane = lane_of(&header).ok_or_else(|| other("block without a lane"))?;
        let n = header.block_number.unwrap_or_default();
        st.blocks.append(&lane, n, block)?;
        st.blocks.sync(&lane)?;
        let v = st.lanes.vote(&header);
        self.vote(st, v);
        self.changed.send_modify(|n| *n += 1);
        Ok(())
    }

    /// Proposes, produces lane blocks and times views out until an error.
    pub async fn run(self: Arc<Self>) -> Result<()> {
        tokio::try_join!(self.clone().tick_loop(), self.clone().timer())?;
        Ok(())
    }

    async fn tick_loop(self: Arc<Self>) -> Result<()> {
        let mut tick = tokio::time::interval(self.tick);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            let mut st = self.lock();
            let st = &mut *st;
            if !st.mempool.is_empty() && st.lanes.has_capacity() {
                let payload = st.mempool.seal(SystemTime::now());
                let block = st.lanes.produce(payload).map_err(other)?;
                self.hold(st, &block)?;
            }
            let qcs = st.tally.qcs.clone();
            if let Some(p) = st
                .consensus
                .propose(SystemTime::now(), &qcs)
                .map_err(other)?
            {
                let step = st.consensus.on_proposal(p.clone()).map_err(other)?;
                self.handle(st, step)?;
                self.send(
                    st,
                    ConsensusMsg {
                        t: Some(Msg::Proposal(p)),
                    },
                );
            }
        }
    }

    async fn timer(self: Arc<Self>) -> Result<()> {
        loop {
            let mut changed = self.changed.subscribe();
            let view = self.lock().consensus.view();
            let deadline = tokio::time::sleep(self.view_timeout);
            tokio::pin!(deadline);
            loop {
                tokio::select! {
                    _ = &mut deadline => {
                        let mut st = self.lock();
                        if st.consensus.view() == view {
                            let step = st.consensus.on_view_timeout(view).map_err(other)?;
                            self.handle(&mut st, step)?;
                        }
                        break;
                    }
                    r = changed.changed() => {
                        r.map_err(other)?;
                        if self.lock().consensus.view() != view {
                            break;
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
            .epoch
            .committee
            .member(&peer)
            .ok_or_else(|| other("peer is not in the committee"))?;
        tokio::try_join!(
            self.send_to(&mux),
            self.take_blocks(&mux, lane_id(&peer, member.joined), peer),
            self.take_lane_votes(&mux),
            self.take_app_votes(&mux),
            self.take_commit_qcs(&mux),
        )?;
        Ok(())
    }

    async fn take_lane_votes(&self, mux: &Mux) -> Result<()> {
        let s = giga::stream_lane_votes(mux).await?;
        loop {
            if let Some(v) = s.recv_msg::<LaneVote>().await?.lane_vote {
                self.count(&mut self.lock(), &v);
            }
        }
    }

    async fn take_app_votes(&self, mux: &Mux) -> Result<()> {
        let s = giga::stream_app_votes(mux).await?;
        loop {
            if let Some(v) = s.recv_msg::<AppVote>().await?.app_vote {
                let _ = self.lock().app.push(&v);
            }
        }
    }

    async fn take_commit_qcs(&self, mux: &Mux) -> Result<()> {
        let s = giga::stream_commit_qcs(mux).await?;
        loop {
            let qc = s.recv_msg::<CommitQc>().await?;
            let mut st = self.lock();
            if let Ok(step) = st.consensus.on_commit_qc(qc) {
                self.handle(&mut st, step)?;
            }
        }
    }

    async fn send_to(&self, mux: &Mux) -> Result<()> {
        let mut out = self.out.subscribe();
        let s = giga::consensus(mux).await?;
        loop {
            let last: Vec<_> = self.lock().last.iter().flatten().cloned().collect();
            for m in last {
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

    async fn take_blocks(&self, mux: &Mux, lane: LaneId, peer: [u8; 32]) -> Result<()> {
        let first = self.lock().lanes.next(&peer).unwrap_or_default();
        let s = giga::stream_lane_proposals(mux, lane, first).await?;
        loop {
            let Some(block) = s.recv_msg::<LaneProposal>().await?.lane_proposal else {
                continue;
            };
            loop {
                let mut changed = self.changed.subscribe();
                {
                    let mut st = self.lock();
                    match st.lanes.push(block.clone()).map_err(other)? {
                        Pushed::Added => {
                            self.hold(&mut st, &block)?;
                            break;
                        }
                        Pushed::Dropped => break,
                        Pushed::Later => {}
                    }
                }
                changed.changed().await.map_err(other)?;
            }
        }
    }
}

impl Validator for Node {
    async fn lane_proposal(&self, lane: &LaneId, number: u64) -> Result<Option<SignedBlock>> {
        if *lane
            != lane_id(
                &self.key,
                self.epoch
                    .committee
                    .member(&self.key)
                    .map_or(0, |m| m.joined),
            )
        {
            return Ok(None);
        }
        loop {
            let mut changed = self.changed.subscribe();
            {
                let st = self.lock();
                if let Some(b) = st.lanes.block(&self.key, number) {
                    return Ok(Some(b.clone()));
                }
                if st.lanes.next(&self.key).is_some_and(|n| number < n) {
                    return Ok(None);
                }
            }
            changed.changed().await.map_err(other)?;
        }
    }

    fn lane_votes(&self) -> Votes<SignedBlockHeader> {
        let new = self.lane_votes.subscribe();
        Votes {
            held: self.lock().lane_votes.clone(),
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
        loop {
            let mut changed = self.changed.subscribe();
            {
                let st = self.lock();
                if let Some(q) = st
                    .qcs
                    .iter()
                    .find(|q| road_of(q).is_some_and(|i| i >= next))
                {
                    return Ok(q.clone());
                }
            }
            changed.changed().await.map_err(other)?;
        }
    }

    async fn push(&self, _from: [u8; 32], msg: ConsensusMsg) -> Result<()> {
        let mut st = self.lock();
        let c = &mut st.consensus;
        let step = match msg.t {
            Some(Msg::Proposal(p)) => c.on_proposal(p),
            Some(Msg::PrepareVote(v)) => c.on_prepare_vote(v),
            Some(Msg::CommitVote(v)) => c.on_commit_vote(v),
            Some(Msg::TimeoutVote(v)) => c.on_timeout_vote(v),
            Some(Msg::TimeoutQc(q)) => c.on_timeout_qc(q),
            None => return Ok(()),
        };
        // A message for a past view, or a bad one, changes nothing.
        if let Ok(step) = step {
            self.handle(&mut st, step)?;
        }
        Ok(())
    }
}

/// Serves the committee member `from` on a server mux.
pub async fn serve(mux: &Mux, from: [u8; 32], node: Arc<Node>) -> Result<()> {
    serve::serve_validator(mux, from, node).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use seth_p2p::giga::{client_config, server_config};
    use seth_p2p::secret::SecretConnection;
    use seth_p2p::verify::{Committee, Member};

    async fn link(a: Arc<Node>, b: Arc<Node>) {
        let (x, y) = tokio::io::duplex(1 << 20);
        let (x, y) = tokio::join!(SecretConnection::new(x), SecretConnection::new(y));
        let (x, y) = (x.unwrap(), y.unwrap());
        let (client, server) = (Mux::new(client_config()), Mux::new(server_config()));
        let c = client.clone();
        tokio::spawn(async move { c.run(x.reader, x.writer).await });
        let s = server.clone();
        tokio::spawn(async move { s.run(y.reader, y.writer).await });
        let (ka, kb) = (a.key, b.key);
        tokio::spawn(async move { serve(&server, ka, b).await });
        tokio::spawn(async move { a.run_peer(client, kb).await });
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn four_members_finalise_a_lane_block() {
        let seeds: Vec<[u8; 32]> = (1..=4).map(|i| [i; 32]).collect();
        let members = seeds
            .iter()
            .map(|s| Member {
                key: ed25519::public(s),
                joined: 0,
                weight: 1,
            })
            .collect();
        let epoch = Epoch {
            index: 0,
            first_road: 0,
            next_road: 1 << 20,
            committee: Committee::new(members).unwrap(),
        };
        let now = SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap();
        let genesis = Timestamp {
            seconds: Some(now.as_secs() as i64),
            nanos: Some(0),
        };
        let dirs: Vec<_> = seeds.iter().map(|_| tempfile::tempdir().unwrap()).collect();
        let nodes: Vec<_> = seeds
            .iter()
            .zip(&dirs)
            .map(|(seed, dir)| {
                Node::open(Config {
                    seed: *seed,
                    dir: dir.path().to_owned(),
                    epoch: epoch.clone(),
                    genesis: genesis.clone(),
                    view_timeout: Duration::from_millis(500),
                    limits: Limits {
                        txs: 100,
                        gas_wanted: u64::MAX,
                        gas_estimated: u64::MAX,
                    },
                    mempool: 100,
                    tick: Duration::from_millis(20),
                })
                .unwrap()
            })
            .collect();
        for a in &nodes {
            for b in &nodes {
                if a.key != b.key {
                    link(a.clone(), b.clone()).await;
                }
            }
            tokio::spawn(a.clone().run());
        }
        let tx = Tx {
            raw: vec![7],
            gas_wanted: 21_000,
            gas_estimated: 21_000,
        };
        assert!(nodes[0].submit(tx).is_ok());
        let lane = nodes[0].key;
        for n in &nodes {
            let mut next = 0;
            let found = tokio::time::timeout(Duration::from_secs(20), async {
                loop {
                    let qc = n.commit_qc(next).await.unwrap();
                    next = road_of(&qc).unwrap() + 1;
                    let header = qc.vote.as_ref().and_then(|v| v.header.as_ref());
                    if lane_range(header, (lane, 0)).unwrap().1 > 0 {
                        return next;
                    }
                }
            })
            .await
            .expect("the lane block is finalised");
            assert!(found > 0);
        }
    }
}
