//! Drives outbound committee streams, tracks connections, and fills gaps in finalised roads.
//! Screens signatures before taking the state lock and syncs lane blocks in append order before voting.
use super::commits::road_of;
use super::state::State;
use super::{lane_id, lane_of, other, ConsensusKind, Node};
use crate::lanes::{Lanes, Pushed};
use crate::stats::{Signed, Stats};
use axion_p2p::autobahn::{
    AppProposal, AppQc, Block, CommitQc, FullCommitQc, Hash, LaneId, SignedAppVote, SignedBlock,
};
use axion_p2p::follow::Epochs;
use axion_p2p::giga::{self, AppVote, LaneVote};
use axion_p2p::hot;
use axion_p2p::mux::Mux;
use axion_p2p::verify::{
    app_vote_signer, block_header_hash, lane_range, lane_vote_signer, verify_app_qc, verify_block,
    verify_commit_qc, verify_full_commit_qc, Committee, Epoch,
};
use prost::Message;
use std::collections::HashMap;
use std::io::Result;
use std::sync::{Arc, PoisonError, Weak};
use std::time::{Duration, Instant};
use tokio::sync::{broadcast, oneshot, watch};
use tokio::task::JoinSet;

/// How long a member waits for a peer to give it a road it could not serve.
const ASK_PEER: Duration = Duration::from_secs(2);
/// Most unserved roads a peer task scans under the state lock per claim pass.
const FILL_SCAN_ROADS: usize = 32;
/// How long a member waits before asking a peer for that road again.
const ASK_RETRY: Duration = Duration::from_secs(1);

/// What verifying a peer's vote before the state lock against `committee`
/// found; it stands, either way, only while that is still the current
/// committee.
pub(super) struct Checked<T> {
    pub(super) committee: Arc<Committee>,
    pub(super) signed: axion_p2p::verify::Result<T>,
}

/// What this member has heard from a peer.
#[derive(Clone, Debug, Default)]
pub struct Heard {
    /// Consensus messages received, by [`ConsensusKind`].
    pub messages: [u64; ConsensusKind::NAMES.len()],
    /// When the last consensus message came.
    pub last: Option<Instant>,
    /// Outbound connections and the occupied inbound slot, if any.
    pub connections: u32,
    pub(super) inbound: Option<watch::Sender<()>>,
    /// The gate shared by an inbound session and its replacements.
    pub(super) inbound_serving: Weak<tokio::sync::Mutex<()>>,
    /// Its signatures that failed lately.
    pub bad_signatures: BadSignatures,
}

/// More signatures by members than this failing within a second, from one
/// peer, close the connection the last came on.
pub(super) const BAD_SIGNATURES: f64 = 8.0;

/// A peer's failed signatures, in a bucket draining `BAD_SIGNATURES` a
/// second.
#[derive(Clone, Debug, Default)]
pub struct BadSignatures {
    held: f64,
    last: Option<Instant>,
}

impl BadSignatures {
    /// Adds one that failed at `now`; false once the bucket overflows.
    pub(super) fn add(&mut self, now: Instant) -> bool {
        let drained = self.last.map_or(0.0, |t| {
            now.saturating_duration_since(t).as_secs_f64() * BAD_SIGNATURES
        });
        self.held = (self.held - drained).max(0.0) + 1.0;
        self.last = Some(now);
        self.held <= BAD_SIGNATURES
    }
}

/// Closes a peer's connection in `Heard` when dropped.
pub(super) struct Connected<'a> {
    pub(super) node: &'a Node,
    pub(super) peer: [u8; 32],
    pub(super) inbound: Option<watch::Sender<()>>,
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

/// Releases a peer's in-flight FullCommitQC claim on drop and wakes waiting peers.
struct QcClaim {
    node: Arc<Node>,
    index: Option<u64>,
}

impl Drop for QcClaim {
    fn drop(&mut self) {
        if let Some(index) = self.index.take() {
            self.node.lock().fill_qcs.remove(&index);
            self.node.fill_changed.send_modify(|n| *n += 1);
        }
    }
}

/// Releases a peer's in-flight lane block claim on drop and wakes waiting peers
/// if the block was not filled.
struct BlockClaim {
    node: Arc<Node>,
    key: Option<(u64, usize)>,
}

impl BlockClaim {
    fn disarm(mut self) {
        self.key = None;
    }
}

impl Drop for BlockClaim {
    fn drop(&mut self) {
        if let Some(key) = self.key.take() {
            self.node.lock().fill_blocks.remove(&key);
            self.node.fill_changed.send_modify(|n| *n += 1);
        }
    }
}

fn lane_proposal_epoch(epochs: &dyn Epochs, current: &Epoch, index: u64) -> Option<Epoch> {
    if index == current.index {
        return Some(current.clone());
    }
    let road = if index < current.index {
        if index.checked_add(1)? != current.index {
            return None;
        }
        current.first_road.checked_sub(1)?
    } else {
        let len = current.next_road.checked_sub(current.first_road)?;
        let offset = len.checked_mul(index - current.index)?;
        current.first_road.checked_add(offset)?
    };
    epochs.epoch(road).filter(|epoch| epoch.index == index)
}

fn check_lane_proposal_epoch(epochs: &dyn Epochs, st: &State, block: &SignedBlock) -> Result<()> {
    let Some(index) = block.epoch_index else {
        return Ok(());
    };
    let current = &st.epoch;
    let epoch = lane_proposal_epoch(epochs, current, index)
        .ok_or_else(|| other("unknown lane proposal epoch"))?;
    if !committee_has_lane(&epoch, block) {
        return Err(other("lane proposal is not on a committee lane"));
    }
    if index < current.index && (!committee_has_lane(current, block) || !on_closing_road(st, block))
    {
        return Err(other(
            "lane proposal is outside the previous epoch boundary",
        ));
    }
    Ok(())
}

// Only the tip is directly certified; earlier blocks need the road's
// certified fetch path to link them back to that tip.
fn on_closing_road(st: &State, block: &SignedBlock) -> bool {
    let Some(road) = st.epoch.first_road.checked_sub(1) else {
        return false;
    };
    let Ok(i) = st.qcs.binary_search_by_key(&Some(road), road_of) else {
        return false;
    };
    let boundary = st.qcs[i].vote.as_ref().and_then(|v| v.header.as_ref());
    let Some(header) = block.msg.as_ref().and_then(|b| b.header.as_ref()) else {
        return false;
    };
    let (Some(key), Some(joined), Some(number)) = (
        lane_of(header),
        header.lane_id.as_ref().and_then(|id| id.joined),
        header.block_number,
    ) else {
        return false;
    };
    lane_range(boundary, (key, joined)).is_ok_and(|(first, next, last)| {
        number >= first
            && next.checked_sub(1) == Some(number)
            && block_header_hash(header).is_ok_and(|hash| hash == last)
    })
}

fn committee_has_lane(epoch: &Epoch, block: &SignedBlock) -> bool {
    let Some(header) = block.msg.as_ref().and_then(|b| b.header.as_ref()) else {
        return false;
    };
    lane_of(header)
        .and_then(|key| epoch.committee.member(&key))
        .is_some_and(|member| {
            header.lane_id.as_ref().and_then(|lane| lane.joined) == Some(member.joined)
        })
}

impl Node {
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
    pub(super) fn ended(&self, r: Result<()>) -> Result<()> {
        if r.as_ref().is_err_and(axion_p2p::serve::is_refused) {
            Stats::bump(&self.stats.closed_bad_signatures);
        }
        r
    }

    /// Fills in, from the member on `mux`, unclaimed FullCommitQCs and missing
    /// lane blocks of finalised roads in `unserved`. Claims are coordinated
    /// across peer tasks so each item is asked of one peer at a time, and up
    /// to `GET_BLOCK.concurrent` blocks are fetched in parallel per peer.
    pub(super) async fn fill_from(self: &Arc<Self>, mux: &Mux) -> Result<()> {
        let mut fill_changed = self.fill_changed.subscribe();
        let mut front_changed = self.unserved_front.subscribe();
        let mut missed_qcs: HashMap<u64, Instant> = HashMap::new();
        let mut missed_blocks: HashMap<(u64, usize), Instant> = HashMap::new();
        loop {
            fill_changed.borrow_and_update();
            front_changed.borrow_and_update();
            let now = Instant::now();
            missed_qcs.retain(|_, until| *until > now);
            missed_blocks.retain(|_, until| *until > now);

            enum Work {
                Qc(QcClaim, u64),
                Blocks(Vec<(BlockClaim, usize, Hash)>),
                None,
            }

            let work = {
                let mut st = self.lock();
                if let Some(front) = st.unserved.front().map(|u| u.index) {
                    missed_qcs.retain(|&r, _| r >= front);
                    missed_blocks.retain(|&(r, _), _| r >= front);
                } else {
                    missed_qcs.clear();
                    missed_blocks.clear();
                }
                let claim_blocks = |st: &mut State, start_index: usize| {
                    let cap = giga::GET_BLOCK.concurrent as usize;
                    let mut batch = Vec::with_capacity(cap);
                    for u in st.unserved.iter().take(FILL_SCAN_ROADS).skip(start_index) {
                        let Some(full) = &u.full else {
                            continue;
                        };
                        let len = full.headers.len();
                        for (offset, h) in full.headers.iter().enumerate() {
                            if u.blocks.get(offset).is_some_and(Option::is_some) {
                                continue;
                            }
                            if st.fill_blocks.contains(&(u.index, offset))
                                || missed_blocks.contains_key(&(u.index, offset))
                            {
                                continue;
                            }
                            let Ok(want) = block_header_hash(h) else {
                                continue;
                            };
                            batch.push((u.index, len, offset, want));
                            if batch.len() == cap {
                                break;
                            }
                        }
                        if batch.len() == cap {
                            break;
                        }
                    }
                    batch
                        .into_iter()
                        .map(|(index, len, offset, want)| {
                            st.fill_blocks.insert((index, offset));
                            let claim = BlockClaim {
                                node: Arc::clone(self),
                                key: Some((index, offset)),
                            };
                            (claim, len, want)
                        })
                        .collect::<Vec<_>>()
                };

                // Give the front road priority over QC lookahead so a peer
                // holding the front road's blocks is not stalled retrying
                // later QCs it cannot serve.
                let front_qc = st
                    .unserved
                    .front()
                    .filter(|u| {
                        u.full.is_none()
                            && !st.fill_qcs.contains(&u.index)
                            && !missed_qcs.contains_key(&u.index)
                    })
                    .map(|u| u.index);
                let front_has_qc = st.unserved.front().is_some_and(|u| u.full.is_some());
                if let Some(index) = front_qc {
                    st.fill_qcs.insert(index);
                    let claim = QcClaim {
                        node: Arc::clone(self),
                        index: Some(index),
                    };
                    Work::Qc(claim, index)
                } else if front_has_qc {
                    let claimed = claim_blocks(&mut st, 0);
                    if !claimed.is_empty() {
                        Work::Blocks(claimed)
                    } else if let Some(index) = st
                        .unserved
                        .iter()
                        .skip(1)
                        .take(FILL_SCAN_ROADS - 1)
                        .find(|u| {
                            u.full.is_none()
                                && !st.fill_qcs.contains(&u.index)
                                && !missed_qcs.contains_key(&u.index)
                        })
                        .map(|u| u.index)
                    {
                        st.fill_qcs.insert(index);
                        let claim = QcClaim {
                            node: Arc::clone(self),
                            index: Some(index),
                        };
                        Work::Qc(claim, index)
                    } else {
                        Work::None
                    }
                } else if let Some(index) = st
                    .unserved
                    .iter()
                    .skip(1)
                    .take(FILL_SCAN_ROADS - 1)
                    .find(|u| {
                        u.full.is_none()
                            && !st.fill_qcs.contains(&u.index)
                            && !missed_qcs.contains_key(&u.index)
                    })
                    .map(|u| u.index)
                {
                    st.fill_qcs.insert(index);
                    let claim = QcClaim {
                        node: Arc::clone(self),
                        index: Some(index),
                    };
                    Work::Qc(claim, index)
                } else {
                    let claimed = claim_blocks(&mut st, 1);
                    if claimed.is_empty() {
                        Work::None
                    } else {
                        Work::Blocks(claimed)
                    }
                }
            };

            match work {
                Work::Qc(claim, index) => {
                    self.fill_qcs_from(mux, claim, index, &mut missed_qcs).await;
                }
                Work::Blocks(batch) => {
                    self.fill_blocks_from(mux, batch, &mut missed_blocks).await;
                }
                Work::None => {
                    let next_retry = missed_qcs
                        .values()
                        .chain(missed_blocks.values())
                        .copied()
                        .min();
                    match next_retry {
                        Some(at) => {
                            tokio::select! {
                                r = fill_changed.changed() => r.map_err(other)?,
                                r = front_changed.changed() => r.map_err(other)?,
                                () = tokio::time::sleep_until(at.into()) => {}
                            }
                        }
                        None => {
                            tokio::select! {
                                r = fill_changed.changed() => r.map_err(other)?,
                                r = front_changed.changed() => r.map_err(other)?,
                            }
                        }
                    }
                }
            }
        }
    }

    /// Streams consecutive unclaimed FullCommitQCs starting at `first` from
    /// `mux` on a single `STREAM_FULL_COMMIT_QCS` stream.
    async fn fill_qcs_from(
        self: &Arc<Self>,
        mux: &Mux,
        mut claim: QcClaim,
        first: u64,
        missed_qcs: &mut HashMap<u64, Instant>,
    ) {
        let stream = tokio::time::timeout(ASK_PEER, giga::stream_full_commit_qcs(mux, first))
            .await
            .map_err(other)
            .and_then(|r| r);
        let Ok(stream) = stream else {
            missed_qcs.insert(first, Instant::now() + ASK_RETRY);
            return;
        };
        let mut want = first;
        loop {
            let received = tokio::time::timeout(ASK_PEER, stream.recv_msg::<FullCommitQc>())
                .await
                .map_err(other)
                .and_then(|r| r);
            let Ok(full) = received else {
                missed_qcs.insert(want, Instant::now() + ASK_RETRY);
                return;
            };
            let Some(epoch) = self.epochs.epoch(want) else {
                missed_qcs.insert(want, Instant::now() + ASK_RETRY);
                return;
            };
            let Ok(road) = verify_full_commit_qc(&full, &epoch) else {
                missed_qcs.insert(want, Instant::now() + ASK_RETRY);
                return;
            };
            if road.index() != want {
                missed_qcs.insert(want, Instant::now() + ASK_RETRY);
                return;
            }
            let next = want + 1;
            let claimed_next = {
                let mut st = self.lock();
                self.keep_full_commit_qc(&mut st, want, full);
                st.fill_qcs.remove(&want);
                let has_next = st
                    .unserved
                    .iter()
                    .any(|u| u.index == next && u.full.is_none())
                    && !st.fill_qcs.contains(&next)
                    && !missed_qcs.contains_key(&next);
                if has_next {
                    st.fill_qcs.insert(next);
                }
                has_next
            };
            if !claimed_next {
                claim.index = None;
                return;
            }
            claim.index = Some(next);
            want = next;
        }
    }

    /// Fetches `batch` of claimed blocks in parallel from `mux`, releasing
    /// each claim as it finishes.
    async fn fill_blocks_from(
        self: &Arc<Self>,
        mux: &Mux,
        batch: Vec<(BlockClaim, usize, Hash)>,
        missed_blocks: &mut HashMap<(u64, usize), Instant>,
    ) {
        let mut tasks = JoinSet::new();
        for (claim, len, want) in batch {
            let node = Arc::clone(self);
            let mux = mux.clone();
            tasks.spawn(async move {
                let (index, offset) = claim.key.expect("claim holds key");
                let started = Instant::now();
                let got = tokio::time::timeout(
                    ASK_PEER,
                    giga::get_block(&mux, index, offset as u64, node.rewards.is_some()),
                )
                .await
                .map_err(other)
                .and_then(|got| got);
                Stats::bump(&node.stats.fetches);
                Stats::add(&node.stats.fetch_nanos, started.elapsed());
                match got {
                    Ok(Some(b)) if verify_block(&b, &want).is_ok() => {
                        node.keep_block(index, len, offset, b);
                        claim.disarm();
                        None
                    }
                    Ok(_) => {
                        Stats::bump(&node.stats.fetch_misses);
                        Some((index, offset))
                    }
                    Err(_) => {
                        Stats::bump(&node.stats.fetch_failures);
                        Some((index, offset))
                    }
                }
            });
        }
        while let Some(res) = tasks.join_next().await {
            if let Ok(Some(key)) = res {
                missed_blocks.insert(key, Instant::now() + ASK_RETRY);
            }
        }
    }

    /// Keeps lane block `b`, at `offset` among the `len` headers of road
    /// `index`, if that road still waits for a header or lane block.
    pub(super) fn keep_block(&self, index: u64, len: usize, offset: usize, b: Block) {
        let st = &mut *self.lock();
        st.fill_blocks.remove(&(index, offset));
        let Some(u) = st
            .unserved
            .iter_mut()
            .find(|u| u.index == index && !u.complete())
        else {
            return;
        };
        u.blocks.resize(len, None);
        let size = b.encoded_len();
        if let Some(old) = u.blocks[offset].replace(b) {
            st.unserved_bytes -= old.encoded_len();
        }
        st.unserved_bytes += size;
        st.trim_pruned();
        self.serve_known(st);
    }

    async fn take_lane_votes(&self, mux: &Mux, peer: [u8; 32]) -> Result<()> {
        let s = giga::stream_lane_votes(mux).await?;
        loop {
            self.take_lane_vote(peer, &s.recv_msg::<LaneVote>().await?)?;
        }
    }

    pub(super) fn take_lane_vote(&self, peer: [u8; 32], v: &LaneVote) -> Result<()> {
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

    pub(super) fn take_app_vote(&self, peer: [u8; 32], v: &SignedAppVote) -> Result<()> {
        let checked = self.check_app_vote(v);
        let mut st = self.lock();
        if self.bad_signature(&checked) {
            self.refuse(&mut st, peer, Signed::AppVote)?;
        }
        self.count_app_vote(&mut st, v, checked);
        Ok(())
    }

    pub(super) fn count_app_vote(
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
    pub(super) fn current<T>(
        &self,
        checked: Option<Checked<T>>,
    ) -> Option<axion_p2p::verify::Result<T>> {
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
    pub(super) fn bad_signature<T>(&self, checked: &Option<Checked<T>>) -> bool {
        checked.as_ref().is_some_and(|k| {
            k.signed
                .as_ref()
                .is_err_and(axion_p2p::verify::Error::is_bad_signature)
                && self.is_current(&k.committee)
        })
    }

    /// Counts a failed signature `peer` sent in a `what`, failing once more
    /// than `BAD_SIGNATURES` have within a second so that the connection it
    /// came on closes. The peer may connect again.
    pub(super) fn refuse(&self, st: &mut State, peer: [u8; 32], what: Signed) -> Result<()> {
        Stats::bump(&self.stats.bad_signatures[what as usize]);
        let heard = st.heard.entry(peer).or_default();
        if heard.bad_signatures.add(Instant::now()) {
            return Ok(());
        }
        Err(axion_p2p::serve::refused(format!(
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
    pub(super) fn take_app_qc(&self, qc: AppQc) {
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
    pub(super) fn take_commit_qc(&self, peer: [u8; 32], qc: CommitQc) -> Result<()> {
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
            self.apply_consensus_step(&mut st, step)?;
        }
        Ok(())
    }

    /// Sends each kind of consensus message on its own stream. A stream holds
    /// one unread message, so sharing one costs a round trip per message.
    async fn send_to(&self, mux: &Mux) -> Result<()> {
        tokio::try_join!(
            self.send_kind(mux, ConsensusKind::Proposal),
            self.send_kind(mux, ConsensusKind::PrepareVote),
            self.send_kind(mux, ConsensusKind::CommitVote),
            self.send_kind(mux, ConsensusKind::TimeoutVote),
            self.send_kind(mux, ConsensusKind::TimeoutQc),
        )
        .map(drop)
    }

    async fn send_kind(&self, mux: &Mux, kind: ConsensusKind) -> Result<()> {
        let mut out = self.out.subscribe();
        let s = giga::consensus(mux).await?;
        loop {
            for m in self
                .persister
                .last()
                .iter()
                .filter(|m| ConsensusKind::of(m) == kind)
            {
                s.send_msg(m.as_ref()).await?;
            }
            loop {
                match out.recv().await {
                    Ok(m) if ConsensusKind::of(&m) == kind => s.send_msg(m.as_ref()).await?,
                    Ok(_) => {}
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
            while let Ok(m) = giga::recv_lane_proposal(&s, self.rewards.is_some()).await {
                if let Some(block) = m.into_block() {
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
    pub(super) async fn take_block(self: &Arc<Self>, block: SignedBlock) -> Result<()> {
        super::rewards::check_enabled(&block, self.rewards.is_some())?;
        if block.epoch_index.is_some() {
            check_lane_proposal_epoch(&*self.epochs, &self.lock(), &block)?;
        }
        let chain_id = self.lock().lanes.chain_id();
        let checked = Lanes::check(chain_id, block).map_err(|e| {
            if !e.is_bad_signature() {
                return other(e);
            }
            Stats::bump(&self.stats.bad_signatures[Signed::LaneBlock as usize]);
            axion_p2p::serve::refused(e.to_string())
        })?;
        loop {
            let mut changed = self.changed.subscribe();
            let written = {
                let mut st = self.lock();
                if checked.block().epoch_index.is_some()
                    && check_lane_proposal_epoch(&*self.epochs, &st, checked.block()).is_err()
                {
                    return Ok(());
                }
                match st.lanes.push_checked(&checked).map_err(other)? {
                    Pushed::Added => {
                        if let Some(created) = checked
                            .block()
                            .msg
                            .as_ref()
                            .and_then(|b| b.payload.as_ref())
                            .and_then(|p| p.created_at.as_ref())
                            .and_then(|t| {
                                Some(Duration::new(
                                    t.seconds?.try_into().ok()?,
                                    t.nanos?.try_into().ok()?,
                                ))
                            })
                        {
                            let now = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .unwrap_or_default();
                            self.stats
                                .lane_block_receive
                                .observe(now.saturating_sub(created));
                        }
                        let header = checked.block().msg.as_ref().and_then(|b| b.header.as_ref());
                        let lane = header
                            .and_then(lane_of)
                            .ok_or_else(|| other("block without a lane"))?;
                        let (done, synced) = oneshot::channel();
                        let before = st.syncing.insert(lane, synced);
                        let mut blocks = self.lock_blocks();
                        drop(st);
                        // The lane has advanced. Only reopening its log can
                        // establish which blocks survived a failed write.
                        let written = self
                            .append_lane_block(&mut blocks, &lane, checked.block())
                            .inspect_err(|e| self.persister.fail(e))?;
                        Some((written, before, done))
                    }
                    Pushed::Dropped => return Ok(()),
                    Pushed::Later => None,
                }
            };
            if let Some((written, before, done)) = written {
                let node = self.clone();
                tokio::spawn(async move {
                    if let Some(before) = before {
                        if before.await.is_err() {
                            return;
                        }
                    }
                    if let Err(e) = node.sync_and_vote(written).await {
                        node.persister.fail(&e);
                        return;
                    }
                    let _ = done.send(());
                });
                return Ok(());
            }
            changed.changed().await.map_err(other)?;
        }
    }
}
