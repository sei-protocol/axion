//! Serves committee and follower RPCs and assembles finalised roads for them.
//! Only durable commits enter the served window; disk reads are bounded and run outside the locks.
use super::commits::road_of;
use super::peers::{Checked, Connected};
use super::state::State;
use super::{lane_id, lane_of, other, ConsensusKind, Node};
use crate::lanes::HeldBlock;
use crate::persister::Point;
use crate::served::{self, Found, Served};
use crate::stats::Signed;
use axion_p2p::autobahn::{
    AppQc, Block, CommitQc, Consensus as Msg, ConsensusMsg, FullCommitQc, LaneBlockPos, LaneId,
    SignedAppVote, SignedBlock,
};
use axion_p2p::giga::LaneVote;
use axion_p2p::mux::Mux;
use axion_p2p::serve::{self, Routed, Validator, Votes};
use axion_p2p::verify::{block_header_hash, lane_range, verify_full_commit_qc, Epoch};
use prost::bytes::Bytes;
use prost::Message;
use std::future::Future;
use std::io::{Error, ErrorKind, Result};
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::{watch, Semaphore};

/// The most finalised roads that wait for `served` behind one with an
/// unknown header or a missing lane block, before that one is given up.
pub(super) const MAX_UNSERVED: usize = 1024;

/// The most served roads decoded concurrently for peer requests.
const MAX_SERVED_READS: usize = 8;
static SERVED_READS: ServedReads = ServedReads::new();

/// A finalised road on its way to `served`: the lane blocks of it held here,
/// by header position, and its FullCommitQC once every header in it is known.
pub(super) struct Unserved<B = Block> {
    pub(super) index: u64,
    pub(super) full: Option<FullCommitQc>,
    pub(super) blocks: Vec<Option<B>>,
}

impl Unserved<Arc<HeldBlock>> {
    /// Once the lanes are pruned the road normally owns each block outright.
    /// An in-flight proposal or a lane retained on recovery can still share it.
    fn into_owned(self) -> Unserved {
        Unserved {
            index: self.index,
            full: self.full,
            blocks: self
                .blocks
                .into_iter()
                .map(|b| b.and_then(|b| Arc::unwrap_or_clone(b).signed.msg))
                .collect(),
        }
    }
}

impl Unserved {
    /// Whether every header and lane block of the road is held.
    pub(super) fn complete(&self) -> bool {
        self.full.is_some() && self.blocks.iter().all(Option::is_some)
    }

    pub(super) fn bytes(&self) -> usize {
        self.blocks.iter().flatten().map(Message::encoded_len).sum()
    }
}

/// Road `qc` with the headers and lane blocks of it that `st` holds. A header
/// comes from a held block, a lane vote or a LaneQC, each walked back from the
/// hash its lane range ends on.
fn served_road(st: &State, epoch: &Epoch, index: u64, qc: &CommitQc) -> Unserved<Arc<HeldBlock>> {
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
            let held = st.lanes.held_block(&m.key, n);
            let matched = held
                .and_then(|b| b.signed.msg.as_ref()?.header.as_ref())
                .filter(|h| block_header_hash(h).ok() == want);
            let block = matched.and(held).cloned();
            let found = matched
                .cloned()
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

impl Node {
    pub(super) fn publish_unserved_front(&self, st: &State) {
        let front = st.unserved.front().map(|u| (u.index, u.complete()));
        self.unserved_front
            .send_if_modified(|was| std::mem::replace(was, front) != front);
    }

    /// Keeps new AppQCs to serve, and serves past the roads `st` has moved
    /// past without one.
    pub(super) fn keep_app_qcs(&self, st: &State, qcs: impl IntoIterator<Item = AppQc>) {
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
    pub(super) fn serve_known(&self, st: &mut State) {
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
                    target: "axion_validator::node",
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
                    target: "axion_validator::node",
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
        if !st.unserved.iter().any(|u| u.full.is_none()) {
            st.clear_pruned();
        }
        self.publish_unserved_front(st);
    }

    /// Attaches `full` to road `index` in `unserved` and fills any blocks
    /// already held in memory from recent lane prunes or active lanes.
    pub(super) fn keep_full_commit_qc(&self, st: &mut State, index: u64, full: FullCommitQc) {
        let Some(pos) = st
            .unserved
            .iter()
            .position(|u| u.index == index && u.full.is_none())
        else {
            return;
        };
        let mut found = Vec::new();
        for (offset, h) in full.headers.iter().enumerate() {
            if st.unserved[pos]
                .blocks
                .get(offset)
                .is_some_and(Option::is_some)
            {
                continue;
            }
            let Ok(want) = block_header_hash(h) else {
                continue;
            };
            let block = st.take_pruned(&want).or_else(|| {
                let lane = lane_of(h)?;
                let n = h.block_number?;
                st.lanes
                    .block(&lane, n)
                    .and_then(|b| b.msg.clone())
                    .filter(|b| {
                        b.header
                            .as_ref()
                            .is_some_and(|bh| block_header_hash(bh).ok() == Some(want))
                    })
            });
            if let Some(b) = block {
                found.push((offset, b));
            }
        }
        let u = &mut st.unserved[pos];
        u.blocks.resize(full.headers.len(), None);
        for (offset, b) in found {
            let size = b.encoded_len();
            if let Some(old) = u.blocks[offset].replace(b) {
                st.unserved_bytes -= old.encoded_len();
            }
            st.unserved_bytes += size;
        }
        u.full = Some(full);
        let needs_blocks = !u.complete();
        st.trim_pruned();
        self.serve_known(st);
        if needs_blocks {
            self.fill_changed.send_modify(|n| *n += 1);
        }
    }

    pub(super) fn queue_and_prune_committed_road(
        &self,
        st: &mut State,
        index: u64,
        qc: &CommitQc,
        missed: u64,
    ) -> Result<()> {
        let missed = missed.max(index.saturating_sub(MAX_UNSERVED as u64));
        st.unserved.extend((missed..index).map(|index| Unserved {
            index,
            full: None,
            blocks: Vec::new(),
        }));
        let road = served_road(st, &st.epoch, index, qc);
        let keep_pruned = road.full.is_none() || st.unserved.iter().any(|u| u.full.is_none());
        let dropped = self.prune_finalised_lanes(st, index, qc, keep_pruned)?;
        let road = road.into_owned();
        let incomplete = missed < index || !road.complete();
        if !road.complete() {
            tracing::debug!(target: "axion_validator::node", road = index, "waits for a lane block from another member");
        }
        st.unserved_bytes += road.bytes();
        st.unserved.push_back(road);
        st.trim_pruned();
        for (h, b) in dropped {
            st.keep_pruned(h, b);
        }
        if incomplete {
            self.fill_changed.send_modify(|n| *n += 1);
        }
        Ok(())
    }

    /// Queues the roads of the commits log after the last one `served` holds,
    /// as a restart drops the roads that were waiting to be served.
    pub(super) fn requeue(&self, st: &mut State) {
        let Some(last) = st.qcs.back().and_then(road_of) else {
            return;
        };
        let first = st.qcs.front().and_then(road_of).unwrap_or(last);
        let next = self.lock_served().next().unwrap_or(first);
        let from = next.max((last + 1).saturating_sub(MAX_UNSERVED as u64));
        let mut epoch: Option<Epoch> = None;
        let mut incomplete = false;
        for index in from..=last {
            let road = match st.qcs.iter().find(|q| road_of(q) == Some(index)) {
                Some(qc) => {
                    if epoch.as_ref().is_none_or(|e| index >= e.next_road) {
                        epoch = self.epochs.epoch(index);
                    }
                    served_road(st, epoch.as_ref().unwrap_or(&st.epoch), index, qc).into_owned()
                }
                None => Unserved {
                    index,
                    full: None,
                    blocks: Vec::new(),
                },
            };
            incomplete |= !road.complete();
            st.unserved_bytes += road.bytes();
            st.unserved.push_back(road);
        }
        st.trim_pruned();
        self.serve_known(st);
        if incomplete {
            self.fill_changed.send_modify(|n| *n += 1);
        }
    }

    async fn held_proposal(&self, lane: &LaneId, number: u64) -> Result<Option<Arc<HeldBlock>>> {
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
                let mut st = self.lock();
                if st.unsynced != Some(number) {
                    let epoch = st.epoch.index;
                    if let Some(block) = st.lanes.own_proposal(lane, number, epoch) {
                        return Ok(Some(block));
                    }
                    if st.lanes.next(&self.key).is_some_and(|n| number < n) {
                        return Ok(None);
                    }
                }
            }
            own.changed().await.map_err(other)?;
        }
    }
}

impl Validator for Node {
    async fn lane_proposal(&self, lane: &LaneId, number: u64) -> Result<Option<SignedBlock>> {
        let held = self.held_proposal(lane, number).await?;
        Ok(held.map(|b| b.signed.clone()))
    }

    async fn encoded_lane_proposal(&self, lane: &LaneId, number: u64) -> Result<Option<Bytes>> {
        // Encode once outside the consensus lock, even when peers wake together.
        let held = self.held_proposal(lane, number).await?;
        Ok(held.map(|b| b.encoded()))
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
        // Screen signatures against a snapshot; dispatch checks the live view.
        let screened = msg.t.as_ref().zip(view).map(|(m, view)| {
            let committee = self.committee();
            let signed = axion_p2p::verify::check_signatures(m, &committee, view);
            Checked { committee, signed }
        });
        let mut st = self.lock();
        if self.bad_signature(&screened) {
            self.refuse(&mut st, from, Signed::Consensus)?;
        }
        let heard = st.heard.entry(from).or_default();
        heard.messages[ConsensusKind::of(&msg) as usize] += 1;
        heard.last = Some(Instant::now());
        self.dispatch_or_hold(&mut st, from, msg)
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
        let found = self.lock_served().block_ref(index, offset);
        match found {
            Some(Found::Held(b)) => return Ok(Some(b.get().clone())),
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

pub(super) struct ServedReads(Semaphore);

impl ServedReads {
    pub(super) const fn new() -> Self {
        Self(Semaphore::const_new(MAX_SERVED_READS))
    }

    pub(super) async fn decode<T: Send + 'static>(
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
