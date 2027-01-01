//! Follows the chain from one peer: streams FullCommitQCs, fetches the lane
//! blocks each one finalises, from other peers when that one lacks them, and
//! verifies both before handing them on.

use std::collections::VecDeque;
use std::fmt;
use std::future::Future;
use std::io::{Error, ErrorKind, Result};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::sync::Semaphore;
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::Instant;
use tracing::Instrument;

use crate::autobahn::{Block, FullCommitQc, Hash, RoadBlockHeader};
use crate::giga::{get_block, stream_full_commit_qcs, GET_BLOCK};
use crate::mux::{Mux, Stream};
use crate::verify::{check_parent, verify_block, verify_full_commit_qc, Committee, Epoch, Road};

const RETRY: Duration = Duration::from_millis(20);
/// Roads whose lane blocks are fetched ahead of the one being returned.
const PREFETCH: usize = 16;
/// How long another peer gets to answer for a lane block.
const ASK_OTHER: Duration = Duration::from_secs(2);
/// How long a peer that failed to answer in time is asked first for no
/// block, before it is asked first for one again.
const STALL_COOLDOWN: Duration = Duration::from_secs(10);

fn invalid(e: impl ToString) -> Error {
    Error::new(ErrorKind::InvalidData, e.to_string())
}

/// A peer's FullCommitQC stream passed over the road it was asked for, as a
/// peer does once that road has left what it serves.
#[derive(Debug)]
struct Skipped {
    want: u64,
    got: u64,
}

impl fmt::Display for Skipped {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "peer skipped from road {} to {}", self.want, self.got)
    }
}

impl std::error::Error for Skipped {}

/// The error of a peer's stream passing over road `want` to road `got`.
pub fn skipped(want: u64, got: u64) -> Error {
    Error::new(ErrorKind::InvalidData, Skipped { want, got })
}

/// The road a peer skipped over, if `e` is a peer skipping one.
pub fn skipped_road(e: &Error) -> Option<u64> {
    let skipped = e.get_ref()?.downcast_ref::<Skipped>()?;
    Some(skipped.want)
}

/// Finds the epoch, and so the committee, that certifies a road index.
pub trait Epochs {
    fn epoch(&self, road: u64) -> Option<Epoch>;
}

/// The epochs a node knows from genesis alone: the first two, both run by the
/// genesis committee. Later committees follow from executed state.
#[derive(Debug, Clone)]
pub struct Genesis {
    pub committee: Committee,
    pub first_road: u64,
    /// The roads in each epoch.
    pub length: u64,
}

impl Epochs for Genesis {
    fn epoch(&self, road: u64) -> Option<Epoch> {
        let index = road.checked_sub(self.first_road)? / self.length;
        let first_road = self.first_road + index * self.length;
        (index < 2).then(|| Epoch {
            index,
            first_road,
            next_road: first_road + self.length,
            committee: self.committee.clone(),
        })
    }
}

/// A finalised road block: its verified QC and lane blocks in execution order.
#[derive(Debug, Clone)]
pub struct RoadBlock {
    pub road: Road,
    /// The FullCommitQC `road` was verified from.
    pub qc: FullCommitQc,
    pub blocks: Vec<Block>,
}

/// Looks up the lane block at a road and offset among those the node
/// running the follower already holds, as a committee member does.
pub type Held =
    Arc<dyn Fn(u64, u64) -> Pin<Box<dyn Future<Output = Option<Block>> + Send>> + Send + Sync>;

/// How many times, [`RETRY`] apart, a follower that is not catching up
/// looks for a block among the held before it asks peers too: a member's
/// consensus brings it nearly every block of a road by the time the road
/// is final.
const HELD_FIRST: usize = 5;

/// The fetch of a road's lane blocks, paired with a counter of completed
/// blocks so [`Follower::next`] can reset its no-progress timer on each block.
struct Fetch {
    handle: JoinHandle<Result<Vec<Block>>>,
    progress: tokio::sync::watch::Receiver<usize>,
}

pub struct Follower<E> {
    mux: Mux,
    epochs: E,
    qcs: Stream,
    /// The GET_BLOCK stream slots of `mux` this follower's fetches take.
    slots: Arc<Semaphore>,
    /// Peers asked for lane blocks alongside `mux`.
    others: Arc<[Other]>,
    /// Where a lane block is looked for before any peer is asked.
    held: Option<Held>,
    /// Whether the network scores participation, see [`get_block`].
    participation: bool,
    /// The road [`Follower::next`] returns next.
    next: u64,
    /// The road the QC stream delivers next.
    queued: u64,
    /// The header of the road before `queued`, `Some(None)` at the chain's
    /// first road, or `None` when this follower does not hold it.
    parent: Option<Option<RoadBlockHeader>>,
    /// Verified roads after `next`, in order, with their lane block fetches.
    ahead: VecDeque<(Road, FullCommitQc, Fetch)>,
    /// A verified road whose lane blocks are not all fetched yet.
    pending: Option<(Road, FullCommitQc)>,
    /// Why receiving a road past `ahead` failed, returned once `ahead` is
    /// delivered.
    failed: Option<Error>,
    /// When the last call to [`Follower::next`] that found no road ahead
    /// received one.
    arrived: Option<std::time::Instant>,
    /// Maximum wait without a road QC or lane-block progress before timing out.
    stall: Option<Duration>,
}

impl<E> Drop for Follower<E> {
    fn drop(&mut self) {
        self.ahead
            .iter()
            .for_each(|(_, _, fetch)| fetch.handle.abort());
    }
}

impl<E: Epochs> Follower<E> {
    /// Starts following from road index `next` of a network that scores
    /// `participation` or does not.
    pub async fn new(mux: Mux, epochs: E, next: u64, participation: bool) -> Result<Self> {
        let qcs = stream_full_commit_qcs(&mux, next).await?;
        let first = epochs
            .epoch(next)
            .filter(|e| e.index == 0 && e.first_road == next);
        Ok(Self {
            parent: first.map(|_| None),
            mux,
            epochs,
            qcs,
            slots: Arc::new(Semaphore::new(GET_BLOCK.concurrent as usize)),
            others: Arc::new([]),
            held: None,
            participation,
            next,
            queued: next,
            ahead: VecDeque::new(),
            pending: None,
            failed: None,
            arrived: None,
            stall: None,
        })
    }

    /// Fails [`Follower::next`] with [`ErrorKind::TimedOut`] if no road QC
    /// arrives (when waiting for one) or no lane block completes for `limit`.
    pub fn with_stall(mut self, limit: Duration) -> Self {
        self.stall = Some(limit);
        self
    }

    /// Also fetches lane blocks from `others`, for blocks the peer lacks.
    pub fn with_others(mut self, others: Vec<Mux>) -> Self {
        self.others = others.into_iter().map(Other::new).collect();
        self
    }

    /// Takes each lane block from `held` when it is there, verified like a
    /// fetched one, and asks peers only for a block still missing after
    /// [`HELD_FIRST`] looks, or after one when catching up.
    pub fn with_held(mut self, held: Held) -> Self {
        self.held = Some(held);
        self
    }

    /// When the last call to [`Follower::next`] received the road it waited
    /// on, if it found none ahead; it then waited only for lane blocks.
    pub fn arrived(&mut self) -> Option<std::time::Instant> {
        self.arrived.take()
    }

    /// Returns the next road block once it and all its lane blocks verify,
    /// fetching the lane blocks of up to [`PREFETCH`] later roads meanwhile.
    pub async fn next(&mut self) -> Result<RoadBlock> {
        if let Some((road, qc)) = self.pending.take() {
            let fetch = self.fetch(&road);
            self.ahead.push_front((road, qc, fetch));
        }
        let mut deadline = None;
        if let Some((_, _, front)) = self.ahead.front_mut() {
            front.progress.borrow_and_update();
            deadline = self.stall.map(|d| Instant::now() + d);
        }
        loop {
            let room = self.ahead.len() < PREFETCH && self.failed.is_none();
            let Some((_, _, front)) = self.ahead.front_mut() else {
                if let Some(error) = self.failed.take() {
                    return Err(error);
                }
                let road = match self.stall {
                    Some(limit) => tokio::time::timeout(limit, self.recv_road())
                        .await
                        .map_err(|_| Error::new(ErrorKind::TimedOut, "road stream stalled"))??,
                    None => self.recv_road().await?,
                };
                self.arrived = Some(std::time::Instant::now());
                self.queue(road);
                if let Some((_, _, front)) = self.ahead.front_mut() {
                    front.progress.borrow_and_update();
                    deadline = self.stall.map(|d| Instant::now() + d);
                }
                continue;
            };
            let stall_sleep = async {
                match deadline {
                    Some(at) => tokio::time::sleep_until(at).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                biased;
                fetched = &mut front.handle => {
                    let (road, qc, _) = self.ahead.pop_front().expect("front was fetched");
                    return self.finish(road, qc, fetched.map_err(Error::other).and_then(|b| b));
                }
                changed = front.progress.changed(), if deadline.is_some() => {
                    if changed.is_ok() {
                        front.progress.borrow_and_update();
                        if let Some(limit) = self.stall {
                            deadline = Some(Instant::now() + limit);
                        }
                    } else {
                        deadline = None;
                    }
                }
                () = stall_sleep => {
                    let (road, qc, fetch) = self.ahead.pop_front().expect("front timed out");
                    fetch.handle.abort();
                    return self.finish(
                        road,
                        qc,
                        Err(Error::new(ErrorKind::TimedOut, "lane block fetch stalled")),
                    );
                }
                road = recv_road(&self.qcs, &self.epochs, self.queued, self.parent.as_ref()), if room => match road {
                    Ok(road) => self.queue(road),
                    Err(error) => self.failed = Some(error),
                },
            }
        }
    }

    async fn recv_road(&self) -> Result<(Road, FullCommitQc)> {
        recv_road(&self.qcs, &self.epochs, self.queued, self.parent.as_ref()).await
    }

    fn queue(&mut self, (road, qc): (Road, FullCommitQc)) {
        self.queued += 1;
        self.parent = Some(Some(road.header.clone()));
        let fetch = self.fetch(&road);
        self.ahead.push_back((road, qc, fetch));
    }

    fn finish(
        &mut self,
        road: Road,
        qc: FullCommitQc,
        fetched: Result<Vec<Block>>,
    ) -> Result<RoadBlock> {
        match fetched {
            Ok(blocks) => {
                self.next += 1;
                Ok(RoadBlock { road, qc, blocks })
            }
            Err(error) => {
                self.pending = Some((road, qc));
                Err(error)
            }
        }
    }

    /// Starts fetching and verifying `road`'s lane blocks, asking `others`
    /// for any the peer lacks.
    fn fetch(&self, road: &Road) -> Fetch {
        let (mux, slots, index) = (self.mux.clone(), self.slots.clone(), road.index());
        let others = self.others.clone();
        let wants = road.header_hashes.clone();
        let held = self.held.clone();
        let participation = self.participation;
        let stall = self.stall;
        // A full window of roads ahead is a follower catching up, on roads
        // consensus is not about to bring it.
        let patient = held.is_some() && self.ahead.len() + 1 < PREFETCH;
        let span = tracing::debug_span!(
            "road",
            stage = "fetch",
            road = index,
            epoch = road.header.epoch_index,
            blocks = wants.len()
        );
        let (progress_tx, progress) = tokio::sync::watch::channel(0usize);
        let fetch = async move {
            let mut tasks = JoinSet::new();
            for (offset, want) in wants.iter().copied().enumerate() {
                let (mux, slots) = (mux.clone(), slots.clone());
                let (others, held) = (others.clone(), held.clone());
                tasks.spawn(
                    async move {
                        let look = || async {
                            let b = held.as_ref()?(index, offset as u64).await?;
                            verify_block(&b, &want).is_ok().then_some(b)
                        };
                        let mut looks = if patient { HELD_FIRST } else { 1 };
                        let mut primary_timeout = ASK_OTHER;
                        let mut primary_timed_out = false;
                        loop {
                            if let Some(b) = look().await {
                                return Ok((offset, b));
                            }
                            if looks > 1 {
                                looks -= 1;
                                tokio::time::sleep(RETRY).await;
                                continue;
                            }
                            // Recompute peer order each round so peers leaving
                            // cooldown rejoin and newly stalled peers are skipped.
                            // `None` is `mux`.
                            let n = others.len();
                            let ready: Vec<_> = (0..n).filter(|&i| others[i].ready()).collect();
                            let first = (offset % (ready.len() + 1))
                                .checked_sub(1)
                                .map(|i| ready[i])
                                .filter(|&i| others[i].go_first());
                            let rest = (0..n)
                                .map(|k| (k + offset) % n)
                                .filter(|&i| Some(i) != first && others[i].ready());
                            let order: Vec<_> = match first {
                                Some(i) => std::iter::once(Some(i))
                                    .chain(rest.map(Some))
                                    .chain(std::iter::once(None))
                                    .collect(),
                                None if primary_timed_out => {
                                    rest.map(Some).chain(std::iter::once(None)).collect()
                                }
                                None => std::iter::once(None).chain(rest.map(Some)).collect(),
                            };
                            let has_ready_other = !ready.is_empty();
                            for peer in &order {
                                let Some(i) = *peer else {
                                    let _slot = if has_ready_other {
                                        match slots.try_acquire() {
                                            Ok(s) => s,
                                            Err(_) => continue,
                                        }
                                    } else {
                                        slots.acquire().await.map_err(Error::other)?
                                    };
                                    // When there are no alternate peers, let the
                                    // outer stall timer bound the transfer so a
                                    // slow single source is never cancelled mid-
                                    // transfer by a shorter per-call cap. When
                                    // alternates exist, bound each attempt so a
                                    // stalled primary yields to alternates leaving
                                    // cooldown, while growing up to the stall
                                    // budget if no alternate is ready.
                                    let got = if others.is_empty() {
                                        get_block(&mux, index, offset as u64, participation).await?
                                    } else {
                                        let call_timeout = if has_ready_other {
                                            primary_timeout.min(ASK_OTHER * 4)
                                        } else {
                                            primary_timeout
                                        };
                                        match tokio::time::timeout(
                                            call_timeout,
                                            get_block(&mux, index, offset as u64, participation),
                                        )
                                        .await
                                        {
                                            Ok(r) => {
                                                primary_timed_out = false;
                                                r?
                                            }
                                            Err(_) => {
                                                primary_timed_out = true;
                                                None
                                            }
                                        }
                                    };
                                    if let Some(b) = got {
                                        verify_block(&b, &want).map_err(invalid)?;
                                        return Ok::<_, Error>((offset, b));
                                    }
                                    continue;
                                };
                                if let Some(b) = others[i]
                                    .ask(index, offset as u64, participation, &want)
                                    .await
                                {
                                    return Ok((offset, b));
                                }
                            }
                            let max_primary = if has_ready_other {
                                ASK_OTHER * 4
                            } else {
                                stall.unwrap_or(ASK_OTHER * 4).max(ASK_OTHER * 4)
                            };
                            primary_timeout = primary_timeout.saturating_mul(2).min(max_primary);
                            tracing::debug!(offset, "no peer answered for a lane block");
                            tokio::time::sleep(RETRY).await;
                        }
                    }
                    .in_current_span(),
                );
            }
            let mut blocks = vec![Block::default(); wants.len()];
            let mut done = 0usize;
            while let Some(r) = tasks.join_next().await {
                let (offset, b) = r.map_err(Error::other)??;
                blocks[offset] = b;
                done += 1;
                let _ = progress_tx.send(done);
            }
            Ok(blocks)
        };
        Fetch {
            handle: tokio::spawn(fetch.instrument(span)),
            progress,
        }
    }
}

/// One of the peers a [`Follower`] asks for lane blocks alongside the one it
/// follows.
struct Other {
    mux: Mux,
    /// The peer's GET_BLOCK stream slots this follower may take.
    slots: Semaphore,
    /// When the peer, having failed to answer in time, is next asked first
    /// for a block.
    stalled_until: Mutex<Option<Instant>>,
}

impl Other {
    fn new(mux: Mux) -> Self {
        Self {
            mux,
            slots: Semaphore::new(GET_BLOCK.concurrent as usize),
            stalled_until: Mutex::new(None),
        }
    }

    fn stalled_until(&self) -> MutexGuard<'_, Option<Instant>> {
        self.stalled_until
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether the peer may be asked first for a block: it is not stalled, or
    /// its cooldown has passed.
    fn ready(&self) -> bool {
        self.stalled_until().is_none_or(|t| t <= Instant::now())
    }

    /// Takes the peer's turn to be asked first for a block. A stalled peer
    /// past its cooldown gets one such turn per [`STALL_COOLDOWN`].
    fn go_first(&self) -> bool {
        let mut until = self.stalled_until();
        let now = Instant::now();
        match *until {
            None => true,
            Some(t) if t <= now => {
                *until = Some(now + STALL_COOLDOWN);
                true
            }
            Some(_) => false,
        }
    }

    /// Asks the peer for lane block `offset` of road `index` if one of its
    /// stream slots is free. A peer that does not answer within [`ASK_OTHER`]
    /// of taking the slot, or sends a bad block, is set aside for
    /// [`STALL_COOLDOWN`].
    async fn ask(
        &self,
        index: u64,
        offset: u64,
        participation: bool,
        want: &Hash,
    ) -> Option<Block> {
        let _slot = self.slots.try_acquire().ok()?;
        let asked = tokio::time::timeout(
            ASK_OTHER,
            get_block(&self.mux, index, offset, participation),
        )
        .await;
        let block = match asked {
            Ok(Ok(None)) => Ok(None),
            Ok(Ok(Some(b))) if verify_block(&b, want).is_ok() => Ok(Some(b)),
            _ => Err(()),
        };
        *self.stalled_until() = block.is_err().then(|| Instant::now() + STALL_COOLDOWN);
        block.ok().flatten()
    }
}

/// Receives the FullCommitQC for road `want` and verifies it against
/// `parent` when held, skipping QCs for earlier roads.
async fn recv_road<E: Epochs>(
    qcs: &Stream,
    epochs: &E,
    want: u64,
    parent: Option<&Option<RoadBlockHeader>>,
) -> Result<(Road, FullCommitQc)> {
    loop {
        let qc = qcs.recv_msg::<FullCommitQc>().await?;
        let index = qc
            .qc
            .as_ref()
            .and_then(|q| q.vote.as_ref()?.header.as_ref()?.index);
        let index = index.ok_or_else(|| invalid("qc without road index"))?;
        if index < want {
            continue;
        }
        if index > want {
            return Err(skipped(want, index));
        }
        let epoch = epochs
            .epoch(index)
            .ok_or_else(|| invalid(format!("no committee for road {index}")))?;
        let road = verify_full_commit_qc(&qc, &epoch).map_err(invalid)?;
        if let Some(parent) = parent {
            check_parent(&road.header, &epoch, parent.as_ref()).map_err(invalid)?;
        }
        return Ok((road, qc));
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

    use super::*;
    use crate::autobahn::{GetBlockReq, GetBlockResp, StreamQcsReq};
    use crate::giga::{tests::pair, GET_BLOCK, STREAM_FULL_COMMIT_QCS};
    use crate::verify::{block_header_hash, tests::golden};

    impl Epochs for Epoch {
        fn epoch(&self, road: u64) -> Option<Epoch> {
            (self.first_road..self.next_road)
                .contains(&road)
                .then(|| self.clone())
        }
    }

    /// Serves the golden road 150's FullCommitQC.
    fn serve_qc(server: Mux) {
        serve_qcs(server, vec![golden().fqc]);
    }

    /// Serves `qcs` to a follower starting at road 150.
    fn serve_qcs(server: Mux, qcs: Vec<FullCommitQc>) {
        tokio::spawn(async move {
            let stream = STREAM_FULL_COMMIT_QCS.serve(&server).await.unwrap();
            assert_eq!(
                stream.recv_msg::<StreamQcsReq>().await.unwrap().next_block,
                150
            );
            for qc in &qcs {
                stream.send_msg(qc).await.unwrap();
            }
            std::future::pending::<()>().await;
        });
    }

    /// Serves `blocks`, answering each block's first request with "not yet",
    /// or every request when `blocks` is empty.
    fn serve_blocks(server: Mux, blocks: Vec<Block>) {
        tokio::spawn(async move {
            let mut asked = vec![false; golden().blocks.len()];
            loop {
                let s = GET_BLOCK.serve(&server).await.unwrap();
                let pos = s.recv_msg::<GetBlockReq>().await.unwrap().pos.unwrap();
                let i = pos.offset.unwrap() as usize;
                let asked = std::mem::replace(&mut asked[i], true);
                let block = blocks.get(i).filter(|_| asked).cloned();
                s.send_msg(&GetBlockResp { block }).await.unwrap();
            }
        });
    }

    /// Serves every golden block after `delay`, counting the requests.
    fn serve_counted(server: Mux, delay: Duration) -> Arc<AtomicUsize> {
        let asked = Arc::new(AtomicUsize::new(0));
        let counter = asked.clone();
        tokio::spawn(async move {
            loop {
                let s = GET_BLOCK.serve(&server).await.unwrap();
                let counter = counter.clone();
                tokio::spawn(async move {
                    let pos = s.recv_msg::<GetBlockReq>().await.unwrap().pos.unwrap();
                    counter.fetch_add(1, Relaxed);
                    tokio::time::sleep(delay).await;
                    let block = golden().blocks.get(pos.offset.unwrap() as usize).cloned();
                    s.send_msg(&GetBlockResp { block }).await.unwrap();
                });
            }
        });
        asked
    }

    /// Follows the golden road 150 from a peer serving `tamper`ed blocks.
    async fn follow(tamper: fn(&mut Block)) -> Result<RoadBlock> {
        let (server, client) = pair().await;
        serve_qc(server.clone());
        let mut blocks = golden().blocks;
        blocks.iter_mut().for_each(tamper);
        serve_blocks(server, blocks);
        Follower::new(client, golden().epoch, 150, false)
            .await?
            .next()
            .await
    }

    #[tokio::test]
    async fn follows_verified_roads() {
        let b = follow(|_| {}).await.unwrap();
        assert_eq!((b.road.index(), b.blocks), (150, golden().blocks));
    }

    #[tokio::test]
    async fn drops_reward_evidence_without_participation() {
        let b = follow(|b| b.payload.as_mut().unwrap().reward_evidence = vec![vec![1]])
            .await
            .unwrap();
        assert_eq!(b.blocks, golden().blocks);
    }

    #[tokio::test]
    async fn rejects_unverified_blocks() {
        let err = follow(|b| b.payload.as_mut().unwrap().txs.push(vec![1]))
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn returns_a_later_road_error_once_earlier_roads_are_delivered() {
        let (server, client) = pair().await;
        let mut skipped = golden().fqc;
        let header = skipped
            .qc
            .as_mut()
            .and_then(|q| q.vote.as_mut()?.header.as_mut());
        header.unwrap().index = Some(152);
        serve_qcs(server.clone(), vec![golden().fqc, skipped]);
        serve_blocks(server, golden().blocks);
        let mut follower = Follower::new(client, golden().epoch, 150, false)
            .await
            .unwrap();
        let b = follower.next().await.unwrap();
        assert_eq!((b.road.index(), b.blocks), (150, golden().blocks));
        let err = follower.next().await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
        assert!(err.to_string().contains("from road 151 to 152"), "{err}");
        assert_eq!(skipped_road(&err), Some(151));
        assert_eq!(
            skipped_road(&invalid("peer skipped from road 1 to 2")),
            None
        );
    }

    #[tokio::test]
    async fn fetches_blocks_the_peer_lacks_from_others() {
        let (server, client) = pair().await;
        serve_qc(server.clone());
        serve_blocks(server, Vec::new());
        let mut others = Vec::new();
        for tamper in [|b: &mut Block| b.payload = None, |_: &mut Block| {}] {
            let (server, client) = pair().await;
            let mut blocks = golden().blocks;
            blocks.iter_mut().for_each(tamper);
            serve_blocks(server, blocks);
            others.push(client);
        }
        let follower = Follower::new(client, golden().epoch, 150, false)
            .await
            .unwrap();
        let mut follower = follower.with_others(others);
        let b = tokio::time::timeout(Duration::from_secs(5), follower.next()).await;
        assert_eq!(b.unwrap().unwrap().blocks, golden().blocks);
    }

    #[tokio::test]
    async fn takes_held_blocks_without_asking_a_peer() {
        let (server, client) = pair().await;
        serve_qc(server.clone());
        let asked = serve_counted(server, Duration::ZERO);
        // The node holds every block but the last, and a wrong one in place
        // of the first.
        let held: Held = Arc::new(|_, offset| {
            Box::pin(async move {
                let (blocks, i) = (golden().blocks, offset as usize);
                match i {
                    0 => Some(blocks[1].clone()),
                    _ if i + 1 == blocks.len() => None,
                    _ => Some(blocks[i].clone()),
                }
            })
        });
        let follower = Follower::new(client, golden().epoch, 150, false)
            .await
            .unwrap();
        let mut follower = follower.with_held(held);
        let b = tokio::time::timeout(Duration::from_secs(5), follower.next()).await;
        assert_eq!(b.unwrap().unwrap().blocks, golden().blocks);
        assert_eq!(asked.load(Relaxed), 2);
    }

    #[tokio::test]
    async fn fetches_a_roads_blocks_from_every_peer() {
        let (server, client) = pair().await;
        serve_qc(server.clone());
        let mut asked = vec![serve_counted(server, Duration::ZERO)];
        let mut others = Vec::new();
        for _ in 0..2 {
            let (server, client) = pair().await;
            asked.push(serve_counted(server, Duration::ZERO));
            others.push(client);
        }
        let follower = Follower::new(client, golden().epoch, 150, false)
            .await
            .unwrap();
        let mut follower = follower.with_others(others);
        let b = tokio::time::timeout(Duration::from_secs(5), follower.next()).await;
        assert_eq!(b.unwrap().unwrap().blocks, golden().blocks);
        let asked: Vec<_> = asked.iter().map(|a| a.load(Relaxed)).collect();
        assert!(golden().blocks.len() >= asked.len());
        assert!(
            asked.iter().all(|n| *n > 0),
            "blocks asked of each peer: {asked:?}"
        );
    }

    #[tokio::test]
    async fn asks_a_peer_that_does_not_answer_for_no_block_first() {
        let (server, client) = pair().await;
        serve_qc(server.clone());
        serve_blocks(server, golden().blocks);
        let (silent, other) = pair().await;
        tokio::spawn(async move {
            let mut held = Vec::new();
            loop {
                held.push(GET_BLOCK.serve(&silent).await.unwrap());
            }
        });
        let follower = Follower::new(client, golden().epoch, 150, false)
            .await
            .unwrap();
        let mut follower = follower.with_others(vec![other]);
        let b = tokio::time::timeout(Duration::from_secs(10), follower.next()).await;
        assert_eq!(b.unwrap().unwrap().blocks, golden().blocks);
        assert!(!follower.others[0].ready());
    }

    #[tokio::test]
    async fn asks_a_stalled_peer_first_again_after_its_cooldown() {
        let (server, client) = pair().await;
        serve_qc(server.clone());
        serve_counted(server, Duration::ZERO);
        let (server, other) = pair().await;
        let asked = serve_counted(server, Duration::ZERO);
        let follower = Follower::new(client, golden().epoch, 150, false)
            .await
            .unwrap();
        let mut follower = follower.with_others(vec![other]);
        *follower.others[0].stalled_until() = Some(Instant::now());
        let b = tokio::time::timeout(Duration::from_secs(5), follower.next()).await;
        assert_eq!(b.unwrap().unwrap().blocks, golden().blocks);
        assert!(asked.load(Relaxed) > 0);
        assert_eq!(*follower.others[0].stalled_until(), None);
    }

    #[tokio::test]
    async fn fetches_from_the_peer_wait_for_its_stream_slots() {
        let (server, client) = pair().await;
        serve_qc(server.clone());
        tokio::spawn(async move {
            let mut held = Vec::new();
            loop {
                held.push(GET_BLOCK.serve(&server).await.unwrap());
            }
        });
        let mut follower = Follower::new(client, golden().epoch, 150, false)
            .await
            .unwrap();
        let slots = follower.slots.clone();
        let free = GET_BLOCK.concurrent as usize - golden().blocks.len();
        let taken = async {
            while slots.available_permits() > free {
                tokio::time::sleep(RETRY).await;
            }
        };
        tokio::select! {
            b = follower.next() => panic!("followed a road no peer answered: {:?}", b.map(|b| b.blocks.len())),
            t = tokio::time::timeout(Duration::from_secs(5), taken) => t.unwrap(),
        }
    }

    #[tokio::test]
    async fn a_peer_with_every_stream_slot_busy_is_not_stalled() {
        let (server, client) = pair().await;
        serve_counted(server, ASK_OTHER * 3 / 4);
        let other = Arc::new(Other::new(client));
        let want = block_header_hash(golden().blocks[0].header.as_ref().unwrap()).unwrap();
        let asks: Vec<_> = (0..=GET_BLOCK.concurrent)
            .map(|_| {
                let other = other.clone();
                tokio::spawn(async move { other.ask(150, 0, false, &want).await })
            })
            .collect();
        let mut answered = 0;
        for ask in asks {
            answered += usize::from(ask.await.unwrap().is_some());
        }
        assert_eq!(answered, GET_BLOCK.concurrent as usize);
        assert!(other.ready());
    }

    #[tokio::test]
    async fn overflow_blocks_spread_across_other_peers_before_blocking_on_primary() {
        let (primary_srv, client) = pair().await;
        serve_qc(primary_srv.clone());
        let primary_asks = serve_counted(primary_srv, Duration::from_millis(200));

        // First other peer lacks every block (returns None).
        let (empty_srv, empty_other) = pair().await;
        serve_blocks(empty_srv, vec![]);

        // Second other peer holds every block and answers immediately.
        let (fast_srv, fast_other) = pair().await;
        let fast_asks = serve_counted(fast_srv, Duration::ZERO);

        let follower = Follower::new(client, golden().epoch, 150, false)
            .await
            .unwrap();
        let mut follower = follower.with_others(vec![empty_other, fast_other]);
        let b = tokio::time::timeout(Duration::from_secs(5), follower.next()).await;
        assert_eq!(b.unwrap().unwrap().blocks, golden().blocks);
        // Offsets with `o % 3 == 0` pick primary; offsets with `o % 3 == 1`
        // pick empty_other and must fall through to fast_other before primary.
        let n = golden().blocks.len();
        let expected_primary = (0..n).filter(|o| o % 3 == 0).count();
        assert_eq!(primary_asks.load(Relaxed), expected_primary);
        assert_eq!(fast_asks.load(Relaxed), n - expected_primary);
    }

    #[tokio::test]
    async fn fails_over_to_others_when_primary_get_block_stalls() {
        let (primary_srv, client) = pair().await;
        serve_qc(primary_srv.clone());
        // Primary hangs on GET_BLOCK far beyond ASK_OTHER.
        serve_counted(primary_srv, Duration::from_secs(30));

        let (fast_srv, fast_other) = pair().await;
        serve_counted(fast_srv, Duration::ZERO);

        let follower = Follower::new(client, golden().epoch, 150, false)
            .await
            .unwrap();
        let mut follower = follower.with_others(vec![fast_other]);
        let b = tokio::time::timeout(ASK_OTHER * 3, follower.next()).await;
        assert_eq!(b.unwrap().unwrap().blocks, golden().blocks);
    }

    #[tokio::test]
    async fn recv_road_stall_times_out_within_stall_limit() {
        let (server, client) = pair().await;
        serve_qcs(server, vec![]);
        let stall = Duration::from_millis(120);
        let mut follower = Follower::new(client, golden().epoch, 150, false)
            .await
            .unwrap()
            .with_stall(stall);
        let err = tokio::time::timeout(stall * 5, follower.next())
            .await
            .expect("follower should time out within stall limit")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn primary_get_block_stall_without_ready_others_times_out() {
        let (server, client) = pair().await;
        serve_qc(server.clone());
        tokio::spawn(async move {
            let mut held = Vec::new();
            loop {
                held.push(GET_BLOCK.serve(&server).await.unwrap());
            }
        });
        let stall = Duration::from_millis(150);
        let mut follower = Follower::new(client, golden().epoch, 150, false)
            .await
            .unwrap()
            .with_stall(stall);
        let err = tokio::time::timeout(stall * 5, follower.next())
            .await
            .expect("stalled GET_BLOCK without ready alternates should time out")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn primary_get_block_bounds_wait_when_no_other_is_ready() {
        let (primary_srv, client) = pair().await;
        serve_qc(primary_srv.clone());
        // Primary hangs on GET_BLOCK far beyond ASK_OTHER.
        serve_counted(primary_srv, Duration::from_secs(30));

        let (fast_srv, fast_other) = pair().await;
        serve_counted(fast_srv, Duration::ZERO);

        let follower = Follower::new(client, golden().epoch, 150, false)
            .await
            .unwrap();
        let mut follower = follower.with_others(vec![fast_other]);
        // Start with no ready alternate so round 1 has `has_ready_other == false`;
        // the alternate leaves cooldown while primary is stalled.
        *follower.others[0].stalled_until() = Some(Instant::now() + Duration::from_millis(200));
        let b = tokio::time::timeout(ASK_OTHER * 4, follower.next()).await;
        assert_eq!(b.unwrap().unwrap().blocks, golden().blocks);
    }

    #[tokio::test]
    async fn slow_but_progressing_peer_is_not_abandoned() {
        let blocks = golden().blocks;
        assert!(
            blocks.len() >= 3,
            "test needs multiple lane blocks to exceed stall in total duration"
        );
        let (server, client) = pair().await;
        serve_qc(server.clone());
        let step = Duration::from_millis(100);
        let stall = Duration::from_millis(250);
        let served = blocks.clone();
        tokio::spawn(async move {
            loop {
                let stream = GET_BLOCK.serve(&server).await.unwrap();
                let served = served.clone();
                tokio::spawn(async move {
                    let req = stream.recv_msg::<GetBlockReq>().await.unwrap();
                    let offset = req.pos.unwrap().offset.unwrap() as usize;
                    tokio::time::sleep(step * (offset as u32 + 1)).await;
                    let resp = GetBlockResp {
                        block: served.get(offset).cloned(),
                    };
                    let _ = stream.send_msg(&resp).await;
                });
            }
        });
        let mut follower = Follower::new(client, golden().epoch, 150, false)
            .await
            .unwrap()
            .with_stall(stall);
        let b = tokio::time::timeout(step * (blocks.len() as u32 + 4), follower.next())
            .await
            .expect("slow but progressing peer should complete")
            .expect("progressing blocks must reset the stall deadline");
        assert_eq!(b.blocks, blocks);
    }

    #[test]
    fn genesis_certifies_two_epochs() {
        let g = Genesis {
            committee: golden().epoch.committee,
            first_road: 1,
            length: 7,
        };
        assert!(g.epoch(0).is_none());
        let e = g.epoch(8).unwrap();
        assert_eq!((e.index, e.first_road, e.next_road), (1, 8, 15));
        assert!(g.epoch(15).is_none());
    }
}
