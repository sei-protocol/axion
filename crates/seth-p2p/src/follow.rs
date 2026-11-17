//! Follows the chain from one peer: streams FullCommitQCs, fetches the lane
//! blocks each one finalises, from other peers when that one lacks them, and
//! verifies both before handing them on.

use std::collections::VecDeque;
use std::io::{Error, ErrorKind, Result};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::Arc;
use std::time::Duration;

use tokio::task::{JoinHandle, JoinSet};

use crate::autobahn::{Block, FullCommitQc};
use crate::giga::{get_block, stream_full_commit_qcs};
use crate::mux::{Mux, Stream};
use crate::verify::{verify_block, verify_full_commit_qc, Committee, Epoch, Road};

/// Road indices per epoch on the live network.
pub const EPOCH_LENGTH: u64 = 108_000;
const RETRY: Duration = Duration::from_millis(20);
/// Roads whose lane blocks are fetched ahead of the one being returned.
const PREFETCH: usize = 16;
/// How long another peer gets to answer for a lane block.
const ASK_OTHER: Duration = Duration::from_secs(2);

fn invalid(e: impl ToString) -> Error {
    Error::new(ErrorKind::InvalidData, e.to_string())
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
}

impl Epochs for Genesis {
    fn epoch(&self, road: u64) -> Option<Epoch> {
        let index = road.checked_sub(self.first_road)? / EPOCH_LENGTH;
        let first_road = self.first_road + index * EPOCH_LENGTH;
        (index < 2).then(|| Epoch {
            index,
            first_road,
            next_road: first_road + EPOCH_LENGTH,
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

/// The fetch of a road's lane blocks.
type Fetch = JoinHandle<Result<Vec<Block>>>;

pub struct Follower<E> {
    mux: Mux,
    epochs: E,
    qcs: Stream,
    /// Peers asked for lane blocks alongside `mux`.
    others: Vec<Mux>,
    /// Which of `others` last failed to answer in time, so are asked first
    /// for no block until they answer again.
    stalled: Arc<[AtomicBool]>,
    /// The road [`Follower::next`] returns next.
    next: u64,
    /// The road the QC stream delivers next.
    queued: u64,
    /// Verified roads after `next`, in order, with their lane block fetches.
    ahead: VecDeque<(Road, FullCommitQc, Fetch)>,
    /// A verified road whose lane blocks are not all fetched yet.
    pending: Option<(Road, FullCommitQc)>,
    /// Why receiving a road past `ahead` failed, returned once `ahead` is
    /// delivered.
    failed: Option<Error>,
}

impl<E> Drop for Follower<E> {
    fn drop(&mut self) {
        self.ahead.iter().for_each(|(_, _, fetch)| fetch.abort());
    }
}

impl<E: Epochs> Follower<E> {
    /// Starts following from road index `next`.
    pub async fn new(mux: Mux, epochs: E, next: u64) -> Result<Self> {
        let qcs = stream_full_commit_qcs(&mux, next).await?;
        Ok(Self {
            mux,
            epochs,
            qcs,
            others: Vec::new(),
            stalled: Arc::new([]),
            next,
            queued: next,
            ahead: VecDeque::new(),
            pending: None,
            failed: None,
        })
    }

    /// Also fetches lane blocks from `others`, for blocks the peer lacks.
    pub fn with_others(mut self, others: Vec<Mux>) -> Self {
        self.stalled = others.iter().map(|_| AtomicBool::new(false)).collect();
        self.others = others;
        self
    }

    /// Returns the next road block once it and all its lane blocks verify,
    /// fetching the lane blocks of up to [`PREFETCH`] later roads meanwhile.
    pub async fn next(&mut self) -> Result<RoadBlock> {
        if let Some((road, qc)) = self.pending.take() {
            let fetch = self.fetch(&road);
            self.ahead.push_front((road, qc, fetch));
        }
        loop {
            let room = self.ahead.len() < PREFETCH && self.failed.is_none();
            let Some((_, _, front)) = self.ahead.front_mut() else {
                if let Some(error) = self.failed.take() {
                    return Err(error);
                }
                let road = self.recv_road().await?;
                self.queue(road);
                continue;
            };
            tokio::select! {
                biased;
                fetched = front => {
                    let (road, qc, _) = self.ahead.pop_front().expect("front was fetched");
                    return self.finish(road, qc, fetched.map_err(Error::other).and_then(|b| b));
                }
                road = recv_road(&self.qcs, &self.epochs, self.queued), if room => match road {
                    Ok(road) => self.queue(road),
                    Err(error) => self.failed = Some(error),
                },
            }
        }
    }

    async fn recv_road(&self) -> Result<(Road, FullCommitQc)> {
        recv_road(&self.qcs, &self.epochs, self.queued).await
    }

    fn queue(&mut self, (road, qc): (Road, FullCommitQc)) {
        self.queued += 1;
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
        let (mux, others, index) = (self.mux.clone(), self.others.clone(), road.index());
        let stalled = self.stalled.clone();
        let wants = road.header_hashes.clone();
        tokio::spawn(async move {
            let mut tasks = JoinSet::new();
            for (offset, want) in wants.iter().copied().enumerate() {
                // Each block is asked of a different answering peer first, so
                // a road's blocks come from every peer at once, within each
                // peer's limit of GET_BLOCK calls in flight. `None` is `mux`.
                let n = others.len();
                let ready: Vec<_> = (0..n).filter(|&i| !stalled[i].load(Relaxed)).collect();
                let first = (offset % (ready.len() + 1))
                    .checked_sub(1)
                    .map(|i| ready[i]);
                let rest = (0..n)
                    .map(|k| (k + offset) % n)
                    .filter(|&i| Some(i) != first);
                let order: Vec<_> = first
                    .map(Some)
                    .into_iter()
                    .chain([None])
                    .chain(rest.map(Some))
                    .collect();
                let (mux, others, stalled) = (mux.clone(), others.clone(), stalled.clone());
                tasks.spawn(async move {
                    loop {
                        for peer in &order {
                            let Some(i) = *peer else {
                                if let Some(b) = get_block(&mux, index, offset as u64).await? {
                                    verify_block(&b, &want).map_err(invalid)?;
                                    return Ok::<_, Error>((offset, b));
                                }
                                continue;
                            };
                            let ask = get_block(&others[i], index, offset as u64);
                            match tokio::time::timeout(ASK_OTHER, ask).await {
                                Ok(Ok(None)) => {}
                                Ok(Ok(Some(b))) if verify_block(&b, &want).is_ok() => {
                                    stalled[i].store(false, Relaxed);
                                    return Ok((offset, b));
                                }
                                _ => stalled[i].store(true, Relaxed),
                            }
                        }
                        tokio::time::sleep(RETRY).await;
                    }
                });
            }
            let mut blocks = vec![Block::default(); wants.len()];
            while let Some(r) = tasks.join_next().await {
                let (offset, b) = r.map_err(Error::other)??;
                blocks[offset] = b;
            }
            Ok(blocks)
        })
    }
}

/// Receives the FullCommitQC for road `want` and verifies it, skipping QCs
/// for earlier roads.
async fn recv_road<E: Epochs>(qcs: &Stream, epochs: &E, want: u64) -> Result<(Road, FullCommitQc)> {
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
            return Err(invalid(format!("peer skipped from road {want} to {index}")));
        }
        let epoch = epochs
            .epoch(index)
            .ok_or_else(|| invalid(format!("no committee for road {index}")))?;
        return verify_full_commit_qc(&qc, &epoch)
            .map(|road| (road, qc))
            .map_err(invalid);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::autobahn::{GetBlockReq, GetBlockResp, StreamQcsReq};
    use crate::giga::{tests::pair, GET_BLOCK, STREAM_FULL_COMMIT_QCS};
    use crate::verify::tests::golden;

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

    /// Follows the golden road 150 from a peer serving `tamper`ed blocks.
    async fn follow(tamper: fn(&mut Block)) -> Result<RoadBlock> {
        let (server, client) = pair().await;
        serve_qc(server.clone());
        let mut blocks = golden().blocks;
        blocks.iter_mut().for_each(tamper);
        serve_blocks(server, blocks);
        Follower::new(client, golden().epoch, 150)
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
        let mut follower = Follower::new(client, golden().epoch, 150).await.unwrap();
        let b = follower.next().await.unwrap();
        assert_eq!((b.road.index(), b.blocks), (150, golden().blocks));
        let err = follower.next().await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
        assert!(err.to_string().contains("from road 151 to 152"), "{err}");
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
        let follower = Follower::new(client, golden().epoch, 150).await.unwrap();
        let mut follower = follower.with_others(others);
        let b = tokio::time::timeout(Duration::from_secs(5), follower.next()).await;
        assert_eq!(b.unwrap().unwrap().blocks, golden().blocks);
    }

    #[tokio::test]
    async fn fetches_a_roads_blocks_from_every_peer() {
        let counted = |server: Mux| {
            let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let counter = asked.clone();
            tokio::spawn(async move {
                loop {
                    let s = GET_BLOCK.serve(&server).await.unwrap();
                    let pos = s.recv_msg::<GetBlockReq>().await.unwrap().pos.unwrap();
                    counter.fetch_add(1, Relaxed);
                    let block = golden().blocks.get(pos.offset.unwrap() as usize).cloned();
                    s.send_msg(&GetBlockResp { block }).await.unwrap();
                }
            });
            asked
        };
        let (server, client) = pair().await;
        serve_qc(server.clone());
        let mut asked = vec![counted(server)];
        let mut others = Vec::new();
        for _ in 0..2 {
            let (server, client) = pair().await;
            asked.push(counted(server));
            others.push(client);
        }
        let follower = Follower::new(client, golden().epoch, 150).await.unwrap();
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
        let follower = Follower::new(client, golden().epoch, 150).await.unwrap();
        let mut follower = follower.with_others(vec![other]);
        let b = tokio::time::timeout(Duration::from_secs(10), follower.next()).await;
        assert_eq!(b.unwrap().unwrap().blocks, golden().blocks);
        assert!(follower.stalled[0].load(Relaxed));
    }

    #[test]
    fn genesis_certifies_two_epochs() {
        let g = Genesis {
            committee: golden().epoch.committee,
            first_road: 1,
        };
        assert!(g.epoch(0).is_none());
        let e = g.epoch(EPOCH_LENGTH + 1).unwrap();
        assert_eq!(
            (e.index, e.first_road, e.next_road),
            (1, EPOCH_LENGTH + 1, 2 * EPOCH_LENGTH + 1)
        );
        assert!(g.epoch(2 * EPOCH_LENGTH + 1).is_none());
    }
}
