//! Follows the chain from one peer: streams FullCommitQCs, fetches the lane
//! blocks each one finalises, from other peers when that one lacks them, and
//! verifies both before handing them on.

use std::io::{Error, ErrorKind, Result};
use std::time::Duration;

use tokio::task::JoinSet;

use crate::autobahn::{Block, FullCommitQc};
use crate::giga::{get_block, stream_full_commit_qcs};
use crate::mux::{Mux, Stream};
use crate::verify::{verify_block, verify_full_commit_qc, Committee, Epoch, Road};

/// Road indices per epoch on the live network.
pub const EPOCH_LENGTH: u64 = 108_000;
const RETRY: Duration = Duration::from_millis(100);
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
    pub blocks: Vec<Block>,
}

pub struct Follower<E> {
    mux: Mux,
    epochs: E,
    qcs: Stream,
    /// Peers asked for a lane block `mux` does not have.
    others: Vec<Mux>,
    next: u64,
    /// A verified road whose lane blocks are not all fetched yet.
    pending: Option<Road>,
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
            next,
            pending: None,
        })
    }

    /// Also fetches lane blocks from `others`, for blocks the peer lacks.
    pub fn with_others(mut self, others: Vec<Mux>) -> Self {
        self.others = others;
        self
    }

    /// Returns the next road block once it and all its lane blocks verify.
    pub async fn next(&mut self) -> Result<RoadBlock> {
        if let Some(road) = self.pending.take() {
            return self.finish(road).await;
        }
        let road = loop {
            let qc = self.qcs.recv_msg::<FullCommitQc>().await?;
            let index = qc
                .qc
                .as_ref()
                .and_then(|q| q.vote.as_ref()?.header.as_ref()?.index);
            let index = index.ok_or_else(|| invalid("qc without road index"))?;
            if index < self.next {
                continue;
            }
            if index > self.next {
                return Err(invalid(format!(
                    "peer skipped from road {} to {index}",
                    self.next
                )));
            }
            let epoch = self
                .epochs
                .epoch(index)
                .ok_or_else(|| invalid(format!("no committee for road {index}")))?;
            break verify_full_commit_qc(&qc, &epoch).map_err(invalid)?;
        };
        self.finish(road).await
    }

    async fn finish(&mut self, road: Road) -> Result<RoadBlock> {
        match self.fetch(&road).await {
            Ok(blocks) => {
                self.next += 1;
                Ok(RoadBlock { road, blocks })
            }
            Err(error) => {
                self.pending = Some(road);
                Err(error)
            }
        }
    }

    async fn fetch(&self, road: &Road) -> Result<Vec<Block>> {
        let mut tasks = JoinSet::new();
        for (offset, want) in road.header_hashes.iter().copied().enumerate() {
            let (mux, others, index) = (self.mux.clone(), self.others.clone(), road.index());
            tasks.spawn(async move {
                loop {
                    if let Some(b) = get_block(&mux, index, offset as u64).await? {
                        verify_block(&b, &want).map_err(invalid)?;
                        return Ok::<_, Error>((offset, b));
                    }
                    for other in &others {
                        let ask = get_block(other, index, offset as u64);
                        if let Ok(Ok(Some(b))) = tokio::time::timeout(ASK_OTHER, ask).await {
                            if verify_block(&b, &want).is_ok() {
                                return Ok((offset, b));
                            }
                        }
                    }
                    tokio::time::sleep(RETRY).await;
                }
            });
        }
        let mut blocks = vec![Block::default(); road.header_hashes.len()];
        while let Some(r) = tasks.join_next().await {
            let (offset, b) = r.map_err(Error::other)??;
            blocks[offset] = b;
        }
        Ok(blocks)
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
        tokio::spawn(async move {
            let qcs = STREAM_FULL_COMMIT_QCS.serve(&server).await.unwrap();
            assert_eq!(
                qcs.recv_msg::<StreamQcsReq>().await.unwrap().next_block,
                150
            );
            qcs.send_msg(&golden().fqc).await.unwrap();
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
