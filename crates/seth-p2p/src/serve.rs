//! The server side of the Giga RPCs every node offers: ping, the streams of
//! FullCommitQCs and AppQCs, and lane blocks by position.

use std::future::Future;
use std::io::Result;
use std::sync::Arc;

use crate::autobahn::{
    AppQc, Block, FullCommitQc, GetBlockReq, GetBlockResp, LaneBlockPos, StreamQcsReq,
};
use crate::giga::{
    PingReq, PingResp, Rpc, GET_BLOCK, PING, STREAM_APP_QCS, STREAM_FULL_COMMIT_QCS,
};
use crate::mux::{Mux, Stream};

/// The finalized data a node serves to its peers.
pub trait Data: Send + Sync + 'static {
    /// Waits for the FullCommitQC of road `next`, or of the first road still
    /// held if `next` was pruned.
    fn full_commit_qc(&self, next: u64) -> impl Future<Output = Result<FullCommitQc>> + Send;

    /// Waits for the AppQC of road `next`, or of the first road still held if
    /// `next` was pruned.
    fn app_qc(&self, next: u64) -> impl Future<Output = Result<AppQc>> + Send;

    /// The lane block at `pos`, or `None` if it is not held.
    fn block(&self, pos: &LaneBlockPos) -> Result<Option<Block>>;
}

/// Serves `data` on a server mux until the connection closes.
pub async fn serve<D: Data>(mux: &Mux, data: Arc<D>) -> Result<()> {
    tokio::try_join!(
        each(&PING, mux, &data, ping),
        each(&STREAM_FULL_COMMIT_QCS, mux, &data, full_commit_qcs),
        each(&STREAM_APP_QCS, mux, &data, app_qcs),
        each(&GET_BLOCK, mux, &data, block),
    )?;
    Ok(())
}

/// Offers `rpc` to the client again and again, handling each call on a task
/// of its own.
async fn each<D, F, Fut>(rpc: &Rpc, mux: &Mux, data: &Arc<D>, handle: F) -> Result<()>
where
    D: Data,
    F: Fn(Stream, Arc<D>) -> Fut,
    Fut: Future<Output = Result<()>> + Send + 'static,
{
    loop {
        let stream = rpc.serve(mux).await?;
        tokio::spawn(handle(stream, data.clone()));
    }
}

async fn ping<D: Data>(s: Stream, _: Arc<D>) -> Result<()> {
    s.recv_msg::<PingReq>().await?;
    s.send_msg(&PingResp {}).await
}

async fn full_commit_qcs<D: Data>(s: Stream, data: Arc<D>) -> Result<()> {
    let mut next = s.recv_msg::<StreamQcsReq>().await?.next_block;
    loop {
        let qc = data.full_commit_qc(next).await?;
        next = road(
            qc.qc
                .as_ref()
                .and_then(|qc| qc.vote.as_ref()?.header.as_ref()?.index),
        ) + 1;
        s.send_msg(&qc).await?;
    }
}

async fn app_qcs<D: Data>(s: Stream, data: Arc<D>) -> Result<()> {
    let mut next = s.recv_msg::<StreamQcsReq>().await?.next_block;
    loop {
        let qc = data.app_qc(next).await?;
        next = road(qc.vote.as_ref().and_then(|v| v.road_index)) + 1;
        s.send_msg(&qc).await?;
    }
}

async fn block<D: Data>(s: Stream, data: Arc<D>) -> Result<()> {
    let req = s.recv_msg::<GetBlockReq>().await?;
    let pos = req
        .pos
        .ok_or_else(|| invalid("GetBlockReq without a position"))?;
    s.send_msg(&GetBlockResp {
        block: data.block(&pos)?,
    })
    .await
}

fn road(index: Option<u64>) -> u64 {
    index.expect("a held QC has a road index")
}

fn invalid(msg: &str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, msg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::autobahn::{AppProposal, CommitQc, CommitVote, Payload, RoadBlockHeader};
    use crate::giga::{get_block, stream_app_qcs, stream_full_commit_qcs, tests::pair};

    struct Held;

    const FIRST: u64 = 10;

    impl Data for Held {
        async fn full_commit_qc(&self, next: u64) -> Result<FullCommitQc> {
            let header = RoadBlockHeader {
                index: Some(next.max(FIRST)),
                ..Default::default()
            };
            let vote = CommitVote {
                header: Some(header),
                ..Default::default()
            };
            Ok(FullCommitQc {
                qc: Some(CommitQc {
                    vote: Some(vote),
                    sigs: vec![],
                }),
                headers: vec![],
            })
        }

        async fn app_qc(&self, next: u64) -> Result<AppQc> {
            let vote = AppProposal {
                road_index: Some(next.max(FIRST)),
                ..Default::default()
            };
            Ok(AppQc {
                vote: Some(vote),
                sigs: vec![],
            })
        }

        fn block(&self, pos: &LaneBlockPos) -> Result<Option<Block>> {
            Ok((pos.offset == Some(0)).then(|| Block {
                payload: Some(Payload::default()),
                ..Default::default()
            }))
        }
    }

    #[tokio::test]
    async fn serves_qcs_from_the_first_held_road_and_blocks() {
        let (server, client) = pair().await;
        tokio::spawn(async move { serve(&server, Arc::new(Held)).await });

        let s = stream_full_commit_qcs(&client, 3).await.unwrap();
        for want in FIRST..FIRST + 3 {
            let qc = s.recv_msg::<FullCommitQc>().await.unwrap();
            assert_eq!(
                qc.qc.unwrap().vote.unwrap().header.unwrap().index,
                Some(want)
            );
        }
        let s = stream_app_qcs(&client, 12).await.unwrap();
        for want in 12..15 {
            let qc = s.recv_msg::<AppQc>().await.unwrap();
            assert_eq!(qc.vote.unwrap().road_index, Some(want));
        }
        assert!(get_block(&client, 1, 0).await.unwrap().is_some());
        assert!(get_block(&client, 1, 1).await.unwrap().is_none());
        let s = PING.call(&client).await.unwrap();
        s.send_msg(&PingReq {}).await.unwrap();
        s.recv_msg::<PingResp>().await.unwrap();
    }
}
