//! The Giga RPCs, each a stream kind on the multiplexer. The server opens
//! every RPC stream and the client accepts it, so a client's concurrency is
//! bounded by what it accepts.

use std::collections::BTreeMap;
use std::io::Result;

use prost::Message;

use crate::autobahn::{
    Block, GetBlockReq, GetBlockResp, LaneBlockPos, LaneId, SignedAppVote, SignedBlock,
    SignedLaneVote, SignedTipVote, StreamQcsReq,
};
use crate::mux::{Config, Kind, KindConfig, Mux, Stream};

const KB: u64 = 1024;
const MB: u64 = 1024 * KB;
const FRAME_SIZE: usize = 10 * 1024;

/// The largest message and the number of messages buffered in one direction.
#[derive(Debug, Clone, Copy)]
pub struct Msg {
    pub size: u64,
    pub window: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct Rpc {
    pub kind: Kind,
    pub concurrent: u64,
    pub req: Msg,
    pub resp: Msg,
}

const fn rpc(kind: Kind, concurrent: u64, req: (u64, u64), resp: (u64, u64)) -> Rpc {
    Rpc {
        kind,
        concurrent,
        req: Msg {
            size: req.0,
            window: req.1,
        },
        resp: Msg {
            size: resp.0,
            window: resp.1,
        },
    }
}

// The sizes hold a committee of 100 signing ML-DSA-87: a signature with its
// signer is 4.7 KB where an ed25519 one is 0.1 KB, so a QC is up to 470 KB,
// a tip vote 9.3 KB, and a proposal a quorum of tip votes, a TimeoutQC and
// an AppQC.
pub const PING: Rpc = rpc(0, 2, (KB, 1), (KB, 1));
pub const STREAM_LANE_PROPOSALS: Rpc = rpc(1, 1, (KB, 1), (2 * MB, 5));
pub const STREAM_LANE_VOTES: Rpc = rpc(2, 1, (KB, 1), (64 * KB, 100));
pub const STREAM_COMMIT_QCS: Rpc = rpc(3, 1, (KB, 1), (4 * MB, 20));
pub const STREAM_APP_VOTES: Rpc = rpc(4, 1, (KB, 1), (64 * KB, 100));
pub const STREAM_APP_QCS: Rpc = rpc(5, 1, (KB, 1), (4 * MB, 20));
pub const CONSENSUS: Rpc = rpc(6, 10, (8 * MB, 1), (KB, 1));
pub const STREAM_FULL_COMMIT_QCS: Rpc = rpc(7, 1, (KB, 1), (6 * MB, 20));
pub const GET_BLOCK: Rpc = rpc(8, 10, (10 * KB, 1), (2 * MB, 1));

/// The stream kinds that carry lane blocks, which travel on the bulk
/// connection where a peer has one.
pub const BULK_KINDS: [Kind; 3] = [
    STREAM_LANE_PROPOSALS.kind,
    STREAM_FULL_COMMIT_QCS.kind,
    GET_BLOCK.kind,
];

const ALL: [Rpc; 9] = [
    PING,
    STREAM_LANE_PROPOSALS,
    STREAM_LANE_VOTES,
    STREAM_COMMIT_QCS,
    STREAM_APP_VOTES,
    STREAM_APP_QCS,
    CONSENSUS,
    STREAM_FULL_COMMIT_QCS,
    GET_BLOCK,
];

fn config(kind: impl Fn(&Rpc) -> KindConfig) -> Config {
    Config {
        frame_size: FRAME_SIZE,
        kinds: ALL
            .iter()
            .map(|r| (r.kind, kind(r)))
            .collect::<BTreeMap<_, _>>(),
    }
}

/// The multiplexer configuration of the side that calls RPCs.
pub fn client_config() -> Config {
    config(|r| KindConfig {
        max_connects: 0,
        max_accepts: r.concurrent,
    })
}

/// The multiplexer configuration of the side that serves RPCs.
pub fn server_config() -> Config {
    config(|r| KindConfig {
        max_connects: r.concurrent,
        max_accepts: 0,
    })
}

impl Rpc {
    /// Starts a call, once the server offers a stream for it.
    pub async fn call(&self, mux: &Mux) -> Result<Stream> {
        mux.accept(self.kind, self.resp.size, self.resp.window)
            .await
    }

    /// Offers a stream for one call to the client.
    pub async fn serve(&self, mux: &Mux) -> Result<Stream> {
        mux.connect(self.kind, self.req.size, self.req.window).await
    }
}

/// Asks a validator for the blocks of its lane `lane_id` from
/// `first_block_number` on.
#[derive(Clone, PartialEq, Message)]
pub struct StreamLaneProposalsReq {
    #[prost(message, optional, tag = "2")]
    pub lane_id: Option<LaneId>,
    #[prost(uint64, tag = "3")]
    pub first_block_number: u64,
}

#[derive(Clone, PartialEq, Message)]
pub struct LaneProposal {
    #[prost(message, optional, tag = "3")]
    pub lane_proposal: Option<SignedBlock>,
}

/// A member's vote that a lane block is available.
#[derive(Clone, PartialEq, Message)]
pub struct LaneVote {
    #[prost(message, optional, tag = "4")]
    pub lane_vote: Option<SignedLaneVote>,
    /// The vote of a member of a post-quantum committee, for all lanes.
    #[prost(message, optional, tag = "5")]
    pub tip_vote: Option<SignedTipVote>,
    /// The LaneQC a lane's owner formed from the votes sent to it alone.
    #[prost(message, optional, tag = "6")]
    pub lane_qc: Option<crate::autobahn::LaneQc>,
}

/// Whether members send a lane vote to the lane's owner alone, which then
/// sends every member the LaneQC: `SETH_LANE_VOTES=owner`.
pub fn votes_to_owner() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var("SETH_LANE_VOTES").is_ok_and(|v| v == "owner"))
}

impl LaneVote {
    /// Whether this goes to the member `to`.
    pub fn goes_to(&self, to: &[u8; 32]) -> bool {
        let lane = (self.lane_vote.as_ref())
            .and_then(|v| {
                v.msg
                    .as_ref()?
                    .header
                    .as_ref()?
                    .lane_id
                    .as_ref()?
                    .validator
                    .as_ref()
            })
            .and_then(|key| key.ed25519.as_deref());
        !votes_to_owner() || lane.is_none_or(|lane| lane == to)
    }
}

#[derive(Clone, PartialEq, Message)]
pub struct AppVote {
    #[prost(message, optional, tag = "2")]
    pub app_vote: Option<SignedAppVote>,
}

/// The request that opens the lane vote, CommitQC and app vote streams, and
/// the response to consensus messages; all are empty.
#[derive(Clone, PartialEq, Message)]
pub struct Empty {}

#[derive(Clone, PartialEq, Message)]
pub struct PingReq {}

#[derive(Clone, PartialEq, Message)]
pub struct PingResp {}

/// Opens a stream of every FullCommitQC from road index `next` on; read them
/// with `recv_msg::<FullCommitQc>`.
pub async fn stream_full_commit_qcs(mux: &Mux, next: u64) -> Result<Stream> {
    stream_qcs(&STREAM_FULL_COMMIT_QCS, mux, next).await
}

/// Opens a stream of every AppQC from road index `next` on; read them with
/// `recv_msg::<AppQc>`.
pub async fn stream_app_qcs(mux: &Mux, next: u64) -> Result<Stream> {
    stream_qcs(&STREAM_APP_QCS, mux, next).await
}

async fn stream_qcs(rpc: &Rpc, mux: &Mux, next: u64) -> Result<Stream> {
    let s = rpc.call(mux).await?;
    s.send_msg(&StreamQcsReq { next_block: next }).await?;
    Ok(s)
}

/// Opens the stream a committee member sends its consensus messages on.
pub async fn consensus(mux: &Mux) -> Result<Stream> {
    CONSENSUS.call(mux).await
}

/// Opens a stream of the blocks of `lane` from `first` on; read them with
/// `recv_msg::<LaneProposal>`.
pub async fn stream_lane_proposals(mux: &Mux, lane: LaneId, first: u64) -> Result<Stream> {
    let s = STREAM_LANE_PROPOSALS.call(mux).await?;
    s.send_msg(&StreamLaneProposalsReq {
        first_block_number: first,
        lane_id: Some(lane),
    })
    .await?;
    Ok(s)
}

/// Opens a stream of a committee member's lane votes; read them with
/// `recv_msg::<LaneVote>`.
pub async fn stream_lane_votes(mux: &Mux) -> Result<Stream> {
    open(&STREAM_LANE_VOTES, mux).await
}

/// Opens a stream of a committee member's app votes; read them with
/// `recv_msg::<AppVote>`.
pub async fn stream_app_votes(mux: &Mux) -> Result<Stream> {
    open(&STREAM_APP_VOTES, mux).await
}

/// Opens a stream of the CommitQCs a committee member holds and forms; read
/// them with `recv_msg::<CommitQc>`.
pub async fn stream_commit_qcs(mux: &Mux) -> Result<Stream> {
    open(&STREAM_COMMIT_QCS, mux).await
}

async fn open(rpc: &Rpc, mux: &Mux) -> Result<Stream> {
    let s = rpc.call(mux).await?;
    s.send_msg(&Empty {}).await?;
    Ok(s)
}

/// Fetches the lane block at `offset` among the headers of road `index`'s
/// FullCommitQC, or `None` if the peer does not have it.
pub async fn get_block(mux: &Mux, index: u64, offset: u64) -> Result<Option<Block>> {
    let s = GET_BLOCK.call(mux).await?;
    let pos = LaneBlockPos {
        index: Some(index),
        offset: Some(offset),
    };
    s.send_msg(&GetBlockReq { pos: Some(pos) }).await?;
    Ok(s.recv_msg::<GetBlockResp>().await?.block)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::autobahn::{AppProposal, AppQc, Payload};
    use crate::secret::SecretConnection;

    pub(crate) async fn pair() -> (Mux, Mux) {
        let (a, b) = tokio::io::duplex(1 << 16);
        let (a, b) = tokio::join!(SecretConnection::new(a), SecretConnection::new(b));
        let (a, b) = (a.unwrap(), b.unwrap());
        let (server, client) = (Mux::new(server_config()), Mux::new(client_config()));
        tokio::spawn({
            let m = server.clone();
            async move { m.run(a.reader, a.writer).await }
        });
        tokio::spawn({
            let m = client.clone();
            async move { m.run(b.reader, b.writer).await }
        });
        (server, client)
    }

    #[tokio::test]
    async fn client_calls_server() {
        let (server, client) = pair().await;
        tokio::spawn(async move {
            loop {
                let s = PING.serve(&server).await.unwrap();
                s.recv_msg::<PingReq>().await.unwrap();
                s.send_msg(&PingResp {}).await.unwrap();
            }
        });
        for _ in 0..5 {
            let s = PING.call(&client).await.unwrap();
            s.send_msg(&PingReq {}).await.unwrap();
            s.recv_msg::<PingResp>().await.unwrap();
        }
    }

    #[tokio::test]
    async fn fetches_qcs_and_blocks() {
        let (server, client) = pair().await;
        let qc = |index| AppQc {
            vote: Some(AppProposal {
                road_index: Some(index),
                ..Default::default()
            }),
            sigs: vec![],
        };
        let block = Block {
            payload: Some(Payload {
                txs: vec![vec![7; 300 * 1024]],
                ..Default::default()
            }),
            ..Default::default()
        };
        tokio::spawn({
            let server = server.clone();
            async move {
                let s = STREAM_APP_QCS.serve(&server).await.unwrap();
                let next = s.recv_msg::<StreamQcsReq>().await.unwrap().next_block;
                for i in next..next + 25 {
                    s.send_msg(&qc(i)).await.unwrap();
                }
            }
        });
        tokio::spawn({
            let block = block.clone();
            async move {
                loop {
                    let s = GET_BLOCK.serve(&server).await.unwrap();
                    let pos = s.recv_msg::<GetBlockReq>().await.unwrap().pos.unwrap();
                    let block = (pos.offset == Some(0)).then(|| block.clone());
                    s.send_msg(&GetBlockResp { block }).await.unwrap();
                }
            }
        });
        let s = stream_app_qcs(&client, 5).await.unwrap();
        for i in 5..30 {
            assert_eq!(s.recv_msg::<AppQc>().await.unwrap(), qc(i));
        }
        assert_eq!(get_block(&client, 1, 0).await.unwrap(), Some(block));
        assert_eq!(get_block(&client, 1, 1).await.unwrap(), None);
    }
}
