//! The Giga RPCs, each a stream kind on the multiplexer. The server opens
//! every RPC stream and the client accepts it, so a client's concurrency is
//! bounded by what it accepts.

use std::collections::BTreeMap;
use std::io::Result;

use prost::Message;

use crate::autobahn::{
    self as ab, Block, GetBlockReq, GetBlockResp, LaneBlockPos, LaneId, LaneQc, SignedAppVote,
    SignedBlock, SignedLaneProposal, SignedLaneVote, SignedTipVote, StreamQcsReq,
};
use crate::mux::{Config, Kind, KindConfig, Mux, Stream};

const KB: u64 = 1024;
const MB: u64 = 1024 * KB;
const FRAME_SIZE: usize = 10 * 1024;
// Reserve space for the evidence and its protobuf tags and lengths, including
// the enclosing messages. The transaction and signature limits stay the same.
const LANE_MESSAGE: u64 = 2 * MB + crate::rewards::MAX_LANE_BYTES as u64 + 128;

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
// and a tip vote 9.3 KB. A proposal is at most 2.8 MB: a quorum of tip
// votes, a TimeoutQC with its PrepareQC, an AppQC, and every lane's range
// and tip headers.
pub const PING: Rpc = rpc(0, 2, (KB, 1), (KB, 1));
pub const STREAM_LANE_PROPOSALS: Rpc = rpc(1, 1, (KB, 1), (LANE_MESSAGE, 5));
pub const STREAM_LANE_VOTES: Rpc = rpc(2, 1, (KB, 1), (16 * KB, 100));
pub const STREAM_COMMIT_QCS: Rpc = rpc(3, 1, (KB, 1), (512 * KB, 20));
pub const STREAM_APP_VOTES: Rpc = rpc(4, 1, (KB, 1), (10 * KB, 100));
pub const STREAM_APP_QCS: Rpc = rpc(5, 1, (KB, 1), (512 * KB, 20));
pub const CONSENSUS: Rpc = rpc(6, 10, (3 * MB, 1), (KB, 1));
pub const STREAM_FULL_COMMIT_QCS: Rpc = rpc(7, 1, (KB, 1), (800 * KB, 20));
pub const GET_BLOCK: Rpc = rpc(8, 10, (10 * KB, 1), (LANE_MESSAGE, 1));
pub const STREAM_VALIDATOR_ADDRS: Rpc = rpc(9, 2, (4 * KB, 64), (4 * KB, 64));

/// The stream kinds that carry live validator lane blocks, which travel on
/// the bulk connection where a peer has one.
pub const BULK_KINDS: [Kind; 1] = [STREAM_LANE_PROPOSALS.kind];

/// The stream kinds that carry road catch-up and validator address streams,
/// which travel on the sync connection where a peer has one.
pub const SYNC_KINDS: [Kind; 3] = [
    STREAM_FULL_COMMIT_QCS.kind,
    GET_BLOCK.kind,
    STREAM_VALIDATOR_ADDRS.kind,
];

const ALL: [Rpc; 10] = [
    PING,
    STREAM_LANE_PROPOSALS,
    STREAM_LANE_VOTES,
    STREAM_COMMIT_QCS,
    STREAM_APP_VOTES,
    STREAM_APP_QCS,
    CONSENSUS,
    STREAM_FULL_COMMIT_QCS,
    GET_BLOCK,
    STREAM_VALIDATOR_ADDRS,
];

/// The name of each RPC in `ALL`, in the same order.
const NAMES: [&str; ALL.len()] = [
    "ping",
    "lane_proposals",
    "lane_votes",
    "commit_qcs",
    "app_votes",
    "app_qcs",
    "consensus",
    "full_commit_qcs",
    "get_block",
    "validator_addrs",
];

/// The name of the RPC whose stream kind is `kind`, or `other`.
pub fn kind_name(kind: Kind) -> &'static str {
    ALL.iter()
        .position(|r| r.kind == kind)
        .map_or("other", |i| NAMES[i])
}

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
    // A 40-member SHAKE QC carries up to 40 signatures of 35,664 bytes.
    // Keep the receive windows small enough for roughly the same queued bytes.
    fn limits(&self) -> Self {
        #[cfg(feature = "pq")]
        if crate::hot::shake_scheduled() {
            let mut rpc = *self;
            match self.kind {
                k if k == STREAM_LANE_VOTES.kind || k == STREAM_APP_VOTES.kind => {
                    rpc.resp = Msg {
                        size: 40 * KB,
                        window: 24,
                    };
                }
                k if k == STREAM_COMMIT_QCS.kind
                    || k == STREAM_APP_QCS.kind
                    || k == STREAM_FULL_COMMIT_QCS.kind =>
                {
                    rpc.resp = Msg {
                        size: 2 * MB,
                        window: 5,
                    };
                }
                k if k == CONSENSUS.kind => rpc.req.size = SHAKE_PROPOSAL_LIMIT,
                _ => {}
            }
            return rpc;
        }
        *self
    }

    /// Starts a call, once the server offers a stream for it.
    pub async fn call(&self, mux: &Mux) -> Result<Stream> {
        let resp = self.limits().resp;
        mux.accept(self.kind, resp.size, resp.window).await
    }

    /// Offers a stream for one call to the client.
    pub async fn serve(&self, mux: &Mux) -> Result<Stream> {
        let req = self.limits().req;
        mux.connect(self.kind, req.size, req.window).await
    }
}

#[cfg(feature = "pq")]
pub const SHAKE_MEMBERS: usize = 40;
#[cfg(feature = "pq")]
pub const SHAKE_PROPOSAL_LIMIT: u64 = 6 * MB;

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
    #[prost(message, optional, tag = "4")]
    pub lane_proposal_v4: Option<SignedLaneProposal>,
}

impl LaneProposal {
    pub(crate) fn from_block(block: SignedBlock) -> Self {
        if let Some(epoch_index) = block.epoch_index {
            return Self {
                lane_proposal: None,
                lane_proposal_v4: Some(SignedLaneProposal {
                    msg: Some(ab::LaneProposal {
                        epoch_index: Some(epoch_index),
                        block: block.msg,
                    }),
                    sig: block.sig,
                }),
            };
        }
        Self {
            lane_proposal: Some(block),
            lane_proposal_v4: None,
        }
    }

    pub fn into_block(self) -> Option<SignedBlock> {
        match (
            crate::hot::enabled(),
            self.lane_proposal,
            self.lane_proposal_v4,
        ) {
            (false, Some(block), None) if block.epoch_index.is_none() => Some(block),
            (true, None, Some(signed)) => {
                let proposal = signed.msg?;
                Some(SignedBlock {
                    msg: Some(proposal.block?),
                    sig: signed.sig,
                    epoch_index: Some(proposal.epoch_index?),
                })
            }
            _ => None,
        }
    }
}

/// A member's vote that a lane block is available, or the LaneQC a lane's
/// owner formed from the votes sent to it alone (specs 02 §2.9). A message
/// holds exactly one of the two.
#[derive(Clone, PartialEq, Message)]
pub struct LaneVote {
    #[prost(message, optional, tag = "4")]
    pub lane_vote: Option<SignedLaneVote>,
    #[prost(message, optional, tag = "5")]
    pub lane_qc: Option<LaneQc>,
    /// The vote of a member of a post-quantum committee, for all lanes.
    #[prost(message, optional, tag = "6")]
    pub tip_vote: Option<SignedTipVote>,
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

    #[test]
    fn names_each_rpc_apart() {
        let names: std::collections::BTreeSet<_> = ALL.iter().map(|r| kind_name(r.kind)).collect();
        assert_eq!(names.len(), ALL.len());
        assert!(!names.contains("other"));
        assert_eq!(kind_name(99), "other");
    }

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
                // Fetch a block that uses both independent byte budgets.
                txs: vec![vec![7; 1024]; crate::verify::MAX_TXS],
                reward_evidence: vec![vec![1; crate::rewards::MAX_RECORD_BYTES]; 3],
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
