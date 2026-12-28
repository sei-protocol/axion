//! The Giga RPCs, each a stream kind on the multiplexer. The server opens
//! every RPC stream and the client accepts it, so a client's concurrency is
//! bounded by what it accepts.

use std::collections::BTreeMap;
use std::io::Result;

use prost::encoding::{
    decode_key, decode_varint, encode_key, encode_varint, skip_field, DecodeContext, WireType,
};
use prost::Message;

use crate::autobahn::{
    self as ab, Block, GetBlockReq, GetBlockResp, LaneBlockPos, LaneId, LaneQc, SignedAppVote,
    SignedBlock, SignedLaneProposal, SignedLaneVote, SignedTipVote, StreamQcsReq,
};
use crate::mux::{invalid, Config, Kind, KindConfig, Mux, Stream};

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
// Keep each window within the classical 256 KiB budget.
const PQ_ADDRS: Rpc = rpc(STREAM_VALIDATOR_ADDRS.kind, 2, (40 * KB, 6), (40 * KB, 6));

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

/// Only the streams used by `serve::serve` for finalized roads and liveness.
pub fn sync_only(mut config: Config) -> Config {
    let kinds = [PING, STREAM_FULL_COMMIT_QCS, STREAM_APP_QCS, GET_BLOCK];
    config
        .kinds
        .retain(|kind, _| kinds.iter().any(|r| r.kind == *kind));
    config
}

impl Rpc {
    // A 40-member SHAKE QC carries up to 40 signatures of 35,664 bytes.
    // Keep the receive windows small enough for roughly the same queued bytes.
    pub(crate) fn limits(&self) -> Self {
        if self.kind == STREAM_VALIDATOR_ADDRS.kind && crate::hot::enabled() {
            return PQ_ADDRS;
        }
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
    #[prost(message, optional, tag = "100")]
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
    #[prost(message, optional, tag = "100")]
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
/// `recv_lane_proposal`.
pub async fn stream_lane_proposals(mux: &Mux, lane: LaneId, first: u64) -> Result<Stream> {
    let s = STREAM_LANE_PROPOSALS.call(mux).await?;
    s.send_msg(&StreamLaneProposalsReq {
        first_block_number: first,
        lane_id: Some(lane),
    })
    .await?;
    Ok(s)
}

/// The number of [`ab::Payload::reward_evidence`].
const REWARD_EVIDENCE: u32 = 100;

/// Receives a message whose lane block payloads are at one of `payloads`, each
/// a path of field numbers. Without `participation` a payload has no reward
/// evidence, so its field is as unknown as any other.
// TODO: seid does not define this field, so it is dropped to match. Revisit
// once participation rewards are agreed across clients.
async fn recv_payloads<M: Message + Default>(
    s: &Stream,
    payloads: &[&[u32]],
    participation: bool,
) -> Result<M> {
    let mut raw = s.recv().await?;
    if !participation {
        for payload in payloads {
            if let Some(known) = without_field(&raw, payload, REWARD_EVIDENCE) {
                raw = known;
            }
        }
    }
    M::decode(raw.as_slice()).map_err(invalid)
}

/// `msg` without the fields numbered `field`, of any wire type, in the messages
/// at `path`. `None` if it has none or is malformed, which decoding it reports.
fn without_field(msg: &[u8], path: &[u32], field: u32) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut copied = 0;
    let mut rest = msg;
    while !rest.is_empty() {
        let start = msg.len() - rest.len();
        let (tag, wire) = decode_key(&mut rest).ok()?;
        let inner = match path.split_first() {
            Some((&next, path)) if tag == next && wire == WireType::LengthDelimited => {
                let len = usize::try_from(decode_varint(&mut rest).ok()?).ok()?;
                let (body, after) = rest.split_at_checked(len)?;
                rest = after;
                without_field(body, path, field)
            }
            _ => {
                skip_field(wire, tag, &mut rest, DecodeContext::default()).ok()?;
                (path.is_empty() && tag == field).then(Vec::new)
            }
        };
        let Some(inner) = inner else { continue };
        out.extend_from_slice(&msg[copied..start]);
        copied = msg.len() - rest.len();
        if !path.is_empty() {
            encode_key(tag, wire, &mut out);
            encode_varint(inner.len() as u64, &mut out);
            out.extend_from_slice(&inner);
        }
    }
    (copied > 0).then(|| {
        out.extend_from_slice(&msg[copied..]);
        out
    })
}

/// The payload of either lane proposal encoding.
const LANE_PROPOSAL_PAYLOADS: [&[u32]; 2] = [&[3, 1, 2], &[100, 1, 2, 2]];

/// Receives a lane block from a stream of `stream_lane_proposals`. Its reward
/// evidence is dropped without `participation`.
pub async fn recv_lane_proposal(s: &Stream, participation: bool) -> Result<LaneProposal> {
    recv_payloads(s, &LANE_PROPOSAL_PAYLOADS, participation).await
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
/// FullCommitQC, or `None` if the peer does not have it. Its reward evidence is
/// dropped without `participation`.
pub async fn get_block(
    mux: &Mux,
    index: u64,
    offset: u64,
    participation: bool,
) -> Result<Option<Block>> {
    let s = GET_BLOCK.call(mux).await?;
    let pos = LaneBlockPos {
        index: Some(index),
        offset: Some(offset),
    };
    s.send_msg(&GetBlockReq { pos: Some(pos) }).await?;
    let resp: GetBlockResp = recv_payloads(&s, &[&[2, 2]], participation).await?;
    Ok(resp.block)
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
    async fn drops_unknown_payload_fields_as_seid_does() {
        let file: serde_json::Value =
            serde_json::from_str(include_str!("../testdata/unknown_payload_fields.json")).unwrap();
        let message =
            |v: &serde_json::Value| hex::decode(v["get_block_resp"].as_str().unwrap()).unwrap();
        let sent_on = message(&file["output"]);
        let cases = file["cases"].as_array().unwrap();
        let (server, client) = pair().await;
        let served: Vec<_> = cases.iter().map(message).collect();
        tokio::spawn(async move {
            loop {
                let s = GET_BLOCK.serve(&server).await.unwrap();
                let pos = s.recv_msg::<GetBlockReq>().await.unwrap().pos.unwrap();
                let block = &served[pos.offset.unwrap() as usize];
                s.send(block).await.unwrap();
            }
        });
        for (offset, case) in cases.iter().enumerate() {
            let block = get_block(&client, 1, offset as u64, false).await.unwrap();
            let encoded = GetBlockResp { block }.encode_to_vec();
            assert_eq!(encoded, sent_on, "{}", case["name"]);
        }
        let block = get_block(&client, 1, 0, true).await.unwrap().unwrap();
        assert_eq!(block.payload.unwrap().reward_evidence, [[8, 1, 1]]);
        for offset in 1..cases.len() as u64 {
            let refused = get_block(&client, 1, offset, true).await.unwrap_err();
            assert_eq!(refused.kind(), std::io::ErrorKind::InvalidData);
        }
    }

    #[test]
    fn finds_the_payload_of_each_lane_proposal_encoding() {
        for (epoch_index, path) in [None, Some(3)].into_iter().zip(LANE_PROPOSAL_PAYLOADS) {
            let proposal = |reward_evidence| {
                LaneProposal::from_block(SignedBlock {
                    msg: Some(Block {
                        payload: Some(Payload {
                            txs: vec![vec![1], vec![2; 300]],
                            reward_evidence,
                            ..Default::default()
                        }),
                        ..Default::default()
                    }),
                    sig: Some(ab::Signature::default()),
                    epoch_index,
                })
                .encode_to_vec()
            };
            let known = proposal(vec![]);
            let carried = proposal(vec![vec![4; 200], vec![]]);
            assert_eq!(without_field(&known, path, REWARD_EVIDENCE), None);
            assert_eq!(without_field(&carried, path, REWARD_EVIDENCE), Some(known));
            for cut in 1..carried.len() {
                let cut = &carried[..cut];
                assert_eq!(without_field(cut, path, REWARD_EVIDENCE), None);
                assert!(LaneProposal::decode(cut).is_err());
            }
        }
    }

    #[tokio::test]
    async fn fetches_qcs_and_blocks() {
        let (server, client) = pair().await;
        let qc = |index| AppQc {
            vote: Some(AppProposal {
                chain_id: Some(713715),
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
        assert_eq!(get_block(&client, 1, 0, true).await.unwrap(), Some(block));
        assert_eq!(get_block(&client, 1, 1, true).await.unwrap(), None);
    }
}
