//! Autobahn messages as the live network encodes them. Fields are declared in
//! tag order, so prost's encoding of a decoded message is the canonical
//! encoding Autobahn hashes and signs.

use prost::Message;
use sha2::{Digest, Sha256};

#[derive(Clone, PartialEq, Message)]
pub struct Timestamp {
    #[prost(int64, optional, tag = "1")]
    pub seconds: Option<i64>,
    #[prost(int32, optional, tag = "2")]
    pub nanos: Option<i32>,
}

#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Message)]
pub struct PublicKey {
    #[prost(bytes = "vec", optional, tag = "1")]
    pub ed25519: Option<Vec<u8>>,
}

#[derive(Clone, PartialEq, Eq, Hash, Message)]
pub struct LaneId {
    #[prost(message, optional, tag = "1")]
    pub validator: Option<PublicKey>,
    #[prost(uint64, optional, tag = "2")]
    pub joined: Option<u64>,
}

#[derive(Clone, PartialEq, Message)]
pub struct Signature {
    #[prost(message, optional, tag = "1")]
    pub key: Option<PublicKey>,
    #[prost(bytes = "vec", optional, tag = "2")]
    pub sig: Option<Vec<u8>>,
}

#[derive(Clone, PartialEq, Message)]
pub struct BlockHeader {
    #[prost(uint64, optional, tag = "2")]
    pub block_number: Option<u64>,
    #[prost(bytes = "vec", optional, tag = "3")]
    pub parent_hash: Option<Vec<u8>>,
    #[prost(bytes = "vec", optional, tag = "4")]
    pub payload_hash: Option<Vec<u8>>,
    #[prost(message, optional, tag = "5")]
    pub lane_id: Option<LaneId>,
}

#[derive(Clone, PartialEq, Message)]
pub struct Payload {
    #[prost(message, optional, tag = "1")]
    pub created_at: Option<Timestamp>,
    #[prost(bytes = "vec", repeated, tag = "6")]
    pub txs: Vec<Vec<u8>>,
    #[prost(uint64, optional, tag = "7")]
    pub total_gas_wanted: Option<u64>,
    #[prost(uint64, optional, tag = "8")]
    pub total_gas_estimated: Option<u64>,
}

#[derive(Clone, PartialEq, Message)]
pub struct Block {
    #[prost(message, optional, tag = "1")]
    pub header: Option<BlockHeader>,
    #[prost(message, optional, tag = "2")]
    pub payload: Option<Payload>,
}

#[derive(Clone, PartialEq, Message)]
pub struct LaneRange {
    #[prost(uint64, optional, tag = "2")]
    pub first: Option<u64>,
    #[prost(uint64, optional, tag = "3")]
    pub next: Option<u64>,
    #[prost(bytes = "vec", optional, tag = "4")]
    pub last_hash: Option<Vec<u8>>,
    #[prost(message, optional, tag = "5")]
    pub lane_id: Option<LaneId>,
}

#[derive(Clone, PartialEq, Message)]
pub struct RoadBlockHeader {
    #[prost(message, optional, tag = "1")]
    pub timestamp: Option<Timestamp>,
    #[prost(message, repeated, tag = "2")]
    pub lane_ranges: Vec<LaneRange>,
    #[prost(uint64, optional, tag = "3")]
    pub epoch_index: Option<u64>,
    #[prost(uint64, optional, tag = "4")]
    pub index: Option<u64>,
}

#[derive(Clone, PartialEq, Message)]
pub struct CommitVote {
    #[prost(message, optional, tag = "7")]
    pub header: Option<RoadBlockHeader>,
    #[prost(uint64, optional, tag = "8")]
    pub view_number: Option<u64>,
}

#[derive(Clone, PartialEq, Message)]
pub struct CommitQc {
    #[prost(message, repeated, tag = "3")]
    pub sigs: Vec<Signature>,
    #[prost(message, optional, tag = "4")]
    pub vote: Option<CommitVote>,
}

#[derive(Clone, PartialEq, Message)]
pub struct FullCommitQc {
    #[prost(message, optional, tag = "1")]
    pub qc: Option<CommitQc>,
    #[prost(message, repeated, tag = "2")]
    pub headers: Vec<BlockHeader>,
}

#[derive(Clone, PartialEq, Message)]
pub struct AppProposal {
    #[prost(uint64, optional, tag = "2")]
    pub road_index: Option<u64>,
    #[prost(bytes = "vec", optional, tag = "3")]
    pub app_hash: Option<Vec<u8>>,
    #[prost(uint64, optional, tag = "4")]
    pub epoch_index: Option<u64>,
}

#[derive(Clone, PartialEq, Message)]
pub struct AppQc {
    #[prost(message, optional, tag = "1")]
    pub vote: Option<AppProposal>,
    #[prost(message, repeated, tag = "2")]
    pub sigs: Vec<Signature>,
}

#[derive(Clone, Copy, PartialEq, Message)]
pub struct LaneBlockPos {
    #[prost(uint64, optional, tag = "1")]
    pub index: Option<u64>,
    #[prost(uint64, optional, tag = "2")]
    pub offset: Option<u64>,
}

#[derive(Clone, PartialEq, Message)]
pub struct GetBlockReq {
    #[prost(message, optional, tag = "2")]
    pub pos: Option<LaneBlockPos>,
}

#[derive(Clone, PartialEq, Message)]
pub struct GetBlockResp {
    #[prost(message, optional, tag = "1")]
    pub block: Option<Block>,
}

/// Asks for every QC from road index `next_block` on.
#[derive(Clone, PartialEq, Message)]
pub struct StreamQcsReq {
    #[prost(uint64, tag = "1")]
    pub next_block: u64,
}

pub type Hash = [u8; 32];

/// The hash of a canonically encoded message.
pub fn hash(msg: &impl Message) -> Hash {
    Sha256::digest(msg.encode_to_vec()).into()
}

/// The `Msg` oneof fields that QCs sign.
#[derive(Clone, Copy)]
pub enum MsgKind {
    AppVote = 7,
    CommitVote = 9,
}

/// The hash validators sign: that of `msg` wrapped in the `Msg` oneof.
pub fn msg_hash(kind: MsgKind, msg: &impl Message) -> Hash {
    let mut buf = Vec::with_capacity(msg.encoded_len() + 11);
    prost::encoding::encode_key(
        kind as u32,
        prost::encoding::WireType::LengthDelimited,
        &mut buf,
    );
    prost::encoding::encode_varint(msg.encoded_len() as u64, &mut buf);
    msg.encode(&mut buf).expect("Vec grows");
    Sha256::digest(buf).into()
}
