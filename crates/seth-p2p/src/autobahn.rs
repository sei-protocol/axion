//! Autobahn messages as the live network encodes them. Fields are encoded in
//! tag order, so prost's encoding of a decoded message is the canonical
//! encoding Autobahn hashes and signs. The messages that seid main renumbered
//! take their field numbers from the process's [`Wire`].

use prost::Message;
use sha2::{Digest, Sha256};

use crate::wire::{self, renumbered, Wire};

#[derive(Clone, PartialEq, Message)]
pub struct Timestamp {
    #[prost(int64, optional, tag = "1")]
    pub seconds: Option<i64>,
    #[prost(int32, optional, tag = "2")]
    pub nanos: Option<i32>,
}

#[derive(Clone, PartialEq, Message)]
pub struct PublicKey {
    #[prost(bytes = "vec", optional, tag = "1")]
    pub ed25519: Option<Vec<u8>>,
}

#[derive(Clone, PartialEq, Message)]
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

renumbered! {
    pub struct BlockHeader {
        pub lane_id: Option<LaneId>,
        pub block_number: Option<u64>,
        pub parent_hash: Option<Vec<u8>>,
        pub payload_hash: Option<Vec<u8>>,
    }
    giga0 {
        block_number: uint64 = 2,
        parent_hash: bytes = 3,
        payload_hash: bytes = 4,
        lane_id: message = 5,
    }
    seid_main {
        lane_id: message = 1,
        block_number: uint64 = 2,
        parent_hash: bytes = 3,
        payload_hash: bytes = 4,
    }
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

renumbered! {
    pub struct RoadBlockHeader {
        pub timestamp: Option<Timestamp>,
        pub lane_ranges: Vec<LaneRange>,
        pub epoch_index: Option<u64>,
        pub index: Option<u64>,
    }
    giga0 {
        timestamp: message = 1,
        lane_ranges: messages = 2,
        epoch_index: uint64 = 3,
        index: uint64 = 4,
    }
    seid_main {
        timestamp: message = 1,
        lane_ranges: messages = 2,
        epoch_index: uint64 = 3,
        index: uint64 = 5,
    }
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

renumbered! {
    pub struct FullCommitQc {
        pub qc: Option<CommitQc>,
        pub headers: Vec<BlockHeader>,
    }
    giga0 {
        qc: message = 1,
        headers: messages = 2,
    }
    seid_main {
        qc: message = 1,
        headers: messages = 3,
    }
}

renumbered! {
    pub struct AppProposal {
        pub road_index: Option<u64>,
        pub app_hash: Option<Vec<u8>>,
        pub epoch_index: Option<u64>,
    }
    giga0 {
        road_index: uint64 = 2,
        app_hash: bytes = 3,
        epoch_index: uint64 = 4,
    }
    seid_main {
        app_hash: bytes = 3,
        epoch_index: uint64 = 4,
        road_index: uint64 = 7,
    }
}

#[derive(Clone, PartialEq, Message)]
pub struct AppQc {
    #[prost(message, optional, tag = "1")]
    pub vote: Option<AppProposal>,
    #[prost(message, repeated, tag = "2")]
    pub sigs: Vec<Signature>,
}

renumbered! {
    /// A road block and the AppQC of the state after it, as sei-chain writes it
    /// beside a FlatKV snapshot.
    pub struct StateSyncProof {
        pub commit_qc: Option<FullCommitQc>,
        pub lane_blocks: Vec<Block>,
        pub app_qc: Option<AppQc>,
    }
    giga0 {
        commit_qc: message = 1,
        lane_blocks: messages = 2,
        app_qc: message = 3,
    }
    seid_main {
        commit_qc: message = 1,
        app_qc: message = 3,
        lane_blocks: messages = 4,
    }
}

renumbered! {
    pub struct View {
        pub index: Option<u64>,
        pub number: Option<u64>,
        pub epoch_index: Option<u64>,
    }
    giga0 {
        index: uint64 = 1,
        number: uint64 = 2,
        epoch_index: uint64 = 3,
    }
    seid_main {
        number: uint64 = 2,
        epoch_index: uint64 = 3,
        index: uint64 = 4,
    }
}

#[derive(Clone, PartialEq, Message)]
pub struct Proposal {
    #[prost(message, optional, tag = "7")]
    pub header: Option<RoadBlockHeader>,
    #[prost(uint64, optional, tag = "8")]
    pub view_number: Option<u64>,
}

#[derive(Clone, PartialEq, Message)]
pub struct PrepareVote {
    #[prost(message, optional, tag = "7")]
    pub header: Option<RoadBlockHeader>,
    #[prost(uint64, optional, tag = "8")]
    pub view_number: Option<u64>,
}

#[derive(Clone, PartialEq, Message)]
pub struct TimeoutVote {
    #[prost(message, optional, tag = "1")]
    pub view: Option<View>,
    #[prost(uint64, optional, tag = "2")]
    pub latest_prepare_qc_view_number: Option<u64>,
}

macro_rules! signed {
    ($($name:ident($msg:ty);)*) => {$(
        #[derive(Clone, PartialEq, Message)]
        pub struct $name {
            #[prost(message, optional, tag = "1")]
            pub msg: Option<$msg>,
            #[prost(message, optional, tag = "2")]
            pub sig: Option<Signature>,
        }
    )*};
}

signed! {
    SignedBlock(Block);
    SignedBlockHeader(BlockHeader);
    SignedLaneVote(LaneVote);
    SignedProposal(Proposal);
    SignedPrepareVote(PrepareVote);
    SignedCommitVote(CommitVote);
    SignedTimeoutVote(TimeoutVote);
    SignedAppVote(AppProposal);
}

/// A vote that a lane block is available, cast in epoch `epoch_index`.
#[derive(Clone, PartialEq, Message)]
pub struct LaneVote {
    #[prost(uint64, optional, tag = "1")]
    pub epoch_index: Option<u64>,
    #[prost(message, optional, tag = "2")]
    pub header: Option<BlockHeader>,
}

renumbered! {
    /// A LaneQC carries `vote` (a bare header) or, in the epoch-indexed format,
    /// `vote_v2`, the only one seid main has.
    pub struct LaneQc {
        pub vote: Option<BlockHeader>,
        pub sigs: Vec<Signature>,
        pub vote_v2: Option<LaneVote>,
    }
    giga0 {
        vote: message = 1,
        sigs: messages = 2,
        vote_v2: message = 3,
    }
    seid_main {
        sigs: messages = 2,
        vote_v2: message = 4,
    }
}

impl LaneQc {
    /// The header the QC certifies, in either format.
    pub fn header(&self) -> Option<&BlockHeader> {
        match &self.vote_v2 {
            Some(v) => v.header.as_ref(),
            None => self.vote.as_ref(),
        }
    }
}

#[derive(Clone, PartialEq, Message)]
pub struct PrepareQc {
    #[prost(message, repeated, tag = "2")]
    pub sigs: Vec<Signature>,
    #[prost(message, optional, tag = "3")]
    pub vote: Option<PrepareVote>,
}

#[derive(Clone, PartialEq, Message)]
pub struct TimeoutQc {
    #[prost(message, optional, tag = "2")]
    pub latest_prepare_qc: Option<PrepareQc>,
    #[prost(message, repeated, tag = "3")]
    pub votes: Vec<SignedTimeoutVote>,
}

#[derive(Clone, PartialEq, Message)]
pub struct FullTimeoutVote {
    #[prost(message, optional, tag = "2")]
    pub latest_prepare_qc: Option<PrepareQc>,
    #[prost(message, optional, tag = "3")]
    pub vote: Option<SignedTimeoutVote>,
}

#[derive(Clone, PartialEq, Message)]
pub struct FullProposal {
    #[prost(message, repeated, tag = "2")]
    pub lane_qcs: Vec<LaneQc>,
    #[prost(message, optional, tag = "3")]
    pub app_qc: Option<AppQc>,
    #[prost(message, optional, tag = "4")]
    pub timeout_qc: Option<TimeoutQc>,
    #[prost(message, optional, tag = "5")]
    pub proposal: Option<SignedProposal>,
}

/// A message of the consensus protocol, as validators broadcast it.
#[derive(Clone, PartialEq, Message)]
pub struct ConsensusMsg {
    #[prost(oneof = "Consensus", tags = "1, 4, 5, 8, 9")]
    pub t: Option<Consensus>,
}

#[derive(Clone, PartialEq, prost::Oneof)]
pub enum Consensus {
    #[prost(message, tag = "1")]
    Proposal(FullProposal),
    #[prost(message, tag = "4")]
    TimeoutVote(FullTimeoutVote),
    #[prost(message, tag = "5")]
    TimeoutQc(TimeoutQc),
    #[prost(message, tag = "8")]
    PrepareVote(SignedPrepareVote),
    #[prost(message, tag = "9")]
    CommitVote(SignedCommitVote),
}

renumbered! {
    #[derive(Copy)]
    pub struct LaneBlockPos {
        pub index: Option<u64>,
        pub offset: Option<u64>,
    }
    giga0 {
        index: uint64 = 1,
        offset: uint64 = 2,
    }
    seid_main {
        offset: uint64 = 2,
        index: uint64 = 3,
    }
}

#[derive(Clone, PartialEq, Message)]
pub struct GetBlockReq {
    #[prost(message, optional, tag = "2")]
    pub pos: Option<LaneBlockPos>,
}

renumbered! {
    pub struct GetBlockResp {
        pub block: Option<Block>,
    }
    giga0 {
        block: message = 1,
    }
    seid_main {
        block: message = 2,
    }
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

/// The kinds of signed message, each a field of the `Msg` oneof.
#[derive(Clone, Copy)]
pub enum MsgKind {
    LaneProposal = 1,
    LaneVote = 2,
    Proposal = 3,
    TimeoutVote = 6,
    AppVote = 7,
    PrepareVote = 8,
    CommitVote = 9,
    LaneVoteV2 = 10,
}

impl MsgKind {
    /// The field of the `Msg` oneof that holds this kind.
    fn tag(self) -> u32 {
        match (wire::get(), self) {
            (Wire::SeidMain, MsgKind::LaneProposal) => 10,
            (Wire::SeidMain, MsgKind::LaneVoteV2) => 12,
            (_, kind) => kind as u32,
        }
    }
}

/// The hash validators sign: that of `msg` wrapped in the `Msg` oneof.
pub fn msg_hash(kind: MsgKind, msg: &impl Message) -> Hash {
    let mut buf = Vec::with_capacity(msg.encoded_len() + 11);
    prost::encoding::encode_key(
        kind.tag(),
        prost::encoding::WireType::LengthDelimited,
        &mut buf,
    );
    prost::encoding::encode_varint(msg.encoded_len() as u64, &mut buf);
    msg.encode(&mut buf).expect("Vec grows");
    Sha256::digest(buf).into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ed25519, verify::TAG};

    /// Consensus messages encoded, hashed and signed by sei-tendermint.
    #[test]
    fn consensus_messages_match_sei_tendermint() {
        let vectors: serde_json::Value =
            serde_json::from_str(include_str!("../testdata/consensus.json")).unwrap();
        for v in vectors.as_array().unwrap() {
            let raw = |k: &str| hex::decode(v[k].as_str().unwrap()).unwrap();
            let encoded = raw("ConsensusMsg");
            let msg = ConsensusMsg::decode(&encoded[..]).unwrap();
            assert_eq!(msg.encode_to_vec(), encoded, "{}", v["Kind"]);
            let timeout =
                |m: SignedTimeoutVote| (msg_hash(MsgKind::TimeoutVote, &m.msg.unwrap()), m.sig);
            let (hash, sig) = match msg.t.unwrap() {
                Consensus::Proposal(m) => {
                    let p = m.proposal.unwrap();
                    (msg_hash(MsgKind::Proposal, &p.msg.unwrap()), p.sig)
                }
                Consensus::PrepareVote(m) => {
                    (msg_hash(MsgKind::PrepareVote, &m.msg.unwrap()), m.sig)
                }
                Consensus::CommitVote(m) => (msg_hash(MsgKind::CommitVote, &m.msg.unwrap()), m.sig),
                Consensus::TimeoutVote(m) => timeout(m.vote.unwrap()),
                Consensus::TimeoutQc(m) => timeout(m.votes.into_iter().next().unwrap()),
            };
            assert_eq!(hash.to_vec(), raw("Hash"), "{}", v["Kind"]);
            assert_eq!(Sha256::digest(raw("Msg")).to_vec(), raw("Hash"));
            let sig = sig.unwrap();
            assert_eq!(sig.key.unwrap().ed25519.unwrap(), raw("Key"));
            let key = raw("Key").try_into().unwrap();
            let bytes = sig.sig.unwrap().try_into().unwrap();
            assert!(
                ed25519::verify(&key, Some(TAG), &hash, &bytes),
                "{}",
                v["Kind"]
            );
        }
    }
}
