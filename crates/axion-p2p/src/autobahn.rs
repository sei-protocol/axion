//! Autobahn messages as the live network encodes them. Fields are encoded in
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

#[derive(Clone, PartialEq, Message)]
pub struct BlockHeader {
    #[prost(message, optional, tag = "1")]
    pub lane_id: Option<LaneId>,
    #[prost(uint64, optional, tag = "2")]
    pub block_number: Option<u64>,
    #[prost(bytes = "vec", optional, tag = "3")]
    pub parent_hash: Option<Vec<u8>>,
    #[prost(bytes = "vec", optional, tag = "4")]
    pub payload_hash: Option<Vec<u8>>,
    #[prost(uint64, optional, tag = "5")]
    pub chain_id: Option<u64>,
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
    /// Axion participation records. An empty list adds no bytes to legacy payloads.
    #[prost(bytes = "vec", repeated, tag = "100")]
    pub reward_evidence: Vec<Vec<u8>>,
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
    #[prost(uint64, optional, tag = "5")]
    pub index: Option<u64>,
    /// The hash of the previous road's header; absent on the first road.
    #[prost(bytes = "vec", optional, tag = "6")]
    pub parent_hash: Option<Vec<u8>>,
    #[prost(uint64, optional, tag = "7")]
    pub chain_id: Option<u64>,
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
    #[prost(message, repeated, tag = "3")]
    pub headers: Vec<BlockHeader>,
}

#[derive(Clone, PartialEq, Message)]
pub struct AppProposal {
    #[prost(bytes = "vec", optional, tag = "3")]
    pub app_hash: Option<Vec<u8>>,
    #[prost(uint64, optional, tag = "4")]
    pub epoch_index: Option<u64>,
    #[prost(uint64, optional, tag = "7")]
    pub road_index: Option<u64>,
    #[prost(uint64, optional, tag = "8")]
    pub chain_id: Option<u64>,
}

#[derive(Clone, PartialEq, Message)]
pub struct AppQc {
    #[prost(message, optional, tag = "1")]
    pub vote: Option<AppProposal>,
    #[prost(message, repeated, tag = "2")]
    pub sigs: Vec<Signature>,
}

/// A commit QC and the AppQC of the state after its road block (chapter 02 §2.7).
#[derive(Clone, PartialEq, Message)]
pub struct StateSyncProof {
    #[prost(message, optional, tag = "3")]
    pub app_qc: Option<AppQc>,
    #[prost(bytes = "vec", optional, tag = "5")]
    pub app_hash_data: Option<Vec<u8>>,
    #[prost(message, optional, tag = "6")]
    pub commit_qc_v2: Option<CommitQc>,
}

#[derive(Clone, PartialEq, Message)]
pub struct View {
    #[prost(uint64, optional, tag = "2")]
    pub number: Option<u64>,
    #[prost(uint64, optional, tag = "3")]
    pub epoch_index: Option<u64>,
    #[prost(uint64, optional, tag = "4")]
    pub index: Option<u64>,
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
    #[prost(uint64, optional, tag = "3")]
    pub chain_id: Option<u64>,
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
    SignedLaneProposal(LaneProposal);
    SignedLaneVote(LaneVote);
    SignedProposal(Proposal);
    SignedPrepareVote(PrepareVote);
    SignedCommitVote(CommitVote);
    SignedTimeoutVote(TimeoutVote);
    SignedAppVote(AppProposal);
}

#[derive(Clone, PartialEq, Message)]
pub struct LaneProposal {
    #[prost(uint64, optional, tag = "1")]
    pub epoch_index: Option<u64>,
    #[prost(message, optional, tag = "2")]
    pub block: Option<Block>,
}

#[derive(Clone, PartialEq, Message)]
pub struct SignedBlock {
    #[prost(message, optional, tag = "1")]
    pub msg: Option<Block>,
    #[prost(message, optional, tag = "2")]
    pub sig: Option<Signature>,
    #[prost(uint64, optional, tag = "3")]
    pub epoch_index: Option<u64>,
}

/// The signing digest of a lane proposal or of a classical lane block.
pub fn lane_proposal_hash(block: &Block, epoch_index: Option<u64>) -> Hash {
    match epoch_index {
        Some(epoch_index) => {
            use prost::encoding::{encode_key, encode_varint, encoded_len_varint, WireType};
            let block_len = block.encoded_len() as u64;
            let proposal_len = 2
                + encoded_len_varint(epoch_index)
                + encoded_len_varint(block_len)
                + block_len as usize;
            let mut wrapper = Vec::with_capacity(proposal_len + 12);
            encode_key(
                MsgKind::LaneProposalV3.tag(),
                WireType::LengthDelimited,
                &mut wrapper,
            );
            encode_varint(proposal_len as u64, &mut wrapper);
            encode_key(1, WireType::Varint, &mut wrapper);
            encode_varint(epoch_index, &mut wrapper);
            encode_key(2, WireType::LengthDelimited, &mut wrapper);
            encode_varint(block_len, &mut wrapper);
            block.encode(&mut wrapper).expect("Vec grows");
            digest_wrapper(&wrapper)
        }
        None => msg_hash(MsgKind::LaneProposal, block),
    }
}

/// A vote that a lane block is available, cast in epoch `epoch_index`.
#[derive(Clone, PartialEq, Message)]
pub struct LaneVote {
    #[prost(uint64, optional, tag = "1")]
    pub epoch_index: Option<u64>,
    #[prost(message, optional, tag = "2")]
    pub header: Option<BlockHeader>,
}

/// A lane quorum's votes for one lane block.
#[derive(Clone, PartialEq, Message)]
pub struct LaneQc {
    #[prost(message, repeated, tag = "2")]
    pub sigs: Vec<Signature>,
    #[prost(message, optional, tag = "4")]
    pub vote: Option<LaneVote>,
}

impl LaneQc {
    /// The header the QC certifies.
    pub fn header(&self) -> Option<&BlockHeader> {
        self.vote.as_ref()?.header.as_ref()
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
    /// On a post-quantum committee, the tip votes that stand in for the
    /// signatures of every LaneQC, at most one per member.
    #[prost(message, repeated, tag = "100")]
    pub tip_votes: Vec<SignedTipVote>,
    /// The headers that chain each lane's voted tips back to its LaneQC's
    /// block: lane by lane, each lane's ascending from the block after it.
    #[prost(message, repeated, tag = "101")]
    pub tip_headers: Vec<BlockHeader>,
}

/// The highest block of one lane a member holds; empty if it holds none.
#[derive(Clone, PartialEq, Message)]
pub struct Tip {
    #[prost(uint64, optional, tag = "1")]
    pub number: Option<u64>,
    /// The hash of that block's header.
    #[prost(bytes = "vec", optional, tag = "2")]
    pub hash: Option<Vec<u8>>,
}

/// A member's vote that it holds every lane up to a tip: one signature for
/// all lanes, where a LaneVote is one for each block.
#[derive(Clone, PartialEq, Message)]
pub struct TipVote {
    #[prost(uint64, optional, tag = "1")]
    pub epoch_index: Option<u64>,
    /// Higher in each later vote of one member.
    #[prost(uint64, optional, tag = "2")]
    pub seq: Option<u64>,
    /// The tip of each committee member's lane, in the committee's order.
    #[prost(message, repeated, tag = "3")]
    pub tips: Vec<Tip>,
    #[prost(uint64, optional, tag = "4")]
    pub chain_id: Option<u64>,
}

#[derive(Clone, PartialEq, Message)]
pub struct SignedTipVote {
    #[prost(message, optional, tag = "1")]
    pub msg: Option<TipVote>,
    #[prost(message, optional, tag = "2")]
    pub sig: Option<Signature>,
}

/// A message of the consensus protocol, as validators broadcast it.
#[derive(Clone, PartialEq, Message)]
pub struct ConsensusMsg {
    #[prost(oneof = "Consensus", tags = "1, 4, 5, 8, 9")]
    pub t: Option<Consensus>,
}

// A proposal is the largest by its tip votes; one is in flight a view, so
// boxing it would save nothing.
#[allow(clippy::large_enum_variant)]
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

#[derive(Clone, Copy, PartialEq, Message)]
pub struct LaneBlockPos {
    #[prost(uint64, optional, tag = "2")]
    pub offset: Option<u64>,
    #[prost(uint64, optional, tag = "3")]
    pub index: Option<u64>,
}

#[derive(Clone, PartialEq, Message)]
pub struct GetBlockReq {
    #[prost(message, optional, tag = "2")]
    pub pos: Option<LaneBlockPos>,
}

#[derive(Clone, PartialEq, Message)]
pub struct GetBlockResp {
    #[prost(message, optional, tag = "2")]
    pub block: Option<Block>,
}

/// Asks for every QC from road index `next_block` on.
#[derive(Clone, PartialEq, Message)]
pub struct StreamQcsReq {
    #[prost(uint64, tag = "1")]
    pub next_block: u64,
}

#[derive(Clone, PartialEq, Message)]
pub struct NodePublicKey {
    #[prost(bytes = "vec", optional, tag = "1")]
    pub ed25519: Option<Vec<u8>>,
}

#[derive(Clone, PartialEq, Message)]
pub struct HostPort {
    #[prost(string, optional, tag = "1")]
    pub hostname: Option<String>,
    #[prost(uint32, optional, tag = "2")]
    pub port: Option<u32>,
}

#[derive(Clone, PartialEq, Message)]
pub struct ValidatorAddr {
    #[prost(message, optional, tag = "1")]
    pub node_key: Option<NodePublicKey>,
    #[prost(message, optional, tag = "2")]
    pub host_port: Option<HostPort>,
}

#[derive(Clone, PartialEq, Message)]
pub struct ValidatorAddrAnnouncement {
    #[prost(uint64, optional, tag = "1")]
    pub version: Option<u64>,
    #[prost(message, optional, tag = "4")]
    pub addr: Option<ValidatorAddr>,
    #[prost(uint64, optional, tag = "5")]
    pub chain_id: Option<u64>,
    #[prost(uint64, optional, tag = "100")]
    pub epoch_index: Option<u64>,
}

#[derive(Clone, PartialEq, Message)]
pub struct SignedValidatorAddrAnnouncement {
    #[prost(message, optional, tag = "1")]
    pub msg: Option<ValidatorAddrAnnouncement>,
    #[prost(message, optional, tag = "2")]
    pub sig: Option<Signature>,
}

#[derive(Clone, PartialEq, Message)]
pub struct ValidatorAddrMsg {
    #[prost(uint64, optional, tag = "1")]
    pub epoch: Option<u64>,
    #[prost(message, optional, tag = "2")]
    pub announcement: Option<SignedValidatorAddrAnnouncement>,
}

pub type Hash = [u8; 32];

/// The hash of a canonically encoded message.
pub fn hash(msg: &impl Message) -> Hash {
    Sha256::digest(msg.encode_to_vec()).into()
}

/// The kinds of signed message, each a field of the `Msg` oneof.
#[derive(Clone, Copy)]
pub enum MsgKind {
    Proposal,
    TimeoutVote,
    AppVote,
    PrepareVote,
    CommitVote,
    LaneProposal,
    LaneVote,
    /// Not a sei-tendermint kind: the tip vote of a post-quantum committee.
    TipVote,
    LaneProposalV3,
    Challenge,
    ValidatorAddrAnnouncement,
}

impl MsgKind {
    pub const fn tag(self) -> u32 {
        match self {
            Self::Proposal => 3,
            Self::TimeoutVote => 6,
            Self::AppVote => 7,
            Self::PrepareVote => 8,
            Self::CommitVote => 9,
            Self::LaneProposal => 10,
            Self::LaneVote => 12,
            Self::TipVote => 101,
            Self::Challenge => 13,
            Self::LaneProposalV3 => 100,
            Self::ValidatorAddrAnnouncement => 14,
        }
    }
}

/// The hash validators sign: that of `msg` wrapped in the `Msg` oneof.
pub fn msg_hash(kind: MsgKind, msg: &impl Message) -> Hash {
    let mut buf = Vec::with_capacity(msg.encoded_len() + 11);
    encode_wrapper(kind, msg, &mut buf);
    digest_wrapper(&buf)
}

fn digest_wrapper(buf: &[u8]) -> Hash {
    #[cfg(feature = "pq")]
    if let Some(chain_id) = crate::hot::chain_id() {
        return validator_sign_message(chain_id, buf);
    }
    Sha256::digest(buf).into()
}

fn encode_wrapper(kind: MsgKind, msg: &impl Message, buf: &mut Vec<u8>) {
    prost::encoding::encode_key(kind.tag(), prost::encoding::WireType::LengthDelimited, buf);
    prost::encoding::encode_varint(msg.encoded_len() as u64, buf);
    msg.encode(buf).expect("Vec grows");
}

#[cfg(feature = "pq")]
pub fn validator_sign_message(chain_id: u64, wrapper: &[u8]) -> Hash {
    validator_message(
        5,
        &[&[&chain_id.to_be_bytes()[..], wrapper].concat().as_slice()],
    )
}

#[cfg(feature = "pq")]
pub fn validator_message(kind: u8, fields: &[&dyn alloy_rlp::Encodable]) -> Hash {
    use alloy_rlp::Encodable;
    let mut bytes = vec![0x19, 0x00];
    bytes.extend([0; 20]);
    bytes.extend(b"SEI_SIP_5_AUTH_V1");
    bytes.push(kind);
    alloy_rlp::Header {
        list: true,
        payload_length: fields.iter().map(|field| field.length()).sum(),
    }
    .encode(&mut bytes);
    for field in fields {
        field.encode(&mut bytes);
    }
    alloy_primitives::keccak256(bytes).0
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
