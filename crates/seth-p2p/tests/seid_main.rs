//! seid main's numbering, checked against the messages that sei-chain encodes,
//! hashes and signs (specs 02 §2.1, §2.2 and §2.7).

use prost::Message;
use serde_json::Value;
use seth_p2p::autobahn::{self as ab, msg_hash, MsgKind};
use seth_p2p::giga;
use seth_p2p::wire::{self, Wire};

/// Decodes `bytes` as `M` and returns its encoding again.
fn reencode<M: Message + Default>(bytes: &[u8]) -> Vec<u8> {
    M::decode(bytes).unwrap().encode_to_vec()
}

fn reencoded(message: &str, bytes: &[u8]) -> Option<Vec<u8>> {
    Some(match message {
        "autobahn.Payload" => reencode::<ab::Payload>(bytes),
        "autobahn.LaneBlockHeader" => reencode::<ab::BlockHeader>(bytes),
        "autobahn.LaneVote" => reencode::<ab::LaneVote>(bytes),
        "autobahn.View" => reencode::<ab::View>(bytes),
        "autobahn.RoadBlockHeader" => reencode::<ab::RoadBlockHeader>(bytes),
        "autobahn.TimeoutVote" => reencode::<ab::TimeoutVote>(bytes),
        "autobahn.AppProposal" => reencode::<ab::AppProposal>(bytes),
        "autobahn.LaneQC" => reencode::<ab::LaneQc>(bytes),
        "autobahn.FullCommitQC" => reencode::<ab::FullCommitQc>(bytes),
        "autobahn.AppQC" => reencode::<ab::AppQc>(bytes),
        "autobahn.StateSyncProof" => reencode::<ab::StateSyncProof>(bytes),
        "autobahn.LaneBlockPos" => reencode::<ab::LaneBlockPos>(bytes),
        "autobahn.ConsensusMsg" => reencode::<ab::ConsensusMsg>(bytes),
        "p2p.giga.LaneVote" => reencode::<giga::LaneVote>(bytes),
        "p2p.giga.LaneProposal" => reencode::<giga::LaneProposal>(bytes),
        "p2p.giga.AppVote" => reencode::<giga::AppVote>(bytes),
        "p2p.giga.StreamLaneProposalsReq" => reencode::<giga::StreamLaneProposalsReq>(bytes),
        "p2p.giga.GetBlockReq" => reencode::<ab::GetBlockReq>(bytes),
        "p2p.giga.GetBlockResp" => reencode::<ab::GetBlockResp>(bytes),
        "p2p.giga.StreamFullCommitQCsReq" | "p2p.giga.StreamAppQCsReq" => {
            reencode::<ab::StreamQcsReq>(bytes)
        }
        _ => return None,
    })
}

/// The signing digest of the `Msg` field `field` holding `inner`, after
/// decoding `inner` as the message that field holds.
fn digest(field: &str, inner: &[u8]) -> Hash32 {
    fn of<M: Message + Default>(kind: MsgKind, inner: &[u8]) -> Hash32 {
        msg_hash(kind, &M::decode(inner).unwrap())
    }
    match field {
        "lane_proposal_v2" => of::<ab::Block>(MsgKind::LaneProposal, inner),
        "lane_vote_v3" => of::<ab::LaneVote>(MsgKind::LaneVoteV2, inner),
        "proposal" => of::<ab::Proposal>(MsgKind::Proposal, inner),
        "prepare_vote_v2" => of::<ab::PrepareVote>(MsgKind::PrepareVote, inner),
        "commit_vote_v2" => of::<ab::CommitVote>(MsgKind::CommitVote, inner),
        "timeout_vote" => of::<ab::TimeoutVote>(MsgKind::TimeoutVote, inner),
        "app_vote" => of::<ab::AppProposal>(MsgKind::AppVote, inner),
        _ => panic!("no kind of signed message for {field}"),
    }
}

type Hash32 = [u8; 32];

fn bytes(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

#[test]
fn encodes_hashes_and_signs_like_seid_main() {
    wire::set(Wire::SeidMain).unwrap();
    let file: Value =
        serde_json::from_str(include_str!("../testdata/seid_main_messages.json")).unwrap();
    let mut unchecked = Vec::new();
    for case in file["cases"].as_array().unwrap() {
        let (name, input) = (&case["name"], &case["input"]);
        let message = input["message"].as_str().unwrap();
        let output = bytes(&case["output"]);
        match case["computes"].as_str().unwrap() {
            "hash" => {
                let canonical = bytes(&case["canonical"]);
                assert_eq!(reencoded(message, &canonical).unwrap(), canonical, "{name}");
                assert_eq!(sha256(&canonical), output, "{name}");
            }
            "signing_digest" => {
                let canonical = bytes(&case["canonical"]);
                let inner = length_delimited(&canonical);
                let field = input["field"].as_str().unwrap();
                assert_eq!(digest(field, inner).to_vec(), output, "{name}");
            }
            "encoding" => match reencoded(message, &output) {
                Some(again) => assert_eq!(again, output, "{name}"),
                None => unchecked.push(message.to_string()),
            },
            other => panic!("{name}: computes {other}"),
        }
    }
    assert_eq!(
        unchecked,
        ["autobahn.Epoch"],
        "messages Seth does not decode"
    );
}

/// The value of the only field of a `Msg`, which must be length-delimited.
fn length_delimited(msg: &[u8]) -> &[u8] {
    let mut buf = msg;
    let (_, wire_type) = prost::encoding::decode_key(&mut buf).unwrap();
    assert_eq!(wire_type, prost::encoding::WireType::LengthDelimited);
    let len = prost::encoding::decode_varint(&mut buf).unwrap() as usize;
    assert_eq!(buf.len(), len, "one field");
    buf
}

fn sha256(b: &[u8]) -> Vec<u8> {
    use sha2::Digest;
    sha2::Sha256::digest(b).to_vec()
}
