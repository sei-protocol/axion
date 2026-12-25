//! Autobahn messages, checked against the ones that sei-chain encodes, hashes
//! and signs (specs 02 §2.1, §2.2 and §2.7).

use axion_p2p::autobahn::{self as ab, msg_hash, MsgKind};
use axion_p2p::giga;
use prost::Message;
use serde_json::{json, Value};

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
        "lane_vote_v3" => of::<ab::LaneVote>(MsgKind::LaneVote, inner),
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
fn encodes_hashes_and_signs_like_sei_chain() {
    let file: Value = serde_json::from_str(include_str!("../testdata/messages.json")).unwrap();
    let (mut unchecked, mut uncompared) = (Vec::new(), Vec::new());
    for case in file["cases"].as_array().unwrap() {
        let (name, input) = (&case["name"], &case["input"]);
        let message = input["message"].as_str().unwrap();
        let output = bytes(&case["output"]);
        let decoded = match case["computes"].as_str().unwrap() {
            "hash" => {
                let canonical = bytes(&case["canonical"]);
                assert_eq!(reencoded(message, &canonical).unwrap(), canonical, "{name}");
                assert_eq!(sha256(&canonical), output, "{name}");
                fields(message, &canonical)
            }
            "signing_digest" => {
                let canonical = bytes(&case["canonical"]);
                let inner = length_delimited(&canonical);
                let field = input["field"].as_str().unwrap();
                assert_eq!(digest(field, inner).to_vec(), output, "{name}");
                Some(signed_fields(field, inner))
            }
            "encoding" => match reencoded(message, &output) {
                Some(again) => {
                    assert_eq!(again, output, "{name}");
                    fields(message, &output)
                }
                None => {
                    unchecked.push(message);
                    continue;
                }
            },
            other => panic!("{name}: computes {other}"),
        };
        match decoded {
            Some(decoded) => within(&decoded, Some(&input["value"]), &name.to_string()),
            None => uncompared.push(message),
        }
    }
    assert_eq!(
        unchecked,
        ["autobahn.Epoch"],
        "messages Axion does not decode"
    );
    uncompared.sort_unstable();
    uncompared.dedup();
    assert_eq!(
        uncompared,
        [
            "autobahn.ConsensusMsg",
            "autobahn.Payload",
            "p2p.giga.AppVote",
            "p2p.giga.StreamAppQCsReq",
            "p2p.giga.StreamFullCommitQCsReq",
        ],
        "messages whose fields are not compared"
    );
}

/// Asserts that every field of `decoded` has the value `want` gives it, where
/// a field `want` leaves out must be absent.
fn within(decoded: &Value, want: Option<&Value>, path: &str) {
    match (decoded, want) {
        (Value::Object(d), Some(Value::Object(w))) => {
            for (k, v) in d {
                within(v, w.get(k), &format!("{path}.{k}"));
            }
        }
        (Value::Array(d), Some(Value::Array(w))) => {
            assert_eq!(d.len(), w.len(), "{path}");
            for (i, (d, w)) in d.iter().zip(w).enumerate() {
                within(d, Some(w), &format!("{path}[{i}]"));
            }
        }
        (Value::Null, None) => {}
        (d, w) => assert_eq!(Some(d), w, "{path}"),
    }
}

/// The fields of `bytes` decoded as `message`, named as sei-chain names them,
/// or `None` for a message whose fields are not compared.
fn fields(message: &str, bytes: &[u8]) -> Option<Value> {
    fn de<M: Message + Default>(bytes: &[u8]) -> M {
        M::decode(bytes).unwrap()
    }
    Some(match message {
        "autobahn.LaneBlockHeader" => header(&de(bytes)),
        "autobahn.LaneVote" => lane_vote(&de(bytes)),
        "autobahn.View" => view(&de(bytes)),
        "autobahn.RoadBlockHeader" => road(&de(bytes)),
        "autobahn.TimeoutVote" => timeout_vote(&de(bytes)),
        "autobahn.AppProposal" => app(&de(bytes)),
        "autobahn.LaneQC" => {
            let q: ab::LaneQc = de(bytes);
            json!({"vote_v3": each(&q.vote, lane_vote)})
        }
        "autobahn.FullCommitQC" => full_commit_qc(&de(bytes)),
        "autobahn.AppQC" => app_qc(&de(bytes)),
        "autobahn.StateSyncProof" => {
            let p: ab::StateSyncProof = de(bytes);
            json!({
                "app_qc": each(&p.app_qc, app_qc),
                "app_hash_data": p.app_hash_data.as_deref().map(hex::encode),
                "commit_qc_v2": each(&p.commit_qc_v2, commit_qc),
            })
        }
        "autobahn.LaneBlockPos" => pos(&de(bytes)),
        "p2p.giga.LaneVote" => {
            let v: giga::LaneVote = de(bytes);
            json!({"lane_vote_v4": each(&v.lane_vote, |s| json!({"msg": each(&s.msg, lane_vote)}))})
        }
        "p2p.giga.LaneProposal" => {
            let p: giga::LaneProposal = de(bytes);
            json!({"lane_proposal_v3": each(&p.lane_proposal, |s| json!({"msg": each(&s.msg, block)}))})
        }
        "p2p.giga.StreamLaneProposalsReq" => {
            let r: giga::StreamLaneProposalsReq = de(bytes);
            json!({"first_height": r.first_block_number, "lane_id": each(&r.lane_id, lane_id)})
        }
        "p2p.giga.GetBlockReq" => json!({"pos": each(&de::<ab::GetBlockReq>(bytes).pos, pos)}),
        "p2p.giga.GetBlockResp" => {
            json!({"block_v2": each(&de::<ab::GetBlockResp>(bytes).block, block)})
        }
        _ => return None,
    })
}

/// [`fields`] of the message that the `Msg` field `field` holds.
fn signed_fields(field: &str, inner: &[u8]) -> Value {
    let message = match field {
        "lane_proposal_v2" => return block(&ab::Block::decode(inner).unwrap()),
        "lane_vote_v3" => "autobahn.LaneVote",
        "proposal" | "prepare_vote_v2" | "commit_vote_v2" => {
            let header = ab::Proposal::decode(inner).unwrap().header;
            return json!({"header": each(&header, road)});
        }
        "timeout_vote" => "autobahn.TimeoutVote",
        "app_vote" => "autobahn.AppProposal",
        _ => panic!("no kind of signed message for {field}"),
    };
    fields(message, inner).unwrap()
}

fn each<T>(v: &Option<T>, f: impl Fn(&T) -> Value) -> Value {
    v.as_ref().map_or(Value::Null, f)
}

fn hex_of(v: &Option<Vec<u8>>) -> Value {
    each(v, |b| hex::encode(b).into())
}

fn lane_id(l: &ab::LaneId) -> Value {
    json!({
        "validator": each(&l.validator, |k| json!({"ed25519": hex_of(&k.ed25519)})),
        "joined": l.joined,
    })
}

fn header(h: &ab::BlockHeader) -> Value {
    json!({
        "lane_id": each(&h.lane_id, lane_id),
        "height": h.block_number,
        "parent_hash": hex_of(&h.parent_hash),
        "payload_hash": hex_of(&h.payload_hash),
        "chain_id": h.chain_id,
    })
}

fn block(b: &ab::Block) -> Value {
    json!({"header": each(&b.header, header)})
}

fn lane_vote(v: &ab::LaneVote) -> Value {
    json!({"epoch_index": v.epoch_index, "header": each(&v.header, header)})
}

fn view(v: &ab::View) -> Value {
    json!({"height": v.index, "number": v.number, "epoch_index": v.epoch_index})
}

fn timeout_vote(t: &ab::TimeoutVote) -> Value {
    json!({"view": each(&t.view, view), "chain_id": t.chain_id})
}

fn road(r: &ab::RoadBlockHeader) -> Value {
    json!({"epoch_index": r.epoch_index, "height": r.index, "chain_id": r.chain_id})
}

fn app(p: &ab::AppProposal) -> Value {
    json!({"height": p.road_index, "app_hash": hex_of(&p.app_hash), "epoch_index": p.epoch_index, "chain_id": p.chain_id})
}

fn app_qc(q: &ab::AppQc) -> Value {
    json!({"vote": each(&q.vote, app)})
}

fn commit_qc(c: &ab::CommitQc) -> Value {
    json!({"vote_v2": each(&c.vote, |v| json!({"header": each(&v.header, road)}))})
}

fn full_commit_qc(q: &ab::FullCommitQc) -> Value {
    json!({
        "qc": each(&q.qc, commit_qc),
        "headers_v2": q.headers.iter().map(header).collect::<Vec<_>>(),
    })
}

fn pos(p: &ab::LaneBlockPos) -> Value {
    json!({"height": p.index, "offset": p.offset})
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
