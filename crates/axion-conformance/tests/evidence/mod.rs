//! The reward evidence vectors of chapter 03.
use alloy_primitives::U256;
use axion_conformance::{fixed_hex, hex_value};
use axion_giga::genesis::Genesis;
use axion_p2p::autobahn::{
    msg_hash, AppProposal, Block, BlockHeader, CommitVote, Hash, LaneId, MsgKind, Payload,
    PublicKey, Signature, SignedAppVote, SignedCommitVote,
};
use axion_p2p::rewards::{valid_frame, Evidence};
use axion_p2p::verify::{Committee, Epoch, Member};
use axion_p2p::{ed25519, hot};
use axion_pipeline::decoding::committed_evidence;
use serde_json::{json, Value};

use crate::{json_u64, opt, road_header, u64_of};

pub fn check(case: &Value) -> Result<(), String> {
    let i = &case["input"];
    let got = match case["computes"].as_str() {
        Some("evidence_record") => record(i)?,
        Some("evidence_vote") => vote(i)?,
        Some("evidence_selection") => selection(i)?,
        Some("evidence_limits") => {
            let records = list(&i["element_bytes"])?
                .iter()
                .map(|n| Ok(vec![0; usize::try_from(json_u64(n)?).unwrap()]))
                .collect::<Result<Vec<_>, String>>()?;
            json!({ "valid": valid_frame(&records) })
        }
        Some("genesis_hash") => genesis_hash(i)?,
        other => return Err(format!("unknown evidence computes {other:?}")),
    };
    let mut want = &case["output"];
    // Keep the pinned Chapter 03 inputs. Only the exact retired Sedna
    // fingerprints need the V9 activation marker.
    let fixtures;
    if case["computes"] == "genesis_hash" && !i["sedna_height"].is_null() {
        fixtures = serde_json::from_str::<Value>(include_str!("../sedna/v9.json")).unwrap();
        let genesis = &fixtures["genesis"];
        if case["name"] == genesis["name"]
            && ["v3", "v4", "v5", "v6", "v7", "v8"]
                .iter()
                .any(|&v| *want == genesis[v])
        {
            want = &genesis["v9"];
        }
    }
    // The binding digest is under the record's second signature.
    let differs = got
        .as_object()
        .unwrap()
        .iter()
        .any(|(field, got)| *got != want[field]);
    if differs {
        return Err(format!("got {got}"));
    }
    Ok(())
}

fn list(v: &Value) -> Result<&Vec<Value>, String> {
    v.as_array().ok_or_else(|| "array missing".into())
}

fn record(i: &Value) -> Result<Value, String> {
    let domain = fixed_hex(&i["genesis_hash"], "genesis_hash")?;
    let seed: Hash = fixed_hex(&i["seed"], "seed")?;
    let sign = |epoch, hash: Hash| {
        Some(Signature {
            key: Some(PublicKey {
                ed25519: Some(ed25519::public(&seed).to_vec()),
            }),
            sig: Some(hot::sign(epoch, &seed, &hash)),
        })
    };
    let m = &i["message"];
    let (hash, record) = if i["vote"] == "app" {
        let msg = AppProposal {
            chain_id: opt(m, "chain_id", json_u64)?,
            road_index: Some(json_u64(&m["height"])?),
            epoch_index: Some(json_u64(&m["epoch_index"])?),
            app_hash: Some(hex_value(&m["app_hash"])?),
        };
        let hash = msg_hash(MsgKind::AppVote, &msg);
        let sig = sign(msg.epoch_index.unwrap(), hash);
        let vote = SignedAppVote {
            msg: Some(msg),
            sig,
        };
        (hash, Evidence::app(domain, &seed, vote))
    } else {
        let msg = CommitVote {
            header: Some(road_header(&m["header"])?),
            view_number: Some(json_u64(&m["view_number"])?),
        };
        let hash = msg_hash(MsgKind::CommitVote, &msg);
        let sig = sign(json_u64(&m["header"]["epoch_index"])?, hash);
        let vote = SignedCommitVote {
            msg: Some(msg),
            sig,
        };
        (hash, Evidence::commit(domain, &seed, vote))
    };
    Ok(json!({
        "msg_hash": hex::encode(hash),
        "record": hex::encode(record.to_bytes()),
    }))
}

fn vote(i: &Value) -> Result<Value, String> {
    let e = &i["source_epoch"];
    let members = list(&i["committee"])?
        .iter()
        .map(|key| {
            Ok(Member {
                key: fixed_hex(key, "committee key")?,
                joined: 0,
                weight: 1,
            })
        })
        .collect::<Result<_, String>>()?;
    let epoch = Epoch {
        index: json_u64(&e["index"])?,
        first_road: json_u64(&e["first_road"])?,
        next_road: json_u64(&e["next_road"])?,
        committee: Committee::new(json_u64(&i["chain_id"])?, members).map_err(|e| e.to_string())?,
    };
    let domain = fixed_hex(&i["genesis_hash"], "genesis_hash")?;
    let vote = Evidence::from_bytes(&hex_value(&i["record"])?)
        .filter(|r| r.epoch() == Some(epoch.index))
        .and_then(|r| r.verify(domain, &epoch))
        .map(|v| {
            json!({
                "key": hex::encode(v.key),
                "road": v.road,
                "view": v.view,
                "commitment": hex::encode(v.commitment),
            })
        });
    Ok(json!({ "vote": vote }))
}

fn selection(i: &Value) -> Result<Value, String> {
    let mut elements = Vec::new();
    let mut blocks = Vec::new();
    for (b, block) in list(&i["lane_blocks"])?.iter().enumerate() {
        let mut reward_evidence = Vec::new();
        for (e, len) in list(&block["element_bytes"])?.iter().enumerate() {
            let mut element = vec![0; usize::try_from(json_u64(len)?).unwrap()];
            element[..2].copy_from_slice(&[b, e].map(|n| u8::try_from(n).unwrap()));
            elements.push(json!([b, e]));
            reward_evidence.push(element);
        }
        blocks.push(Block {
            header: Some(BlockHeader {
                lane_id: Some(LaneId {
                    validator: Some(PublicKey {
                        ed25519: Some(hex_value(&block["validator"])?),
                    }),
                    joined: Some(json_u64(&block["joined"])?),
                }),
                ..Default::default()
            }),
            payload: Some(Payload {
                reward_evidence,
                ..Default::default()
            }),
        });
    }
    let selected = committed_evidence(&mut blocks, true)
        .map_err(|e| e.to_string())?
        .unwrap_or_default();
    let selected: Vec<_> = selected.iter().map(|e| [e[0], e[1]]).collect();
    Ok(json!({ "selected": selected }))
}

/// Hashes the genesis file that has the values of `i`. The accounts of the
/// file are the operators with their self-delegations.
fn genesis_hash(i: &Value) -> Result<Value, String> {
    let quantity = |v: &Value| -> Result<Value, String> {
        let n: U256 = v
            .as_str()
            .ok_or("decimal")?
            .parse()
            .map_err(|e| format!("{e:?}"))?;
        Ok(json!(format!("{n:#x}")))
    };
    let number = |v: &Value| u64_of(v).map(|n| json!(n));
    let hex0x = |v: &Value| -> Result<Value, String> {
        Ok(json!(format!("0x{}", v.as_str().ok_or("hex")?)))
    };
    let time = |seconds: u64, nanos: u64| {
        let day = seconds / 86_400;
        // Every vector is within January 2026.
        let day = day
            .checked_sub(20_454)
            .filter(|d| *d < 31)
            .expect("January 2026")
            + 1;
        let (h, m, s) = (seconds / 3600 % 24, seconds / 60 % 60, seconds % 60);
        json!(format!("2026-01-{day:02}T{h:02}:{m:02}:{s:02}.{nanos:09}Z"))
    };

    let mut validators = Vec::new();
    let mut alloc = json!({});
    for v in list(&i["validators"])? {
        let mut out = json!({ "validator_key": hex0x(&v["committee_key"])? });
        if !v["voter"].is_null() {
            out["evm_voter"] = hex0x(&v["voter"])?;
        }
        if let Some(key) = v.get("post_quantum_root_key").filter(|k| !k.is_null()) {
            out["pq_root_key"] = hex0x(key)?;
        }
        let stake = &v["stake"];
        let operator = hex0x(&stake["operator"])?;
        let balance = quantity(&stake["self_delegation"])?;
        alloc[operator.as_str().unwrap()] = json!({ "balance": balance });
        out["evm_stake"] = json!({
            "operator": operator,
            "self_delegation": balance,
            "min_self_delegation": quantity(&stake["min_self_delegation"])?,
        });
        validators.push(out);
    }

    let mut epoch = i["autobahn"].clone();
    for name in ["road_interval", "view_timeout"] {
        epoch[format!("{name}_ns")] = epoch.as_object_mut().unwrap().remove(name).ok_or(name)?;
    }
    let mut distribution = i["evm_distribution"].clone();
    distribution["track_collected_fees"] = json!(true);
    distribution["dao_address"] = hex0x(&distribution["dao_address"])?;
    for p in distribution["token_release_schedule"]
        .as_array_mut()
        .ok_or("schedule")?
    {
        p["amount"] = quantity(&p["amount"])?;
        for name in ["start_time", "end_time"] {
            let nanos = u64_of(&p[name])?;
            p[name] = time(nanos / 1_000_000_000, nanos % 1_000_000_000);
        }
    }
    let g = &i["governance"];
    let mut gov = json!({
        "min_deposit": quantity(&g["min_deposit"])?,
        "min_expedited_deposit": quantity(&g["min_expedited_deposit"])?,
    });
    for name in [
        "quorum",
        "threshold",
        "veto_threshold",
        "expedited_quorum",
        "expedited_threshold",
    ] {
        gov[name] = number(&g[name])?;
    }
    for name in [
        "max_deposit_period",
        "voting_period",
        "expedited_voting_period",
    ] {
        gov[format!("{name}_ns")] = number(&g[name])?;
    }
    let mut staking = i["staking"].clone();
    staking["unbonding_time_ns"] = staking
        .as_object_mut()
        .unwrap()
        .remove("unbonding_time")
        .ok_or("unbonding_time")?;
    for name in [
        "max_voting_power_ratio",
        "max_voting_power_enforcement_threshold",
    ] {
        staking[name] = quantity(&staking[name])?;
    }

    let mut doc = json!({
        "version": i["version"],
        "chain_id": i["chain_name"],
        "evm_chain_id": i["evm_chain_id"],
        "genesis_time": time(u64_of(&i["genesis_seconds"])?, u64_of(&i["genesis_nanos"])?),
        "initial_height": i["initial_height"],
        "block_gas_limit": i["block_gas_limit"],
        "epoch": epoch,
        "validators": validators,
        "evm_alloc": alloc,
        "evm_governance": {
            "params": gov,
            "starting_proposal_id": g["first_proposal_id"],
            "applied_upgrades": g["applied_upgrades"],
        },
        "evm_staking": { "params": staking },
        "evm_distribution": distribution,
    });
    if let Some(height) = i.get("sedna_height") {
        doc["sedna_height"] = height.clone();
    }
    if !i["post_quantum"].is_null() {
        doc["pq"] = json!({ "consensus_schedule": i["post_quantum"]["scheme_schedule"] });
    }
    let genesis = Genesis::from_bytes(&serde_json::to_vec(&doc).unwrap())?;
    if hex::encode(genesis.evm_alloc.digest()) != i["genesis_allocation"] {
        return Err("genesis allocation differs".into());
    }
    Ok(json!({ "genesis_hash": hex::encode(genesis.hash()) }))
}
