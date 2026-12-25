//! The zero-downtime upgrade vectors of chapter 06.
use std::collections::HashMap;

use axion_conformance::{fixed_hex, hex_value};
use axion_giga::epochs::{Epoch, Member};
use axion_gov::gov::content::Content;
use axion_gov::gov::types::{CancelProtocolUpgradeContent, ProtocolUpgradeContent};
use axion_gov::upgrade::{evaluate_readiness_pure, validator_signal_slot, PendingProtocolUpgrade};
use serde_json::{json, Value};

use crate::{consensus_params, decimals, json_u64, opt};

pub fn check(case: &Value) -> Result<(), String> {
    let i = &case["input"];
    let number = |name: &str| json_u64(&i[name]);
    let content = |content: Content| json!({ "encoded": hex::encode(content.encode()) });
    let expedited = || i["is_expedited"].as_bool().ok_or("is_expedited missing");
    let got = match case["computes"].as_str() {
        Some("epoch_encoding") => {
            let members = i["members"].as_array().ok_or("members missing")?;
            let epoch = Epoch {
                chain_id: opt(i, "chain_id", json_u64)?.unwrap_or_default(),
                index: number("index")?,
                first_road: number("first_road")?,
                next_road: number("next_road")?,
                params: consensus_params(&i["params"])?,
                members: members
                    .iter()
                    .map(|m| {
                        Ok(Member {
                            key: fixed_hex(&m["key"], "key")?,
                            joined: json_u64(&m["joined"])?,
                            weight: json_u64(&m["weight"])?,
                        })
                    })
                    .collect::<Result<_, String>>()?,
                protocol_version: number("protocol_version")?,
            };
            // The row lists its epochs as field 1.
            let mut row = Vec::new();
            prost::encoding::bytes::encode(1, &epoch.encode(), &mut row);
            json!({ "row": hex::encode(row) })
        }
        Some("signal_slot") => {
            let key = fixed_hex(&i["validator_key"], "validator_key")?;
            json!({ "slot": format!("{:064x}", validator_signal_slot(number("plan_id")?, key)) })
        }
        Some("readiness_gate") => readiness(i)?,
        Some("protocol_upgrade_content") => {
            content(Content::ProtocolUpgrade(ProtocolUpgradeContent {
                title: hex_value(&i["title"])?.into(),
                description: hex_value(&i["description"])?.into(),
                version: number("version")?,
                earliestEpoch: number("earliest_epoch")?,
                expiryEpoch: number("expiry_epoch")?,
                minReadinessBps: number("min_readiness_bps")?,
                isExpedited: expedited()?,
            }))
        }
        Some("cancel_protocol_upgrade_content") => content(Content::CancelProtocolUpgrade(
            CancelProtocolUpgradeContent {
                title: hex_value(&i["title"])?.into(),
                description: hex_value(&i["description"])?.into(),
                planId: number("plan_id")?,
                isExpedited: expedited()?,
            },
        )),
        other => return Err(format!("unknown upgrade computes {other:?}")),
    };
    if decimals(&got) != decimals(&case["output"]) {
        return Err(format!("got {got}"));
    }
    Ok(())
}

fn weights(v: &Value) -> Result<Vec<([u8; 32], u64)>, String> {
    v.as_object()
        .ok_or("weights missing")?
        .iter()
        .map(|(key, n)| Ok((fixed_hex(&json!(key), "key")?, json_u64(n)?)))
        .collect()
}

fn readiness(i: &Value) -> Result<Value, String> {
    let p = &i["pending"];
    let pending = PendingProtocolUpgrade {
        plan_id: json_u64(&p["plan_id"])?,
        version: json_u64(&p["version"])?,
        earliest_epoch: json_u64(&p["earliest_epoch"])?,
        expiry_epoch: json_u64(&p["expiry_epoch"])?,
        min_readiness_bps: json_u64(&p["min_readiness_bps"])?,
    };
    let signals: HashMap<_, _> = match i["signals"].get(pending.plan_id.to_string()) {
        Some(plan) => weights(plan)?.into_iter().collect(),
        None => HashMap::new(),
    };
    let out = evaluate_readiness_pure(
        json_u64(&i["current_version"])?,
        json_u64(&i["target_epoch"])?,
        pending,
        &weights(&i["committee_weights"])?,
        |key| signals.get(&key).copied().unwrap_or_default(),
    );
    Ok(json!({
        "next_version": out.next_version,
        "activated": out.activated,
        "cleared": out.cleared,
        "ready_weight": out.ready_weight,
        "total_weight": out.total_weight,
    }))
}
