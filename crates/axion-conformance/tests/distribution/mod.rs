//! The distribution vectors of chapter 03.
#[path = "../../../axion-gov/tests/common/mod.rs"]
mod common;

use std::collections::BTreeSet;

use alloy_primitives::{hex, Address, B256, U256};
use axion_engine::{BlockFees, Env, NativeCall, NativeOutcome, NativeState, Natives, SpecId};
use axion_gov::distribution::{
    self, mint, storage::DistributionStore, weighted_share, Participation, ParticipationRoad,
    Production, ReleasePeriod, VerifiedVote, ADDRESS, FEE_COLLECTOR,
};
use axion_gov::{gov, params, staking, Governance};
use common::MemState;
use serde_json::{json, Value};

use crate::decimals;

pub fn check(case: &Value) -> Result<(), String> {
    let i = &case["input"];
    let got = match case["computes"].as_str() {
        Some("distribution_scenario") => run(i),
        Some("escrow") => {
            let address = match i["name"].as_str() {
                Some("distribution") => distribution::escrow(),
                _ => distribution::pending_escrow(),
            };
            json!({ "address": hex::encode(address) })
        }
        Some("required_gas") => {
            let input =
                hex::decode(i["input"].as_str().ok_or("input")?).map_err(|e| e.to_string())?;
            json!({ "gas": distribution::required_gas(&input) })
        }
        Some("token_release") => releases(i)?,
        Some("weighted_share") => {
            let three = |k: &str| std::array::from_fn::<u64, 3, _>(|j| n(&i[k][j]));
            let amount = weighted_share(
                u(&i["pool"]),
                u(&i["stake"]),
                u(&i["total_stake"]),
                three("activity_weights").map(|w| u32::try_from(w).unwrap()),
                three("credits"),
                three("opportunities"),
            )?;
            json!({ "amount": amount.to_string() })
        }
        other => return Err(format!("unknown distribution computes {other:?}")),
    };
    if decimals(&got) != decimals(&case["output"]) {
        return Err(format!("got {got}"));
    }
    Ok(())
}

fn releases(i: &Value) -> Result<Value, String> {
    let mut state = MemState::default();
    mint::write_release_schedule(&mut state, &schedule(&i["schedule"]), n(&i["genesis_time"]))?;
    let mut store = DistributionStore::new(&mut state);
    let mut out = Vec::new();
    for time in list(&i["times"]) {
        let minted = store.mint(n(time))?;
        let state = store.mint_state();
        out.push(json!({
            "minted": minted.to_string(),
            "period_end": state.period_end,
            "last_time": state.last_mint_time,
            "remaining": state.remaining.to_string(),
        }));
    }
    Ok(json!({ "releases": out }))
}

fn schedule(v: &Value) -> Vec<ReleasePeriod> {
    list(v)
        .iter()
        .map(|p| ReleasePeriod {
            start_time: n(&p["start_time"]),
            end_time: n(&p["end_time"]),
            amount: u(&p["amount"]),
        })
        .collect()
}

fn u(v: &Value) -> U256 {
    match v {
        Value::Number(n) => U256::from(n.as_u64().unwrap()),
        Value::String(s) => s.parse().unwrap(),
        Value::Null => U256::ZERO,
        _ => panic!("{v}"),
    }
}

fn n(v: &Value) -> u64 {
    u(v).to()
}

fn addr(v: &Value) -> Address {
    v.as_str().unwrap().parse().unwrap()
}

fn b32(v: &Value) -> [u8; 32] {
    v.as_str().unwrap().parse::<B256>().unwrap().0
}

fn list(v: &Value) -> &[Value] {
    v.as_array().map_or(&[], |a| a)
}

/// Runs the road blocks of a scenario and returns its output.
fn run(i: &Value) -> Value {
    let d = distribution::Genesis {
        params: params::Distribution {
            withdraw_addr_enabled: i["withdraw_addr_enabled"].as_bool().unwrap(),
            dao_address: addr(&i["dao_address"]),
        },
        release_schedule: schedule(&i["token_release_schedule"]),
        track_collected_fees: i["track_collected_fees"].as_bool().unwrap(),
        settlement_offset: i["settlement_offset"].as_u64(),
        production_window: i["production_window"].as_u64(),
        participation: i["participation"].as_object().map(|p| Participation {
            activity_weights: std::array::from_fn(|k| {
                p["activity_weights"][k]
                    .as_u64()
                    .unwrap()
                    .try_into()
                    .unwrap()
            }),
            evidence_grace: p["evidence_grace"].as_u64().unwrap(),
        }),
    };
    let mut st = MemState::metered();
    let sei = U256::from(10).pow(U256::from(18));
    let validators = list(&i["validators"])
        .iter()
        .map(|v| {
            st.add_balance(addr(&v["operator"]), u(&v["self_delegation"]));
            staking::GenesisValidator {
                operator: addr(&v["operator"]),
                consensus_pubkey: b32(&v["consensus_pubkey"]).into(),
                self_delegation: u(&v["self_delegation"]),
                min_self_delegation: sei,
            }
        })
        .collect();
    let mut sp = staking::default_params();
    sp.unbonding_time = n(&i["unbonding_time"]);
    sp.max_validators = 100;
    sp.max_entries = 7;
    sp.max_voting_power_ratio = sei;
    sp.max_voting_power_enforcement_threshold = U256::ZERO;
    sp.create_validator_enabled = true;
    let g = gov::Genesis {
        params: params::Gov {
            max_deposit_period: 2_000_000_000,
            voting_period: 3_000_000_000,
            expedited_voting_period: 1_000_000_000,
            min_deposit: sei,
            min_expedited_deposit: sei * U256::from(2),
            quorum: sei / U256::from(3),
            threshold: sei / U256::from(2),
            veto_threshold: sei / U256::from(3),
            expedited_quorum: sei * U256::from(2) / U256::from(3),
            expedited_threshold: sei * U256::from(2) / U256::from(3),
        },
        ..Default::default()
    };
    let part = d.participation;
    let track = d.track_collected_fees;
    let producing = d.production_window.is_some();
    d.validate_epoch_length(n(&i["epoch_length"])).unwrap();
    let c = Governance::new(g, Default::default(), Default::default())
        .with_staking(staking::Genesis {
            params: sp,
            validators,
        })
        .with_distribution(d);
    let (first, len) = (n(&i["first_road"]), n(&i["epoch_length"]));
    let watch: Vec<Address> = list(&i["watch"]).iter().map(addr).collect();
    let mut out = Vec::new();
    let mut parent_app = [0u8; 32];
    for (k, r) in list(&i["roads"]).iter().enumerate() {
        let k = k as u64;
        let before = st.clone();
        let epoch = k / len;
        let env = Env {
            chain_id: 1,
            spec: SpecId::AMSTERDAM,
            number: first + k,
            timestamp: n(&r["time_nanos"]) / 1_000_000_000,
            time_nanos: n(&r["time_nanos"]),
            gas_limit: 100_000_000,
            coinbase: FEE_COLLECTOR,
            base_fee: u(&r["base_fee"]),
            prevrandao: B256::ZERO,
            epoch: Some(epoch),
            closing_epoch: (k % len == len - 1).then_some(epoch),
            parent_hash: B256::ZERO,
        };
        c.begin_block(&env, &mut st)
            .unwrap_or_else(|e| panic!("road {k} begin {e:?}"));
        if producing {
            let committee: Option<Vec<([u8; 32], u64)>> = k.is_multiple_of(len).then(|| {
                list(&r["committee"])
                    .iter()
                    .map(|m| (b32(&m["key"]), n(&m["weight"])))
                    .collect()
            });
            let producers: Vec<_> = list(&r["producers"]).iter().map(b32).collect();
            Production {
                road_in_epoch: k % len,
                committee: committee.as_ref().map(|c| c.iter().map(|m| m.0).collect()),
                producers: &producers,
            }
            .record(&mut st, &env)
            .unwrap_or_else(|e| panic!("road {k} production {e:?}"));
            if let Some(p) = part {
                ParticipationRoad {
                    height: first + k,
                    header_hash: b32(&r["header_hash"]),
                    parent_app_hash: parent_app,
                    committee,
                    votes: list(&r["votes"])
                        .iter()
                        .map(|v| VerifiedVote {
                            key: b32(&v["key"]),
                            road: n(&v["road"]),
                            epoch: (n(&v["road"]) - first) / len,
                            view: (!v["view"].is_null()).then(|| n(&v["view"])),
                            commitment: b32(&v["commitment"]),
                        })
                        .collect(),
                }
                .record(&mut st, &env, p)
                .unwrap_or_else(|e| panic!("road {k} participation {e:?}"));
                parent_app = b32(&r["app_hash"]);
            }
        }
        let mut calls = Vec::new();
        for w in list(&r["set_storage"]) {
            st.set_storage(
                addr(&w["address"]),
                U256::from_be_bytes(b32(&w["slot"])),
                U256::from_be_bytes(b32(&w["value"])),
            );
        }
        for call in list(&r["calls"]) {
            let to = addr(&call["to"]);
            let value = u(&call["value"]);
            let data = hex::decode(call["input"].as_str().unwrap()).unwrap();
            let snap = st.snapshot();
            st.logs.clear();
            if !value.is_zero() {
                st.add_balance(to, value);
            }
            let req = NativeCall {
                address: to,
                caller: addr(&call["caller"]),
                input: &data,
                value,
                read_only: call["read_only"].as_bool().unwrap_or(false),
                delegate_call: call["delegate_call"].as_bool().unwrap_or(false),
                call_code: false,
                registry_tx: false,
                env: &env,
            };
            let res = c.run(&req, &mut st);
            let logs: Vec<Value> = st.logs.iter().map(|l| json!({
                "address": hex::encode(l.address), "topics": l.data.topics().iter().map(hex::encode).collect::<Vec<_>>(), "data": hex::encode(&l.data.data)})).collect();
            let (status, output, logs) = match res {
                NativeOutcome::Return(o) => ("return", hex::encode(o), logs),
                NativeOutcome::Revert(o) => {
                    st.revert_to(snap);
                    ("revert", hex::encode(o), vec![])
                }
                NativeOutcome::Halt(_) => {
                    st.revert_to(snap);
                    ("halt", String::new(), vec![])
                }
            };
            calls.push(json!({"status": status, "output": output, "logs": logs}));
        }
        let gas = n(&r["gas_used"]);
        let tips = u(&r["tips"]);
        st.add_balance(
            FEE_COLLECTOR,
            env.base_fee * U256::from(gas) + tips + u(&r["deposit"]),
        );
        c.end_block(
            &env,
            &mut st,
            BlockFees {
                gas_used: gas,
                tips: track.then_some(tips),
            },
        )
        .unwrap_or_else(|e| panic!("road {k} end {e:?}"));
        let keys: BTreeSet<U256> = before
            .storage
            .keys()
            .chain(st.storage.keys())
            .filter(|(a, _)| *a == ADDRESS)
            .map(|(_, slot)| *slot)
            .collect();
        let val = |m: &MemState, s| m.storage.get(&(ADDRESS, s)).copied().unwrap_or_default();
        let storage: serde_json::Map<String, Value> = keys
            .iter()
            .filter(|s| val(&before, **s) != val(&st, **s))
            .map(|s| {
                (
                    hex::encode(s.to_be_bytes::<32>()),
                    json!(hex::encode(val(&st, *s).to_be_bytes::<32>())),
                )
            })
            .collect();
        let balances: serde_json::Map<String, Value> = watch
            .iter()
            .map(|a| {
                (
                    hex::encode(a),
                    json!(st.balances.get(a).copied().unwrap_or_default().to_string()),
                )
            })
            .collect();
        out.push(json!({"calls": calls, "storage": storage, "balances": balances}));
    }
    json!({ "roads": out })
}
