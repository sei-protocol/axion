use alloy_primitives::U256;
use prost::Message;
use serde_json::Value;
use seth_conformance::{evm_only_input, fixed_hex, hex_value};
use seth_crypto::{evm_address, public_keys};
use seth_engine::{Engine, Evm2Sequential, NoNatives, Sequential};
use seth_executor::{execute_block_over, FlatState};
use seth_giga::apphash::AppHashData;
use seth_giga::base_fee::Rules;
use seth_giga::cursor::{cursor_value, legacy_hash};
use seth_giga::epochs::{staking_weights, EpochError, EpochParams, Registry};
use seth_gov::params::Evm;
use seth_p2p::autobahn::{self as ab, msg_hash, Consensus, MsgKind};
use seth_p2p::giga;
use seth_state_layout::flat::{self, Entries, Write};
use std::convert::Infallible;
use std::{
    collections::{BTreeSet, HashMap},
    env, fs,
    path::{Path, PathBuf},
    time::Duration,
};

fn decimal(value: &Value) -> Result<U256, String> {
    value
        .as_str()
        .ok_or("decimal missing")?
        .parse()
        .map_err(|e| format!("{e:?}"))
}

/// Reads an integer written as a JSON number, or as a decimal string when it
/// needs more than 53 bits.
fn u64_of(value: &Value) -> Result<u64, String> {
    match value.as_str() {
        Some(decimal) => decimal.parse().map_err(|e| format!("{e:?}")),
        None => value.as_u64().ok_or_else(|| "integer missing".to_owned()),
    }
}

fn check_app_hash(case: &Value) -> Result<(), String> {
    let input = &case["input"];
    let got = AppHashData {
        chain_id: u64_of(&input["chain_id"])?,
        height: u64_of(&input["height"])?,
        block_hash: fixed_hex(&input["block_hash"], "block_hash")?,
        state_hash: fixed_hex(&input["state_hash"], "state_hash")?,
        bud_hash: fixed_hex(&input["bud_hash"], "bud_hash")?,
        receipt_hash: fixed_hex(&input["receipt_hash"], "receipt_hash")?,
        previous: fixed_hex(&input["previous"], "previous")?,
    }
    .hash();
    if got != fixed_hex::<32>(&case["output"], "output")? {
        return Err(format!("app hash {}", hex::encode(got)));
    }
    Ok(())
}

fn check_execution_hash(case: &Value) -> Result<(), String> {
    let input = &case["input"];
    let block_hash = fixed_hex(&input["block_hash"], "block_hash")?;
    let height = u64_of(&input["height"])?;
    let got = if case["computes"] == "cursor" {
        let base_fees = input["base_fees"]
            .as_array()
            .ok_or("base_fees missing")?
            .iter()
            .map(decimal)
            .collect::<Result<Vec<_>, _>>()?;
        let hash = fixed_hex(&input["execution_hash"], "execution_hash")?;
        let gas_limit = u64_of(&input["gas_limit"])?;
        cursor_value(height, &hash, &block_hash, gas_limit, &base_fees)
    } else {
        let mut writes = Vec::new();
        for w in input["writes"].as_array().ok_or("writes missing")? {
            let address = fixed_hex(&w["address"], "address")?;
            let key = match w["kind"].as_str() {
                Some("balance") => seth_state_layout::balance_key(&address).to_vec(),
                Some("nonce") => seth_state_layout::nonce_key(&address).to_vec(),
                Some("code") => seth_state_layout::code_key(&address).to_vec(),
                Some("storage") => {
                    seth_state_layout::storage_key(&address, &fixed_hex(&w["slot"], "slot")?)
                        .to_vec()
                }
                other => return Err(format!("unknown write kind {other:?}")),
            };
            let value = match &w["value"] {
                Value::Null => None,
                value => Some(hex_value(value)?),
            };
            writes.push(Write { key, value });
        }
        legacy_hash(
            &fixed_hex(&input["previous"], "previous")?,
            height,
            &block_hash,
            &U256::from_be_bytes(fixed_hex::<32>(&input["base_fee"], "base_fee")?),
            u64_of(&input["gas_used"])?,
            &writes,
        )
        .to_vec()
    };
    let want = hex_value(&case["output"])?;
    (got == want)
        .then_some(())
        .ok_or_else(|| format!("got {}", hex::encode(got)))
}

fn check_base_fee(case: &Value) -> Result<(), String> {
    let input = &case["input"];
    let rules = Rules::of(&Evm {
        max_increase: decimal(&input["max_increase"])?,
        max_decrease: decimal(&input["max_decrease"])?,
        min_fee_per_gas: decimal(&input["min_base_fee"])? * U256::from(10u64).pow(U256::from(18)),
        base_fee_lag: input["lag"].as_u64().unwrap_or(1) as u32,
    });
    let (used, limit) = (u64_of(&input["gas_used"])?, u64_of(&input["gas_limit"])?);
    let got = if case["computes"] == "base_fee_schedule" {
        let scheduled = input["base_fees"]
            .as_array()
            .ok_or("base_fees missing")?
            .iter()
            .map(decimal)
            .collect::<Result<Vec<_>, _>>()?;
        Value::from(
            rules
                .schedule(&scheduled, used, limit)
                .iter()
                .map(U256::to_string)
                .collect::<Vec<_>>(),
        )
    } else {
        Value::from(
            rules
                .next(decimal(&input["base_fee"])?, used, limit)
                .to_string(),
        )
    };
    (got == case["output"])
        .then_some(())
        .ok_or_else(|| format!("got {got}"))
}

fn check_evm_only(case: &Value) -> Result<(), String> {
    check_evm_only_with(&Sequential, case)?;
    check_evm_only_with(&Evm2Sequential, case).map_err(|e| format!("evm2: {e}"))
}

fn check_evm_only_with(engine: &dyn Engine, case: &Value) -> Result<(), String> {
    let output = &case["output"];
    let (mut state, block, chain) = evm_only_input(&case["input"])?;
    let result = execute_block_over(engine, &NoNatives, &mut state, &|_| None, &block, &chain);
    let valid = output["valid"].as_bool().ok_or("valid missing")?;
    if result.is_ok() != valid {
        return Err(format!(
            "validity mismatch: got {}, want {valid}",
            result.is_ok()
        ));
    }
    if !valid {
        return Ok(());
    }
    let result = result.map_err(|e| format!("execution failed: {e:?}"))?;
    let expected_gas = output["gas_used"].as_u64().ok_or("gas_used missing")?;
    if result.gas_used != expected_gas {
        return Err(format!(
            "gas used mismatch: {} != {expected_gas}",
            result.gas_used
        ));
    }
    let receipts = output["receipts"].as_array().ok_or("receipts missing")?;
    if receipts.iter().filter(|r| !r.is_null()).count() != result.receipts.len() {
        return Err("receipt count mismatch".to_owned());
    }
    let expected_receipts = receipts.iter().enumerate().filter(|(_, r)| !r.is_null());
    for (rank, ((actual, &position), (index, expected))) in result
        .receipts
        .iter()
        .zip(&result.txs)
        .zip(expected_receipts)
        .enumerate()
    {
        if position != index
            || actual.tx_index != rank as u64
            || expected["transaction_index"].as_u64() != Some(actual.tx_index)
        {
            return Err(format!("receipt index mismatch at {index}"));
        }
        let expected_type = expected["type"].as_u64().ok_or("receipt type missing")?;
        if actual.tx_type as u64 != expected_type
            || actual.status != (expected["status"].as_u64().ok_or("status missing")? == 1)
            || actual.gas_used != expected["gas_used"].as_u64().ok_or("receipt gas missing")?
            || actual.cumulative_gas_used
                != expected["cumulative_gas_used"]
                    .as_u64()
                    .ok_or("cumulative gas missing")?
            || actual.effective_gas_price.to_string()
                != expected["effective_gas_price"]
                    .as_str()
                    .ok_or("effective gas price missing")?
        {
            return Err("receipt scalar mismatch".to_owned());
        }
        let bloom = expected["bloom"].as_str().ok_or("bloom missing")?;
        if hex::encode(actual.bloom) != bloom.trim_start_matches("0x") {
            return Err("receipt bloom mismatch".to_owned());
        }
        let contract = expected["contract_address"].as_str();
        if actual
            .contract_address
            .map(|v| format!("0x{}", hex::encode(v)))
            != contract.map(str::to_owned)
        {
            return Err("contract address mismatch".to_owned());
        }
        let logs = expected["logs"].as_array().ok_or("logs missing")?;
        if logs.len() != actual.logs.len() {
            return Err("log length mismatch".to_owned());
        }
        for (actual_log, expected_log) in actual.logs.iter().zip(logs) {
            if format!("0x{}", hex::encode(actual_log.address))
                != expected_log["address"]
                    .as_str()
                    .ok_or("log address missing")?
                || format!("0x{}", hex::encode(&actual_log.data))
                    != expected_log["data"].as_str().ok_or("log data missing")?
            {
                return Err("log mismatch".to_owned());
            }
            let topics = expected_log["topics"].as_array().ok_or("topics missing")?;
            if topics.len() != actual_log.topics.len()
                || actual_log
                    .topics
                    .iter()
                    .zip(topics)
                    .any(|(a, e)| format!("0x{}", hex::encode(a)) != e.as_str().unwrap_or_default())
            {
                return Err("log topics mismatch".to_owned());
            }
        }
    }
    let expected_accounts = output["post_state"]
        .as_array()
        .ok_or("post_state missing")?;
    let expected_addresses = expected_accounts
        .iter()
        .map(|account| fixed_hex(&account["address"], "post-state address"))
        .collect::<Result<BTreeSet<_>, _>>()?;
    let actual_addresses = state
        .entries()
        .keys()
        .filter_map(|key| {
            if key.len() >= 25
                && key.starts_with(b"evm/")
                && matches!(key[4], 0x03 | 0x07 | 0x08 | 0x0a)
            {
                key[5..25].try_into().ok()
            } else {
                None
            }
        })
        .collect::<BTreeSet<[u8; 20]>>();
    if actual_addresses != expected_addresses {
        return Err(format!(
            "post-state account set mismatch: actual={actual_addresses:?} expected={expected_addresses:?}"
        ));
    }
    for account in expected_accounts {
        let address = fixed_hex(&account["address"], "post-state address")?;
        let expected_balance = account["balance"]
            .as_str()
            .ok_or("post-state balance missing")?
            .parse::<u128>()
            .map_err(|e| e.to_string())?;
        if state.balance(&address).map_err(|e| e.to_string())?
            != alloy_primitives::U256::from(expected_balance)
            || state.nonce(&address).map_err(|e| e.to_string())?
                != account["nonce"].as_u64().ok_or("post-state nonce")?
            || state.code(&address).map_err(|e| e.to_string())? != hex_value(&account["code"])?
        {
            return Err(format!(
                "post-state account mismatch at {}: balance={} nonce={} code=0x{}",
                account["address"],
                state.balance(&address).map_err(|e| e.to_string())?,
                state.nonce(&address).map_err(|e| e.to_string())?,
                hex::encode(state.code(&address).map_err(|e| e.to_string())?)
            ));
        }
        for slot in account["storage"].as_array().into_iter().flatten() {
            let slot_key = fixed_hex(&slot["slot"], "post-state slot")?;
            if state
                .storage(&address, &slot_key)
                .map_err(|e| e.to_string())?
                != fixed_hex(&slot["value"], "post-state value")?
            {
                return Err("post-state storage mismatch".to_owned());
            }
        }
    }
    if state.checksum() != result.evm_lattice
        || FlatState::from_entries(state.entries()).checksum() != result.evm_lattice
    {
        return Err("incremental lattice mismatch".to_owned());
    }
    Ok(())
}

fn specs_dir() -> PathBuf {
    env::var_os("SPECS_DIR").map_or_else(
        || {
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../..")
                .join("specs")
        },
        PathBuf::from,
    )
}

fn check_chapter_01(stem: &str, input: &Value, output: &Value) -> Result<(), String> {
    if stem != "01-address-derivation" {
        return Err("unknown chapter 01 file".to_owned());
    }
    let private: [u8; 32] = hex_value(&input["private_key"])?
        .try_into()
        .map_err(|_| "private key length")?;
    let (compressed, uncompressed) = public_keys(&private);
    if compressed.as_slice() != hex_value(&input["public_key_compressed"])?
        || uncompressed.as_slice() != hex_value(&input["public_key_uncompressed"])?
    {
        return Err("public key mismatch".to_owned());
    }
    let actual = hex::encode(evm_address(&uncompressed));
    let expected = output.as_str().ok_or("output")?;
    if actual != expected {
        return Err(format!("{actual} != {expected}"));
    }
    Ok(())
}

/// The lattice accumulator after the `add`/`remove` operations of a
/// 02-lthash case (chapter 02 §2.5.1).
fn check_lthash(case: &Value) -> Result<(), String> {
    let mut accumulator = seth_lthash::LtHash::new();
    for op in case["input"]["operations"]
        .as_array()
        .ok_or("operations is not an array")?
    {
        let key = hex_value(&op["key"])?;
        let value = op["value"].as_str().map_or_else(
            || Ok(Vec::new()),
            |text| hex::decode(text).map_err(|e| e.to_string()),
        )?;
        match op["op"].as_str() {
            Some("add") => {
                if let Some(entry) = seth_lthash::entry_hash(&key, &value) {
                    accumulator.add(&entry);
                }
            }
            Some("remove") => {
                if let Some(entry) = seth_lthash::entry_hash(&key, &value) {
                    accumulator.sub(&entry);
                }
            }
            other => return Err(format!("unknown op {other:?}")),
        }
    }
    let expected = case["accumulator"].as_str().ok_or("accumulator missing")?;
    if hex::encode(accumulator.to_bytes()) != expected {
        return Err("accumulator mismatch".to_owned());
    }
    let output = case["output"].as_str().ok_or("output missing")?;
    if hex::encode(accumulator.checksum()) != output {
        return Err("checksum mismatch".to_owned());
    }
    Ok(())
}

/// One 02-lthash-evm-state case (chapter 02 §2.5.2): applies the block's
/// logical writes on top of the `previous` case's entries, then checks the
/// physical entries, the serialized accumulator, and the checksum.
fn check_lthash_evm_state(
    case: &Value,
    states: &mut HashMap<String, Entries>,
) -> Result<(), String> {
    let input = &case["input"];
    let mut entries = match input.get("previous") {
        Some(previous) => states
            .get(previous.as_str().ok_or("previous is not a string")?)
            .cloned()
            .ok_or("previous case not seen")?,
        None => Entries::new(),
    };
    let height = input["height"].as_u64().ok_or("height missing")?;
    let writes = input["writes"]
        .as_array()
        .ok_or("writes is not an array")?
        .iter()
        .map(|write| {
            Ok(Write {
                key: hex_value(&write["key"])?,
                value: if write["delete"].as_bool().unwrap_or(false) {
                    None
                } else {
                    Some(
                        write["value"]
                            .as_str()
                            .map_or_else(|| Ok(Vec::new()), hex::decode)
                            .map_err(|e: hex::FromHexError| e.to_string())?,
                    )
                },
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    flat::apply_block(&mut entries, "evm", height, &writes)?;
    let mut actual = entries
        .iter()
        .map(|(key, (database, value))| {
            (
                flat::database_name(*database).to_owned(),
                hex::encode(key),
                hex::encode(value),
            )
        })
        .collect::<Vec<_>>();
    let mut expected = input["physical_entries"]
        .as_array()
        .ok_or("physical_entries is not an array")?
        .iter()
        .map(|entry| {
            Ok((
                entry["database"]
                    .as_str()
                    .ok_or("database missing")?
                    .to_owned(),
                entry["key"].as_str().ok_or("key missing")?.to_owned(),
                entry["value"].as_str().ok_or("value missing")?.to_owned(),
            ))
        })
        .collect::<Result<Vec<_>, String>>()?;
    actual.sort();
    expected.sort();
    if actual != expected {
        return Err(format!(
            "physical entries differ:\n    actual   {actual:?}\n    expected {expected:?}"
        ));
    }
    let mut accumulator = seth_lthash::LtHash::new();
    for (key, (_, value)) in &entries {
        if let Some(entry) = seth_lthash::entry_hash(key, value) {
            accumulator.add(&entry);
        }
    }
    let expected = case["accumulator"].as_str().ok_or("accumulator missing")?;
    if hex::encode(accumulator.to_bytes()) != expected {
        return Err("accumulator mismatch".to_owned());
    }
    let output = case["output"].as_str().ok_or("output missing")?;
    if hex::encode(accumulator.checksum()) != output {
        return Err("checksum mismatch".to_owned());
    }
    states.insert(
        case["name"].as_str().unwrap_or_default().to_owned(),
        entries,
    );
    Ok(())
}

/// A vector integer: a JSON number, or a decimal string above 53 bits.
fn json_u64(value: &Value) -> Result<u64, String> {
    match value {
        Value::String(text) => text
            .parse()
            .map_err(|e: std::num::ParseIntError| e.to_string()),
        _ => value.as_u64().ok_or_else(|| "integer missing".to_owned()),
    }
}

fn check_genesis_autobahn(case: &Value) -> Result<(), String> {
    use seth_giga::autobahn_params::AutobahnParams;
    let genesis = case["input"]["genesis"].as_str().ok_or("genesis")?;
    let output = &case["output"];
    let got = AutobahnParams::parse(genesis.as_bytes()).ok();
    let want = match output["valid"].as_bool() {
        Some(false) => None,
        _ => Some(AutobahnParams {
            view_timeout: Duration::from_nanos(json_u64(&output["view_timeout"])?),
            min_road_block_interval: Duration::from_nanos(json_u64(
                &output["min_road_block_interval"],
            )?),
            epoch_length: json_u64(&output["epoch_length"])?,
            lane_block_interval: Duration::from_nanos(json_u64(&output["lane_block_interval"])?),
            lane_votes_to_owner: output
                .get("lane_vote_routing")
                .is_some_and(|r| r == "owner"),
        }),
    };
    (got == want).then_some(()).ok_or(format!("got {got:?}"))
}

/// Executes the case's roads in order, each on the registry the roads before
/// it left, and compares the row the last road writes.
fn check_block_epoch(case: &Value) -> Result<(), String> {
    let input = &case["input"];
    let params = EpochParams {
        first_road: json_u64(&input["first_road"])?,
        length: json_u64(&input["epoch_length"])?,
        weights: vec![([0; 32], 1)],
    };
    let road = input["roads"]
        .as_array()
        .and_then(|roads| roads.last())
        .ok_or("roads missing")?;
    let road = json_u64(road)?;
    let got = serde_json::json!({
        "epoch": params.epoch_of(road),
        "closing_epoch": params.closing_epoch(road),
    });
    if got != case["output"] {
        return Err(format!("got {got}, want {}", case["output"]));
    }
    Ok(())
}

fn check_epoch_registry(case: &Value) -> Result<(), String> {
    let input = &case["input"];
    let weights = |keys: &Value, weights: &Value| -> Result<Vec<([u8; 32], u64)>, String> {
        let keys = keys.as_array().ok_or("validators missing")?;
        let weights = weights.as_array().ok_or("weights missing")?;
        keys.iter()
            .zip(weights)
            .map(|(key, weight)| Ok((fixed_hex(key, "validator")?, json_u64(weight)?)))
            .collect()
    };
    let params = EpochParams {
        first_road: json_u64(&input["first_road"])?,
        length: json_u64(&input["epoch_length"])?,
        weights: weights(&input["validators"], &input["weights"])?,
    };
    let storage = input["staking_storage"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let mut registry: Option<Registry> = None;
    let mut row = Ok(Vec::new());
    for road in input["roads"].as_array().ok_or("roads missing")? {
        let road = json_u64(road)?;
        let applies = |c: &&Value| json_u64(&c["road"]).is_ok_and(|r| r <= road);
        let slots = storage
            .iter()
            .filter(applies)
            .max_by_key(|c| json_u64(&c["road"]).ok())
            .map(|c| c["slots"].clone())
            .unwrap_or_default();
        let read = |slot: U256| -> Result<U256, EpochError> {
            let key = format!("{:064x}", slot);
            Ok(match slots.get(&key).and_then(Value::as_str) {
                Some(word) => {
                    U256::from_str_radix(word, 16).map_err(|e| EpochError::from(e.to_string()))?
                }
                None => U256::ZERO,
            })
        };
        let written = params
            .after(registry.clone(), road, || staking_weights(read))
            .map_err(|e| e.to_string());
        row = written
            .clone()
            .map(|w| w.map(|r| r.encode()).unwrap_or_default());
        match written {
            Ok(Some(next)) if !params.may_write(road) => {
                return Err(format!("road {road} writes {next:?} but may not write"))
            }
            Ok(written) => registry = written.or(registry),
            Err(_) => break,
        }
    }
    match (case["computes"].as_str(), row) {
        (Some("error"), Err(_)) => Ok(()),
        (Some("row"), Ok(row)) => {
            if !row.is_empty() && Registry::decode(&row).map(|r| r.encode()).as_ref() != Ok(&row) {
                return Err("row does not decode to itself".into());
            }
            let row = hex::encode(row);
            (row == case["output"].as_str().unwrap_or_default())
                .then_some(())
                .ok_or(format!("row {row}"))
        }
        (computes, row) => Err(format!("{computes:?} case gave {row:?}")),
    }
}

type Built<T> = Result<T, String>;

fn opt<T>(v: &Value, key: &str, build: impl Fn(&Value) -> Built<T>) -> Built<Option<T>> {
    v.get(key).map(build).transpose()
}

fn many<T>(v: &Value, key: &str, build: impl Fn(&Value) -> Built<T>) -> Built<Vec<T>> {
    let Some(items) = v.get(key) else {
        return Ok(Vec::new());
    };
    let items = items.as_array().ok_or(format!("{key} is not a list"))?;
    items.iter().map(build).collect()
}

fn int<T: TryFrom<i64>>(v: &Value) -> Built<T> {
    let n = v.as_i64().ok_or("integer missing")?;
    T::try_from(n).map_err(|_| format!("{n} out of range"))
}

fn timestamp(v: &Value) -> Built<ab::Timestamp> {
    Ok(ab::Timestamp {
        seconds: opt(v, "seconds", int)?,
        nanos: opt(v, "nanos", int)?,
    })
}

fn key(v: &Value) -> Built<ab::PublicKey> {
    Ok(ab::PublicKey {
        ed25519: opt(v, "ed25519", hex_value)?,
    })
}

fn lane_id(v: &Value) -> Built<ab::LaneId> {
    Ok(ab::LaneId {
        validator: opt(v, "validator", key)?,
        joined: opt(v, "joined", json_u64)?,
    })
}

fn signature(v: &Value) -> Built<ab::Signature> {
    Ok(ab::Signature {
        key: opt(v, "key", key)?,
        sig: opt(v, "sig", hex_value)?,
    })
}

fn lane_header(v: &Value) -> Built<ab::BlockHeader> {
    Ok(ab::BlockHeader {
        lane_id: opt(v, "lane_id", lane_id)?,
        block_number: opt(v, "height", json_u64)?,
        parent_hash: opt(v, "parent_hash", hex_value)?,
        payload_hash: opt(v, "payload_hash", hex_value)?,
    })
}

fn payload(v: &Value) -> Built<ab::Payload> {
    Ok(ab::Payload {
        created_at: opt(v, "created_at", timestamp)?,
        txs: many(v, "txs", hex_value)?,
        total_gas_wanted: opt(v, "total_gas_wanted", json_u64)?,
        total_gas_estimated: opt(v, "total_gas_estimated", json_u64)?,
    })
}

fn lane_block(v: &Value) -> Built<ab::Block> {
    Ok(ab::Block {
        header: opt(v, "header", lane_header)?,
        payload: opt(v, "payload", payload)?,
    })
}

fn lane_vote(v: &Value) -> Built<ab::LaneVote> {
    Ok(ab::LaneVote {
        epoch_index: opt(v, "epoch_index", json_u64)?,
        header: opt(v, "header", lane_header)?,
    })
}

fn lane_qc(v: &Value) -> Built<ab::LaneQc> {
    Ok(ab::LaneQc {
        sigs: many(v, "sigs", signature)?,
        vote: opt(v, "vote_v3", lane_vote)?,
    })
}

fn lane_range(v: &Value) -> Built<ab::LaneRange> {
    Ok(ab::LaneRange {
        first: opt(v, "first", json_u64)?,
        next: opt(v, "next", json_u64)?,
        last_hash: opt(v, "last_hash", hex_value)?,
        lane_id: opt(v, "lane_id", lane_id)?,
    })
}

fn road_header(v: &Value) -> Built<ab::RoadBlockHeader> {
    Ok(ab::RoadBlockHeader {
        timestamp: opt(v, "timestamp", timestamp)?,
        lane_ranges: many(v, "lane_ranges", lane_range)?,
        epoch_index: opt(v, "epoch_index", json_u64)?,
        index: opt(v, "height", json_u64)?,
        parent_hash: opt(v, "parent_hash", hex_value)?,
    })
}

fn view(v: &Value) -> Built<ab::View> {
    Ok(ab::View {
        number: opt(v, "number", json_u64)?,
        epoch_index: opt(v, "epoch_index", json_u64)?,
        index: opt(v, "height", json_u64)?,
    })
}

macro_rules! road_votes {
    ($($build:ident: $ty:ident;)*) => {$(
        fn $build(v: &Value) -> Built<ab::$ty> {
            Ok(ab::$ty {
                header: opt(v, "header", road_header)?,
                view_number: opt(v, "view_number", json_u64)?,
            })
        }
    )*};
}

road_votes! {
    proposal: Proposal;
    prepare_vote: PrepareVote;
    commit_vote: CommitVote;
}

fn timeout_vote(v: &Value) -> Built<ab::TimeoutVote> {
    Ok(ab::TimeoutVote {
        view: opt(v, "view", view)?,
        latest_prepare_qc_view_number: opt(v, "latest_prepare_qc_view_number", json_u64)?,
    })
}

fn app_proposal(v: &Value) -> Built<ab::AppProposal> {
    Ok(ab::AppProposal {
        app_hash: opt(v, "app_hash", hex_value)?,
        epoch_index: opt(v, "epoch_index", json_u64)?,
        road_index: opt(v, "height", json_u64)?,
    })
}

macro_rules! signed {
    ($($build:ident: $ty:ident($msg:ident);)*) => {$(
        fn $build(v: &Value) -> Built<ab::$ty> {
            Ok(ab::$ty {
                msg: opt(v, "msg", $msg)?,
                sig: opt(v, "sig", signature)?,
            })
        }
    )*};
}

signed! {
    signed_block: SignedBlock(lane_block);
    signed_lane_vote: SignedLaneVote(lane_vote);
    signed_proposal: SignedProposal(proposal);
    signed_prepare_vote: SignedPrepareVote(prepare_vote);
    signed_commit_vote: SignedCommitVote(commit_vote);
    signed_timeout_vote: SignedTimeoutVote(timeout_vote);
    signed_app_vote: SignedAppVote(app_proposal);
}

fn prepare_qc(v: &Value) -> Built<ab::PrepareQc> {
    Ok(ab::PrepareQc {
        sigs: many(v, "sigs", signature)?,
        vote: opt(v, "vote_v2", prepare_vote)?,
    })
}

fn commit_qc(v: &Value) -> Built<ab::CommitQc> {
    Ok(ab::CommitQc {
        sigs: many(v, "sigs", signature)?,
        vote: opt(v, "vote_v2", commit_vote)?,
    })
}

fn full_commit_qc(v: &Value) -> Built<ab::FullCommitQc> {
    Ok(ab::FullCommitQc {
        qc: opt(v, "qc", commit_qc)?,
        headers: many(v, "headers_v2", lane_header)?,
    })
}

fn app_qc(v: &Value) -> Built<ab::AppQc> {
    Ok(ab::AppQc {
        vote: opt(v, "vote", app_proposal)?,
        sigs: many(v, "sigs", signature)?,
    })
}

fn timeout_qc(v: &Value) -> Built<ab::TimeoutQc> {
    Ok(ab::TimeoutQc {
        latest_prepare_qc: opt(v, "latest_prepare_qc", prepare_qc)?,
        votes: many(v, "votes_v2", signed_timeout_vote)?,
    })
}

fn full_timeout_vote(v: &Value) -> Built<ab::FullTimeoutVote> {
    Ok(ab::FullTimeoutVote {
        latest_prepare_qc: opt(v, "latest_prepare_qc", prepare_qc)?,
        vote: opt(v, "vote_v2", signed_timeout_vote)?,
    })
}

fn full_proposal(v: &Value) -> Built<ab::FullProposal> {
    Ok(ab::FullProposal {
        lane_qcs: many(v, "lane_qcs", lane_qc)?,
        app_qc: opt(v, "app_qc", app_qc)?,
        timeout_qc: opt(v, "timeout_qc", timeout_qc)?,
        proposal: opt(v, "proposal_v2", signed_proposal)?,
        tip_votes: Vec::new(),
        tip_headers: Vec::new(),
    })
}

fn consensus_msg(v: &Value) -> Built<ab::ConsensusMsg> {
    let fields = v.as_object().ok_or("ConsensusMsg is not an object")?;
    let [(field, m)] = fields.iter().collect::<Vec<_>>()[..] else {
        return Err(format!("ConsensusMsg with {} fields", fields.len()));
    };
    let t = match field.as_str() {
        "proposal" => Consensus::Proposal(full_proposal(m)?),
        "timeout_vote" => Consensus::TimeoutVote(full_timeout_vote(m)?),
        "timeout_qc" => Consensus::TimeoutQc(timeout_qc(m)?),
        "prepare_vote_v3" => Consensus::PrepareVote(signed_prepare_vote(m)?),
        "commit_vote_v3" => Consensus::CommitVote(signed_commit_vote(m)?),
        _ => return Err(format!("ConsensusMsg field {field}")),
    };
    Ok(ab::ConsensusMsg { t: Some(t) })
}

fn state_sync_proof(v: &Value) -> Built<ab::StateSyncProof> {
    Ok(ab::StateSyncProof {
        commit_qc: opt(v, "commit_qc", full_commit_qc)?,
        app_qc: opt(v, "app_qc", app_qc)?,
        lane_blocks: many(v, "blocks", lane_block)?,
    })
}

fn lane_block_pos(v: &Value) -> Built<ab::LaneBlockPos> {
    Ok(ab::LaneBlockPos {
        offset: opt(v, "offset", json_u64)?,
        index: opt(v, "height", json_u64)?,
    })
}

fn stream_qcs_req(v: &Value) -> Built<ab::StreamQcsReq> {
    Ok(ab::StreamQcsReq {
        next_block: opt(v, "next_block", json_u64)?.unwrap_or_default(),
    })
}

/// Seth's canonical bytes and hash of the message `name` built from `v`,
/// one of the messages of 2.1, which are the only ones hashed.
fn hashed(name: &str, v: &Value) -> Built<(Vec<u8>, ab::Hash)> {
    fn of(m: impl Message) -> (Vec<u8>, ab::Hash) {
        (m.encode_to_vec(), ab::hash(&m))
    }
    Ok(match name {
        "autobahn.Payload" => of(payload(v)?),
        "autobahn.LaneBlockHeader" => of(lane_header(v)?),
        "autobahn.LaneVote" => of(lane_vote(v)?),
        "autobahn.View" => of(view(v)?),
        "autobahn.RoadBlockHeader" => of(road_header(v)?),
        "autobahn.TimeoutVote" => of(timeout_vote(v)?),
        "autobahn.AppProposal" => of(app_proposal(v)?),
        _ => return Err(format!("no Seth message {name}")),
    })
}

/// Seth's encoding of the message `name` built from `v`.
fn encode(name: &str, v: &Value) -> Built<Vec<u8>> {
    Ok(match name {
        "autobahn.LaneQC" => lane_qc(v)?.encode_to_vec(),
        "autobahn.FullCommitQC" => full_commit_qc(v)?.encode_to_vec(),
        "autobahn.AppQC" => app_qc(v)?.encode_to_vec(),
        "autobahn.StateSyncProof" => state_sync_proof(v)?.encode_to_vec(),
        "autobahn.LaneBlockPos" => lane_block_pos(v)?.encode_to_vec(),
        "autobahn.ConsensusMsg" => consensus_msg(v)?.encode_to_vec(),
        "p2p.giga.LaneVote" => giga::LaneVote {
            lane_vote: opt(v, "lane_vote_v4", signed_lane_vote)?,
            lane_qc: opt(v, "lane_qc", lane_qc)?,
            tip_vote: None,
        }
        .encode_to_vec(),
        "p2p.giga.LaneProposal" => giga::LaneProposal {
            lane_proposal: opt(v, "lane_proposal_v3", signed_block)?,
        }
        .encode_to_vec(),
        "p2p.giga.AppVote" => giga::AppVote {
            app_vote: opt(v, "app_vote_v2", signed_app_vote)?,
        }
        .encode_to_vec(),
        "p2p.giga.StreamLaneProposalsReq" => giga::StreamLaneProposalsReq {
            lane_id: opt(v, "lane_id", lane_id)?,
            first_block_number: opt(v, "first_height", json_u64)?.unwrap_or_default(),
        }
        .encode_to_vec(),
        "p2p.giga.GetBlockReq" => ab::GetBlockReq {
            pos: opt(v, "pos", lane_block_pos)?,
        }
        .encode_to_vec(),
        "p2p.giga.GetBlockResp" => ab::GetBlockResp {
            block: opt(v, "block_v2", lane_block)?,
        }
        .encode_to_vec(),
        "p2p.giga.StreamFullCommitQCsReq" | "p2p.giga.StreamAppQCsReq" => {
            stream_qcs_req(v)?.encode_to_vec()
        }
        _ => hashed(name, v)?.0,
    })
}

/// Seth's signing digest of the message at `field` of `Msg`.
fn signing_digest(field: &str, v: &Value) -> Built<ab::Hash> {
    Ok(match field {
        "proposal" => msg_hash(MsgKind::Proposal, &proposal(v)?),
        "timeout_vote" => msg_hash(MsgKind::TimeoutVote, &timeout_vote(v)?),
        "app_vote" => msg_hash(MsgKind::AppVote, &app_proposal(v)?),
        "prepare_vote_v2" => msg_hash(MsgKind::PrepareVote, &prepare_vote(v)?),
        "commit_vote_v2" => msg_hash(MsgKind::CommitVote, &commit_vote(v)?),
        "lane_proposal_v2" => msg_hash(MsgKind::LaneProposal, &lane_block(v)?),
        "lane_vote_v3" => msg_hash(MsgKind::LaneVote, &lane_vote(v)?),
        _ => return Err(format!("no Msg field {field}")),
    })
}

/// Builds the case's message from Seth's own types and compares what Seth
/// encodes, hashes or signs.
fn check_message(case: &Value) -> Result<(), String> {
    let input = &case["input"];
    let name = input["message"].as_str().ok_or("message missing")?;
    let value = &input["value"];
    let got = match case["computes"].as_str() {
        Some("encoding") => encode(name, value)?,
        Some("hash") => {
            let (canonical, hash) = hashed(name, value)?;
            if canonical != hex_value(&case["canonical"])? {
                return Err(format!("canonical bytes {}", hex::encode(canonical)));
            }
            hash.to_vec()
        }
        Some("signing_digest") => {
            let field = input["field"].as_str().ok_or("field missing")?;
            signing_digest(field, value)?.to_vec()
        }
        computes => return Err(format!("computes {computes:?}")),
    };
    (got == hex_value(&case["output"])?)
        .then_some(())
        .ok_or_else(|| format!("output {}", hex::encode(got)))
}

fn check_timestamp(case: &Value) -> Result<(), String> {
    let input = &case["input"];
    let seconds = &input["seconds"];
    let seconds = seconds
        .as_i64()
        .or_else(|| seconds.as_str()?.parse().ok())
        .ok_or("seconds missing")?;
    let t = Some(ab::Timestamp {
        seconds: Some(seconds),
        nanos: Some(int(&input["nanos"])?),
    });
    let road = ab::RoadBlockHeader {
        timestamp: t.clone(),
        epoch_index: Some(0),
        index: Some(1),
        ..Default::default()
    };
    let payload = ab::Payload {
        created_at: t,
        total_gas_wanted: Some(0),
        total_gas_estimated: Some(0),
        ..Default::default()
    };
    let header = ab::BlockHeader {
        lane_id: Some(ab::LaneId {
            validator: Some(ab::PublicKey {
                ed25519: Some(vec![0; 32]),
            }),
            joined: Some(0),
        }),
        block_number: Some(0),
        parent_hash: Some(vec![0; 32]),
        payload_hash: Some(ab::hash(&payload).to_vec()),
    };
    let want = seth_p2p::verify::block_header_hash(&header).map_err(|e| e.to_string())?;
    let block = ab::Block {
        header: Some(header),
        payload: Some(payload),
    };
    let valid = case["output"]["valid"].as_bool().ok_or("valid missing")?;
    let road = seth_p2p::verify::road_header(&road).is_ok();
    let lane = seth_p2p::verify::verify_block(&block, &want).is_ok();
    (road == valid && lane == valid)
        .then_some(())
        .ok_or_else(|| format!("road header {road}, lane block {lane}"))
}

fn check_road_parent(case: &Value) -> Result<(), String> {
    let input = &case["input"];
    let members = input["lanes"]
        .as_array()
        .ok_or("lanes missing")?
        .iter()
        .map(|lane| {
            let key = hex_value(&lane["validator"]["ed25519"])?;
            Ok(seth_p2p::verify::Member {
                key: key.try_into().map_err(|_| "key is not 32 bytes")?,
                joined: json_u64(&lane["joined"])?,
                weight: 1,
            })
        })
        .collect::<Built<Vec<_>>>()?;
    let ep = seth_p2p::verify::Epoch {
        index: json_u64(&input["epoch_index"])?,
        first_road: json_u64(&input["first_road"])?,
        next_road: u64::MAX,
        committee: seth_p2p::verify::Committee::new(members).map_err(|e| e.to_string())?,
    };
    let parent = match &input["parent"] {
        Value::Null => None,
        parent => Some(road_header(parent)?),
    };
    let header = road_header(&input["header"])?;
    let valid = case["output"]["valid"].as_bool().ok_or("valid missing")?;
    let checked = seth_p2p::verify::road_header(&header)
        .and_then(|h| seth_p2p::verify::check_parent(&h, &ep, parent.as_ref()));
    match checked {
        Ok(()) if valid => Ok(()),
        Err(_) if !valid => Ok(()),
        got => Err(format!("got {got:?}")),
    }
}

fn check_genesis_history(case: &Value) -> Result<(), String> {
    let alloc = case["input"]["alloc"].as_object().ok_or("alloc missing")?;
    let alloc = alloc
        .iter()
        .map(|(address, balance)| {
            let balance = balance.as_str().ok_or("balance missing")?;
            let wei =
                U256::from_str_radix(balance, 10).map_err(|_| format!("balance {balance}"))?;
            Ok((address.clone(), Value::String(format!("{wei:#x}"))))
        })
        .collect::<Built<serde_json::Map<_, _>>>()?;
    let file = if alloc.is_empty() {
        serde_json::json!({})
    } else {
        serde_json::json!({ "evm_alloc": alloc })
    };
    let parsed = seth_giga::autobahn::Alloc::from_autobahn(file.to_string().as_bytes(), 1);
    let output = &case["output"];
    let valid = output["valid"].as_bool().ok_or("valid missing")?;
    let balances = match parsed {
        Ok(alloc) if valid => alloc.map_or_else(Vec::new, |a| {
            let balance = |(address, account): (_, seth_giga::autobahn::Account)| {
                (address, account.balance.unwrap_or_default())
            };
            a.accounts.into_iter().map(balance).collect()
        }),
        Err(_) if !valid => return Ok(()),
        got => return Err(format!("got {got:?}")),
    };
    let history = seth_engine::HISTORY_STORAGE_ADDRESS;
    let mut want = vec![(
        history,
        U256::ZERO,
        1,
        seth_engine::HISTORY_STORAGE_CODE.to_vec(),
    )];
    want.extend(balances.into_iter().map(|(a, b)| (a, b, 0, Vec::new())));
    want.sort_unstable_by_key(|(a, ..)| *a);
    let got = output["accounts"]
        .as_array()
        .ok_or("accounts missing")?
        .iter()
        .map(|a| {
            let address = a["address"].as_str().ok_or("address missing")?;
            let balance = a["balance"].as_str().ok_or("balance missing")?;
            Ok((
                address.parse().map_err(|_| format!("address {address}"))?,
                U256::from_str_radix(balance, 10).map_err(|_| format!("balance {balance}"))?,
                json_u64(&a["nonce"])?,
                hex_value(&a["code"])?,
            ))
        })
        .collect::<Built<Vec<_>>>()?;
    (got == want)
        .then_some(())
        .ok_or_else(|| format!("accounts {want:?}"))
}

/// Checks a node configuration against `vectors/03-node-config.json`, in the
/// vector's form: zero values for fields no member set.
fn check_node_config(case: &Value) -> Result<(), String> {
    let text = case["input"]["text"].as_str().ok_or("text missing")?;
    let output = &case["output"];
    let doc = match seth_giga::autobahn_json::read(text.as_bytes()) {
        Ok(doc) if output["valid"] == true => doc,
        Err(_) if output["valid"] == false => return Ok(()),
        got => return Err(format!("got {got:?}")),
    };
    let v: Value = serde_json::from_str(&doc.text).map_err(|e| e.to_string())?;
    let text_or = |v: &Value, zero: &str| v.as_str().unwrap_or(zero).to_owned();
    let address =
        |v: &Value| text_or(v, "0x0000000000000000000000000000000000000000").to_lowercase();
    let amount = |v: &Value| -> Value {
        let hex = v.as_str().map_or("0", |s| &s[2..]);
        U256::from_str_radix(hex, 16).map_or(Value::Null, |n| n.to_string().into())
    };
    let ns = |v: &Value| {
        v.as_str()
            .map_or(0, |s| seth_giga::autobahn_params::duration(s).unwrap())
    };
    let int = |v: &Value| match v {
        Value::Null => Value::Null,
        // serde_json reads `-0` as a float.
        Value::Number(n) if n.as_f64() == Some(0.0) => "0".into(),
        _ => v.to_string().into(),
    };
    let validators: Vec<Value> = v["validators"].as_array().into_iter().flatten().map(|e| {
        serde_json::json!({
            "validator_key": text_or(&e["validator_key"], &format!("validator:ed25519:public:{}", "0".repeat(64))),
            "node_key": text_or(&e["node_key"], &format!("node:ed25519:public:{}", "0".repeat(64))),
            "address": text_or(&e["address"], ":0"),
            "evm_voter": e.get("evm_voter").map(address),
            "evm_stake": e.get("evm_stake").map(|s| serde_json::json!({
                "operator": address(&s["operator"]),
                "self_delegation": amount(&s["self_delegation"]),
                "min_self_delegation": amount(&s["min_self_delegation"]),
            })),
        })
    }).collect();
    let governance = v.get("evm_governance").map(|g| {
        let p = &g["params"];
        let mut params = serde_json::json!({
            "voting_period": ns(&p["voting_period"]),
            "expedited_voting_period": ns(&p["expedited_voting_period"]),
            "max_deposit_period": ns(&p["max_deposit_period"]),
            "min_deposit": int(&p["min_deposit"]),
            "min_expedited_deposit": int(&p["min_expedited_deposit"]),
        });
        for field in ["quorum", "threshold", "veto_threshold", "expedited_quorum", "expedited_threshold"] {
            params[field] = p[field].as_u64().unwrap_or(0).into();
        }
        serde_json::json!({
            "params": params,
            "starting_proposal_id": g["starting_proposal_id"].as_u64().unwrap_or(0),
            "applied_upgrades": g.get("applied_upgrades").cloned().unwrap_or_else(|| serde_json::json!([])),
        })
    });
    let staking = v.get("evm_staking").map(|s| serde_json::json!({
        "params": s.get("params").map(|p| serde_json::json!({
            "unbonding_time": ns(&p["unbonding_time"]),
            "max_validators": p["max_validators"].as_u64().unwrap_or(0),
            "max_entries": p["max_entries"].as_u64().unwrap_or(0),
            "max_voting_power_ratio": amount(&p["max_voting_power_ratio"]),
            "max_voting_power_enforcement_threshold": p.get("max_voting_power_enforcement_threshold").map(amount),
        })),
    }));
    let alloc = doc.alloc.map(|accounts| {
        accounts
            .into_iter()
            .map(|(a, account)| {
                let storage: serde_json::Map<_, _> = account
                    .storage
                    .iter()
                    .map(|(slot, word)| {
                        (
                            format!("{slot:#066x}"),
                            Value::from(format!("{word:#066x}")),
                        )
                    })
                    .collect();
                (
                    format!("{a:#x}"),
                    serde_json::json!({
                        "balance": account.balance.map(|b| b.to_string()),
                        "nonce": account.nonce,
                        "code": format!("0x{}", hex::encode(&account.code)),
                        "storage": storage,
                    }),
                )
            })
            .collect::<serde_json::Map<_, _>>()
    });
    let got = serde_json::json!({
        "valid": true,
        "evm_chain_id": v["evm_chain_id"].as_u64().unwrap_or(0),
        "evm_alloc": alloc,
        "validators": validators,
        "evm_governance": governance,
        "evm_staking": staking,
    });
    if &got != output {
        return Err(format!("got {got}"));
    }
    Ok(())
}

fn check_genesis_alloc(case: &Value) -> Result<(), String> {
    let input = &case["input"];
    let text = input["evm_alloc"].as_str().ok_or("evm_alloc missing")?;
    let height = json_u64(&input["initial_height"])?;
    let parsed = seth_giga::autobahn::Alloc::from_autobahn(
        format!(r#"{{"evm_alloc":{text}}}"#).as_bytes(),
        height,
    );
    let output = &case["output"];
    let alloc = match (parsed, output["valid"].as_bool().ok_or("valid missing")?) {
        (Ok(None), true) if output["absent"] == true => return Ok(()),
        (Ok(Some(alloc)), true) if output["absent"] != true => alloc,
        (Err(_), false) => return Ok(()),
        (got, _) => return Err(format!("got {got:?}")),
    };
    let digest = format!("0x{}", hex::encode(alloc.digest()));
    if output["digest"] != digest.as_str() {
        return Err(format!("digest {digest}"));
    }
    let history = seth_giga::autobahn::Account {
        nonce: 1,
        code: seth_engine::HISTORY_STORAGE_CODE.to_vec().into(),
        ..Default::default()
    };
    let mut want = alloc.accounts;
    want.push((seth_engine::HISTORY_STORAGE_ADDRESS, history));
    want.sort_unstable_by_key(|(a, _)| *a);
    let want: Vec<Value> = want
        .into_iter()
        .map(|(address, a)| {
            let mut account = serde_json::json!({
                "address": format!("{address:#x}"),
                "balance": a.balance.unwrap_or_default().to_string(),
                "nonce": a.nonce,
                "code": hex::encode(&a.code),
            });
            let storage: serde_json::Map<_, _> = a
                .storage
                .iter()
                .filter(|(_, word)| !word.is_zero())
                .map(|(slot, word)| {
                    (
                        format!("{slot:#066x}"),
                        Value::from(format!("{word:#066x}")),
                    )
                })
                .collect();
            if !storage.is_empty() {
                account["storage"] = Value::Object(storage);
            }
            account
        })
        .collect();
    let mut got = output["accounts"]
        .as_array()
        .ok_or("accounts missing")?
        .clone();
    for a in &mut got {
        let address = a["address"]
            .as_str()
            .ok_or("address missing")?
            .to_lowercase();
        a["address"] = Value::from(address);
    }
    (got == want)
        .then_some(())
        .ok_or_else(|| format!("accounts {want:?}"))
}

fn check_prevrandao(case: &Value) -> Result<(), String> {
    let input = &case["input"];
    let field = |name: &str| input[name].as_u64().ok_or(format!("{name} missing"));
    let nanos = u32::try_from(field("nanos")?).map_err(|e| e.to_string())?;
    let actual = hex::encode(seth_giga::block::prevrandao(field("seconds")?, nanos));
    let expected = case["output"].as_str().ok_or("output")?;
    if actual != expected {
        return Err(format!("{actual} != {expected}"));
    }
    Ok(())
}

fn check_block_time(case: &Value) -> Result<(), String> {
    let input = &case["input"];
    let field = |name: &str| input[name].as_u64().ok_or(format!("{name} missing"));
    let (seconds, nanos) = (field("seconds")?, field("nanos")?);
    let nanos = u32::try_from(nanos).map_err(|e| e.to_string())?;
    let actual = hex::encode(seth_giga::block::unix_nanos(seconds, nanos).to_be_bytes());
    let output = &case["output"];
    if actual != output["time"].as_str().ok_or("time missing")? {
        return Err(format!("time {actual}"));
    }
    if output["timestamp"].as_u64() != Some(seconds) {
        return Err(format!("timestamp {seconds}"));
    }
    Ok(())
}

fn check_ordering(case: &Value) -> Result<(), String> {
    let input = &case["input"];
    let mut txs = Vec::new();
    for tx in input["txs"].as_array().ok_or("txs missing")? {
        txs.push(seth_ordering::TxMeta {
            hash: fixed_hex(&tx["hash"], "hash")?,
            sender: fixed_hex(&tx["sender"], "sender")?,
            nonce: json_u64(&tx["nonce"])?,
            tip: match &tx["tip"] {
                Value::Null => None,
                tip => Some(
                    tip.as_str()
                        .ok_or("tip missing")?
                        .parse::<U256>()
                        .map_err(|e| e.to_string())?,
                ),
            },
        });
    }
    let mut nonces = HashMap::new();
    for entry in input["next_nonces"]
        .as_array()
        .ok_or("next_nonces missing")?
    {
        let sender: [u8; 20] = fixed_hex(&entry["sender"], "sender")?;
        nonces.insert(sender, json_u64(&entry["nonce"])?);
    }
    let got = seth_ordering::order(&txs, |i| {
        Ok::<_, Infallible>(nonces.get(&txs[i].sender).copied().unwrap_or(0))
    });
    let got: Vec<[u8; 32]> = got.unwrap().txs.into_iter().map(|i| txs[i].hash).collect();
    let want = case["output"]["order"]
        .as_array()
        .ok_or("order missing")?
        .iter()
        .map(|hash| fixed_hex(hash, "order"))
        .collect::<Result<Vec<[u8; 32]>, _>>()?;
    if got == want {
        Ok(())
    } else {
        Err(format!("order {got:?}, want {want:?}"))
    }
}

#[test]
fn vectors() {
    let vectors = specs_dir().join("vectors");
    let mut cases = 0usize;
    let mut skipped = Vec::new();
    let mut failures = Vec::new();
    let mut evm_states: HashMap<String, Entries> = HashMap::new();
    let mut files = fs::read_dir(&vectors)
        .expect("read vectors directory")
        .map(|entry| entry.expect("read directory entry").path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
        .collect::<Vec<_>>();
    files.sort();
    for path in files {
        let stem = path.file_stem().unwrap().to_string_lossy().to_string();
        let doc: Value =
            serde_json::from_slice(&fs::read(&path).expect("read vector")).expect("parse vector");
        let prefix = stem.get(..2).unwrap_or_default();
        for case in doc["cases"].as_array().expect("cases array") {
            let name = case["name"].as_str().unwrap_or("unnamed");
            // Seth writes an Epoch only inside the epoch registry row, which
            // `02-epoch-registry` checks.
            if stem == "02-messages" && case["input"]["message"] == "autobahn.Epoch" {
                skipped.push(format!("{stem}/{name}"));
                continue;
            }
            cases += 1;
            let result = match prefix {
                "01" => check_chapter_01(&stem, &case["input"], &case["output"]),
                "02" if stem == "02-lthash" => check_lthash(case),
                "02" if stem == "02-lthash-evm-state" => {
                    check_lthash_evm_state(case, &mut evm_states)
                }
                "02" if stem == "02-app-hash" => check_app_hash(case),
                "02" if stem == "02-epoch-registry" => check_epoch_registry(case),
                "02" if stem == "02-execution-hash" => check_execution_hash(case),
                "02" if stem == "02-genesis-autobahn" => check_genesis_autobahn(case),
                "02" if stem == "02-messages" => check_message(case),
                "02" if stem == "02-road-parent" => check_road_parent(case),
                "02" if stem == "02-timestamp" => check_timestamp(case),
                "03" if stem == "03-evm-only-execution" => check_evm_only(case),
                "03" if stem == "03-ordering" => check_ordering(case),
                "03" if stem == "03-prevrandao" => check_prevrandao(case),
                "03" if stem == "03-base-fee" => check_base_fee(case),
                "03" if stem == "03-block-epoch" => check_block_epoch(case),
                "03" if stem == "03-block-time" => check_block_time(case),
                "03" if stem == "03-genesis-alloc" => check_genesis_alloc(case),
                "03" if stem == "03-genesis-history" => check_genesis_history(case),
                "03" if stem == "03-node-config" => check_node_config(case),
                _ => Err(format!("unsupported chapter {prefix}")),
            };
            if let Err(error) = result {
                failures.push(format!("{stem}/{name}: {error}"));
            }
        }
    }
    println!(
        "{cases} cases, {} failures, {} skipped: {}",
        failures.len(),
        skipped.len(),
        skipped.join(", ")
    );
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
