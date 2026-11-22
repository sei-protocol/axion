use alloy_primitives::U256;
use serde_json::Value;
use seth_conformance::{evm_only_input, fixed_hex, hex_value};
use seth_crypto::{evm_address, public_keys};
use seth_executor::{execute_block, FlatState};
use seth_giga::epochs::{EpochParams, Registry};
use seth_state_layout::flat::{self, Entries, Write};
use std::{
    collections::{BTreeSet, HashMap},
    env, fs,
    path::{Path, PathBuf},
};

fn check_evm_only(case: &Value) -> Result<(), String> {
    let output = &case["output"];
    let (mut state, block, chain) = evm_only_input(&case["input"])?;
    let result = execute_block(&mut state, &block, &chain);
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
    if receipts.len() != result.receipts.len() {
        return Err("receipt length mismatch".to_owned());
    }
    for (actual, expected) in result.receipts.iter().zip(receipts) {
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

/// Executes the case's roads in order, each on the registry the roads before
/// it left, and compares the row the last road writes.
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
    let mut params = EpochParams {
        first_road: json_u64(&input["first_road"])?,
        from: 0,
        length: json_u64(&input["epoch_length"])?,
        weights: weights(&input["validators"], &input["weights"])?,
    };
    let changes = input["weight_changes"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let mut registry: Option<Registry> = None;
    let mut row = Ok(Vec::new());
    for road in input["roads"].as_array().ok_or("roads missing")? {
        let road = json_u64(road)?;
        let applies = |c: &&Value| json_u64(&c["road"]).is_ok_and(|r| r <= road);
        if let Some(change) = changes
            .iter()
            .filter(applies)
            .max_by_key(|c| json_u64(&c["road"]).ok())
        {
            params.weights = weights(&change["validators"], &change["weights"])?;
        }
        let written = params
            .after(registry.clone(), road)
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

fn check_ordering(case: &Value) -> Result<(), String> {
    let input = &case["input"];
    let mut txs = Vec::new();
    for tx in input["txs"].as_array().ok_or("txs missing")? {
        txs.push(seth_ordering::TxMeta {
            hash: fixed_hex(&tx["hash"], "hash")?,
            sender: fixed_hex(&tx["sender"], "sender")?,
            nonce: json_u64(&tx["nonce"])?,
            tip: tx["tip"]
                .as_str()
                .ok_or("tip missing")?
                .parse::<U256>()
                .map_err(|e| e.to_string())?,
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
    let got = seth_ordering::order(&txs, |sender| nonces.get(sender).copied()).ok();
    let want = match case["output"]["valid"].as_bool() {
        Some(true) => Some(
            case["output"]["order"]
                .as_array()
                .ok_or("order missing")?
                .iter()
                .map(|hash| fixed_hex(hash, "order"))
                .collect::<Result<Vec<[u8; 32]>, _>>()?,
        ),
        _ => None,
    };
    let got = got.map(|order| order.into_iter().map(|i| txs[i].hash).collect());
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
            cases += 1;
            let name = case["name"].as_str().unwrap_or("unnamed");
            let result = match prefix {
                "01" => check_chapter_01(&stem, &case["input"], &case["output"]),
                "02" if stem == "02-lthash" => check_lthash(case),
                "02" if stem == "02-lthash-evm-state" => {
                    check_lthash_evm_state(case, &mut evm_states)
                }
                "02" if stem == "02-epoch-registry" => check_epoch_registry(case),
                "03" if stem == "03-evm-only-execution" => check_evm_only(case),
                "03" if stem == "03-ordering" => check_ordering(case),
                _ => Err(format!("unsupported chapter {prefix}")),
            };
            if let Err(error) = result {
                failures.push(format!("{stem}/{name}: {error}"));
            }
        }
    }
    println!("{cases} cases, {} failures", failures.len());
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
