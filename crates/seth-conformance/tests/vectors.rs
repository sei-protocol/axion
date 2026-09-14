use alloy_primitives::keccak256;
use serde_json::Value;
use seth_crypto::{
    evm_address, merkle_root, public_keys, sei_address, sei_bech32, validator_address,
};
use seth_executor::{execute_block, ChainSpec, FlatState, SpecId};
use seth_state_layout::flat::{self, Entries, Write};
use seth_types::{BlockContext, OrderedBlock, RuleSet};
use std::{
    collections::{BTreeSet, HashMap},
    env, fs,
    path::{Path, PathBuf},
};

fn hex_value(value: &Value) -> Result<Vec<u8>, String> {
    value
        .as_str()
        .ok_or_else(|| "expected hex string".to_owned())
        .and_then(|text| {
            hex::decode(text.strip_prefix("0x").unwrap_or(text)).map_err(|e| e.to_string())
        })
}

fn fixed_hex<const N: usize>(value: &Value, name: &str) -> Result<[u8; N], String> {
    let bytes = hex_value(value)?;
    bytes
        .try_into()
        .map_err(|_| format!("{name} must be {N} bytes"))
}

fn check_evm_only(case: &Value) -> Result<(), String> {
    let input = &case["input"];
    let output = &case["output"];
    let context = &input["context"];
    let number = context["number"].as_u64().ok_or("number missing")?;
    let block_context = BlockContext {
        number,
        timestamp: context["timestamp"].as_u64().ok_or("timestamp missing")?,
        gas_limit: context["gas_limit"].as_u64().ok_or("gas_limit missing")?,
        chain_id: input["chain_id"].as_u64().ok_or("chain_id missing")?,
        coinbase: fixed_hex(&context["coinbase"], "coinbase")?,
        base_fee: fixed_hex(&context["base_fee"], "base_fee")?,
        prevrandao: fixed_hex(&context["prevrandao"], "prevrandao")?,
        parent_hash: fixed_hex(&context["parent_hash"], "parent_hash")?,
    };
    let mut writes = Vec::new();
    for account in input["pre_state"].as_array().ok_or("pre_state missing")? {
        let address = fixed_hex(&account["address"], "address")?;
        let balance = account["balance"]
            .as_str()
            .ok_or("balance missing")?
            .parse::<u128>()
            .map_err(|e| e.to_string())?
            .to_be_bytes();
        if balance != [0; 16] {
            let mut value = vec![0; 32];
            value[16..].copy_from_slice(&balance);
            writes.push(seth_state_layout::flat::Write {
                key: seth_state_layout::balance_key(&address).to_vec(),
                value: Some(value),
            });
        }
        let nonce = account["nonce"].as_u64().ok_or("nonce missing")?;
        if nonce != 0 {
            writes.push(seth_state_layout::flat::Write {
                key: seth_state_layout::nonce_key(&address).to_vec(),
                value: Some(nonce.to_be_bytes().to_vec()),
            });
        }
        let code = hex_value(&account["code"])?;
        if !code.is_empty() {
            writes.push(seth_state_layout::flat::Write {
                key: seth_state_layout::code_key(&address).to_vec(),
                value: Some(code.clone()),
            });
            writes.push(seth_state_layout::flat::Write {
                key: seth_state_layout::code_hash_key(&address).to_vec(),
                value: Some(keccak256(&code).to_vec()),
            });
        }
        for slot in account["storage"].as_array().into_iter().flatten() {
            let slot_key = fixed_hex(&slot["slot"], "slot")?;
            let value = fixed_hex(&slot["value"], "storage value")?;
            if value != [0; 32] {
                writes.push(seth_state_layout::flat::Write {
                    key: seth_state_layout::storage_key(&address, &slot_key).to_vec(),
                    value: Some(value.to_vec()),
                });
            }
        }
    }
    let mut state = FlatState::new();
    state
        .apply(number.saturating_sub(1), &writes)
        .map_err(|e| e.to_string())?;
    let txs = input["txs"]
        .as_array()
        .ok_or("txs missing")?
        .iter()
        .map(hex_value)
        .collect::<Result<Vec<_>, _>>()?;
    let block = OrderedBlock {
        context: block_context,
        txs,
        rules: RuleSet::GIGA,
    };
    let chain = ChainSpec {
        chain_id: block.context.chain_id,
        spec: match input["fork"].as_str() {
            Some("prague") => SpecId::PRAGUE,
            Some(other) => return Err(format!("unsupported fork {other}")),
            None => return Err("fork missing".to_owned()),
        },
        min_gas_price: input["min_gas_price"]
            .as_str()
            .ok_or("min_gas_price missing")?
            .parse::<u128>()
            .map_err(|e| e.to_string())?,
    };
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
        if state.balance(&address) != alloy_primitives::U256::from(expected_balance)
            || state.nonce(&address) != account["nonce"].as_u64().ok_or("post-state nonce")?
            || state.code(&address) != hex_value(&account["code"])?
        {
            return Err(format!(
                "post-state account mismatch at {}: balance={} nonce={} code=0x{}",
                account["address"],
                state.balance(&address),
                state.nonce(&address),
                hex::encode(state.code(&address))
            ));
        }
        for slot in account["storage"].as_array().into_iter().flatten() {
            let slot_key = fixed_hex(&slot["slot"], "post-state slot")?;
            if state.storage(&address, &slot_key) != fixed_hex(&slot["value"], "post-state value")?
            {
                return Err("post-state storage mismatch".to_owned());
            }
        }
    }
    if state.checksum() != result.evm_lattice
        || FlatState::from_entries(state.entries().clone()).checksum() != result.evm_lattice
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

fn check_chapter_01(
    stem: &str,
    input: &Value,
    output: &Value,
    computes: &str,
) -> Result<(), String> {
    match stem {
        "01-merkle-root" => {
            let items = input["items"]
                .as_array()
                .ok_or("items is not an array")?
                .iter()
                .map(hex_value)
                .collect::<Result<Vec<_>, _>>()?;
            let actual = hex::encode(merkle_root(&items));
            if actual != output.as_str().ok_or("output is not a string")? {
                return Err(format!("{actual} != {output}"));
            }
        }
        "01-wrapped-scalar" => {
            let actual = match input["kind"].as_str().ok_or("kind missing")? {
                "string" => seth_crypto::pb_bytes(
                    1,
                    input["value"].as_str().ok_or("value missing")?.as_bytes(),
                ),
                "bytes" => seth_crypto::pb_bytes(1, &hex_value(&input["value"])?),
                "int64" => {
                    seth_crypto::pb_varint(1, input["value"].as_i64().ok_or("int64 missing")?)
                }
                kind => return Err(format!("unknown kind {kind}")),
            };
            if hex::encode(actual) != output.as_str().ok_or("output is not a string")? {
                return Err("wrapped scalar mismatch".to_owned());
            }
        }
        "01-validator-address" => {
            let key: [u8; 32] = hex_value(&input["public_key"])?
                .try_into()
                .map_err(|_| "key length")?;
            if hex::encode(validator_address(&key)) != output.as_str().ok_or("output")? {
                return Err("validator address mismatch".to_owned());
            }
        }
        "01-address-derivation" => {
            let private: [u8; 32] = hex_value(&input["private_key"])?
                .try_into()
                .map_err(|_| "private key length")?;
            let (compressed, uncompressed) = public_keys(&private);
            if compressed.as_slice() != hex_value(&input["public_key_compressed"])?
                || uncompressed.as_slice() != hex_value(&input["public_key_uncompressed"])?
            {
                return Err("public key mismatch".to_owned());
            }
            let evm = evm_address(&uncompressed);
            let sei = sei_address(&compressed);
            let expected = output.as_str().ok_or("output")?;
            let actual = match computes {
                "evm_address" => hex::encode(evm),
                "sei_address" => hex::encode(sei),
                _ => return Err(format!("unknown or missing computes value: {computes:?}")),
            };
            if actual != expected {
                return Err(format!("{actual} != {expected}"));
            }
            if let Some(bech32) = input.get("sei_bech32").and_then(Value::as_str) {
                if sei_bech32(&sei) != bech32 {
                    return Err("sei bech32 mismatch".to_owned());
                }
            }
        }
        _ => return Err("unknown chapter 01 file".to_owned()),
    }
    Ok(())
}

/// The lattice accumulator after the `add`/`remove` operations of a
/// 02-lthash case (chapter 02 §2.7.6).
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

/// One 02-lthash-evm-state case (chapter 02 §2.7.7): applies the block's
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

#[test]
fn vectors() {
    let vectors = specs_dir().join("vectors");
    let mut cases = 0usize;
    let mut failures = Vec::new();
    let mut legacy_skipped = 0usize;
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
        if stem != "03-evm-only-execution" && prefix >= "03" {
            println!("{stem}: not implemented");
            continue;
        }
        let legacy = doc.get("legacy").and_then(Value::as_str);
        if let Some(kind) = legacy {
            if stem != "02-store-node-hash" {
                println!("{stem}: legacy [{kind}] not implemented (deprioritised)");
                legacy_skipped += 1;
                continue;
            }
        }
        for case in doc["cases"].as_array().expect("cases array") {
            cases += 1;
            let name = case["name"].as_str().unwrap_or("unnamed");
            let computes = case["computes"].as_str().unwrap_or("");
            let result = match prefix {
                "01" => check_chapter_01(&stem, &case["input"], &case["output"], computes),
                "02" if stem == "02-store-node-hash" => {
                    seth_legacy_memiavl::node_hash(&case["input"]).and_then(|actual| {
                        let expected = hex_value(&case["output"])?;
                        if actual == expected {
                            Ok(())
                        } else {
                            Err(format!(
                                "{} != {}",
                                hex::encode(actual),
                                hex::encode(expected)
                            ))
                        }
                    })
                }
                "02" if stem == "02-lthash" => check_lthash(case),
                "02" if stem == "02-lthash-evm-state" => {
                    check_lthash_evm_state(case, &mut evm_states)
                }
                "02" if stem == "02-evm-envelope" => {
                    seth_legacy_cosmos::evm_envelope(&case["input"], computes).and_then(|actual| {
                        let expected = hex_value(&case["output"])?;
                        if actual == expected {
                            Ok(())
                        } else {
                            Err(format!(
                                "{} != {}",
                                hex::encode(actual),
                                hex::encode(expected)
                            ))
                        }
                    })
                }
                "02" => seth_legacy_tendermint::compute(&stem, &case["input"], computes).and_then(
                    |actual| {
                        let expected = hex_value(&case["output"])?;
                        if actual == expected {
                            Ok(())
                        } else {
                            Err(format!(
                                "{} != {}",
                                hex::encode(actual),
                                hex::encode(expected)
                            ))
                        }
                    },
                ),
                "03" if stem == "03-evm-only-execution" => check_evm_only(case),
                _ => Err(format!("unsupported chapter {prefix}")),
            };
            if let Err(error) = result {
                failures.push(format!("{stem}/{name}: {error}"));
            }
        }
    }
    println!(
        "{cases} cases, {} failures, {legacy_skipped} legacy files skipped",
        failures.len()
    );
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
