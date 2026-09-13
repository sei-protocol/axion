use serde_json::Value;
use seth_crypto::{
    evm_address, merkle_root, public_keys, sei_address, sei_bech32, validator_address,
};
use seth_state_layout::flat::{self, Entries, Write};
use std::{
    collections::HashMap,
    env, fs,
    path::{Path, PathBuf},
};

fn hex_value(value: &Value) -> Result<Vec<u8>, String> {
    value
        .as_str()
        .ok_or_else(|| "expected hex string".to_owned())
        .and_then(|text| hex::decode(text).map_err(|e| e.to_string()))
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

/// Older vector revisions carry no `computes` field; the last word of the
/// case name selects the computed output.
fn name_computes(name: &str) -> Option<&'static str> {
    if name.ends_with("-evm") {
        Some("evm_address")
    } else if name.ends_with("-sei") {
        Some("sei_address")
    } else if name.ends_with("-sha256") {
        Some("transaction_hash")
    } else if name.ends_with("-eth-tx-hash") {
        Some("ethereum_transaction_hash")
    } else if name.ends_with("-sender") {
        Some("sender")
    } else {
        None
    }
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
        if prefix >= "03" {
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
            let computes = case["computes"]
                .as_str()
                .map(str::to_owned)
                .or_else(|| name_computes(name).map(str::to_owned))
                .unwrap_or_default();
            let result = match prefix {
                "01" => check_chapter_01(&stem, &case["input"], &case["output"], &computes),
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
                    seth_legacy_cosmos::evm_envelope(&case["input"], &computes).and_then(|actual| {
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
                "02" => seth_types::compute(&stem, &case["input"], &computes).and_then(|actual| {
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
                }),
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
