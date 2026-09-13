use serde_json::Value;
use seth_crypto::{
    evm_address, merkle_root, public_keys, sei_address, sei_bech32, validator_address,
};
use std::{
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

#[test]
fn vectors() {
    let vectors = specs_dir().join("vectors");
    let mut cases = 0usize;
    let mut failures = Vec::new();
    let mut legacy_skipped = 0usize;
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
                "02" => seth_types::compute(&stem, &case["input"], computes).and_then(|actual| {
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
