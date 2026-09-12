//! Replays the golden byte vectors in `specs/vectors/codec` against the storage decoders.
//! Skipped unless `SETH_SPECS_DIR` points at a checkout of `sei-protocol/specs`.

use std::path::PathBuf;

use alloy_primitives::{hex, keccak256};
use serde_json::Value;
use seth_storage::flatkv::AccountData;
use seth_storage::receipt::decode_receipt_value;

fn vectors() -> Option<Vec<(PathBuf, Value)>> {
    let dir = PathBuf::from(std::env::var_os("SETH_SPECS_DIR")?).join("vectors/codec");
    let mut out = Vec::new();
    for entry in std::fs::read_dir(&dir).expect("vectors/codec") {
        let p = entry.unwrap().path();
        if p.extension().is_some_and(|e| e == "json") {
            out.push((
                p.clone(),
                serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap(),
            ));
        }
    }
    Some(out)
}

fn unhex(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

#[test]
fn golden_codec_vectors() {
    let Some(vectors) = vectors() else {
        eprintln!("SETH_SPECS_DIR unset; skipping golden codec vectors");
        return;
    };
    assert!(!vectors.is_empty());
    for (path, v) in vectors {
        let name = path.display();
        match v["encoding"].as_str().unwrap() {
            "flatkv/account-row" => {
                let row = AccountData::decode(&unhex(&v["value"]))
                    .unwrap()
                    .expect("present");
                let want = &v["decoded"];
                assert_eq!(
                    row.block_height,
                    want["block_height"].as_u64().unwrap(),
                    "{name}"
                );
                assert_eq!(row.nonce, want["nonce"].as_u64().unwrap(), "{name}");
                let bal = alloy_primitives::U256::from_be_bytes(row.balance);
                assert_eq!(
                    format!("0x{bal:x}"),
                    want["balance"].as_str().unwrap(),
                    "{name}"
                );
                assert_eq!(
                    hex::encode_prefixed(row.effective_code_hash()),
                    want["effective_code_hash"],
                    "{name}"
                );
            }
            "receiptdb/value-v1" => {
                let raw = unhex(&v["value"]);
                let r = decode_receipt_value(&raw).unwrap();
                let want = &v["decoded_protobuf"];
                assert_eq!(
                    r.block_number,
                    want["block_number"].as_u64().unwrap(),
                    "{name}"
                );
                assert_eq!(r.gas_used, want["gas_used"].as_u64().unwrap(), "{name}");
                assert_eq!(
                    r.tx_hash_hex,
                    want["tx_hash_hex"].as_str().unwrap(),
                    "{name}"
                );
                assert_eq!(r.from, want["from"].as_str().unwrap(), "{name}");
                assert_eq!(r.to, want["to"].as_str().unwrap(), "{name}");
                assert_eq!(
                    u64::from_be_bytes(raw[1..9].try_into().unwrap()),
                    r.block_number,
                    "{name}"
                );
                let bh = unhex(&v["block_hash_overlay"]);
                let json = seth_codec::receipt::encode_receipt(
                    alloy_primitives::B256::from_slice(&unhex(&v["key"])),
                    &r,
                    alloy_primitives::B256::from_slice(&bh),
                );
                assert_eq!(json, v["json_rpc_result"], "{name}");
            }
            "rlp/legacy-tx-hash" => {
                let raw = unhex(&v["raw"]);
                assert!(seth_codec::rlp::is_tx_envelope(&raw), "{name}");
                assert_eq!(hex::encode_prefixed(keccak256(&raw)), v["hash"], "{name}");
            }
            other => panic!("{name}: unknown encoding {other}"),
        }
    }
}
