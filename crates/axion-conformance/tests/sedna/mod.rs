//! The Sedna vectors of chapter 07.
use std::collections::HashMap;

use axion_conformance::{fixed_hex, hex_value};
use axion_giga::apphash::AppHashData;
use axion_giga::block::{sedna_activation_marker, SEDNA_STORE};
use axion_sedna::bundle::bundle_signing_digest;
use axion_sedna::{
    codec, commit, compute_tx_id, decode_microbatch, encode_microbatch, Accumulator, Bundle,
    BundleError, LaneKey, PreHeader, PubHeader, Variant,
};
use serde_json::{json, Value};

use crate::{decimals, json_u64, u64_of};

#[cfg(feature = "sedna")]
mod roads;

/// Checks a fixture of a retired version, whose activation marker must fail
/// restoration.
fn check_legacy(case: &Value, prefix: &[u8]) -> Result<(), String> {
    if case["computes"] == "activation_marker" && case["name"] == "activation marker at road 1" {
        let height = u64_of(&case["input"]["sedna_height"])?;
        let marker = hex_value(&case["output"])?;
        if height == 1 && marker == [prefix, &height.to_be_bytes()].concat() {
            return reject_legacy_checkpoint(height, marker);
        }
    }
    check(case)
}

pub fn check(case: &Value) -> Result<(), String> {
    let i = &case["input"];
    let bytes = |name: &str| hex_value(&i[name]);
    let got = match case["computes"].as_str() {
        Some("pre_header") => json!(hex::encode(pre_header(i)?.encode())),
        Some("commitment") => {
            let sigma = fixed_hex(&i["sigma"], "sigma")?;
            json!(hex::encode(commit(&sigma, &bytes("payload")?)))
        }
        Some("tx_id") => {
            let pre = PreHeader::decode(&bytes("pre_header")?).map_err(|e| e.to_string())?;
            let commitment = fixed_hex(&i["commitment"], "commitment")?;
            json!(hex::encode(compute_tx_id(&pre, &commitment)))
        }
        Some("bundle_digest") => json!(hex::encode(bundle_signing_digest(
            &fixed_hex(&i["tx_id"], "tx_id")?,
            fixed_hex(&i["lane"], "lane")?,
            &symbols(i)?,
        ))),
        Some("bundle_encode") => {
            let bundle = Bundle {
                tx_id: fixed_hex(&i["tx_id"], "tx_id")?,
                lane: fixed_hex(&i["lane"], "lane")?,
                header: PubHeader {
                    pre: PreHeader::decode(&bytes("pre_header")?).map_err(|e| e.to_string())?,
                    commitment: fixed_hex(&i["commitment"], "commitment")?,
                    header_sig: fixed_hex(&i["header_sig"], "header_sig")?,
                },
                auth: axion_sedna::BundleAuth::Signature(fixed_hex(
                    &i["bundle_sig"],
                    "bundle_sig",
                )?),
                symbols: symbols(i)?,
            };
            json!(hex::encode(bundle.encode()))
        }
        Some("bundle_valid") => {
            let valid = Bundle::decode(&bytes("raw")?).and_then(|b| b.verify_crypto());
            json!(valid.is_ok())
        }
        Some("fee_address") => {
            let id = fixed_hex(&i["tx_id"], "tx_id")?;
            json!(hex::encode(legacy_address(
                json_u64(&i["evm_chain_id"])?,
                &id
            )))
        }
        Some("bundle_fee") => {
            let raw = bytes("raw")?;
            let bundle = Bundle::decode(&raw).map_err(|e| e.to_string())?;
            let fee = legacy_fee(&bundle, raw.len(), u64_of(&i["base_fee"])?.into());
            json!(fee.map(|f| f.to_string()))
        }
        Some("sig_valid") => json!(header_signature(i)?),
        Some("encode_symbol") => {
            let symbol = codec::encode_symbol(
                variant(i)?,
                &bytes("msg")?,
                size(&i["symbol_len"])?,
                json_u64(&i["index"])?.try_into().unwrap(),
            );
            json!(hex::encode(symbol.map_err(|e| e.to_string())?))
        }
        Some("decode") => {
            let symbols = symbols(i)?;
            let rows: Vec<_> = symbols.iter().map(|(j, y)| (*j, y.as_slice())).collect();
            let msg = codec::decode(
                variant(i)?,
                size(&i["msg_len"])?,
                size(&i["symbol_len"])?,
                &rows,
            );
            json!(msg.ok().map(hex::encode))
        }
        Some("activation_marker") => {
            json!(hex::encode(sedna_activation_marker(u64_of(
                &i["sedna_height"]
            )?)))
        }
        Some("sedna_lattice") => {
            let height = u64_of(&i["height"])?.to_be_bytes();
            let mut lattice = axion_lthash::LtHash::new();
            for write in list(&i["writes"])? {
                let key = [
                    SEDNA_STORE.as_bytes(),
                    b"/",
                    &hex_value(&write["logical_key"])?,
                ]
                .concat();
                let value = [&[0][..], &height[..], &hex_value(&write["value"])?[..]].concat();
                if let Some(entry) = axion_lthash::entry_hash(&key, &value) {
                    lattice.add(&entry);
                }
            }
            json!(hex::encode(lattice.checksum()))
        }
        Some("app_hash") => json!(hex::encode(
            AppHashData {
                chain_id: u64_of(&i["evm_chain_id"])?,
                height: u64_of(&i["height"])?,
                block_hash: fixed_hex(&i["block_hash"], "block_hash")?,
                state_hash: fixed_hex(&i["state_hash"], "state_hash")?,
                bud_hash: fixed_hex(&i["bud_hash"], "bud_hash")?,
                receipt_hash: fixed_hex(&i["receipt_hash"], "receipt_hash")?,
                previous: fixed_hex(&i["previous_app_hash"], "previous_app_hash")?,
            }
            .hash()
        )),
        Some("road_gas_reservation") => json!(road_gas_reservation(i)?),
        Some("ready_budget") => {
            let raw = bundles(&i["bundles"])?;
            let bundles: Vec<_> = raw.iter().map(|(lane, raw)| (*lane, &raw[..])).collect();
            let out = Accumulator::with_decode_budget(json_u64(&i["decode_ops_budget"])?)
                .ingest_road_with_gas(1, &bundles, json_u64(&i["gas_budget"])?);
            let decoded: Vec<_> = out.decoded.iter().map(|d| hex::encode(d.tx_id)).collect();
            json!({ "decoded": decoded, "gas": out.remaining_gas })
        }
        #[cfg(feature = "sedna")]
        Some("sedna_roads") => roads::replay(i)?,
        Some("accumulator_trace") => legacy_trace(i)?,
        Some("microbatch") => {
            let txs = list(&i["members"])?
                .iter()
                .map(|m| Ok((hex_value(&m["raw"])?, u64_of(&m["gas"])?)))
                .collect::<Result<Vec<_>, String>>()?;
            let members = txs
                .iter()
                .map(|(raw, gas)| (raw.as_slice(), *gas))
                .collect::<Vec<_>>();
            let gas = u64_of(&i["reservation"])?;
            let raw = bytes("bundle")?;
            let bundle = (fixed_hex(&i["lane"], "lane")?, raw.as_slice());
            let out = Accumulator::default().ingest_road_with_gas(1, &[bundle, bundle], gas);
            let [payload] = &out.decoded[..] else {
                return Err("expected exactly one reconstructed microbatch".into());
            };
            if out.verified_bundles != 2
                || payload.gas_limit != gas
                || decode_microbatch(&payload.payload, gas)?.as_ref() != Some(&members)
            {
                return Err("microbatch members or reservations changed".into());
            }
            json!(hex::encode(encode_microbatch(&members)?))
        }
        Some("microbatch_valid") => {
            let raw = bytes("raw")?;
            let decoded = decode_microbatch(&raw, u64_of(&i["reservation"])?);
            json!(matches!(decoded, Ok(Some(_))))
        }
        other => return Err(format!("unknown Sedna computes {other:?}")),
    };
    if decimals(&got) != decimals(&case["output"]) {
        return Err(format!("got {got}"));
    }
    Ok(())
}

fn road_gas_reservation(input: &Value) -> Result<u64, String> {
    use alloy_primitives::U256;
    use axion_ordering::TxMeta;
    use axion_pipeline::decoding::RoadGas;

    let gas = RoadGas {
        limit: u64_of(&input["block_gas_limit"])?,
        base_fee: U256::from(u64_of(&input["base_fee"])?),
        pq_active: input["axion_pq"].as_bool().ok_or("axion_pq missing")?,
    };
    let parents = input["parent_nonces"]
        .as_object()
        .ok_or("parent_nonces missing")?;
    let mut nonces = HashMap::new();
    for (address, nonce) in parents {
        let sender = fixed_hex::<20>(&json!(address), "parent nonce address")?;
        if nonces.insert(sender, u64_of(nonce)?).is_some() {
            return Err(format!("duplicate parent nonce for {address}"));
        }
    }
    let mut metas = Vec::new();
    let mut limits = Vec::new();
    for tx in list(&input["txs"])? {
        let ty = u8::try_from(u64_of(&tx["tx_type"])?).map_err(|_| "invalid tx_type")?;
        let limit = u64_of(&tx["gas_limit"])?;
        let cap = U256::from(u64_of(&tx["fee_cap"])?);
        let tip_cap = match &tx["tip_cap"] {
            Value::Null => None,
            tip => Some(U256::from(u64_of(tip)?)),
        };
        metas.push(TxMeta {
            hash: fixed_hex(&tx["hash"], "hash")?,
            sender: fixed_hex(&tx["sender"], "sender")?,
            nonce: u64_of(&tx["nonce"])?,
            tip: gas.tip(ty, limit, cap, tip_cap),
        });
        limits.push(limit);
    }
    gas.remaining(
        &metas,
        |i| limits[i],
        |sender| Ok(nonces.get(&sender).copied().unwrap_or(0)),
    )
}

fn reject_legacy_checkpoint(height: u64, marker: Vec<u8>) -> Result<(), String> {
    use axion_executor::FlatState;
    use axion_giga::block::{Network, SEDNA_ACTIVATION};
    use axion_state_layout::flat::Write;

    let mut network = Network::giga_testnet_0(30_000_000);
    network.sedna_height = Some(height);
    let mut state = FlatState::new();
    let row = Write {
        key: SEDNA_ACTIVATION.to_vec(),
        value: Some(marker),
    };
    state
        .apply_store(SEDNA_STORE, height, &[row])
        .map_err(|e| e.to_string())?;
    let next = height.checked_add(1).ok_or("invalid fixture height")?;
    match network.check_sedna_state(&state, next) {
        Err(e) if e == "Sedna activation mismatch in restored state" => Ok(()),
        Err(e) => Err(e),
        Ok(()) => Err("restored a legacy checkpoint under Sedna V9".into()),
    }
}

#[test]
fn sedna_v4_vectors() {
    let doc: Value = serde_json::from_str(include_str!("v4.json")).unwrap();
    for case in doc["cases"].as_array().unwrap() {
        check_legacy(case, b"sedna-height-v4").unwrap_or_else(|e| panic!("{}: {e}", case["name"]));
    }
}

#[test]
fn sedna_v5_vectors() {
    let doc: Value = serde_json::from_str(include_str!("v5.json")).unwrap();
    for case in doc["cases"].as_array().unwrap() {
        check_legacy(case, b"sedna-height-v5").unwrap_or_else(|e| panic!("{}: {e}", case["name"]));
    }
}

#[test]
fn sedna_v6_vectors() {
    let doc: Value = serde_json::from_str(include_str!("v6.json")).unwrap();
    for case in doc["cases"].as_array().unwrap() {
        check_legacy(case, b"sedna-height-v6").unwrap_or_else(|e| panic!("{}: {e}", case["name"]));
    }
}

#[test]
fn sedna_v7_vectors() {
    let doc: Value = serde_json::from_str(include_str!("v7.json")).unwrap();
    for case in doc["cases"].as_array().unwrap() {
        check_legacy(case, b"sedna-height-v7").unwrap_or_else(|e| panic!("{}: {e}", case["name"]));
    }
}

#[test]
fn sedna_v8_vectors() {
    let doc: Value = serde_json::from_str(include_str!("v8.json")).unwrap();
    for case in doc["cases"].as_array().unwrap() {
        check_legacy(case, b"sedna-height-v8").unwrap_or_else(|e| panic!("{}: {e}", case["name"]));
    }
}

fn size(v: &Value) -> Result<usize, String> {
    Ok(json_u64(v)?.try_into().unwrap())
}

fn variant(i: &Value) -> Result<Variant, String> {
    let byte = json_u64(&i["variant"])?.try_into().unwrap();
    Variant::from_byte(byte).map_err(|e| e.to_string())
}

fn list(v: &Value) -> Result<&Vec<Value>, String> {
    v.as_array().ok_or_else(|| "array missing".into())
}

fn bundles(v: &Value) -> Result<Vec<(LaneKey, Vec<u8>)>, String> {
    list(v)?
        .iter()
        .map(|b| Ok((fixed_hex(&b["lane"], "lane")?, hex_value(&b["raw"])?)))
        .collect()
}

fn symbols(i: &Value) -> Result<Vec<(u32, Vec<u8>)>, String> {
    list(&i["symbols"])?
        .iter()
        .map(|s| {
            let index = json_u64(&s["index"])?.try_into().unwrap();
            Ok((index, hex_value(&s["bytes"])?))
        })
        .collect()
}

fn pre_header(i: &Value) -> Result<PreHeader, String> {
    Ok(PreHeader {
        variant: variant(i)?,
        sender: fixed_hex(&i["sender"], "sender")?,
        nonce: u64_of(&i["nonce"])?,
        expiry: u64_of(&i["expiry"])?,
        fee_per_byte: u64_of(&i["fee_per_byte"])?,
        gas_limit: u64_of(&i["gas_limit"])?,
        bounty: u64_of(&i["bounty"])?,
        payload_len: json_u64(&i["payload_len"])?.try_into().unwrap(),
        symbol_len: json_u64(&i["symbol_len"])?.try_into().unwrap(),
        decode_threshold: json_u64(&i["decode_threshold"])?.try_into().unwrap(),
    })
}

/// Checks the signature as the header signature of a bundle, which is checked
/// before the bundle signature.
fn header_signature(i: &Value) -> Result<bool, String> {
    let bundle = Bundle {
        tx_id: fixed_hex(&i["msg"], "msg")?,
        lane: [0; 32],
        header: PubHeader {
            pre: PreHeader {
                variant: Variant::Mds,
                sender: fixed_hex(&i["key"], "key")?,
                nonce: 0,
                expiry: 0,
                fee_per_byte: 0,
                gas_limit: 0,
                bounty: 0,
                payload_len: 0,
                symbol_len: 0,
                decode_threshold: 0,
            },
            commitment: [0; 32],
            header_sig: fixed_hex(&i["sig"], "sig")?,
        },
        auth: axion_sedna::BundleAuth::Signature([0; 64]),
        symbols: Vec::new(),
    };
    Ok(matches!(
        bundle.verify_signatures(),
        Err(BundleError::BundleSignatureInvalid)
    ))
}

// Section 7.5 of chapter 07 still charges per-bundle deposits, which Axion
// dropped, and marks that difference OPEN. Keep the charge confined to these
// tests so the traces still cover the exact rows, priorities, deferrals and
// payloads produced by the live accumulator.
fn legacy_address(chain_id: u64, tx_id: &[u8; 32]) -> [u8; 20] {
    let bytes = [
        b"axion/sedna/fees/v1".as_slice(),
        &chain_id.to_be_bytes(),
        tx_id,
    ]
    .concat();
    axion_crypto::sha256(&bytes)[12..].try_into().unwrap()
}

fn legacy_fee(bundle: &Bundle, bytes: usize, base_fee: u128) -> Option<u128> {
    let pre = &bundle.header.pre;
    let rows = bundle.symbols.len();
    let units = 16 * bytes as u128
        + u128::from(pre.decode_ops(rows)).div_ceil(256)
        + u128::from(pre.bundle_gas_reservation(rows));
    let bid = u128::from(pre.fee_per_byte) * bytes as u128;
    (bid >= base_fee.max(1).checked_mul(units)?).then_some(bid)
}

fn legacy_trace(i: &Value) -> Result<Value, String> {
    let chain_id = json_u64(&i["evm_chain_id"])?;
    let base_fee = u128::from(u64_of(&i["base_fee"])?);
    let mut balances = HashMap::new();
    for (address, balance) in i["balances"].as_object().ok_or("balances")? {
        let address: [u8; 20] = fixed_hex(&json!(address), "address")?;
        balances.insert(address, u128::from(u64_of(balance)?));
    }
    let mut accumulator = Accumulator::new();
    let mut roads = Vec::new();
    for road in list(&i["roads"])? {
        let raw = bundles(&road["bundles"])?;
        let height = json_u64(&road["height"])?;
        let mut bundles: Vec<_> = raw.iter().map(|(lane, raw)| (*lane, &raw[..])).collect();
        let mut charged = HashMap::<[u8; 20], u128>::new();
        for (lane, wire) in &mut bundles {
            // Let the accumulator itself reject malformed or unsigned entries.
            let Ok(bundle) = Bundle::decode(wire) else {
                continue;
            };
            if bundle.check_accounting(Some(*lane), height).is_err()
                || bundle.verify_crypto().is_err()
            {
                continue;
            }
            let payer = legacy_address(chain_id, &bundle.tx_id);
            let balance = balances.entry(payer).or_default();
            if let Some(fee) =
                legacy_fee(&bundle, wire.len(), base_fee).filter(|fee| fee <= balance)
            {
                *balance -= fee;
                *charged.entry(payer).or_default() += fee;
            } else {
                // Preserve the finalized position of a legacy funding rejection.
                *wire = &[];
            }
        }
        let out =
            accumulator.ingest_road_with_gas(height, &bundles, json_u64(&road["gas_budget"])?);
        let mut debits = json!({});
        for (payer, fee) in charged {
            debits[hex::encode(payer)] = json!(fee.to_string());
        }
        let lanes = |rows: Vec<(LaneKey, u64)>, name: &str| -> Vec<Value> {
            rows.iter()
                .map(|(lane, n)| json!({ "lane": hex::encode(lane), name: n }))
                .collect()
        };
        let decoded: Vec<_> = out
            .decoded
            .into_iter()
            .map(|d| {
                let shares = d.pivotal_shares.into_iter();
                let shares = shares.map(|(lane, n)| (lane, n.into())).collect();
                json!({
                    "tx_id": hex::encode(d.tx_id),
                    "height": d.height,
                    "payload": hex::encode(d.payload),
                    "gas_limit": d.gas_limit,
                    "pivotal_shares": lanes(shares, "shares"),
                    "pivotal_payouts": lanes(d.pivotal_payouts, "payout"),
                })
            })
            .collect();
        let changes: Vec<_> = accumulator
            .take_changes()
            .into_iter()
            .map(|c| json!({ "key": hex::encode(c.key), "value": c.value.map(hex::encode) }))
            .collect();
        roads.push(json!({
            "changes": changes,
            "debits": debits,
            "decoded": decoded,
            "dropped_invalid": out.dropped_invalid,
            "expired": out.expired,
            "verified_bundles": out.verified_bundles,
        }));
    }
    Ok(json!({ "roads": roads }))
}
