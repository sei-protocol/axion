//! The Sedna vectors of chapter 07.
use std::collections::HashMap;

use axion_conformance::{fixed_hex, hex_value};
use axion_giga::apphash::AppHashData;
use axion_giga::block::{sedna_activation_marker, SEDNA_STORE};
use axion_sedna::bundle::bundle_signing_digest;
use axion_sedna::{
    codec, commit, compute_tx_id, fee_address, Accumulator, Bundle, BundleError, FeeQuote, LaneKey,
    PreHeader, PubHeader, Variant, MIN_FEE_PER_BYTE,
};
use serde_json::{json, Value};

use crate::{decimals, json_u64, u64_of};

pub fn check(case: &Value) -> Result<(), String> {
    // The current specs pin predates v4. Exercise its exact v3 activation
    // bytes as a rejected checkpoint. All v4 cases use the normal comparison.
    if case["computes"] == "activation_marker" && case["name"] == "activation marker at road 1" {
        let height = u64_of(&case["input"]["sedna_height"])?;
        let marker = hex_value(&case["output"])?;
        let legacy = [b"sedna-height-v3".as_slice(), &height.to_be_bytes()].concat();
        if height == 1 && marker == legacy {
            return reject_v3_checkpoint(height, marker);
        }
    }
    check_current(case)
}

fn check_current(case: &Value) -> Result<(), String> {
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
                bundle_sig: fixed_hex(&i["bundle_sig"], "bundle_sig")?,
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
            json!(hex::encode(fee_address(json_u64(&i["evm_chain_id"])?, &id)))
        }
        Some("bundle_fee") => {
            let bundle = Bundle::decode(&bytes("raw")?).map_err(|e| e.to_string())?;
            let fee = bundle.fee(u64_of(&i["base_fee"])?.into());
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
        Some("accumulator_trace") => trace(i)?,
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

fn reject_v3_checkpoint(height: u64, marker: Vec<u8>) -> Result<(), String> {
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
        Ok(()) => Err("restored a v3 checkpoint under proportional gas rules".into()),
    }
}

#[test]
fn sedna_v4_vectors() {
    let doc: Value = serde_json::from_str(include_str!("v4.json")).unwrap();
    for case in doc["cases"].as_array().unwrap() {
        check_current(case).unwrap_or_else(|e| panic!("{}: {e}", case["name"]));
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
        bundle_sig: [0; 64],
        symbols: Vec::new(),
    };
    Ok(matches!(
        bundle.verify_signatures(),
        Err(BundleError::BundleSignatureInvalid)
    ))
}

fn trace(i: &Value) -> Result<Value, String> {
    let chain_id = json_u64(&i["evm_chain_id"])?;
    let base_fee = u128::from(u64_of(&i["base_fee"])?);
    let mut balances = HashMap::new();
    for (address, balance) in i["balances"].as_object().ok_or("balances")? {
        let address: [u8; 20] = fixed_hex(&json!(address), "address")?;
        balances.insert(address, u128::from(u64_of(balance)?));
    }
    let mut accumulator = Accumulator::new(MIN_FEE_PER_BYTE);
    let mut roads = Vec::new();
    for road in list(&i["roads"])? {
        let raw = list(&road["bundles"])?
            .iter()
            .map(|b| Ok((fixed_hex(&b["lane"], "lane")?, hex_value(&b["raw"])?)))
            .collect::<Result<Vec<(LaneKey, Vec<u8>)>, String>>()?;
        let bundles: Vec<_> = raw.iter().map(|(lane, raw)| (*lane, &raw[..])).collect();
        let out = accumulator.ingest_paid_road(
            json_u64(&road["height"])?,
            &bundles,
            json_u64(&road["gas_budget"])?,
            |bundle| {
                let payer = fee_address(chain_id, &bundle.tx_id);
                Ok(bundle.fee(base_fee).map(|amount| FeeQuote {
                    payer,
                    amount,
                    balance: balances.get(&payer).copied().unwrap_or_default(),
                }))
            },
        )?;
        let mut debits = json!({});
        for (payer, fee) in &out.fees {
            *balances.get_mut(payer).ok_or("payer without balance")? -= fee;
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
