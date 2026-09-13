//! Implements chapter 02 §2.12, the Cosmos transaction envelope around an EVM
//! transaction, marked LEGACY [SIP-3]; the Giga node executor takes raw
//! Ethereum transactions and nothing outside this crate may depend on it
//! except the conformance harness.

use serde_json::Value;
use seth_crypto::{
    evm_address, keccak256, pb_bytes, pb_msg, pb_varint, public_keys, recover_public_key, sha256,
};
use seth_types::json::bytes;

type Result<T> = std::result::Result<T, String>;

#[derive(Debug, Clone)]
enum Rlp {
    Bytes(Vec<u8>),
    List(Vec<Rlp>),
}

fn rlp_decode(input: &[u8]) -> Result<Rlp> {
    let (value, used) = rlp_item(input)?;
    if used != input.len() {
        return Err("trailing RLP bytes".to_owned());
    }
    Ok(value)
}

fn rlp_item(input: &[u8]) -> Result<(Rlp, usize)> {
    let first = *input.first().ok_or_else(|| "empty RLP".to_owned())?;
    match first {
        0x00..=0x7f => Ok((Rlp::Bytes(vec![first]), 1)),
        0x80..=0xb7 => {
            let len = (first - 0x80) as usize;
            let end = 1 + len;
            Ok((Rlp::Bytes(input[1..end].to_vec()), end))
        }
        0xb8..=0xbf => {
            let width = (first - 0xb7) as usize;
            let len = read_be_len(&input[1..1 + width])?;
            let start = 1 + width;
            let end = start + len;
            Ok((Rlp::Bytes(input[start..end].to_vec()), end))
        }
        0xc0..=0xf7 => {
            let len = (first - 0xc0) as usize;
            list_items(&input[1..1 + len], 1, len)
        }
        0xf8..=0xff => {
            let width = (first - 0xf7) as usize;
            let len = read_be_len(&input[1..1 + width])?;
            let start = 1 + width;
            list_items(&input[start..start + len], start, len)
        }
    }
}

fn read_be_len(bytes: &[u8]) -> Result<usize> {
    if bytes.len() > std::mem::size_of::<usize>() {
        return Err("RLP length too large".to_owned());
    }
    Ok(bytes.iter().fold(0usize, |value, byte| {
        value.saturating_mul(256).saturating_add(*byte as usize)
    }))
}

fn list_items(payload: &[u8], offset: usize, len: usize) -> Result<(Rlp, usize)> {
    let mut items = Vec::new();
    let mut cursor = 0;
    while cursor < len {
        let (item, used) = rlp_item(&payload[cursor..])?;
        items.push(item);
        cursor += used;
    }
    Ok((Rlp::List(items), offset + len))
}

fn rlp_bytes(item: &Rlp) -> Result<&[u8]> {
    match item {
        Rlp::Bytes(bytes) => Ok(bytes),
        Rlp::List(_) => Err("expected RLP bytes".to_owned()),
    }
}

fn rlp_encode(item: &Rlp) -> Vec<u8> {
    match item {
        Rlp::Bytes(bytes) => rlp_encode_bytes(bytes),
        Rlp::List(items) => {
            let payload = items.iter().flat_map(rlp_encode).collect::<Vec<_>>();
            rlp_encode_list(&payload)
        }
    }
}

fn rlp_encode_bytes(bytes: &[u8]) -> Vec<u8> {
    if bytes.len() == 1 && bytes[0] < 0x80 {
        return bytes.to_vec();
    }
    if bytes.len() < 56 {
        let mut out = vec![0x80 + bytes.len() as u8];
        out.extend_from_slice(bytes);
        return out;
    }
    let length = minimal_be(bytes.len());
    let mut out = vec![0xb7 + length.len() as u8];
    out.extend(length);
    out.extend_from_slice(bytes);
    out
}

fn rlp_encode_list(payload: &[u8]) -> Vec<u8> {
    if payload.len() < 56 {
        let mut out = vec![0xc0 + payload.len() as u8];
        out.extend_from_slice(payload);
        return out;
    }
    let length = minimal_be(payload.len());
    let mut out = vec![0xf7 + length.len() as u8];
    out.extend(length);
    out.extend_from_slice(payload);
    out
}

fn minimal_be(value: usize) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    let first = bytes
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(bytes.len() - 1);
    bytes[first..].to_vec()
}

fn uint_string(bytes: &[u8]) -> String {
    let value = bytes
        .iter()
        .fold(0u128, |acc, byte| (acc << 8) | *byte as u128);
    value.to_string()
}

fn tx_proto(type_url: &str, fields: Vec<Vec<u8>>) -> Vec<u8> {
    let mut payload = Vec::new();
    for field in fields {
        payload.extend(field);
    }
    [pb_bytes(1, type_url.as_bytes()), pb_bytes(2, &payload)].concat()
}

fn msg_proto(type_url: &str, fields: Vec<Vec<u8>>) -> Vec<u8> {
    pb_msg(1, &tx_proto(type_url, fields), true)
}

fn tx_envelope_from_msg(msg: &[u8]) -> Vec<u8> {
    let body_message = [
        pb_bytes(1, b"/seiprotocol.seichain.evm.MsgEVMTransaction"),
        pb_bytes(2, msg),
    ]
    .concat();
    let body_any = body_message;
    let body = pb_bytes(1, &body_any);
    [pb_bytes(1, &body), pb_bytes(2, &[0x12, 0])].concat()
}

fn tx_envelope(type_url: &str, fields: Vec<Vec<u8>>) -> Vec<u8> {
    tx_envelope_from_msg(&msg_proto(type_url, fields))
}

/// Rebuilds the Cosmos transaction envelope of chapter 02 §2.12 around the EVM
/// transaction in `value` and returns the computed output selected by
/// `computes` (`transaction_hash`, `ethereum_transaction_hash`, or `sender`).
pub fn evm_envelope(value: &Value, computes: &str) -> Result<Vec<u8>> {
    let raw = bytes(value, "eth_tx_rlp")?;
    let typed = raw.first().copied();
    let payload = if typed == Some(2) {
        &raw[1..]
    } else {
        raw.as_slice()
    };
    let Rlp::List(items) = rlp_decode(payload)? else {
        return Err("transaction payload is not a list".to_owned());
    };
    let (type_url, fields, signing_hash, r, s, recovery_id) = if typed == Some(2) {
        let chain = uint_string(rlp_bytes(&items[0])?);
        let nonce = uint_string(rlp_bytes(&items[1])?);
        let tip = uint_string(rlp_bytes(&items[2])?);
        let cap = uint_string(rlp_bytes(&items[3])?);
        let gas = uint_string(rlp_bytes(&items[4])?);
        let to = rlp_bytes(&items[5])?;
        let value = uint_string(rlp_bytes(&items[6])?);
        let data = rlp_bytes(&items[7])?;
        let signing = Rlp::List(items[..9].to_vec());
        let mut preimage = vec![2];
        preimage.extend(rlp_encode(&signing));
        (
            "/seiprotocol.seichain.eth.DynamicFeeTx",
            vec![
                pb_bytes(1, chain.as_bytes()),
                pb_varint(2, nonce.parse::<i64>().map_err(|e| e.to_string())?),
                pb_bytes(3, tip.as_bytes()),
                pb_bytes(4, cap.as_bytes()),
                pb_varint(5, gas.parse::<i64>().map_err(|e| e.to_string())?),
                pb_bytes(6, &to_string(to)),
                pb_bytes(7, value.as_bytes()),
                pb_bytes(8, data),
                pb_bytes(10, rlp_bytes(&items[9])?),
                pb_bytes(11, rlp_bytes(&items[10])?),
                pb_bytes(12, rlp_bytes(&items[11])?),
            ],
            keccak256(&preimage),
            rlp_bytes(&items[10])?.to_vec(),
            rlp_bytes(&items[11])?.to_vec(),
            rlp_bytes(&items[9])?.first().copied().unwrap_or(0),
        )
    } else {
        let nonce = uint_string(rlp_bytes(&items[0])?);
        let gas_price = uint_string(rlp_bytes(&items[1])?);
        let gas = uint_string(rlp_bytes(&items[2])?);
        let to = rlp_bytes(&items[3])?;
        let value = uint_string(rlp_bytes(&items[4])?);
        let data = rlp_bytes(&items[5])?;
        let v = uint_string(rlp_bytes(&items[6])?)
            .parse::<u64>()
            .map_err(|e| e.to_string())?;
        let chain_id = if v >= 35 { (v - 35) / 2 } else { 0 };
        let parity = if v >= 35 {
            ((v - 35) % 2) as u8
        } else {
            (v - 27) as u8
        };
        let signing = if v >= 35 {
            Rlp::List(
                [
                    items[..6].to_vec(),
                    vec![
                        Rlp::Bytes(minimal_be(chain_id as usize)),
                        Rlp::Bytes(Vec::new()),
                        Rlp::Bytes(Vec::new()),
                    ],
                ]
                .concat(),
            )
        } else {
            Rlp::List(items[..6].to_vec())
        };
        (
            "/seiprotocol.seichain.eth.LegacyTx",
            vec![
                pb_varint(1, nonce.parse::<i64>().map_err(|e| e.to_string())?),
                pb_bytes(2, gas_price.as_bytes()),
                pb_varint(3, gas.parse::<i64>().map_err(|e| e.to_string())?),
                pb_bytes(4, &to_string(to)),
                pb_bytes(5, value.as_bytes()),
                pb_bytes(6, data),
                pb_bytes(7, rlp_bytes(&items[6])?),
                pb_bytes(8, rlp_bytes(&items[7])?),
                pb_bytes(9, rlp_bytes(&items[8])?),
            ],
            keccak256(&rlp_encode(&signing)),
            rlp_bytes(&items[7])?.to_vec(),
            rlp_bytes(&items[8])?.to_vec(),
            parity,
        )
    };
    let rebuilt_msg = msg_proto(type_url, fields.clone());
    if rebuilt_msg != bytes(value, "msg_evm_transaction_proto")? {
        return Err("rebuilt msg_evm_transaction_proto differs from input".to_owned());
    }
    let rebuilt_envelope = tx_envelope(type_url, fields);
    if rebuilt_envelope != bytes(value, "envelope")? {
        return Err("rebuilt envelope differs from input".to_owned());
    }
    let private_key: [u8; 32] = bytes(value, "private_key")?
        .try_into()
        .map_err(|_| "private_key must be 32 bytes".to_owned())?;
    let (_, expected_public) = public_keys(&private_key);
    let expected_sender = evm_address(&expected_public);
    let recovered_public = recover_public_key(&signing_hash, &r, &s, recovery_id)?;
    let recovered_sender = evm_address(&recovered_public);
    if recovered_sender != expected_sender {
        return Err("recovered sender differs from input private_key address".to_owned());
    }
    match computes {
        "transaction_hash" => Ok(sha256(&rebuilt_envelope).to_vec()),
        "ethereum_transaction_hash" => Ok(keccak256(&raw).to_vec()),
        "sender" => Ok(recovered_sender.to_vec()),
        _ => Err(format!("unknown or missing computes value: {computes:?}")),
    }
}

fn to_string(bytes: &[u8]) -> Vec<u8> {
    if bytes.is_empty() {
        return Vec::new();
    }
    format!("0x{}", hex::encode(bytes)).into_bytes()
}
