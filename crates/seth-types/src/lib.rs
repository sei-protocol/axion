use serde_json::Value;
use seth_crypto::{
    evm_address, keccak256, lp, merkle_root, pb_bytes, pb_msg, pb_uvarint, pb_varint, public_keys,
    recover_public_key, sha256,
};

type Result<T> = std::result::Result<T, String>;

pub mod json {
    use serde_json::Value;

    pub fn bytes(value: &Value, key: &str) -> std::result::Result<Vec<u8>, String> {
        let text = value
            .get(key)
            .ok_or_else(|| format!("missing input field {key}"))?
            .as_str()
            .ok_or_else(|| format!("{key} is not a string"))?;
        hex::decode(text).map_err(|e| format!("{key}: {e}"))
    }

    pub fn string(value: &Value, key: &str) -> std::result::Result<String, String> {
        value
            .get(key)
            .ok_or_else(|| format!("missing input field {key}"))?
            .as_str()
            .map(ToOwned::to_owned)
            .ok_or_else(|| format!("{key} is not a string"))
    }

    pub fn i64_value(value: &Value, key: &str) -> std::result::Result<i64, String> {
        let field = value
            .get(key)
            .ok_or_else(|| format!("missing input field {key}"))?;
        if let Some(n) = field.as_i64() {
            return Ok(n);
        }
        field
            .as_str()
            .ok_or_else(|| format!("{key} is not an integer"))?
            .parse()
            .map_err(|e| format!("{key}: {e}"))
    }
}

use json::{bytes, i64_value, string};

fn obj<'a>(value: &'a Value, key: &str) -> Result<&'a Value> {
    value
        .get(key)
        .ok_or_else(|| format!("missing input field {key}"))
}

fn u64_value(value: &Value, key: &str) -> Result<u64> {
    let field = obj(value, key)?;
    if let Some(n) = field.as_u64() {
        return Ok(n);
    }
    field
        .as_str()
        .ok_or_else(|| format!("{key} is not an integer"))?
        .parse()
        .map_err(|e| format!("{key}: {e}"))
}

fn merkle_hex(items: Vec<Vec<u8>>) -> Vec<u8> {
    merkle_root(&items).to_vec()
}

fn wrapped(value: &Value) -> Result<Vec<u8>> {
    match string(value, "kind")?.as_str() {
        "string" => {
            let text = string(value, "value")?;
            Ok(pb_bytes(1, text.as_bytes()))
        }
        "int64" => Ok(pb_varint(1, i64_value(value, "value")?)),
        "bytes" => Ok(pb_bytes(1, &bytes(value, "value")?)),
        kind => Err(format!("unknown wrapped scalar kind {kind}")),
    }
}

fn timestamp(value: &Value) -> Result<Vec<u8>> {
    Ok([
        pb_varint(1, i64_value(value, "seconds")?),
        pb_varint(2, i64_value(value, "nanos")?),
    ]
    .concat())
}

fn consensus_version(value: &Value) -> Result<Vec<u8>> {
    Ok([
        pb_uvarint(1, u64_value(value, "block")?),
        pb_uvarint(2, u64_value(value, "app")?),
    ]
    .concat())
}

fn part_set_header(value: &Value) -> Result<Vec<u8>> {
    Ok([
        pb_uvarint(1, u64_value(value, "total")?),
        pb_bytes(2, &bytes(value, "hash")?),
    ]
    .concat())
}

fn block_id(value: &Value) -> Result<Vec<u8>> {
    Ok([
        pb_bytes(1, &bytes(value, "hash")?),
        pb_msg(2, &part_set_header(obj(value, "part_set_header")?)?, true),
    ]
    .concat())
}

fn block_hash(value: &Value) -> Result<Vec<u8>> {
    let mut items = vec![
        consensus_version(obj(value, "version")?)?,
        wrapped(&serde_json::json!({"kind":"string","value":string(value,"chain_id")?}))?,
        wrapped(&serde_json::json!({"kind":"int64","value":i64_value(value,"height")?}))?,
        timestamp(obj(value, "time")?)?,
        block_id(obj(value, "last_block_id")?)?,
    ];
    for key in [
        "last_commit_hash",
        "data_hash",
        "validators_hash",
        "next_validators_hash",
        "consensus_hash",
        "app_hash",
        "last_results_hash",
        "evidence_hash",
        "proposer_address",
    ] {
        items.push(pb_bytes(1, &bytes(value, key)?));
    }
    Ok(merkle_hex(items))
}

fn part_set_case(value: &Value) -> Result<Vec<u8>> {
    let data = if let Some(parts) = value.get("parts") {
        parts
            .as_array()
            .ok_or_else(|| "parts is not an array".to_owned())?
            .iter()
            .map(|part| {
                part.as_str()
                    .ok_or_else(|| "part is not a string".to_owned())
                    .and_then(|part| hex::decode(part).map_err(|e| e.to_string()))
            })
            .collect::<Result<Vec<_>>>()?
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
    } else {
        (0..u64_value(value, "data_length")?)
            .map(|i| (i % 256) as u8)
            .collect()
    };
    if sha256(&data).to_vec() != bytes(value, "data_sha256")? {
        return Err("data_sha256 mismatch".to_owned());
    }
    let part_size = u64_value(value, "part_size")? as usize;
    let parts = data
        .chunks(part_size)
        .map(|part| part.to_vec())
        .collect::<Vec<_>>();
    let total = u64_value(value, "total")?;
    if parts.len() as u64 != total {
        return Err("part total mismatch".to_owned());
    }
    Ok(merkle_root(&parts).to_vec())
}

fn commit_sig(value: &Value) -> Result<Vec<u8>> {
    let absent = i64_value(value, "block_id_flag")? == 1;
    let timestamp_value = if absent {
        serde_json::json!({"seconds":-62135596800i64,"nanos":0})
    } else {
        obj(value, "timestamp")?.clone()
    };
    Ok([
        pb_varint(1, i64_value(value, "block_id_flag")?),
        pb_bytes(2, &bytes(value, "validator_address")?),
        pb_msg(3, &timestamp(&timestamp_value)?, false),
        pb_bytes(4, &bytes(value, "signature")?),
    ]
    .concat())
}

fn last_commit_hash(value: &Value) -> Result<Vec<u8>> {
    let mut items = vec![
        pb_varint(1, i64_value(value, "height")?),
        pb_varint(1, i64_value(value, "round")?),
        block_id(obj(value, "block_id")?)?,
    ];
    for sig in obj(value, "signatures")?
        .as_array()
        .ok_or_else(|| "signatures is not an array".to_owned())?
    {
        items.push(commit_sig(sig)?);
    }
    Ok(merkle_hex(items))
}

fn data_hash(value: &Value) -> Result<Vec<u8>> {
    let txs = obj(value, "txs")?
        .as_array()
        .ok_or_else(|| "txs is not an array".to_owned())?;
    Ok(merkle_hex(
        txs.iter()
            .map(|tx| bytes_from_string(tx).map(|tx| sha256(&tx).to_vec()))
            .collect::<Result<Vec<_>>>()?,
    ))
}

fn bytes_from_string(value: &Value) -> Result<Vec<u8>> {
    value
        .as_str()
        .ok_or_else(|| "expected hexadecimal string".to_owned())
        .and_then(|text| hex::decode(text).map_err(|e| e.to_string()))
}

fn deterministic_result(value: &Value) -> Result<Vec<u8>> {
    Ok([
        pb_varint(1, i64_value(value, "code")?),
        pb_bytes(2, &bytes(value, "data")?),
        pb_varint(5, i64_value(value, "gas_wanted")?),
        pb_varint(6, i64_value(value, "gas_used")?),
    ]
    .concat())
}

fn last_results_hash(value: &Value) -> Result<Vec<u8>> {
    Ok(merkle_hex(
        obj(value, "results")?
            .as_array()
            .ok_or_else(|| "results is not an array".to_owned())?
            .iter()
            .map(deterministic_result)
            .collect::<Result<Vec<_>>>()?,
    ))
}

/// Supplies the 32-byte store root consumed by application-hash construction
/// in chapter 02 §2.7.5; the engine behind the root is swappable.
pub trait StoreCommitment {
    /// Returns the 32-byte root consumed by application-hash encoding.
    fn store_root(&self, name: &str, entries: &[(Vec<u8>, Vec<u8>)]) -> [u8; 32];
}

fn application_hash(value: &Value) -> Result<Vec<u8>> {
    let mut stores = obj(value, "stores")?
        .as_array()
        .ok_or_else(|| "stores is not an array".to_owned())?
        .iter()
        .map(|store| {
            let name = string(store, "name")?.into_bytes();
            let root = sha256(&bytes(store, "hash")?);
            Ok((name.clone(), lp(&name), lp(&root)))
        })
        .collect::<Result<Vec<_>>>()?;
    stores.sort_by(|left, right| left.0.cmp(&right.0));
    Ok(merkle_hex(
        stores
            .into_iter()
            .map(|(_, name, root)| [name, root].concat())
            .collect(),
    ))
}

fn simple_validator(value: &Value) -> Result<Vec<u8>> {
    let public_key = pb_bytes(1, &bytes(value, "public_key")?);
    Ok([
        pb_msg(1, &public_key, false),
        pb_varint(2, i64_value(value, "voting_power")?),
    ]
    .concat())
}

fn validators_hash(value: &Value) -> Result<Vec<u8>> {
    Ok(merkle_hex(
        obj(value, "validators")?
            .as_array()
            .ok_or_else(|| "validators is not an array".to_owned())?
            .iter()
            .map(simple_validator)
            .collect::<Result<Vec<_>>>()?,
    ))
}

fn consensus_hash(value: &Value) -> Result<Vec<u8>> {
    Ok(sha256(
        &[
            pb_varint(1, i64_value(value, "block_max_bytes")?),
            pb_varint(2, i64_value(value, "block_max_gas")?),
        ]
        .concat(),
    )
    .to_vec())
}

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

fn evm_envelope(value: &Value, computes: &str) -> Result<Vec<u8>> {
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

pub fn compute(stem: &str, input: &Value, computes: &str) -> Result<Vec<u8>> {
    match stem {
        "02-block-hash" => block_hash(input),
        "02-part-set-header" => part_set_case(input),
        "02-last-commit-hash" => last_commit_hash(input),
        "02-data-hash" => data_hash(input),
        "02-last-results-hash" => last_results_hash(input),
        "02-application-hash" => application_hash(input),
        "02-validators-hash" => validators_hash(input),
        "02-consensus-hash" => consensus_hash(input),
        "02-evm-envelope" => evm_envelope(input, computes),
        _ => Err(format!("no chapter 02 dispatcher for {stem}")),
    }
}
