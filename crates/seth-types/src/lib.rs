use serde_json::Value;
use seth_crypto::{lp, merkle_root, pb_bytes, pb_msg, pb_uvarint, pb_varint, sha256};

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

pub fn compute(stem: &str, input: &Value, _computes: &str) -> Result<Vec<u8>> {
    match stem {
        "02-block-hash" => block_hash(input),
        "02-part-set-header" => part_set_case(input),
        "02-last-commit-hash" => last_commit_hash(input),
        "02-data-hash" => data_hash(input),
        "02-last-results-hash" => last_results_hash(input),
        "02-application-hash" => application_hash(input),
        "02-validators-hash" => validators_hash(input),
        "02-consensus-hash" => consensus_hash(input),
        _ => Err(format!("no chapter 02 dispatcher for {stem}")),
    }
}
