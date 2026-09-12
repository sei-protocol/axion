//! JSON rendering of a stored [`Receipt`](crate::proto::evm::Receipt).
//!
//! Mirrors `encodeReceipt` in sei-chain `giga/evmonly/rpc/receipt.go`: the on-disk record
//! carries no block hash (the executor does not know it yet), so the caller supplies the
//! Autobahn block header hash resolved at read time.

use alloy_primitives::{Address, B256, U256};
use serde_json::{json, Map, Value};

use crate::proto::evm::Receipt;

/// Big-endian minimal hex encoding used by go-ethereum's `hexutil.Uint64` / `hexutil.Big`.
pub fn hex_u64(v: u64) -> String {
    format!("0x{v:x}")
}

/// Minimal hex encoding for a 256-bit quantity (`hexutil.Big`).
pub fn hex_u256(v: U256) -> String {
    format!("0x{v:x}")
}

fn parse_address(s: &str) -> Address {
    // common.HexToAddress: tolerant parse, garbage becomes zero-padded bytes.
    s.parse()
        .unwrap_or_else(|_| Address::from_slice(&pad_left(hex_bytes(s), 20)))
}

fn parse_hash(s: &str) -> B256 {
    s.parse()
        .unwrap_or_else(|_| B256::from_slice(&pad_left(hex_bytes(s), 32)))
}

fn hex_bytes(s: &str) -> Vec<u8> {
    let s = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    let s = if s.len() % 2 == 1 {
        format!("0{s}")
    } else {
        s.to_owned()
    };
    alloy_primitives::hex::decode(s).unwrap_or_default()
}

fn pad_left(mut v: Vec<u8>, n: usize) -> Vec<u8> {
    if v.len() >= n {
        return v.split_off(v.len() - n);
    }
    let mut out = vec![0u8; n - v.len()];
    out.append(&mut v);
    out
}

/// Renders `stored` as the `eth_getTransactionReceipt` result object.
///
/// Field order is alphabetical to match Go's `map[string]any` marshalling, which is what the
/// golden corpora in `specs` were recorded from.
pub fn encode_receipt(tx_hash: B256, stored: &Receipt, block_hash: B256) -> Value {
    let logs: Vec<Value> = stored
        .logs
        .iter()
        .map(|log| {
            json!({
                "address": parse_address(&log.address),
                "topics": log.topics.iter().map(|t| parse_hash(t)).collect::<Vec<_>>(),
                "data": format!("0x{}", alloy_primitives::hex::encode(&log.data)),
                "blockNumber": hex_u64(stored.block_number),
                "transactionHash": tx_hash,
                "transactionIndex": hex_u64(stored.transaction_index as u64),
                "blockHash": block_hash,
                "logIndex": hex_u64(log.index as u64),
                "removed": false,
            })
        })
        .collect();

    let mut bloom = [0u8; 256];
    // ethtypes.Bloom.SetBytes copies right-aligned and panics if longer; stored blooms are 256 bytes.
    let src = &stored.logs_bloom;
    let n = src.len().min(256);
    bloom[256 - n..].copy_from_slice(&src[src.len() - n..]);

    let opt_addr = |s: &str| -> Value {
        if s.is_empty() {
            Value::Null
        } else {
            json!(parse_address(s))
        }
    };

    let mut m = Map::new();
    m.insert("blockHash".into(), json!(block_hash));
    m.insert("blockNumber".into(), json!(hex_u64(stored.block_number)));
    m.insert("contractAddress".into(), opt_addr(&stored.contract_address));
    m.insert(
        "cumulativeGasUsed".into(),
        json!(hex_u64(stored.cumulative_gas_used)),
    );
    m.insert(
        "effectiveGasPrice".into(),
        json!(hex_u64(stored.effective_gas_price)),
    );
    m.insert("from".into(), json!(parse_address(&stored.from)));
    m.insert("gasUsed".into(), json!(hex_u64(stored.gas_used)));
    m.insert("logs".into(), Value::Array(logs));
    m.insert(
        "logsBloom".into(),
        json!(format!("0x{}", alloy_primitives::hex::encode(bloom))),
    );
    m.insert("status".into(), json!(hex_u64(stored.status as u64)));
    m.insert("to".into(), opt_addr(&stored.to));
    m.insert("transactionHash".into(), json!(tx_hash));
    m.insert(
        "transactionIndex".into(),
        json!(hex_u64(stored.transaction_index as u64)),
    );
    m.insert("type".into(), json!(hex_u64(stored.tx_type as u64)));
    Value::Object(m)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_minimal_receipt() {
        let stored = Receipt {
            tx_type: 0,
            cumulative_gas_used: 21000,
            gas_used: 21000,
            effective_gas_price: 1_000_000_000,
            block_number: 7,
            transaction_index: 0,
            status: 1,
            from: "0x70997970C51812dc3A010C7d01b50e0d17dc79C8".into(),
            to: "0x000000000000000000000000000000000000dEaD".into(),
            ..Default::default()
        };
        let v = encode_receipt(B256::repeat_byte(1), &stored, B256::repeat_byte(2));
        assert_eq!(v["blockNumber"], "0x7");
        assert_eq!(v["contractAddress"], Value::Null);
        assert_eq!(v["to"], "0x000000000000000000000000000000000000dead");
        assert_eq!(v["logs"], json!([]));
        assert_eq!(v["logsBloom"].as_str().unwrap().len(), 2 + 512);
        assert_eq!(v["effectiveGasPrice"], "0x3b9aca00");
        let keys: Vec<_> = v.as_object().unwrap().keys().cloned().collect();
        let mut sorted = keys.clone();
        sorted.sort();
        assert_eq!(keys, sorted);
    }
}
