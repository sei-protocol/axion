//! Implements the LEGACY [FlatKV] MemIAVL node hash for history tests and
//! compatibility only. It is not an active state engine, and nothing active
//! may depend on it.

use serde_json::Value;
use seth_crypto::{lp, sha256, svarint};
use seth_types::json::{bytes, i64_value, string};

type Result<T> = std::result::Result<T, String>;

/// Computes the legacy MemIAVL node hash described by chapter 02.
pub fn node_hash(value: &Value) -> Result<Vec<u8>> {
    let mut head = svarint(i64_value(value, "height")?);
    head.extend(svarint(i64_value(value, "size")?));
    head.extend(svarint(i64_value(value, "version")?));
    if string(value, "kind")? == "leaf" {
        head.extend(lp(&bytes(value, "key")?));
        head.extend(lp(&sha256(&bytes(value, "value")?)));
    } else {
        head.extend(lp(&bytes(value, "left_hash")?));
        head.extend(lp(&bytes(value, "right_hash")?));
    }
    Ok(sha256(&head).to_vec())
}
