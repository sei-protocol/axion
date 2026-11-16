//! The block gas limit and chain ID of a CometBFT genesis file, read as
//! sei-tendermint reads them.

use std::io::Result;
use std::path::Path;

use serde_json::Value;

use crate::invalid;

/// `max_gas` when the genesis file has no `consensus_params`.
const DEFAULT_MAX_GAS: i64 = 100_000_000;

/// The `consensus_params.block` gas limits a network fixes at genesis.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GasLimits {
    /// `max_gas`: the gas limit every road executes at.
    pub max_gas: u64,
}

impl GasLimits {
    pub fn read(path: &Path) -> Result<Self> {
        let doc = serde_json::from_slice(&std::fs::read(path)?).map_err(invalid)?;
        Self::parse(&doc)
    }

    fn parse(doc: &Value) -> Result<Self> {
        let params = &doc["consensus_params"];
        let max_gas = match params {
            Value::Null => DEFAULT_MAX_GAS,
            _ => int(&params["block"]["max_gas"], "max_gas")?,
        };
        // CometBFT allows 0 and -1 (no limit), but sei-tendermint's Autobahn
        // setup refuses any max_gas that is not positive.
        let max_gas = u64::try_from(max_gas)
            .ok()
            .filter(|&gas| gas > 0)
            .ok_or_else(|| invalid(format!("Autobahn needs a positive max_gas, got {max_gas}")))?;
        Ok(Self { max_gas })
    }
}

/// The `chain_id` of the genesis file at `path`.
pub fn chain_id(path: &Path) -> Result<String> {
    let doc = serde_json::from_slice(&std::fs::read(path)?).map_err(invalid)?;
    chain_id_of(&doc)
}

fn chain_id_of(doc: &Value) -> Result<String> {
    doc["chain_id"]
        .as_str()
        .filter(|id| !id.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| invalid("no chain_id"))
}

/// An int64 encoded as a JSON string, where a missing field reads as 0.
fn int(v: &Value, name: &str) -> Result<i64> {
    match v {
        Value::Null => Ok(0),
        Value::String(s) => s
            .parse()
            .map_err(|_| invalid(format!("{name} is not an int64: {s}"))),
        _ => Err(invalid(format!("{name} must be a quoted int64, got {v}"))),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn reads_max_gas_as_autobahn_does() {
        let block = |max_gas: Value| json!({"consensus_params": {"block": {"max_gas": max_gas}}});
        let parse = |doc: Value| GasLimits::parse(&doc).map(|g| g.max_gas).ok();
        assert_eq!(parse(block(json!("35000000"))), Some(35_000_000));
        assert_eq!(parse(json!({})), Some(100_000_000));
        assert_eq!(parse(json!({"consensus_params": null})), Some(100_000_000));
        for bad in [
            json!("0"),
            json!("-1"),
            json!(null),
            json!(35_000_000),
            json!("3e7"),
        ] {
            assert_eq!(parse(block(bad.clone())), None, "{bad}");
        }
        assert_eq!(parse(json!({"consensus_params": {}})), None);
    }

    #[test]
    fn reads_the_chain_id() {
        let id = |doc: Value| chain_id_of(&doc).ok();
        assert_eq!(
            id(json!({"chain_id": "giga-testnet-0"})).as_deref(),
            Some("giga-testnet-0")
        );
        for bad in [json!({}), json!({"chain_id": ""}), json!({"chain_id": 1})] {
            assert_eq!(id(bad.clone()), None, "{bad}");
        }
    }
}
