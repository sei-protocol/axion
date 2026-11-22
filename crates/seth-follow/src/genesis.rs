//! What seth-follow takes from a CometBFT genesis file, read as
//! sei-tendermint reads it.

use std::io::Result;
use std::path::Path;
use std::time::Duration;

use serde_json::Value;

use crate::invalid;
use seth_giga::epochs::DEFAULT_EPOCH_LENGTH;

/// `max_gas` when the genesis file has no `consensus_params`.
const DEFAULT_MAX_GAS: i64 = 100_000_000;
/// `max_gas_wanted` when the genesis file has no `consensus_params`.
const DEFAULT_MAX_GAS_WANTED: i64 = 50_000_000;

/// What a network's genesis file fixes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Genesis {
    pub gas: GasLimits,
    /// `initial_height`: the height of the first block.
    pub initial_height: u64,
    pub autobahn: AutobahnParams,
}

impl Genesis {
    pub fn read(path: &Path) -> Result<Self> {
        let doc = serde_json::from_slice(&std::fs::read(path)?).map_err(invalid)?;
        Self::parse(&doc)
    }

    fn parse(doc: &Value) -> Result<Self> {
        let initial_height = match int(&doc["initial_height"], "initial_height")? {
            0 => 1,
            height => u64::try_from(height)
                .map_err(|_| invalid(format!("initial_height is negative: {height}")))?,
        };
        Ok(Self {
            gas: GasLimits::parse(doc)?,
            initial_height,
            autobahn: AutobahnParams::parse(&doc["autobahn"])?,
        })
    }
}

/// The `autobahn` section of a genesis file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AutobahnParams {
    /// `min_road_block_interval`: the least time between two roads a member
    /// takes part in, after a burst of five. Zero sets no limit.
    pub min_road_block_interval: Duration,
    /// `epoch_length`: the roads in each epoch, a quoted count where 0
    /// selects the default.
    pub epoch_length: u64,
}

impl AutobahnParams {
    /// The parameters of a genesis file with no `autobahn` section.
    const DEFAULT: Self = Self {
        min_road_block_interval: Duration::ZERO,
        epoch_length: DEFAULT_EPOCH_LENGTH,
    };

    /// Reads the section as sei-tendermint does, with each duration a quoted
    /// count of nanoseconds.
    fn parse(section: &Value) -> Result<Self> {
        if section.is_null() {
            return Ok(Self::DEFAULT);
        }
        let view_timeout = int(&section["view_timeout"], "view_timeout")?;
        let interval = int(
            &section["min_road_block_interval"],
            "min_road_block_interval",
        )?;
        if view_timeout <= 0 {
            return Err(invalid(format!(
                "autobahn: view_timeout must be greater than 0, got {view_timeout}ns"
            )));
        }
        if interval < 0 {
            return Err(invalid(
                "autobahn: min_road_block_interval must not be negative",
            ));
        }
        if interval >= view_timeout {
            return Err(invalid(
                "autobahn: min_road_block_interval must be shorter than view_timeout",
            ));
        }
        let epoch_length = match &section["epoch_length"] {
            Value::Null => 0,
            Value::String(s) => s
                .parse()
                .map_err(|_| invalid(format!("autobahn: epoch_length is not a uint64: {s}")))?,
            v => {
                return Err(invalid(format!(
                    "autobahn: epoch_length must be a quoted uint64, got {v}"
                )))
            }
        };
        Ok(Self {
            min_road_block_interval: Duration::from_nanos(interval as u64),
            epoch_length: match epoch_length {
                0 => DEFAULT_EPOCH_LENGTH,
                n => n,
            },
        })
    }
}

/// The `consensus_params.block` gas limits a network fixes at genesis.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GasLimits {
    /// `max_gas`: the gas limit every road executes at, and the most gas a
    /// lane block's transactions may declare in total.
    pub max_gas: u64,
    /// `max_gas_wanted`: the most gas a lane block's transactions may want in
    /// total, where -1 sets no limit.
    pub max_gas_wanted: u64,
}

impl GasLimits {
    fn parse(doc: &Value) -> Result<Self> {
        let params = &doc["consensus_params"];
        let (max_gas, max_gas_wanted) = match params {
            Value::Null => (DEFAULT_MAX_GAS, DEFAULT_MAX_GAS_WANTED),
            _ => (
                int(&params["block"]["max_gas"], "max_gas")?,
                int(&params["block"]["max_gas_wanted"], "max_gas_wanted")?,
            ),
        };
        // CometBFT allows 0 and -1 (no limit), but sei-tendermint's Autobahn
        // setup refuses any max_gas that is not positive.
        let max_gas = u64::try_from(max_gas)
            .ok()
            .filter(|&gas| gas > 0)
            .ok_or_else(|| invalid(format!("Autobahn needs a positive max_gas, got {max_gas}")))?;
        let max_gas_wanted = match max_gas_wanted {
            -1 => u64::MAX,
            wanted => u64::try_from(wanted)
                .map_err(|_| invalid(format!("max_gas_wanted must be -1 or more, got {wanted}")))?,
        };
        Ok(Self {
            max_gas,
            max_gas_wanted,
        })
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
    fn reads_epoch_length_as_sei_tendermint_does() {
        let parse = |length: Value| {
            let section = json!({"view_timeout": "2000000000", "epoch_length": length});
            let p = Genesis::parse(&json!({ "autobahn": section })).ok()?;
            Some(p.autobahn.epoch_length)
        };
        let default = Genesis::parse(&json!({})).unwrap().autobahn.epoch_length;
        assert_eq!(default, DEFAULT_EPOCH_LENGTH);
        assert_eq!(parse(Value::Null), Some(DEFAULT_EPOCH_LENGTH));
        assert_eq!(parse(json!("0")), Some(DEFAULT_EPOCH_LENGTH));
        assert_eq!(parse(json!("300")), Some(300));
        assert_eq!(parse(json!(300)), None);
        assert_eq!(parse(json!("-1")), None);
    }

    #[test]
    fn reads_autobahn_params_as_sei_tendermint_does() {
        let parse = |section: Value| {
            let p = Genesis::parse(&json!({ "autobahn": section })).ok()?;
            Some(p.autobahn.min_road_block_interval.as_millis())
        };
        let ms = |v: u64, i: u64| {
            json!({"view_timeout": (v * 1_000_000).to_string(),
                   "min_road_block_interval": (i * 1_000_000).to_string()})
        };
        assert_eq!(parse(Value::Null), Some(0));
        assert_eq!(parse(ms(2000, 100)), Some(100));
        assert_eq!(parse(json!({"view_timeout": "2000000000"})), Some(0));
        assert_eq!(parse(ms(2000, 2000)), None);
        assert_eq!(parse(ms(0, 0)), None);
        assert_eq!(parse(json!({"min_road_block_interval": "1"})), None);
        let interval =
            |i: Value| json!({"view_timeout": "2000000000", "min_road_block_interval": i});
        assert_eq!(parse(interval(json!("-1"))), None);
        assert_eq!(parse(interval(json!(1))), None);
    }

    #[test]
    fn reads_initial_height_as_sei_tendermint_does() {
        let parse = |doc: Value| Genesis::parse(&doc).map(|g| g.initial_height).ok();
        assert_eq!(parse(json!({"initial_height": "5"})), Some(5));
        assert_eq!(parse(json!({"initial_height": "0"})), Some(1));
        assert_eq!(parse(json!({})), Some(1));
        assert_eq!(parse(json!({"initial_height": "-1"})), None);
        assert_eq!(parse(json!({"initial_height": 5})), None);
    }

    #[test]
    fn reads_max_gas_wanted_as_sei_tendermint_does() {
        let parse = |wanted: Value| {
            let doc =
                json!({"consensus_params": {"block": {"max_gas": "1", "max_gas_wanted": wanted}}});
            GasLimits::parse(&doc).map(|g| g.max_gas_wanted).ok()
        };
        assert_eq!(parse(json!("70000000")), Some(70_000_000));
        assert_eq!(parse(json!("-1")), Some(u64::MAX));
        assert_eq!(parse(json!(null)), Some(0));
        assert_eq!(parse(json!("-2")), None);
        assert_eq!(parse(json!(70_000_000)), None);
        let default = GasLimits::parse(&json!({})).unwrap();
        assert_eq!(default.max_gas_wanted, 50_000_000);
    }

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
