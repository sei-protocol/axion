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

/// Block context of chapter 03 §3.10.3; owned by the specification, filled by a front-end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockContext {
    pub number: u64,
    pub timestamp: u64,
    pub gas_limit: u64,
    pub chain_id: u64,
    pub coinbase: [u8; 20],
    pub base_fee: [u8; 32],
    pub prevrandao: [u8; 32],
    pub parent_hash: [u8; 32],
}

/// One globally ordered block: the single input of the execution core.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrderedBlock {
    pub context: BlockContext,
    pub txs: Vec<Vec<u8>>,
    pub rules: RuleSet,
}

/// A consensus front-end that yields ordered blocks (legacy Tendermint or Autobahn).
pub trait BlockSource {
    type Error: std::fmt::Debug;

    fn next_block(&mut self) -> Result<Option<OrderedBlock>, Self::Error>;
}

/// The consensus and execution era carried by a block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Era {
    Legacy,
    Giga,
}

/// The block outcome when one transaction is invalid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvalidTxPolicy {
    InvalidatesBlock,
    StatusZeroReceipt,
}

/// The destination used for transaction fees.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeeDestination {
    Coinbase,
    HoldingAddresses,
}

/// Era-specific rules the core carries as data (chapter 03 §§3.2–3.9 vs §3.10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuleSet {
    pub era: Era,
    pub invalid_tx: InvalidTxPolicy,
    pub fee_destination: FeeDestination,
    pub min_gas_price_is_block_validity: bool,
    pub block_gas_pool: bool,
    pub sei_precompiles: bool,
}

impl RuleSet {
    pub const LEGACY: Self = Self {
        era: Era::Legacy,
        invalid_tx: InvalidTxPolicy::StatusZeroReceipt,
        fee_destination: FeeDestination::HoldingAddresses,
        min_gas_price_is_block_validity: false,
        block_gas_pool: false,
        sei_precompiles: true,
    };

    pub const GIGA: Self = Self {
        era: Era::Giga,
        invalid_tx: InvalidTxPolicy::InvalidatesBlock,
        fee_destination: FeeDestination::Coinbase,
        min_gas_price_is_block_validity: true,
        block_gas_pool: true,
        sei_precompiles: false,
    };
}

/// The application hash consumes only the 32-byte store root; the engine is swappable.
pub trait StoreCommitment {
    /// The engine behind the root is swappable.
    fn store_root(&self, name: &str, entries: &[(Vec<u8>, Vec<u8>)]) -> [u8; 32];
}

#[cfg(test)]
mod tests {
    use super::{Era, FeeDestination, InvalidTxPolicy, RuleSet};

    #[test]
    fn era_rules_differ_in_every_era_specific_field() {
        assert_ne!(RuleSet::LEGACY.era, RuleSet::GIGA.era);
        assert_ne!(RuleSet::LEGACY.invalid_tx, RuleSet::GIGA.invalid_tx);
        assert_ne!(
            RuleSet::LEGACY.fee_destination,
            RuleSet::GIGA.fee_destination
        );
        assert_ne!(
            RuleSet::LEGACY.min_gas_price_is_block_validity,
            RuleSet::GIGA.min_gas_price_is_block_validity
        );
        assert_ne!(RuleSet::LEGACY.block_gas_pool, RuleSet::GIGA.block_gas_pool);
        assert_ne!(
            RuleSet::LEGACY.sei_precompiles,
            RuleSet::GIGA.sei_precompiles
        );
        assert_eq!(RuleSet::LEGACY.era, Era::Legacy);
        assert_eq!(
            RuleSet::LEGACY.invalid_tx,
            InvalidTxPolicy::StatusZeroReceipt
        );
        assert_eq!(
            RuleSet::LEGACY.fee_destination,
            FeeDestination::HoldingAddresses
        );
    }
}
