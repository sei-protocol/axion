pub const MAX_VALIDATORS: usize = 100;
pub const MAX_TXS_PER_LANE_BLOCK: usize = 2000;

/// The part of the epoch parameters needed to check and retain lane blocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LaneLimits {
    range: u64,
    buffer: u64,
}

impl Default for LaneLimits {
    fn default() -> Self {
        Self {
            range: 10,
            buffer: 40,
        }
    }
}

impl LaneLimits {
    pub fn new(range: u64, buffer: u64) -> Result<Self, &'static str> {
        if !(1..=20).contains(&range) {
            return Err("lane_range_cap must be in 1..=20");
        }
        if !(range..=u64::MAX / MAX_VALIDATORS as u64).contains(&buffer) {
            return Err("invalid lane_buffer_cap");
        }
        Ok(Self { range, buffer })
    }

    pub fn range(self) -> u64 {
        self.range
    }

    pub fn buffer(self) -> u64 {
        self.buffer
    }
}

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

/// Block context of chapter 03 §3.4.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockContext {
    pub number: u64,
    /// Unix seconds: `TIMESTAMP`.
    pub timestamp: u64,
    /// Unix nanoseconds mod 2^64, which Sei precompiles read as the time.
    pub time_nanos: u64,
    pub gas_limit: u64,
    pub chain_id: u64,
    pub coinbase: [u8; 20],
    pub base_fee: [u8; 32],
    pub prevrandao: [u8; 32],
    pub parent_hash: [u8; 32],
    /// The epoch the block is in, when the block knows it.
    pub epoch: Option<u64>,
    /// The epoch the block is the last block of, when it closes one.
    pub closing_epoch: Option<u64>,
}

/// One road block: the transactions of one commit QC in canonical order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrderedBlock {
    pub context: BlockContext,
    pub txs: Vec<Vec<u8>>,
}

/// The Autobahn front-end that yields ordered blocks.
pub trait BlockSource {
    type Error: std::fmt::Debug;

    fn next_block(&mut self) -> Result<Option<OrderedBlock>, Self::Error>;
}
