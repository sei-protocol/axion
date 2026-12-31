//! The `block_info/*` misc rows that every Giga road block writes into FlatKV
//! state (chapter 02, 2.6.1), plus the `evmonly` module keys that remain.

use alloy_primitives::U256;
use axion_state_layout::flat::Write;

/// The misc store holding `chain_id` and `genesis_alloc`.
pub const EVMONLY_STORE: &str = "evmonly";
/// The row holding the chain's EVM chain ID as 8 big-endian bytes, written
/// with every block.
pub const CHAIN_ID_KEY: &[u8] = b"chain_id";
/// The row holding the digest of the alloc a chain started with, written
/// with its initial height's block.
pub const GENESIS_ALLOC_KEY: &[u8] = b"genesis_alloc";

/// The misc store holding the four per-block info rows.
pub const BLOCK_INFO_STORE: &str = "block_info";
pub const BASE_FEE_KEY: &[u8] = b"base_fee";
pub const GAS_USED_KEY: &[u8] = b"gas_used";
pub const GAS_LIMIT_KEY: &[u8] = b"gas_limit";
pub const SCHEDULED_BASE_FEES_KEY: &[u8] = b"scheduled_base_fees";

pub const BLOCK_INFO_VERSION: u8 = 0;
pub const MAX_BASE_FEE_LAG: usize = 16;

/// Serializes `base_fee` as `0x00 || be256(base_fee)` (33 bytes).
pub fn encode_base_fee(fee: &U256) -> Vec<u8> {
    let mut out = Vec::with_capacity(33);
    out.push(BLOCK_INFO_VERSION);
    out.extend_from_slice(&fee.to_be_bytes::<32>());
    out
}

/// Serializes a gas counter (`gas_used` or `gas_limit`) as `0x00 || be64(gas)`
/// (9 bytes).
pub fn encode_gas(gas: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(9);
    out.push(BLOCK_INFO_VERSION);
    out.extend_from_slice(&gas.to_be_bytes());
    out
}

/// Serializes the scheduled base fees (`base_fees[1..]`) as `0x00` followed by
/// each fee as 32 big-endian bytes.
pub fn encode_scheduled_base_fees(fees: &[U256]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 32 * fees.len());
    out.push(BLOCK_INFO_VERSION);
    for fee in fees {
        out.extend_from_slice(&fee.to_be_bytes::<32>());
    }
    out
}

/// Decodes a `block_info/base_fee` payload (after stripping the 9-byte FlatKV
/// value header).
pub fn decode_base_fee(value: &[u8]) -> Option<U256> {
    if value.len() != 33 || value[0] != BLOCK_INFO_VERSION {
        return None;
    }
    Some(U256::from_be_slice(&value[1..]))
}

/// Decodes a `block_info/gas_used` or `block_info/gas_limit` payload (after
/// stripping the 9-byte FlatKV value header).
pub fn decode_gas(value: &[u8]) -> Option<u64> {
    if value.len() != 9 || value[0] != BLOCK_INFO_VERSION {
        return None;
    }
    Some(u64::from_be_bytes(value[1..9].try_into().ok()?))
}

/// Decodes a `block_info/scheduled_base_fees` payload (after stripping the
/// 9-byte FlatKV value header), requiring 1 to [`MAX_BASE_FEE_LAG`] entries.
pub fn decode_scheduled_base_fees(value: &[u8]) -> Option<Vec<U256>> {
    if value.first() != Some(&BLOCK_INFO_VERSION) {
        return None;
    }
    let body = &value[1..];
    let (chunks, rem) = body.as_chunks::<32>();
    if !rem.is_empty() || !(1..=MAX_BASE_FEE_LAG).contains(&chunks.len()) {
        return None;
    }
    Some(chunks.iter().map(|c| U256::from_be_bytes(*c)).collect())
}

/// Builds the four logical `block_info` writes for a road block.
/// `scheduled` is entries `1..=k` of the base fee schedule.
pub fn block_info_writes(
    base_fee: &U256,
    gas_used: u64,
    gas_limit: u64,
    scheduled: &[U256],
) -> Vec<Write> {
    vec![
        Write {
            key: BASE_FEE_KEY.to_vec(),
            value: Some(encode_base_fee(base_fee)),
        },
        Write {
            key: GAS_USED_KEY.to_vec(),
            value: Some(encode_gas(gas_used)),
        },
        Write {
            key: GAS_LIMIT_KEY.to_vec(),
            value: Some(encode_gas(gas_limit)),
        },
        Write {
            key: SCHEDULED_BASE_FEES_KEY.to_vec(),
            value: Some(encode_scheduled_base_fees(scheduled)),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_block_info_encodings() {
        let base_fee = U256::from(1_000_000_000u64);
        let sched = [U256::from(1_006_000_000u64), U256::MAX];
        assert_eq!(decode_base_fee(&encode_base_fee(&base_fee)), Some(base_fee));
        assert_eq!(decode_gas(&encode_gas(21_000)), Some(21_000));
        assert_eq!(decode_gas(&encode_gas(u64::MAX)), Some(u64::MAX));
        assert_eq!(
            decode_scheduled_base_fees(&encode_scheduled_base_fees(&sched)),
            Some(sched.to_vec())
        );
    }

    #[test]
    fn rejects_invalid_version_and_lengths() {
        let mut bf = encode_base_fee(&U256::ZERO);
        bf[0] = 1;
        assert_eq!(decode_base_fee(&bf), None);
        assert_eq!(decode_base_fee(&[0; 32]), None);

        let mut g = encode_gas(0);
        g[0] = 1;
        assert_eq!(decode_gas(&g), None);
        assert_eq!(decode_gas(&[0; 8]), None);

        assert_eq!(decode_scheduled_base_fees(&[0]), None);
        assert_eq!(decode_scheduled_base_fees(&[0; 1 + 32 * 17]), None);
        assert_eq!(decode_scheduled_base_fees(&[0; 1 + 31]), None);
    }
}
