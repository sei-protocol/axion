//! Fee quotes for canonical Sedna bundles. Only verified bundles can be charged.
use sha2::{Digest, Sha256};

use crate::bundle::{bundle_len, checked_pre_header};
use crate::{Bundle, PreHeader, SendParams};

/// Minimum bid in wei per wire byte. The road's base fee also prices the
/// reservation, bandwidth and elimination work, even for an incomplete ID.
pub const MIN_FEE_PER_BYTE: u64 = 1;
const WIRE_GAS_PER_BYTE: u128 = 16;
const OPS_PER_GAS: u128 = 256;

/// Quote against the applied parent. Multiple inclusions may share a
/// deposit. Only the verified subset competes for the starting balance.
#[derive(Default)]
pub struct FeeQuote {
    pub payer: [u8; 20],
    pub amount: u128,
    pub balance: u128,
}

/// Fund this dedicated address before inclusion. The ID binds the sender,
/// bid, expiry and payload commitment. An Ed25519 signature never authorizes
/// debiting the EVM transaction origin.
pub fn fee_address(chain_id: u64, tx_id: &[u8; 32]) -> [u8; 20] {
    let hash = Sha256::new()
        .chain_update(b"axion/sedna/fees/v1")
        .chain_update(chain_id.to_be_bytes())
        .chain_update(tx_id)
        .finalize();
    hash[12..].try_into().unwrap()
}

/// Wire bytes and minimum total charge for one addressed bundle.
fn fee_floor(pre: &PreHeader, rows: usize, base_fee: u128) -> Option<(u128, u128)> {
    let bytes = bundle_len(pre.symbol_len, rows) as u128;
    let ops = u128::from(pre.decode_ops(rows));
    let units = bytes * WIRE_GAS_PER_BYTE
        + ops.div_ceil(OPS_PER_GAS)
        + u128::from(pre.bundle_gas_reservation(rows));
    Some((bytes, base_fee.max(1).checked_mul(units)?))
}

impl SendParams<'_> {
    /// Least whole wei per byte covering one bundle at `base_fee`, before signing.
    /// Use [`Self::minimum_fee_per_byte_with_repairs`] if later bundles can change size.
    /// Returns None for invalid dimensions or a bid that cannot fit on the wire.
    pub fn minimum_fee_per_byte(&self, payload_len: usize, base_fee: u128) -> Option<u64> {
        // Only the dimensions and gas reservation affect the price.
        let pre = checked_pre_header(self, [0; 32], payload_len).ok()?;
        let (bytes, floor) = fee_floor(&pre, self.symbols_per_lane, base_fee)?;
        let bid = u64::try_from(floor.div_ceil(bytes)).ok()?;
        Some(bid.max(MIN_FEE_PER_BYTE))
    }

    /// Least bid covering the initial bundle and every planned repair size
    /// at `base_fee`. Set it before signing so all rounds share one transaction
    /// ID and deposit. Returns `None` if any size cannot be quoted.
    pub fn minimum_fee_per_byte_with_repairs(
        &self,
        payload_len: usize,
        base_fee: u128,
        repair_symbols_per_lane: &[usize],
    ) -> Option<u64> {
        let mut bid = self.minimum_fee_per_byte(payload_len, base_fee)?;
        for &symbols_per_lane in repair_symbols_per_lane {
            let repair = Self {
                symbols_per_lane,
                ..*self
            };
            bid = bid.max(repair.minimum_fee_per_byte(payload_len, base_fee)?);
        }
        Some(bid)
    }
}

impl Bundle {
    /// Charge in wei, or None if the bid does not cover these resources.
    /// This is separate from EVM execution. Call after wire validation.
    pub fn fee(&self, base_fee: u128) -> Option<u128> {
        let pre = &self.header.pre;
        let (bytes, floor) = fee_floor(pre, self.symbols.len(), base_fee)?;
        let bid = u128::from(pre.fee_per_byte) * bytes;
        (pre.fee_per_byte >= MIN_FEE_PER_BYTE && bid >= floor).then_some(bid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{build_bundles, build_bundles_from, Variant};
    use ed25519_dalek::SigningKey;

    #[test]
    fn deposit_and_bid_are_specific_to_work_and_network() {
        let mut params = SendParams {
            variant: Variant::Mds,
            nonce: 1,
            expiry: 10,
            fee_per_byte: 100,
            gas_limit: 21_000,
            bounty: 0,
            symbol_len: 64,
            decode_threshold: 1,
            symbols_per_lane: 1,
            lanes: &[[9; 32]],
            sigma: [7; 32],
        };
        let (id, bundles) =
            build_bundles(&SigningKey::from_bytes(&[1; 32]), &params, &[2]).unwrap();
        let bundle = &bundles[0];
        assert_ne!(fee_address(1, &id), fee_address(2, &id));
        assert_ne!(fee_address(1, &id), fee_address(1, &[0; 32]));
        assert_eq!(bundle.fee(1), Some(bundle.encode().len() as u128 * 100));
        assert_eq!(bundle.fee(2), None);
        assert_eq!(bundle.fee(u128::MAX), None);

        let base = 1_100_000_000;
        let minimum = params.minimum_fee_per_byte(1, base).unwrap();
        for bid in [minimum, minimum - 1] {
            params.fee_per_byte = bid;
            let (_, signed) =
                build_bundles(&SigningKey::from_bytes(&[1; 32]), &params, &[2]).unwrap();
            assert_eq!(signed[0].fee(base).is_some(), bid == minimum);
        }
        assert_eq!(params.minimum_fee_per_byte(1, u128::from(u64::MAX)), None);
        assert_eq!(params.minimum_fee_per_byte(1, u128::MAX), None);
    }

    #[test]
    fn sharded_bundle_prices_proportional_gas_reservation() {
        let sk = SigningKey::from_bytes(&[3; 32]);
        let payload = [0xaa; 224]; // 256 B coded message -> k = 4 at 64 B symbols
        let lanes: Vec<_> = (1..=4u8).map(|i| [i; 32]).collect();
        let mut params = SendParams {
            variant: Variant::Mds,
            nonce: 1,
            expiry: 10,
            fee_per_byte: 1,
            gas_limit: 120_000,
            bounty: 0,
            symbol_len: 64,
            decode_threshold: 4,
            symbols_per_lane: 1,
            lanes: &lanes,
            sigma: [7; 32],
        };
        let base = 1_000_000_000u128;
        let min_bid = params.minimum_fee_per_byte(payload.len(), base).unwrap();
        params.fee_per_byte = min_bid;
        let (_, bundles) = build_bundles(&sk, &params, &payload).unwrap();
        assert_eq!(bundles[0].gas_reservation(), 30_000);
        let one_fee = bundles[0].fee(base).unwrap();
        // 4 completing bundles cover at least base_fee * gas_limit in aggregate.
        assert!(one_fee * 4 >= base * u128::from(params.gas_limit));
        // Each individual bundle pays well below base_fee * full gas_limit.
        assert!(one_fee < base * u128::from(params.gas_limit));
    }

    #[test]
    fn one_bid_covers_different_repair_sizes_under_the_same_id() {
        let sk = SigningKey::from_bytes(&[3; 32]);
        let payload = [0xaa; 224];
        let mut params = SendParams {
            variant: Variant::Mds,
            nonce: 1,
            expiry: 10,
            fee_per_byte: 1,
            gas_limit: 40_000,
            bounty: 0,
            symbol_len: 64,
            decode_threshold: 4,
            symbols_per_lane: 1,
            lanes: &[[1; 32], [2; 32]],
            sigma: [7; 32],
        };
        let len = payload.len();
        let quote = |sizes: &[usize]| params.minimum_fee_per_byte_with_repairs(len, 1, sizes);
        assert_eq!(quote(&[]), Some(43));
        assert_eq!(quote(&[2, 0]), None);
        let bid = quote(&[2, 1]).unwrap();
        assert_eq!(bid, 62);
        params.fee_per_byte = bid;
        let (id, initial) = build_bundles(&sk, &params, &payload).unwrap();
        params.symbols_per_lane = 2;
        let (repair_id, repairs) = build_bundles_from(&sk, &params, &payload, 3).unwrap();
        assert_eq!(id, repair_id);
        assert!(initial.iter().chain(&repairs).all(|b| b.fee(1).is_some()));
        assert_eq!(
            params.minimum_fee_per_byte_with_repairs(len, 1, &[1]),
            Some(bid)
        );
    }
}
