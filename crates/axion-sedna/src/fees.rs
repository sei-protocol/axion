//! Fee quotes for canonical Sedna bundles. Only verified bundles can be charged.
use sha2::{Digest, Sha256};

use crate::Bundle;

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

impl Bundle {
    /// Charge in wei, or None if the bid does not cover these resources.
    /// This is separate from EVM execution. Call after wire validation.
    pub fn fee(&self, base_fee: u128) -> Option<u128> {
        let bytes = self.encoded_len() as u128;
        let pre = &self.header.pre;
        let bid = u128::from(pre.fee_per_byte) * bytes;
        let ops = u128::from(pre.decode_ops(self.symbols.len()));
        let units =
            bytes * WIRE_GAS_PER_BYTE + ops.div_ceil(OPS_PER_GAS) + u128::from(pre.gas_limit);
        let floor = base_fee.max(1).checked_mul(units)?;
        (pre.fee_per_byte >= MIN_FEE_PER_BYTE && bid >= floor).then_some(bid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{build_bundles, SendParams, Variant};
    use ed25519_dalek::SigningKey;

    #[test]
    fn deposit_and_bid_are_specific_to_work_and_network() {
        let params = SendParams {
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
    }
}
