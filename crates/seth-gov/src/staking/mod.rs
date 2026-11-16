//! sei-chain's evmonly staking contract at `0x1005`.

pub mod dec;
pub mod storage;

use alloy_primitives::{address, keccak256, Address, U256};

pub const ADDRESS: Address = address!("0000000000000000000000000000000000001005");

/// Holds the tokens of bonded validators.
pub fn bonded_escrow() -> Address {
    escrow(b"bonded")
}

/// Holds the tokens of unbonded and unbonding validators and the balance of
/// every unbonding entry.
pub fn not_bonded_escrow() -> Address {
    escrow(b"not_bonded")
}

fn escrow(name: &[u8]) -> Address {
    let mut preimage = b"sei.evmonly.escrow".to_vec();
    preimage.extend_from_slice(ADDRESS.as_slice());
    preimage.extend_from_slice(name);
    Address::from_slice(&keccak256(preimage)[12..])
}

/// The wei in one usei, the smallest unit an amount may hold.
pub const WEI_PER_USEI: U256 = U256::from_limbs([1_000_000_000_000, 0, 0, 0]);

/// The tokens in one unit of consensus power: one SEI.
pub const POWER_REDUCTION: U256 = U256::from_limbs([1_000_000_000_000_000_000, 0, 0, 0]);

/// The consensus power `tokens` are worth.
pub fn consensus_power(tokens: U256) -> U256 {
    tokens / POWER_REDUCTION
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escrows_are_sei_chains() {
        assert_eq!(
            bonded_escrow(),
            address!("b890ee0fa92d793d65a86d95553261ac67b9c5cb")
        );
        assert_eq!(
            not_bonded_escrow(),
            address!("65a9a583cd2776cc0460b23539cf858fa1fc32aa")
        );
    }
}
