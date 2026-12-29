//! sei-chain's evmonly staking contract at `0x1005`.

pub mod dec;
pub mod delegation;
pub mod endblock;
mod genesis;
mod methods;
mod query;
mod reads;
pub mod staged;
pub mod storage;
mod validator;

#[cfg(feature = "zero-downtime-upgrades")]
use alloy_primitives::B256;
use alloy_primitives::{address, keccak256, Address, U256};
use axion_engine::NativeState;

use crate::params;

pub use delegation::Block;
pub use endblock::end_block;
pub(crate) use endblock::end_block_with_hooks;
pub(crate) use genesis::write_genesis_with_hooks;
pub use genesis::{
    add_genesis_validator, default_params, write_genesis, Genesis, GenesisValidator,
};
pub(crate) use methods::run_with_creation_policy;
pub use methods::{required_gas, run};
pub use reads::{
    bonded_stakes, delegation_count, delegation_shares, delegation_tokens, delegator_validators,
    read_validator_stake, started, ValidatorStake,
};
pub use storage::BondedValidator;

pub const ADDRESS: Address = address!("0000000000000000000000000000000000001005");

/// The wei in one usei.
pub const WEI_PER_USEI: U256 = U256::from_limbs([1_000_000_000_000, 0, 0, 0]);

/// The wei in one consensus power unit: 1 SEI.
pub const POWER_REDUCTION: U256 = U256::from_limbs([1_000_000_000_000_000_000, 0, 0, 0]);

/// The consensus power `tokens` wei carry.
pub fn consensus_power(tokens: U256) -> U256 {
    tokens / POWER_REDUCTION
}

/// The bonded set the last EndBlock stored, in the order it ranked them, or
/// none before staking has bonded a set. It fails when the stored set does not
/// add up.
pub fn bonded_validators(state: &mut dyn NativeState) -> Result<Vec<BondedValidator>, String> {
    endblock::bonded_validators(&mut storage::StakingStore::new(state))
}

/// The latest epoch snapshot: the bonded set as it will be once the
/// operations staged by that epoch's end take effect, in the order it ranks
/// them, or none before the first snapshot. It fails when the stored
/// set does not add up.
pub fn epoch_validators(state: &mut dyn NativeState) -> Result<Vec<BondedValidator>, String> {
    storage::StakingStore::new(state).epoch_validators()
}

/// The 32-byte consensus key registered for validator operator `op`, or zero
/// when `op` is not a registered validator.
#[cfg(feature = "zero-downtime-upgrades")]
pub fn consensus_pubkey(state: &mut dyn NativeState, op: Address) -> B256 {
    storage::StakingStore::new(state).consensus_pubkey(op)
}

/// Writes `p` as the params precompile's staking params and as the params
/// staking applies, for genesis. It fails once staking has bonded a set.
pub fn set_params(state: &mut dyn NativeState, p: &params::Staking) -> Result<(), String> {
    if storage::StakingStore::new(state).started() {
        return Err(ERR_STAKING_STARTED.into());
    }
    params::write_staking(state, p)?;
    storage::StakingStore::new(state).adopt_params();
    Ok(())
}

const ERR_STAKING_STARTED: &str = "staking has bonded a set";

/// The account holding the tokens of bonded validators.
pub fn bonded_escrow() -> Address {
    escrow("bonded")
}

/// The account holding the tokens of staged delegations.
pub fn staged_escrow() -> Address {
    escrow("staged")
}

/// The account holding the tokens of unbonded and unbonding validators.
pub fn not_bonded_escrow() -> Address {
    escrow("not_bonded")
}

fn escrow(name: &str) -> Address {
    let mut preimage = b"sei.evmonly.escrow".to_vec();
    preimage.extend_from_slice(ADDRESS.as_slice());
    preimage.extend_from_slice(name.as_bytes());
    Address::from_slice(&keccak256(preimage)[12..])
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
