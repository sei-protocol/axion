//! The state staking starts with, which a chain's first block writes.

use alloy_primitives::{Address, B256, I256, U256};
use seth_engine::NativeState;

use super::delegation::{self, Block};
use super::methods::check_amount;
use super::storage::{StakingStore, Validator, STATUS_UNBONDED};
use super::{consensus_power, set_params, ERR_STAKING_STARTED};
use crate::params;
use crate::solstorage::address_key;

const ERR_VALIDATOR_EXISTS: &str = "validator already exists for this operator";
const ERR_PUBKEY_EXISTS: &str = "validator already exists for this consensus key";
const ERR_INVALID_GENESIS: &str = "invalid genesis validator";
const ERR_GENESIS_UNBONDED: &str = "more genesis validators than max_validators bonds";
const ERR_STAKING_NOT_WRITTEN: &str = "staking's params must be written before its validators";

/// x/staking's default params as Sei sets them.
pub fn default_params() -> params::Staking {
    params::Staking {
        unbonding_time: 21 * 24 * 3_600 * 1_000_000_000,
        max_validators: 35,
        max_entries: 7,
        max_voting_power_ratio: U256::from(200_000_000_000_000_000u64),
        max_voting_power_enforcement_threshold: U256::from(1_000_000u64),
    }
}

/// Staking's params and the validators it first bonds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Genesis {
    pub params: params::Staking,
    pub validators: Vec<GenesisValidator>,
}

/// A validator staking starts with. Amounts are wei.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenesisValidator {
    pub operator: Address,
    /// The validator's ed25519 consensus key.
    pub consensus_pubkey: B256,
    pub self_delegation: U256,
    pub min_self_delegation: U256,
}

impl Genesis {
    /// Checks the params and each validator, that no two validators share an
    /// operator or a consensus key, and that the first bonded set holds every
    /// validator.
    pub fn validate(&self) -> Result<(), String> {
        self.params.validate()?;
        if self.validators.len() > self.params.max_validators as usize {
            return Err(format!(
                "{ERR_GENESIS_UNBONDED}: {} validators, max_validators {}",
                self.validators.len(),
                self.params.max_validators
            ));
        }
        for (i, v) in self.validators.iter().enumerate() {
            v.check()?;
            let earlier = &self.validators[..i];
            if earlier.iter().any(|e| e.operator == v.operator) {
                return Err(format!("{ERR_VALIDATOR_EXISTS}: {}", v.operator));
            }
            if earlier
                .iter()
                .any(|e| e.consensus_pubkey == v.consensus_pubkey)
            {
                return Err(format!("{ERR_PUBKEY_EXISTS}: {}", v.consensus_pubkey));
            }
        }
        Ok(())
    }
}

impl GenesisValidator {
    /// Requires an operator, a consensus key, a positive minimum
    /// self-delegation, and a self-delegation of whole usei, at least that
    /// minimum, worth at least one unit of consensus power.
    fn check(&self) -> Result<(), String> {
        let invalid = |why: &str| Err(format!("{ERR_INVALID_GENESIS}: {why}"));
        if self.operator.is_zero() {
            return invalid("no operator");
        }
        if self.consensus_pubkey.is_zero() {
            return invalid("no consensus key");
        }
        if self.min_self_delegation.is_zero() {
            return invalid("minimum self-delegation must be positive");
        }
        check_amount(self.self_delegation)
            .map_err(|e| format!("{ERR_INVALID_GENESIS}: self-delegation: {e}"))?;
        if self.self_delegation < self.min_self_delegation {
            return invalid("self-delegation below its minimum");
        }
        if consensus_power(self.self_delegation).is_zero() {
            return invalid("self-delegation worth no consensus power");
        }
        Ok(())
    }
}

/// Writes `genesis`'s params, then adds its validators in order.
pub fn write_genesis(
    block: Block,
    state: &mut dyn NativeState,
    genesis: &Genesis,
) -> Result<(), String> {
    set_params(state, &genesis.params)?;
    for v in &genesis.validators {
        add_genesis_validator(block, state, v)
            .map_err(|e| format!("genesis validator {}: {e}", v.operator))?;
    }
    Ok(())
}

/// Creates `g`'s validator unbonded and delegates its self-delegation from the
/// operator's balance, as a genesis `MsgCreateValidator` does. The next
/// EndBlock bonds it if it ranks among the first `max_validators`.
pub fn add_genesis_validator(
    block: Block,
    state: &mut dyn NativeState,
    g: &GenesisValidator,
) -> Result<(), String> {
    if !params::has_staking(state) {
        return Err(ERR_STAKING_NOT_WRITTEN.into());
    }
    g.check()?;
    let mut st = StakingStore::new(state);
    if st.started() {
        return Err(ERR_STAKING_STARTED.into());
    }
    if st.validator(g.operator).is_some() {
        return Err(format!("{ERR_VALIDATOR_EXISTS}: {}", g.operator));
    }
    if !st.validator_by_pubkey(g.consensus_pubkey).is_zero() {
        return Err(format!("{ERR_PUBKEY_EXISTS}: {}", g.consensus_pubkey));
    }
    let mut v = Validator {
        consensus_pubkey: g.consensus_pubkey,
        status: STATUS_UNBONDED,
        min_self_delegation: g.min_self_delegation,
        ..Validator::default()
    };
    st.set_validator(g.operator, &v);
    StakingStore::validator_set().add(&mut st.s, address_key(g.operator));
    st.set_validator_by_pubkey(g.consensus_pubkey, g.operator);
    st.power_insert(g.operator, U256::ZERO);
    let params = st.params();
    let bonded = I256::from_raw(st.last_total_power());
    delegation::delegate(
        block,
        &mut st,
        &params,
        bonded,
        g.operator,
        g.operator,
        &mut v,
        g.self_delegation,
        STATUS_UNBONDED,
        g.operator,
    )?;
    Ok(())
}
