//! The state staking starts with, which a chain's first block writes.

use alloy_primitives::{Address, B256, I256, U256};
use axion_engine::NativeState;

use super::delegation::{self, Block};
use super::storage::{Commission, Description, StakingStore, STATUS_UNBONDED};
use super::validator::{
    check_new_validator, create_validator, ERR_PUBKEY_EXISTS, ERR_VALIDATOR_EXISTS,
};
use super::{set_params, ERR_STAKING_STARTED};
use crate::params;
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
        // Off until committee members can be found without the static
        // autobahn config.
        create_validator_enabled: false,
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
    /// Requires what a createValidator call requires of its validator.
    fn check(&self) -> Result<(), String> {
        check_new_validator(
            self.operator,
            self.consensus_pubkey,
            self.self_delegation,
            self.min_self_delegation,
        )
        .map_err(|e| format!("{ERR_INVALID_GENESIS}: {e}"))
    }
}

/// Writes `genesis`'s params, then adds its validators in order.
pub fn write_genesis(
    block: Block,
    state: &mut dyn NativeState,
    genesis: &Genesis,
) -> Result<(), String> {
    write_genesis_with_hooks(block, state, genesis, false, false)
}

pub(crate) fn write_genesis_with_hooks(
    block: Block,
    state: &mut dyn NativeState,
    genesis: &Genesis,
    distribution: bool,
    gov: bool,
) -> Result<(), String> {
    set_params(state, &genesis.params)?;
    let mut st = StakingStore::with_hooks(state, distribution, gov);
    for v in &genesis.validators {
        add_validator(block, &mut st, v)
            .map_err(|e| format!("genesis validator {}: {e}", v.operator))?;
    }
    Ok(())
}

/// Creates `g`'s validator unbonded and delegates its self-delegation from the
/// operator's balance, as a genesis `MsgCreateValidator` does. The next
/// EndBlock bonds it if it ranks among the first `max_validators`. It skips
/// the gate a createValidator call passes, and gives the validator an empty
/// description and a zero commission.
pub fn add_genesis_validator(
    block: Block,
    state: &mut dyn NativeState,
    g: &GenesisValidator,
) -> Result<(), String> {
    add_validator(block, &mut StakingStore::new(state), g)
}

fn add_validator(
    block: Block,
    st: &mut StakingStore<'_>,
    g: &GenesisValidator,
) -> Result<(), String> {
    if !params::has_staking(st.s.state) {
        return Err(ERR_STAKING_NOT_WRITTEN.into());
    }
    g.check()?;
    if st.started() {
        return Err(ERR_STAKING_STARTED.into());
    }
    let mut v = create_validator(
        st,
        g.operator,
        g.consensus_pubkey,
        g.min_self_delegation,
        &Description::default(),
        &Commission::default(),
    )?;
    let params = st.params();
    let bonded = I256::from_raw(st.last_total_power());
    delegation::delegate(
        block,
        st,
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
