//! Staking's calls into F1. Hooks only run on networks with distribution
//! configured and after its genesis has installed the params.

use alloy_primitives::Address;
use axion_engine::NativeState;

use super::storage::DistributionStore;
use crate::params;

/// Staking drops failed staged operations and reverts their state. A hook
/// failure must survive that rollback and fail the entire block.
pub(crate) struct Hooks {
    enabled: bool,
    gov_enabled: bool,
    pub(crate) first_error: Option<String>,
}

impl Hooks {
    pub(crate) fn new(enabled: bool) -> Self {
        Self {
            enabled,
            gov_enabled: false,
            first_error: None,
        }
    }

    pub(crate) fn with_gov(mut self, gov_enabled: bool) -> Self {
        self.gov_enabled = gov_enabled;
        self
    }

    fn active(&self, state: &mut dyn NativeState) -> bool {
        // A chain with staking alone must not incur an extra storage read.
        self.enabled && params::has_distribution(state)
    }

    fn record(&mut self, name: &str, result: Result<(), String>) -> Result<(), String> {
        result.inspect_err(|e| {
            self.first_error
                .get_or_insert_with(|| format!("{name} hook: {e}"));
        })
    }

    pub(crate) fn after_validator_created(&self, state: &mut dyn NativeState, op: Address) {
        if self.active(state) {
            DistributionStore::new(state).initialize_validator(op);
        }
    }

    pub(crate) fn before_delegation_created(
        &mut self,
        state: &mut dyn NativeState,
        height: u64,
        delegator: Address,
        op: Address,
    ) -> Result<(), String> {
        if self.active(state) {
            let mut s = DistributionStore::new(state);
            if s.settlement_offset().is_some() {
                self.record(
                    "BeforeDelegationCreated",
                    s.before_change(height, op, delegator, false),
                )?;
            } else {
                let result = s
                    .validator_stake(op)
                    .and_then(|v| s.increment_validator_period(op, v.tokens));
                self.record("BeforeDelegationCreated", result.map(|_| ()))?;
            }
        }
        if self.gov_enabled {
            crate::gov::freeze_delegation(state, delegator, op);
        }
        Ok(())
    }

    pub(crate) fn before_delegation_shares_modified(
        &mut self,
        state: &mut dyn NativeState,
        height: u64,
        delegator: Address,
        op: Address,
    ) -> Result<(), String> {
        if self.active(state) {
            let mut s = DistributionStore::new(state);
            if s.settlement_offset().is_some() {
                self.record(
                    "BeforeDelegationSharesModified",
                    s.before_change(height, op, delegator, true),
                )?;
            } else {
                let result = s.withdraw_delegation_rewards(height, op, delegator);
                self.record("BeforeDelegationSharesModified", result.map(|_| ()))?;
            }
        }
        if self.gov_enabled {
            crate::gov::freeze_delegation(state, delegator, op);
        }
        Ok(())
    }

    pub(crate) fn before_delegation_removed(
        &mut self,
        state: &mut dyn NativeState,
        delegator: Address,
        op: Address,
    ) {
        if self.gov_enabled {
            crate::gov::freeze_delegation(state, delegator, op);
        }
    }

    pub(crate) fn after_delegation_modified(
        &mut self,
        state: &mut dyn NativeState,
        height: u64,
        delegator: Address,
        op: Address,
    ) -> Result<(), String> {
        if !self.active(state) {
            return Ok(());
        }
        let result = DistributionStore::new(state).initialize_delegation(height, op, delegator);
        self.record("AfterDelegationModified", result)
    }

    pub(crate) fn after_validator_removed(
        &mut self,
        state: &mut dyn NativeState,
        op: Address,
    ) -> Result<(), String> {
        if !self.active(state) {
            return Ok(());
        }
        let result = DistributionStore::new(state).remove_validator(op);
        self.record("AfterValidatorRemoved", result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::MemState;
    use crate::distribution::escrow;
    use crate::staking::staged::{stage, STAGED_REDELEGATE};
    use crate::staking::storage::{StagedOperation, StakingStore};
    use crate::staking::{self, Block, Genesis, GenesisValidator, POWER_REDUCTION};
    use alloy_primitives::U256;

    const A: Address = Address::repeat_byte(1);
    const B: Address = Address::repeat_byte(2);
    const DAO: Address = Address::repeat_byte(3);

    fn block(number: u64, closing_epoch: Option<u64>) -> Block {
        Block {
            number,
            now: number * 1_000_000_000,
            gas_limit: 30_000_000,
            epoch: Some(closing_epoch.unwrap_or_default()),
            closing_epoch,
        }
    }

    /// Two bonded operators, each with a 2 SEI self-delegation. A stages
    /// its entire stake for redelegation to B at the close of epoch 1.
    fn staged_exit() -> MemState {
        let mut state = MemState::metered();
        params::write_distribution(
            &mut state,
            &params::Distribution {
                withdraw_addr_enabled: true,
                dao_address: DAO,
            },
        )
        .unwrap();
        let stake = U256::from(2) * POWER_REDUCTION;
        let validators = [A, B]
            .into_iter()
            .map(|operator| {
                state.add_balance(operator, stake);
                GenesisValidator {
                    operator,
                    consensus_pubkey: operator.into_word(),
                    self_delegation: stake,
                    min_self_delegation: POWER_REDUCTION,
                }
            })
            .collect();
        let genesis = Genesis {
            params: staking::default_params(),
            validators,
        };
        let first = block(1, None);
        staking::write_genesis_with_hooks(first, &mut state, &genesis, true, false).unwrap();
        assert!(
            staking::end_block_with_hooks(&mut state, first, true, false)
                .unwrap()
                .is_empty()
        );
        let shares = staking::read_validator_stake(&mut state, A)
            .unwrap()
            .delegator_shares;
        let due = stage(
            first,
            &mut StakingStore::new(&mut state),
            StagedOperation {
                kind: STAGED_REDELEGATE,
                delegator: A,
                validator: A,
                dst_validator: B,
                amount: shares,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(due, 1);
        state
    }

    #[test]
    fn redelegation_pays_at_application_and_retires_dust_at_removal() {
        let mut state = staged_exit();
        let reward = U256::from(41);
        state.add_balance(escrow(), reward);
        let mut store = DistributionStore::new(&mut state);
        store.allocate(A, reward, U256::ZERO).unwrap();
        let before = store.starting_info(A, A);
        assert_eq!(before.stake, U256::from(2) * POWER_REDUCTION);

        let close = |state: &mut MemState, block| {
            assert!(staking::end_block_with_hooks(state, block, true, false)
                .unwrap()
                .is_empty());
        };
        close(&mut state, block(2, Some(0)));
        assert_eq!(state.balance(A), U256::ZERO);
        assert_eq!(
            DistributionStore::new(&mut state).starting_info(A, A),
            before
        );
        assert_eq!(staking::epoch_validators(&mut state).unwrap()[0].power, 4);

        close(&mut state, block(3, Some(1)));
        assert_eq!(state.balance(A), U256::from(40));
        assert_eq!(staking::delegator_validators(&mut state, A), [B]);
        let mut store = DistributionStore::new(&mut state);
        assert_eq!(store.starting_info(A, A).previous_period, 0);
        assert_eq!(store.starting_info(B, A).stake, before.stake);
        assert_eq!(store.starting_info(B, A).height, 3);
        assert_eq!(store.outstanding_rewards(A), U256::from(1));
        assert_eq!(state.balance(DAO), U256::ZERO);

        let mut later = block(4, Some(2));
        later.now += staking::default_params().unbonding_time;
        close(&mut state, later);
        assert!(staking::read_validator_stake(&mut state, A).is_none());
        assert_eq!(state.balance(DAO), U256::from(1));
        assert_eq!(state.balance(escrow()), U256::ZERO);
        assert_eq!(
            DistributionStore::new(&mut state).current_rewards(A).period,
            0
        );
    }

    #[test]
    fn broken_records_fail_the_real_operation_but_never_the_projection() {
        let mut state = staged_exit();
        DistributionStore::new(&mut state).delete_starting_info(A, A);
        staking::end_block_with_hooks(&mut state, block(2, Some(0)), true, false).unwrap();
        assert_eq!(staking::epoch_validators(&mut state).unwrap()[0].power, 4);
        let error =
            staking::end_block_with_hooks(&mut state, block(3, Some(1)), true, false).unwrap_err();
        assert!(
            error.starts_with("BeforeDelegationSharesModified hook:"),
            "{error}"
        );
        assert_eq!(staking::delegator_validators(&mut state, A), [A]);
    }
}
