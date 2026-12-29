//! Staking views used by the distribution precompile.

use alloy_primitives::{Address, U256};
use axion_engine::NativeState;

use super::dec::{self, Wide};
use super::storage::{
    at, validator_base, StakingStore, STATUS_BONDED, V_COMMISSION_RATE, V_DELEGATOR_SHARES,
    V_STATUS, V_TOKENS,
};
use crate::solstorage::member_address;

/// Reports whether staking has bonded a validator set.
pub fn started(state: &mut dyn NativeState) -> bool {
    StakingStore::new(state).started()
}

/// Returns the bonded set the last EndBlock stored, in its stored order, with
/// each member's tokens and delegator shares. Fails when the stored set is
/// longer than allowed or names a validator that is not bonded.
pub fn bonded_stakes(state: &mut dyn NativeState) -> Result<Vec<(Address, U256, U256)>, String> {
    let mut st = StakingStore::new(state);
    let last = st.last_validators()?;
    let mut out = Vec::with_capacity(last.len());
    for member in last {
        let base = validator_base(member.operator);
        let status = st.s.u8(at(base, V_STATUS), V_STATUS.1);
        if status != STATUS_BONDED {
            return Err(format!(
                "bonded set member is not bonded: {} has status {}",
                member.operator, status
            ));
        }
        let tokens = st.s.u256(at(base, V_TOKENS));
        let shares = st.s.u256(at(base, V_DELEGATOR_SHARES));
        out.push((member.operator, tokens, shares));
    }
    Ok(out)
}

/// Returns how many validators `delegator` delegates to.
pub fn delegation_count(state: &mut dyn NativeState, delegator: Address) -> u64 {
    let mut st = StakingStore::new(state);
    StakingStore::delegated_validators(delegator).len(&mut st.s)
}

/// Returns `delegator`'s shares in `validator`, zero when absent.
pub fn delegation_shares(state: &mut dyn NativeState, delegator: Address, op: Address) -> U256 {
    StakingStore::new(state).delegation(delegator, op).0
}

/// Validator tokens in wei, shares and commission scaled by 1e18.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidatorStake {
    pub tokens: U256,
    pub delegator_shares: U256,
    pub commission_rate: U256,
}

/// Reads the same slots as sei-chain's ReadValidatorStake. In particular
/// the call pays for the commission rate alone, not the full commission.
pub fn read_validator_stake(state: &mut dyn NativeState, op: Address) -> Option<ValidatorStake> {
    let mut st = StakingStore::new(state);
    let v = st.validator(op)?;
    Some(ValidatorStake {
        tokens: v.tokens,
        delegator_shares: v.delegator_shares,
        commission_rate: st.s.u256(at(validator_base(op), V_COMMISSION_RATE)),
    })
}

/// The delegation's value in wei at the validator's current exchange rate.
/// An existing zero-share delegation is distinct from an absent one.
pub fn delegation_tokens(
    state: &mut dyn NativeState,
    delegator: Address,
    op: Address,
) -> Option<U256> {
    let mut st = StakingStore::new(state);
    let (shares, found) = st.delegation(delegator, op);
    if !found {
        return None;
    }
    let v = st.validator(op)?;
    Some((v.tokens_from_shares(shares) / Wide::from(dec::ONE)).wrapping_to())
}

/// Operators in staking's stored set order, stopping on a failed state read.
pub fn delegator_validators(state: &mut dyn NativeState, delegator: Address) -> Vec<Address> {
    let mut st = StakingStore::new(state);
    let ops = StakingStore::delegated_validators(delegator);
    let mut out = Vec::new();
    for i in 0..ops.len(&mut st.s) {
        if st.failed() {
            break;
        }
        out.push(member_address(ops.at(&mut st.s, i)));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::MemState;
    use crate::staking::storage::{Commission, Validator, STATUS_BONDED};

    #[test]
    fn delegation_views_keep_zero_share_members_and_truncate_to_wei() {
        let mut state = MemState::default();
        let owner = Address::repeat_byte(1);
        let op = Address::repeat_byte(2);
        let mut st = StakingStore::new(&mut state);
        let shares = U256::from(3) * dec::ONE;
        st.set_validator(
            op,
            &Validator {
                status: STATUS_BONDED,
                tokens: U256::from(5),
                delegator_shares: shares,
                ..Default::default()
            },
        );
        let rate = dec::ONE / U256::from(4);
        st.set_commission(
            op,
            &Commission {
                rate,
                ..Default::default()
            },
        );
        let v = read_validator_stake(&mut state, op).unwrap();
        assert_eq!(v.commission_rate, rate);
        assert_eq!(v.delegator_shares, shares);
        assert_eq!(delegation_tokens(&mut state, owner, op), None);
        StakingStore::new(&mut state).set_delegation(owner, op, U256::ZERO);
        assert_eq!(delegator_validators(&mut state, owner), [op]);
        assert_eq!(delegation_tokens(&mut state, owner, op), Some(U256::ZERO));
        StakingStore::new(&mut state).set_delegation(owner, op, dec::ONE);
        assert_eq!(
            delegation_tokens(&mut state, owner, op),
            Some(U256::from(1))
        );
    }
}
