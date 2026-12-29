//! Delegating, unbonding and redelegating stake, as sei-chain's
//! `delegation.go` does.

use alloy_primitives::{Address, I256, U256};
use axion_engine::NativeState;

use super::dec::{self, Wide};
use super::endblock::DEGRADED;
use super::storage::{
    at, Queue, StagedDelegation, StakingStore, UnbondingEntry, Validator, RQ_CREATION_HEIGHT,
    RQ_DELEGATOR, RQ_DST_VALIDATOR, RQ_INITIAL_BALANCE, RQ_SHARES_DST, RQ_SRC_VALIDATOR,
    STATUS_BONDED, STATUS_UNBONDED, STATUS_UNBONDING,
};
use super::{bonded_escrow, consensus_power, not_bonded_escrow};
use crate::params;
use crate::solstorage::address_key;

pub const ERR_NO_VALIDATOR_FOUND: &str = "validator does not exist";
pub const ERR_NO_DELEGATION: &str = "no delegation for (address, validator) tuple";
const ERR_NOT_ENOUGH_SHARES: &str = "not enough delegation shares";
const ERR_INVALID_SHARES: &str = "invalid shares amount";
const ERR_EX_RATE_INVALID: &str = "cannot delegate to validators with invalid (zero) ex-rate";
const ERR_EXCEED_MAX_VOTING_POWER: &str =
    "validator's voting power ratio would exceed the max allowed ratio";
const ERR_MAX_UNBONDING_ENTRIES: &str =
    "too many unbonding delegation entries for (delegator, validator) tuple";
const ERR_MAX_REDELEGATION_ENTRIES: &str =
    "too many redelegation entries for (delegator, src-validator, dst-validator) tuple";
const ERR_SELF_REDELEGATION: &str = "cannot redelegate to the same validator";
const ERR_BAD_REDELEGATION_VALIDATOR: &str = "redelegation validator does not exist";
const ERR_TRANSITIVE_REDELEGATION: &str = "redelegation to this validator already in progress; first redelegation to this validator must complete before next redelegation";
pub const ERR_TINY_REDELEGATION_AMOUNT: &str =
    "too few tokens to redelegate (truncates to zero tokens)";
pub const ERR_ESCROW_SHORT: &str = "escrow holds less than the transfer";
const ERR_BALANCE_OVERFLOW: &str = "transfer would overflow the recipient's balance";
pub const ERR_INVALID_TRANSITION: &str = "invalid validator status transition";
pub const ERR_INVALID_STATUS: &str = "invalid validator status";

/// The block a staking operation runs in, its time in nanoseconds.
#[derive(Debug, Clone, Copy)]
pub struct Block {
    pub number: u64,
    pub now: u64,
    pub gas_limit: u64,
    /// The epoch the block is in, when the block knows it.
    pub epoch: Option<u64>,
    /// The epoch the block closes, when it closes one.
    pub closing_epoch: Option<u64>,
}

/// Delegates `amount` from `from` to `v`, or from the escrow of a validator
/// with status `token_src` when `from` is zero, and returns the shares issued.
#[allow(clippy::too_many_arguments)]
pub fn delegate(
    block: Block,
    st: &mut StakingStore<'_>,
    params: &params::Staking,
    bonded_power: I256,
    delegator: Address,
    op: Address,
    v: &mut Validator,
    amount: U256,
    token_src: u8,
    from: Address,
) -> Result<U256, String> {
    check_delegation(block, bonded_power, params, v, amount)?;
    let (shares, found) = st.delegation(delegator, op);
    if found {
        st.hooks
            .before_delegation_shares_modified(st.s.state, block.number, delegator, op)?;
    } else {
        st.hooks
            .before_delegation_created(st.s.state, block.number, delegator, op)?;
    }
    let dst = escrow_of(v.status)?;
    let from = if from.is_zero() {
        escrow_of(token_src)?
    } else {
        from
    };
    transfer(st.s.state, from, dst, amount)?;
    let issued = st.add_tokens_from_delegation(op, v, amount)?;
    st.set_delegation(delegator, op, shares.wrapping_add(issued));
    st.hooks
        .after_delegation_modified(st.s.state, block.number, delegator, op)?;
    Ok(issued)
}

/// Checks that `v` may take `amount` more tokens when the bonded set has
/// `bonded_power`.
pub fn check_delegation(
    block: Block,
    bonded_power: I256,
    params: &params::Staking,
    v: &Validator,
    amount: U256,
) -> Result<(), String> {
    if v.invalid_ex_rate() {
        return Err(ERR_EX_RATE_INVALID.into());
    }
    check_voting_power_ratio(block, bonded_power, params, v, amount)
}

fn check_voting_power_ratio(
    block: Block,
    bonded_power: I256,
    params: &params::Staking,
    v: &Validator,
    amount: U256,
) -> Result<(), String> {
    let new_total = bonded_power.saturating_add(I256::from_raw(consensus_power(amount)));
    // Staking writes its genesis inside the chain's first block, where nothing
    // is bonded yet and every genesis validator would be all of the power.
    if block.number == 0 || bonded_power.is_zero() || !new_total.is_positive() {
        return Ok(());
    }
    let new_total = Wide::from(new_total.into_raw());
    if new_total < Wide::from(params.max_voting_power_enforcement_threshold) {
        return Ok(());
    }
    let power = (Wide::from(v.tokens) + Wide::from(amount)) / Wide::from(super::POWER_REDUCTION);
    let one = Wide::from(dec::ONE);
    let ratio = dec::quo(power * one, new_total * one);
    if ratio > Wide::from(params.max_voting_power_ratio) {
        return Err(format!(
            "{ERR_EXCEED_MAX_VOTING_POWER}: {ratio}, max {}",
            params.max_voting_power_ratio
        ));
    }
    Ok(())
}

/// `op` and the shares of `delegator`'s delegation to it that `amount` tokens
/// are, which staged operations must not already take.
pub fn validate_unbond_amount(
    st: &mut StakingStore<'_>,
    delegator: Address,
    op: Address,
    amount: U256,
) -> Result<(Validator, U256), String> {
    let v = validator(st, op, ERR_NO_VALIDATOR_FOUND)?;
    let (delegated, found) = st.delegation(delegator, op);
    if !found {
        return Err(ERR_NO_DELEGATION.into());
    }
    let shares = v.shares_from_tokens(amount)?;
    let staged = st.staged_delegation(delegator, op).shares_out;
    match delegated.checked_sub(staged) {
        Some(free) if shares <= Wide::from(free) => Ok((v, shares.wrapping_to())),
        _ => Err(ERR_INVALID_SHARES.into()),
    }
}

/// Checks that `delegator` may begin one more unbonding from `op`.
pub fn check_unbonding_entries(
    st: &mut StakingStore<'_>,
    params: &params::Staking,
    delegator: Address,
    op: Address,
    staged: &StagedDelegation,
) -> Result<(), String> {
    let entries = st
        .unbonding_entry_count(delegator, op)
        .wrapping_add(staged.undelegations);
    if entries >= u64::from(params.max_entries) {
        return Err(ERR_MAX_UNBONDING_ENTRIES.into());
    }
    Ok(())
}

/// Checks that `delegator` may redelegate from `src` to `dst`, and returns
/// both validators.
pub fn check_redelegation(
    st: &mut StakingStore<'_>,
    delegator: Address,
    src: Address,
    dst: Address,
    staged: &StagedDelegation,
) -> Result<(Validator, Validator), String> {
    if src == dst {
        return Err(ERR_SELF_REDELEGATION.into());
    }
    let dst_validator = validator(st, dst, ERR_BAD_REDELEGATION_VALIDATOR)?;
    let src_validator = validator(st, src, ERR_BAD_REDELEGATION_VALIDATOR)?;
    if !st.receiving_redelegations(src, delegator).is_zero() || staged.redelegations_in > 0 {
        return Err(ERR_TRANSITIVE_REDELEGATION.into());
    }
    Ok((src_validator, dst_validator))
}

/// Checks that `delegator` may begin one more redelegation from `src` to
/// `dst`.
pub fn check_redelegation_entries(
    st: &mut StakingStore<'_>,
    params: &params::Staking,
    delegator: Address,
    src: Address,
    dst: Address,
    staged: &StagedDelegation,
) -> Result<(), String> {
    let entries = Wide::from(st.redelegation_entry_count(delegator, src, dst))
        + Wide::from(staged.redelegations_out);
    if entries >= Wide::from(params.max_entries) {
        return Err(ERR_MAX_REDELEGATION_ENTRIES.into());
    }
    Ok(())
}

/// Removes `shares` of `delegator`'s delegation to `op`, and `op` itself once
/// it is vacant, and returns the tokens they were worth.
fn unbond(
    block: Block,
    st: &mut StakingStore<'_>,
    delegator: Address,
    op: Address,
    shares: U256,
) -> Result<U256, String> {
    let (delegated, found) = st.delegation(delegator, op);
    if !found {
        return Err(ERR_NO_DELEGATION.into());
    }
    st.hooks
        .before_delegation_shares_modified(st.s.state, block.number, delegator, op)?;
    let Some(remaining) = delegated.checked_sub(shares) else {
        return Err(format!("{ERR_NOT_ENOUGH_SHARES}: {delegated}"));
    };
    let mut v = validator(st, op, ERR_NO_VALIDATOR_FOUND)?;
    if remaining.is_zero() {
        st.hooks
            .before_delegation_removed(st.s.state, delegator, op);
        st.remove_delegation(delegator, op);
    } else {
        st.set_delegation(delegator, op, remaining);
        // Restart this delegation at the exchange rate before the burn,
        // matching the order of sei-chain's unbond.
        st.hooks
            .after_delegation_modified(st.s.state, block.number, delegator, op)?;
    }
    let amount = st.remove_delegation_shares(op, &mut v, shares)?;
    remove_if_vacant(st, op, &v)?;
    Ok(amount)
}

/// Unbonds `shares` of `delegator`'s delegation to `op` into an unbonding
/// entry, and returns its tokens and completion time.
pub fn undelegate(
    block: Block,
    st: &mut StakingStore<'_>,
    params: &params::Staking,
    delegator: Address,
    op: Address,
    shares: U256,
) -> Result<(U256, u64), String> {
    let v = validator(st, op, ERR_NO_VALIDATOR_FOUND)?;
    let amount = unbond(block, st, delegator, op, shares)?;
    if v.bonded() {
        transfer(st.s.state, bonded_escrow(), not_bonded_escrow(), amount)?;
    }
    let completion_time = st
        .queue(Queue::UNBONDING)
        .clamp(block.now.wrapping_add(params.unbonding_time));
    st.append_unbonding_entry(
        delegator,
        op,
        &UnbondingEntry {
            creation_height: block.number,
            completion_time,
            initial_balance: amount,
            balance: amount,
        },
    );
    let e = st.queue(Queue::UNBONDING).push(completion_time)?;
    st.set_unbonding_queue_entry(e, delegator, op);
    Ok((amount, completion_time))
}

/// Moves `shares` of `delegator`'s delegation from `src` to `dst`, and returns
/// its tokens and the time it completes, 0 when it completed at once.
#[allow(clippy::too_many_arguments)]
pub fn redelegate(
    block: Block,
    st: &mut StakingStore<'_>,
    params: &params::Staking,
    bonded_power: I256,
    delegator: Address,
    src: Address,
    dst: Address,
    shares: U256,
) -> Result<(U256, u64), String> {
    let (src_validator, mut dst_validator) =
        check_redelegation(st, delegator, src, dst, &StagedDelegation::default())?;
    let amount = unbond(block, st, delegator, src, shares)?;
    if amount.is_zero() {
        return Err(ERR_TINY_REDELEGATION_AMOUNT.into());
    }
    let shares_dst = delegate(
        block,
        st,
        params,
        bonded_power,
        delegator,
        dst,
        &mut dst_validator,
        amount,
        src_validator.status,
        Address::ZERO,
    )?;
    let Some((completion_time, creation_height)) = redelegation_begin_info(block, st, params, src)
    else {
        return Ok((amount, 0));
    };
    let completion_time = st.queue(Queue::REDELEGATION).clamp(completion_time);
    let e = st.queue(Queue::REDELEGATION).push(completion_time)?;
    let s = &mut st.s;
    s.set_address_at(at(e, RQ_DELEGATOR), RQ_DELEGATOR.1, delegator);
    s.set_u64(
        at(e, RQ_CREATION_HEIGHT),
        RQ_CREATION_HEIGHT.1,
        creation_height,
    );
    s.set_address_at(at(e, RQ_SRC_VALIDATOR), RQ_SRC_VALIDATOR.1, src);
    s.set_address_at(at(e, RQ_DST_VALIDATOR), RQ_DST_VALIDATOR.1, dst);
    s.set_u256(at(e, RQ_INITIAL_BALANCE), amount);
    s.set_u256(at(e, RQ_SHARES_DST), shares_dst);
    let entries = st.redelegation_entry_count(delegator, src, dst);
    st.set_redelegation_entry_count(delegator, src, dst, entries.wrapping_add(U256::from(1)));
    let received = st.receiving_redelegations(dst, delegator);
    st.set_receiving_redelegations(dst, delegator, received.wrapping_add(U256::from(1)));
    Ok((amount, completion_time))
}

/// When a redelegation out of `src` completes and the height it counts from,
/// or `None` when it completes at once.
fn redelegation_begin_info(
    block: Block,
    st: &mut StakingStore<'_>,
    params: &params::Staking,
    src: Address,
) -> Option<(u64, u64)> {
    match st.validator(src) {
        None => Some((block.now.wrapping_add(params.unbonding_time), block.number)),
        Some(v) if v.status == STATUS_BONDED => {
            Some((block.now.wrapping_add(params.unbonding_time), block.number))
        }
        Some(v) if v.status == STATUS_UNBONDING => Some((v.unbonding_time, v.unbonding_height)),
        Some(_) => None,
    }
}

/// Deletes `op` when it is unbonded with no shares left and no staged
/// operation moves stake to it.
pub fn remove_if_vacant(
    st: &mut StakingStore<'_>,
    op: Address,
    v: &Validator,
) -> Result<(), String> {
    if v.status != STATUS_UNBONDED || !v.delegator_shares.is_zero() || st.staged_inbound(op) > 0 {
        return Ok(());
    }
    remove_validator(st, op, v)
}

/// Removes `op` if it is vacant, reporting rather than returning a failure.
pub fn remove_if_vacant_reporting(
    st: &mut StakingStore<'_>,
    op: Address,
    failures: &mut Vec<String>,
) {
    let Some(v) = st.validator(op) else {
        return;
    };
    let snap = st.s.state.snapshot();
    if let Err(e) = remove_if_vacant(st, op, &v) {
        st.s.state.revert_to(snap);
        failures.push(format!("{DEGRADED}: vacant validator {op} kept: {e}"));
    }
}

/// Deletes `op`, which must be unbonded and hold no tokens.
pub fn remove_validator(
    st: &mut StakingStore<'_>,
    op: Address,
    v: &Validator,
) -> Result<(), String> {
    if v.status != STATUS_UNBONDED || !v.tokens.is_zero() {
        return Err(format!(
            "{ERR_INVALID_TRANSITION}: removing {op} with status {} and {} tokens",
            v.status, v.tokens
        ));
    }
    if v.ranked {
        st.power_remove(op, consensus_power(v.tokens))?;
    }
    st.clear_pending_commission(op);
    st.set_validator_by_pubkey(v.consensus_pubkey, Address::ZERO);
    StakingStore::validator_set().remove(&mut st.s, address_key(op));
    st.delete_validator(op).map_err(|e| e.0)?;
    st.hooks.after_validator_removed(st.s.state, op)
}

fn validator(st: &mut StakingStore<'_>, op: Address, missing: &str) -> Result<Validator, String> {
    st.validator(op).ok_or_else(|| format!("{missing}: {op}"))
}

/// The escrow holding the tokens of a validator with `status`.
fn escrow_of(status: u8) -> Result<Address, String> {
    match status {
        STATUS_BONDED => Ok(bonded_escrow()),
        STATUS_UNBONDED | STATUS_UNBONDING => Ok(not_bonded_escrow()),
        _ => Err(format!("{ERR_INVALID_STATUS}: {status}")),
    }
}

/// Moves `amount` from `from` to `to`, checking both balances first.
pub fn transfer(
    state: &mut dyn NativeState,
    from: Address,
    to: Address,
    amount: U256,
) -> Result<(), String> {
    if from == to || amount.is_zero() {
        return Ok(());
    }
    if state.balance(from) < amount {
        return Err(format!(
            "{ERR_ESCROW_SHORT}: {from} holds less than {amount}"
        ));
    }
    if state.balance(to).checked_add(amount).is_none() {
        return Err(format!("{ERR_BALANCE_OVERFLOW}: {to}"));
    }
    if !state.sub_balance(from, amount) {
        return Err(format!(
            "{ERR_ESCROW_SHORT}: {from} holds less than {amount}"
        ));
    }
    state.add_balance(to, amount);
    Ok(())
}
