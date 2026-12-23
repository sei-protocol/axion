//! Delegations, undelegations and redelegations staged to take effect at the
//! end of an epoch, as sei-chain's `staged.go` stages them.

use alloy_primitives::{Address, I256, U256};

use super::delegation::{
    delegate, redelegate, remove_if_vacant_reporting, transfer, undelegate, Block,
    ERR_NO_VALIDATOR_FOUND,
};
use super::endblock::{drain, Fail};
use super::storage::{Queue, StagedOperation, StakingStore};
use super::{consensus_power, staged_escrow};
use crate::params;

pub const STAGED_DELEGATE: u8 = 1;
pub const STAGED_UNDELEGATE: u8 = 2;
pub const STAGED_REDELEGATE: u8 = 3;

const ERR_UNKNOWN_STAGED_KIND: &str = "unknown staged operation kind";
const ERR_STAGED_NOT_COUNTED: &str =
    "staged operation is not counted in its delegation's staged totals";
pub const ERR_UNMETERED: &str = "staking call has no gas meter";
pub const ERR_OUT_OF_GAS: &str = "out of gas";

/// The work an epoch stages free of charge.
const STAGED_FREE_WORK: u64 = 10_000;
/// The gas of the first unit of work past the free work.
const STAGED_SURCHARGE_BASE: u64 = 100_000;
/// The units of work past the free work after which a unit's gas doubles.
const STAGED_SURCHARGE_DOUBLING: u64 = 2_000;

impl StagedOperation {
    /// The validator the operation moves stake to, if any.
    fn inbound(&self) -> Option<Address> {
        match self.kind {
            STAGED_DELEGATE => Some(self.validator),
            STAGED_REDELEGATE => Some(self.dst_validator),
            _ => None,
        }
    }

    /// The units of work the operation stages: one per delegation it changes.
    fn work(&self) -> u64 {
        if self.kind == STAGED_REDELEGATE {
            2
        } else {
            1
        }
    }

    fn validators(&self) -> Vec<Address> {
        if self.kind == STAGED_REDELEGATE {
            vec![self.validator, self.dst_validator]
        } else {
            vec![self.validator]
        }
    }
}

/// Charges the call the staging gas of `op`'s work, queues `op` to take effect
/// at the end of the next epoch, and returns that epoch.
pub fn stage(
    block: Block,
    st: &mut StakingStore<'_>,
    mut op: StagedOperation,
) -> Result<u64, String> {
    charge_staging(block, st, op.work())?;
    let next = st.current_epoch().wrapping_add(1);
    op.epoch = st.queue(Queue::STAGED).clamp(next);
    let e = st.queue(Queue::STAGED).push(op.epoch)?;
    st.set_staged_operation(e, &op);
    count_staged(st, &op);
    Ok(op.epoch)
}

pub(super) fn charge_staging(
    block: Block,
    st: &mut StakingStore<'_>,
    units: u64,
) -> Result<(), String> {
    let staged = st.staged_work();
    match st
        .s
        .state
        .use_gas(staging_gas(staged, units, block.gas_limit))
    {
        None => return Err(ERR_UNMETERED.into()),
        Some(false) => return Err(ERR_OUT_OF_GAS.into()),
        Some(true) => {}
    }
    st.set_staged_work(staged.wrapping_add(units));
    Ok(())
}

/// The gas of staging `units` more units of work after `staged` this epoch:
/// none for the free work, then a price that doubles every
/// [`STAGED_SURCHARGE_DOUBLING`] units, each unit capped at a quarter of the
/// block gas limit.
pub fn staging_gas(staged: u64, units: u64, gas_limit: u64) -> u64 {
    let ceiling = gas_limit / 4;
    (0..units).fold(0u64, |gas, i| {
        gas.wrapping_add(unit_gas(staged.wrapping_add(i), ceiling))
    })
}

fn unit_gas(staged: u64, ceiling: u64) -> u64 {
    if staged < STAGED_FREE_WORK {
        return 0;
    }
    let doublings = (staged - STAGED_FREE_WORK) / STAGED_SURCHARGE_DOUBLING;
    let mut gas = STAGED_SURCHARGE_BASE;
    let mut i = 0;
    while i < doublings && gas < ceiling {
        gas *= 2;
        i += 1;
    }
    gas.min(ceiling)
}

fn count_staged(st: &mut StakingStore<'_>, op: &StagedOperation) {
    if let Some(to) = op.inbound() {
        let n = st.staged_inbound(to);
        st.set_staged_inbound(to, n.wrapping_add(1));
    }
    match op.kind {
        STAGED_UNDELEGATE => {
            let mut staged = st.staged_delegation(op.delegator, op.validator);
            staged.shares_out = staged.shares_out.wrapping_add(op.amount);
            staged.undelegations = staged.undelegations.wrapping_add(1);
            st.set_staged_delegation(op.delegator, op.validator, &staged);
        }
        STAGED_REDELEGATE => {
            let mut staged = st.staged_delegation(op.delegator, op.validator);
            staged.shares_out = staged.shares_out.wrapping_add(op.amount);
            staged.redelegations_out = staged.redelegations_out.wrapping_add(1);
            st.set_staged_delegation(op.delegator, op.validator, &staged);
            let mut staged = st.staged_delegation(op.delegator, op.dst_validator);
            staged.redelegations_in = staged.redelegations_in.wrapping_add(1);
            st.set_staged_delegation(op.delegator, op.dst_validator, &staged);
        }
        _ => {}
    }
}

fn uncount_staged(st: &mut StakingStore<'_>, op: &StagedOperation) -> Result<(), String> {
    let to = op.inbound();
    if to.is_some_and(|to| st.staged_inbound(to) == 0) {
        return Err(ERR_STAGED_NOT_COUNTED.into());
    }
    match op.kind {
        STAGED_UNDELEGATE => {
            let mut staged = st.staged_delegation(op.delegator, op.validator);
            if staged.shares_out < op.amount || staged.undelegations == 0 {
                return Err(ERR_STAGED_NOT_COUNTED.into());
            }
            staged.shares_out -= op.amount;
            staged.undelegations -= 1;
            st.set_staged_delegation(op.delegator, op.validator, &staged);
        }
        STAGED_REDELEGATE => {
            let mut src = st.staged_delegation(op.delegator, op.validator);
            let mut dst = st.staged_delegation(op.delegator, op.dst_validator);
            if src.shares_out < op.amount || src.redelegations_out == 0 || dst.redelegations_in == 0
            {
                return Err(ERR_STAGED_NOT_COUNTED.into());
            }
            src.shares_out -= op.amount;
            src.redelegations_out -= 1;
            dst.redelegations_in -= 1;
            st.set_staged_delegation(op.delegator, op.validator, &src);
            st.set_staged_delegation(op.delegator, op.dst_validator, &dst);
        }
        _ => {}
    }
    if let Some(to) = to {
        let n = st.staged_inbound(to);
        st.set_staged_inbound(to, n - 1);
    }
    Ok(())
}

/// Carries out every operation staged for an epoch up to `ended`, in the
/// order they were staged, dropping those that fail.
pub fn apply_staged(
    block: Block,
    st: &mut StakingStore<'_>,
    params: &params::Staking,
    ended: u64,
    failures: &mut Vec<String>,
) {
    let mut bonded_power = I256::from_raw(st.last_total_power());
    drain(
        st,
        Queue::STAGED,
        ended,
        "staged",
        failures,
        None,
        |st, e, _| {
            let op = st.staged_operation(e);
            apply_staged_operation(block, st, params, &mut bonded_power, &op)
        },
        Some(drop_staged as Fail),
    );
}

fn apply_staged_operation(
    block: Block,
    st: &mut StakingStore<'_>,
    params: &params::Staking,
    bonded_power: &mut I256,
    op: &StagedOperation,
) -> Result<(), String> {
    uncount_staged(st, op)?;
    let before = bonded_power_of(st, &op.validators());
    carry_out_staged(block, st, params, *bonded_power, op)?;
    let after = bonded_power_of(st, &op.validators());
    *bonded_power = bonded_power.wrapping_add(after).wrapping_sub(before);
    Ok(())
}

fn carry_out_staged(
    block: Block,
    st: &mut StakingStore<'_>,
    params: &params::Staking,
    bonded_power: I256,
    op: &StagedOperation,
) -> Result<(), String> {
    match op.kind {
        STAGED_DELEGATE => {
            let Some(mut v) = st.validator(op.validator) else {
                return Err(format!("{ERR_NO_VALIDATOR_FOUND}: {}", op.validator));
            };
            let token_src = v.status;
            delegate(
                block,
                st,
                params,
                bonded_power,
                op.delegator,
                op.validator,
                &mut v,
                op.amount,
                token_src,
                staged_escrow(),
            )
            .map(|_| ())
        }
        STAGED_UNDELEGATE => {
            undelegate(block, st, params, op.delegator, op.validator, op.amount).map(|_| ())
        }
        STAGED_REDELEGATE => redelegate(
            block,
            st,
            params,
            bonded_power,
            op.delegator,
            op.validator,
            op.dst_validator,
            op.amount,
        )
        .map(|_| ()),
        kind => Err(format!("{ERR_UNKNOWN_STAGED_KIND}: {kind}")),
    }
}

fn bonded_power_of(st: &mut StakingStore<'_>, ops: &[Address]) -> I256 {
    ops.iter()
        .fold(I256::ZERO, |power, &op| match st.validator(op) {
            Some(v) if v.bonded() => power.wrapping_add(I256::from_raw(consensus_power(v.tokens))),
            _ => power,
        })
}

/// Settles a staged operation that failed: uncounts it, refunds a staged
/// delegation, and removes the validator it would have moved stake to once
/// that is vacant.
fn drop_staged(
    st: &mut StakingStore<'_>,
    e: U256,
    failures: &mut Vec<String>,
) -> Result<(), String> {
    let op = st.staged_operation(e);
    uncount_staged(st, &op)?;
    if op.kind == STAGED_DELEGATE {
        transfer(st.s.state, staged_escrow(), op.delegator, op.amount)?;
    }
    if let Some(to) = op.inbound() {
        remove_if_vacant_reporting(st, to, failures);
    }
    Ok(())
}
