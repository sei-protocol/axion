//! Staking's EndBlock, as sei-chain's `endblock.go` does.

use std::cmp::Ordering;
use std::collections::BTreeMap;

use alloy_primitives::{Address, U256};
use axion_engine::NativeState;

use super::dec::Wide;
use super::delegation::{
    remove_if_vacant, transfer, Block, ERR_ESCROW_SHORT, ERR_INVALID_TRANSITION,
};
use super::staged::apply_staged;
use super::storage::{
    at, BondedValidator, Queue, StakingStore, Validator, ValidatorPower, QUEUE_COMPLETION_TIME,
    RQ_DELEGATOR, RQ_DST_VALIDATOR, RQ_SRC_VALIDATOR, STATUS_BONDED, STATUS_UNBONDED,
    STATUS_UNBONDING, VQ_OPERATOR, VQ_UNBONDING_HEIGHT,
};
use super::validator::apply_commission_changes;
use super::{bonded_escrow, consensus_power, not_bonded_escrow};
use crate::params;

/// The work one EndBlock does on each queue: one unit per entry, plus one per
/// unbonding entry an unbonding queue entry pays.
pub const END_BLOCK_BUDGET: u64 = 3_000;

pub(super) const DEGRADED: &str = "stored data does not add up";
const ERR_NO_BONDED_POWER: &str = "the bonded set would have no power";
const ERR_JAILED_IN_POWER_INDEX: &str = "jailed validator in the power index";
const ERR_UNRANKED_IN_POWER_INDEX: &str = "unranked validator in the power index";
pub(super) const ERR_UNKNOWN_VALIDATOR: &str =
    "validator in the bonded set or power index does not exist";
const ERR_POWER_OVERFLOW: &str = "consensus power does not fit 64 bits";
const ERR_REDELEGATION_COUNTED: &str = "redelegation entry was not counted";

/// Closes the epoch the block closes, or before staking starts bonds its
/// genesis validators, advances the current epoch, then completes the
/// unbonding and redelegation entries whose time has come, and returns what
/// failed. Before staking's params are written it does nothing.
pub fn end_block(state: &mut dyn NativeState, block: Block) -> Vec<String> {
    end_block_with_hooks(state, block, false, false).expect("no staking hooks installed")
}

/// Preserve any hook failure even if the staking operation itself is dropped.
pub(crate) fn end_block_with_hooks(
    state: &mut dyn NativeState,
    block: Block,
    distribution: bool,
    gov: bool,
) -> Result<Vec<String>, String> {
    if !params::has_staking(state) {
        return Ok(Vec::new());
    }
    let mut st = StakingStore::with_hooks(state, distribution, gov);
    let mut failures = Vec::new();
    if let Some(epoch) = block.closing_epoch {
        close_epoch(block, &mut st, epoch, &mut failures);
    } else if !st.started() {
        let params = st.params();
        update_bonded_set_reporting(block, &mut st, &params, &mut failures);
    }
    advance_epoch(block, &mut st);
    drain(
        &mut st,
        Queue::UNBONDING,
        block.now,
        "unbonding",
        &mut failures,
        Some(&|st: &mut StakingStore<'_>, e| {
            let (delegator, op) = st.unbonding_queue_entry(e);
            st.unbonding_entry_count(delegator, op).wrapping_add(1)
        }),
        |st, e, _| complete_unbonding(block, st, e),
        None::<Fail>,
    );
    drain(
        &mut st,
        Queue::REDELEGATION,
        block.now,
        "redelegation",
        &mut failures,
        Some(&|_: &mut StakingStore<'_>, _| 1),
        |st, e, _| complete_redelegation(st, e),
        None::<Fail>,
    );
    match st.hooks.first_error {
        Some(err) => Err(err),
        None => Ok(failures),
    }
}

/// Applies the operations staged for the epoch that ends, updates the bonded
/// set, completes the validators whose unbonding has ended, adopts the params
/// precompile's staking params and snapshots the bonded set as the staged
/// operations will leave it.
fn close_epoch(block: Block, st: &mut StakingStore<'_>, epoch: u64, failures: &mut Vec<String>) {
    st.set_staged_work(0);
    let ended = st.current_epoch();
    apply_commission_changes(block, st, ended, failures);
    let params = st.params();
    apply_staged(block, st, &params, ended, failures);
    update_bonded_set_reporting(block, st, &params, failures);
    drain(
        st,
        Queue::VALIDATOR,
        block.now,
        "validator",
        failures,
        Some(&|_: &mut StakingStore<'_>, _| 1),
        |st, e, _| complete_validator_unbonding(st, e),
        None::<Fail>,
    );
    let adopted = st.adopt_params();
    if let Err(e) = snapshot_epoch(block, st, &adopted) {
        failures.push(format!(
            "{DEGRADED}: epoch {epoch}'s bonded set not snapshotted: {e}"
        ));
    }
}

/// Moves the current epoch up to the block's, or past the one it closes.
fn advance_epoch(block: Block, st: &mut StakingStore<'_>) {
    let next = match block.closing_epoch {
        Some(closing) => Some(closing.wrapping_add(1)),
        None => block.epoch,
    };
    if let Some(next) = next.filter(|&next| next > st.current_epoch()) {
        st.set_current_epoch(next);
    }
}

fn update_bonded_set_reporting(
    block: Block,
    st: &mut StakingStore<'_>,
    params: &params::Staking,
    failures: &mut Vec<String>,
) {
    if let Err(e) = update_bonded_set(block, st, params) {
        failures.push(format!("{DEGRADED}: bonded set kept as it was: {e}"));
    }
}

/// Applies the bonded set, writing nothing when it fails.
fn update_bonded_set(
    block: Block,
    st: &mut StakingStore<'_>,
    params: &params::Staking,
) -> Result<(), String> {
    let snap = st.s.state.snapshot();
    apply_bonded_set(block, st, params).inspect_err(|_| st.s.state.revert_to(snap))
}

/// Bonds the first `max_validators` validators of the power index that have
/// power, begins unbonding those of the last set no longer among them, in
/// address order, moves their tokens between the escrows, and stores the new
/// set and its total power when it differs from the last.
fn apply_bonded_set(
    block: Block,
    st: &mut StakingStore<'_>,
    params: &params::Staking,
) -> Result<(), String> {
    let last = st.last_validators()?;
    let mut last_power: BTreeMap<Address, u64> =
        last.iter().map(|v| (v.operator, v.power)).collect();
    let mut changed = false;
    let mut next = Vec::new();
    let (mut total, mut to_bonded, mut to_not_bonded) = (Wide::ZERO, Wide::ZERO, Wide::ZERO);
    let n = st.power_len();
    let mut i = 0;
    while i < n && next.len() < params.max_validators as usize {
        let op = st.power_at(i);
        let mut v = st
            .validator(op)
            .ok_or_else(|| format!("{ERR_UNKNOWN_VALIDATOR}: {op}"))?;
        if v.jailed {
            return Err(format!("{ERR_JAILED_IN_POWER_INDEX}: {op}"));
        }
        if !v.ranked {
            return Err(format!("{ERR_UNRANKED_IN_POWER_INDEX}: {op}"));
        }
        let power = consensus_power(v.tokens);
        if power.is_zero() {
            break;
        }
        let power = u64::try_from(power).map_err(|_| format!("{ERR_POWER_OVERFLOW}: {op}"))?;
        if !v.bonded() {
            bond(st, op, &mut v)?;
            to_bonded += Wide::from(v.tokens);
        }
        if last_power.remove(&op) != Some(power) {
            changed = true;
        }
        next.push(ValidatorPower {
            operator: op,
            power,
        });
        total += Wide::from(power);
        i += 1;
    }
    for op in last_power.into_keys() {
        let mut v = st
            .validator(op)
            .ok_or_else(|| format!("{ERR_UNKNOWN_VALIDATOR}: {op}"))?;
        begin_unbonding(block, st, op, &mut v, params.unbonding_time)?;
        to_not_bonded += Wide::from(v.tokens);
        changed = true;
    }
    if total.is_zero() && !last.is_empty() {
        return Err(ERR_NO_BONDED_POWER.into());
    }
    match to_bonded.cmp(&to_not_bonded) {
        Ordering::Greater => move_escrow(
            st,
            not_bonded_escrow(),
            bonded_escrow(),
            to_bonded - to_not_bonded,
        )?,
        Ordering::Less => move_escrow(
            st,
            bonded_escrow(),
            not_bonded_escrow(),
            to_not_bonded - to_bonded,
        )?,
        Ordering::Equal => {}
    }
    if changed {
        st.set_last_validators(&next);
        st.set_last_total_power(total.wrapping_to());
    }
    Ok(())
}

fn move_escrow(
    st: &mut StakingStore<'_>,
    from: Address,
    to: Address,
    amount: Wide,
) -> Result<(), String> {
    if amount > Wide::from(U256::MAX) {
        return Err(format!(
            "{ERR_ESCROW_SHORT}: {from} holds less than {amount}"
        ));
    }
    let amount = amount.wrapping_to();
    transfer(st.s.state, from, to, amount)
}

fn bond(st: &mut StakingStore<'_>, op: Address, v: &mut Validator) -> Result<(), String> {
    if v.status != STATUS_UNBONDED && v.status != STATUS_UNBONDING {
        return Err(format!(
            "{ERR_INVALID_TRANSITION}: bonding {op} with status {}",
            v.status
        ));
    }
    v.status = STATUS_BONDED;
    st.set_validator(op, v);
    Ok(())
}

/// Makes `op` unbonding until one unbonding period from now and queues its
/// completion.
fn begin_unbonding(
    block: Block,
    st: &mut StakingStore<'_>,
    op: Address,
    v: &mut Validator,
    unbonding_time: u64,
) -> Result<(), String> {
    if v.status != STATUS_BONDED {
        return Err(format!(
            "{ERR_INVALID_TRANSITION}: unbonding {op} with status {}",
            v.status
        ));
    }
    v.status = STATUS_UNBONDING;
    v.unbonding_time = st
        .queue(Queue::VALIDATOR)
        .clamp(block.now.wrapping_add(unbonding_time));
    v.unbonding_height = block.number;
    st.set_validator(op, v);
    let e = st.queue(Queue::VALIDATOR).push(v.unbonding_time)?;
    st.s.set_u64(
        at(e, VQ_UNBONDING_HEIGHT),
        VQ_UNBONDING_HEIGHT.1,
        v.unbonding_height,
    );
    st.s.set_address_at(at(e, VQ_OPERATOR), VQ_OPERATOR.1, op);
    Ok(())
}

/// The bonded set the last EndBlock stored, with each member's consensus key.
pub(super) fn bonded_validators(st: &mut StakingStore<'_>) -> Result<Vec<BondedValidator>, String> {
    st.last_validators()?
        .into_iter()
        .map(|v| {
            let consensus_pubkey = st.consensus_pubkey(v.operator);
            if consensus_pubkey.is_zero() {
                return Err(format!("{ERR_UNKNOWN_VALIDATOR}: {}", v.operator));
            }
            Ok(BondedValidator {
                operator: v.operator,
                consensus_pubkey,
                power: v.power,
            })
        })
        .collect()
}

/// The bonded set as it will be once every staged operation takes effect,
/// computed on the state and then reverted.
fn projected_bonded_set(
    block: Block,
    st: &mut StakingStore<'_>,
    params: &params::Staking,
) -> Result<Vec<BondedValidator>, String> {
    let snap = st.s.state.snapshot();
    // The projection does not change real delegations. Never pay rewards
    // or record hook failures while previewing the next committee.
    let mut projection = StakingStore::new(st.s.state);
    apply_staged(block, &mut projection, params, u64::MAX, &mut Vec::new());
    let _ = update_bonded_set(block, &mut projection, params);
    let set = bonded_validators(&mut projection);
    st.s.state.revert_to(snap);
    set
}

/// Writes the projected bonded set, with each member's consensus key, as the
/// epoch snapshot.
fn snapshot_epoch(
    block: Block,
    st: &mut StakingStore<'_>,
    params: &params::Staking,
) -> Result<(), String> {
    // The keys are copied, as a member can be removed before the next snapshot.
    let set = projected_bonded_set(block, st, params)?;
    st.set_epoch_validators(&set);
    Ok(())
}

/// What settles a queue entry whose completion failed.
pub(super) type Fail = fn(&mut StakingStore<'_>, U256, &mut Vec<String>) -> Result<(), String>;

/// The budget a queue entry costs to drain.
type EntryCost = dyn Fn(&mut StakingStore<'_>, U256) -> u64;

/// Completes each entry of `q` due by `now` in order, under a budget of its
/// own when `cost` prices them, until none is due or the next does not fit
/// what is left. A completion that fails is reverted and its entry dropped
/// all the same, after `fail` settles it. A queue whose head is past its tail
/// is reported and left alone.
#[allow(clippy::too_many_arguments)]
pub(super) fn drain(
    st: &mut StakingStore<'_>,
    q: Queue,
    now: u64,
    name: &str,
    failures: &mut Vec<String>,
    cost: Option<&EntryCost>,
    mut complete: impl FnMut(&mut StakingStore<'_>, U256, &mut Vec<String>) -> Result<(), String>,
    mut fail: Option<
        impl FnMut(&mut StakingStore<'_>, U256, &mut Vec<String>) -> Result<(), String>,
    >,
) {
    if let Err(e) = st.queue(q).check() {
        failures.push(format!("{DEGRADED}: {name} queue: {e}"));
        return;
    }
    let mut budget = END_BLOCK_BUDGET;
    while let Some(e) = st.queue(q).due(now) {
        if let Some(cost) = cost {
            if !take(&mut budget, cost(st, e)) {
                return;
            }
        }
        let snap = st.s.state.snapshot();
        if let Err(err) = complete(st, e, failures) {
            st.s.state.revert_to(snap);
            let head = st.queue(q).head();
            failures.push(format!(
                "{DEGRADED}: {name} queue entry {head} dropped: {err}"
            ));
            if let Some(fail) = fail.as_mut() {
                let snap = st.s.state.snapshot();
                if let Err(err) = fail(st, e, failures) {
                    st.s.state.revert_to(snap);
                    failures.push(format!(
                        "{DEGRADED}: {name} queue entry {head} left unsettled: {err}"
                    ));
                }
            }
        }
        st.queue(q).pop();
    }
}

/// Spends `n` of `budget`, reporting whether the work may run. Work larger
/// than the whole budget runs only on a budget nothing has spent, and uses it
/// up.
pub fn take(budget: &mut u64, n: u64) -> bool {
    if n <= *budget {
        *budget -= n;
    } else if *budget == END_BLOCK_BUDGET {
        *budget = 0;
    } else {
        return false;
    }
    true
}

/// Makes the validator of validator queue entry `e` unbonded, and removes it
/// when it is vacant. An entry left by a validator that bonded again
/// since is skipped.
fn complete_validator_unbonding(st: &mut StakingStore<'_>, e: U256) -> Result<(), String> {
    let op = st.s.address_at(at(e, VQ_OPERATOR), VQ_OPERATOR.1);
    let Some(mut v) = st.validator(op) else {
        return Ok(());
    };
    let completion_time =
        st.s.u64(at(e, QUEUE_COMPLETION_TIME), QUEUE_COMPLETION_TIME.1);
    let height = st.s.u64(at(e, VQ_UNBONDING_HEIGHT), VQ_UNBONDING_HEIGHT.1);
    if v.status != STATUS_UNBONDING
        || v.unbonding_time != completion_time
        || v.unbonding_height != height
    {
        return Ok(());
    }
    v.status = STATUS_UNBONDED;
    st.set_validator(op, &v);
    remove_if_vacant(st, op, &v)
}

/// Pays the delegator of unbonding queue entry `e` every matured entry of its
/// unbonding from the entry's validator, out of the not-bonded escrow, and
/// removes them.
fn complete_unbonding(block: Block, st: &mut StakingStore<'_>, e: U256) -> Result<(), String> {
    let (delegator, op) = st.unbonding_queue_entry(e);
    let entries = st.unbonding_entries(delegator, op)?;
    let mut kept = Vec::with_capacity(entries.len());
    for entry in &entries {
        if entry.completion_time > block.now {
            kept.push(entry.clone());
            continue;
        }
        transfer(st.s.state, not_bonded_escrow(), delegator, entry.balance)
            .map_err(|err| format!("paying {delegator} from {op}: {err}"))?;
    }
    if kept.len() != entries.len() {
        st.set_unbonding_entries(delegator, op, &kept);
    }
    Ok(())
}

/// Uncounts redelegation queue entry `e` from its delegator's open
/// redelegations. It moves no tokens: they moved when the redelegation began.
fn complete_redelegation(st: &mut StakingStore<'_>, e: U256) -> Result<(), String> {
    let delegator = st.s.address_at(at(e, RQ_DELEGATOR), RQ_DELEGATOR.1);
    let src = st.s.address_at(at(e, RQ_SRC_VALIDATOR), RQ_SRC_VALIDATOR.1);
    let dst = st.s.address_at(at(e, RQ_DST_VALIDATOR), RQ_DST_VALIDATOR.1);
    let entries = st.redelegation_entry_count(delegator, src, dst);
    let received = st.receiving_redelegations(dst, delegator);
    if entries.is_zero() || received.is_zero() {
        return Err(format!(
            "{ERR_REDELEGATION_COUNTED}: {delegator} from {src} to {dst}"
        ));
    }
    st.set_redelegation_entry_count(delegator, src, dst, entries - U256::from(1));
    st.set_receiving_redelegations(dst, delegator, received - U256::from(1));
    Ok(())
}
