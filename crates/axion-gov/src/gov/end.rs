//! gov's end block: dropping proposals whose deposit period ended, holding and
//! releasing electorates, and tallying proposals whose voting period ended,
//! within a per-block budget.

use alloy_primitives::{Address, U256};

use super::store::{
    GovStore, Queue, DEPOSIT_QUEUE, MAX_HELD_ELECTORATES, STATUS_FAILED, STATUS_PASSED,
    STATUS_REJECTED, VOTING_QUEUE,
};
use super::{content, escrow, tally, Electorate};
use crate::solstorage::member_address;

const BUDGET: u64 = 3_000;
const FAIL_COST: u64 = 1;

/// A failure gov records and moves past. `degraded` marks stored data that
/// does not add up.
pub struct Failure {
    pub degraded: bool,
    pub message: String,
}

fn degraded(message: String) -> Failure {
    Failure {
        degraded: true,
        message,
    }
}

pub fn take(budget: &mut u64, n: u64) -> bool {
    if n <= *budget {
        *budget -= n;
    } else if *budget == BUDGET {
        *budget = 0;
    } else {
        return false;
    }
    true
}

pub fn end_block(
    electorate: &Electorate,
    g: &mut GovStore<'_>,
    number: u64,
    now: u64,
) -> Vec<Failure> {
    end_block_with_protocol(electorate, g, number, now, false, 0, 0)
}

#[allow(clippy::too_many_arguments)]
pub fn end_block_with_protocol(
    electorate: &Electorate,
    g: &mut GovStore<'_>,
    number: u64,
    now: u64,
    closing_epoch: bool,
    current_epoch: u64,
    active_version: u64,
) -> Vec<Failure> {
    let mut failures = Vec::new();
    let mut drop_budget = BUDGET;
    drain(
        g,
        DEPOSIT_QUEUE,
        now,
        &mut drop_budget,
        &mut failures,
        &mut |g, id, end, budget, _| drop_proposal(g, id, end, budget),
    );
    let mut budget = BUDGET;
    hold_electorate(electorate, g, now, &mut budget, &mut failures);
    release_electorates(g, now, &mut budget, &mut failures);
    drain(
        g,
        VOTING_QUEUE,
        now,
        &mut budget,
        &mut failures,
        &mut |g, id, end, budget, failures| {
            end_voting(
                electorate,
                g,
                number,
                now,
                current_epoch,
                active_version,
                id,
                end,
                budget,
                failures,
            )
        },
    );
    close_electorate(electorate, g, now, closing_epoch);
    failures
}

fn hold_electorate(
    electorate: &Electorate,
    g: &mut GovStore<'_>,
    now: u64,
    budget: &mut u64,
    failures: &mut Vec<Failure>,
) {
    if VOTING_QUEUE.due(g, now).is_none() {
        return;
    }
    let (first, last) = g.held_electorates();
    if first <= last && g.electorate_until(last) == 0 {
        return;
    }
    if first <= last && last - first + 1 >= MAX_HELD_ELECTORATES {
        failures.push(degraded(format!(
            "electorate not held: {} already held",
            last - first + 1
        )));
        return;
    }
    let snap = match tally::current_electorate(electorate, g) {
        Ok(s) => s,
        Err(error) => {
            failures.push(degraded(format!("electorate not held: {error}")));
            return;
        }
    };
    if !take(budget, 1 + snap.validators.len() as u64) {
        return;
    }
    let snap_state = g.state().snapshot();
    if let Err(error) = g.capture_electorate(&snap) {
        g.state().revert_to(snap_state);
        failures.push(degraded(format!("electorate not held: {error}")));
    }
}

fn release_electorates(
    g: &mut GovStore<'_>,
    now: u64,
    budget: &mut u64,
    failures: &mut Vec<Failure>,
) {
    while let Some(k) = g.releasable_electorate(now) {
        let snap = g.state().snapshot();
        match release_electorate(g, k, budget) {
            Ok(true) => {}
            Ok(false) => return,
            Err(error) => {
                g.state().revert_to(snap);
                failures.push(degraded(format!("electorate {k} left in storage: {error}")));
                g.set_released_electorates(k);
                if !take(budget, FAIL_COST) {
                    return;
                }
            }
        }
    }
}

fn release_electorate(g: &mut GovStore<'_>, k: u64, budget: &mut u64) -> Result<bool, String> {
    let ops = g.electorate_operators(k)?;
    let delegators = GovStore::frozen_delegators(k);
    let mut n = delegators.len(&mut g.s);
    while n > 0 {
        let member = delegators.at(&mut g.s, n - 1);
        let delegator = member_address(member);
        let vals = GovStore::frozen_validators(k, delegator);
        let vn = vals.len(&mut g.s);
        if vn > ops.len() as u64 {
            return Err(format!("invalid stored frozen count {vn} for {delegator}"));
        }
        if !take(budget, 1 + vn) {
            return Ok(false);
        }
        let mut i = vn;
        while i > 0 {
            let vmember = vals.at(&mut g.s, i - 1);
            let validator = member_address(vmember);
            g.set_frozen_shares(k, delegator, validator, U256::ZERO);
            vals.remove(&mut g.s, vmember);
            i -= 1;
        }
        delegators.remove(&mut g.s, member);
        n -= 1;
    }
    if !take(budget, 1 + ops.len() as u64) {
        return Ok(false);
    }
    g.clear_electorate(k, &ops);
    g.set_released_electorates(k);
    Ok(true)
}

fn close_electorate(electorate: &Electorate, g: &mut GovStore<'_>, now: u64, closing_epoch: bool) {
    if !electorate.may_change(closing_epoch, g.state()) {
        return;
    }
    let (first, last) = g.held_electorates();
    if first <= last && g.electorate_until(last) == 0 {
        g.set_electorate_until(last, now);
    }
}

type Step<'a> = dyn FnMut(&mut GovStore<'_>, u64, u64, &mut u64, &mut Vec<Failure>) -> Result<bool, String>
    + 'a;

fn drain(
    g: &mut GovStore<'_>,
    q: Queue,
    now: u64,
    budget: &mut u64,
    failures: &mut Vec<Failure>,
    step: &mut Step<'_>,
) {
    let len = q.len(g);
    if len > g.proposal_id_count() {
        failures.push(degraded(format!(
            "queue holds more entries than proposals exist: {len} entries"
        )));
    }
    while let Some((id, end)) = q.due(g, now) {
        let snap = g.state().snapshot();
        let mut result = step(g, id, end, budget, failures);
        match result {
            Ok(false) => return,
            Ok(true) if q.due(g, now) == Some((id, end)) => {
                result = Err("proposal did not leave its queue".into())
            }
            _ => {}
        }
        let Err(error) = result else { continue };
        g.state().revert_to(snap);
        failures.push(degraded(format!("proposal {id}: {error}")));
        fail_in_place(g, q, id, failures);
        if !take(budget, FAIL_COST) {
            return;
        }
    }
}

fn fail_in_place(g: &mut GovStore<'_>, q: Queue, id: u64, failures: &mut Vec<Failure>) {
    let snap = g.state().snapshot();
    q.pop_head(g);
    mark_failed(g, id);
    if let Err(error) = settle_deposits(g, id, false) {
        g.state().revert_to(snap);
        failures.push(degraded(format!(
            "proposal {id} deposits left in escrow: {error}"
        )));
        q.pop_head(g);
        mark_failed(g, id);
    }
}

fn mark_failed(g: &mut GovStore<'_>, id: u64) {
    if let Some(mut prop) = g.proposal(id) {
        prop.status = STATUS_FAILED;
        g.set_proposal(id, &prop);
    }
}

fn base_cost(g: &mut GovStore<'_>, id: u64) -> Result<u64, String> {
    Ok(1 + g.depositor_count(id)? + g.content_chunks(id)?)
}

fn drop_proposal(
    g: &mut GovStore<'_>,
    id: u64,
    end: u64,
    budget: &mut u64,
) -> Result<bool, String> {
    if !take(budget, base_cost(g, id)?) {
        return Ok(false);
    }
    settle_deposits(g, id, true)?;
    DEPOSIT_QUEUE.remove(g, id, end);
    g.delete_proposal(id)?;
    Ok(true)
}

#[allow(clippy::too_many_arguments)]
fn end_voting(
    electorate: &Electorate,
    g: &mut GovStore<'_>,
    number: u64,
    now: u64,
    current_epoch: u64,
    active_version: u64,
    id: u64,
    end: u64,
    budget: &mut u64,
    failures: &mut Vec<Failure>,
) -> Result<bool, String> {
    let Some(mut prop) = g.proposal(id) else {
        VOTING_QUEUE.remove(g, id, end);
        return Ok(true);
    };
    let Some(snap) = tally::begin_count(g, id, end, budget)? else {
        return Ok(false);
    };
    if !tally::count_votes(electorate, g, id, &snap, budget)? {
        return Ok(false);
    }
    let cost = snap.validators.len() as u64 + base_cost(g, id)?;
    if !take(budget, cost) {
        return Ok(false);
    }
    let params = g.params();
    let outcome = tally::finish(&snap, g, id, &prop, &params)?;
    VOTING_QUEUE.remove(g, id, end);
    if !prop.is_expedited || outcome.passes {
        settle_deposits(g, id, outcome.burn_deposits)?;
    }
    if outcome.passes {
        prop.status = STATUS_PASSED;
        if let Err(error) = content::execute(g, number, current_epoch, active_version, id) {
            prop.status = STATUS_FAILED;
            failures.push(Failure {
                degraded: error.degraded,
                message: format!("proposal {id} failed to execute: {}", error.message),
            });
        }
    } else if prop.is_expedited {
        prop.is_expedited = false;
        prop.voting_end_time = now
            .wrapping_add(params.voting_period)
            .wrapping_sub(params.expedited_voting_period.min(params.voting_period));
        VOTING_QUEUE.add(g, id, prop.voting_end_time);
    } else {
        prop.status = STATUS_REJECTED;
    }
    outcome.record(&mut prop);
    g.set_proposal(id, &prop);
    Ok(true)
}

pub fn settle_deposits(g: &mut GovStore<'_>, id: u64, burn: bool) -> Result<(), String> {
    let mut n = g.depositor_count(id)?;
    let mut remaining = g.proposal(id).map(|p| p.total_deposit).unwrap_or_default();
    let depositors = GovStore::depositors(id);
    while n > 0 {
        let member = depositors.at(&mut g.s, n - 1);
        let depositor = member_address(member);
        let amount = g.deposit(id, depositor);
        if amount > remaining {
            return Err(format!(
                "deposits exceed the proposal's total deposit: {amount} from {depositor}"
            ));
        }
        remaining -= amount;
        release(g, depositor, amount, burn)
            .map_err(|e| format!("deposit from {depositor}: {e}"))?;
        g.set_deposit(id, depositor, U256::ZERO);
        depositors.remove(&mut g.s, member);
        n -= 1;
    }
    Ok(())
}

fn release(
    g: &mut GovStore<'_>,
    depositor: Address,
    amount: U256,
    burn: bool,
) -> Result<(), String> {
    let state = g.state();
    if state.balance(escrow()) < amount {
        return Err("escrow holds less than the deposit".into());
    }
    if !burn && state.balance(depositor).checked_add(amount).is_none() {
        return Err("refund would overflow the depositor's balance".into());
    }
    if !state.sub_balance(escrow(), amount) {
        return Err("escrow holds less than the deposit".into());
    }
    if !burn {
        state.add_balance(depositor, amount);
    }
    Ok(())
}
