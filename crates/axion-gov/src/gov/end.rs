//! gov's end block: dropping proposals whose deposit period ended, and
//! tallying those whose voting period did, within a per-block budget.

use alloy_primitives::{Address, U256};

use super::store::{
    GovStore, Queue, DEPOSIT_QUEUE, STATUS_FAILED, STATUS_PASSED, STATUS_REJECTED, VOTING_QUEUE,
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
    end_block_with_protocol(electorate, g, number, now, 0, 0)
}

pub fn end_block_with_protocol(
    electorate: &Electorate,
    g: &mut GovStore<'_>,
    number: u64,
    now: u64,
    current_epoch: u64,
    active_version: u64,
) -> Vec<Failure> {
    let mut failures = Vec::new();
    drain(
        g,
        DEPOSIT_QUEUE,
        now,
        &mut failures,
        &mut |g, id, end, budget, _| drop_proposal(g, id, end, budget),
    );
    drain(
        g,
        VOTING_QUEUE,
        now,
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
    failures
}

type Step<'a> = dyn FnMut(&mut GovStore<'_>, u64, u64, &mut u64, &mut Vec<Failure>) -> Result<bool, String>
    + 'a;

fn drain(
    g: &mut GovStore<'_>,
    q: Queue,
    now: u64,
    failures: &mut Vec<Failure>,
    step: &mut Step<'_>,
) {
    let len = q.len(g);
    if len > g.proposal_id_count() {
        failures.push(degraded(format!(
            "queue holds more entries than proposals exist: {len} entries"
        )));
    }
    let mut budget = BUDGET;
    while let Some((id, end)) = q.due(g, now) {
        let snap = g.state().snapshot();
        let mut result = step(g, id, end, &mut budget, failures);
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
        if !take(&mut budget, FAIL_COST) {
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
    if !tally::count_votes(electorate, g, id, budget)? {
        return Ok(false);
    }
    let cost = electorate.validators.len() as u64 + base_cost(g, id)?;
    if !take(budget, cost) {
        return Ok(false);
    }
    let params = g.params();
    let outcome = tally::finish(electorate, g, id, &prop, &params)?;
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
