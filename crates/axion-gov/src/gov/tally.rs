//! Counting votes, matching sei-chain's gov tally over held or live electorates.

use std::collections::BTreeMap;

use alloy_primitives::{Address, U256, U512};

use super::store::{
    ElectorateSnapshot, GovStore, Proposal, Tally, WeightedVote, MAX_ELECTORATE, OPTION_ABSTAIN,
    OPTION_NO_WITH_VETO, OPTION_YES,
};
use super::{Electorate, DEC_ONE};
use crate::params::Gov;
use crate::solstorage::member_address;

pub struct Outcome {
    pub passes: bool,
    pub burn_deposits: bool,
    pub results: [U256; 4],
}

impl Outcome {
    pub fn record(&self, p: &mut Proposal) {
        p.tally = self.results.map(|r| r / U256::from(DEC_ONE));
    }
}

fn wide(x: U256) -> U512 {
    U512::from(x)
}

fn narrow(x: U512) -> U256 {
    U256::from_limbs_slice(&x.as_limbs()[..4])
}

/// `x / 1e18`, rounding half to even.
fn round_dec(x: U512) -> U512 {
    let one = U512::from(DEC_ONE);
    let (mut q, r) = x.div_rem(one);
    let twice = r << 1;
    if twice > one || (twice == one && q.bit(0)) {
        q += U512::from(1);
    }
    q
}

pub fn mul_dec(a: U256, b: U256) -> U256 {
    narrow(round_dec(wide(a) * wide(b)))
}

pub fn quo_dec(a: U256, b: U256) -> U256 {
    let one = U512::from(DEC_ONE);
    narrow(round_dec(wide(a) * one * one / wide(b)))
}

/// `(shares * tokens) / total_shares` in dec-scaled units, matching sei-chain's
/// `votingPower(shares, tokens, totalShares)`.
fn voting_power(shares: U256, tokens: U256, total_shares: U256) -> U256 {
    quo_dec(mul_dec_raw(shares, tokens), total_shares)
}

fn mul_dec_raw(a: U256, b: U256) -> U256 {
    narrow(wide(a) * wide(b))
}

fn add(t: &mut Tally, vote: &[WeightedVote], power: U256) {
    for option in vote {
        let result = t.result(option.option);
        *result += mul_dec(power, U256::from(option.weight));
    }
    t.power += power;
}

/// Reads the live electorate from `electorate`, enforcing `MAX_ELECTORATE`.
pub fn current_electorate(
    electorate: &Electorate,
    g: &mut GovStore<'_>,
) -> Result<ElectorateSnapshot, String> {
    let validators = electorate.bonded_validators(g.state())?;
    if validators.len() as u64 > MAX_ELECTORATE {
        return Err(format!(
            "electorate has {} validators, max {MAX_ELECTORATE}",
            validators.len()
        ));
    }
    Ok(ElectorateSnapshot { id: 0, validators })
}

/// Begins (or resumes) counting for proposal `id`, selecting the oldest held
/// electorate that holds through `end`. Returns `Ok(None)` when the budget
/// cannot cover `1 + validators`.
pub fn begin_count(
    g: &mut GovStore<'_>,
    id: u64,
    end: u64,
    budget: &mut u64,
) -> Result<Option<ElectorateSnapshot>, String> {
    let mut t = g.tally(id);
    if t.counting {
        return Ok(Some(g.electorate(t.electorate)?));
    }
    let k = g
        .electorate_through(end)
        .ok_or_else(|| "no held electorate covers proposal".to_string())?;
    let snap = g.electorate(k)?;
    if !super::end::take(budget, 1 + snap.validators.len() as u64) {
        return Ok(None);
    }
    t.counting = true;
    t.electorate = k;
    g.set_tally(id, &t);
    Ok(Some(snap))
}

/// Returns `voter`'s delegations as of `snap`, matching sei-chain's
/// `voterDelegations` storage-read order and gas metering.
fn voter_delegations(
    electorate: &Electorate,
    g: &mut GovStore<'_>,
    snap: &ElectorateSnapshot,
    voter: Address,
) -> Vec<(Address, U256)> {
    let mut out = Vec::new();
    let mut is_frozen = std::collections::BTreeSet::new();
    let frozen = GovStore::frozen_validators(snap.id, voter);
    let n = frozen.len(&mut g.s);
    let mut i = 0;
    while i < n && !g.state().failed() {
        let op = member_address(frozen.at(&mut g.s, i));
        is_frozen.insert(op);
        let shares = g.frozen_shares(snap.id, voter, op);
        if snap.find(op).is_some() && !shares.is_zero() {
            out.push((op, shares));
        }
        i += 1;
    }
    if electorate.delegation_count(g.state(), voter) <= snap.validators.len() as u64 {
        for (op, shares) in electorate.delegations(g.state(), voter) {
            if !is_frozen.contains(&op) && snap.find(op).is_some() && !shares.is_zero() {
                out.push((op, shares));
            }
        }
        return out;
    }
    for v in &snap.validators {
        if g.state().failed() {
            break;
        }
        if !is_frozen.contains(&v.operator) {
            let shares = electorate.delegation(g.state(), voter, v.operator);
            if !shares.is_zero() {
                out.push((v.operator, shares));
            }
        }
    }
    out
}

fn voter_cost(
    electorate: &Electorate,
    g: &mut GovStore<'_>,
    snap: &ElectorateSnapshot,
    voter: Address,
) -> u64 {
    let frozen = if snap.id != 0 {
        GovStore::frozen_validators(snap.id, voter).len(&mut g.s)
    } else {
        0
    };
    let live = electorate
        .delegation_count(g.state(), voter)
        .min(snap.validators.len() as u64);
    1 + frozen + live
}

fn credit_voter(
    electorate: &Electorate,
    g: &mut GovStore<'_>,
    snap: &ElectorateSnapshot,
    voter: Address,
    vote: &[WeightedVote],
    t: &mut Tally,
    deduct: &mut dyn FnMut(&mut GovStore<'_>, Address, U256),
) {
    for (op, shares) in voter_delegations(electorate, g, snap, voter) {
        let Some(v) = snap.find(op) else {
            continue;
        };
        if v.shares.is_zero() {
            continue;
        }
        deduct(g, op, shares);
        add(t, vote, voting_power(shares, v.tokens, v.shares));
    }
}

/// Moves every voter out of the proposal's voter set, `budget` permitting.
/// Delegators are credited immediately and deducted from their validators;
/// validators keep their vote until `finish`.
pub fn count_votes(
    electorate: &Electorate,
    g: &mut GovStore<'_>,
    id: u64,
    snap: &ElectorateSnapshot,
    budget: &mut u64,
) -> Result<bool, String> {
    let mut t = g.tally(id);
    let result = (|| {
        let voters = GovStore::voters(id);
        let mut n = voters.len(&mut g.s);
        while n > 0 {
            let member = voters.at(&mut g.s, n - 1);
            let voter = member_address(member);
            let cost = voter_cost(electorate, g, snap, voter);
            if !super::end::take(budget, cost) {
                return Ok(false);
            }
            let vote = g.vote(id, voter)?;
            credit_voter(
                electorate,
                g,
                snap,
                voter,
                &vote,
                &mut t,
                &mut |g, op, shares| {
                    let prev = g.deduction(id, op);
                    g.set_deduction(id, op, prev + shares);
                },
            );
            if snap.find(voter).is_none() {
                g.set_vote(id, voter, &[]);
            }
            voters.remove(&mut g.s, member);
            n -= 1;
        }
        Ok(true)
    })();
    g.set_tally(id, &t);
    result
}

fn credit_validators(
    snap: &ElectorateSnapshot,
    g: &mut GovStore<'_>,
    id: u64,
    t: &mut Tally,
    deducted: &mut dyn FnMut(&mut GovStore<'_>, Address) -> U256,
) -> Result<(), String> {
    for v in &snap.validators {
        if g.state().failed() {
            return Ok(());
        }
        let vote = g.vote(id, v.operator)?;
        if !vote.is_empty() {
            let ded = deducted(g, v.operator);
            let shares = v.shares.checked_sub(ded).ok_or_else(|| {
                format!(
                    "validator {} deductions {ded} exceed shares {}",
                    v.operator, v.shares
                )
            })?;
            add(t, &vote, voting_power(shares, v.tokens, v.shares));
        }
    }
    Ok(())
}

pub fn finish(
    snap: &ElectorateSnapshot,
    g: &mut GovStore<'_>,
    id: u64,
    prop: &Proposal,
    params: &Gov,
) -> Result<Outcome, String> {
    let mut t = g.tally(id);
    credit_validators(snap, g, id, &mut t, &mut |g, v| g.deduction(id, v))?;
    for v in &snap.validators {
        if !g.vote(id, v.operator).unwrap_or_default().is_empty() {
            g.set_vote(id, v.operator, &[]);
        }
        g.set_deduction(id, v.operator, U256::ZERO);
    }
    g.set_tally(id, &Tally::default());
    let mut out = Outcome {
        passes: false,
        burn_deposits: false,
        results: t.results,
    };
    let bonded = snap.total_tokens();
    if bonded.is_zero() {
        return Ok(out);
    }
    let cap = |v: U256| U256::from(v.saturating_to::<u64>());
    let (quorum, threshold) = if prop.is_expedited {
        (params.expedited_quorum, params.expedited_threshold)
    } else {
        (params.quorum, params.threshold)
    };
    if quo_dec(t.power, mul_dec_raw(bonded, U256::from(DEC_ONE))) < cap(quorum) {
        out.burn_deposits = true;
        return Ok(out);
    }
    let non_abstain = t.power - t.results[(OPTION_ABSTAIN - OPTION_YES) as usize];
    if non_abstain.is_zero() {
        return Ok(out);
    }
    let veto = t.results[(OPTION_NO_WITH_VETO - OPTION_YES) as usize];
    if quo_dec(veto, t.power) > cap(params.veto_threshold) {
        out.burn_deposits = true;
        return Ok(out);
    }
    out.passes = quo_dec(t.results[0], non_abstain) > cap(threshold);
    Ok(out)
}

pub(super) fn live_electorate(
    electorate: &Electorate,
    g: &mut GovStore<'_>,
    t: &Tally,
    end: u64,
) -> Result<ElectorateSnapshot, String> {
    if t.counting && t.electorate != 0 {
        return g.electorate(t.electorate);
    }
    if !t.counting {
        if let Some(k) = g.electorate_through(end) {
            return g.electorate(k);
        }
    }
    current_electorate(electorate, g)
}

/// The tally so far, writing nothing.
pub fn live(
    electorate: &Electorate,
    g: &mut GovStore<'_>,
    id: u64,
    end: u64,
) -> Result<Outcome, String> {
    let mut t = g.tally(id);
    let snap = live_electorate(electorate, g, &t, end)?;
    let mut extra_deductions: BTreeMap<Address, U256> = BTreeMap::new();
    let voters = GovStore::voters(id);
    let n = voters.len(&mut g.s);
    let mut i = 0;
    while i < n && !g.state().failed() {
        let voter = member_address(voters.at(&mut g.s, i));
        let vote = g.vote(id, voter)?;
        credit_voter(
            electorate,
            g,
            &snap,
            voter,
            &vote,
            &mut t,
            &mut |_, op, shares| {
                *extra_deductions.entry(op).or_default() += shares;
            },
        );
        i += 1;
    }
    credit_validators(&snap, g, id, &mut t, &mut |g, v| {
        g.deduction(id, v) + extra_deductions.get(&v).copied().unwrap_or_default()
    })?;
    Ok(Outcome {
        passes: false,
        burn_deposits: false,
        results: t.results,
    })
}
