//! Counting votes, as sei-chain's gov tallies them over a genesis electorate.

use alloy_primitives::{Address, U256, U512};

use super::store::{
    GovStore, Proposal, Tally, WeightedVote, OPTION_ABSTAIN, OPTION_NO_WITH_VETO, OPTION_YES,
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

/// Each validator's power is its weight, with no delegations to deduct.
fn voting_power(shares: U256, weight: U256) -> U256 {
    quo_dec(mul_dec_raw(shares, weight), weight)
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

/// Moves every voter out of the proposal's voter set, `budget` permitting.
/// Delegators vote through validators sei-chain's genesis electorate lacks,
/// so only a voter that is not a validator loses its vote here.
pub fn count_votes(
    electorate: &Electorate,
    g: &mut GovStore<'_>,
    id: u64,
    budget: &mut u64,
) -> Result<bool, String> {
    let mut t = g.tally(id);
    t.counting = true;
    let result = (|| {
        let voters = GovStore::voters(id);
        let mut n = voters.len(&mut g.s);
        while n > 0 {
            if !super::end::take(budget, 1) {
                return Ok(false);
            }
            let member = voters.at(&mut g.s, n - 1);
            let voter = member_address(member);
            g.vote(id, voter)?;
            if !electorate.contains(voter) {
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
    electorate: &Electorate,
    g: &mut GovStore<'_>,
    id: u64,
    t: &mut Tally,
    deducted: &mut dyn FnMut(&mut GovStore<'_>, Address) -> U256,
) -> Result<(), String> {
    for &(operator, weight) in &electorate.validators {
        if g.state().failed() {
            return Ok(());
        }
        let vote = g.vote(id, operator)?;
        if !vote.is_empty() {
            let shares = weight - deducted(g, operator);
            add(t, &vote, voting_power(shares, weight));
        }
    }
    Ok(())
}

pub fn finish(
    electorate: &Electorate,
    g: &mut GovStore<'_>,
    id: u64,
    prop: &Proposal,
    params: &Gov,
) -> Result<Outcome, String> {
    let mut t = g.tally(id);
    credit_validators(electorate, g, id, &mut t, &mut |g, v| g.deduction(id, v))?;
    for &(operator, _) in &electorate.validators {
        if !g.vote(id, operator).unwrap_or_default().is_empty() {
            g.set_vote(id, operator, &[]);
        }
        g.set_deduction(id, operator, U256::ZERO);
    }
    g.set_tally(id, &Tally::default());
    let mut out = Outcome {
        passes: false,
        burn_deposits: false,
        results: t.results,
    };
    let bonded = electorate.total();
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

/// The tally so far, writing nothing.
pub fn live(electorate: &Electorate, g: &mut GovStore<'_>, id: u64) -> Result<Outcome, String> {
    let mut t = g.tally(id);
    let voters = GovStore::voters(id);
    let n = voters.len(&mut g.s);
    let mut i = 0;
    while i < n && !g.state().failed() {
        let voter = member_address(voters.at(&mut g.s, i));
        g.vote(id, voter)?;
        i += 1;
    }
    credit_validators(electorate, g, id, &mut t, &mut |g, v| g.deduction(id, v))?;
    Ok(Outcome {
        passes: false,
        burn_deposits: false,
        results: t.results,
    })
}
