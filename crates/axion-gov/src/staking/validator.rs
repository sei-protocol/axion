//! Creating and editing validators, and their pending commission rate
//! changes, as sei-chain's `validator_calls.go` and `commission.go` do.

use alloy_primitives::{Address, B256, U256};

use super::consensus_power;
use super::delegation::{Block, ERR_INVALID_TRANSITION, ERR_NO_VALIDATOR_FOUND};
use super::endblock::DEGRADED;
use super::methods::check_amount;
use super::staged::charge_staging;
use super::storage::{
    Commission, Description, PendingCommission, StakingStore, Validator, STATUS_UNBONDED,
};
use crate::solstorage::{address_key, member_address};

/// The longest description fields x/staking allows, in bytes, by name.
const DESCRIPTION_LIMITS: [(&str, usize); 5] = [
    ("moniker", 70),
    ("identity", 3000),
    ("website", 140),
    ("securityContact", 140),
    ("details", 280),
];

/// As a field of editValidator's description, keeps that field.
const DO_NOT_MODIFY: &[u8] = b"[do-not-modify]";

/// How long a commission rate stands, in nanoseconds, before it may change
/// again.
const COMMISSION_UPDATE_PERIOD: u64 = 24 * 3_600 * 1_000_000_000;

/// As editValidator's commission rate, keeps the rate.
pub const KEEP_COMMISSION_RATE: U256 = U256::MAX;

const ONE: U256 = super::dec::ONE;

pub const ERR_CREATE_VALIDATOR_DISABLED: &str = "validator creation is disabled";
pub const ERR_VALIDATOR_EXISTS: &str = "validator already exists for this operator";
pub const ERR_PUBKEY_EXISTS: &str = "validator already exists for this consensus key";
const ERR_SELF_DELEGATION_BELOW_MINIMUM: &str = "self-delegation below its minimum";
const ERR_MIN_SELF_DELEGATION_DECREASED: &str = "minimum self delegation cannot be decrease";
const ERR_EMPTY_DESCRIPTION: &str = "empty description";
const ERR_DESCRIPTION_TOO_LONG: &str = "description field too long";
const ERR_COMMISSION_HUGE: &str = "commission cannot be more than 100%";
const ERR_COMMISSION_GT_MAX_RATE: &str = "commission cannot be more than the max rate";
const ERR_COMMISSION_CHANGE_RATE_GT_MAX_RATE: &str =
    "commission change rate cannot be more than the max rate";
const ERR_COMMISSION_UPDATE_TIME: &str = "commission cannot be changed more than once in 24h";
const ERR_COMMISSION_GT_MAX_CHANGE_RATE: &str =
    "commission cannot be changed more than max change rate";
const ERR_COMMISSION_CHANGE_PENDING: &str = "a commission rate change is already pending";

/// Requires an operator, a consensus key, a positive minimum self-delegation,
/// and a self-delegation of whole usei, at least that minimum, worth at least
/// one unit of consensus power.
pub fn check_new_validator(
    op: Address,
    pubkey: B256,
    self_delegation: U256,
    min_self: U256,
) -> Result<(), String> {
    if op.is_zero() {
        return Err("no operator".into());
    }
    if pubkey.is_zero() {
        return Err("no consensus key".into());
    }
    if min_self.is_zero() {
        return Err("minimum self-delegation must be positive".into());
    }
    check_amount(self_delegation).map_err(|e| format!("self-delegation: {e}"))?;
    if self_delegation < min_self {
        return Err(ERR_SELF_DELEGATION_BELOW_MINIMUM.into());
    }
    if consensus_power(self_delegation).is_zero() {
        return Err("self-delegation worth no consensus power".into());
    }
    Ok(())
}

/// Requires a field that is not empty and every field no longer than
/// x/staking allows.
pub fn check_description(d: &Description) -> Result<(), String> {
    let fields = d.fields();
    if fields.iter().all(|f| f.is_empty()) {
        return Err(ERR_EMPTY_DESCRIPTION.into());
    }
    for (value, (name, max)) in fields.into_iter().zip(DESCRIPTION_LIMITS) {
        if value.len() > max {
            return Err(format!(
                "{ERR_DESCRIPTION_TOO_LONG}: {name} is {} bytes, max {max}",
                value.len()
            ));
        }
    }
    Ok(())
}

/// Requires a max rate of at most one, and a rate and a max change rate of at
/// most the max rate, as x/staking's CommissionRates Validate does.
pub fn check_commission_rates(c: &Commission) -> Result<(), String> {
    if c.max_rate > ONE {
        return Err(format!(
            "{ERR_COMMISSION_HUGE}: commissionMaxRate {}",
            c.max_rate
        ));
    }
    if c.rate > c.max_rate {
        return Err(format!(
            "{ERR_COMMISSION_GT_MAX_RATE}: commissionRate {}, max {}",
            c.rate, c.max_rate
        ));
    }
    if c.max_change_rate > c.max_rate {
        return Err(format!(
            "{ERR_COMMISSION_CHANGE_RATE_GT_MAX_RATE}: commissionMaxChangeRate {}, max {}",
            c.max_change_rate, c.max_rate
        ));
    }
    Ok(())
}

/// Requires an editValidator rate of at most one unless it keeps the rate.
pub fn check_edit_rate(rate: U256) -> Result<(), String> {
    if rate != KEEP_COMMISSION_RATE && rate > ONE {
        return Err(format!("{ERR_COMMISSION_HUGE}: commissionRate {rate}"));
    }
    Ok(())
}

/// Fails when `c`'s rate may not become `rate` at `now`, as x/staking's
/// ValidateNewRate checks: within a day of the last change, above the max
/// rate, or rising by more than the max change rate.
fn check_new_rate(c: &Commission, rate: U256, now: u64) -> Result<(), String> {
    if now < c.update_time || now - c.update_time < COMMISSION_UPDATE_PERIOD {
        return Err(ERR_COMMISSION_UPDATE_TIME.into());
    }
    if rate > c.max_rate {
        return Err(format!(
            "{ERR_COMMISSION_GT_MAX_RATE}: {rate}, max {}",
            c.max_rate
        ));
    }
    if rate > c.rate && rate - c.rate > c.max_change_rate {
        return Err(format!(
            "{ERR_COMMISSION_GT_MAX_CHANGE_RATE}: {} to {rate}, max change {}",
            c.rate, c.max_change_rate
        ));
    }
    Ok(())
}

/// Fails unless `min_self` is above `v`'s minimum self-delegation and at most
/// its tokens, as x/staking's EditValidator checks.
pub fn check_min_self_delegation_raise(v: &Validator, min_self: U256) -> Result<(), String> {
    if min_self <= v.min_self_delegation {
        return Err(format!(
            "{ERR_MIN_SELF_DELEGATION_DECREASED}: {} to {min_self}",
            v.min_self_delegation
        ));
    }
    if min_self > v.tokens {
        return Err(format!(
            "{ERR_SELF_DELEGATION_BELOW_MINIMUM}: {min_self}, tokens {}",
            v.tokens
        ));
    }
    Ok(())
}

impl Description {
    /// `self` with each field of `edit` that is not `DO_NOT_MODIFY`.
    pub fn edited(self, edit: Description) -> Description {
        let pick = |stored: Vec<u8>, edited: Vec<u8>| {
            if edited == DO_NOT_MODIFY {
                stored
            } else {
                edited
            }
        };
        Description {
            moniker: pick(self.moniker, edit.moniker),
            identity: pick(self.identity, edit.identity),
            website: pick(self.website, edit.website),
            security_contact: pick(self.security_contact, edit.security_contact),
            details: pick(self.details, edit.details),
        }
    }
}

/// Creates `op`'s validator, unbonded, holding no stake and not ranked, with
/// consensus key `pubkey`, minimum self-delegation `min_self`, description `d`
/// and commission `c`, as x/staking's CreateValidator does before it
/// delegates, and returns it.
pub fn create_validator(
    st: &mut StakingStore<'_>,
    op: Address,
    pubkey: B256,
    min_self: U256,
    d: &Description,
    c: &Commission,
) -> Result<Validator, String> {
    if st.validator(op).is_some() {
        return Err(format!("{ERR_VALIDATOR_EXISTS}: {op}"));
    }
    if !st.validator_by_pubkey(pubkey).is_zero() {
        return Err(format!("{ERR_PUBKEY_EXISTS}: {pubkey}"));
    }
    let v = Validator {
        consensus_pubkey: pubkey,
        status: STATUS_UNBONDED,
        min_self_delegation: min_self,
        ..Validator::default()
    };
    st.set_validator(op, &v);
    st.set_description(op, d).map_err(|e| e.0)?;
    st.set_commission(op, c);
    StakingStore::validator_set().add(&mut st.s, address_key(op));
    st.set_validator_by_pubkey(pubkey, op);
    st.hooks.after_validator_created(st.s.state, op);
    Ok(v)
}

/// Makes `rate` `op`'s pending commission rate, taking effect at the end of
/// the epoch after the current one, and returns it. It charges the call the
/// staging gas of one unit of work. It fails while `op` has a change pending,
/// or when `c`, `op`'s commission, may not take `rate` now.
pub fn stage_commission_change(
    block: Block,
    st: &mut StakingStore<'_>,
    op: Address,
    c: &Commission,
    rate: U256,
) -> Result<PendingCommission, String> {
    if st.pending_commission(op).is_some() {
        return Err(format!("{ERR_COMMISSION_CHANGE_PENDING}: {op}"));
    }
    check_new_rate(c, rate, block.now)?;
    charge_staging(block, st, 1)?;
    let p = PendingCommission {
        rate,
        epoch: st.current_epoch().wrapping_add(1),
    };
    st.set_pending_commission(op, &p);
    Ok(p)
}

/// Applies every pending commission rate change due by the end of epoch
/// `ended` and clears it. A change that fails is reverted, reported in
/// `failures` and cleared.
pub fn apply_commission_changes(
    block: Block,
    st: &mut StakingStore<'_>,
    ended: u64,
    failures: &mut Vec<String>,
) {
    let set = StakingStore::pending_commission_set();
    // From the last member down, so clearing one moves only a member already
    // passed.
    for i in (0..set.len(&mut st.s)).rev() {
        let op = member_address(set.at(&mut st.s, i));
        if st.pending_commission(op).map_or(0, |p| p.epoch) > ended {
            continue;
        }
        let snap = st.s.state.snapshot();
        if let Err(e) = apply_commission_change(block, st, op) {
            st.s.state.revert_to(snap);
            failures.push(format!(
                "{DEGRADED}: commission rate change of {op} dropped: {e}"
            ));
        }
        st.clear_pending_commission(op);
    }
}

/// Makes `op`'s pending commission rate its rate, with the block's time as
/// the rate's update time.
fn apply_commission_change(
    block: Block,
    st: &mut StakingStore<'_>,
    op: Address,
) -> Result<(), String> {
    let pending = st.pending_commission(op).ok_or_else(|| {
        format!("{ERR_INVALID_TRANSITION}: no pending commission rate change for {op}")
    })?;
    if st.validator(op).is_none() {
        return Err(format!("{ERR_NO_VALIDATOR_FOUND}: {op}"));
    }
    let mut c = st.commission(op);
    (c.rate, c.update_time) = (pending.rate, block.now);
    st.set_commission(op, &c);
    Ok(())
}
