//! gov's storage, in sei-chain's layout.

use alloy_primitives::{Address, U256};
use axion_engine::NativeState;

use super::{ADDRESS, MAX_DEPOSITORS, MAX_VOTE_OPTIONS};
use crate::params::{self, Gov};
use crate::solstorage::{
    address_key, array_data, map_address, map_u64, member_u64, offset, slot, Heap, InvalidString,
    Set, Store,
};

const SLOT_PROPOSAL_IDS: u64 = 0;
const SLOT_PROPOSALS: u64 = 1;
const SLOT_VOTES: u64 = 2;
const SLOT_DEPOSITS: u64 = 3;
const SLOT_DEPOSITORS: u64 = 4;
const SLOT_VOTING_QUEUE: u64 = 5;
const SLOT_DEPOSIT_QUEUE: u64 = 7;
const SLOT_VOTERS: u64 = 9;
const SLOT_TALLIES: u64 = 10;
const SLOT_TALLY_DEDUCTIONS: u64 = 11;
const SLOT_ELECTORATE_IDS: u64 = 12;
const SLOT_ELECTORATES: u64 = 13;

pub const MAX_ELECTORATE: u64 = 100;
pub const MAX_HELD_ELECTORATES: u64 = 64;

pub const STATUS_DEPOSIT_PERIOD: i32 = 1;
pub const STATUS_VOTING_PERIOD: i32 = 2;
pub const STATUS_PASSED: i32 = 3;
pub const STATUS_REJECTED: i32 = 4;
pub const STATUS_FAILED: i32 = 5;

pub const OPTION_YES: i32 = 1;
pub const OPTION_ABSTAIN: i32 = 2;
pub const OPTION_NO_WITH_VETO: i32 = 4;

pub fn valid_option(option: i32) -> bool {
    (OPTION_YES..=OPTION_NO_WITH_VETO).contains(&option)
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Proposal {
    pub status: i32,
    pub is_expedited: bool,
    pub submit_time: u64,
    pub deposit_end_time: u64,
    pub voting_start_time: u64,
    pub voting_end_time: u64,
    pub total_deposit: U256,
    pub tally: [U256; 4],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WeightedVote {
    pub option: i32,
    pub weight: u64,
}

/// A tally in progress: dec-scaled results by option, the power counted, and
/// the held electorate id chosen when counting began.
#[derive(Debug, Clone, Default)]
pub struct Tally {
    pub results: [U256; 4],
    pub power: U256,
    pub counting: bool,
    pub electorate: u64,
}

/// One validator's bonded stake at electorate capture time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ElectorateValidator {
    pub operator: Address,
    pub tokens: U256,
    pub shares: U256,
}

/// A captured or live electorate snapshot used to weigh votes.
#[derive(Debug, Clone, Default)]
pub struct ElectorateSnapshot {
    pub id: u64,
    pub validators: Vec<ElectorateValidator>,
}

impl ElectorateSnapshot {
    pub fn find(&self, op: Address) -> Option<&ElectorateValidator> {
        self.validators.iter().find(|v| v.operator == op)
    }

    pub fn total_tokens(&self) -> U256 {
        self.validators.iter().map(|v| v.tokens).sum()
    }
}

impl Tally {
    pub fn result(&mut self, option: i32) -> &mut U256 {
        &mut self.results[(option - OPTION_YES) as usize]
    }
}

/// gov's contract storage.
pub struct GovStore<'s> {
    pub s: Store<'s>,
}

/// A proposal queue: a heap of (end time, id) keys.
#[derive(Clone, Copy)]
pub struct Queue(Heap);

pub(super) fn queue_key(end: u64, id: u64) -> [u8; 32] {
    let mut key = [0; 32];
    key[16..24].copy_from_slice(&end.to_be_bytes());
    key[24..].copy_from_slice(&id.to_be_bytes());
    key
}

fn proposal_base(id: u64) -> U256 {
    map_u64(slot(SLOT_PROPOSALS), id)
}

fn vote_base(id: u64, voter: Address) -> U256 {
    map_address(map_u64(slot(SLOT_VOTES), id), voter)
}

fn deposit_slot(id: u64, depositor: Address) -> U256 {
    map_address(map_u64(slot(SLOT_DEPOSITS), id), depositor)
}

fn tally_base(id: u64) -> U256 {
    map_u64(slot(SLOT_TALLIES), id)
}

fn deduction_slot(id: u64, validator: Address) -> U256 {
    map_address(map_u64(slot(SLOT_TALLY_DEDUCTIONS), id), validator)
}

fn electorate_base(k: u64) -> U256 {
    map_u64(slot(SLOT_ELECTORATES), k)
}

fn electorate_validator_base(k: u64, op: Address) -> U256 {
    map_address(offset(electorate_base(k), 2), op)
}

fn frozen_shares_slot(k: u64, delegator: Address, validator: Address) -> U256 {
    map_address(
        map_address(offset(electorate_base(k), 6), delegator),
        validator,
    )
}

impl<'s> GovStore<'s> {
    pub fn new(state: &'s mut dyn NativeState) -> Self {
        Self {
            s: Store {
                state,
                address: ADDRESS,
            },
        }
    }

    pub fn state(&mut self) -> &mut dyn NativeState {
        &mut *self.s.state
    }

    pub fn last_proposal_id(&mut self) -> u64 {
        self.s.u64(slot(SLOT_PROPOSAL_IDS), 0)
    }

    pub fn starting_proposal_id(&mut self) -> u64 {
        self.s.u64(slot(SLOT_PROPOSAL_IDS), 8).max(1)
    }

    pub fn set_starting_proposal_id(&mut self, id: u64) {
        self.s.set_u64(slot(SLOT_PROPOSAL_IDS), 8, id);
    }

    pub fn proposal_id_count(&mut self) -> u64 {
        let (first, last) = (self.starting_proposal_id(), self.last_proposal_id());
        if last < first {
            0
        } else {
            last - first + 1
        }
    }

    pub fn next_proposal_id(&mut self) -> Result<u64, String> {
        let last = self.last_proposal_id();
        if last == u64::MAX {
            return Err("every proposal id has been assigned".into());
        }
        let id = (last + 1).max(self.starting_proposal_id());
        self.s.set_u64(slot(SLOT_PROPOSAL_IDS), 0, id);
        Ok(id)
    }

    pub fn params(&mut self) -> Gov {
        params::read_gov(self.state())
    }

    pub fn proposal(&mut self, id: u64) -> Option<Proposal> {
        if id < self.starting_proposal_id() || id > self.last_proposal_id() {
            return None;
        }
        let base = proposal_base(id);
        let status = self.s.i32(base, 0);
        if status == 0 {
            return None;
        }
        let s = &mut self.s;
        Some(Proposal {
            status,
            is_expedited: s.bool(base, 4),
            submit_time: s.u64(base, 6),
            deposit_end_time: s.u64(base, 14),
            voting_start_time: s.u64(base, 22),
            voting_end_time: s.u64(offset(base, 1), 0),
            total_deposit: s.u256(offset(base, 2)),
            tally: [3, 4, 5, 6].map(|n| s.u256(offset(base, n))),
        })
    }

    pub fn set_proposal(&mut self, id: u64, p: &Proposal) {
        let base = proposal_base(id);
        let s = &mut self.s;
        s.set_i32(base, 0, p.status);
        s.set_bool(base, 4, p.is_expedited);
        s.set_u64(base, 6, p.submit_time);
        s.set_u64(base, 14, p.deposit_end_time);
        s.set_u64(base, 22, p.voting_start_time);
        s.set_u64(offset(base, 1), 0, p.voting_end_time);
        s.set_u256(offset(base, 2), p.total_deposit);
        for (n, value) in (3..).zip(p.tally) {
            s.set_u256(offset(base, n), value);
        }
    }

    pub fn delete_proposal(&mut self, id: u64) -> Result<(), String> {
        self.set_proposal(id, &Proposal::default());
        self.set_content(id, 0, &[]).map_err(|e| e.0)
    }

    pub fn content(&mut self, id: u64) -> (u8, Result<Vec<u8>, InvalidString>) {
        let base = proposal_base(id);
        let content = self.s.bytes(offset(base, 7));
        (self.s.u8(base, 5), content)
    }

    pub fn content_chunks(&mut self, id: u64) -> Result<u64, String> {
        self.s
            .string_chunks(offset(proposal_base(id), 7))
            .map_err(|e| e.0)
    }

    pub fn set_content(&mut self, id: u64, kind: u8, content: &[u8]) -> Result<(), InvalidString> {
        let base = proposal_base(id);
        self.s.set_u8(base, 5, kind);
        self.s.set_bytes(offset(base, 7), content)
    }

    pub fn vote(&mut self, id: u64, voter: Address) -> Result<Vec<WeightedVote>, String> {
        let base = vote_base(id, voter);
        let n = self.s.u64(base, 0);
        if n > MAX_VOTE_OPTIONS {
            return Err(format!("invalid stored vote: {n} options"));
        }
        let data = array_data(base);
        let mut out = Vec::with_capacity(n as usize);
        for i in 0..n {
            let at = offset(data, i);
            let vote = WeightedVote {
                option: self.s.i32(at, 0),
                weight: self.s.u64(at, 4),
            };
            if !valid_option(vote.option) {
                return Err(format!("invalid stored vote: option {}", vote.option));
            }
            out.push(vote);
        }
        Ok(out)
    }

    pub fn set_vote(&mut self, id: u64, voter: Address, options: &[WeightedVote]) {
        let base = vote_base(id, voter);
        let old = self.s.u64(base, 0).min(MAX_VOTE_OPTIONS);
        let data = array_data(base);
        for (i, o) in (0..).zip(options) {
            let at = offset(data, i);
            self.s.set_word(at, [0; 32]);
            self.s.set_i32(at, 0, o.option);
            self.s.set_u64(at, 4, o.weight);
        }
        for i in options.len() as u64..old {
            self.s.set_word(offset(data, i), [0; 32]);
        }
        self.s
            .set_word(base, slot(options.len() as u64).to_be_bytes());
    }

    pub fn deposit(&mut self, id: u64, depositor: Address) -> U256 {
        self.s.u256(deposit_slot(id, depositor))
    }

    pub fn set_deposit(&mut self, id: u64, depositor: Address, amount: U256) {
        self.s.set_u256(deposit_slot(id, depositor), amount);
    }

    pub fn depositors(id: u64) -> Set {
        Set {
            base: map_u64(slot(SLOT_DEPOSITORS), id),
        }
    }

    pub fn depositor_count(&mut self, id: u64) -> Result<u64, String> {
        let n = Self::depositors(id).len(&mut self.s);
        if n > MAX_DEPOSITORS {
            return Err(format!("invalid stored deposits: {n} depositors"));
        }
        Ok(n)
    }

    pub fn voters(id: u64) -> Set {
        Set {
            base: map_u64(slot(SLOT_VOTERS), id),
        }
    }

    pub fn has_member(&mut self, set: Set, who: Address) -> bool {
        set.contains(&mut self.s, address_key(who))
    }

    pub fn tally(&mut self, id: u64) -> Tally {
        let base = tally_base(id);
        Tally {
            results: [0, 1, 2, 3].map(|n| self.s.u256(offset(base, n))),
            power: self.s.u256(offset(base, 4)),
            counting: self.s.bool(offset(base, 5), 0),
            electorate: self.s.u64(offset(base, 5), 1),
        }
    }

    pub fn set_tally(&mut self, id: u64, t: &Tally) {
        let base = tally_base(id);
        for (n, value) in (0..).zip(t.results) {
            self.s.set_u256(offset(base, n), value);
        }
        self.s.set_u256(offset(base, 4), t.power);
        self.s.set_bool(offset(base, 5), 0, t.counting);
        self.s.set_u64(offset(base, 5), 1, t.electorate);
    }

    pub fn tally_counting(&mut self, id: u64) -> bool {
        self.s.bool(offset(tally_base(id), 5), 0)
    }

    pub fn deduction(&mut self, id: u64, validator: Address) -> U256 {
        self.s.u256(deduction_slot(id, validator))
    }

    pub fn set_deduction(&mut self, id: u64, validator: Address, shares: U256) {
        self.s.set_u256(deduction_slot(id, validator), shares);
    }

    /// Inclusive `(first, last)` range of currently held electorates. Empty when `first > last`.
    pub fn held_electorates(&mut self) -> (u64, u64) {
        let captured = self.s.u64(slot(SLOT_ELECTORATE_IDS), 0);
        let released = self.s.u64(slot(SLOT_ELECTORATE_IDS), 8);
        (released.saturating_add(1), captured)
    }

    pub fn set_released_electorates(&mut self, id: u64) {
        self.s.set_u64(slot(SLOT_ELECTORATE_IDS), 8, id);
    }

    pub fn electorate_until(&mut self, k: u64) -> u64 {
        self.s.u64(electorate_base(k), 0)
    }

    pub fn set_electorate_until(&mut self, k: u64, until: u64) {
        self.s.set_u64(electorate_base(k), 0, until);
    }

    pub fn capture_electorate(&mut self, snap: &ElectorateSnapshot) -> Result<u64, String> {
        let captured = self.s.u64(slot(SLOT_ELECTORATE_IDS), 0);
        if captured == u64::MAX {
            return Err("every electorate id has been assigned".into());
        }
        let id = captured + 1;
        let base = electorate_base(id);
        let ops_slot = offset(base, 1);
        let data = array_data(ops_slot);
        let n = snap.validators.len() as u64;
        self.s.set_u256(ops_slot, U256::from(n));
        for (i, v) in snap.validators.iter().enumerate() {
            self.s.set_address_at(offset(data, i as u64), 0, v.operator);
            let vbase = electorate_validator_base(id, v.operator);
            self.s.set_u256(offset(vbase, 0), v.tokens);
            self.s.set_u256(offset(vbase, 1), v.shares);
        }
        self.s.set_u64(slot(SLOT_ELECTORATE_IDS), 0, id);
        Ok(id)
    }

    pub fn electorate_operators(&mut self, k: u64) -> Result<Vec<Address>, String> {
        let ops_slot = offset(electorate_base(k), 1);
        let n = self.s.u256(ops_slot);
        if n > U256::from(MAX_ELECTORATE) {
            return Err(format!("electorate {k} has {n} validators"));
        }
        let n = n.to::<u64>();
        let data = array_data(ops_slot);
        let mut ops = Vec::with_capacity(n as usize);
        for i in 0..n {
            ops.push(self.s.address_at(offset(data, i), 0));
        }
        Ok(ops)
    }

    pub fn electorate(&mut self, k: u64) -> Result<ElectorateSnapshot, String> {
        let (first, last) = self.held_electorates();
        if k < first || k > last {
            return Err(format!("electorate {k} is not held"));
        }
        let ops = self.electorate_operators(k)?;
        let mut validators = Vec::with_capacity(ops.len());
        for op in ops {
            let vbase = electorate_validator_base(k, op);
            let tokens = self.s.u256(offset(vbase, 0));
            let shares = self.s.u256(offset(vbase, 1));
            if !shares.is_zero() {
                validators.push(ElectorateValidator {
                    operator: op,
                    tokens,
                    shares,
                });
            }
        }
        Ok(ElectorateSnapshot { id: k, validators })
    }

    pub fn in_electorate(&mut self, k: u64, op: Address) -> bool {
        let vbase = electorate_validator_base(k, op);
        !self.s.u256(offset(vbase, 1)).is_zero()
    }

    pub fn clear_electorate(&mut self, k: u64, operators: &[Address]) {
        self.set_electorate_until(k, 0);
        let ops_slot = offset(electorate_base(k), 1);
        let data = array_data(ops_slot);
        for (i, &op) in operators.iter().enumerate() {
            self.s.set_u256(offset(data, i as u64), U256::ZERO);
            let vbase = electorate_validator_base(k, op);
            self.s.set_u256(offset(vbase, 0), U256::ZERO);
            self.s.set_u256(offset(vbase, 1), U256::ZERO);
        }
        self.s.set_u256(ops_slot, U256::ZERO);
    }

    pub fn frozen_delegators(k: u64) -> Set {
        Set {
            base: offset(electorate_base(k), 3),
        }
    }

    pub fn frozen_validators(k: u64, delegator: Address) -> Set {
        Set {
            base: map_address(offset(electorate_base(k), 5), delegator),
        }
    }

    pub fn frozen_shares(&mut self, k: u64, delegator: Address, validator: Address) -> U256 {
        self.s.u256(frozen_shares_slot(k, delegator, validator))
    }

    pub fn set_frozen_shares(
        &mut self,
        k: u64,
        delegator: Address,
        validator: Address,
        shares: U256,
    ) {
        self.s
            .set_u256(frozen_shares_slot(k, delegator, validator), shares);
    }

    /// Oldest held electorate whose `until == 0` or `until >= end`.
    pub fn electorate_through(&mut self, end: u64) -> Option<u64> {
        let (first, last) = self.held_electorates();
        let mut k = first;
        while k <= last && k - first < MAX_HELD_ELECTORATES {
            let until = self.electorate_until(k);
            if until == 0 || until >= end {
                return Some(k);
            }
            k += 1;
        }
        None
    }

    /// Oldest held electorate if no queued voting proposal can still need it.
    pub fn releasable_electorate(&mut self, now: u64) -> Option<u64> {
        let (first, last) = self.held_electorates();
        if first > last {
            return None;
        }
        let mut until = self.electorate_until(first);
        if until == 0 {
            until = now;
        }
        if let Some((_, head_end)) = VOTING_QUEUE.head(self) {
            if head_end <= until {
                return None;
            }
        }
        Some(first)
    }
}

pub const VOTING_QUEUE: Queue = Queue(Heap {
    set: Set {
        base: U256::from_limbs([SLOT_VOTING_QUEUE, 0, 0, 0]),
    },
});
pub const DEPOSIT_QUEUE: Queue = Queue(Heap {
    set: Set {
        base: U256::from_limbs([SLOT_DEPOSIT_QUEUE, 0, 0, 0]),
    },
});

impl Queue {
    pub fn len(self, g: &mut GovStore<'_>) -> u64 {
        self.0.len(&mut g.s)
    }

    pub fn add(self, g: &mut GovStore<'_>, id: u64, end: u64) {
        self.0.push(&mut g.s, queue_key(end, id));
    }

    pub fn remove(self, g: &mut GovStore<'_>, id: u64, end: u64) {
        self.0.remove(&mut g.s, queue_key(end, id));
    }

    pub fn pop_head(self, g: &mut GovStore<'_>) {
        self.0.pop_min(&mut g.s);
    }

    /// The head's id and end time, if the queue is non-empty.
    pub fn head(self, g: &mut GovStore<'_>) -> Option<(u64, u64)> {
        if self.len(g) == 0 {
            return None;
        }
        let key = self.0.at(&mut g.s, 0);
        let end = u64::from_be_bytes(key[16..24].try_into().expect("8 bytes"));
        Some((member_u64(key), end))
    }

    /// The head's id and end time, if it ends by `now`.
    pub fn due(self, g: &mut GovStore<'_>, now: u64) -> Option<(u64, u64)> {
        let (id, end) = self.head(g)?;
        (end <= now).then_some((id, end))
    }
}
