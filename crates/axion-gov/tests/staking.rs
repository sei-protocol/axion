mod common;

use alloy_primitives::{address, keccak256, Address, B256, U256};
use axion_engine::{Env, NativeCall, NativeOutcome, NativeState};
use axion_gov::abi::{self, Token};
use axion_gov::params::{self, Staking};
use axion_gov::solstorage::address_key;
use axion_gov::staking::endblock::{take, END_BLOCK_BUDGET};
use axion_gov::staking::storage::{
    at, Queue, StakingStore, UnbondingEntry, Validator, ValidatorPower, QUEUE_COMPLETION_TIME,
    RQ_CREATION_HEIGHT, RQ_DELEGATOR, RQ_DST_VALIDATOR, RQ_INITIAL_BALANCE, RQ_SHARES_DST,
    RQ_SRC_VALIDATOR, STATUS_BONDED, STATUS_UNBONDED, STATUS_UNBONDING,
};
use axion_gov::staking::{
    self, bonded_escrow, consensus_power, dec, not_bonded_escrow, required_gas, run, staged,
    BondedValidator, ADDRESS, POWER_REDUCTION,
};
use common::MemState;
use revm::primitives::hardfork::SpecId;

const VAL1: Address = address!("0000000000000000000000000000000000000a01");
const VAL2: Address = address!("0000000000000000000000000000000000000a02");
const VAL3: Address = address!("0000000000000000000000000000000000000a03");
const ALICE: Address = address!("00000000000000000000000000000000000a11ce");
const BOB: Address = address!("0000000000000000000000000000000000000b0b");
const NUMBER: u64 = 7;
const TIMESTAMP: u64 = 1_000;
const SECOND: u64 = 1_000_000_000;
const GAS_LIMIT: u64 = 30_000_000;

fn sei(n: u64) -> U256 {
    U256::from(n) * POWER_REDUCTION
}

fn shares(tokens: U256) -> U256 {
    tokens * dec::ONE
}

fn test_params() -> Staking {
    Staking {
        unbonding_time: 100 * SECOND,
        max_validators: 2,
        max_entries: 7,
        max_voting_power_ratio: dec::ONE,
        max_voting_power_enforcement_threshold: U256::ZERO,
        create_validator_enabled: false,
    }
}

fn env() -> Env {
    Env {
        chain_id: 713_715,
        spec: SpecId::AMSTERDAM,
        number: NUMBER,
        timestamp: TIMESTAMP,
        time_nanos: TIMESTAMP * SECOND,
        gas_limit: 30_000_000,
        coinbase: Address::ZERO,
        base_fee: U256::ZERO,
        prevrandao: B256::ZERO,
        parent_hash: B256::ZERO,
        epoch: None,
        closing_epoch: None,
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Ok,
    Revert(String),
    Halt(String),
}

#[derive(Default, Clone, Copy)]
struct Opts {
    value: U256,
    read_only: bool,
    delegate_call: bool,
}

struct Harness {
    state: MemState,
    number: u64,
    timestamp: u64,
}

impl Harness {
    fn empty() -> Self {
        Self {
            state: MemState::metered(),
            number: NUMBER - 1,
            timestamp: TIMESTAMP - 1,
        }
    }

    /// The state sei-chain's harness reaches after genesis and its first
    /// EndBlock: val1 and val2 bonded on 30 and 20 SEI, val3 unbonded on 10.
    fn new(p: Staking) -> Self {
        let mut h = Self::empty();
        let state = &mut h.state;
        staking::set_params(state, &p).unwrap();
        let mut st = StakingStore::new(state);
        for (i, op) in [VAL1, VAL2, VAL3].into_iter().enumerate() {
            let tokens = sei(30 - 10 * i as u64);
            let v = Validator {
                consensus_pubkey: B256::from(address_key(op)),
                status: STATUS_UNBONDED,
                tokens,
                delegator_shares: shares(tokens),
                min_self_delegation: sei(1),
                ranked: true,
                ..Default::default()
            };
            st.set_validator(op, &v);
            StakingStore::validator_set().add(&mut st.s, address_key(op));
            st.set_validator_by_pubkey(v.consensus_pubkey, op);
            st.set_delegation(op, op, v.delegator_shares);
            st.power_insert(op, consensus_power(tokens));
        }
        state.add_balance(not_bonded_escrow(), sei(60));
        assert_eq!(h.end_block(), Vec::<String>::new());
        h
    }

    fn env(&self) -> Env {
        Env {
            number: self.number,
            timestamp: self.timestamp,
            time_nanos: self.timestamp * SECOND,
            ..env()
        }
    }

    /// Ends the current block and starts the next, one second later.
    fn end_block(&mut self) -> Vec<String> {
        self.end(None)
    }

    /// Ends the current block as the last of the epoch in progress.
    fn end_current_epoch(&mut self) -> Vec<String> {
        let epoch = self.store().current_epoch();
        self.end_epoch(epoch)
    }

    /// Ends the current block as the last of `epoch`.
    fn end_epoch(&mut self, epoch: u64) -> Vec<String> {
        self.end(Some(epoch))
    }

    fn end(&mut self, closing_epoch: Option<u64>) -> Vec<String> {
        let block = self.block(closing_epoch);
        let failures = staking::end_block(&mut self.state, block);
        self.number += 1;
        self.timestamp += 1;
        failures
    }

    /// Ends blocks until it has ended one at least `d` nanoseconds after the
    /// current block, the last of them closing the epoch in progress, and
    /// returns every block's failures.
    fn advance(&mut self, d: u64) -> Vec<String> {
        let end = self.timestamp * SECOND + d;
        let mut failures = Vec::new();
        while self.timestamp * SECOND < end {
            failures.extend(self.end_block());
        }
        failures.extend(self.end_current_epoch());
        failures
    }

    fn last_validators(&mut self) -> Vec<(Address, u64)> {
        let set = self.store().last_validators().unwrap();
        set.into_iter().map(|v| (v.operator, v.power)).collect()
    }

    fn queue_len(&mut self, q: Queue) -> u64 {
        let mut st = self.store();
        let mut q = st.queue(q);
        q.tail() - q.head()
    }

    fn store(&mut self) -> StakingStore<'_> {
        StakingStore::new(&mut self.state)
    }

    fn run(&mut self, caller: Address, opts: Opts, input: &[u8]) -> Outcome {
        let env = self.env();
        let (outcome, output) = execute(&mut self.state, &env, caller, opts, input);
        if outcome == Outcome::Ok {
            assert_eq!(output, U256::from(1).to_be_bytes::<32>());
        }
        outcome
    }

    fn call(&mut self, caller: Address, opts: Opts, signature: &str, args: &[U256]) -> Outcome {
        let mut input = abi::selector(signature).to_vec();
        input.extend(args.iter().flat_map(|w| w.to_be_bytes::<32>()));
        self.run(caller, opts, &input)
    }

    fn delegate(&mut self, delegator: Address, op: Address, amount: U256) -> Outcome {
        self.state.add_balance(delegator, amount);
        let opts = Opts {
            value: amount,
            ..Default::default()
        };
        let outcome = self.call(delegator, opts, "delegate(address)", &[word(op)]);
        self.in_effect(outcome)
    }

    /// Returns `outcome`, or when the call staged its operations applies every
    /// staged operation at the current block, as its epoch's end would.
    fn in_effect(&mut self, outcome: Outcome) -> Outcome {
        if outcome != Outcome::Ok {
            return outcome;
        }
        let block = self.block(None);
        let mut st = self.store();
        let params = st.params();
        let mut failures = Vec::new();
        staged::apply_staged(block, &mut st, &params, u64::MAX, &mut failures);
        match failures.is_empty() {
            true => Outcome::Ok,
            false => Outcome::Halt(failures.join("\n")),
        }
    }

    fn block(&self, closing_epoch: Option<u64>) -> staking::Block {
        staking::Block {
            number: self.number,
            now: self.timestamp * SECOND,
            gas_limit: GAS_LIMIT,
            epoch: None,
            closing_epoch,
        }
    }

    fn undelegate(&mut self, delegator: Address, op: Address, amount: U256) -> Outcome {
        let outcome = self.call(
            delegator,
            Opts::default(),
            "undelegate(address,uint256)",
            &[word(op), amount],
        );
        self.in_effect(outcome)
    }

    fn redelegate(
        &mut self,
        delegator: Address,
        src: Address,
        dst: Address,
        amount: U256,
    ) -> Outcome {
        let signature = "redelegate(address,address,uint256)";
        let outcome = self.call(
            delegator,
            Opts::default(),
            signature,
            &[word(src), word(dst), amount],
        );
        self.in_effect(outcome)
    }

    fn validator(&mut self, op: Address) -> Validator {
        self.store().validator(op).unwrap()
    }

    fn shares(&mut self, delegator: Address, op: Address) -> U256 {
        self.store().delegation(delegator, op).0
    }

    fn power_index(&mut self) -> Vec<Address> {
        let mut st = self.store();
        (0..st.power_len()).map(|i| st.power_at(i)).collect()
    }

    fn last_log(&self) -> (Vec<B256>, Vec<U256>) {
        let log = self.state.logs.last().unwrap();
        let data = log.data.data.chunks(32).map(U256::from_be_slice).collect();
        (log.topics().to_vec(), data)
    }

    /// sei-chain's `requireInvariants`: shares, delegator indexes, escrows and
    /// the power index agree with the validators, and the power index holds
    /// the ranked validators, none of them jailed.
    fn require_invariants(&mut self, delegators: &[Address]) {
        let delegators: Vec<Address> = delegators
            .iter()
            .copied()
            .chain([VAL1, VAL2, VAL3])
            .collect();
        let (mut bonded, mut not_bonded, mut ranked) = (U256::ZERO, U256::ZERO, vec![]);
        for op in [VAL1, VAL2, VAL3] {
            let Some(v) = self.store().validator(op) else {
                continue;
            };
            let mut st = self.store();
            let total: U256 = delegators.iter().map(|&d| st.delegation(d, op).0).sum();
            assert_eq!(
                v.delegator_shares, total,
                "{op}'s shares are its delegations'"
            );
            let delegating: Vec<Address> = delegators
                .iter()
                .copied()
                .filter(|&d| st.delegation(d, op).1)
                .collect();
            let set = StakingStore::delegators(op);
            assert_eq!(set.len(&mut st.s), delegating.len() as u64);
            for d in delegating {
                assert!(set.contains(&mut st.s, address_key(d)));
            }
            if v.bonded() {
                bonded += v.tokens;
            } else {
                not_bonded += v.tokens;
            }
            if v.ranked {
                assert!(!v.jailed, "ranked {op} is not jailed");
                ranked.push(op);
            }
            assert_eq!(st.validator_by_pubkey(v.consensus_pubkey), op);
        }
        for d in &delegators {
            for op in [VAL1, VAL2, VAL3] {
                for e in self.store().unbonding_entries(*d, op).unwrap() {
                    not_bonded += e.balance;
                }
            }
        }
        assert_eq!(self.state.balance(bonded_escrow()), bonded);
        assert_eq!(self.state.balance(not_bonded_escrow()), not_bonded);
        let mut index = self.power_index();
        let mut st = self.store();
        for pair in index.windows(2) {
            let (a, b) = (pair[0], pair[1]);
            let (pa, pb) = (st.validator_power(a), st.validator_power(b));
            assert!(
                axion_gov::staking::storage::ranks_before(pa, a, pb, b),
                "{index:?}"
            );
        }
        index.sort();
        assert_eq!(index, ranked, "the power index holds the ranked validators");
    }
}

/// Runs a call as sei-chain's harness does: the value moves to the contract
/// first, and a failed call writes nothing.
fn execute(
    state: &mut MemState,
    env: &Env,
    caller: Address,
    opts: Opts,
    input: &[u8],
) -> (Outcome, Vec<u8>) {
    let snap = state.snapshot();
    assert!(state.sub_balance(caller, opts.value));
    state.add_balance(ADDRESS, opts.value);
    let call = NativeCall {
        caller,
        address: ADDRESS,
        value: opts.value,
        read_only: opts.read_only,
        delegate_call: opts.delegate_call,
        call_code: false,
        input,
        registry_tx: false,
        env,
    };
    let (outcome, output) = match run(&call, state) {
        NativeOutcome::Return(out) => return (Outcome::Ok, out.to_vec()),
        NativeOutcome::Revert(out) => (Outcome::Revert(reason(&out)), out.to_vec()),
        NativeOutcome::Halt(reason) => (Outcome::Halt(reason), vec![]),
    };
    state.revert_to(snap);
    (outcome, output)
}

fn word(a: Address) -> U256 {
    U256::from_be_bytes(address_key(a))
}

fn topic(a: Address) -> B256 {
    a.into_word()
}

fn reason(out: &[u8]) -> String {
    assert_eq!(out[..4], abi::selector("Error(string)"));
    let len = U256::from_be_slice(&out[36..68]).to::<usize>();
    String::from_utf8(out[68..68 + len].to_vec()).unwrap()
}

fn reverts(outcome: Outcome, want: &str) {
    match outcome {
        Outcome::Revert(reason) => assert!(reason.contains(want), "{reason}"),
        other => panic!("{other:?} is not a revert with {want}"),
    }
}

fn halts(outcome: Outcome, want: &str) {
    match outcome {
        Outcome::Halt(reason) => assert!(reason.contains(want), "{reason}"),
        other => panic!("{other:?} is not a failure with {want}"),
    }
}

const INVALID_AMOUNT: &str = "amount must be a positive whole number of usei, in wei";

#[test]
fn delegate_issues_shares_and_bonds_the_tokens() {
    let mut h = Harness::new(test_params());
    assert_eq!(h.delegate(ALICE, VAL1, sei(5)), Outcome::Ok);
    assert_eq!(
        h.shares(ALICE, VAL1),
        shares(sei(5)),
        "a first exchange rate is one share per token"
    );
    let v = h.validator(VAL1);
    assert_eq!((v.tokens, v.delegator_shares), (sei(35), shares(sei(35))));
    assert_eq!(h.state.balance(bonded_escrow()), sei(55));
    assert_eq!(
        h.state.balance(ADDRESS),
        U256::ZERO,
        "the call's value leaves the precompile"
    );
    let event = keccak256("Delegate(address,address,uint256,uint64)");
    assert_eq!(
        h.last_log(),
        (
            vec![event, topic(ALICE), topic(VAL1)],
            vec![sei(5), U256::from(1)]
        )
    );
    h.require_invariants(&[ALICE]);
}

#[test]
fn delegate_to_an_unbonded_validator_funds_the_not_bonded_escrow() {
    let mut h = Harness::new(test_params());
    assert_eq!(h.delegate(ALICE, VAL3, sei(5)), Outcome::Ok);
    assert_eq!(h.state.balance(not_bonded_escrow()), sei(15));
    h.require_invariants(&[ALICE]);
}

#[test]
fn delegate_rejects_bad_calls() {
    let mut h = Harness::new(test_params());
    reverts(
        h.call(ALICE, Opts::default(), "delegate(address)", &[word(VAL1)]),
        INVALID_AMOUNT,
    );
    reverts(h.delegate(ALICE, VAL1, U256::from(1)), INVALID_AMOUNT);
    halts(h.delegate(ALICE, BOB, sei(1)), "validator does not exist");
    h.state.add_balance(ALICE, sei(1));
    let value = sei(1);
    let read_only = Opts {
        value,
        read_only: true,
        ..Default::default()
    };
    halts(
        h.call(ALICE, read_only, "delegate(address)", &[word(VAL1)]),
        "staticcall",
    );
    let delegate_call = Opts {
        value,
        delegate_call: true,
        ..Default::default()
    };
    halts(
        h.call(ALICE, delegate_call, "delegate(address)", &[word(VAL1)]),
        "delegatecall",
    );
    let paid = Opts {
        value,
        ..Default::default()
    };
    let signature = "undelegate(address,uint256)";
    halts(
        h.call(ALICE, paid, signature, &[word(VAL1), sei(1)]),
        "non-payable",
    );
    halts(
        h.run(ALICE, Opts::default(), &[1, 2, 3]),
        "unknown staking method",
    );
    halts(
        h.run(ALICE, Opts::default(), &abi::selector(signature)),
        "abi: attempting to unmarshal an empty string while arguments are expected",
    );
    h.require_invariants(&[ALICE]);
}

#[test]
fn calls_wait_for_params_and_the_first_bonded_set() {
    let mut h = Harness::empty();
    halts(h.delegate(ALICE, VAL1, sei(1)), "staking starts once");
    let mut h = Harness::new(test_params());
    h.store().set_last_total_power(U256::ZERO);
    halts(h.delegate(ALICE, VAL1, sei(1)), "staking starts once");
}

#[test]
fn undelegate_queues_an_unbonding_entry() {
    let mut h = Harness::new(test_params());
    assert_eq!(h.delegate(ALICE, VAL1, sei(5)), Outcome::Ok);
    assert_eq!(h.undelegate(ALICE, VAL1, sei(2)), Outcome::Ok);
    assert_eq!(h.shares(ALICE, VAL1), shares(sei(3)));
    assert_eq!(h.validator(VAL1).tokens, sei(33));
    let completion = TIMESTAMP * SECOND + test_params().unbonding_time;
    let entry = UnbondingEntry {
        creation_height: NUMBER,
        completion_time: completion,
        initial_balance: sei(2),
        balance: sei(2),
    };
    assert_eq!(
        h.store().unbonding_entries(ALICE, VAL1).unwrap(),
        vec![entry]
    );
    let mut st = h.store();
    let mut q = st.queue(Queue::UNBONDING);
    assert_eq!(q.tail() - q.head(), 1);
    let head = q.head();
    let e = q.entry(head);
    assert_eq!(st.unbonding_queue_entry(e), (ALICE, VAL1));
    assert_eq!(h.state.balance(bonded_escrow()), sei(53));
    assert_eq!(h.state.balance(not_bonded_escrow()), sei(12));
    let event = keccak256("Undelegate(address,address,uint256,uint64)");
    let want = (
        vec![event, topic(ALICE), topic(VAL1)],
        vec![sei(2), U256::from(1)],
    );
    assert_eq!(h.last_log(), want);
    h.require_invariants(&[ALICE]);
}

#[test]
fn undelegating_everything_removes_the_delegation() {
    let mut h = Harness::new(test_params());
    assert_eq!(h.delegate(ALICE, VAL1, sei(5)), Outcome::Ok);
    assert_eq!(h.undelegate(ALICE, VAL1, sei(5)), Outcome::Ok);
    assert!(!h.store().delegation(ALICE, VAL1).1);
    let mut st = h.store();
    assert_eq!(StakingStore::delegated_validators(ALICE).len(&mut st.s), 0);
    h.require_invariants(&[ALICE]);
}

#[test]
fn undelegate_rejects_bad_calls() {
    let mut h = Harness::new(test_params());
    assert_eq!(h.delegate(ALICE, VAL1, sei(5)), Outcome::Ok);
    reverts(h.undelegate(ALICE, VAL1, U256::ZERO), INVALID_AMOUNT);
    reverts(h.undelegate(ALICE, VAL1, U256::from(1)), INVALID_AMOUNT);
    halts(h.undelegate(ALICE, VAL1, sei(6)), "invalid shares amount");
    halts(h.undelegate(ALICE, BOB, sei(1)), "validator does not exist");
    halts(h.undelegate(BOB, VAL1, sei(1)), "no delegation");
    h.require_invariants(&[ALICE]);
}

#[test]
fn undelegate_stops_at_max_entries() {
    let mut h = Harness::new(Staking {
        max_entries: 2,
        ..test_params()
    });
    assert_eq!(h.delegate(ALICE, VAL1, sei(5)), Outcome::Ok);
    assert_eq!(h.undelegate(ALICE, VAL1, sei(1)), Outcome::Ok);
    assert_eq!(h.undelegate(ALICE, VAL1, sei(1)), Outcome::Ok);
    halts(
        h.undelegate(ALICE, VAL1, sei(1)),
        "too many unbonding delegation entries",
    );
    assert_eq!(h.delegate(ALICE, VAL2, sei(1)), Outcome::Ok);
    assert_eq!(
        h.undelegate(ALICE, VAL2, sei(1)),
        Outcome::Ok,
        "each validator has its own entries"
    );
    h.require_invariants(&[ALICE]);
}

#[test]
fn self_undelegation_below_the_minimum_does_not_jail() {
    let mut h = Harness::new(test_params());
    assert_eq!(h.delegate(ALICE, VAL2, sei(15)), Outcome::Ok);
    assert_eq!(h.undelegate(VAL2, VAL2, sei(20)), Outcome::Ok);
    let v = h.validator(VAL2);
    assert!(!v.jailed);
    assert_eq!(v.tokens, sei(15));
    assert_eq!(
        h.power_index(),
        [VAL1, VAL2, VAL3],
        "val2 keeps its place on alice's stake"
    );
    h.require_invariants(&[ALICE]);
}

#[test]
fn redelegate_moves_the_stake_and_queues_the_entry() {
    let mut h = Harness::new(test_params());
    assert_eq!(h.delegate(ALICE, VAL1, sei(5)), Outcome::Ok);
    assert_eq!(h.redelegate(ALICE, VAL1, VAL2, sei(2)), Outcome::Ok);
    assert_eq!(h.shares(ALICE, VAL1), shares(sei(3)));
    assert_eq!(h.shares(ALICE, VAL2), shares(sei(2)));
    assert_eq!(h.validator(VAL1).tokens, sei(33));
    assert_eq!(h.validator(VAL2).tokens, sei(22));
    let mut st = h.store();
    assert_eq!(
        st.redelegation_entry_count(ALICE, VAL1, VAL2),
        U256::from(1)
    );
    assert_eq!(st.receiving_redelegations(VAL2, ALICE), U256::from(1));
    let mut q = st.queue(Queue::REDELEGATION);
    assert_eq!(q.tail() - q.head(), 1);
    let head = q.head();
    let e = q.entry(head);
    let completion = TIMESTAMP * SECOND + test_params().unbonding_time;
    assert_eq!(q.due(completion), Some(e));
    let s = &mut st.s;
    assert_eq!(s.address_at(at(e, RQ_DELEGATOR), RQ_DELEGATOR.1), ALICE);
    assert_eq!(
        s.u64(at(e, RQ_CREATION_HEIGHT), RQ_CREATION_HEIGHT.1),
        NUMBER
    );
    assert_eq!(
        s.address_at(at(e, RQ_SRC_VALIDATOR), RQ_SRC_VALIDATOR.1),
        VAL1
    );
    assert_eq!(
        s.address_at(at(e, RQ_DST_VALIDATOR), RQ_DST_VALIDATOR.1),
        VAL2
    );
    assert_eq!(s.u256(at(e, RQ_INITIAL_BALANCE)), sei(2));
    assert_eq!(s.u256(at(e, RQ_SHARES_DST)), shares(sei(2)));
    let event = keccak256("Redelegate(address,address,address,uint256,uint64)");
    let topics = vec![event, topic(ALICE), topic(VAL1), topic(VAL2)];
    assert_eq!(h.last_log(), (topics, vec![sei(2), U256::from(1)]));
    h.require_invariants(&[ALICE]);
}

#[test]
fn redelegating_from_an_unbonded_validator_completes_at_once() {
    let mut h = Harness::new(test_params());
    assert_eq!(h.delegate(ALICE, VAL3, sei(5)), Outcome::Ok);
    assert_eq!(h.redelegate(ALICE, VAL3, VAL1, sei(5)), Outcome::Ok);
    let mut st = h.store();
    assert_eq!(st.redelegation_entry_count(ALICE, VAL3, VAL1), U256::ZERO);
    let mut q = st.queue(Queue::REDELEGATION);
    assert_eq!(q.head(), q.tail(), "no entry is queued");
    assert_eq!(
        h.state.balance(bonded_escrow()),
        sei(55),
        "the tokens move to the bonded escrow"
    );
    assert_eq!(h.last_log().1, [sei(5), U256::from(1)]);
    h.require_invariants(&[ALICE]);
}

#[test]
fn redelegating_from_an_unbonding_validator_completes_with_its_unbonding() {
    let mut h = Harness::new(test_params());
    let (height, time) = (3, TIMESTAMP * SECOND + 5);
    let mut v = h.validator(VAL3);
    v.status = STATUS_UNBONDING;
    v.unbonding_height = height;
    v.unbonding_time = time;
    h.store().set_validator(VAL3, &v);
    assert_eq!(h.redelegate(VAL3, VAL3, VAL1, sei(5)), Outcome::Ok);
    assert_eq!(h.state.balance(not_bonded_escrow()), sei(5));
    assert_eq!(h.state.balance(bonded_escrow()), sei(55));
    let mut st = h.store();
    let mut q = st.queue(Queue::REDELEGATION);
    let head = q.head();
    let e = q.entry(head);
    assert_eq!(q.due(time), Some(e));
    let s = &mut st.s;
    assert_eq!(
        s.u64(at(e, RQ_CREATION_HEIGHT), RQ_CREATION_HEIGHT.1),
        height
    );
    assert_eq!(h.last_log().1, [sei(5), U256::from(1)]);
}

#[test]
fn redelegating_the_last_shares_out_of_an_unbonded_validator_waits() {
    let mut h = Harness::new(test_params());
    assert_eq!(h.redelegate(VAL3, VAL3, VAL1, sei(10)), Outcome::Ok);
    assert!(
        h.store().validator(VAL3).is_none(),
        "the last shares out remove an unbonded validator"
    );
    let count = h.store().redelegation_entry_count(VAL3, VAL3, VAL1);
    assert_eq!(
        count,
        U256::from(1),
        "a missing source waits as a bonded one does"
    );
    assert_eq!(h.last_log().1, [sei(10), U256::from(1)]);
    let mut st = h.store();
    assert!(!StakingStore::validator_set().contains(&mut st.s, address_key(VAL3)));
    h.require_invariants(&[]);
}

#[test]
fn redelegating_out_of_an_open_redelegation_fails() {
    let mut h = Harness::new(test_params());
    assert_eq!(h.delegate(ALICE, VAL1, sei(5)), Outcome::Ok);
    assert_eq!(h.redelegate(ALICE, VAL1, VAL2, sei(2)), Outcome::Ok);
    halts(
        h.redelegate(ALICE, VAL2, VAL1, sei(1)),
        "redelegation to this validator already in progress",
    );
    h.require_invariants(&[ALICE]);
}

#[test]
fn redelegate_rejects_bad_calls() {
    let mut h = Harness::new(Staking {
        max_entries: 1,
        ..test_params()
    });
    assert_eq!(h.delegate(ALICE, VAL1, sei(5)), Outcome::Ok);
    reverts(h.redelegate(ALICE, VAL1, VAL2, U256::ZERO), INVALID_AMOUNT);
    halts(
        h.redelegate(ALICE, VAL1, VAL1, sei(1)),
        "cannot redelegate to the same validator",
    );
    halts(
        h.redelegate(ALICE, VAL1, BOB, sei(1)),
        "redelegation validator does not exist",
    );
    halts(
        h.redelegate(ALICE, BOB, VAL2, sei(1)),
        "validator does not exist",
    );
    halts(
        h.redelegate(ALICE, VAL1, VAL2, sei(6)),
        "invalid shares amount",
    );
    assert_eq!(h.redelegate(ALICE, VAL1, VAL2, sei(1)), Outcome::Ok);
    halts(
        h.redelegate(ALICE, VAL1, VAL2, sei(1)),
        "too many redelegation entries",
    );
    h.require_invariants(&[ALICE]);
}

#[test]
fn delegate_keeps_the_voting_power_ratio() {
    let p = Staking {
        max_voting_power_ratio: dec::ONE / U256::from(2),
        max_voting_power_enforcement_threshold: U256::from(1),
        ..test_params()
    };
    let mut h = Harness::new(p.clone());
    halts(
        h.delegate(ALICE, VAL1, sei(1)),
        "voting power ratio would exceed",
    );
    assert_eq!(h.delegate(ALICE, VAL2, sei(1)), Outcome::Ok);
    h.require_invariants(&[ALICE]);
}

#[test]
fn the_power_index_follows_every_change() {
    let mut h = Harness::new(test_params());
    assert_eq!(h.power_index(), [VAL1, VAL2, VAL3]);
    assert_eq!(h.delegate(ALICE, VAL3, sei(25)), Outcome::Ok);
    assert_eq!(h.power_index(), [VAL3, VAL1, VAL2]);
    assert_eq!(h.undelegate(ALICE, VAL3, sei(16)), Outcome::Ok);
    assert_eq!(h.power_index(), [VAL1, VAL2, VAL3]);
    assert_eq!(h.delegate(ALICE, VAL3, sei(1)), Outcome::Ok);
    assert_eq!(
        h.power_index(),
        [VAL1, VAL2, VAL3],
        "a tie goes to the lower address"
    );
    assert_eq!(h.delegate(BOB, VAL3, sei(11)), Outcome::Ok);
    assert_eq!(h.power_index(), [VAL3, VAL1, VAL2]);
    assert_eq!(h.redelegate(BOB, VAL3, VAL2, sei(11)), Outcome::Ok);
    assert_eq!(
        h.power_index(),
        [VAL2, VAL1, VAL3],
        "one call moves two validators"
    );
    h.require_invariants(&[ALICE, BOB]);
}

#[test]
fn retired_methods_revert_naming_the_replacement() {
    let mut h = Harness::new(test_params());
    fn s(v: &str) -> Token<'_> {
        Token::String(v)
    }
    let n = |v: u64| Token::Uint(U256::from(v));
    let bob = || Token::Uint(word(BOB));
    for (signature, args, want) in [
        (
            "delegate(string)",
            vec![s("seivaloper1")],
            "use delegate(address)",
        ),
        (
            "redelegate(string,string,uint256)",
            vec![s("a"), s("b"), n(1)],
            "use redelegate(address,address,uint256)",
        ),
        (
            "undelegate(string,uint256)",
            vec![s("a"), n(1)],
            "use undelegate(address,uint256)",
        ),
        (
            "delegateWithAuthorization(address,string)",
            vec![bob(), s("a")],
            "authorizations are not supported",
        ),
        (
            "revokeStakingAuthorization(address)",
            vec![bob()],
            "authorizations are not supported",
        ),
    ] {
        let mut input = abi::selector(signature).to_vec();
        input.extend(abi::encode(&args));
        reverts(
            h.run(
                ALICE,
                Opts {
                    read_only: true,
                    ..Default::default()
                },
                &input,
            ),
            want,
        );
    }
}

fn no_failures(failures: Vec<String>) {
    assert_eq!(failures, Vec::<String>::new());
}

#[test]
fn end_block_does_nothing_until_params_exist() {
    let mut h = Harness::empty();
    h.state.add_balance(not_bonded_escrow(), sei(1));
    h.store().power_insert(VAL1, U256::from(1));
    let before = h.state.clone();
    no_failures(h.end_block());
    assert_eq!(changes(&before, &h.state), (vec![], vec![]));
}

#[test]
fn the_first_end_block_bonds_the_top_validators() {
    let mut h = Harness::new(test_params());
    assert_eq!(h.last_validators(), [(VAL1, 30), (VAL2, 20)]);
    assert_eq!(h.store().last_total_power(), U256::from(50));
    assert_eq!(h.validator(VAL1).status, STATUS_BONDED);
    assert_eq!(h.validator(VAL2).status, STATUS_BONDED);
    assert_eq!(h.validator(VAL3).status, STATUS_UNBONDED);
    assert_eq!(h.state.balance(bonded_escrow()), sei(50));
    assert_eq!(h.state.balance(not_bonded_escrow()), sei(10));
    h.require_invariants(&[]);
}

#[test]
fn a_validator_outranked_leaves_the_set_and_unbonds() {
    let p = test_params();
    let mut h = Harness::new(p.clone());
    assert_eq!(h.delegate(ALICE, VAL3, sei(15)), Outcome::Ok);
    no_failures(h.end_current_epoch());
    assert_eq!(h.last_validators(), [(VAL1, 30), (VAL3, 25)]);
    assert_eq!(h.store().last_total_power(), U256::from(55));
    assert_eq!(h.validator(VAL3).status, STATUS_BONDED);
    let v2 = h.validator(VAL2);
    assert_eq!(v2.status, STATUS_UNBONDING);
    assert_eq!(
        v2.unbonding_time,
        (h.timestamp - 1) * SECOND + p.unbonding_time
    );
    assert_eq!(v2.unbonding_height, h.number - 1);
    h.require_invariants(&[ALICE]);

    no_failures(h.advance(p.unbonding_time - 2 * SECOND));
    assert_eq!(h.validator(VAL2).status, STATUS_UNBONDING);
    no_failures(h.end_current_epoch());
    assert_eq!(h.validator(VAL2).status, STATUS_UNBONDED);
    assert_eq!(h.queue_len(Queue::VALIDATOR), 0);
    h.require_invariants(&[ALICE]);
}

#[test]
fn a_validator_that_bonds_again_skips_its_old_queue_entry() {
    let p = test_params();
    let mut h = Harness::new(p.clone());
    assert_eq!(h.delegate(ALICE, VAL3, sei(15)), Outcome::Ok);
    no_failures(h.end_current_epoch());
    assert_eq!(h.validator(VAL2).status, STATUS_UNBONDING);
    assert_eq!(h.delegate(BOB, VAL2, sei(20)), Outcome::Ok);
    no_failures(h.end_current_epoch());
    assert_eq!(h.validator(VAL2).status, STATUS_BONDED);

    no_failures(h.advance(p.unbonding_time));
    assert_eq!(h.validator(VAL2).status, STATUS_BONDED);
    assert_eq!(h.validator(VAL3).status, STATUS_UNBONDED);
    assert_eq!(h.queue_len(Queue::VALIDATOR), 0);
    h.require_invariants(&[ALICE, BOB]);
}

#[test]
fn an_unbonded_validator_with_no_shares_is_removed() {
    let p = test_params();
    let mut h = Harness::new(p.clone());
    assert_eq!(h.undelegate(VAL3, VAL3, sei(10)), Outcome::Ok);
    assert!(h.store().validator(VAL3).is_none());
    assert_eq!(h.power_index(), [VAL1, VAL2]);
    h.require_invariants(&[]);

    no_failures(h.advance(p.unbonding_time));
    assert_eq!(h.state.balance(not_bonded_escrow()), U256::ZERO);
    assert_eq!(h.state.balance(VAL3), sei(10));
}

#[test]
fn a_validator_finishing_unbonding_with_no_shares_is_removed() {
    let p = test_params();
    let mut h = Harness::new(p.clone());
    assert_eq!(h.undelegate(VAL2, VAL2, sei(20)), Outcome::Ok);
    no_failures(h.end_current_epoch());
    assert_eq!(h.validator(VAL2).status, STATUS_UNBONDING);
    no_failures(h.advance(p.unbonding_time));
    assert!(h.store().validator(VAL2).is_none());
    assert_eq!(h.state.balance(VAL2), sei(20));
    h.require_invariants(&[]);
}

#[test]
fn unbonding_pays_out_once_its_time_comes() {
    let p = test_params();
    let mut h = Harness::new(p.clone());
    assert_eq!(h.delegate(ALICE, VAL1, sei(5)), Outcome::Ok);
    assert_eq!(h.undelegate(ALICE, VAL1, sei(2)), Outcome::Ok);
    no_failures(h.advance(p.unbonding_time - SECOND));
    assert_eq!(h.state.balance(ALICE), U256::ZERO);
    assert_eq!(h.store().unbonding_entries(ALICE, VAL1).unwrap().len(), 1);
    no_failures(h.end_block());
    assert_eq!(h.state.balance(ALICE), sei(2));
    assert!(h.store().unbonding_entries(ALICE, VAL1).unwrap().is_empty());
    assert_eq!(h.queue_len(Queue::UNBONDING), 0);
    h.require_invariants(&[ALICE]);
}

#[test]
fn one_queue_entry_pays_every_matured_entry_of_its_delegation() {
    let p = test_params();
    let mut h = Harness::new(p.clone());
    assert_eq!(h.delegate(ALICE, VAL1, sei(5)), Outcome::Ok);
    assert_eq!(h.undelegate(ALICE, VAL1, sei(1)), Outcome::Ok);
    assert_eq!(h.undelegate(ALICE, VAL1, sei(2)), Outcome::Ok);
    no_failures(h.end_block());
    assert_eq!(h.undelegate(ALICE, VAL1, sei(1)), Outcome::Ok);
    no_failures(h.advance(p.unbonding_time - SECOND));
    assert_eq!(h.state.balance(ALICE), sei(3));
    assert_eq!(h.store().unbonding_entries(ALICE, VAL1).unwrap().len(), 1);
    no_failures(h.end_block());
    assert_eq!(h.state.balance(ALICE), sei(4));
    assert!(h.store().unbonding_entries(ALICE, VAL1).unwrap().is_empty());
    h.require_invariants(&[ALICE]);
}

#[test]
fn a_redelegation_completes_without_moving_tokens() {
    let p = test_params();
    let mut h = Harness::new(p.clone());
    assert_eq!(h.delegate(ALICE, VAL1, sei(5)), Outcome::Ok);
    assert_eq!(h.redelegate(ALICE, VAL1, VAL2, sei(2)), Outcome::Ok);
    let bonded = h.state.balance(bonded_escrow());
    no_failures(h.advance(p.unbonding_time));
    assert_eq!(
        h.store().redelegation_entry_count(ALICE, VAL1, VAL2),
        U256::ZERO
    );
    assert_eq!(h.store().receiving_redelegations(VAL2, ALICE), U256::ZERO);
    assert_eq!(h.queue_len(Queue::REDELEGATION), 0);
    assert_eq!(h.state.balance(bonded_escrow()), bonded);
    h.require_invariants(&[ALICE]);
}

#[test]
fn a_redelegation_from_an_unbonding_validator_ends_with_it() {
    let mut h = Harness::new(test_params());
    assert_eq!(h.delegate(ALICE, VAL2, sei(5)), Outcome::Ok);
    assert_eq!(h.delegate(BOB, VAL3, sei(20)), Outcome::Ok);
    no_failures(h.end_current_epoch());
    let v2 = h.validator(VAL2);
    assert_eq!(v2.status, STATUS_UNBONDING);
    no_failures(h.advance(10 * SECOND));

    assert_eq!(h.redelegate(ALICE, VAL2, VAL1, sei(5)), Outcome::Ok);
    let mut st = h.store();
    let e = st.queue(Queue::REDELEGATION).entry(0);
    assert_eq!(
        st.s.u64(at(e, QUEUE_COMPLETION_TIME), QUEUE_COMPLETION_TIME.1),
        v2.unbonding_time
    );
    assert_eq!(
        st.s.u64(at(e, RQ_CREATION_HEIGHT), RQ_CREATION_HEIGHT.1),
        v2.unbonding_height
    );
    h.require_invariants(&[ALICE, BOB]);
}

#[test]
fn a_shorter_unbonding_time_queues_behind_the_longer_ones() {
    let p = test_params();
    let mut h = Harness::new(p.clone());
    assert_eq!(h.delegate(ALICE, VAL1, sei(5)), Outcome::Ok);
    assert_eq!(h.undelegate(ALICE, VAL1, sei(1)), Outcome::Ok);
    let first = h.timestamp * SECOND + p.unbonding_time;
    let change = params::Change {
        subspace: b"staking".to_vec(),
        key: b"UnbondingTime".to_vec(),
        value: U256::from(10 * SECOND).to_be_bytes::<32>().to_vec(),
    };
    params::apply(&mut h.state, &[change]).unwrap();
    no_failures(h.end_current_epoch());
    assert_eq!(h.undelegate(ALICE, VAL1, sei(1)), Outcome::Ok);
    let entries = h.store().unbonding_entries(ALICE, VAL1).unwrap();
    assert_eq!(entries[1].completion_time, first);
    h.require_invariants(&[ALICE]);
}

#[test]
fn a_short_payout_is_reported_and_its_entries_kept() {
    let p = test_params();
    let mut h = Harness::new(p.clone());
    assert_eq!(h.delegate(ALICE, VAL1, sei(5)), Outcome::Ok);
    assert_eq!(h.undelegate(ALICE, VAL1, sei(2)), Outcome::Ok);
    assert_eq!(h.undelegate(ALICE, VAL1, sei(1)), Outcome::Ok);
    assert_eq!(h.delegate(BOB, VAL1, sei(1)), Outcome::Ok);
    assert_eq!(h.undelegate(BOB, VAL1, sei(1)), Outcome::Ok);
    // The escrow holds val3's 10 SEI and the entries' 4. Leave it 2.5: enough
    // for one of alice's entries but not both, and for bob's after hers.
    let left = sei(5) / U256::from(2);
    assert!(h.state.sub_balance(not_bonded_escrow(), sei(14) - left));
    // Each of alice's undelegations queued an entry that pays both of hers.
    let failures = h.advance(p.unbonding_time);
    assert_eq!(failures.len(), 2, "{failures:?}");
    for (i, f) in failures.iter().enumerate() {
        let want = format!(
            "stored data does not add up: unbonding queue entry {i} dropped: \
             paying {ALICE} from {VAL1}: escrow holds less than the transfer"
        );
        assert!(f.starts_with(&want), "{failures:?}");
    }
    assert_eq!(h.state.balance(ALICE), U256::ZERO);
    assert_eq!(h.store().unbonding_entries(ALICE, VAL1).unwrap().len(), 2);
    assert_eq!(h.state.balance(BOB), sei(1));
    assert_eq!(h.state.balance(not_bonded_escrow()), left - sei(1));
    assert_eq!(h.queue_len(Queue::UNBONDING), 0);
}

#[test]
fn the_end_block_budget_defers_the_rest() {
    let p = test_params();
    let mut h = Harness::new(p.clone());
    // Each entry costs two units: one for itself, one for the entry it pays.
    // That is one entry more than a 3000-unit budget pays.
    let n: u64 = 1_501;
    let delegators: Vec<Address> = (0..n)
        .map(|i| Address::left_padding_from(&(0x10000 + i).to_be_bytes()))
        .collect();
    for &d in &delegators {
        assert_eq!(h.delegate(d, VAL1, sei(1)), Outcome::Ok);
        assert_eq!(h.undelegate(d, VAL1, sei(1)), Outcome::Ok);
    }
    no_failures(h.advance(p.unbonding_time - SECOND));
    no_failures(h.end_block());
    assert_eq!(h.queue_len(Queue::UNBONDING), 1);
    let last = delegators[delegators.len() - 1];
    assert_eq!(h.state.balance(last), U256::ZERO);
    no_failures(h.end_block());
    assert_eq!(h.state.balance(last), sei(1));
    assert_eq!(h.queue_len(Queue::UNBONDING), 0);
}

#[test]
fn a_bonded_set_with_no_power_is_kept() {
    let mut h = Harness::new(Staking {
        max_validators: 1,
        ..test_params()
    });
    for (op, n) in [(VAL1, 30), (VAL2, 20), (VAL3, 10)] {
        assert_eq!(h.undelegate(op, op, sei(n)), Outcome::Ok);
    }
    assert_eq!(
        h.end_current_epoch(),
        ["stored data does not add up: bonded set kept as it was: the bonded set would have no power"]
    );
    assert_eq!(h.last_validators(), [(VAL1, 30)]);
    assert_eq!(h.validator(VAL1).status, STATUS_BONDED);
}

#[test]
fn take_spends_the_budget() {
    let mut budget = END_BLOCK_BUDGET;
    assert!(take(&mut budget, END_BLOCK_BUDGET + 1));
    assert_eq!(budget, 0);
    budget = 10;
    assert!(take(&mut budget, 10));
    assert!(!take(&mut budget, 1));
    budget = 10;
    assert!(!take(&mut budget, 11));
    assert_eq!(budget, 10);
}

#[test]
fn a_corrupt_queue_is_reported() {
    let mut h = Harness::new(test_params());
    // redelegationQueueBounds, slot 16, holds the head in its low 8 bytes.
    h.state.set_storage(ADDRESS, U256::from(16), U256::from(5));
    let failures = h.end_block();
    assert_eq!(failures.len(), 1, "{failures:?}");
    assert!(
        failures[0].starts_with(
            "stored data does not add up: redelegation queue: queue head is past its tail"
        ),
        "{failures:?}"
    );
}

type Changes = (Vec<(Address, U256, U256)>, Vec<(Address, U256)>);

fn changes(before: &MemState, after: &MemState) -> Changes {
    let mut storage: Vec<_> = before
        .storage
        .keys()
        .chain(after.storage.keys())
        .copied()
        .collect();
    storage.sort();
    storage.dedup();
    let get = |s: &MemState, k| s.storage.get(&k).copied().unwrap_or_default();
    let storage = storage
        .into_iter()
        .filter(|&k| get(before, k) != get(after, k))
        .map(|k| (k.0, k.1, get(after, k)))
        .collect();
    let mut balances: Vec<_> = before
        .balances
        .keys()
        .chain(after.balances.keys())
        .copied()
        .collect();
    balances.sort();
    balances.dedup();
    let get = |s: &MemState, a| s.balances.get(&a).copied().unwrap_or_default();
    let balances = balances
        .into_iter()
        .filter(|&a| get(before, a) != get(after, a))
        .map(|a| (a, get(after, a)))
        .collect();
    (storage, balances)
}

fn parse<T: std::str::FromStr<Err: std::fmt::Debug>>(v: &serde_json::Value) -> T {
    v.as_str().unwrap().parse().unwrap()
}

fn bytes(v: &serde_json::Value) -> Vec<u8> {
    alloy_primitives::hex::decode(v.as_str().unwrap()).unwrap()
}

fn expected_changes(v: &serde_json::Value) -> Changes {
    let list = |k: &str| v[k].as_array().cloned().unwrap_or_default();
    let storage = list("storage")
        .iter()
        .map(|s| (parse(&s["address"]), parse(&s["key"]), parse(&s["value"])))
        .collect();
    let balances = list("balances")
        .iter()
        .map(|b| (parse(&b["address"]), parse(&b["balance"])))
        .collect();
    (storage, balances)
}

/// The slot of staking's staged work.
const STAGED_WORK_SLOT: u64 = 25;

/// Sets the CreateValidatorEnabled param as a passed gov proposal would.
fn set_create_validator_enabled(state: &mut MemState, on: bool) {
    let change = params::Change {
        subspace: b"staking".to_vec(),
        key: b"CreateValidatorEnabled".to_vec(),
        value: U256::from(on as u8).to_be_bytes::<32>().to_vec(),
    };
    params::apply(state, &[change]).unwrap();
}

/// Replays the calls and EndBlocks `parity/sei-chain/stakingcalls` ran against
/// sei-chain, or the file `STAKING_CALLS` names, and checks each returns, logs,
/// fails and changes the same.
#[test]
fn calls_match_sei_chain() {
    let vectors = match std::env::var("STAKING_CALLS") {
        Ok(path) => std::fs::read_to_string(path).unwrap(),
        Err(_) => include_str!("testdata/staking_calls.json").into(),
    };
    let vectors: serde_json::Value = serde_json::from_str(&vectors).unwrap();
    let mut state = MemState::default();
    let (storage, balances) = expected_changes(&vectors["pre"]);
    for (address, slot, value) in storage {
        state.set_storage(address, slot, value);
    }
    for (address, balance) in balances {
        state.add_balance(address, balance);
    }
    for (i, c) in vectors["calls"].as_array().unwrap().iter().enumerate() {
        if let Some(work) = c["stagedWork"].as_u64() {
            state.set_storage(ADDRESS, U256::from(STAGED_WORK_SLOT), U256::from(work));
        }
        let gated = c["createValidatorDisabled"].as_bool().unwrap_or(false);
        if gated {
            set_create_validator_enabled(&mut state, false);
        }
        let before = state.clone();
        let caller = parse(&c["caller"]);
        state.add_balance(caller, parse(&c["fund"]));
        let env = Env {
            number: c["number"].as_u64().unwrap(),
            timestamp: c["unixNano"].as_u64().unwrap() / SECOND,
            time_nanos: c["unixNano"].as_u64().unwrap(),
            ..env()
        };
        let opts = Opts {
            value: parse(&c["value"]),
            read_only: c["readOnly"].as_bool().unwrap(),
            delegate_call: c["delegateCall"].as_bool().unwrap(),
        };
        let logs = state.logs.len();
        const GAS: u64 = 1 << 40;
        state.gas = (!c["unmetered"].as_bool().unwrap_or(false)).then_some(GAS);
        let (outcome, output) = execute(&mut state, &env, caller, opts, &bytes(&c["input"]));
        let staging_gas = GAS - state.gas.take().unwrap_or(GAS);
        assert_eq!(
            staging_gas,
            c["stagingGas"].as_u64().unwrap_or(0),
            "call {i}"
        );
        let want = match c["outcome"].as_str().unwrap() {
            "return" => Outcome::Ok,
            "revert" => Outcome::Revert(reason(&bytes(&c["output"]))),
            _ => Outcome::Halt(c["error"].as_str().unwrap().into()),
        };
        assert_eq!(outcome, want, "call {i}");
        assert_eq!(output, bytes(&c["output"]), "call {i}");
        let got_logs: Vec<_> = state.logs[logs..]
            .iter()
            .map(|l| (l.address, l.topics().to_vec(), l.data.data.to_vec()))
            .collect();
        let want_logs: Vec<_> = c["logs"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .iter()
            .map(|l| {
                let topics = l["topics"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(parse)
                    .collect::<Vec<B256>>();
                (parse(&l["address"]), topics, bytes(&l["data"]))
            })
            .collect();
        assert_eq!(got_logs, want_logs, "call {i}");
        assert_eq!(
            changes(&before, &state),
            expected_changes(&c["changed"]),
            "call {i}"
        );
        if gated {
            set_create_validator_enabled(&mut state, true);
        }
        let (slots, seized) = expected_changes(&c["tamper"]);
        let restore: Vec<_> = slots
            .iter()
            .map(|&(address, slot, _)| (address, slot, state.storage(address, slot)))
            .collect();
        for (address, slot, value) in slots {
            state.set_storage(address, slot, value);
        }
        for &(address, amount) in &seized {
            assert!(state.sub_balance(address, amount), "end block {i}");
        }
        let before = state.clone();
        let closing_epoch = c["closingEpoch"].as_u64();
        let block = staking::Block {
            number: env.number,
            now: env.time_nanos,
            gas_limit: env.gas_limit,
            epoch: c["epoch"].as_u64(),
            closing_epoch,
        };
        let failures = staking::end_block(&mut state, block);
        let want: Vec<String> = c["endBlockFailures"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .iter()
            .map(|f| f.as_str().unwrap().into())
            .collect();
        assert_eq!(failures, want, "end block {i}");
        assert_eq!(
            changes(&before, &state),
            expected_changes(&c["endBlockChanged"]),
            "end block {i}"
        );
        for (address, slot, value) in restore {
            state.set_storage(address, slot, value);
        }
        for (address, amount) in seized {
            state.add_balance(address, amount);
        }
    }
}

#[test]
fn required_gas_prices_known_methods_by_size() {
    let mut input = abi::selector("undelegate(address,uint256)").to_vec();
    input.extend([0; 64]);
    assert_eq!(required_gas(&input), 2_000 + 30 * 64);
    assert_eq!(required_gas(&[1]), 3_000);
    assert_eq!(
        required_gas(&abi::selector("revokeStakingAuthorization(address)")),
        2_000
    );
}

fn bonded(op: Address, power: u64) -> BondedValidator {
    BondedValidator {
        operator: op,
        consensus_pubkey: B256::from(address_key(op)),
        power,
    }
}

#[test]
fn bonded_validators_are_the_set_the_last_end_block_stored() {
    let mut h = Harness::new(test_params());
    let want = [bonded(VAL1, 30), bonded(VAL2, 20)];
    assert_eq!(staking::bonded_validators(&mut h.state).unwrap(), want);

    assert_eq!(h.delegate(ALICE, VAL3, sei(15)), Outcome::Ok);
    assert_eq!(
        staking::bonded_validators(&mut h.state).unwrap(),
        want,
        "a delegation moves the set only at an epoch's end"
    );
    no_failures(h.end_current_epoch());
    assert_eq!(
        staking::bonded_validators(&mut h.state).unwrap(),
        [bonded(VAL1, 30), bonded(VAL3, 25)],
        "the set moves at the epoch's end"
    );
}

#[test]
fn no_validators_are_bonded_before_staking_bonds_a_set() {
    let mut h = Harness::empty();
    assert_eq!(staking::bonded_validators(&mut h.state).unwrap(), []);
    staking::set_params(&mut h.state, &test_params()).unwrap();
    assert_eq!(staking::bonded_validators(&mut h.state).unwrap(), []);
}

#[test]
fn bonded_validators_fail_on_a_stored_set_that_does_not_add_up() {
    let mut h = Harness::new(test_params());
    let set = [(VAL1, 30), (ALICE, 20)].map(|(operator, power)| ValidatorPower { operator, power });
    h.store().set_last_validators(&set);
    assert_eq!(
        staking::bonded_validators(&mut h.state).unwrap_err(),
        format!("validator in the bonded set or power index does not exist: {ALICE}")
    );
    let base = axion_gov::solstorage::slot(0);
    h.state.set_storage(ADDRESS, base, U256::from(101));
    assert_eq!(
        staking::bonded_validators(&mut h.state).unwrap_err(),
        "invalid stored bonded set: 101 validators"
    );
}

#[test]
fn epoch_validators_are_the_set_at_the_latest_epoch_end() {
    let mut h = Harness::new(test_params());
    assert_eq!(staking::epoch_validators(&mut h.state).unwrap(), []);
    no_failures(h.end_epoch(0));
    let want = [bonded(VAL1, 30), bonded(VAL2, 20)];
    assert_eq!(staking::epoch_validators(&mut h.state).unwrap(), want);

    assert_eq!(h.delegate(ALICE, VAL3, sei(15)), Outcome::Ok);
    no_failures(h.end_block());
    assert_eq!(
        staking::epoch_validators(&mut h.state).unwrap(),
        want,
        "the snapshot moves only at the epoch's end"
    );
    no_failures(h.end_epoch(1));
    assert_eq!(
        staking::epoch_validators(&mut h.state).unwrap(),
        [bonded(VAL1, 30), bonded(VAL3, 25)]
    );
}

#[test]
fn no_epoch_validators_before_staking_starts() {
    let mut h = Harness::empty();
    assert_eq!(staking::epoch_validators(&mut h.state).unwrap(), []);
    no_failures(h.end_epoch(0));
    staking::set_params(&mut h.state, &test_params()).unwrap();
    assert_eq!(staking::epoch_validators(&mut h.state).unwrap(), []);
}

#[test]
fn epoch_validators_outlive_their_validators() {
    let mut h = Harness::new(test_params());
    no_failures(h.end_epoch(0));
    let want = staking::epoch_validators(&mut h.state).unwrap();
    h.store().delete_validator(VAL2).unwrap();
    assert_eq!(
        staking::epoch_validators(&mut h.state).unwrap(),
        want,
        "the snapshot holds val2's key itself"
    );
}

#[test]
fn an_epoch_whose_set_does_not_add_up_is_not_snapshotted() {
    let mut h = Harness::new(test_params());
    no_failures(h.end_epoch(0));
    let want = staking::epoch_validators(&mut h.state).unwrap();
    let set = [(VAL1, 30), (ALICE, 20)].map(|(operator, power)| ValidatorPower { operator, power });
    h.store().set_last_validators(&set);
    let unknown = format!("validator in the bonded set or power index does not exist: {ALICE}");
    assert_eq!(
        h.end_epoch(1),
        [
            format!("stored data does not add up: bonded set kept as it was: {unknown}"),
            format!("stored data does not add up: epoch 1's bonded set not snapshotted: {unknown}"),
        ]
    );
    assert_eq!(staking::epoch_validators(&mut h.state).unwrap(), want);
}

#[test]
fn epoch_validators_fail_on_a_stored_set_that_does_not_add_up() {
    let mut h = Harness::new(test_params());
    no_failures(h.end_epoch(0));
    h.state.set_storage(ADDRESS, U256::from(2), U256::from(101));
    assert_eq!(
        staking::epoch_validators(&mut h.state).unwrap_err(),
        "invalid stored bonded set: 101 validators"
    );
}

fn genesis_validator(op: Address, stake: u64) -> staking::GenesisValidator {
    staking::GenesisValidator {
        operator: op,
        consensus_pubkey: B256::from(address_key(op)),
        self_delegation: sei(stake),
        min_self_delegation: sei(1),
    }
}

/// Staking's genesis takes each self-delegation from its operator, and the
/// block's EndBlock bonds the validators. The first holds all the power when
/// it is written, which the voting power check lets through while nothing is
/// bonded.
#[test]
fn genesis_validators_bond_at_the_first_end_block() {
    let mut h = Harness::empty();
    h.state.add_balance(VAL1, sei(30));
    h.state.add_balance(VAL2, sei(20));
    let genesis = staking::Genesis {
        params: Staking {
            max_voting_power_ratio: dec::ONE / U256::from(2),
            ..test_params()
        },
        validators: vec![genesis_validator(VAL1, 30), genesis_validator(VAL2, 20)],
    };
    staking::write_genesis(h.block(None), &mut h.state, &genesis).unwrap();
    assert_eq!(h.state.balance(VAL1), U256::ZERO);
    assert_eq!(h.store().validator(VAL1).unwrap().status, STATUS_UNBONDED);
    assert_eq!(h.end_block(), Vec::<String>::new());
    assert_eq!(h.last_validators(), vec![(VAL1, 30), (VAL2, 20)]);
    assert_eq!(h.state.balance(bonded_escrow()), sei(50));
    assert!(staking::write_genesis(h.block(None), &mut h.state, &genesis).is_err());
}

#[test]
fn genesis_refuses_what_sei_chain_refuses() {
    let valid = || staking::Genesis {
        params: test_params(),
        validators: vec![genesis_validator(VAL1, 30), genesis_validator(VAL2, 20)],
    };
    assert_eq!(valid().validate(), Ok(()));
    type Mutation = fn(&mut staking::Genesis);
    let cases: [(&str, Mutation); 10] = [
        ("no operator", |g| g.validators[0].operator = Address::ZERO),
        ("no consensus key", |g| {
            g.validators[0].consensus_pubkey = B256::ZERO
        }),
        ("zero minimum", |g| {
            g.validators[0].min_self_delegation = U256::ZERO
        }),
        ("part of a usei", |g| {
            g.validators[0].self_delegation += U256::from(1)
        }),
        ("below its minimum", |g| {
            g.validators[0].min_self_delegation = sei(31)
        }),
        ("no power", |g| {
            g.validators[0].self_delegation = staking::WEI_PER_USEI;
            g.validators[0].min_self_delegation = staking::WEI_PER_USEI;
        }),
        ("shared operator", |g| g.validators[1].operator = VAL1),
        ("shared key", |g| {
            g.validators[1].consensus_pubkey = g.validators[0].consensus_pubkey
        }),
        ("more than max_validators", |g| g.params.max_validators = 1),
        ("invalid params", |g| g.params.max_entries = 0),
    ];
    for (name, mutate) in cases {
        let mut g = valid();
        mutate(&mut g);
        assert!(g.validate().is_err(), "{name}");
    }
}

/// Governance with staking runs staking at its address, and writes staking's
/// genesis when the chain's first block begins and never again.
#[test]
fn governance_writes_staking_genesis_when_the_first_block_begins() {
    use axion_engine::Natives;
    use axion_gov::{Governance, Upgrades};
    let genesis = staking::Genesis {
        params: test_params(),
        validators: vec![genesis_validator(VAL1, 30)],
    };
    let g = Governance::new(Default::default(), Default::default(), Upgrades::default())
        .with_staking(genesis);
    assert!(g.addresses().is_sorted() && g.addresses().contains(&ADDRESS));
    let mut state = MemState::metered();
    state.add_balance(VAL1, sei(60));
    g.begin_block(&Env { number: 1, ..env() }, &mut state)
        .unwrap();
    assert_eq!(state.balance(VAL1), sei(30));
    assert_eq!(
        StakingStore::new(&mut state)
            .validator(VAL1)
            .unwrap()
            .tokens,
        sei(30)
    );
    g.begin_block(&Env { number: 2, ..env() }, &mut state)
        .unwrap();
    assert_eq!(state.balance(VAL1), sei(30));
}

#[test]
fn validator_creation_policy_overrides_the_staking_parameter() {
    use axion_engine::Natives;
    use axion_gov::{Governance, Upgrades};

    let mut harness = Harness::new(test_params());
    set_create_validator_enabled(&mut harness.state, true);
    let mut input = abi::selector(
        "createValidator(bytes32,(string,string,string,string,string),uint256,uint256,uint256,uint256)",
    )
    .to_vec();
    input.extend(abi::encode(&[
        Token::Uint(U256::from(42)),
        Token::Tuple(vec![
            Token::String("validator"),
            Token::String(""),
            Token::String(""),
            Token::String(""),
            Token::String(""),
        ]),
        Token::Uint(U256::ZERO),
        Token::Uint(U256::ZERO),
        Token::Uint(U256::ZERO),
        Token::Uint(sei(1)),
    ]));
    let env = harness.env();
    let call = NativeCall {
        caller: ALICE,
        address: ADDRESS,
        value: sei(2),
        read_only: false,
        delegate_call: false,
        call_code: false,
        input: &input,
        registry_tx: false,
        env: &env,
    };
    harness.state.add_balance(ADDRESS, call.value);
    let governance = || {
        Governance::new(Default::default(), Default::default(), Upgrades::default()).with_staking(
            staking::Genesis {
                params: test_params(),
                validators: vec![genesis_validator(VAL1, 30)],
            },
        )
    };
    assert_eq!(
        governance()
            .without_validator_creation()
            .run(&call, &mut harness.state),
        NativeOutcome::Halt("validator creation is disabled".into())
    );
    assert!(harness.store().validator(ALICE).is_none());
    assert!(matches!(
        governance().run(&call, &mut harness.state),
        NativeOutcome::Return(_)
    ));
    assert!(harness.store().validator(ALICE).is_some());
}
