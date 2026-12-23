mod common;

use alloy_primitives::{hex, Address, B256, U256};
use axion_engine::NativeState;
use axion_gov::abi::{self, Token};
use axion_gov::solstorage::{address_key, offset};
use axion_gov::staking::storage::{
    self, at, Queue, StagedDelegation, StagedOperation, StakingStore, UnbondingEntry, Validator,
    ValidatorPower,
};
use axion_gov::staking::{self as staking, dec::Wide};
use common::MemState;
use revm::{
    context::{Context, TxEnv},
    database::{CacheDB, EmptyDB},
    primitives::TxKind,
    state::{AccountInfo, Bytecode},
    ExecuteEvm, MainBuilder, MainContext,
};

const E18: u64 = 1_000_000_000_000_000_000;

fn addr(n: u8) -> Address {
    Address::with_last_byte(n)
}

fn validator_base(op: Address) -> U256 {
    axion_gov::solstorage::map_address(U256::from(3), op)
}

#[test]
fn reads_compiler_writes() {
    let code = include_str!("testdata/StakingStorageHarness.bin-runtime");
    let contract = Address::repeat_byte(0xc0);
    let (op, other, delegator) = (addr(0xa1), addr(0xb2), addr(0xc3));
    let pubkey = B256::left_padding_from(&hex!("0ed25519"));
    let mut db = CacheDB::new(EmptyDB::default());
    let code = Bytecode::new_raw(hex::decode(code.trim()).unwrap().into());
    db.insert_account_info(contract, AccountInfo::default().with_code(code));
    let mut evm = Context::mainnet().with_db(db).build_mainnet();
    let mut data = abi::selector("seed(address,address,address,bytes32)").to_vec();
    data.extend(abi::encode(&[
        Token::Uint(U256::from_be_bytes(address_key(op))),
        Token::Uint(U256::from_be_bytes(address_key(other))),
        Token::Uint(U256::from_be_bytes(address_key(delegator))),
        Token::Uint(pubkey.into()),
    ]));
    let tx = TxEnv::builder()
        .kind(TxKind::Call(contract))
        .data(data.into())
        .gas_limit(10_000_000)
        .build()
        .unwrap();
    let outcome = evm.transact(tx).unwrap();
    assert!(outcome.result.is_success(), "{:?}", outcome.result);
    let mut state = MemState::default();
    for (slot, value) in &outcome.state[&contract].storage {
        state.set_storage(staking::ADDRESS, *slot, value.present_value);
    }
    let mut s = StakingStore::new(&mut state);

    assert_eq!(
        s.last_validators().unwrap(),
        [
            ValidatorPower {
                operator: op,
                power: 30
            },
            ValidatorPower {
                operator: other,
                power: 20
            }
        ]
    );
    assert_eq!(s.last_total_power(), U256::from(50));
    assert_eq!(
        s.epoch_validators().unwrap(),
        [staking::BondedValidator {
            operator: other,
            consensus_pubkey: pubkey,
            power: 21
        }]
    );
    assert_eq!(s.current_epoch(), 9);
    let e = s.queue(Queue::STAGED).due(10).expect("due");
    assert_eq!(
        s.staged_operation(e),
        StagedOperation {
            epoch: 10,
            kind: 3,
            delegator,
            validator: op,
            dst_validator: other,
            amount: U256::from(91),
        }
    );
    assert_eq!(
        s.staged_delegation(delegator, op),
        StagedDelegation {
            shares_out: U256::from(92),
            undelegations: 93,
            redelegations_out: 94,
            redelegations_in: 95,
        }
    );
    assert_eq!(s.staged_inbound(other), 96);
    assert_eq!(
        s.validator(op),
        Some(Validator {
            consensus_pubkey: pubkey,
            jailed: true,
            status: storage::STATUS_UNBONDING,
            tokens: U256::from(31) * U256::from(E18),
            delegator_shares: U256::from(32) * U256::from(E18) * U256::from(E18),
            unbonding_height: 33,
            unbonding_time: 34,
            min_self_delegation: U256::from(37),
            ranked: false,
        })
    );
    assert_eq!(
        s.pending_commission(op),
        Some(storage::PendingCommission {
            rate: U256::from(97),
            epoch: 98,
        })
    );
    assert_eq!(s.pending_commission(other), None);
    let base = validator_base(op);
    assert_eq!(
        s.s.string(at(base, storage::V_MONIKER)).unwrap(),
        "a moniker long enough to spill past one storage word"
    );
    assert_eq!(s.s.string(at(base, storage::V_DETAILS)).unwrap(), "d");
    assert_eq!(
        s.s.u256(at(base, storage::V_COMMISSION_RATE)),
        U256::from(35)
    );
    assert_eq!(s.s.u64(at(base, storage::V_COMMISSION_UPDATE), 0), 36);
    let set = StakingStore::validator_set();
    assert_eq!(set.len(&mut s.s), 2);
    assert!(set.contains(&mut s.s, address_key(other)));
    assert_eq!(s.validator_by_pubkey(pubkey), op);
    assert_eq!(s.power_len(), 2);
    assert_eq!((s.power_at(0), s.power_at(1)), (other, op));

    assert_eq!(s.delegation(delegator, op), (U256::from(41), true));
    assert!(StakingStore::delegated_validators(delegator).contains(&mut s.s, address_key(op)));
    assert!(StakingStore::delegators(op).contains(&mut s.s, address_key(delegator)));
    let entry = |n: u64| UnbondingEntry {
        creation_height: n,
        completion_time: n + 1,
        initial_balance: U256::from(n + 2),
        balance: U256::from(n + 3),
    };
    assert_eq!(
        s.unbonding_entries(delegator, op).unwrap(),
        [entry(51), entry(55)]
    );
    assert_eq!(
        s.redelegation_entry_count(delegator, op, other),
        U256::from(2)
    );
    assert_eq!(s.receiving_redelegations(other, delegator), U256::from(3));

    let mut q = s.queue(Queue::UNBONDING);
    assert_eq!((q.head(), q.tail()), (1, 2));
    assert_eq!(q.due(60), None);
    let e = q.due(61).expect("due");
    assert_eq!(s.unbonding_queue_entry(e), (delegator, op));

    let e = s.queue(Queue::REDELEGATION).due(71).expect("due");
    let (st, m) = (&mut s.s, |m: storage::Member| (at(e, m), m.1));
    let (slot, off) = m(storage::RQ_DELEGATOR);
    assert_eq!(st.address_at(slot, off), delegator);
    let (slot, off) = m(storage::RQ_CREATION_HEIGHT);
    assert_eq!(st.u64(slot, off), 72);
    let (slot, off) = m(storage::RQ_SRC_VALIDATOR);
    assert_eq!(st.address_at(slot, off), op);
    let (slot, off) = m(storage::RQ_DST_VALIDATOR);
    assert_eq!(st.address_at(slot, off), other);
    assert_eq!(st.u256(at(e, storage::RQ_INITIAL_BALANCE)), U256::from(73));
    assert_eq!(st.u256(at(e, storage::RQ_SHARES_DST)), U256::from(74));

    let mut vq = s.queue(Queue::VALIDATOR);
    assert_eq!(vq.head(), 4);
    let e = vq.due(81).expect("due");
    let off = storage::VQ_UNBONDING_HEIGHT.1;
    assert_eq!(s.s.u64(at(e, storage::VQ_UNBONDING_HEIGHT), off), 82);
    let off = storage::VQ_OPERATOR.1;
    assert_eq!(s.s.address_at(at(e, storage::VQ_OPERATOR), off), other);
}

#[test]
fn deleting_a_validator_clears_its_record() {
    let mut state = MemState::default();
    let mut s = StakingStore::new(&mut state);
    let op = addr(0xa1);
    let base = validator_base(op);
    s.set_validator(
        op,
        &Validator {
            consensus_pubkey: B256::with_last_byte(1),
            status: storage::STATUS_UNBONDED,
            tokens: U256::from(1),
            delegator_shares: U256::from(2),
            unbonding_time: 3,
            min_self_delegation: U256::from(4),
            ..Validator::default()
        },
    );
    for m in [
        storage::V_MONIKER,
        storage::V_IDENTITY,
        storage::V_WEBSITE,
        storage::V_SECURITY_CONTACT,
        storage::V_DETAILS,
    ] {
        s.s.set_string(at(base, m), &"x".repeat(100)).unwrap();
    }
    s.s.set_u256(at(base, storage::V_COMMISSION_MAX_CHANGE), U256::from(5));
    s.s.set_u256(offset(base, 14), U256::from(6));
    s.delete_validator(op).unwrap();
    assert!(state.storage.values().all(|v| v.is_zero()));
}

#[test]
fn unbonding_entries_reject_an_impossible_length() {
    let mut state = MemState::default();
    let (alice, val) = (addr(1), addr(2));
    let base = axion_gov::solstorage::map_address(
        axion_gov::solstorage::map_address(U256::from(11), alice),
        val,
    );
    state.set_storage(staking::ADDRESS, base, U256::from(1u64 << 32));
    let err = StakingStore::new(&mut state)
        .unbonding_entries(alice, val)
        .unwrap_err();
    assert!(
        err.starts_with(storage::ERR_INVALID_STORED_ENTRIES),
        "{err}"
    );
}

#[test]
fn a_queue_clamps_to_its_last_entry() {
    let mut state = MemState::default();
    let mut s = StakingStore::new(&mut state);
    let mut q = s.queue(Queue::UNBONDING);
    assert_eq!(q.clamp(5), 5, "an empty queue takes any time");
    let e = q.push(10).unwrap();
    assert_eq!(q.clamp(5), 10);
    assert_eq!(q.clamp(11), 11);
    q.pop();
    assert_eq!(q.head(), q.tail());
    assert_eq!(q.clamp(5), 5, "a drained queue takes any time");
    assert_eq!(q.due(100), None);
    assert_eq!(s.s.word(e), [0; 32], "pop zeroes the entry");
}

#[test]
fn delegations_are_indexed_by_delegator_and_validator() {
    let mut state = MemState::default();
    let mut s = StakingStore::new(&mut state);
    let (alice, bob, val1, val2) = (addr(1), addr(2), addr(0xa1), addr(0xa2));
    s.set_delegation(alice, val1, U256::from(1));
    s.set_delegation(alice, val1, U256::from(2));
    s.set_delegation(bob, val1, U256::from(3));
    s.set_delegation(alice, val2, U256::from(4));
    let members = |s: &mut StakingStore<'_>, op| {
        let set = StakingStore::delegators(op);
        (0..set.len(&mut s.s))
            .map(|i| axion_gov::solstorage::member_address(set.at(&mut s.s, i)))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        members(&mut s, val1),
        [alice, bob],
        "a top-up lists its delegator once"
    );
    assert_eq!(members(&mut s, val2), [alice]);
    s.remove_delegation(alice, val1);
    assert_eq!(members(&mut s, val1), [bob]);
    assert_eq!(members(&mut s, val2), [alice]);
    assert!(!StakingStore::delegated_validators(alice).contains(&mut s.s, address_key(val1)));
    assert_eq!(s.delegation(alice, val1), (U256::ZERO, false));
}

#[test]
fn the_power_index_orders_by_power_then_address() {
    let mut state = MemState::default();
    let mut s = StakingStore::new(&mut state);
    let tokens = |s: &mut StakingStore<'_>, op, sei: u64| {
        let v = Validator {
            status: storage::STATUS_BONDED,
            tokens: U256::from(sei) * staking::POWER_REDUCTION,
            ..Validator::default()
        };
        s.set_validator(op, &v);
    };
    let order = |s: &mut StakingStore<'_>| {
        (0..s.power_len())
            .map(|i| s.power_at(i))
            .collect::<Vec<_>>()
    };
    let (a, b, c) = (addr(1), addr(2), addr(3));
    for (op, sei) in [(b, 5), (a, 5), (c, 9)] {
        tokens(&mut s, op, sei);
        s.power_insert(op, U256::from(sei));
    }
    assert_eq!(order(&mut s), [c, a, b], "ties go to the lower address");
    tokens(&mut s, b, 10);
    s.power_move(b, U256::from(5), U256::from(10)).unwrap();
    assert_eq!(order(&mut s), [b, c, a]);
    tokens(&mut s, b, 1);
    s.power_move(b, U256::from(10), U256::from(1)).unwrap();
    assert_eq!(order(&mut s), [c, a, b]);
    let err = s.power_remove(a, U256::from(9)).unwrap_err();
    assert!(err.starts_with(storage::ERR_POWER_INDEX_CORRUPT), "{err}");
    s.power_remove(a, U256::from(5)).unwrap();
    assert_eq!(order(&mut s), [c, b]);
    assert_eq!(
        s.s.word(offset(axion_gov::solstorage::array_data(U256::from(6)), 2)),
        [0; 32]
    );
}

/// x/staking's exchange between tokens and shares, rounding included, from
/// `parity/sei-chain/sharemath`.
#[test]
fn share_math_matches_x_staking() {
    let vectors: Vec<std::collections::HashMap<String, String>> =
        serde_json::from_str(include_str!("testdata/staking_share_math.json")).unwrap();
    let n = |s: &str| U256::from_str_radix(s, 10).unwrap();
    for case in &vectors {
        let v = Validator {
            tokens: n(&case["tokens"]),
            delegator_shares: n(&case["delegatorShares"]),
            ..Validator::default()
        };
        let shares = v.shares_from_tokens(n(&case["amount"])).unwrap();
        assert_eq!(shares, Wide::from(n(&case["sharesFromTokens"])), "{case:?}");
        let tokens = v.tokens_from_shares(n(&case["shares"]));
        assert_eq!(tokens, Wide::from(n(&case["tokensFromShares"])), "{case:?}");
    }
    assert_eq!(vectors.len(), 500);
}
