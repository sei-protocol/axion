mod common;

use alloy_primitives::{hex, Address, B256, U256};
use axion_engine::{Env, NativeCall, NativeOutcome, NativeState, SpecId};
use axion_gov::abi::{self, Token};
use axion_gov::params::{self, Autobahn, Change, Distribution, Evm, Gov, Staking};
use common::MemState;
use revm::{
    context::{Context, TxEnv},
    database::{CacheDB, EmptyDB},
    primitives::TxKind,
    state::{AccountInfo, Bytecode},
    ExecuteEvm, MainBuilder, MainContext,
};

const E18: u64 = 1_000_000_000_000_000_000;
const DAY: u64 = 86_400_000_000_000;

fn gov() -> Gov {
    Gov {
        max_deposit_period: 2 * DAY,
        voting_period: 3 * DAY,
        expedited_voting_period: DAY,
        min_deposit: U256::from(E18),
        min_expedited_deposit: U256::from(2 * E18),
        quorum: U256::from(E18 / 1000 * 334),
        threshold: U256::from(E18 / 2),
        veto_threshold: U256::from(E18 / 1000 * 334),
        expedited_quorum: U256::from(E18 / 1000 * 667),
        expedited_threshold: U256::from(E18 / 1000 * 667),
    }
}

fn governed() -> MemState {
    let mut state = MemState::default();
    params::write_gov(&mut state, &gov()).unwrap();
    state
}

fn staking() -> Staking {
    Staking {
        unbonding_time: 21 * DAY,
        max_validators: 35,
        max_entries: 7,
        max_voting_power_ratio: U256::from(E18 / 5),
        max_voting_power_enforcement_threshold: U256::from(1_000_000),
        create_validator_enabled: false,
    }
}

fn change(key: &str, value: U256) -> Change {
    subspace_change("gov", key, value)
}

fn subspace_change(subspace: &str, key: &str, value: U256) -> Change {
    Change {
        subspace: subspace.as_bytes().to_vec(),
        key: key.as_bytes().to_vec(),
        value: value.to_be_bytes::<32>().to_vec(),
    }
}

#[test]
fn reads_compiler_writes() {
    let code = include_str!("testdata/ParamsStorageHarness.bin-runtime");
    let contract = Address::repeat_byte(0xc0);
    let mut db = CacheDB::new(EmptyDB::default());
    let code = Bytecode::new_raw(hex::decode(code.trim()).unwrap().into());
    db.insert_account_info(contract, AccountInfo::default().with_code(code));
    let mut evm = Context::mainnet().with_db(db).build_mainnet();
    let tx = TxEnv::builder()
        .kind(TxKind::Call(contract))
        .data(hex!("7d94792a").into())
        .gas_limit(10_000_000)
        .build()
        .unwrap();
    let outcome = evm.transact(tx).unwrap();
    assert!(outcome.result.is_success(), "{:?}", outcome.result);
    let mut state = MemState::default();
    for (slot, value) in &outcome.state[&contract].storage {
        state.set_storage(params::ADDRESS, *slot, value.present_value);
    }
    assert_eq!(
        params::read_gov(&mut state),
        Gov {
            max_deposit_period: 172_800_000_000_000,
            voting_period: 259_200_000_000_000,
            expedited_voting_period: 86_400_000_000_001,
            min_deposit: U256::from(3_500_000_000u64),
            min_expedited_deposit: U256::from(7_000_000_000u64),
            quorum: U256::from(334_000_000_000_000_000u64),
            threshold: U256::from(500_000_000_000_000_000u64),
            veto_threshold: U256::from(334_000_000_000_000_000u64),
            expedited_quorum: U256::from(667_000_000_000_000_000u64),
            expedited_threshold: U256::from(667_000_000_000_000_000u64),
        }
    );
    assert_eq!(
        params::read_staking(&mut state),
        Staking {
            max_voting_power_enforcement_threshold: U256::from(1_000_001),
            create_validator_enabled: true,
            ..staking()
        }
    );
    assert_eq!(
        params::read_evm(|slot| state.storage(params::ADDRESS, slot).to_be_bytes()),
        Some(Evm {
            max_increase: U256::from(18_900_000_000_000_000u64),
            max_decrease: U256::from(3_900_000_000_000_000u64),
            min_fee_per_gas: U256::from(1_000_000_000u64) * U256::from(E18),
            base_fee_lag: 3,
        })
    );
    assert_eq!(
        params::read_distribution(&mut state),
        Distribution {
            withdraw_addr_enabled: true,
            dao_address: Address::from_word(B256::from(U256::from(0xda0da))),
        }
    );
    assert_eq!(
        params::read_autobahn(&mut state),
        Autobahn {
            epoch_length: 108_000,
            view_timeout: 1_500_000_000,
            road_interval: 150_000_000,
            lane_range_cap: 10,
            lane_buffer_cap: 40,
            max_gas: 100_000_000,
            max_gas_wanted: 50_000_000,
            max_txs: 1_000,
        }
    );
}

#[test]
fn writes_gov_once_and_applies_changes_as_a_whole() {
    let mut state = governed();
    assert!(params::has_gov(&mut state));
    assert_eq!(params::read_gov(&mut state), gov());
    assert_eq!(
        params::write_gov(&mut state, &gov()),
        Err("gov's params are already written".into())
    );

    let quorum = change("tallyparams.quorum", U256::from(E18 / 10));
    params::apply(&mut state, std::slice::from_ref(&quorum)).unwrap();
    assert_eq!(params::read_gov(&mut state).quorum, U256::from(E18 / 10));
    assert_eq!(params::read_gov(&mut state).voting_period, 3 * DAY);

    let above = change("tallyparams.quorum", U256::from(E18 / 10 * 7));
    assert_eq!(
        params::apply(&mut state, &[above]),
        Err("invalid param value: gov: expedited_quorum must be above quorum".into())
    );
    assert_eq!(
        params::check_changes(&[quorum.clone(), quorum]),
        Err("param changed more than once: gov/tallyparams.quorum".into())
    );
    assert_eq!(
        params::check_changes(&[change("votingparams.voting_period", U256::from(1))]),
        Err(
            "gov/votingparams.voting_period: invalid param value: must be at least 300000000000"
                .into()
        )
    );
    assert_eq!(params::read_gov(&mut state).quorum, U256::from(E18 / 10));
}

#[test]
fn unknown_names_are_quoted_and_capped() {
    let long = "x".repeat(10_000) + "\n";
    let error = params::check_changes(&[Change {
        subspace: long.into_bytes(),
        key: b"k".to_vec(),
        value: vec![0; 32],
    }])
    .unwrap_err();
    assert_eq!(
        error,
        format!("unknown param subspace: \"{}\"", "x".repeat(64))
    );
    assert_eq!(abi::go_quote(b"a\"\n\xffb", 64), r#""a\"\n\xffb""#);
    assert_eq!(abi::go_quote("é\u{7f}".as_bytes(), 1), "\"é\"");
}

fn run(state: &mut MemState, input: &[u8], value: u64) -> NativeOutcome {
    let env = Env {
        chain_id: 713_715,
        spec: SpecId::AMSTERDAM,
        number: 1,
        timestamp: 1,
        time_nanos: 1_000_000_000,
        gas_limit: 30_000_000,
        coinbase: Address::ZERO,
        base_fee: U256::ZERO,
        prevrandao: B256::ZERO,
        parent_hash: B256::ZERO,
        epoch: None,
        closing_epoch: None,
    };
    let call = NativeCall {
        caller: Address::ZERO,
        address: params::ADDRESS,
        value: U256::from(value),
        read_only: true,
        delegate_call: false,
        call_code: false,
        input,
        registry_tx: false,
        env: &env,
    };
    params::run(&call, state)
}

fn param_call(name: &str, key: &str) -> Vec<u8> {
    let mut input = abi::selector("param(string,string)").to_vec();
    input.extend(abi::encode(&[Token::String(name), Token::String(key)]));
    input
}

#[test]
fn param_returns_the_stored_word() {
    let mut state = governed();
    let input = param_call("gov", "votingparams.voting_period");
    let want = abi::encode(&[Token::Bytes(&U256::from(3 * DAY).to_be_bytes::<32>())]);
    assert!(
        matches!(run(&mut state, &input, 0), NativeOutcome::Return(out) if out[..] == want[..])
    );
    assert_eq!(
        params::required_gas(&input),
        1_000 + 3 * (input.len() as u64 - 4)
    );

    let unknown = run(&mut state, &param_call("gov", "nope"), 0);
    let reason = abi::revert("unknown param key: \"gov\"/\"nope\"");
    assert!(matches!(unknown, NativeOutcome::Revert(out) if out[..] == reason[..]));
    assert!(matches!(run(&mut state, &input, 1), NativeOutcome::Halt(_)));
    let retired = abi::selector("params(string,string)");
    assert!(matches!(
        run(&mut state, &retired, 0),
        NativeOutcome::Revert(_)
    ));
    assert_eq!(params::required_gas(&[1, 2, 3, 4]), 3_000);
}

#[test]
fn writes_staking_once_and_applies_changes_as_a_whole() {
    let max_validators = |n: u64| subspace_change("staking", "MaxValidators", U256::from(n));
    let mut state = governed();
    assert_eq!(
        params::check(&mut state, &[max_validators(50)]),
        Err(
            "invalid param value: staking: unbonding_time must be in 1000000000..4611686018427387904 nanoseconds"
                .into()
        )
    );
    assert!(!params::has_staking(&mut state));
    params::write_staking(&mut state, &staking()).unwrap();
    assert!(params::has_staking(&mut state));
    assert_eq!(
        params::write_staking(&mut state, &staking()),
        Err("staking's params are already written".into())
    );

    params::apply(&mut state, &[max_validators(50)]).unwrap();
    let want = Staking {
        max_validators: 50,
        ..staking()
    };
    assert_eq!(params::read_staking(&mut state), want);
    assert_eq!(
        params::apply(&mut state, &[max_validators(101)]),
        Err("invalid param value: staking: max_validators must be in 1..100".into())
    );
    assert_eq!(
        params::check_changes(&[max_validators(1 << 32)]),
        Err("staking/MaxValidators: invalid param value: does not fit uint32".into())
    );
    assert_eq!(params::read_staking(&mut state), want);
}

type Edit = fn(&mut Staking);

#[test]
fn staking_bounds() {
    let cases: [(Edit, &str); 6] = [
        (
            |s| s.unbonding_time = 0,
            "unbonding_time must be in 1000000000..4611686018427387904 nanoseconds",
        ),
        (|s| s.max_validators = 0, "max_validators must be in 1..100"),
        (
            |s| s.max_validators = 101,
            "max_validators must be in 1..100",
        ),
        (|s| s.max_entries = 0, "max_entries must be positive"),
        (
            |s| s.max_voting_power_ratio = U256::ZERO,
            "max_voting_power_ratio must be above 0 and at most 1",
        ),
        (
            |s| s.max_voting_power_ratio = U256::from(E18 + 1),
            "max_voting_power_ratio must be above 0 and at most 1",
        ),
    ];
    for (edit, error) in cases {
        let mut s = staking();
        edit(&mut s);
        let mut state = MemState::default();
        assert_eq!(params::write_staking(&mut state, &s), Err(error.into()));
        assert!(!params::has_staking(&mut state));
    }
    let edge = Staking {
        max_validators: 100,
        max_voting_power_ratio: U256::from(E18),
        max_voting_power_enforcement_threshold: U256::ZERO,
        ..staking()
    };
    assert_eq!(edge.validate(), Ok(()));
}

#[test]
fn param_reads_staking() {
    let mut state = governed();
    params::write_staking(&mut state, &staking()).unwrap();
    for (key, value) in [
        ("UnbondingTime", U256::from(21 * DAY)),
        ("MaxValidators", U256::from(35)),
        ("MaxEntries", U256::from(7)),
        ("MaxVotingPower", U256::from(E18 / 5)),
        ("MaxVotingPowerEnforcementThreshold", U256::from(1_000_000)),
    ] {
        let want = abi::encode(&[Token::Bytes(&value.to_be_bytes::<32>())]);
        assert!(
            matches!(run(&mut state, &param_call("staking", key), 0), NativeOutcome::Return(out) if out[..] == want[..]),
            "{key}"
        );
    }
}

#[test]
fn distribution_packs_the_address_and_can_only_start_at_genesis() {
    let mut state = governed();
    let addr = Address::repeat_byte(0xa5);
    let dao = U256::from_be_slice(addr.as_slice());
    let change_dao = |n| subspace_change("distribution", "daoaddress", n);
    assert_eq!(
        params::apply(&mut state, &[change_dao(dao)]),
        Err("param subspace's params are not written: distribution".into())
    );
    assert!(!params::has_distribution(&mut state));
    let mut d = params::Distribution {
        dao_address: Address::ZERO,
        withdraw_addr_enabled: true,
    };
    assert!(params::write_distribution(&mut state, &d).is_err());
    d.dao_address = addr;
    params::write_distribution(&mut state, &d).unwrap();
    assert!(params::has_distribution(&mut state));
    assert!(params::write_distribution(&mut state, &d).is_err());
    assert_eq!(
        state.storage(params::ADDRESS, U256::from(37)),
        (dao << 8) | U256::ONE
    );
    let input = param_call("distribution", "daoaddress");
    let want = abi::encode(&[Token::Bytes(&dao.to_be_bytes::<32>())]);
    assert_eq!(
        run(&mut state, &input, 0),
        NativeOutcome::Return(want.into())
    );
    assert!(params::apply(&mut state, &[change_dao(U256::ZERO)]).is_err());
    assert!(params::check_changes(&[change_dao(U256::ONE << 160)]).is_err());
    assert_eq!(params::read_distribution(&mut state), d);
    params::apply(
        &mut state,
        &[subspace_change(
            "distribution",
            "withdrawaddrenabled",
            U256::ZERO,
        )],
    )
    .unwrap();
    d.withdraw_addr_enabled = false;
    assert_eq!(params::read_distribution(&mut state), d);
    assert_eq!(state.storage(params::ADDRESS, U256::from(37)), dao << 8);
}

#[test]
fn autobahn_params_storage_validation_and_queries() {
    let mut state = MemState::default();
    assert!(!params::has_autobahn(&mut state));
    let mut a = Autobahn::genesis();
    params::write_autobahn(&mut state, &a).unwrap();
    assert!(params::has_autobahn(&mut state));
    assert_eq!(params::read_autobahn(&mut state), a);
    assert_eq!(
        params::write_autobahn(&mut state, &a),
        Err("autobahn's params are already written".into())
    );

    // Precompile ABI queries return each packed uint64 as a 32-byte word.
    for (key, want) in [
        ("epoch_length", a.epoch_length),
        ("view_timeout", a.view_timeout),
        ("road_interval", a.road_interval),
        ("lane_range_cap", a.lane_range_cap),
        ("lane_buffer_cap", a.lane_buffer_cap),
        ("max_gas", a.max_gas),
        ("max_gas_wanted", a.max_gas_wanted),
        ("max_txs", a.max_txs),
    ] {
        let input = param_call("autobahn", key);
        let encoded = abi::encode(&[Token::Bytes(&U256::from(want).to_be_bytes::<32>())]);
        assert_eq!(
            run(&mut state, &input, 0),
            NativeOutcome::Return(encoded.into()),
            "param autobahn.{key}"
        );
    }

    // Genesis allows epoch_length above the governance cap.
    let mut tall = MemState::default();
    let long_epoch = Autobahn {
        epoch_length: params::MAX_AUTOBAHN_EPOCH_LENGTH + 1,
        ..a
    };
    params::write_autobahn(&mut tall, &long_epoch).unwrap();
    assert_eq!(params::read_autobahn(&mut tall), long_epoch);

    // Governance enforces the epoch_length cap and all consensus bounds.
    let over_cap = subspace_change(
        "autobahn",
        "epoch_length",
        U256::from(params::MAX_AUTOBAHN_EPOCH_LENGTH + 1),
    );
    assert!(params::apply(&mut state, &[over_cap]).is_err());

    let invalid = [
        ("epoch_length", U256::ZERO),
        ("view_timeout", U256::ZERO),
        ("view_timeout", U256::from(i64::MAX as u64 + 1)),
        ("road_interval", U256::ZERO),
        ("road_interval", U256::from(a.view_timeout)),
        ("road_interval", U256::from(i64::MAX as u64 + 1)),
        ("lane_range_cap", U256::ZERO),
        ("lane_range_cap", U256::from(21u64)),
        ("lane_buffer_cap", U256::from(a.lane_range_cap - 1)),
        ("lane_buffer_cap", U256::from(u64::MAX / 100 + 1)),
        ("max_gas", U256::ZERO),
        ("max_gas_wanted", U256::ZERO),
        ("max_txs", U256::ZERO),
        ("max_txs", U256::from(2_001u64)),
    ];
    for (key, value) in invalid {
        let change = subspace_change("autobahn", key, value);
        assert!(
            params::apply(&mut state, &[change]).is_err(),
            "autobahn.{key} = {value} should be rejected"
        );
    }
    assert_eq!(params::read_autobahn(&mut state), a);

    // Valid multi-field governance update applies atomically.
    let changes = [
        subspace_change("autobahn", "epoch_length", U256::from(54_000u64)),
        subspace_change("autobahn", "lane_range_cap", U256::from(12u64)),
        subspace_change("autobahn", "lane_buffer_cap", U256::from(48u64)),
        subspace_change("autobahn", "max_txs", U256::from(1_500u64)),
    ];
    params::apply(&mut state, &changes).unwrap();
    a.epoch_length = 54_000;
    a.lane_range_cap = 12;
    a.lane_buffer_cap = 48;
    a.max_txs = 1_500;
    assert_eq!(params::read_autobahn(&mut state), a);
}

#[test]
fn autobahn_epoch_length_must_exceed_deferred_settlement_offset() {
    let mut state = MemState::default();
    let dist_genesis = axion_gov::distribution::Genesis {
        track_collected_fees: true,
        settlement_offset: Some(10),
        production_window: None,
        participation: None,
        params: axion_gov::params::Distribution {
            dao_address: Address::repeat_byte(0x11),
            withdraw_addr_enabled: true,
        },
        release_schedule: vec![],
    };
    axion_gov::distribution::write_genesis(&mut state, &dist_genesis, 0).unwrap();
    params::write_autobahn(&mut state, &Autobahn::genesis()).unwrap();

    for bad in [1u64, 10] {
        let change = subspace_change("autobahn", "epoch_length", U256::from(bad));
        assert!(
            params::apply(&mut state, &[change]).is_err(),
            "epoch_length={bad} <= settlement_offset=10 must be rejected"
        );
    }
    let ok = subspace_change("autobahn", "epoch_length", U256::from(11u64));
    params::apply(&mut state, &[ok]).unwrap();
    assert_eq!(params::read_autobahn(&mut state).epoch_length, 11);
}
