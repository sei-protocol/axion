mod common;

use alloy_primitives::{hex, Address, B256, U256};
use common::MemState;
use revm::{
    context::{Context, TxEnv},
    database::{CacheDB, EmptyDB},
    primitives::TxKind,
    state::{AccountInfo, Bytecode},
    ExecuteEvm, MainBuilder, MainContext,
};
use seth_engine::{Env, NativeCall, NativeOutcome, NativeState, SpecId};
use seth_gov::abi::{self, Token};
use seth_gov::params::{self, Change, Gov};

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

fn change(key: &str, value: U256) -> Change {
    Change {
        subspace: b"gov".to_vec(),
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
        spec: SpecId::PRAGUE,
        number: 1,
        timestamp: 1,
        gas_limit: 30_000_000,
        coinbase: Address::ZERO,
        base_fee: 0,
        prevrandao: B256::ZERO,
        parent_hash: B256::ZERO,
    };
    let call = NativeCall {
        caller: Address::ZERO,
        address: params::ADDRESS,
        value: U256::from(value),
        read_only: true,
        delegate_call: false,
        input,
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
