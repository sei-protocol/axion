use crate::common::MemState;
use alloy_primitives::{hex, Address, B256, U256};
use alloy_sol_types::SolValue;
use axion_engine::{Env, NativeCall, NativeOutcome, NativeState, SpecId};
use revm::{
    context::{Context, TxEnv},
    database::{CacheDB, EmptyDB},
    primitives::TxKind,
    state::{AccountInfo, Bytecode},
    ExecuteEvm, MainBuilder, MainContext,
};

use super::store::*;
use super::*;
use crate::abi;

mod vectors;

const E18: u64 = 1_000_000_000_000_000_000;
const DAY: u64 = 86_400;
const T0: u64 = 1_700_000_000;

/// Runs `input` on sei-chain's compiled GovStorageHarness.
fn harness(input: Vec<u8>) -> (Vec<u8>, MemState) {
    let code = include_str!("../../tests/testdata/GovStorageHarness.bin-runtime");
    let contract = Address::repeat_byte(0xc0);
    let mut db = CacheDB::new(EmptyDB::default());
    let code = Bytecode::new_raw(hex::decode(code.trim()).unwrap().into());
    db.insert_account_info(contract, AccountInfo::default().with_code(code));
    let mut evm = Context::mainnet().with_db(db).build_mainnet();
    let tx = TxEnv::builder()
        .kind(TxKind::Call(contract))
        .data(input.into())
        .gas_limit(10_000_000)
        .build()
        .unwrap();
    let outcome = evm.transact(tx).unwrap();
    assert!(outcome.result.is_success(), "{:?}", outcome.result);
    let mut state = MemState::default();
    if let Some(account) = outcome.state.get(&contract) {
        for (slot, value) in &account.storage {
            state.set_storage(ADDRESS, *slot, value.present_value);
        }
    }
    (outcome.result.output().unwrap().to_vec(), state)
}

fn call(signature: &str, args: Vec<u8>) -> Vec<u8> {
    let mut input = abi::selector(signature).to_vec();
    input.extend(args);
    input
}

#[test]
fn reads_compiler_writes() {
    let voter = Address::with_last_byte(0xa1);
    let other = Address::with_last_byte(0xb2);
    let content = b"long enough to spill past one storage word".to_vec();
    let seed = (voter, other, Bytes::from(content.clone())).abi_encode_params();
    let (_, mut state) = harness(call("seed(address,address,bytes)", seed));
    let mut g = GovStore::new(&mut state);
    let ether = |n: u64| U256::from(n) * U256::from(E18);

    assert_eq!((g.last_proposal_id(), g.starting_proposal_id()), (7, 3));
    assert_eq!(
        g.proposal(5),
        Some(Proposal {
            status: 2,
            is_expedited: true,
            submit_time: 1_700_000_001,
            deposit_end_time: 1_700_000_002,
            voting_start_time: 1_700_000_003,
            voting_end_time: 1_700_000_004,
            total_deposit: ether(21),
            tally: [22, 23, 24, 25].map(U256::from),
        })
    );
    let (kind, stored) = g.content(5);
    assert_eq!((kind, stored.unwrap()), (2, content));
    assert_eq!(
        g.vote(5, voter).unwrap(),
        vec![
            WeightedVote {
                option: 1,
                weight: 700_000_000_000_000_000
            },
            WeightedVote {
                option: 4,
                weight: 300_000_000_000_000_000
            },
        ]
    );
    assert_eq!(
        (g.deposit(5, voter), g.deposit(5, other)),
        (ether(31), ether(32))
    );
    let depositors = GovStore::depositors(5);
    assert_eq!(depositors.len(&mut g.s), 1);
    assert_eq!(depositors.at(&mut g.s, 0), address_key(other));
    assert!(!g.has_member(depositors, voter));
    assert!(g.has_member(GovStore::voters(5), voter));
    assert_eq!(VOTING_QUEUE.len(&mut g), 2);
    assert_eq!(
        VOTING_QUEUE.due(&mut g, 1_700_000_004),
        Some((5, 1_700_000_004))
    );
    assert_eq!(VOTING_QUEUE.due(&mut g, 1_700_000_003), None);
    assert_eq!(
        DEPOSIT_QUEUE.due(&mut g, u64::MAX),
        Some((3, 1_700_000_002))
    );
    let tally = g.tally(5);
    assert_eq!(tally.results, [41, 42, 43, 44].map(U256::from));
    assert_eq!((tally.power, tally.counting), (U256::from(45), true));
    assert_eq!(g.deduction(5, other), U256::from(46));
}

#[test]
fn content_encoding_matches_solc() {
    let long = "long enough to spill past a word ".repeat(3);
    let b = |s: &str| Bytes::copy_from_slice(s.as_bytes());
    let plan = UpgradePlan {
        name: b("v7.0"),
        height: 1 << 40,
        info: b(&long),
    };
    let changes = vec![
        ParamChange {
            subspace: b("gov"),
            key: b("votingparams.voting_period"),
            value: U256::from(7).to_be_bytes::<32>().into(),
        },
        ParamChange {
            subspace: b("gov"),
            key: b(&long),
            value: b(&long),
        },
    ];
    let cases = [
        (
            call(
                "textContent(string,string,bool)",
                (b("t"), b(&long), true).abi_encode_params(),
            ),
            Content::Text(TextContent {
                title: b("t"),
                description: b(&long),
                isExpedited: true,
            }),
        ),
        (
            call(
                "softwareUpgradeContent(string,string,(string,uint64,string),bool)",
                (b("t"), b(&long), plan.clone(), true).abi_encode_params(),
            ),
            Content::Upgrade(SoftwareUpgradeContent {
                title: b("t"),
                description: b(&long),
                plan,
                isExpedited: true,
            }),
        ),
        (
            call(
                "cancelSoftwareUpgradeContent(string,string,string,bool)",
                (b(&long), b("d"), b("v7.0"), true).abi_encode_params(),
            ),
            Content::Cancel(CancelSoftwareUpgradeContent {
                title: b(&long),
                description: b("d"),
                name: b("v7.0"),
                isExpedited: true,
            }),
        ),
        (
            call(
                "paramChangeContent(string,string,(string,string,bytes)[],bool)",
                (b(&long), b("d"), changes.clone(), true).abi_encode_params(),
            ),
            Content::Params(ParamChangeContent {
                title: b(&long),
                description: b("d"),
                changes,
                isExpedited: true,
            }),
        ),
    ];
    for (input, content) in cases {
        let (out, _) = harness(input);
        let (solc,) = <(Bytes,)>::abi_decode_params(&out).unwrap();
        assert_eq!(
            content.encode(),
            solc.to_vec(),
            "content {}",
            content.kind()
        );
    }
}

fn params() -> Gov {
    Gov {
        max_deposit_period: 2 * DAY * 1_000_000_000,
        voting_period: 3 * DAY * 1_000_000_000,
        expedited_voting_period: DAY * 1_000_000_000,
        min_deposit: U256::from(E18),
        min_expedited_deposit: U256::from(2 * E18),
        quorum: U256::from(E18 / 1000 * 334),
        threshold: U256::from(E18 / 2),
        veto_threshold: U256::from(E18 / 1000 * 334),
        expedited_quorum: U256::from(E18 / 1000 * 667),
        expedited_threshold: U256::from(E18 / 1000 * 667),
    }
}

fn voter(n: u8) -> Address {
    Address::with_last_byte(0xa0 + n)
}

struct Chain {
    state: MemState,
    electorate: Electorate,
    time: u64,
    /// Nanoseconds past `time` of the block time.
    nanos: u64,
    number: u64,
}

impl Chain {
    fn new() -> Self {
        let mut state = MemState::default();
        let genesis = Genesis {
            params: params(),
            starting_proposal_id: 0,
            applied_upgrades: vec![],
            autobahn: None,
        };
        write_genesis(&mut state, &genesis, 1).unwrap();
        Self {
            state,
            electorate: Electorate::new((0..4).map(|n| (voter(n), U256::from(1)))),
            time: T0,
            nanos: 0,
            number: 2,
        }
    }

    fn time_nanos(&self) -> u64 {
        self.time * 1_000_000_000 + self.nanos
    }

    fn env(&self) -> Env {
        Env {
            chain_id: 713_715,
            spec: SpecId::AMSTERDAM,
            number: self.number,
            timestamp: self.time,
            time_nanos: self.time_nanos(),
            gas_limit: 30_000_000,
            coinbase: Address::ZERO,
            base_fee: U256::ZERO,
            prevrandao: B256::ZERO,
            parent_hash: B256::ZERO,
            epoch: None,
            closing_epoch: None,
        }
    }

    /// Calls gov as `caller` sending `value`, which the EVM has already moved
    /// to gov's account.
    fn call(&mut self, caller: Address, value: u64, input: &[u8]) -> NativeOutcome {
        let env = self.env();
        let call = NativeCall {
            caller,
            address: ADDRESS,
            value: U256::from(value),
            read_only: false,
            delegate_call: false,
            call_code: false,
            input,
            registry_tx: false,
            env: &env,
        };
        self.state.add_balance(ADDRESS, U256::from(value));
        run(&self.electorate, &call, &mut self.state)
    }

    fn ok(&mut self, caller: Address, value: u64, input: &[u8]) -> Vec<u8> {
        match self.call(caller, value, input) {
            NativeOutcome::Return(out) => out.to_vec(),
            other => panic!("{other:?}"),
        }
    }

    fn submit(&mut self, content: &str, deposit: u64) -> u64 {
        let out = self.ok(
            voter(0),
            deposit,
            &call(
                "submitTextProposal(string,string,bool)",
                (b"t".to_vec(), content.as_bytes().to_vec(), false).abi_encode_params(),
            ),
        );
        <(u64,)>::abi_decode_params(&out).unwrap().0
    }

    fn vote(&mut self, who: Address, id: u64, option: i32) {
        self.ok(
            who,
            0,
            &call("vote(uint64,int32)", (id, option).abi_encode_params()),
        );
    }

    fn end_block(&mut self) -> Vec<Failure> {
        let now = self.time_nanos();
        end_block(&self.electorate, &mut self.state, self.number, now)
    }

    fn proposal(&mut self, id: u64) -> Option<Proposal> {
        GovStore::new(&mut self.state).proposal(id)
    }

    fn balance(&mut self, who: Address) -> U256 {
        self.state.balance(who)
    }
}

#[test]
fn a_passed_param_change_applies_and_refunds() {
    let mut chain = Chain::new();
    let change = ParamChange {
        subspace: b"gov".to_vec().into(),
        key: b"tallyparams.quorum".to_vec().into(),
        value: U256::from(E18 / 10).to_be_bytes::<32>().into(),
    };
    let input = call(
        "submitParamChangeProposal(string,string,bool,(string,string,bytes)[])",
        (b"t".to_vec(), b"d".to_vec(), false, vec![change]).abi_encode_params(),
    );
    let out = chain.ok(voter(0), E18, &input);
    assert_eq!(<(u64,)>::abi_decode_params(&out).unwrap().0, 1);
    for n in 0..3 {
        chain.vote(voter(n), 1, OPTION_YES);
    }
    let topics: Vec<B256> = chain.state.logs.iter().map(|l| l.topics()[0]).collect();
    assert_eq!(
        topics,
        [
            "ProposalDeposit(uint64,address,uint256,bool)",
            "SubmitProposal(uint64,address,uint8,bool)",
            "ProposalVote(uint64,address,(int32,uint256)[])",
            "ProposalVote(uint64,address,(int32,uint256)[])",
            "ProposalVote(uint64,address,(int32,uint256)[])",
        ]
        .map(|s| keccak256(s.as_bytes()))
    );
    assert_eq!(chain.balance(escrow()), U256::from(E18));

    chain.time += 3 * DAY - 1;
    assert!(chain.end_block().is_empty());
    assert_eq!(chain.proposal(1).unwrap().status, STATUS_VOTING_PERIOD);

    chain.time += 1;
    assert!(chain.end_block().is_empty());
    let prop = chain.proposal(1).unwrap();
    assert_eq!(prop.status, STATUS_PASSED);
    assert_eq!(prop.tally, [3, 0, 0, 0].map(U256::from));
    assert_eq!(
        params::read_gov(&mut chain.state).quorum,
        U256::from(E18 / 10)
    );
    assert_eq!(chain.balance(voter(0)), U256::from(E18));
    assert_eq!(chain.balance(escrow()), U256::ZERO);
    assert!(GovStore::new(&mut chain.state)
        .vote(1, voter(0))
        .unwrap()
        .is_empty());
}

#[test]
fn a_passed_staking_param_change_applies() {
    let mut chain = Chain::new();
    let change = ParamChange {
        subspace: b"staking".to_vec().into(),
        key: b"MaxValidators".to_vec().into(),
        value: U256::from(50).to_be_bytes::<32>().into(),
    };
    let input = call(
        "submitParamChangeProposal(string,string,bool,(string,string,bytes)[])",
        (b"t".to_vec(), b"d".to_vec(), false, vec![change]).abi_encode_params(),
    );
    assert!(matches!(
        chain.call(voter(0), E18, &input),
        NativeOutcome::Halt(reason) if reason.contains("staking: unbonding_time must be in")
    ));
    let staking = params::Staking {
        unbonding_time: 21 * DAY * 1_000_000_000,
        max_validators: 35,
        max_entries: 7,
        max_voting_power_ratio: U256::from(E18 / 5),
        max_voting_power_enforcement_threshold: U256::from(1_000_000),
        create_validator_enabled: false,
    };
    params::write_staking(&mut chain.state, &staking).unwrap();
    chain.ok(voter(0), E18, &input);
    for n in 0..3 {
        chain.vote(voter(n), 1, OPTION_YES);
    }
    chain.time += 3 * DAY;
    assert!(chain.end_block().is_empty());
    assert_eq!(chain.proposal(1).unwrap().status, STATUS_PASSED);
    assert_eq!(
        params::read_staking(&mut chain.state),
        params::Staking {
            max_validators: 50,
            ..staking
        }
    );
}

#[test]
fn a_proposal_holds_one_change_per_declared_param() {
    let mut chain = Chain::new();
    let submit = |n: usize| {
        let change = ParamChange {
            subspace: b"staking".to_vec().into(),
            key: b"MaxValidators".to_vec().into(),
            value: U256::from(50).to_be_bytes::<32>().into(),
        };
        call(
            "submitParamChangeProposal(string,string,bool,(string,string,bytes)[])",
            (b"t".to_vec(), b"d".to_vec(), false, vec![change; n]).abi_encode_params(),
        )
    };
    let max = params::key_count();
    assert_eq!(max, 30);
    let too_many = |outcome: NativeOutcome| matches!(outcome, NativeOutcome::Revert(ref out) if String::from_utf8_lossy(out).contains(&format!("too many param changes: max {max}")));
    assert!(!too_many(chain.call(voter(0), E18, &submit(max))));
    assert!(too_many(chain.call(voter(0), E18, &submit(max + 1))));
}

#[test]
fn tally_outcomes() {
    for (votes, status, refunded) in [
        (&[OPTION_YES][..], STATUS_REJECTED, false),
        (
            &[OPTION_NO_WITH_VETO, OPTION_NO_WITH_VETO, OPTION_YES][..],
            STATUS_REJECTED,
            false,
        ),
        (&[OPTION_ABSTAIN, OPTION_ABSTAIN][..], STATUS_REJECTED, true),
        (&[OPTION_YES, 3][..], STATUS_REJECTED, true),
        (
            &[OPTION_YES, OPTION_ABSTAIN, OPTION_ABSTAIN][..],
            STATUS_PASSED,
            true,
        ),
    ] {
        let mut chain = Chain::new();
        let id = chain.submit("d", E18);
        for (n, option) in (0..).zip(votes) {
            chain.vote(voter(n), id, *option);
        }
        chain.time += 3 * DAY;
        assert!(chain.end_block().is_empty());
        assert_eq!(chain.proposal(id).unwrap().status, status, "{votes:?}");
        assert_eq!(chain.balance(escrow()), U256::ZERO);
        let refund = if refunded {
            U256::from(E18)
        } else {
            U256::ZERO
        };
        assert_eq!(chain.balance(voter(0)), refund, "{votes:?}");
    }
}

#[test]
fn a_proposal_short_of_its_deposit_is_dropped() {
    let mut chain = Chain::new();
    let id = chain.submit("d", E18 / 2);
    assert_eq!(chain.proposal(id).unwrap().status, STATUS_DEPOSIT_PERIOD);
    chain.time += 2 * DAY;
    assert!(chain.end_block().is_empty());
    assert_eq!(chain.proposal(id), None);
    assert_eq!(chain.balance(escrow()), U256::ZERO);
    assert_eq!(chain.balance(voter(0)), U256::ZERO);
    let mut g = GovStore::new(&mut chain.state);
    assert_eq!(DEPOSIT_QUEUE.len(&mut g), 0);
    assert_eq!(g.deposit(id, voter(0)), U256::ZERO);
}

#[test]
fn a_failed_expedited_proposal_keeps_voting_unexpedited() {
    let mut chain = Chain::new();
    let input = call(
        "submitTextProposal(string,string,bool)",
        (b"t".to_vec(), b"d".to_vec(), true).abi_encode_params(),
    );
    chain.ok(voter(0), 2 * E18, &input);
    chain.vote(voter(0), 1, OPTION_YES);
    chain.vote(voter(1), 1, OPTION_YES);
    chain.time += DAY;
    assert!(chain.end_block().is_empty());
    let prop = chain.proposal(1).unwrap();
    assert_eq!(
        (prop.status, prop.is_expedited),
        (STATUS_VOTING_PERIOD, false)
    );
    assert_eq!(prop.voting_end_time, (T0 + 3 * DAY) * 1_000_000_000);
    assert_eq!(prop.tally, [2, 0, 0, 0].map(U256::from));
    assert_eq!(chain.balance(escrow()), U256::from(2 * E18));
    chain.vote(voter(2), 1, OPTION_YES);
}

#[test]
fn a_passed_upgrade_is_scheduled() {
    let mut chain = Chain::new();
    let plan = UpgradePlan {
        name: b"v7.0".to_vec().into(),
        height: 1_000,
        info: vec![0xff; upgrade::MAX_INFO_LENGTH].into(),
    };
    let input = call(
        "submitSoftwareUpgradeProposal(string,string,bool,(string,uint64,string))",
        (b"t".to_vec(), b"d".to_vec(), false, plan.clone()).abi_encode_params(),
    );
    chain.ok(voter(0), E18, &input);
    for n in 0..4 {
        chain.vote(voter(n), 1, OPTION_YES);
    }
    chain.time += 3 * DAY;
    assert!(chain.end_block().is_empty());
    let scheduled = upgrade::current_plan(&mut chain.state).unwrap().unwrap();
    assert_eq!((scheduled.name.as_str(), scheduled.height), ("v7.0", 1_000));
    assert_eq!(scheduled.info, plan.info);
}

#[test]
fn upgrade_name_validation_rejects_non_ascii_bytes() {
    let raw = vec![0xff; 4];
    let converted = content::plan(&UpgradePlan {
        name: raw.into(),
        height: 1,
        info: Vec::new().into(),
    });
    assert_eq!(
        converted,
        Err("upgrade name may hold only ASCII letters, digits, '.', '+' and '-'".to_owned())
    );
}

#[test]
fn upgrade_name_length_uses_abi_bytes() {
    let mut chain = Chain::new();
    for (size, reason) in [
        (
            4,
            "upgrade name may hold only ASCII letters, digits, '.', '+' and '-'",
        ),
        (
            128,
            "upgrade name may hold only ASCII letters, digits, '.', '+' and '-'",
        ),
        (129, "upgrade name is longer than 128 bytes"),
    ] {
        let plan = UpgradePlan {
            name: vec![0xff; size].into(),
            height: 1,
            info: Vec::new().into(),
        };
        let input = call(
            "submitSoftwareUpgradeProposal(string,string,bool,(string,uint64,string))",
            (b"t".to_vec(), b"d".to_vec(), false, plan).abi_encode_params(),
        );
        assert!(
            matches!(chain.call(voter(0), E18, &input), NativeOutcome::Revert(out) if out == abi::revert(reason)),
            "unexpected revert data for a {size}-byte name"
        );
    }
}

#[test]
fn cancellation_name_length_uses_abi_bytes() {
    let mut chain = Chain::new();
    for (size, reason) in [
        (
            128,
            "upgrade name may hold only ASCII letters, digits, '.', '+' and '-'",
        ),
        (129, "upgrade name is longer than 128 bytes"),
    ] {
        let input = call(
            "submitCancelSoftwareUpgradeProposal(string,string,bool,string)",
            (b"t".to_vec(), b"d".to_vec(), false, vec![0xff; size]).abi_encode_params(),
        );
        assert!(
            matches!(chain.call(voter(0), E18, &input), NativeOutcome::Revert(out) if out == abi::revert(reason)),
            "unexpected revert data for a {size}-byte name"
        );
    }
}

#[test]
fn call_guards() {
    let mut chain = Chain::new();
    let vote = call("vote(uint64,int32)", (1u64, OPTION_YES).abi_encode_params());
    let mut fresh = MemState::default();
    let env = chain.env();
    let mut native = NativeCall {
        caller: voter(0),
        address: ADDRESS,
        value: U256::ZERO,
        read_only: false,
        delegate_call: false,
        call_code: false,
        input: &vote,
        registry_tx: false,
        env: &env,
    };
    let halts = |out: NativeOutcome| matches!(out, NativeOutcome::Halt(_));
    assert!(
        halts(run(&chain.electorate, &native, &mut fresh)),
        "before genesis"
    );
    native.read_only = true;
    assert!(
        halts(run(&chain.electorate, &native, &mut chain.state)),
        "static"
    );
    native.read_only = false;
    native.delegate_call = true;
    assert!(
        halts(run(&chain.electorate, &native, &mut chain.state)),
        "delegate"
    );
    native.delegate_call = false;
    assert!(
        halts(run(&chain.electorate, &native, &mut chain.state)),
        "unknown proposal"
    );
    let id = chain.submit("d", E18);
    assert!(halts(chain.call(voter(0), 1, &vote)), "value");
    let bad = call("vote(uint64,int32)", (id, 5i32).abi_encode_params());
    let reason = abi::revert("invalid vote option: 5");
    assert!(
        matches!(chain.call(voter(0), 0, &bad), NativeOutcome::Revert(out) if out[..] == reason[..])
    );
    let wide = (U256::from(1) << 64) + U256::from(id);
    let wide = call("vote(uint64,int32)", (wide, OPTION_YES).abi_encode_params());
    assert!(halts(chain.call(voter(0), 0, &wide)), "uint64 overflow");
    let mut text = call(
        "submitTextProposal(string,string,bool)",
        (b"t".to_vec(), b"d".to_vec(), true).abi_encode_params(),
    );
    text[4 + 95] = 2;
    assert!(halts(chain.call(voter(0), E18, &text)), "bool 2");
    let retired = call("revokeVoteAuthorization(address)", voter(1).abi_encode());
    let reason = abi::revert(AUTHZ_UNSUPPORTED);
    assert!(
        matches!(chain.call(voter(0), 0, &retired), NativeOutcome::Revert(out) if out[..] == reason[..])
    );
    assert_eq!(
        required_gas(&vote),
        TRANSACTION_GAS + TRANSACTION_BYTE_GAS * 64
    );
    let query = call("proposal(uint64)", (id,).abi_encode_params());
    assert_eq!(required_gas(&query), QUERY_GAS + QUERY_BYTE_GAS * 32);
    assert_eq!(required_gas(&[0; 4]), UNKNOWN_METHOD_GAS);
    native.input = &query;
    native.read_only = true;
    assert!(matches!(
        run(&chain.electorate, &native, &mut chain.state),
        NativeOutcome::Return(_)
    ));
}

#[test]
fn callcode_is_rejected_like_delegatecall() {
    let mut chain = Chain::new();
    let id = chain.submit("d", E18);
    let vote = call("vote(uint64,int32)", (id, OPTION_YES).abi_encode_params());
    let env = chain.env();
    let native = NativeCall {
        caller: voter(0),
        address: ADDRESS,
        value: U256::ZERO,
        read_only: false,
        delegate_call: false,
        call_code: true,
        registry_tx: false,
        input: &vote,
        env: &env,
    };
    assert!(matches!(
        run(&chain.electorate, &native, &mut chain.state),
        NativeOutcome::Halt(_)
    ));
}

#[test]
fn queue_orders_by_end_then_id() {
    let mut state = MemState::default();
    let mut g = GovStore::new(&mut state);
    for (id, end) in [(4, 9), (2, 7), (3, 7), (1, 8)] {
        VOTING_QUEUE.add(&mut g, id, end);
    }
    let mut order = vec![];
    while let Some((id, end)) = VOTING_QUEUE.due(&mut g, u64::MAX) {
        order.push((id, end));
        VOTING_QUEUE.remove(&mut g, id, end);
    }
    assert_eq!(order, [(2, 7), (3, 7), (1, 8), (4, 9)]);
}

#[test]
fn dec_rounds_half_to_even() {
    let one = U256::from(E18);
    assert_eq!(
        tally::quo_dec(U256::from(1), U256::from(3)),
        U256::from(333_333_333_333_333_333u64)
    );
    assert_eq!(
        tally::quo_dec(U256::from(2), U256::from(3)),
        U256::from(666_666_666_666_666_667u64)
    );
    assert_eq!(
        tally::mul_dec(U256::from(5), U256::from(E18 / 10)),
        U256::ZERO
    );
    assert_eq!(
        tally::mul_dec(U256::from(15), U256::from(E18 / 10)),
        U256::from(2)
    );
    assert_eq!(tally::mul_dec(one, one), one);
}

#[test]
fn a_proposal_is_submitted_at_the_block_nanoseconds() {
    let mut chain = Chain::new();
    chain.nanos = 123_456_789;
    let input = call(
        "submitTextProposal(string,string,bool)",
        (b"t".to_vec(), b"d".to_vec(), true).abi_encode_params(),
    );
    chain.ok(voter(0), 2 * E18, &input);
    let prop = chain.proposal(1).unwrap();
    assert_eq!(prop.submit_time, T0 * 1_000_000_000 + 123_456_789);
}

#[test]
fn staking_electorate_falls_back_before_first_bonded_set() {
    let mut state = MemState::default();
    let e =
        Electorate::new([(voter(0), U256::from(100)), (voter(1), U256::from(200))]).with_staking();
    // Staking has not bonded a set yet, so bonded_validators falls back to
    // the fixed genesis voters and may_change is true.
    let vals = e.bonded_validators(&mut state).unwrap();
    assert_eq!(vals.len(), 2);
    assert_eq!(vals[0].operator, voter(0));
    assert_eq!(vals[0].tokens, U256::from(100));
    assert_eq!(vals[0].shares, U256::from(100));
    assert_eq!(vals[1].operator, voter(1));
    assert_eq!(vals[1].tokens, U256::from(200));
    assert_eq!(vals[1].shares, U256::from(200));
    assert!(e.may_change(false, &mut state));
    assert!(e.may_change(true, &mut state));
    // Non-staking electorate never changes.
    let fixed = Electorate::new([(voter(0), U256::from(100))]);
    assert!(!fixed.may_change(true, &mut state));
}

#[test]
fn held_electorate_storage_and_delegation_freezing() {
    let mut state = MemState::default();
    let v0 = voter(0);
    let del = voter(9);
    let fifty = U256::from(50) * U256::from(E18);
    let snap_in = store::ElectorateSnapshot {
        id: 0,
        validators: vec![store::ElectorateValidator {
            operator: v0,
            tokens: fifty,
            shares: fifty,
        }],
    };
    let k = {
        let mut g = GovStore::new(&mut state);
        let k = g.capture_electorate(&snap_in).unwrap();
        assert_eq!(k, 1);
        assert_eq!(g.held_electorates(), (1, 1));
        assert_eq!(g.electorate_until(k), 0);
        g.set_electorate_until(k, 999);
        assert_eq!(g.electorate_until(k), 999);
        k
    };
    // Freezing records pre-change shares once per (electorate, delegator, validator).
    freeze_delegation(&mut state, del, v0);
    freeze_delegation(&mut state, del, v0);
    let mut g = GovStore::new(&mut state);
    assert_eq!(g.frozen_shares(k, del, v0), U256::ZERO);
    assert_eq!(GovStore::frozen_validators(k, del).len(&mut g.s), 1);
    assert_eq!(GovStore::frozen_delegators(k).len(&mut g.s), 1);

    // Tally slot +5 packs counting and electorate id together.
    let t = store::Tally {
        counting: true,
        electorate: k,
        ..Default::default()
    };
    g.set_tally(7, &t);
    let got = g.tally(7);
    assert!(got.counting);
    assert_eq!(got.electorate, k);
}

#[test]
fn live_tally_uses_stored_partial_tally_and_held_electorate() {
    let mut state = MemState::default();
    let v0 = voter(0);
    let v1 = voter(1);
    let one = U256::from(E18);
    let snap_in = store::ElectorateSnapshot {
        id: 0,
        validators: vec![
            store::ElectorateValidator {
                operator: v0,
                tokens: U256::from(30) * one,
                shares: U256::from(30) * one,
            },
            store::ElectorateValidator {
                operator: v1,
                tokens: U256::from(45) * one,
                shares: U256::from(45) * one,
            },
        ],
    };
    let mut g = GovStore::new(&mut state);
    let k = g.capture_electorate(&snap_in).unwrap();
    // Simulate mid-count state: a delegator with 25 shares in v1 already
    // voted No and was removed from votersByProposal.
    let mut partial = store::Tally::default();
    partial.results[2] = U256::from(25) * one * one; // No (1e18-scaled)
    partial.power = partial.results[2];
    partial.counting = true;
    partial.electorate = k;
    g.set_tally(1, &partial);
    g.set_deduction(1, v1, U256::from(25) * one);
    // Validators v0 (No) and v1 (Yes) still have votes stored.
    g.set_vote(
        1,
        v0,
        &[store::WeightedVote {
            option: 3,
            weight: E18,
        }],
    );
    g.set_vote(
        1,
        v1,
        &[store::WeightedVote {
            option: OPTION_YES,
            weight: E18,
        }],
    );

    let e = Electorate::new([]);
    let out = tally::live(&e, &mut g, 1, 1000).unwrap();
    // v1 gets remaining 20 Yes; v0 gets 30 No + 25 partial No = 55 No.
    assert_eq!(out.results[0], U256::from(20) * one * one);
    assert_eq!(out.results[2], U256::from(55) * one * one);
}
