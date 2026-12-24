//! Distribution calls through the registered precompiles. Amounts and
//! delegation sequences follow sei-chain's distribution call tests.
mod common;

use alloy_primitives::{address, keccak256, Address, B256, U256};
use alloy_sol_types::SolValue;
use axion_engine::{Env, NativeCall, NativeOutcome, NativeState, Natives, SpecId};
use axion_gov::distribution::{self, ADDRESS, FEE_COLLECTOR};
use axion_gov::solstorage::{map_address, slot};
use axion_gov::staking::{self, storage::StakingStore, POWER_REDUCTION};
use axion_gov::{abi, gov, params, Governance};
use common::MemState;
use NativeOutcome::{Halt, Return, Revert};

const VAL1: Address = address!("0000000000000000000000000000000000000a01");
const VAL2: Address = address!("0000000000000000000000000000000000000a02");
const ALICE: Address = address!("00000000000000000000000000000000000a11ce");
const CAROL: Address = address!("00000000000000000000000000000000000ca201");
const DAO: Address = address!("00000000000000000000000000000000000da0da");
const SECOND: u64 = 1_000_000_000;
const SET: &str = "setWithdrawAddress(address)";
const WITHDRAW: &str = "withdrawDelegationRewards(address)";
const MULTIPLE: &str = "withdrawMultipleDelegationRewards(address[])";
const COMMISSION: &str = "withdrawValidatorCommission()";
const OWED: &str = "delegationRewards(address,address)";
const OUTSTANDING: &str = "validatorOutstandingRewards(address)";

fn sei(n: u64) -> U256 {
    U256::from(n) * POWER_REDUCTION
}

fn contracts() -> Governance {
    let gov = gov::Genesis {
        params: params::Gov {
            max_deposit_period: 2 * SECOND,
            voting_period: 3 * SECOND,
            expedited_voting_period: SECOND,
            min_deposit: sei(1),
            min_expedited_deposit: sei(2),
            quorum: sei(1) / U256::from(3),
            threshold: sei(1) / U256::from(2),
            veto_threshold: sei(1) / U256::from(3),
            expedited_quorum: sei(2) / U256::from(3),
            expedited_threshold: sei(2) / U256::from(3),
        },
        ..Default::default()
    };
    let validators = [VAL1, VAL2]
        .into_iter()
        .map(|operator| staking::GenesisValidator {
            operator,
            consensus_pubkey: operator.into_word(),
            self_delegation: sei(100),
            min_self_delegation: sei(1),
        })
        .collect();
    Governance::new(gov, Default::default(), Default::default())
        .with_staking(staking::Genesis {
            params: staking::default_params(),
            validators,
        })
        .with_distribution(distribution::Genesis {
            params: params::Distribution {
                withdraw_addr_enabled: true,
                dao_address: DAO,
            },
            release_schedule: Vec::new(),
            track_collected_fees: false,
        })
}

struct Chain {
    contracts: Governance,
    state: MemState,
    env: Env,
}

fn request<'a>(env: &'a Env, caller: Address, input: &'a [u8]) -> NativeCall<'a> {
    NativeCall {
        address: ADDRESS,
        caller,
        input,
        value: U256::ZERO,
        read_only: false,
        delegate_call: false,
        call_code: false,
        registry_tx: false,
        env,
    }
}

fn input(sig: &str, args: impl SolValue) -> Vec<u8> {
    let mut bytes = abi::selector(sig).to_vec();
    bytes.extend(args.abi_encode());
    bytes
}

fn output(value: impl SolValue) -> NativeOutcome {
    Return(value.abi_encode().into())
}

impl Chain {
    fn new() -> Self {
        let mut chain = Self {
            contracts: contracts(),
            state: MemState::metered(),
            env: Env {
                chain_id: 713_715,
                spec: SpecId::AMSTERDAM,
                number: 1,
                timestamp: 1,
                time_nanos: SECOND,
                gas_limit: 100_000_000,
                coinbase: FEE_COLLECTOR,
                base_fee: U256::ZERO,
                prevrandao: B256::ZERO,
                parent_hash: B256::ZERO,
                epoch: Some(0),
                closing_epoch: None,
            },
        };
        chain.state.add_balance(VAL1, sei(100));
        chain.state.add_balance(VAL2, sei(100));
        chain
            .contracts
            .begin_block(&chain.env, &mut chain.state)
            .unwrap();
        chain.advance(None);
        chain
    }

    // End the current block, optionally closing the given epoch.
    fn advance(&mut self, closing: Option<u64>) {
        self.env.closing_epoch = closing;
        self.contracts
            .end_block(&self.env, &mut self.state, Default::default())
            .unwrap();
        self.env.closing_epoch = None;
        if let Some(epoch) = closing {
            self.env.epoch = Some(epoch + 1);
        }
        self.env.number += 1;
        self.env.timestamp += 1;
        self.env.time_nanos += SECOND;
        self.contracts
            .begin_block(&self.env, &mut self.state)
            .unwrap();
    }

    fn call(&mut self, caller: Address, sig: &str, args: impl SolValue) -> NativeOutcome {
        let data = input(sig, args);
        let mut call = request(&self.env, caller, &data);
        call.read_only = caller.is_zero();
        let snap = self.state.snapshot();
        let result = self.contracts.run(&call, &mut self.state);
        if !matches!(result, Return(_)) {
            self.state.revert_to(snap);
        }
        result
    }

    fn query(&mut self, sig: &str, args: impl SolValue) -> NativeOutcome {
        self.call(Address::ZERO, sig, args)
    }

    fn delegate(&mut self, validator: Address, amount: u64) {
        let data = input("delegate(address)", validator);
        let mut call = request(&self.env, ALICE, &data);
        call.address = staking::ADDRESS;
        call.value = sei(amount);
        self.state.add_balance(call.address, call.value);
        assert_eq!(self.contracts.run(&call, &mut self.state), output(true));
    }
}

#[test]
fn distribution_snapshot_must_match_fee_accounting_even_with_zero_tips() {
    let env = Chain::new().env;
    for tracked in [false, true] {
        let mut state = MemState::default();
        let mut gov = contracts();
        gov.distribution.as_mut().unwrap().track_collected_fees = tracked;
        state.add_balance(VAL1, sei(100));
        state.add_balance(VAL2, sei(100));
        // Legacy allocs may seed the spare bytes of the epoch word, even
        // with a value that looks like a version. Leave them untouched.
        let spare = u32::from_be_bytes(*b"FEE1");
        state.set_storage(ADDRESS, slot(9), U256::from(spare) << 224);
        state.set_storage(ADDRESS, slot(14), U256::ONE);
        if tracked {
            // Unrelated genesis storage must not create spendable tips.
            state.set_storage(ADDRESS, slot(13), U256::MAX);
        }
        gov.begin_block(&env, &mut state).unwrap();
        assert_eq!(state.storage(ADDRESS, slot(13)), U256::ZERO);
        gov.end_block(
            &env,
            &mut state,
            axion_engine::BlockFees {
                gas_used: 0,
                tips: tracked.then_some(U256::ZERO),
            },
        )
        .unwrap();
        let next = Env {
            number: env.number + 1,
            ..env
        };
        gov.begin_block(&next, &mut state).unwrap();
        assert_eq!(state.storage(ADDRESS, slot(9)) >> 224, U256::from(spare));
        if !tracked {
            assert_eq!(state.storage(ADDRESS, slot(14)), U256::ONE);
        }
        gov.distribution.as_mut().unwrap().track_collected_fees = !tracked;
        let err = gov.begin_block(&next, &mut state).unwrap_err();
        assert!(err
            .to_string()
            .contains("fee tracking differs from genesis"));
    }
}

#[test]
fn multiple_delegations_report_and_withdraw_in_input_order() {
    let mut h = Chain::new();
    h.delegate(VAL1, 300);
    h.delegate(VAL2, 100);
    h.advance(Some(0));
    h.advance(Some(1));
    // 60 SEI in rewards, split 40:20 by stake. Alice owns 3/4 and 1/2.
    h.state.add_balance(FEE_COLLECTOR, sei(120));
    h.advance(Some(2));
    assert_eq!(h.state.balance(DAO), sei(60));
    assert_eq!(h.state.balance(distribution::escrow()), sei(60));
    assert_eq!(h.query(OWED, (ALICE, VAL1)), output(sei(30)));
    assert_eq!(
        h.query("rewards(address)", ALICE),
        output((vec![(VAL1, sei(30)), (VAL2, sei(10))], sei(40)))
    );
    assert_eq!(
        h.query("rewards(address)", CAROL),
        output((Vec::<(Address, U256)>::new(), U256::ZERO))
    );

    let logs = h.state.logs.len();
    // As in the EVM, failure on the second validator rolls back the first.
    assert!(matches!(
        h.call(ALICE, MULTIPLE, vec![VAL1, CAROL]),
        Halt(_)
    ));
    assert_eq!(h.state.logs.len(), logs);
    assert_eq!(h.state.balance(ALICE), U256::ZERO);
    assert_eq!(h.query(OWED, (ALICE, VAL1)), output(sei(30)));
    assert_eq!(h.call(ALICE, MULTIPLE, vec![VAL2, VAL1]), output(true));
    assert_eq!(h.state.logs.len(), logs + 2);
    for (log, (validator, amount)) in h.state.logs[logs..].iter().zip([(VAL2, 10), (VAL1, 30)]) {
        assert_eq!(log.address, ADDRESS);
        assert_eq!(
            log.data.topics(),
            &[
                keccak256("DelegationRewardsWithdrawn(address,address,uint256)"),
                ALICE.into_word(),
                validator.into_word()
            ]
        );
        assert_eq!(log.data.data.as_ref(), sei(amount).abi_encode());
    }
    assert_eq!(h.state.balance(ALICE), sei(40));
    assert_eq!(h.state.balance(distribution::escrow()), sei(20));
    assert_eq!(h.query(OUTSTANDING, VAL1), output(sei(10)));
    assert_eq!(h.call(ALICE, WITHDRAW, VAL1), output(true));
    assert_eq!(h.state.balance(ALICE), sei(40));
}

#[test]
fn commission_and_delegation_use_the_same_withdraw_address() {
    let mut h = Chain::new();
    let mut st = StakingStore::new(&mut h.state);
    let mut commission = st.commission(VAL1);
    commission.rate = sei(1) / U256::from(10);
    st.set_commission(VAL1, &commission);
    h.state.add_balance(FEE_COLLECTOR, sei(400));
    h.advance(Some(0));
    assert_eq!(
        h.query("validatorCommission(address)", VAL1),
        output(sei(10))
    );
    assert_eq!(h.query(OUTSTANDING, VAL1), output(sei(100)));
    assert_eq!(h.call(VAL1, SET, CAROL), output(true));
    let log = h.state.logs.last().unwrap();
    assert_eq!(
        log.data.topics(),
        &[
            keccak256("WithdrawAddressSet(address,address)"),
            VAL1.into_word()
        ]
    );
    assert_eq!(log.data.data.as_ref(), CAROL.abi_encode());
    assert_eq!(
        h.query("delegatorWithdrawAddress(address)", VAL1),
        output(CAROL)
    );
    assert_eq!(h.call(VAL1, COMMISSION, ()), output(true));
    assert_eq!(h.state.balance(CAROL), sei(10));
    let log = h.state.logs.last().unwrap();
    assert_eq!(
        log.data.topics(),
        &[
            keccak256("ValidatorCommissionWithdrawn(address,uint256)"),
            VAL1.into_word()
        ]
    );
    assert_eq!(log.data.data.as_ref(), sei(10).abi_encode());
    assert_eq!(
        h.call(VAL1, COMMISSION, ()),
        Halt(format!("no validator commission to withdraw: {VAL1}"))
    );
    assert_eq!(h.query(OUTSTANDING, VAL1), output(sei(90)));
    assert_eq!(h.call(VAL1, WITHDRAW, VAL1), output(true));
    assert_eq!(h.state.balance(CAROL), sei(100));
    assert_eq!(h.query(OUTSTANDING, VAL1), output(U256::ZERO));
    assert_eq!(h.call(VAL1, SET, VAL1), output(true));
    assert_eq!(
        h.state.storage(ADDRESS, map_address(slot(3), VAL1)),
        U256::ZERO
    );
    assert_eq!(
        h.query("delegatorWithdrawAddress(address)", VAL1),
        output(VAL1)
    );
}

#[test]
fn withdrawal_guards_distinguish_argument_reverts_from_state_errors() {
    let mut h = Chain::new();
    assert_eq!(h.query("params()", ()), output((true, DAO)));
    for blocked in [
        distribution::escrow(),
        gov::escrow(),
        staking::bonded_escrow(),
        staking::not_bonded_escrow(),
        staking::staged_escrow(),
        FEE_COLLECTOR,
    ] {
        assert_eq!(
            h.call(ALICE, SET, blocked),
            Halt(format!(
                "withdraw address may not receive rewards: {blocked}"
            ))
        );
    }
    for (signature, arg, reason) in [
        (
            SET,
            Address::ZERO,
            "withdrawAddr: address must not be the zero address",
        ),
        (
            WITHDRAW,
            Address::ZERO,
            "validator: address must not be the zero address",
        ),
    ] {
        assert_eq!(
            h.call(ALICE, signature, arg),
            Revert(abi::revert(reason).into())
        );
    }
    for (args, reason) in [
        (vec![], "validators must not be empty".to_owned()),
        (
            vec![VAL1, Address::ZERO],
            "validators: address must not be the zero address".to_owned(),
        ),
        (
            vec![VAL2, VAL2],
            format!("validators must not repeat: {VAL2}"),
        ),
    ] {
        assert_eq!(
            h.call(ALICE, MULTIPLE, args),
            Revert(abi::revert(&reason).into())
        );
    }
    params::apply(
        &mut h.state,
        &[params::Change {
            subspace: b"distribution".to_vec(),
            key: b"withdrawaddrenabled".to_vec(),
            value: vec![0; 32],
        }],
    )
    .unwrap();
    assert_eq!(
        h.call(ALICE, SET, CAROL),
        Halt("setting a withdraw address is disabled".into())
    );
}

#[test]
fn malformed_calls_and_call_context_follow_geth() {
    let mut h = Chain::new();
    let selector = abi::selector(COMMISSION);
    let call = request(&h.env, VAL1, &selector);
    assert_eq!(
        h.contracts.run(&call, &mut MemState::default()),
        Halt("distribution's params are not written".into())
    );
    for invalid in [
        NativeCall {
            delegate_call: true,
            ..call
        },
        NativeCall {
            call_code: true,
            ..call
        },
    ] {
        assert_eq!(
            h.contracts.run(&invalid, &mut h.state),
            Halt("cannot delegatecall distribution".into())
        );
    }
    assert_eq!(
        h.contracts.run(
            &NativeCall {
                read_only: true,
                ..call
            },
            &mut h.state
        ),
        Halt("cannot call distribution precompile from staticcall: write protection".into())
    );
    assert_eq!(
        h.contracts.run(
            &NativeCall {
                value: U256::from(1),
                ..call
            },
            &mut h.state
        ),
        Halt("sending funds to a non-payable function".into())
    );
    assert_eq!(
        h.contracts.run(
            &NativeCall {
                input: &[1, 2, 3],
                ..call
            },
            &mut h.state
        ),
        Halt("unknown distribution method".into())
    );
    assert_eq!(
        h.call(ALICE, MULTIPLE, (U256::from(32), U256::from(2), VAL1)),
        Halt(
            "abi: cannot marshal into go array: offset 64 would go over slice boundary (len=32)"
                .into()
        )
    );
    assert!(matches!(h.call(ALICE, MULTIPLE, U256::MAX), Halt(_)));
    assert!(matches!(h.query(OWED, ALICE), Halt(_)));
    assert_eq!(
        h.query("delegatorWithdrawAddress(address)", U256::MAX),
        output(Address::repeat_byte(0xff))
    );
}

#[test]
fn prices_and_retired_selectors() {
    let chain = Chain::new();
    let price = |bytes: &[u8]| chain.contracts.required_gas(ADDRESS, bytes);
    assert_eq!(price(&[1, 2, 3]), 3_000);
    assert_eq!(price(&input(WITHDRAW, VAL1)), 2_000 + 30 * 32);
    assert_eq!(price(&input(OWED, (ALICE, VAL1))), 1_000 + 3 * 64);
    let mut h = chain;
    for (sig, view) in [
        ("withdrawDelegationRewards(string)", false),
        ("withdrawMultipleDelegationRewards(string[])", false),
        ("validatorOutstandingRewards(string)", true),
        ("validatorCommission(string)", true),
        ("validatorSlashes(string,uint64,uint64,bytes)", true),
        ("delegationRewards(address,string)", true),
        ("delegatorValidators(address)", true),
        ("communityPool()", true),
    ] {
        assert_eq!(
            h.contracts.required_gas(ADDRESS, &abi::selector(sig)),
            if view { 1_000 } else { 2_000 }
        );
        // Retired methods revert before decoding arguments or enforcing staticcall.
        let Revert(data) = h.query(sig, ()) else {
            panic!("{sig} did not revert")
        };
        assert!(data.starts_with(&abi::selector("Error(string)")));
        assert!(String::from_utf8(abi::string(&data[4..], 0).unwrap())
            .unwrap()
            .starts_with(sig.split('(').next().unwrap()));
    }
}
