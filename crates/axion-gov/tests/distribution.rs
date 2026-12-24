//! Distribution calls through the registered precompiles. Amounts and
//! delegation sequences follow sei-chain's distribution call tests.
mod common;

use alloy_primitives::{address, keccak256, Address, Bytes, B256, U256};
use alloy_sol_types::SolValue;
use axion_engine::{BlockFees, Env, NativeCall, NativeOutcome, NativeState, Natives, SpecId};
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
const EXITED: &str = "exitedRewardValidators(address,bytes)";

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
            settlement_offset: None,
            production_window: None,
            participation: None,
        })
}

fn deferred_contracts() -> Governance {
    let mut gov = contracts();
    let d = gov.distribution.as_mut().unwrap();
    d.track_collected_fees = true;
    d.settlement_offset = Some(1);
    gov
}

fn production_contracts() -> Governance {
    let mut gov = deferred_contracts();
    gov.distribution.as_mut().unwrap().production_window = Some(2);
    gov
}

struct Chain {
    contracts: Governance,
    state: MemState,
    env: Env,
    road_in_epoch: u64,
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
        Self::start(contracts())
    }

    fn start(contracts: Governance) -> Self {
        let mut chain = Self {
            contracts,
            state: MemState::metered(),
            road_in_epoch: 0,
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
        self.advance_with_tips(closing, U256::ZERO);
    }

    fn advance_with_tips(&mut self, closing: Option<u64>, tips: U256) {
        if !tips.is_zero() {
            self.state.add_balance(FEE_COLLECTOR, tips);
        }
        let fees = BlockFees {
            gas_used: if tips.is_zero() { 0 } else { 21_000 },
            tips: self.contracts.needs_tip_total().then_some(tips),
        };
        self.env.closing_epoch = closing;
        if self
            .contracts
            .distribution
            .as_ref()
            .unwrap()
            .production_window
            .is_some()
        {
            distribution::Production {
                road_in_epoch: self.road_in_epoch,
                committee: (self.road_in_epoch == 0)
                    .then(|| vec![VAL1.into_word().0, VAL2.into_word().0]),
                producers: &[],
            }
            .record(&mut self.state, &self.env)
            .unwrap();
            self.road_in_epoch = if closing.is_some() {
                0
            } else {
                self.road_in_epoch + 1
            };
        }
        self.contracts
            .end_block(&self.env, &mut self.state, fees)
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

    fn exits(&mut self, key: &[u8]) -> NativeOutcome {
        let mut data = abi::selector(EXITED).to_vec();
        data.extend((ALICE, Bytes::copy_from_slice(key)).abi_encode_params());
        let mut call = request(&self.env, Address::ZERO, &data);
        call.read_only = true;
        let result = self.contracts.run(&call, &mut self.state);
        assert_eq!(distribution::run(&call, &mut self.state.clone()), result);
        result
    }

    fn delegate(&mut self, validator: Address, amount: u64) {
        self.stage(ALICE, input("delegate(address)", validator), sei(amount));
    }

    fn stage(&mut self, caller: Address, data: Vec<u8>, value: U256) {
        let mut call = request(&self.env, caller, &data);
        call.address = staking::ADDRESS;
        call.value = value;
        if !value.is_zero() {
            self.state.add_balance(call.address, value);
        }
        assert_eq!(self.contracts.run(&call, &mut self.state), output(true));
    }

    // Two roads per epoch. The second road settles the preceding epoch
    // before transactions and applies this epoch's changes at its end.
    fn with_alice(contracts: Governance) -> Self {
        let mut h = Self::start(contracts);
        h.delegate(VAL1, 100);
        h.advance(Some(0));
        h.advance(None);
        h.advance(Some(1));
        assert_eq!(
            staking::delegation_tokens(&mut h.state, ALICE, VAL1),
            Some(sei(100))
        );
        h
    }
}

#[test]
fn deferred_dao_is_separate_from_protocol_balances_at_genesis_and_on_rotation() {
    let mut h = Chain::start(deferred_contracts());
    for recipient in [
        FEE_COLLECTOR,
        distribution::pending_escrow(),
        distribution::escrow(),
        staking::bonded_escrow(),
    ] {
        let mut config = h.contracts.distribution.clone().unwrap();
        config.params.dao_address = recipient;
        assert!(config.validate().is_err());
        config.settlement_offset = None;
        config.validate().unwrap();

        let value = recipient.into_word().to_vec();
        let mut data =
            abi::selector("submitParamChangeProposal(string,string,bool,(string,string,bytes)[])")
                .to_vec();
        data.extend(
            (
                "Rotate DAO",
                "Change the recipient",
                false,
                vec![("distribution", "daoaddress", value.clone())],
            )
                .abi_encode_params(),
        );
        let mut call = request(&h.env, ALICE, &data);
        call.address = gov::ADDRESS;
        let reason = "the deferred DAO cannot be the fee collector or an escrow";
        assert_eq!(
            h.contracts.run(&call, &mut h.state),
            Revert(abi::revert(reason).into())
        );
        let changes = [params::Change {
            subspace: b"distribution".to_vec(),
            key: b"daoaddress".to_vec(),
            value,
        }];
        assert_eq!(params::check(&mut h.state, &changes), Err(reason.into()));
        assert_eq!(params::apply(&mut h.state, &changes), Err(reason.into()));
        assert_eq!(params::read_distribution(&mut h.state).dao_address, DAO);
    }
    assert!(matches!(
        h.call(ALICE, SET, distribution::pending_escrow()),
        Halt(_)
    ));
    h.contracts.distribution.as_mut().unwrap().settlement_offset = Some(0);
    assert!(h.contracts.begin_block(&h.env, &mut h.state).is_err());
}

#[test]
fn deferred_withdrawal_cannot_spend_commission_or_discard_a_shortfall() {
    let mut h = Chain::start(deferred_contracts());
    h.advance_with_tips(Some(0), sei(400));
    h.advance(None);
    assert_eq!(h.query(OWED, (VAL1, VAL1)), output(sei(100)));
    let mut store = distribution::storage::DistributionStore::new(&mut h.state);
    store.set_accumulated_commission(VAL1, sei(1));
    let before = h.state.clone();
    assert!(matches!(h.call(VAL1, WITHDRAW, VAL1), Halt(_)));
    assert_eq!(h.state.storage, before.storage);
    assert_eq!(h.state.balances, before.balances);
    distribution::storage::DistributionStore::new(&mut h.state)
        .set_accumulated_commission(VAL1, U256::ZERO);
    assert_eq!(h.call(VAL1, WITHDRAW, VAL1), output(true));
    assert_eq!(h.state.balance(VAL1), sei(100));
}

#[test]
fn deferred_rewards_follow_the_exiting_owner_across_multiple_changes() {
    check_exiting_owner(Chain::with_alice(deferred_contracts()), false);
    check_exiting_owner(Chain::with_alice(production_contracts()), true);
}

fn check_exiting_owner(mut h: Chain, paged_exits: bool) {
    let payee = Address::repeat_byte(0x77);
    assert_eq!(h.call(ALICE, SET, payee), output(true));
    // All four changes take effect after epoch 3. Alice owned the entire
    // 100 SEI throughout the source epoch. Carol held none.
    for amount in [40, 60] {
        h.stage(
            ALICE,
            input("undelegate(address,uint256)", (VAL1, sei(amount))),
            U256::ZERO,
        );
        h.stage(CAROL, input("delegate(address)", VAL1), sei(amount));
    }
    h.advance(None);
    h.advance(Some(2));
    h.advance(None);
    h.advance_with_tips(Some(3), sei(600));
    assert_eq!(staking::delegation_tokens(&mut h.state, ALICE, VAL1), None);
    assert_eq!(
        staking::delegation_tokens(&mut h.state, CAROL, VAL1),
        Some(sei(100))
    );
    assert_eq!(h.state.balance(distribution::pending_escrow()), sei(300));
    assert_eq!(h.query(OUTSTANDING, VAL1), output(U256::ZERO));
    assert_eq!(h.call(CAROL, WITHDRAW, VAL1), output(true));
    assert_eq!(h.state.balance(CAROL), U256::ZERO);
    assert_eq!(h.state.balance(payee), U256::ZERO);

    h.advance(None);
    assert_eq!(h.query(OUTSTANDING, VAL1), output(sei(200)));
    assert_eq!(h.query(OWED, (CAROL, VAL1)), output(U256::ZERO));
    assert_eq!(h.query(OWED, (VAL1, VAL1)), output(sei(100)));
    // Standalone callers have no Governance instance to supply the mode.
    let mut direct = h.state.clone();
    for (owner, expected) in [(ALICE, sei(100)), (CAROL, U256::ZERO)] {
        let query = input(OWED, (owner, VAL1));
        assert_eq!(
            distribution::run(&request(&h.env, Address::ZERO, &query), &mut direct),
            output(expected)
        );
    }
    let withdraw = input(WITHDRAW, VAL1);
    assert_eq!(
        distribution::run(&request(&h.env, ALICE, &withdraw), &mut direct),
        output(true)
    );
    assert_eq!(direct.balance(payee), sei(100));
    let exits = |operators: Vec<Address>| {
        if paged_exits {
            Return((operators, Bytes::new()).abi_encode_params().into())
        } else {
            Halt("unknown distribution method".into())
        }
    };
    assert_eq!(h.exits(&[]), exits(vec![VAL1]));
    for _ in 0..2 {
        assert_eq!(
            h.query("rewards(address)", ALICE),
            output((vec![(VAL1, sei(100))], sei(100)))
        );
    }
    // A failed batch must leave the detached claim intact.
    assert!(matches!(h.call(ALICE, MULTIPLE, vec![VAL1, VAL2]), Halt(_)));
    assert_eq!(h.state.balance(payee), U256::ZERO);
    assert_eq!(h.query(OWED, (ALICE, VAL1)), output(sei(100)));
    assert_eq!(h.call(ALICE, WITHDRAW, VAL1), output(true));
    assert_eq!(h.state.balance(payee), sei(100));
    assert_eq!(h.state.balance(ALICE), U256::ZERO);
    assert_eq!(h.query(OUTSTANDING, VAL1), output(sei(100)));
    assert_eq!(h.exits(&[]), exits(vec![]));
    assert_eq!(
        h.query("rewards(address)", ALICE),
        output((Vec::<(Address, U256)>::new(), U256::ZERO))
    );

    h.advance_with_tips(Some(4), sei(600));
    h.advance(None);
    assert_eq!(h.query(OWED, (CAROL, VAL1)), output(sei(100)));
    assert_eq!(h.call(CAROL, WITHDRAW, VAL1), output(true));
    assert_eq!(h.state.balance(CAROL), sei(100));
    assert_eq!(h.state.balance(payee), sei(100));
}

#[test]
fn exited_operators_page_over_checkpoints_even_when_a_whole_page_is_live() {
    use axion_gov::distribution::storage::{DistributionStore, StartingInfo};
    use axion_gov::solstorage::{address_key, Set};
    let mut legacy = Chain::new();
    assert_eq!(
        legacy
            .contracts
            .required_gas(ADDRESS, &abi::selector(EXITED)),
        3_000
    );
    assert_eq!(
        legacy.exits(&[]),
        Halt("unknown distribution method".into())
    );
    let mut h = Chain::start(production_contracts());
    let set = Set {
        base: map_address(slot(22), ALICE),
    };
    let mut st = DistributionStore::new(&mut h.state);
    for i in 1..=100u8 {
        let op = Address::repeat_byte(i);
        set.add(&mut st.s, address_key(op));
        st.set_starting_info(
            op,
            ALICE,
            StartingInfo {
                previous_period: 1,
                ..Default::default()
            },
        );
    }
    set.add(&mut st.s, address_key(VAL1));
    let next = 100u64.to_be_bytes();
    assert_eq!(
        h.exits(&[]),
        Return(
            (Vec::<Address>::new(), Bytes::copy_from_slice(&next))
                .abi_encode_params()
                .into()
        )
    );
    assert_eq!(
        h.exits(&next),
        Return((vec![VAL1], Bytes::new()).abi_encode_params().into())
    );
    for bad in [&[1][..], &u64::MAX.to_be_bytes()] {
        assert_eq!(h.exits(bad), Halt("invalid page key".into()));
    }
}

#[test]
fn deferred_redelegation_moves_only_future_earnings_to_the_destination() {
    let mut h = Chain::with_alice(deferred_contracts());
    assert_eq!(h.call(ALICE, SET, CAROL), output(true));
    h.stage(
        ALICE,
        input("redelegate(address,address,uint256)", (VAL1, VAL2, sei(60))),
        U256::ZERO,
    );
    h.advance(None);
    h.advance(Some(2));
    h.delegate(VAL1, 10); // Due one close after the redelegation.
    h.advance(None);
    h.advance_with_tips(Some(3), sei(600));
    assert_eq!(
        staking::delegation_tokens(&mut h.state, ALICE, VAL1),
        Some(sei(40))
    );
    assert_eq!(
        staking::delegation_tokens(&mut h.state, ALICE, VAL2),
        Some(sei(60))
    );
    assert_eq!(h.call(ALICE, WITHDRAW, VAL1), output(true));
    assert_eq!(h.state.balance(CAROL), U256::ZERO);
    h.advance(None);
    assert_eq!(h.query(OWED, (ALICE, VAL1)), output(sei(100)));
    assert_eq!(h.query(OWED, (ALICE, VAL2)), output(U256::ZERO));

    // Applying the top-up pays the prior matured claim. The new 10 SEI
    // must not participate in epoch 4, even though Alice still delegates.
    h.advance_with_tips(Some(4), sei(600));
    assert_eq!(h.state.balance(CAROL), sei(100));
    assert_eq!(
        staking::delegation_tokens(&mut h.state, ALICE, VAL1),
        Some(sei(50))
    );
    h.advance(None);
    assert_eq!(h.query(OWED, (ALICE, VAL1)), output(sei(40)));
    assert_eq!(h.query(OWED, (ALICE, VAL2)), output(sei(60)));
    assert_eq!(h.call(ALICE, MULTIPLE, vec![VAL1, VAL2]), output(true));
    assert_eq!(h.state.balance(CAROL), sei(200));
    assert_eq!(h.call(ALICE, MULTIPLE, vec![VAL1, VAL2]), output(true));
    assert_eq!(h.state.balance(CAROL), sei(200));
}

#[test]
fn unclaimed_self_delegation_survives_validator_removal() {
    let mut gov = deferred_contracts();
    gov.staking.as_mut().unwrap().params.unbonding_time = SECOND;
    let mut h = Chain::start(gov);
    assert_eq!(h.call(VAL1, SET, CAROL), output(true));
    h.stage(
        VAL1,
        input("undelegate(address,uint256)", (VAL1, sei(100))),
        U256::ZERO,
    );
    h.advance(Some(0));
    h.advance(None);
    h.advance_with_tips(Some(1), sei(400));
    h.advance(None);
    assert_eq!(h.query(OWED, (VAL1, VAL1)), output(sei(100)));
    h.advance(Some(2));
    assert!(staking::read_validator_stake(&mut h.state, VAL1).is_none());
    assert_eq!(h.state.balance(VAL1), sei(100)); // Principal only.
    assert_eq!(h.state.balance(CAROL), U256::ZERO);
    assert_eq!(h.call(VAL1, WITHDRAW, VAL1), output(true));
    assert_eq!(h.state.balance(CAROL), sei(100));
    assert_eq!(h.state.balance(DAO), sei(200));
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
            BlockFees {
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
        if tracked {
            gov.distribution.as_mut().unwrap().settlement_offset = Some(0);
            assert!(gov.begin_block(&next, &mut state).is_err());
            gov.distribution.as_mut().unwrap().settlement_offset = None;
        } else {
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
