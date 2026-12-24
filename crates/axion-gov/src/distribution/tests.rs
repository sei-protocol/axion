use super::storage::{DistributionStore, HistoricalRewards, MintState, SlashEvent, StartingInfo};
use super::{end_block, end_block_collected, escrow, mint, ReleasePeriod, ADDRESS, FEE_COLLECTOR};
use crate::common::MemState;
use crate::params;
use crate::solstorage::{array_data, map_address, offset, slot};
use crate::staking::{
    self,
    dec::ONE,
    storage::{Commission, StakingStore, Validator, ValidatorPower, STATUS_BONDED},
};
use alloy_primitives::{Address, B256, U256};
use axion_engine::{BlockFees, Env, NativeState, SpecId};

const A: Address = Address::repeat_byte(1);
const B: Address = Address::repeat_byte(2);
const DAO: Address = Address::repeat_byte(3);
const PAYEE: Address = Address::repeat_byte(4);

fn closing(epoch: u64, time: u64) -> Env {
    Env {
        chain_id: 1330,
        spec: SpecId::AMSTERDAM,
        number: 100 + epoch,
        timestamp: 0,
        time_nanos: time,
        gas_limit: 30_000_000,
        coinbase: FEE_COLLECTOR,
        base_fee: U256::from(2),
        prevrandao: B256::ZERO,
        parent_hash: B256::ZERO,
        epoch: Some(epoch),
        closing_epoch: Some(epoch),
    }
}

fn committee() -> MemState {
    let mut state = MemState::default();
    params::write_distribution(
        &mut state,
        &params::Distribution {
            withdraw_addr_enabled: true,
            dao_address: DAO,
        },
    )
    .unwrap();
    mint::write_release_schedule(
        &mut state,
        &[ReleasePeriod {
            start_time: 0,
            end_time: 10,
            amount: U256::from(100),
        }],
        0,
    )
    .unwrap();
    for operator in [A, B] {
        StakingStore::new(&mut state).set_validator(
            operator,
            &Validator {
                status: STATUS_BONDED,
                consensus_pubkey: operator.into_word(),
                tokens: U256::from(100),
                delegator_shares: U256::from(100) * ONE,
                ..Default::default()
            },
        );
        DistributionStore::new(&mut state).initialize_validator(operator);
    }
    StakingStore::new(&mut state).set_last_validators(&[
        ValidatorPower {
            operator: A,
            power: 3,
        },
        ValidatorPower {
            operator: B,
            power: 1,
        },
    ]);
    state
}

#[test]
fn base_fees_odd_tips_commission_and_dust_settle_once() {
    let mut state = committee();
    StakingStore::new(&mut state).set_commission(
        A,
        &Commission {
            rate: ONE / U256::from(2),
            ..Default::default()
        },
    );
    state.add_balance(FEE_COLLECTOR, U256::from(141));
    let env = closing(0, 8);
    assert!(end_block(&mut state, &env, 50).unwrap().is_empty());
    // 100 base + 20 of 41 tips + 1 wei of rounding. Minted 80.
    assert_eq!(state.balance(DAO), U256::from(121));
    assert_eq!(state.balance(FEE_COLLECTOR), U256::ZERO);
    assert_eq!(state.balance(escrow()), U256::from(100));
    let mut store = DistributionStore::new(&mut state);
    assert_eq!(store.next_settlement_epoch(), 1);
    assert_eq!(store.outstanding_rewards(A), U256::from(75));
    assert_eq!(store.outstanding_rewards(B), U256::from(25));
    assert_eq!(store.current_rewards(A).rewards, U256::from(38));
    assert_eq!(
        store.withdraw_validator_commission(A).unwrap(),
        U256::from(37)
    );
    assert!(store.withdraw_validator_commission(A).is_err());
    assert_eq!(state.balance(A), U256::from(37));
    state.add_balance(FEE_COLLECTOR, U256::from(11));
    assert!(end_block(&mut state, &env, 0).unwrap().is_empty());
    assert_eq!(state.balance(FEE_COLLECTOR), U256::from(11));
    assert_eq!(state.balance(escrow()), U256::from(63));
}

#[test]
fn overflowing_a_mint_or_the_collector_fails_the_block() {
    for tips in [U256::ZERO, U256::from(1)] {
        let mut state = committee();
        let mut schedule = vec![ReleasePeriod {
            start_time: 0,
            end_time: 1,
            amount: U256::MAX,
        }];
        if tips.is_zero() {
            schedule.push(ReleasePeriod {
                start_time: 1,
                end_time: 2,
                amount: U256::from(1),
            });
        }
        DistributionStore::new(&mut state).set_release_schedule(&schedule);
        state.add_balance(FEE_COLLECTOR, tips);
        let err = end_block(&mut state, &closing(0, 2), 0).unwrap_err();
        assert!(err.to_string().contains("overflow"));
        assert_eq!(state.balance(FEE_COLLECTOR), tips);
        assert_eq!(state.balance(escrow()), U256::ZERO);
        let mut store = DistributionStore::new(&mut state);
        assert_eq!(store.mint_state(), MintState::default());
        assert_eq!(store.next_settlement_epoch(), 0);
    }
}

#[test]
fn malformed_committee_rolls_back_mint_and_keeps_tips_but_pays_the_base_fee() {
    let mut state = committee();
    state.add_balance(FEE_COLLECTOR, U256::from(30));
    state.set_storage(staking::ADDRESS, slot(0), U256::from(1_000));
    let failures = end_block(&mut state, &closing(3, 4), 5).unwrap();
    assert_eq!(failures.len(), 1);
    assert!(failures[0].contains("epoch 3 not settled"));
    assert_eq!(state.balance(DAO), U256::from(10));
    assert_eq!(state.balance(FEE_COLLECTOR), U256::from(20));
    let mut store = DistributionStore::new(&mut state);
    assert_eq!(store.mint_state(), MintState::default());
    assert_eq!(store.next_settlement_epoch(), 3);
    state.set_storage(staking::ADDRESS, slot(0), U256::from(2));
    assert!(end_block(&mut state, &closing(4, 10), 0)
        .unwrap()
        .is_empty());
    assert_eq!(state.balance(escrow()), U256::from(109));
    assert_eq!(state.balance(DAO), U256::from(21));
    assert_eq!(
        DistributionStore::new(&mut state).next_settlement_epoch(),
        5
    );
}

#[test]
fn corrupt_schedule_and_missing_records_degrade_independently() {
    let mut state = committee();
    state.add_balance(FEE_COLLECTOR, U256::from(80));
    state.set_storage(ADDRESS, slot(10), (U256::from(1) << 200) + U256::from(1));
    DistributionStore::new(&mut state).delete_current_rewards(B);
    let failures = end_block(&mut state, &closing(0, 5), 0).unwrap();
    assert_eq!(failures.len(), 2);
    assert!(failures[0].contains("nothing minted"));
    assert!(failures[1].contains("validator has no distribution records"));
    assert_eq!(state.balance(escrow()), U256::from(30));
    assert_eq!(state.balance(DAO), U256::from(50));
    assert_eq!(
        DistributionStore::new(&mut state).mint_state(),
        MintState::default()
    );
}

#[test]
fn slash_lowers_only_later_rewards_and_withdrawal_releases_the_old_reference() {
    let mut state = committee();
    StakingStore::new(&mut state).set_delegation(B, A, U256::from(60) * ONE);
    state.add_balance(escrow(), U256::from(100));
    let mut store = DistributionStore::new(&mut state);
    store
        .increment_validator_period(A, U256::from(100))
        .unwrap();
    store.initialize_delegation(1, A, B).unwrap();
    store.allocate(A, U256::from(50), U256::ZERO).unwrap();
    let period = store
        .increment_validator_period(A, U256::from(100))
        .unwrap();
    // The slash event retains a reference to this period.
    let mut rewards = store.historical_rewards(A, period);
    rewards.reference_count += 1;
    store.set_historical_rewards(A, period, rewards);
    store
        .append_slash_event(
            A,
            SlashEvent {
                height: 2,
                validator_period: period,
                fraction: ONE / U256::from(2),
            },
        )
        .unwrap();
    store.allocate(A, U256::from(50), U256::ZERO).unwrap();
    let before = state.storage.clone();
    let mut store = DistributionStore::new(&mut state);
    assert_eq!(store.pending_rewards(3, A, B).unwrap(), U256::from(45));
    assert_eq!(state.storage, before);
    let mut store = DistributionStore::new(&mut state);
    store.set_withdraw_address(B, PAYEE);
    assert_eq!(
        store.withdraw_delegation_rewards(3, A, B).unwrap(),
        U256::from(45)
    );
    assert_eq!(store.historical_rewards(A, 1), HistoricalRewards::default());
    assert_eq!(store.historical_rewards(A, period).reference_count, 1);
    assert_eq!(store.starting_info(A, B), StartingInfo::default());
    assert_eq!(store.outstanding_rewards(A), U256::from(55));
    assert_eq!(state.balance(PAYEE), U256::from(45));
}

#[test]
fn packed_epoch_and_slash_stride_match_the_solidity_layout() {
    let mut state = MemState::default();
    let mut store = DistributionStore::new(&mut state);
    store.set_next_settlement_epoch(7);
    store.set_epoch_dao(DAO);
    let slash = SlashEvent {
        height: 9,
        validator_period: 10,
        fraction: ONE,
    };
    store.append_slash_event(A, SlashEvent::default()).unwrap();
    store.append_slash_event(A, slash).unwrap();
    let base = array_data(map_address(slot(8), A));
    assert_eq!(
        state.storage(ADDRESS, slot(9)),
        U256::from_be_slice(DAO.as_slice()) + (U256::from(7) << 160)
    );
    assert_eq!(
        state.storage(ADDRESS, offset(base, 10)),
        U256::from(9) + (U256::from(10) << 64)
    );
    assert_eq!(state.storage(ADDRESS, offset(base, 11)), ONE);
    let mut store = DistributionStore::new(&mut state);
    assert_eq!(store.slash_event(A, 1), slash);
    store.delete_slash_events(A).unwrap();
    assert_eq!(state.storage(ADDRESS, offset(base, 11)), U256::ZERO);
}

#[test]
fn distribution_waits_for_genesis_and_snapshots_dao_through_close() {
    let mut empty = MemState::default();
    empty.add_balance(FEE_COLLECTOR, U256::from(10));
    assert!(end_block(&mut empty, &closing(0, 0), 5).unwrap().is_empty());
    assert!(empty.storage.is_empty());
    assert_eq!(empty.balance(FEE_COLLECTOR), U256::from(10));

    let mut state = committee();
    let mut block = closing(0, 0);
    block.closing_epoch = None;
    assert!(end_block(&mut state, &block, 0).unwrap().is_empty());
    params::apply(
        &mut state,
        &[params::Change {
            subspace: b"distribution".to_vec(),
            key: b"daoaddress".to_vec(),
            value: PAYEE.into_word().to_vec(),
        }],
    )
    .unwrap();
    state.add_balance(FEE_COLLECTOR, U256::from(10));
    assert!(end_block(&mut state, &closing(0, 0), 1).unwrap().is_empty());
    assert_eq!(state.balance(DAO), U256::from(6));
    assert_eq!(state.balance(PAYEE), U256::ZERO);
    state.add_balance(FEE_COLLECTOR, U256::from(8));
    assert!(end_block(&mut state, &closing(1, 0), 4).unwrap().is_empty());
    assert_eq!(state.balance(PAYEE), U256::from(8));
}

#[test]
fn power_split_and_commission_use_wide_intermediates() {
    let mut state = committee();
    StakingStore::new(&mut state).set_commission(
        A,
        &Commission {
            rate: ONE,
            ..Default::default()
        },
    );
    state.add_balance(FEE_COLLECTOR, U256::MAX);
    assert!(end_block(&mut state, &closing(0, 0), 0).unwrap().is_empty());
    let quarter = U256::from(1) << 253;
    let mut store = DistributionStore::new(&mut state);
    assert_eq!(store.accumulated_commission(A), quarter * U256::from(3));
    assert_eq!(store.current_rewards(B).rewards, quarter);
    assert_eq!(state.balance(escrow()), quarter * U256::from(4));
    assert_eq!(state.balance(DAO), U256::MAX >> 1);
}

fn fees(gas_used: u64, tips: u64) -> BlockFees {
    BlockFees {
        gas_used,
        tips: Some(U256::from(tips)),
    }
}

#[test]
fn collected_tips_split_once_per_epoch_and_follow_the_frozen_dao() {
    // Both histories pay 100 base + 41 tips and mint 80. The DAO takes
    // 20 tips and 1 wei of dust. The pool is 101 before rounding.
    for fragmented in [false, true] {
        let mut state = committee();
        DistributionStore::new(&mut state).start_fee_tracking(DAO);
        state.add_balance(FEE_COLLECTOR, U256::from(17));
        let mut block = closing(0, 0);
        block.closing_epoch = None;
        // A change in the first block takes effect in the next epoch.
        params::apply(
            &mut state,
            &[params::Change {
                subspace: b"distribution".to_vec(),
                key: b"daoaddress".to_vec(),
                value: PAYEE.into_word().to_vec(),
            }],
        )
        .unwrap();
        let tip = u64::from(fragmented);
        for i in 1..=40 {
            state.add_balance(FEE_COLLECTOR, block.base_fee + U256::from(tip));
            block.number = i;
            end_block_collected(&mut state, &block, fees(1, tip)).unwrap();
        }
        assert_eq!(state.balance(DAO), U256::from(80));
        assert_eq!(state.balance(escrow()), U256::ZERO);
        assert_eq!(state.storage(ADDRESS, slot(13)), U256::from(40 * tip));
        // A further transfer is not part of the closing road's fees.
        state.add_balance(FEE_COLLECTOR, U256::from(24));
        let last = 41 - 40 * tip;
        state.add_balance(FEE_COLLECTOR, U256::from(20 + last));
        end_block_collected(&mut state, &closing(0, 8), fees(10, last)).unwrap();
        assert_eq!(state.balance(DAO), U256::from(121));
        assert_eq!(state.balance(PAYEE), U256::ZERO);
        assert_eq!(state.balance(FEE_COLLECTOR), U256::from(41));
        assert_eq!(state.balance(escrow()), U256::from(100));
        let mut store = DistributionStore::new(&mut state);
        assert_eq!(store.outstanding_rewards(A), U256::from(75));
        assert_eq!(store.outstanding_rewards(B), U256::from(25));
        assert_eq!(store.epoch_tips(), U256::ZERO);
        assert_eq!(store.epoch_dao(), PAYEE);
        assert!(store.tracks_collected_fees());
        assert_eq!(store.next_settlement_epoch(), 1);
        let before = state.clone();
        let closed = closing(0, 8);
        for stale in [fees(10, last), fees(1, 0), fees(0, 1), BlockFees::default()] {
            assert!(end_block_collected(&mut state, &closed, stale).is_err());
        }
        end_block_collected(&mut state, &closed, fees(0, 0)).unwrap();
        assert_eq!(state.storage, before.storage);
        assert_eq!(state.balances, before.balances);
        state.add_balance(FEE_COLLECTOR, U256::from(6));
        end_block_collected(&mut state, &closing(1, 10), fees(3, 0)).unwrap();
        assert_eq!(state.balance(PAYEE), U256::from(6));
        assert_eq!(state.balance(escrow()), U256::from(120));
        assert_eq!(state.balance(FEE_COLLECTOR), U256::from(41));
    }
}

#[test]
fn failed_close_preserves_the_epoch_and_rolls_back_base_mint_and_credits() {
    let mut state = committee();
    let mut store = DistributionStore::new(&mut state);
    store.start_fee_tracking(DAO);
    store.set_epoch_tips(U256::from(11));
    state.add_balance(FEE_COLLECTOR, U256::from(14));
    let close = closing(0, 10);
    // The collector needs 11 held tips + 2 new tips + 2 base.
    assert!(end_block_collected(&mut state, &close, fees(1, 2)).is_err());
    state.add_balance(FEE_COLLECTOR, U256::from(1));
    // The second allocation fails after the first one has already written.
    DistributionStore::new(&mut state).delete_current_rewards(B);
    let before = state.clone();
    assert!(end_block_collected(&mut state, &close, fees(1, 2)).is_err());
    assert_eq!(state.balances, before.balances);
    assert_eq!(state.storage, before.storage);
    assert!(end_block_collected(&mut state, &closing(1, 12), fees(0, 0)).is_err());
    DistributionStore::new(&mut state).initialize_validator(B);
    end_block_collected(&mut state, &close, fees(1, 2)).unwrap();
    assert_eq!(state.balance(escrow()), U256::from(106));
    assert_eq!(state.balance(DAO), U256::from(9));
    assert_eq!(state.balance(FEE_COLLECTOR), U256::ZERO);
}

#[test]
fn collected_fees_require_canonical_context_and_checked_totals() {
    let mut state = committee();
    DistributionStore::new(&mut state).start_fee_tracking(DAO);
    state.add_balance(FEE_COLLECTOR, U256::MAX);
    let close = closing(0, 8);
    let before = state.clone();
    for invalid in [
        Env {
            epoch: None,
            ..close
        },
        Env {
            closing_epoch: Some(1),
            ..close
        },
        Env {
            coinbase: PAYEE,
            ..close
        },
    ] {
        assert!(end_block_collected(&mut state, &invalid, fees(0, 41)).is_err());
    }
    assert!(end_block_collected(&mut state, &close, BlockFees::default()).is_err());
    let excessive = BlockFees {
        gas_used: 1,
        tips: Some(U256::MAX),
    };
    assert!(end_block_collected(&mut state, &close, excessive).is_err());
    assert_eq!(state.balances, before.balances);
    assert_eq!(state.storage, before.storage);
    // Failure on either the base fee or the final DAO credit is atomic.
    for gas in [0, 1] {
        let mut full = state.clone();
        full.add_balance(DAO, U256::MAX);
        let before = full.clone();
        assert!(end_block_collected(&mut full, &close, fees(gas, 41)).is_err());
        assert_eq!(full.balances, before.balances);
        assert_eq!(full.storage, before.storage);
    }
    // Even a full collector can settle. The mint never passes through it.
    end_block_collected(&mut state, &close, fees(0, 41)).unwrap();
    assert_eq!(state.balance(FEE_COLLECTOR), U256::MAX - U256::from(41));
    assert_eq!(state.balance(escrow()), U256::from(100));
    assert_eq!(state.balance(DAO), U256::from(21));
}

fn deferred_committee() -> (MemState, staking::Genesis, Env) {
    let mut state = committee();
    let validators = [(A, 19), (B, 11)].map(|(operator, tenths)| {
        let tokens = ONE / U256::from(10) * U256::from(tenths);
        let mut st = StakingStore::new(&mut state);
        let mut v = st.validator(operator).unwrap();
        v.tokens = tokens;
        v.delegator_shares = tokens * ONE;
        st.set_validator(operator, &v);
        staking::GenesisValidator {
            operator,
            consensus_pubkey: operator.into_word(),
            self_delegation: tokens,
            min_self_delegation: ONE,
        }
    });
    let genesis = staking::Genesis {
        params: staking::default_params(),
        validators: validators.into(),
    };
    StakingStore::new(&mut state).set_commission(
        A,
        &Commission {
            rate: ONE / U256::from(2),
            ..Default::default()
        },
    );
    let mut st = DistributionStore::new(&mut state);
    st.start_fee_tracking(DAO);
    st.start_deferred(1);
    let mut env = closing(0, 8);
    st.begin_deferred(&env, &genesis, 1).unwrap();
    params::apply(
        &mut state,
        &[params::Change {
            subspace: b"distribution".to_vec(),
            key: b"daoaddress".to_vec(),
            value: PAYEE.into_word().to_vec(),
        }],
    )
    .unwrap();
    state.add_balance(FEE_COLLECTOR, U256::from(139));
    end_block_collected(&mut state, &env, fees(50, 39)).unwrap();
    // Scheduled release 80 + 20 tips. At close the DAO has no dust yet.
    assert_eq!(state.balance(super::pending_escrow()), U256::from(100));
    assert_eq!(state.balance(DAO), U256::from(119));
    assert_eq!(state.balance(escrow()), U256::ZERO);
    let mut staking = StakingStore::new(&mut state);
    staking.set_commission(A, &Commission::default());
    let mut v = staking.validator(A).unwrap();
    v.tokens = ONE * U256::from(5);
    staking.set_validator(A, &v);
    env.epoch = Some(1);
    env.number += 1;
    env.closing_epoch = None;
    DistributionStore::new(&mut state)
        .begin_deferred(&env, &genesis, 1)
        .unwrap();
    state.add_balance(FEE_COLLECTOR, U256::from(9));
    end_block_collected(&mut state, &env, fees(2, 5)).unwrap();
    env.number += 1;
    (state, genesis, env)
}

#[test]
fn pending_pool_uses_source_wei_commission_and_dao_once() {
    let (mut state, genesis, env) = deferred_committee();
    let mut st = DistributionStore::new(&mut state);
    assert_eq!(st.outstanding_rewards(A), U256::ZERO);
    assert_eq!(st.outstanding_rewards(B), U256::ZERO);
    st.begin_deferred(&env, &genesis, 1).unwrap();
    // 1.9 and 1.1 SEI, not their integer powers or new balances.
    assert_eq!(st.outstanding_rewards(A), U256::from(63));
    assert_eq!(st.outstanding_rewards(B), U256::from(36));
    assert_eq!(st.accumulated_commission(A), U256::from(31));
    assert_eq!(st.payment_cursor(), 1);
    assert_eq!(st.epoch_tips(), U256::from(5));
    assert_eq!(state.balance(super::pending_escrow()), U256::ZERO);
    assert_eq!(state.balance(escrow()), U256::from(99));
    assert_eq!(state.balance(DAO), U256::from(120));
    assert_eq!(state.balance(PAYEE), U256::from(4));
    assert_eq!(state.balance(FEE_COLLECTOR), U256::from(5));
    let before = state.clone();
    DistributionStore::new(&mut state)
        .begin_deferred(&env, &genesis, 1)
        .unwrap();
    assert_eq!(state.storage, before.storage);
    assert_eq!(state.balances, before.balances);
}

#[test]
fn settlement_failure_rolls_back_credits_and_cannot_skip_the_deadline() {
    let (original, genesis, env) = deferred_committee();
    for fault in 0..4 {
        let mut state = original.clone();
        let mut road = env;
        match fault {
            0 => DistributionStore::new(&mut state).delete_current_rewards(B),
            1 => assert!(state.sub_balance(super::pending_escrow(), U256::ONE)),
            2 => state.add_balance(escrow(), U256::MAX),
            _ => road.number += 1,
        }
        let before = state.clone();
        assert!(DistributionStore::new(&mut state)
            .begin_deferred(&road, &genesis, 1)
            .is_err());
        assert_eq!(state.storage, before.storage);
        assert_eq!(state.balances, before.balances);
        assert!(end_block_collected(&mut state, &closing(1, 9), fees(0, 0)).is_err());
        assert_eq!(state.storage, before.storage);
        assert_eq!(state.balances, before.balances);
    }
}

fn seal_for_changes(tips: u64, positions: &[(Address, u64)]) -> (MemState, staking::Genesis) {
    seal_with_offset(tips, positions, 0)
}

fn source_genesis() -> staking::Genesis {
    staking::Genesis {
        params: staking::default_params(),
        validators: [A, B]
            .map(|op| staking::GenesisValidator {
                operator: op,
                consensus_pubkey: op.into_word(),
                self_delegation: U256::from(100),
                min_self_delegation: U256::ONE,
            })
            .into(),
    }
}

fn seal_with_offset(
    tips: u64,
    positions: &[(Address, u64)],
    delay: u64,
) -> (MemState, staking::Genesis) {
    let mut state = committee();
    let genesis = source_genesis();
    let mut st = DistributionStore::new(&mut state);
    st.start_fee_tracking(DAO);
    st.start_deferred(delay);
    let env = closing(0, 0);
    st.begin_deferred(&env, &genesis, delay).unwrap();
    for &(owner, stake) in positions {
        st.increment_validator_period(A, U256::from(100)).unwrap();
        StakingStore::new(st.s.state).set_delegation(owner, A, U256::from(stake) * ONE);
        st.initialize_delegation(1, A, owner).unwrap();
    }
    state.add_balance(FEE_COLLECTOR, U256::from(tips));
    end_block_collected(&mut state, &env, fees(0, tips)).unwrap();
    (state, genesis)
}

fn slash(st: &mut DistributionStore<'_>, height: u64) {
    let period = st.increment_validator_period(A, U256::from(100)).unwrap();
    let mut h = st.historical_rewards(A, period);
    h.reference_count += 1;
    st.set_historical_rewards(A, period, h);
    st.append_slash_event(
        A,
        SlashEvent {
            height,
            validator_period: period,
            fraction: ONE / U256::from(2),
        },
    )
    .unwrap();
}

#[test]
fn slash_segments_exclude_the_increment_only_in_its_publication_period() {
    for slash_first in [true, false] {
        let (mut state, genesis) = seal_for_changes(400, &[(B, 60)]);
        let mut st = DistributionStore::new(&mut state);
        st.before_change(100, A, B, true).unwrap();
        StakingStore::new(st.s.state).set_delegation(B, A, U256::from(40) * ONE);
        st.initialize_delegation(100, A, B).unwrap();
        if slash_first {
            slash(&mut st, 100);
        }
        st.begin_deferred(&closing(1, 1), &genesis, 0).unwrap();
        if !slash_first {
            slash(&mut st, 101);
        }
        // The old 60 earned the deferred increment. Only the new 40
        // are halved by the slash for the following increment.
        st.s.state.add_balance(escrow(), U256::from(100));
        st.allocate(A, U256::from(100), U256::ZERO).unwrap();
        assert_eq!(st.claimable(102, A, B).unwrap(), U256::from(80));
        assert_eq!(st.withdraw_claim(102, A, B, true).unwrap(), U256::from(80));
        assert_eq!(st.claimable(102, A, B).unwrap(), U256::ZERO);
    }
}

#[test]
fn entrants_cannot_delay_returning_source_dust() {
    let (mut state, genesis) = seal_for_changes(200, &[(A, 67), (B, 33)]);
    let mut st = DistributionStore::new(&mut state);
    for old in [A, B] {
        st.before_change(100, A, old, true).unwrap();
        StakingStore::new(st.s.state).remove_delegation(old, A);
    }
    st.before_change(100, A, PAYEE, false).unwrap();
    StakingStore::new(st.s.state).set_delegation(PAYEE, A, U256::from(100) * ONE);
    st.initialize_delegation(100, A, PAYEE).unwrap();
    st.begin_deferred(&closing(1, 1), &genesis, 0).unwrap();
    assert_eq!(st.withdraw_claim(101, A, A, true).unwrap(), U256::from(33));
    assert_eq!(st.s.state.balance(DAO), U256::from(100));
    assert_eq!(st.withdraw_claim(101, A, B, true).unwrap(), U256::from(16));
    assert_eq!(st.s.state.balance(DAO), U256::from(101));
    assert_eq!(st.total_outstanding(A).unwrap(), U256::ZERO);
    // The entrant still skips the published ratio, even after the dust left.
    assert_eq!(st.claimable(101, A, PAYEE).unwrap(), U256::ZERO);
    assert_eq!(st.withdraw_claim(101, A, PAYEE, true).unwrap(), U256::ZERO);
    assert_eq!(st.s.state.balance(DAO), U256::from(101));
}

#[test]
fn empty_slashed_source_does_not_value_new_shares_at_the_old_rate() {
    let (mut state, genesis) = seal_for_changes(0, &[]);
    let mut st = DistributionStore::new(&mut state);
    slash(&mut st, 100);
    st.before_change(100, A, PAYEE, false).unwrap();
    let mut staking = StakingStore::new(st.s.state);
    let mut v = staking.validator(A).unwrap();
    v.tokens = U256::from(150);
    v.delegator_shares = U256::from(300) * ONE;
    staking.set_validator(A, &v);
    staking.set_delegation(PAYEE, A, U256::from(200) * ONE);
    st.initialize_delegation(100, A, PAYEE).unwrap();
    st.begin_deferred(&closing(1, 0), &genesis, 0).unwrap();
    assert_eq!(st.withdraw_claim(101, A, PAYEE, true).unwrap(), U256::ZERO);
}

#[test]
fn overlapping_sources_pay_pre_slash_stake_once_even_after_an_interim_withdrawal() {
    for interim in [false, true] {
        let (mut state, genesis) = seal_with_offset(400, &[(A, 40), (B, 60)], 2);
        let mut st = DistributionStore::new(&mut state);
        let road = |number, epoch, last| Env {
            number,
            closing_epoch: if last { Some(epoch) } else { None },
            ..closing(epoch, 0)
        };
        // Both snapshots have 100 tokens. Slash to 50 while both are open.
        st.begin_deferred(&road(101, 1, false), &genesis, 2)
            .unwrap();
        slash(&mut st, 101);
        let mut staking = StakingStore::new(st.s.state);
        let mut validator = staking.validator(A).unwrap();
        validator.tokens = U256::from(50);
        staking.set_validator(A, &validator);
        st.begin_deferred(&road(102, 1, false), &genesis, 2)
            .unwrap();
        if interim {
            assert_eq!(st.withdraw_claim(102, A, B, true).unwrap(), U256::ZERO);
        }
        let close = road(103, 1, true);
        st.begin_deferred(&close, &genesis, 2).unwrap();
        assert_eq!(st.pending_rewards(103, A, B).unwrap(), U256::from(60));
        st.s.state.add_balance(FEE_COLLECTOR, U256::from(400));
        end_block_collected(st.s.state, &close, fees(0, 400)).unwrap();
        // The old owner collects the first credit on exit. The new one
        // cannot collect either credit, despite holding the shares now.
        st.before_change(103, A, A, true).unwrap();
        assert_eq!(st.s.state.balance(A), U256::from(40));
        StakingStore::new(st.s.state).remove_delegation(A, A);
        st.before_change(103, A, PAYEE, false).unwrap();
        StakingStore::new(st.s.state).set_delegation(PAYEE, A, U256::from(40) * ONE);
        st.initialize_delegation(103, A, PAYEE).unwrap();
        for n in 104..=106 {
            st.begin_deferred(&road(n, 2, n == 106), &genesis, 2)
                .unwrap();
        }
        for _ in 0..2 {
            assert_eq!(st.claimable(106, A, B).unwrap(), U256::from(120));
            assert_eq!(st.claimable(106, A, A).unwrap(), U256::from(40));
            assert_eq!(st.claimable(106, A, PAYEE).unwrap(), U256::ZERO);
        }
        assert_eq!(st.withdraw_claim(106, A, A, true).unwrap(), U256::from(40));
        assert_eq!(st.withdraw_claim(106, A, B, true).unwrap(), U256::from(120));
        assert_eq!(st.withdraw_claim(106, A, B, true).unwrap(), U256::ZERO);
        assert_eq!(st.total_outstanding(A).unwrap(), U256::ZERO);
        // The next source started after the slash. Use ordinary F1 again.
        st.s.state.add_balance(FEE_COLLECTOR, U256::from(600));
        end_block_collected(st.s.state, &road(106, 2, true), fees(0, 600)).unwrap();
        for n in 107..=109 {
            st.begin_deferred(&road(n, 3, n == 109), &genesis, 2)
                .unwrap();
        }
        assert_eq!(st.withdraw_claim(109, A, B, true).unwrap(), U256::from(60));
        assert_eq!(
            st.withdraw_claim(109, A, PAYEE, true).unwrap(),
            U256::from(40)
        );
        assert_eq!(st.total_outstanding(A).unwrap(), U256::ZERO);
    }
}

#[test]
fn production_counts_windows_once_and_rejects_missing_or_repeated_roads() {
    let mut state = committee();
    let mut st = DistributionStore::new(&mut state);
    st.start_fee_tracking(DAO);
    st.start_deferred(0);
    st.set_production_window(2, None);
    let mut env = closing(0, 0);
    st.begin_deferred(&env, &source_genesis(), 0).unwrap();
    assert!(st.reserve(&env, 0, 0, U256::ZERO).is_err());
    let [a, b] = [A, B].map(|op| op.into_word().0);
    let mut record = |index: u64, producers: &[[u8; 32]]| {
        env.number = 100 + index;
        env.closing_epoch = (index == 4).then_some(0);
        super::Production {
            road_in_epoch: index,
            committee: (index == 0).then_some(vec![a, b]),
            producers,
        }
        .record(&mut state, &env)
    };
    record(0, &[a, a]).unwrap();
    assert!(record(0, &[a]).is_err());
    assert!(record(2, &[a]).is_err());
    record(1, &[a]).unwrap();
    record(2, &[]).unwrap();
    record(3, &[]).unwrap();
    record(4, &[b]).unwrap();
    let mut st = DistributionStore::new(&mut state);
    assert_eq!(st.production(0, a.into()), Some((1, 3)));
    assert_eq!(st.production(0, b.into()), Some((1, 3)));
    assert_eq!(st.production(0, PAYEE.into_word()), None);
    assert!(st.reserve(&env, 0, 0, U256::ZERO).is_ok());
}

#[test]
fn weighted_settlement_uses_the_source_committee_and_inclusive_deadlines() {
    use super::{Participation, ParticipationRoad, Production, VerifiedVote};

    let params = Participation {
        activity_weights: [2, 1, 1],
        evidence_grace: 2,
    };
    let genesis = source_genesis();
    let mut state = committee();
    let mut st = DistributionStore::new(&mut state);
    st.start_fee_tracking(DAO);
    st.start_deferred(2);
    st.set_production_window(3, Some(params));
    let [a, b] = [A, B].map(|op| op.into_word().0);
    // Equal stake. A has enough consensus power to certify a view alone.
    let vote = |key, road, view: Option<u64>| VerifiedVote {
        key,
        road,
        epoch: 0,
        view,
        commitment: [if view.is_some() {
            road as u8
        } else {
            road as u8 + 10
        }; 32],
    };
    let mut env = closing(0, 8);
    for height in 100..=105 {
        let epoch = u64::from(height >= 104);
        let index = height - if epoch == 0 { 100 } else { 104 };
        env.number = height;
        env.epoch = Some(epoch);
        env.closing_epoch = (height == 103).then_some(0);
        if height == 104 {
            // A leaves. Only B serves the new epoch. B's vote is still
            // insufficient to certify a view for a road in the source epoch.
            StakingStore::new(&mut state).set_last_validators(&[ValidatorPower {
                operator: B,
                power: 1,
            }]);
        }
        DistributionStore::new(&mut state)
            .begin_deferred(&env, &genesis, 2)
            .unwrap();
        let members = match height {
            100 => Some(vec![(a, 3), (b, 1)]),
            104 => Some(vec![(b, 1)]),
            _ => None,
        };
        let producers = match height {
            100 => vec![a, b],
            103 => vec![a],
            _ => vec![],
        };
        Production {
            road_in_epoch: index,
            committee: members.as_ref().map(|m| m.iter().map(|x| x.0).collect()),
            producers: &producers,
        }
        .record(&mut state, &env)
        .unwrap();
        let votes = match height {
            100 => vec![vote(a, 100, None)], // A road cannot attest itself.
            101 => vec![
                vote(b, 100, Some(0)),
                vote(b, 100, Some(0)),
                vote(a, 100, None),
                VerifiedVote {
                    commitment: [0; 32],
                    ..vote(b, 100, None)
                },
            ],
            102 => vec![
                vote(a, 100, Some(0)),
                vote(a, 100, Some(u64::MAX)),
                vote(b, 100, Some(u64::MAX)),
                vote(b, 101, Some(1)),
                VerifiedVote {
                    commitment: [0; 32],
                    ..vote(a, 101, Some(1))
                },
                vote(b, 101, None), // Valid without an AppQC.
            ],
            103 => vec![vote(b, 100, None), vote(a, 102, Some(0))],
            104 => vec![
                vote(b, 102, Some(1)),
                VerifiedVote {
                    epoch: 1,
                    ..vote(b, 102, None)
                },
                vote(b, 103, Some(0)),
            ],
            // The closing header and app hash still refer to the old
            // committee. Road 103's votes are on time. Road 102's is late.
            105 => vec![
                vote(a, 102, None),
                vote(a, 103, Some(0)),
                vote(a, 103, None),
                vote(b, 103, None),
                vote(b, 103, None),
            ],
            _ => unreachable!(),
        };
        let road = ParticipationRoad {
            height,
            header_hash: [height as u8; 32],
            parent_app_hash: [height as u8 + 9; 32],
            committee: members,
            votes,
        };
        road.record(&mut state, &env, params).unwrap();
        assert!(road.record(&mut state, &env, params).is_err());
        if height == 101 {
            // Resume from committed state with one vote still awaiting quorum.
            let mut resumed = MemState::default();
            resumed.storage = state.storage.clone();
            resumed.balances = state.balances.clone();
            state = resumed;
        }
        if height == 103 {
            state.add_balance(FEE_COLLECTOR, U256::from(141));
            end_block_collected(&mut state, &env, fees(50, 41)).unwrap();
            assert_eq!(state.balance(super::pending_escrow()), U256::from(101));
            assert_eq!(state.balance(DAO), U256::from(120));
        }
    }

    let mut st = DistributionStore::new(&mut state);
    assert_eq!(st.production(0, a.into()), Some((2, 2)));
    assert_eq!(st.production(0, b.into()), Some((1, 2)));
    assert_eq!(st.attestations(0, a.into()), Some((3, 2)));
    assert_eq!(st.attestations(0, b.into()), Some((2, 2)));
    assert_eq!(st.attestations(1, a.into()), None);
    assert_eq!(st.attestations(1, b.into()), Some((0, 0)));
    env.number = 106;
    st.begin_deferred(&env, &genesis, 2).unwrap();
    // Scores 13/16 and 1/2, with a single floor on 101 * 1/2 * score.
    assert_eq!(st.outstanding_rewards(A), U256::from(41));
    assert_eq!(st.outstanding_rewards(B), U256::from(25));
    assert_eq!(st.attestations(0, a.into()), None);
    assert_eq!(st.attestations(0, b.into()), None);
    assert_eq!(st.production(0, a.into()), None);
    assert_eq!(st.attestations(1, b.into()), Some((0, 0)));
    assert_eq!(state.balance(super::pending_escrow()), U256::ZERO);
    assert_eq!(state.balance(escrow()), U256::from(66));
    assert_eq!(state.balance(DAO), U256::from(155));
    let before = state.clone();
    DistributionStore::new(&mut state)
        .begin_deferred(&env, &genesis, 2)
        .unwrap();
    assert_eq!(state.storage, before.storage);
    assert_eq!(state.balances, before.balances);
}

#[test]
fn participation_windows_keep_the_version_and_the_signer_limit_separate() {
    use super::{Participation, ParticipationRoad, Production, VerifiedVote};

    let params = Participation {
        activity_weights: [1, 2, 3],
        evidence_grace: 1,
    };
    let mut state = committee();
    let mut st = DistributionStore::new(&mut state);
    st.start_fee_tracking(DAO);
    st.start_deferred(1);
    st.set_production_window(1, None);
    st.set_participation(params); // Unused slots cannot activate payouts.
    assert_eq!(st.participation().unwrap(), None);
    st.set_production_window(1, Some(params));
    assert_eq!(st.participation().unwrap(), Some(params));

    // Exercise a zero genesis height and the upper half of the voter mask.
    let mut genesis = source_genesis();
    let mut members = Vec::new();
    genesis.validators.clear();
    for i in 1..=params::MAX_BONDED_VALIDATORS as u8 {
        let operator = Address::repeat_byte(i);
        let consensus_pubkey = operator.into_word();
        let tokens = U256::from(100);
        StakingStore::new(st.s.state).set_validator(
            operator,
            &Validator {
                status: STATUS_BONDED,
                consensus_pubkey,
                tokens,
                delegator_shares: tokens * ONE,
                ..Default::default()
            },
        );
        genesis.validators.push(staking::GenesisValidator {
            operator,
            consensus_pubkey,
            self_delegation: tokens,
            min_self_delegation: U256::ONE,
        });
        members.push((consensus_pubkey.0, 1));
    }
    members.last_mut().unwrap().1 = 1000;
    let last = members.last().unwrap().0;

    let mut env = closing(0, 0);
    env.number = 0;
    env.closing_epoch = None;
    st.begin_deferred(&env, &genesis, 1).unwrap();
    let vote = |key, view| VerifiedVote {
        key,
        road: 0,
        epoch: 0,
        view,
        commitment: [0; 32],
    };
    for height in 0..=1 {
        env.number = height;
        Production {
            road_in_epoch: height,
            committee: (height == 0).then(|| members.iter().map(|x| x.0).collect()),
            producers: &[],
        }
        .record(&mut state, &env)
        .unwrap();
        let votes = if height == 0 {
            vec![]
        } else {
            let a = A.into_word().0;
            vec![
                vote(a, Some(0)),
                vote(a, Some(0)),
                vote(a, Some(1)),
                vote(a, Some(2)),
                vote(a, Some(3)), // A has already used its three candidate views.
                vote(a, None),
                vote(B.into_word().0, Some(3)),
                vote(last, Some(3)),
                vote(last, None),
            ]
        };
        ParticipationRoad {
            height,
            header_hash: [0; 32],
            parent_app_hash: [0; 32],
            committee: (height == 0).then(|| members.clone()),
            votes,
        }
        .record(&mut state, &env, params)
        .unwrap();
    }
    let mut st = DistributionStore::new(&mut state);
    assert_eq!(st.attestations(0, A.into_word()), Some((0, 1)));
    assert_eq!(st.attestations(0, B.into_word()), Some((1, 0)));
    assert_eq!(st.attestations(0, last.into()), Some((1, 1)));
}
