use super::*;
use crate::contention::Calls;
use alloy_primitives::hex;

const TARGET: Address = Address::repeat_byte(0xa5);
const CALLS: usize = 96;
const FULL_GAS: u64 = 30_000_000;

fn counters(code: &[u8], groups: usize) -> (BlockStm, Env, Vec<DecodedTx>, FlatState) {
    contract_calls(code, |i| {
        let mut input = [0; 36];
        input[..4].copy_from_slice(&[1, 2, 3, 4]);
        if groups > 1 {
            // Two methods access the same objects.
            input[0] += ((i / groups) % 2) as u8;
        }
        input[35] = (i % groups) as u8;
        Bytes::copy_from_slice(&input)
    })
}

fn contract_calls(
    code: &[u8],
    input: impl Fn(usize) -> Bytes,
) -> (BlockStm, Env, Vec<DecodedTx>, FlatState) {
    let (env, txs, mut state) = transfer_fixture(CALLS, &[0], |i, tx| {
        tx.input = input(i);
        tx.to = TxKind::Call(TARGET);
        tx.value = U256::ZERO;
        tx.gas_limit = 200_000;
    });
    state
        .apply(
            1,
            &[
                flat::Write {
                    key: code_key(&TARGET.into_array()).to_vec(),
                    value: Some(code.to_vec()),
                },
                flat::Write {
                    key: code_hash_key(&TARGET.into_array()).to_vec(),
                    value: Some(keccak256(code).to_vec()),
                },
            ],
        )
        .unwrap();
    let stm = BlockStm {
        workers: NonZeroUsize::new(4).unwrap(),
        ..BlockStm::default()
    };
    (stm, env, txs, state)
}

// Debit storage[caller], add the second argument to storage[0], log
// and return the new total. The optional fragment acts on the amount
// just before the addition. It can invalidate the opening prediction.
fn credits(
    fragment: &[u8],
    amount: impl Fn(usize) -> u8,
    initial: U256,
) -> (BlockStm, Env, Vec<DecodedTx>, FlatState) {
    let mut code = hex!("60243533540333555f54602435").to_vec();
    code.extend_from_slice(fragment);
    code.extend_from_slice(&hex!("01805f555f5260205fa060205ff3"));
    funded_credits(&code, |i| (0, amount(i)), initial)
}

fn funded_credits(
    code: &[u8],
    arguments: impl Fn(usize) -> (u8, u8),
    initial: U256,
) -> (BlockStm, Env, Vec<DecodedTx>, FlatState) {
    let (stm, env, txs, mut state) = contract_calls(code, |i| {
        let mut input = [0; 68];
        (input[35], input[67]) = arguments(i);
        Bytes::copy_from_slice(&input)
    });
    let slot = |key: U256, value: U256| flat::Write {
        key: axion_state_layout::storage_key(&TARGET.into_array(), &key.to_be_bytes()).to_vec(),
        value: Some(value.to_be_bytes::<32>().to_vec()),
    };
    let mut funding: Vec<_> = txs
        .iter()
        .map(|tx| slot(U256::from_be_slice(&tx.sender), U256::from(5)))
        .collect();
    if !initial.is_zero() {
        funding.push(slot(U256::ZERO, initial));
    }
    state.apply(2, &funding).unwrap();
    (stm, env, txs, state)
}

fn check_credit_trial(
    stm: &BlockStm,
    env: &Env,
    txs: &[DecodedTx],
    state: &FlatState,
    accepted: bool,
) {
    let mut plan = Calls::find(stm, txs, &NoNatives).unwrap();
    let PrefixRun::Stopped(prefix) = plan.run_prefix(env, txs, state, &NoNatives).unwrap() else {
        panic!("missing shared balance trial");
    };
    assert_eq!(plan.credits, vec![(0, U256::ZERO)]);
    assert_eq!(prefix.outcomes.len(), 4);
    let trial = stm
        .independent_calls(env, txs, state, &NoNatives, prefix, &plan)
        .unwrap();
    assert_eq!(trial.is_some(), accepted);
    let expected = Sequential.execute(env, txs, state, &NoNatives).unwrap();
    if let Some(output) = trial {
        assert_eq!(output, expected);
    }
    assert_eq!(stm.execute(env, txs, state, &NoNatives).unwrap(), expected);
}

#[test]
fn private_log_buffers_handle_changing_counts_and_reverts() {
    // Emit zero, one or two logs and set storage[caller]. A second
    // argument of three emits two logs and reverts before the write.
    let code = hex!("6024358015601e575f5fa080600114601e575f5fa0600214601e575f5ffd5b6001335500");
    let counts = [0, 1, 1, 0, 1, 2, 1, 3];
    let (stm, env, txs, state) = contract_calls(&code, |i| {
        let mut input = [0; 68];
        input[35] = i as u8;
        input[67] = counts[i % counts.len()];
        Bytes::copy_from_slice(&input)
    });
    let mut plan = Calls::find(&stm, &txs, &NoNatives).unwrap();
    let PrefixRun::Stopped(prefix) = plan.run_prefix(&env, &txs, &state, &NoNatives).unwrap()
    else {
        panic!("missing private trial");
    };
    let actual = stm
        .independent_calls(&env, &txs, &state, &NoNatives, prefix, &plan)
        .unwrap()
        .unwrap();
    assert_eq!(
        actual,
        Sequential.execute(&env, &txs, &state, &NoNatives).unwrap()
    );
    for (outcome, count) in actual.outcomes.iter().zip(counts.into_iter().cycle()) {
        let Outcome::Executed(result) = outcome else {
            panic!("unexpected refusal");
        };
        assert_eq!(result.is_success(), count != 3);
        assert_eq!(
            result.logs().len(),
            if count == 3 { 0 } else { count as usize }
        );
    }
}

#[test]
fn shared_credit_checks_variable_amounts_logs_refunds_and_remaining_gas() {
    let (stm, mut env, txs, state) = credits(&[], |i| (i % 5 + 1) as u8, U256::ZERO);
    check_credit_trial(&stm, &env, &txs, &state, true);
    env.gas_limit = 1_500_000;
    check_credit_trial(&stm, &env, &txs, &state, false);
}

#[test]
fn adjacent_queues_certify_separately_with_extra_storage_reads() {
    // One Rayon worker runs consecutive lanes, including the short tail.
    // The certificate must include read-only slots beyond the two balances.
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(1)
        .build()
        .unwrap();
    let mut fragment: Vec<u8> = (1..=48).flat_map(|k| [0x60, k, 0x54, 0x50]).collect();
    // Increase amount 4 by one and decrease amount 5 by one. The adjustments
    // cancel only if both calls belong to the same certified lane.
    fragment.extend_from_slice(&hex!("8060041481600514900301"));
    pool.install(|| {
        for (first, accept) in [(18, true), (19, false)] {
            let (stm, env, txs, state) = credits(
                &fragment,
                |i| match i {
                    n if n == first => 4,
                    n if n == first + 1 => 5,
                    _ => 1,
                },
                U256::from(71),
            );
            check_credit_trial(&stm, &env, &txs, &state, accept);
        }
    });
}

#[test]
fn predicted_ranges_check_the_boundary_between_two_worker_shares() {
    // With two workers and four opening calls, the 92-call suffix
    // splits into four ranges of 23. Opposite adjustments inside the
    // first range cancel. A correction at 27 crosses the boundary.
    let adjust = hex!("8060041481600514900301");
    for (second, accept) in [(26, true), (27, false)] {
        let (mut stm, env, txs, state) = credits(
            &adjust,
            |i| match i {
                6 => 4,
                n if n == second => 5,
                _ => 1,
            },
            U256::from(71),
        );
        stm.workers = NonZeroUsize::new(2).unwrap();
        check_credit_trial(&stm, &env, &txs, &state, accept);
    }
}

#[test]
fn shared_credit_checks_each_boundary_even_when_the_final_sum_matches() {
    // Amount 4 credits 5 and amount 5 credits 4. In a single queue the
    // real intermediate balance must be visible to the log and return.
    // Moving the second adjustment to the next queue must force replay.
    let adjust = hex!("8060041481600514900301");
    for (second, accept) in [(7, true), (50, false), (CALLS, false)] {
        let amounts = |i| {
            if i == 6 {
                4
            } else if i == second {
                5
            } else {
                1
            }
        };
        let (stm, env, txs, state) = credits(&adjust, amounts, U256::from(71));
        check_credit_trial(&stm, &env, &txs, &state, accept);
    }
}

#[test]
fn shared_credit_declines_overflow_and_a_wrong_last_write() {
    for (fragment, initial, accept) in [
        (&[][..], U256::MAX - U256::from(CALLS + 3), true),
        (&[][..], U256::MAX - U256::from(CALLS + 2), false),
        (&hex!("8060041401")[..], U256::ZERO, false),
    ] {
        let (stm, env, txs, state) =
            credits(fragment, |i| if i == CALLS - 1 { 4 } else { 1 }, initial);
        check_credit_trial(&stm, &env, &txs, &state, accept);
    }
}

#[test]
fn shared_credit_does_not_exempt_other_storage_or_repeated_senders() {
    // All calls read slot 1, but only the last writes it. Every balance
    // prediction for slot 0 is correct. The read/write overlap must veto.
    let extra_slot = hex!("8060041460015401600155");
    let (stm, env, txs, state) = credits(
        &extra_slot,
        |i| if i == CALLS - 1 { 4 } else { 1 },
        U256::ZERO,
    );
    check_credit_trial(&stm, &env, &txs, &state, false);

    let (stm, env, mut txs, state) = credits(&[], |_| 1, U256::ZERO);
    txs[CALLS - 1] = txs[0].clone();
    check_credit_trial(&stm, &env, &txs, &state, false);
}

// Debit the caller and credit slot 128 + recipient. Log and return slot
// 130 even on singleton transfers. The second queue (indices 19..35)
// has no predicted hot writes but must see the first queue's closing.
fn mixed_credits(
    fragment: &[u8],
    args: impl Fn(usize) -> (u8, u8),
) -> (BlockStm, Env, Vec<DecodedTx>, FlatState) {
    let mut code = hex!("6024353354033355600435").to_vec();
    code.extend_from_slice(fragment);
    code.extend_from_slice(&hex!("60800180546024350190556082545f5260205fa060205ff3"));
    funded_credits(&code, args, U256::ZERO)
}

fn recipient(i: usize) -> u8 {
    match i {
        0 => 1,
        1 | 19..=34 => i as u8 + 3,
        _ => 2 - (i % 2) as u8,
    }
}

fn check_mixed(fragment: &[u8], args: impl Fn(usize) -> (u8, u8), accept: bool) {
    let (stm, env, txs, state) = mixed_credits(fragment, args);
    let mut plan = Calls::find(&stm, &txs, &NoNatives).unwrap();
    let PrefixRun::Stopped(prefix) = plan.run_prefix(&env, &txs, &state, &NoNatives).unwrap()
    else {
        panic!("missing mixed balance trial");
    };
    assert_eq!(prefix.outcomes.len(), 3);
    assert_eq!(plan.credits.len(), 2);
    assert!(plan.credits.contains(&(0, U256::from(129))));
    assert!(plan.credits.contains(&(2, U256::from(130))));
    let trial = stm
        .independent_calls(&env, &txs, &state, &NoNatives, prefix, &plan)
        .unwrap();
    assert_eq!(trial.is_some(), accept);
    let expected = Sequential.execute(&env, &txs, &state, &NoNatives).unwrap();
    if let Some(output) = trial {
        assert_eq!(output, expected);
    }
    assert_eq!(
        stm.execute(&env, &txs, &state, &NoNatives).unwrap(),
        expected
    );
}

#[test]
fn mixed_credits_use_sparse_positions_across_lane_boundaries() {
    // The four-call prefix contains the entire first group. The second
    // group straddles the 19/20 lane boundary, then skips to the short
    // final lane. Every call logs the second group's balance.
    let (stm, env, txs, mut state) = mixed_credits(&[], |i| {
        let recipient = match i {
            0 | 1 => 3,
            2 | 19 | 20 | 95 => 2,
            _ => 1,
        };
        (recipient, (i % 5 + 1) as u8)
    });
    // The sparse deposits total 3 + 5 + 1 + 1. Only the final
    // addition overflows when there is room for nine.
    for room in [10, 9] {
        let balance = U256::MAX - U256::from(room);
        let write = flat::Write {
            key: axion_state_layout::storage_key(
                &TARGET.into_array(),
                &U256::from(130).to_be_bytes(),
            )
            .to_vec(),
            value: Some(balance.to_be_bytes::<32>().to_vec()),
        };
        state.apply(3, &[write]).unwrap();
        let mut plan = Calls::find(&stm, &txs, &NoNatives).unwrap();
        let PrefixRun::Stopped(prefix) = plan.run_prefix(&env, &txs, &state, &NoNatives).unwrap()
        else {
            panic!("missing mixed balance trial");
        };
        assert_eq!(prefix.outcomes.len(), 4);
        assert_eq!(plan.credit_positions(0).unwrap(), &[0, 1]);
        assert_eq!(plan.credit_positions(2).unwrap(), &[2, 19, 20, 95]);
        let trial = stm
            .independent_calls(&env, &txs, &state, &NoNatives, prefix, &plan)
            .unwrap();
        let expected = Sequential.execute(&env, &txs, &state, &NoNatives).unwrap();
        assert_eq!(trial.as_ref(), (room == 10).then_some(&expected));
        assert_eq!(
            stm.execute(&env, &txs, &state, &NoNatives).unwrap(),
            expected
        );
    }
}

#[test]
fn mixed_credits_check_read_only_boundaries_and_unpredicted_writes() {
    for alias in [false, true] {
        // Masking the high bit can redirect a singleton to the second
        // hot slot in a queue predicted to pass both balances through.
        check_mixed(
            &hex!("607f16"),
            |i| {
                let key = if alias && i == 27 { 130 } else { recipient(i) };
                (key, (i % 5 + 1) as u8)
            },
            !alias,
        );
    }
}

#[test]
fn mixed_credits_check_each_slot_even_when_both_final_balances_match() {
    // Amount 5 swaps recipients 1 and 2. Two swaps in one queue preserve
    // both boundaries. Across queues they only preserve the final totals.
    for other in [6, 52] {
        check_mixed(
            &hex!("60243560051460030218"),
            |i| (recipient(i), if i == 5 || i == other { 5 } else { 1 }),
            other == 6,
        );
    }
}

#[test]
fn mixed_credits_decline_two_recipients_mapped_to_one_slot() {
    // Ignore the recipient and credit slot 130 for every transfer.
    let (stm, env, txs, state) = mixed_credits(&hex!("506002"), |i| (recipient(i), 1));
    let mut plan = Calls::find(&stm, &txs, &NoNatives).unwrap();
    assert!(!matches!(
        plan.run_prefix(&env, &txs, &state, &NoNatives).unwrap(),
        PrefixRun::Stopped(_)
    ));
    compare_calls(&stm, &env, &txs, &state);
}

#[test]
fn short_credit_groups_keep_order_and_require_exclusive_slots() {
    // Credit (recipient & 127) + 128, returning the new balance.
    // With aliasing, recipient 129 also writes the cell for recipient 1.
    let code = hex!("6024353354033355600435607f166080018054602435018091555f5260205ff3");
    for (alias, prefix_only) in [(false, false), (true, false), (false, true)] {
        let (stm, env, txs, state) = funded_credits(
            &code,
            |i| {
                let key = match i % 8 {
                    // This entire group runs in the prefix, leaving an empty queue.
                    _ if prefix_only && i < 2 => 9,
                    7 if alias => 129,
                    6 => 10 + i as u8,
                    k => k as u8,
                };
                (key, (i % 5 + 1) as u8)
            },
            U256::ZERO,
        );
        let mut plan = Calls::find(&stm, &txs, &NoNatives).unwrap();
        let PrefixRun::Stopped(prefix) = plan.run_prefix(&env, &txs, &state, &NoNatives).unwrap()
        else {
            panic!("missing short queues");
        };
        assert_eq!(prefix.outcomes.len(), 2);
        assert!(plan.credits.is_empty());
        let trial = stm
            .independent_calls(&env, &txs, &state, &NoNatives, prefix, &plan)
            .unwrap();
        let expected = Sequential.execute(&env, &txs, &state, &NoNatives).unwrap();
        assert_eq!(trial.as_ref(), (!alias).then_some(&expected));
        assert_eq!(
            stm.execute(&env, &txs, &state, &NoNatives).unwrap(),
            expected
        );
    }
}

#[test]
fn short_queues_must_not_read_or_write_a_predicted_balance() {
    // All calls log and return slot 130. When recipient 2 is hot, a
    // short queue could see a stale value without ever writing it.
    // Recipient 129 instead aliases recipient 1 through the mask.
    for (hot, late, accept) in [(1, 4, true), (2, 4, false), (1, 2, false), (1, 129, false)] {
        let (stm, env, txs, state) = mixed_credits(&hex!("607f16"), |i| {
            let key = match i {
                // Leave both an interior range and the last range empty.
                18..=33 | 57 => late,
                44 | 82..=95 => 3,
                _ => hot,
            };
            (key, (i % 5 + 1) as u8)
        });
        let mut plan = Calls::find(&stm, &txs, &NoNatives).unwrap();
        let PrefixRun::Stopped(prefix) = plan.run_prefix(&env, &txs, &state, &NoNatives).unwrap()
        else {
            panic!("missing mixed trial");
        };
        assert_eq!(prefix.outcomes.len(), 2);
        assert_eq!(plan.credits, vec![(0, U256::from(128 + hot))]);
        let trial = stm
            .independent_calls(&env, &txs, &state, &NoNatives, prefix, &plan)
            .unwrap();
        let expected = Sequential.execute(&env, &txs, &state, &NoNatives).unwrap();
        assert_eq!(trial.as_ref(), accept.then_some(&expected));
        assert_eq!(
            stm.execute(&env, &txs, &state, &NoNatives).unwrap(),
            expected
        );
    }
}

#[test]
fn short_group_can_span_a_prefix_with_two_predicted_balances() {
    // Recipients 1 and 3 need predictions. Recipient 4 is first in the
    // opening and its remaining calls must see that original credit.
    let code = hex!("60243533540333556004356080018054602435018091555f5260205ff3");
    let (stm, env, txs, state) = funded_credits(
        &code,
        |i| {
            let key = match i {
                0 | 30 | 59 | 90 => 4,
                33 | 77 => 5,
                _ if i % 2 == 0 => 1,
                _ => 3,
            };
            (key, (i % 5 + 1) as u8)
        },
        U256::ZERO,
    );
    let mut plan = Calls::find(&stm, &txs, &NoNatives).unwrap();
    let PrefixRun::Stopped(prefix) = plan.run_prefix(&env, &txs, &state, &NoNatives).unwrap()
    else {
        panic!("missing mixed trial");
    };
    assert_eq!(prefix.outcomes.len(), 3);
    assert_eq!(
        plan.credits,
        vec![(1, U256::from(131)), (2, U256::from(129))]
    );
    let trial = stm
        .independent_calls(&env, &txs, &state, &NoNatives, prefix, &plan)
        .unwrap();
    let expected = Sequential.execute(&env, &txs, &state, &NoNatives).unwrap();
    assert_eq!(trial.as_ref(), Some(&expected));
}

#[test]
fn discovery_cost_can_favour_intact_queues() {
    // Three 32-call groups on four workers. The last group's first
    // occurrence controls how much work prediction would serialize.
    let code = hex!("60243533540333556004356080018054602435018091555f5260205ff3");
    for first in [2, 16] {
        let (stm, env, txs, state) = funded_credits(
            &code,
            |i| {
                let key = if (first..first + 32).contains(&i) {
                    3
                } else {
                    1 + (i % 2) as u8
                };
                (key, (i % 5 + 1) as u8)
            },
            U256::ZERO,
        );
        let mut plan = Calls::find(&stm, &txs, &NoNatives).unwrap();
        let PrefixRun::Stopped(prefix) = plan.run_prefix(&env, &txs, &state, &NoNatives).unwrap()
        else {
            panic!("missing balanced trial");
        };
        assert_eq!(prefix.outcomes.len(), if first == 2 { 3 } else { 2 });
        assert_eq!(plan.credits.is_empty(), first == 16);
        let trial = stm
            .independent_calls(&env, &txs, &state, &NoNatives, prefix, &plan)
            .unwrap();
        let expected = Sequential.execute(&env, &txs, &state, &NoNatives).unwrap();
        assert_eq!(trial.as_ref(), Some(&expected));
    }
}

#[test]
fn mixed_credits_use_the_exact_prefix_at_the_discovery_limit() {
    // The second repeated recipient appears at the last affordable
    // position. Earlier unrelated calls and deposits must all be retained.
    let limit = CALLS / 4;
    let (mut stm, env, txs, state) = mixed_credits(&[], |i| {
        let recipient = if i < limit - 1 && i % 3 != 0 {
            3 + i as u8
        } else if i < limit - 1 {
            1
        } else {
            1 + (i % 2) as u8
        };
        (recipient, (i % 5 + 1) as u8)
    });
    let expected = Sequential.execute(&env, &txs, &state, &NoNatives).unwrap();
    for workers in [3, 4, 8] {
        stm.workers = NonZeroUsize::new(workers).unwrap();
        let mut plan = Calls::find(&stm, &txs, &NoNatives).unwrap();
        let PrefixRun::Stopped(prefix) = plan.run_prefix(&env, &txs, &state, &NoNatives).unwrap()
        else {
            panic!("missing late balance trial");
        };
        assert_eq!(prefix.outcomes.len(), limit);
        assert_eq!(plan.credits.len(), 2);
        let trial = stm
            .independent_calls(&env, &txs, &state, &NoNatives, prefix, &plan)
            .unwrap();
        assert_eq!(trial.as_ref(), Some(&expected));
    }
}

#[test]
fn mixed_credits_bound_the_slot_count_and_opening_work() {
    for late in [false, true] {
        let (stm, env, txs, state) = mixed_credits(&[], |i| {
            let key = match (late, i) {
                (false, _) => i % 17,
                (true, 0) => 0,
                (true, n) if n < CALLS / 4 => n + 1,
                (true, _) => (i + 1) % 2,
            };
            (key as u8, 1)
        });
        let mut plan = Calls::find(&stm, &txs, &NoNatives).unwrap();
        assert!(matches!(
            plan.run_prefix(&env, &txs, &state, &NoNatives).unwrap(),
            PrefixRun::Unavailable
        ));
        compare_calls(&stm, &env, &txs, &state);
    }
}

fn compare(code: &[u8], groups: usize, gas_limit: u64) -> EngineOutput {
    let (stm, mut env, txs, state) = counters(code, groups);
    env.gas_limit = gas_limit;
    compare_calls(&stm, &env, &txs, &state)
}

fn compare_calls(stm: &BlockStm, env: &Env, txs: &[DecodedTx], state: &FlatState) -> EngineOutput {
    let run = |engine: &dyn Engine| {
        let mut out = engine.execute(env, txs, state, &NoNatives).unwrap();
        // The sequential cache also lists unchanged reads.
        out.changes
            .get_mut(&TARGET)
            .unwrap()
            .storage
            .retain(|key, value| *value != PreState::storage(state, TARGET, *key).unwrap());
        out
    };
    let expected = run(&Sequential);
    let actual = run(stm);
    assert_eq!(actual, expected);
    actual
}

#[test]
fn sequential_prefix_requires_a_common_change_and_can_decline() {
    for (code, shared) in [
        (&hex!("5f546001015f5500")[..], true),
        (&hex!("5f54503354600101335500")[..], false),
    ] {
        let (stm, env, txs, state) = counters(code, 1);
        let attempt = |txs: &[DecodedTx]| {
            Calls::find(&stm, txs, &NoNatives)
                .unwrap()
                .run_prefix(&env, txs, &state, &NoNatives)
                .unwrap()
        };
        assert_eq!(matches!(attempt(&txs), PrefixRun::Complete(_)), shared);
        let mut invalid = txs;
        invalid[3] = invalid[1].clone();
        assert!(!matches!(attempt(&invalid), PrefixRun::Complete(_)));
        let expected = Sequential
            .execute(&env, &invalid, &state, &NoNatives)
            .unwrap();
        assert!(matches!(expected.outcomes[3], Outcome::Rejected(_)));
        assert_eq!(
            stm.execute(&env, &invalid, &state, &NoNatives)
                .unwrap()
                .outcomes,
            expected.outcomes
        );
    }
}

fn check_independent_queues(groups: usize, samples: usize) {
    let (stm, env, txs, state) = counters(&hex!("6004358054600101905500"), groups);
    let mut plan = Calls::find(&stm, &txs, &NoNatives).unwrap();
    assert!(matches!(
        plan.run_prefix(&env, &txs, &state, &NoNatives).unwrap(),
        PrefixRun::Unavailable
    ));
    if samples == 0 {
        // Only queue heads may start. Inspect a separate scheduler because
        // claiming a task consumes its ready bit.
        let mut probe = Block::new(stm.interpreter, &env, &txs, &state, &NoNatives, CALLS).unwrap();
        Calls::find(&stm, &txs, &NoNatives)
            .unwrap()
            .seed(&mut probe, stm.workers.get());
        for i in 0..groups {
            assert_eq!(probe.scheduler.next_task(), Some(Task::Execute(i, 0)));
        }
        assert_eq!(probe.scheduler.next_task(), None);
    }
    let out = stm
        .speculate_observing(
            &env,
            &txs,
            &state,
            &NoNatives,
            |block, distinct| {
                assert!(distinct);
                let workers = plan.seed(block, stm.workers.get());
                assert_eq!(block.executions.load(Relaxed), samples);
                workers
            },
            |block| {
                assert_eq!(block.executions.load(Relaxed), CALLS);
                assert_eq!(block.aborts.load(Relaxed), 0);
                assert_eq!(block.blocked.load(Relaxed), 0);
            },
        )
        .unwrap()
        .expect("independent groups stay parallel");
    assert_eq!(
        out,
        Sequential.execute(&env, &txs, &state, &NoNatives).unwrap()
    );
}

#[test]
fn sampled_jobs_are_validated_without_reexecuting_independent_groups() {
    check_independent_queues(2, 4);
}

#[test]
fn pairs_and_triples_link_without_samples_even_when_repeats_start_late() {
    check_independent_queues(48, 0);
    check_independent_queues(32, 0);
}

#[test]
fn one_long_chain_leaves_workers_for_the_short_queues() {
    let code = hex!("6004358054600101905500");
    let (stm, env, mut txs, state) = counters(&code, 2);
    // Both fixtures sign at index i with the same sender. Keep the even
    // calls on key zero and spread the odd calls across eight other keys.
    let (_, _, spread, _) = counters(&code, 16);
    for (tx, other) in txs.iter_mut().zip(spread).skip(1).step_by(2) {
        *tx = other;
    }
    let mut probe = Block::new(stm.interpreter, &env, &txs, &state, &NoNatives, CALLS).unwrap();
    let plan = Calls::find(&stm, &txs, &NoNatives).unwrap();
    assert_eq!(plan.seed(&mut probe, stm.workers.get()), stm.workers.get());
    assert_eq!(probe.executions.load(Relaxed), 2);
    let out = compare_calls(&stm, &env, &txs, &state);
    let slots = &out.changes[&TARGET].storage;
    assert_eq!(slots[&U256::ZERO], U256::from(48));
    for i in (1..16).step_by(2) {
        assert_eq!(slots[&U256::from(i)], U256::from(6));
    }
}

#[test]
fn short_queues_still_validate_aliases_between_distinct_arguments() {
    // Increment storage[k >> 1]. Neighbouring triples share one counter.
    let out = compare(&hex!("60043560011c8054600101905500"), 32, FULL_GAS);
    let slots = &out.changes[&TARGET].storage;
    assert_eq!(slots.len(), 16);
    assert!(slots.values().all(|value| *value == U256::from(6)));
}

struct Fault {
    state: FlatState,
    key: U256,
    reached: AtomicBool,
}
impl PreState for Fault {
    fn account(&self, address: Address) -> Result<Option<AccountInfo>, StateReadError> {
        self.state.account(address)
    }
    fn storage(&self, address: Address, slot: U256) -> Result<U256, StateReadError> {
        if address == TARGET && slot == self.key {
            self.reached.store(true, Relaxed);
            return Err(StateReadError::new("balance-dependent read"));
        }
        PreState::storage(&self.state, address, slot)
    }
    fn code_by_hash(&self, hash: B256) -> Result<Bytecode, StateReadError> {
        PreState::code_by_hash(&self.state, hash)
    }
}

#[test]
fn short_credit_groups_recheck_errors_after_unexpected_aliases() {
    // All eight arguments share the same hidden balance. In serial order,
    // the third call takes it from 2 to 7, skipping 3. A queue starting
    // with an independent unit credit can instead read storage[128 + 3].
    let code = hex!("60243533540333555f54608081015450602435015f5500");
    let (stm, env, txs, state) = funded_credits(
        &code,
        |i| ((i % 8) as u8, if i == 2 { 5 } else { 1 }),
        U256::ZERO,
    );
    let expected = Sequential.execute(&env, &txs, &state, &NoNatives).unwrap();
    let mut fault = Fault {
        state,
        key: U256::from(131),
        reached: AtomicBool::new(false),
    };
    assert_eq!(
        stm.execute(&env, &txs, &fault, &NoNatives).unwrap(),
        expected
    );
    assert!(fault.reached.load(Relaxed));
    fault.key = U256::from(135);
    assert!(matches!(
        stm.execute(&env, &txs, &fault, &NoNatives),
        Err(EngineError::State(_))
    ));
}

#[test]
fn shared_credit_rechecks_errors_on_the_serial_path() {
    // Read storage[128 + balance]. The last call of the first queue
    // adds 5 instead of 4. The predicted next opening is 23, the real
    // one is 24. A fault at 151 is speculative, one at 152 is real.
    let fragment = hex!("8160800154508060041401");
    let (stm, env, txs, state) = credits(&fragment, |i| if i == 19 { 4 } else { 1 }, U256::ZERO);
    let expected = Sequential.execute(&env, &txs, &state, &NoNatives).unwrap();
    let mut fault = Fault {
        state,
        key: U256::from(151),
        reached: AtomicBool::new(false),
    };
    assert_eq!(
        stm.execute(&env, &txs, &fault, &NoNatives).unwrap(),
        expected
    );
    assert!(fault.reached.load(Relaxed));
    fault.key = U256::from(152);
    assert!(matches!(
        stm.execute(&env, &txs, &fault, &NoNatives),
        Err(EngineError::State(_))
    ));
}

#[test]
fn distinct_arguments_require_a_storage_certificate() {
    // Increment slot k, read k without changing it, increment k mod 16,
    // or write k from the value at k xor 32. The latter two alias across
    // queues despite disjoint writes in the opening pair.
    for (code, independent) in [
        (&hex!("6004358054600101905500")[..], true),
        (&hex!("600435545000")[..], true),
        // k < 2 reads slot k. The suffix increments k XOR 2, so the
        // first two suffix writes must supersede both cached reads.
        (
            &hex!("6004358060021160155760021880546001019055005b545000")[..],
            true,
        ),
        (&hex!("600435600f168054600101905500")[..], false),
        (&hex!("6004358060201854600101905500")[..], false),
    ] {
        let (stm, env, txs, state) = counters(code, CALLS);
        let mut plan = Calls::find(&stm, &txs, &NoNatives).unwrap();
        let PrefixRun::Stopped(prefix) = plan.run_prefix(&env, &txs, &state, &NoNatives).unwrap()
        else {
            panic!("expected a private trial");
        };
        assert_eq!(prefix.outcomes.len(), 2);
        let trial = stm
            .independent_calls(&env, &txs, &state, &NoNatives, prefix, &plan)
            .unwrap();
        assert_eq!(trial.is_some(), independent);
        compare_calls(&stm, &env, &txs, &state);
    }
}

#[test]
fn distinct_arguments_can_still_share_a_counter_or_run_out_of_gas() {
    let shared = compare(&hex!("5f546001015f5500"), CALLS, FULL_GAS);
    assert_eq!(
        shared.changes[&TARGET].storage[&U256::ZERO],
        U256::from(CALLS)
    );
    let limited = compare(&hex!("6004358054600101905500"), CALLS, 2_500_000);
    let accepted = limited.changes[&TARGET].storage.len();
    assert!((4..CALLS).contains(&accepted));
    assert!(limited.outcomes[accepted..]
        .iter()
        .all(|o| matches!(o, Outcome::Rejected(Refusal::GasLimitReached))));
}

#[test]
fn identical_calls_can_increment_shared_or_sender_specific_counters() {
    let shared = compare(&hex!("5f546001015f5500"), 1, FULL_GAS);
    assert_eq!(
        shared.changes[&TARGET].storage[&U256::ZERO],
        U256::from(CALLS)
    );

    // All callers read slot zero, but only change storage[msg.sender].
    let private = compare(&hex!("5f54503354600101335500"), 1, FULL_GAS);
    let slots = &private.changes[&TARGET].storage;
    assert_eq!(slots.len(), CALLS);
    assert!(slots.values().all(|value| *value == U256::from(1)));
}

#[test]
fn identical_calls_detect_late_conflicts_between_chunks() {
    // Increment storage[storage[msg.sender]]. The first calls are independent.
    // A prefix write must be visible to all workers. A similar write
    // from a different queue must invalidate the whole trial.
    for (writer, redirect) in [(0, false), (0, true), (8, false), (8, true)] {
        let (stm, env, txs, mut state) = counters(&hex!("33548054600101905500"), 1);
        let caller = |i: usize| U256::from_be_slice(&txs[i].sender);
        let writes: Vec<_> = (0..CALLS)
            .map(|i| {
                let counter = match (i == writer, redirect) {
                    (true, true) => caller(CALLS - 1),
                    (true, false) => U256::from(CALLS),
                    _ => U256::from(i + 1),
                };
                flat::Write {
                    key: axion_state_layout::storage_key(
                        &TARGET.into_array(),
                        &caller(i).to_be_bytes(),
                    )
                    .to_vec(),
                    value: Some(counter.to_be_bytes::<32>().to_vec()),
                }
            })
            .collect();
        state.apply(2, &writes).unwrap();
        let out = compare_calls(&stm, &env, &txs, &state);
        let slots = &out.changes[&TARGET].storage;
        if redirect {
            assert_eq!(slots[&U256::from(CALLS + 1)], U256::from(1));
        } else {
            assert_eq!(slots[&U256::from(CALLS)], U256::from(2));
        }
    }
}

#[test]
fn identical_calls_recheck_a_repeated_sender_within_the_last_chunk() {
    let (stm, env, mut txs, state) = counters(&hex!("3354600101335500"), 1);
    txs[CALLS - 1] = txs[CALLS - 2].clone();
    let out = compare_calls(&stm, &env, &txs, &state);
    assert!(matches!(
        out.outcomes[CALLS - 1],
        Outcome::Rejected(Refusal::Invalid(InvalidTransaction::NonceTooLow { .. }))
    ));
    assert_eq!(out.changes[&TARGET].storage.len(), CALLS - 1);
}

#[test]
fn identical_calls_drop_private_writes_when_the_suffix_runs_out_of_gas() {
    let out = compare(&hex!("3354600101335500"), 1, 2_500_000);
    let accepted = out.changes[&TARGET].storage.len();
    assert!((4..CALLS).contains(&accepted));
    assert!(out.outcomes[accepted..]
        .iter()
        .all(|o| matches!(o, Outcome::Rejected(Refusal::GasLimitReached))));
}

#[test]
fn alternating_calls_must_validate_reads_across_calldata_groups() {
    // For alternating arguments k = 0, 1, first increment storage[k].
    let independent = compare(&hex!("6004358054600101905500"), 2, FULL_GAS);
    let slots = &independent.changes[&TARGET].storage;
    assert_eq!(slots.len(), 2);
    assert!(slots.values().all(|value| *value == U256::from(CALLS / 2)));

    // Both samples in each group change a slot, but each update also
    // depends on the other group's last write. The second sampled read
    // in the first group is stale before the remaining workers start.
    let linked = compare(&hex!("6004358054816001185401600101905500"), 2, FULL_GAS);
    let slots = &linked.changes[&TARGET].storage;
    let mut counters = [0u128; 2];
    for i in 0..CALLS {
        counters[i % 2] += counters[1 - i % 2] + 1;
    }
    assert_eq!(slots[&U256::ZERO], U256::from(counters[0]));
    assert_eq!(slots[&U256::from(1)], U256::from(counters[1]));
}

#[test]
fn repeated_calls_discard_writes_past_the_block_gas_limit() {
    let out = compare(&hex!("6004358054600101905500"), 2, 800_000);
    let accepted = out
        .outcomes
        .partition_point(|o| matches!(o, Outcome::Executed(_)));
    assert!((4..CALLS).contains(&accepted));
    assert!(out.outcomes[accepted..]
        .iter()
        .all(|o| matches!(o, Outcome::Rejected(Refusal::GasLimitReached))));
    let slots = &out.changes[&TARGET].storage;
    assert_eq!(
        slots[&U256::ZERO] + slots[&U256::from(1)],
        U256::from(accepted)
    );
}

#[test]
fn private_calls_reuse_the_prefix_and_propagate_suffix_read_errors() {
    struct Observed {
        state: FlatState,
        opening: [U256; 2],
        reads: AtomicUsize,
        late: U256,
        fail: AtomicBool,
    }
    impl PreState for Observed {
        fn account(&self, address: Address) -> Result<Option<AccountInfo>, StateReadError> {
            self.state.account(address)
        }
        fn storage(&self, address: Address, slot: U256) -> Result<U256, StateReadError> {
            if address == TARGET {
                if self.opening.contains(&slot) {
                    self.reads.fetch_add(1, Relaxed);
                }
                if slot == self.late && self.fail.swap(false, Relaxed) {
                    return Err(StateReadError::new("late read failure"));
                }
            }
            PreState::storage(&self.state, address, slot)
        }
        fn code_by_hash(&self, hash: B256) -> Result<Bytecode, StateReadError> {
            PreState::code_by_hash(&self.state, hash)
        }
    }

    // Increment storage[msg.sender]. Also store the original block gas
    // limit at a second sender-specific slot to check suffix context.
    let (stm, env, txs, state) = counters(&hex!("3354600101335545336001015500"), 1);
    let key = |i: usize| U256::from_be_slice(&txs[i].sender);
    let expected = Sequential.execute(&env, &txs, &state, &NoNatives).unwrap();
    let observed = Observed {
        state,
        opening: [key(0), key(1)],
        reads: AtomicUsize::new(0),
        late: key(CALLS - 1),
        fail: AtomicBool::new(false),
    };
    let actual = stm.execute(&env, &txs, &observed, &NoNatives).unwrap();
    assert_eq!(observed.reads.load(Relaxed), 2);
    assert_eq!(actual, expected);
    observed.fail.store(true, Relaxed);
    assert!(matches!(
        stm.execute(&env, &txs, &observed, &NoNatives),
        Err(EngineError::State(_))
    ));
}

#[test]
fn shared_credit_discards_lane_writes_on_a_late_outside_account_read() {
    // After debiting the caller, log BALANCE(caller XOR (amount == 4)).
    // Only the last call can read a third account. Both slot writes and
    // every predicted closing balance are still correct in either run.
    let log_balance = hex!("338160041418315f5260205fa0");
    for outside in [false, true] {
        let (stm, env, txs, state) = credits(
            &log_balance,
            |i| if outside && i == CALLS - 1 { 4 } else { 1 },
            U256::from(71),
        );
        check_credit_trial(&stm, &env, &txs, &state, !outside);
        assert_eq!(
            PreState::storage(&state, TARGET, U256::ZERO).unwrap(),
            U256::from(71)
        );
    }
}

#[test]
fn private_account_reads_follow_the_current_caller() {
    // Log the fifth caller's balance on the one call with amount four.
    // The first two calls after the prefix share a VM. Reading the
    // previous caller must veto the lane even though its writes pass.
    let (_, _, senders, _) = credits(&[], |_| 1, U256::ZERO);
    let mut fragment = hex!("806004141560315773").to_vec();
    fragment.extend_from_slice(&senders[4].sender);
    fragment.extend_from_slice(&hex!("315f5260205fa05b"));
    for i in [4, 5] {
        let (stm, env, txs, state) =
            credits(&fragment, |n| if n == i { 4 } else { 1 }, U256::from(71));
        assert_eq!(txs[4].sender, senders[4].sender);
        check_credit_trial(&stm, &env, &txs, &state, i == 4);
    }
}
