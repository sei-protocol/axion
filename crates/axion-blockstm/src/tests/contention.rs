use super::*;
use crate::contention::Calls;
use alloy_primitives::hex;

const TARGET: Address = Address::repeat_byte(0xa5);
const CALLS: usize = 96;
const FULL_GAS: u64 = 30_000_000;

fn counters(code: &[u8], groups: usize) -> (BlockStm, Env, Vec<DecodedTx>, FlatState) {
    let (env, txs, mut state) = transfer_fixture(CALLS, &[0], |i, tx| {
        let mut input = [0; 36];
        input[..4].copy_from_slice(&[1, 2, 3, 4]);
        if groups > 1 {
            // Two methods access the same objects.
            input[0] += ((i / groups) % 2) as u8;
        }
        input[35] = (i % groups) as u8;
        tx.input = Bytes::copy_from_slice(&input);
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
            .independent_calls(&env, &txs, &state, &NoNatives, prefix)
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
