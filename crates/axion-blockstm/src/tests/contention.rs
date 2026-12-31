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
    let run = |engine: &dyn Engine| {
        let mut out = engine.execute(&env, &txs, &state, &NoNatives).unwrap();
        // Storage starts empty. The sequential cache also lists unchanged reads.
        out.changes
            .get_mut(&TARGET)
            .unwrap()
            .storage
            .retain(|_, value| !value.is_zero());
        out
    };
    let expected = run(&Sequential);
    let actual = run(&stm);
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
                .try_sequential(&env, txs, &state, &NoNatives)
                .unwrap()
        };
        assert_eq!(attempt(&txs).is_some(), shared);
        let mut invalid = txs;
        invalid[3] = invalid[1].clone();
        assert!(attempt(&invalid).is_none());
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

#[test]
fn sampled_jobs_are_validated_without_reexecuting_independent_groups() {
    let (stm, env, txs, state) = counters(&hex!("6004358054600101905500"), 2);
    let plan = Calls::find(&stm, &txs, &NoNatives).unwrap();
    let out = stm
        .speculate_observing(
            &env,
            &txs,
            &state,
            &NoNatives,
            |block, distinct| {
                assert!(distinct);
                let workers = plan.seed(block, stm.workers.get());
                assert_eq!(block.executions.load(Relaxed), 4);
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
