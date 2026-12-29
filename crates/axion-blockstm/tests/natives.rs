//! Native contracts run inside each engine, so Block-STM tracks their state
//! like any contract's and returns what the sequential engine returns.

use std::num::NonZeroUsize;
use std::{error::Error, io, sync::Arc};

use alloy_consensus::{SignableTransaction, TxEip1559, TxEnvelope};
use alloy_eips::eip2718::Encodable2718;
use alloy_primitives::{keccak256, Address, Bytes, Log, LogData, Signature, TxKind, U256};
use axion_blockstm::{BlockStm, Interpreter};
use axion_engine::{
    BlockFees, Engine, EngineError, Env, HookError, NativeCall, NativeOutcome, NativeState,
    Natives, NoNatives, Sequential, MAX_INPUT,
};
use axion_executor::{
    execute_block_over, BlockError, BlockOutput, ChainSpec, FlatState, Row, Rows, StateReadError,
};
use axion_state_layout::{balance_key, flat, storage_key};
use axion_types::{BlockContext, OrderedBlock};
use k256::ecdsa::SigningKey;

const CHAIN_ID: u64 = 713_715;
const COUNTER: Address = Address::new([
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x0f, 0x00,
]);
const REQUIRED: u64 = 100;

/// Adds one to slot 0 and logs it; `0xff` reverts; a static call reads.
/// Each block starts by adding 100 to slot 0 and ends by copying it to slot 1.
struct Counter;

impl Natives for Counter {
    fn addresses(&self) -> &[Address] {
        &[COUNTER]
    }

    fn required_gas(&self, _: Address, _: &[u8]) -> u64 {
        REQUIRED
    }

    fn run(&self, call: &NativeCall<'_>, state: &mut dyn NativeState) -> NativeOutcome {
        let count = state.storage(COUNTER, U256::ZERO);
        if call.input == [0xff] {
            return NativeOutcome::Revert(Bytes::from_static(b"no"));
        }
        if !call.read_only {
            state.set_storage(COUNTER, U256::ZERO, count + U256::from(1));
            state.log(Log {
                address: COUNTER,
                data: LogData::new_unchecked(vec![], Bytes::from(count.to_be_bytes_vec())),
            });
        }
        NativeOutcome::Return(Bytes::from(count.to_be_bytes_vec()))
    }

    fn begin_block(&self, _: &Env, state: &mut dyn NativeState) -> Result<(), HookError> {
        let count = state.storage(COUNTER, U256::ZERO);
        state.set_storage(COUNTER, U256::ZERO, count + U256::from(100));
        Ok(())
    }

    fn end_block(
        &self,
        _: &Env,
        state: &mut dyn NativeState,
        _: BlockFees,
    ) -> Result<(), HookError> {
        let count = state.storage(COUNTER, U256::ZERO);
        state.set_storage(COUNTER, U256::from(1), count);
        Ok(())
    }
}

fn sign(key: &SigningKey, tx: TxEip1559) -> Vec<u8> {
    let (sig, recid) = key
        .sign_prehash_recoverable(tx.signature_hash().as_slice())
        .expect("signature");
    let signature = Signature::new(
        U256::from_be_slice(&sig.to_bytes()[..32]),
        U256::from_be_slice(&sig.to_bytes()[32..]),
        recid.is_y_odd(),
    );
    let mut raw = Vec::new();
    TxEnvelope::Eip1559(tx.into_signed(signature)).encode_2718(&mut raw);
    raw
}

fn address(key: &SigningKey) -> [u8; 20] {
    let point = key.verifying_key().to_encoded_point(false);
    keccak256(&point.as_bytes()[1..])[12..]
        .try_into()
        .expect("address")
}

/// Six senders call the counter three times each; one call reverts and one
/// runs out of gas at the store.
fn case() -> (FlatState, OrderedBlock) {
    let mut state = FlatState::new();
    let mut txs = Vec::new();
    for i in 1..=6u8 {
        let key = SigningKey::from_slice(&[i; 32]).expect("key");
        let funded = flat::Write {
            key: balance_key(&address(&key)).to_vec(),
            value: Some(U256::from(10u64.pow(18)).to_be_bytes::<32>().to_vec()),
        };
        state.apply(0, &[funded]).expect("pre-state");
        for nonce in 0..3 {
            let (input, gas_limit) = match (i, nonce) {
                (2, 1) => (vec![0xff], 100_000),
                (4, 2) => (vec![], 21_000 + REQUIRED + 2_100),
                _ => (vec![], 100_000),
            };
            txs.push(sign(
                &key,
                TxEip1559 {
                    chain_id: CHAIN_ID,
                    nonce,
                    max_priority_fee_per_gas: 0,
                    max_fee_per_gas: 7,
                    gas_limit,
                    to: TxKind::Call(COUNTER),
                    value: U256::ZERO,
                    access_list: Default::default(),
                    input: Bytes::from(input),
                },
            ));
        }
    }
    let block = OrderedBlock {
        context: BlockContext {
            number: 5,
            timestamp: 1_700_000_000,
            time_nanos: 1_700_000_000_000_000_000,
            gas_limit: 30_000_000,
            chain_id: CHAIN_ID,
            coinbase: [9; 20],
            base_fee: U256::from(7).to_be_bytes::<32>(),
            prevrandao: [1; 32],
            parent_hash: [2; 32],
            epoch: None,
            closing_epoch: None,
        },
        txs,
    };
    (state, block)
}

fn run(engine: &dyn Engine) -> (BlockOutput, FlatState) {
    let (mut state, block) = case();
    let chain = ChainSpec {
        chain_id: CHAIN_ID,
        forks: axion_executor::ForkSchedule::AMSTERDAM_AT_GENESIS,
        h_batch: Some(0),
    };
    let output =
        execute_block_over(engine, &Counter, &mut state, &|_| None, &block, &chain).expect("block");
    (output, state)
}

struct Unreadable;

impl Rows for Unreadable {
    fn get(&self, _: &[u8]) -> Result<Option<Row>, StateReadError> {
        Err(StateReadError::new(io::Error::other("reading test state")))
    }

    fn prefixed(&self, _: &[u8]) -> Result<Vec<(Vec<u8>, Row)>, StateReadError> {
        Ok(Vec::new())
    }
}

#[test]
fn a_failed_state_read_cannot_apply_a_block() {
    let (_, block) = case();
    let chain = ChainSpec {
        chain_id: CHAIN_ID,
        forks: axion_executor::ForkSchedule::AMSTERDAM_AT_GENESIS,
        h_batch: Some(0),
    };
    let stm = BlockStm {
        workers: NonZeroUsize::new(4).unwrap(),
        min_txs: 0,
        min_gas: 0,
        interpreter: Interpreter::Revm,
    };
    let evm2_stm = BlockStm {
        interpreter: Interpreter::Evm2,
        ..stm
    };
    let mut state = FlatState::over(Arc::new(Unreadable), Default::default()).unwrap();
    let checksum = state.checksum();
    for (engine, natives) in [
        (&Sequential as &dyn Engine, &NoNatives as &dyn Natives),
        (&stm, &NoNatives),
        (&evm2_stm, &NoNatives),
        (&axion_engine::Evm2Sequential, &NoNatives),
        (&Sequential, &Counter),
        (&axion_engine::Evm2Sequential, &Counter),
    ] {
        let error = execute_block_over(engine, natives, &mut state, &|_| None, &block, &chain)
            .expect_err("block must fail");
        let BlockError::Engine(EngineError::State(error)) = error else {
            panic!("unexpected error: {error:?}");
        };
        assert!(error
            .source()
            .is_some_and(|source| source.is::<io::Error>()));
        assert_eq!(state.checksum(), checksum);
        assert_eq!(state.changes().count(), 0);
    }
}

#[test]
fn native_contracts_run_alike_on_both_engines() {
    let (sequential, sequential_state) = run(&Sequential);
    let failed: Vec<_> = sequential
        .receipts
        .iter()
        .enumerate()
        .filter(|(_, receipt)| !receipt.status)
        .map(|(index, _)| index)
        .collect();
    assert_eq!(failed, [4, 11]);
    assert!(sequential.receipts[4].gas_used < 100_000);
    assert_eq!(sequential.receipts[11].gas_used, 21_000 + REQUIRED + 2_100);
    let slot = |slot: u8| {
        let key = storage_key(&COUNTER.0 .0, &U256::from(slot).to_be_bytes());
        let row = sequential_state
            .row(&flat::physical_key("evm", &key).1)
            .unwrap();
        row.map(|row| U256::from_be_slice(&row.1[row.1.len() - 32..]))
    };
    assert_eq!(slot(0), Some(U256::from(116)));
    assert_eq!(slot(1), Some(U256::from(116)));
    assert_eq!(sequential.receipts[17].logs.len(), 1);

    let (evm2, evm2_state) = run(&axion_engine::Evm2Sequential);
    assert_eq!(evm2, sequential);
    assert_eq!(evm2_state.entries(), sequential_state.entries());

    for interpreter in [Interpreter::Revm, Interpreter::Evm2] {
        let engine = BlockStm {
            workers: NonZeroUsize::new(4).expect("workers"),
            min_txs: 0,
            min_gas: 0,
            interpreter,
        };
        #[cfg(feature = "exact-repair")]
        {
            let (output, state) = run(&axion_blockstm::ExactRepair::new(engine));
            assert_eq!(output, sequential, "exact-repair {interpreter:?}");
            assert_eq!(state.entries(), sequential_state.entries());
        }
        for _ in 0..20 {
            let (parallel, parallel_state) = run(&engine);
            assert_eq!(parallel, sequential, "{interpreter:?}");
            assert_eq!(
                parallel_state.entries(),
                sequential_state.entries(),
                "{interpreter:?}"
            );
        }
    }
}

/// Begins each block with slot 0 at 5. Input `[1]` clears it and `[2]` sets
/// it to 6, each undone before returning; a block hook runs without
/// addresses when `hooks_only`.
struct Undo {
    hooks_only: bool,
}

impl Natives for Undo {
    fn addresses(&self) -> &[Address] {
        if self.hooks_only {
            &[]
        } else {
            &[COUNTER]
        }
    }

    fn required_gas(&self, _: Address, _: &[u8]) -> u64 {
        REQUIRED
    }

    fn run(&self, call: &NativeCall<'_>, state: &mut dyn NativeState) -> NativeOutcome {
        let snapshot = state.snapshot();
        let value = if call.input == [1] { 0 } else { 6 };
        state.set_storage(COUNTER, U256::ZERO, U256::from(value));
        state.revert_to(snapshot);
        NativeOutcome::Return(Bytes::new())
    }

    fn begin_block(&self, _: &Env, state: &mut dyn NativeState) -> Result<(), HookError> {
        state.set_storage(COUNTER, U256::ZERO, U256::from(5));
        Ok(())
    }
}

fn run_undo(engine: &dyn Engine, natives: &Undo) -> (BlockOutput, FlatState) {
    let (mut state, mut block) = case();
    block.txs = (0..2u8)
        .map(|i| {
            let key = SigningKey::from_slice(&[i + 1; 32]).expect("key");
            sign(
                &key,
                TxEip1559 {
                    chain_id: CHAIN_ID,
                    nonce: 0,
                    max_priority_fee_per_gas: 0,
                    max_fee_per_gas: 7,
                    gas_limit: 100_000,
                    to: TxKind::Call(COUNTER),
                    value: U256::ZERO,
                    access_list: Default::default(),
                    input: Bytes::from(vec![i + 1]),
                },
            )
        })
        .collect();
    let chain = ChainSpec {
        chain_id: CHAIN_ID,
        forks: axion_executor::ForkSchedule::AMSTERDAM_AT_GENESIS,
        h_batch: Some(0),
    };
    let output =
        execute_block_over(engine, natives, &mut state, &|_| None, &block, &chain).expect("block");
    (output, state)
}

#[test]
fn a_native_takes_no_more_input_than_the_limit() {
    let key = SigningKey::from_slice(&[1; 32]).expect("key");
    let (state, mut block) = case();
    let call = |nonce, len| TxEip1559 {
        chain_id: CHAIN_ID,
        nonce,
        max_priority_fee_per_gas: 0,
        max_fee_per_gas: 7,
        gas_limit: 1_000_000,
        to: TxKind::Call(COUNTER),
        value: U256::ZERO,
        access_list: Default::default(),
        input: Bytes::from(vec![0; len]),
    };
    block.txs = vec![
        sign(&key, call(0, MAX_INPUT)),
        sign(&key, call(1, MAX_INPUT + 1)),
        sign(&key, call(2, 32 << 10)),
    ];
    let chain = ChainSpec {
        chain_id: CHAIN_ID,
        forks: axion_executor::ForkSchedule::AMSTERDAM_AT_GENESIS,
        h_batch: Some(0),
    };
    for engine in [&Sequential as &dyn Engine, &axion_engine::Evm2Sequential] {
        let mut state = state.clone();
        let output = execute_block_over(engine, &Counter, &mut state, &|_| None, &block, &chain)
            .expect("block");
        let ran: Vec<_> = output.receipts.iter().map(|r| r.status).collect();
        assert_eq!(ran, [true, false, false]);
        assert_eq!(output.receipts[1].gas_used, 1_000_000);
    }
    // What an existing native has always refused.
    assert_eq!(MAX_INPUT, 20 << 10);
}

#[test]
fn undone_native_writes_keep_no_refund() {
    let engine = BlockStm {
        workers: NonZeroUsize::new(4).expect("workers"),
        min_txs: 0,
        min_gas: 0,
        interpreter: Interpreter::Revm,
    };
    let evm2_engine = BlockStm {
        interpreter: Interpreter::Evm2,
        ..engine
    };
    let undo = Undo { hooks_only: false };
    let (sequential, _) = run_undo(&Sequential, &undo);
    assert!(sequential.receipts.iter().all(|receipt| receipt.status));
    let gas: Vec<_> = sequential.receipts.iter().map(|r| r.gas_used).collect();
    assert_eq!(gas[0], gas[1], "{gas:?}");
    #[cfg(feature = "exact-repair")]
    assert_eq!(
        run_undo(&axion_blockstm::ExactRepair::new(engine), &undo).0,
        sequential
    );
    assert_eq!(run_undo(&engine, &undo).0, sequential);
    assert_eq!(run_undo(&evm2_engine, &undo).0, sequential);
    assert_eq!(run_undo(&axion_engine::Evm2Sequential, &undo).0, sequential);
}

#[test]
fn block_hooks_run_without_native_addresses() {
    let (_, state) = run_undo(&Sequential, &Undo { hooks_only: true });
    let key = storage_key(&COUNTER.0 .0, &U256::ZERO.to_be_bytes::<32>());
    let row = state
        .row(&flat::physical_key("evm", &key).1)
        .unwrap()
        .expect("slot 0");
    assert_eq!(
        U256::from_be_slice(&row.1[row.1.len() - 32..]),
        U256::from(5)
    );
}

#[test]
fn repeated_native_payouts_preserve_the_cold_escrows_starting_balance() {
    const ESCROW: Address = Address::repeat_byte(0xe5);
    struct Pay;
    impl Natives for Pay {
        fn addresses(&self) -> &[Address] {
            &[COUNTER]
        }
        fn required_gas(&self, _: Address, _: &[u8]) -> u64 {
            REQUIRED
        }
        fn run(&self, call: &NativeCall<'_>, state: &mut dyn NativeState) -> NativeOutcome {
            // The caller is warm. Each distribution withdrawal reads and
            // debits the same cold escrow, even when batched in one call.
            for amount in [U256::from(3), U256::from(5)] {
                assert!(state.balance(ESCROW) >= amount);
                assert!(state.sub_balance(ESCROW, amount));
                state.add_balance(call.caller, amount);
            }
            if call.input == [0xff] {
                return NativeOutcome::Revert(Bytes::new());
            }
            NativeOutcome::Return(Bytes::new())
        }
    }

    let (mut initial, mut block) = case();
    // Sender 2 makes three calls, reverting the middle one.
    block.txs = block.txs[3..6].to_vec();
    initial
        .apply(
            0,
            &[flat::Write {
                key: balance_key(ESCROW.as_ref()).to_vec(),
                value: Some(U256::from(20).to_be_bytes::<32>().to_vec()),
            }],
        )
        .unwrap();
    let sender = address(&SigningKey::from_slice(&[2; 32]).unwrap());
    let chain = ChainSpec {
        chain_id: CHAIN_ID,
        forks: axion_executor::ForkSchedule::AMSTERDAM_AT_GENESIS,
        h_batch: Some(0),
    };
    let run = |engine: &dyn Engine| {
        let mut state = initial.clone();
        let out = execute_block_over(engine, &Pay, &mut state, &|_| None, &block, &chain).unwrap();
        assert_eq!(
            out.receipts.iter().map(|r| r.status).collect::<Vec<_>>(),
            [true, false, true]
        );
        assert_eq!(state.balance(ESCROW.as_ref()).unwrap(), U256::from(4));
        assert_eq!(
            state.balance(&sender).unwrap(),
            initial.balance(&sender).unwrap() + U256::from(16) - U256::from(7 * out.gas_used)
        );
        out
    };
    let expected = run(&Sequential);
    assert_eq!(run(&axion_engine::Evm2Sequential), expected);
    for interpreter in [Interpreter::Revm, Interpreter::Evm2] {
        assert_eq!(
            run(&BlockStm {
                workers: NonZeroUsize::new(2).unwrap(),
                min_txs: 2,
                min_gas: 0,
                interpreter
            }),
            expected
        );
    }
}

#[test]
fn native_balance_overflow_halts_all_engines() {
    struct CreditOverflow;
    impl Natives for CreditOverflow {
        fn addresses(&self) -> &[Address] {
            &[COUNTER]
        }
        fn required_gas(&self, _: Address, _: &[u8]) -> u64 {
            REQUIRED
        }
        fn run(&self, _: &NativeCall<'_>, state: &mut dyn NativeState) -> NativeOutcome {
            state.add_balance(COUNTER, U256::from(1));
            NativeOutcome::Return(Bytes::new())
        }
    }

    let (mut state, mut block) = case();
    state
        .apply(
            0,
            &[flat::Write {
                key: balance_key(&COUNTER.0 .0).to_vec(),
                value: Some(U256::MAX.to_be_bytes::<32>().to_vec()),
            }],
        )
        .expect("max balance");
    block.txs = (0..2u8)
        .map(|i| {
            let key = SigningKey::from_slice(&[i + 1; 32]).expect("key");
            sign(
                &key,
                TxEip1559 {
                    chain_id: CHAIN_ID,
                    nonce: 0,
                    max_priority_fee_per_gas: 0,
                    max_fee_per_gas: 7,
                    gas_limit: 100_000,
                    to: TxKind::Call(COUNTER),
                    value: U256::ZERO,
                    access_list: Default::default(),
                    input: Bytes::new(),
                },
            )
        })
        .collect();
    let chain = ChainSpec {
        chain_id: CHAIN_ID,
        forks: axion_executor::ForkSchedule::AMSTERDAM_AT_GENESIS,
        h_batch: Some(0),
    };
    let blockstm = BlockStm {
        workers: NonZeroUsize::new(2).expect("workers"),
        min_txs: 2,
        min_gas: 0,
        interpreter: Interpreter::Revm,
    };
    let evm2_blockstm = BlockStm {
        interpreter: Interpreter::Evm2,
        ..blockstm
    };
    for (name, engine) in [
        ("sequential", &Sequential as &dyn Engine),
        ("block-stm", &blockstm as &dyn Engine),
        ("evm2", &axion_engine::Evm2Sequential as &dyn Engine),
        ("evm2-block-stm", &evm2_blockstm as &dyn Engine),
    ] {
        let mut s = state.clone();
        let err = execute_block_over(engine, &CreditOverflow, &mut s, &|_| None, &block, &chain)
            .expect_err(&format!("{name} must halt on native balance overflow"));
        assert!(
            matches!(
                err,
                axion_executor::BlockError::Engine(axion_engine::EngineError::BalanceOverflow)
            ),
            "{name}: expected BalanceOverflow, got {err:?}"
        );
    }
}
