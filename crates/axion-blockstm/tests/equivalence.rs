//! Block-STM must return exactly what the sequential engine returns.

use std::num::NonZeroUsize;
use std::sync::Arc;

use alloy_consensus::{SignableTransaction, TxEip1559, TxEip7702, TxEnvelope};
use alloy_eips::eip2718::Encodable2718;
use alloy_eips::eip7702::Authorization;
use alloy_primitives::{hex, keccak256, Address, Bytes, Signature, TxKind, B256, U256};
use axion_blockstm::{BlockStm, Interpreter};
use axion_engine::{
    AccountChange, Engine, EngineError, EngineOutput, Env, Evm2Sequential, InvalidTransaction,
    NoNatives, Outcome, PreState, Refusal, Sequential,
};
use axion_executor::{
    decode_block, execute_block, execute_block_over, execute_block_with, AccountInfo, ChainSpec,
    FlatState, ForkSchedule,
};
use axion_state_layout::{balance_key, code_hash_key, code_key, flat, nonce_key};
use axion_types::{BlockContext, OrderedBlock};
use k256::ecdsa::SigningKey;
use revm::context::result::{ExecutionResult, HaltReason, OutOfGasError, SuccessReason};

const CHAIN_ID: u64 = 713_715;
/// slot0 += 1
const COUNTER: &[u8] = &[0x60, 0x00, 0x54, 0x60, 0x01, 0x01, 0x60, 0x00, 0x55, 0x00];
/// slot[calldata[32..64]] = calldata[0..32], then LOG0
const KEYED: &[u8] = &[
    0x60, 0x00, 0x35, 0x60, 0x20, 0x35, 0x55, 0x60, 0x20, 0x60, 0x00, 0xa0, 0x00,
];
/// slot0 = BALANCE(COINBASE)
const COINBASE_READER: &[u8] = &[0x41, 0x31, 0x60, 0x00, 0x55, 0x00];
/// slot0 += 1, then REVERT
const REVERTER: &[u8] = &[
    0x60, 0x00, 0x54, 0x60, 0x01, 0x01, 0x60, 0x00, 0x55, 0x60, 0x00, 0x60, 0x00, 0xfd,
];
/// SELFDESTRUCT(COINBASE)
const DESTRUCTOR: &[u8] = &[0x41, 0xff];
/// Sends CALLVALUE on to calldata[12..32] and stores the balance of it.
const FORWARDER: &[u8] = &[
    0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x34, 0x60, 0x00, 0x35, 0x5a, 0xf1, 0x50, 0x60,
    0x00, 0x35, 0x31, 0x60, 0x00, 0x55, 0x00,
];

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

fn address(key: &SigningKey) -> [u8; 20] {
    let point = key.verifying_key().to_encoded_point(false);
    keccak256(&point.as_bytes()[1..])[12..]
        .try_into()
        .expect("address")
}

fn ecdsa(key: &SigningKey, hash: B256) -> Signature {
    let (sig, recid) = key
        .sign_prehash_recoverable(hash.as_slice())
        .expect("signature");
    Signature::new(
        U256::from_be_slice(&sig.to_bytes()[..32]),
        U256::from_be_slice(&sig.to_bytes()[32..]),
        recid.is_y_odd(),
    )
}

fn sign(key: &SigningKey, tx: TxEip1559) -> Vec<u8> {
    let signature = ecdsa(key, tx.signature_hash());
    let mut raw = Vec::new();
    TxEnvelope::Eip1559(tx.into_signed(signature)).encode_2718(&mut raw);
    raw
}

/// Init code that stores 1 in slot 0 and returns `runtime`.
fn init_code(runtime: &[u8]) -> Vec<u8> {
    let mut code = vec![
        0x60,
        0x01,
        0x60,
        0x00,
        0x55,
        0x60,
        runtime.len() as u8,
        0x60,
        0x11,
        0x60,
        0x00,
        0x39,
        0x60,
        runtime.len() as u8,
        0x60,
        0x00,
        0xf3,
    ];
    code.extend_from_slice(runtime);
    code
}

fn account_writes(addr: [u8; 20], balance: U256, code: &[u8]) -> Vec<flat::Write> {
    let mut writes = vec![
        flat::Write {
            key: balance_key(&addr).to_vec(),
            value: Some(balance.to_be_bytes::<32>().to_vec()),
        },
        flat::Write {
            key: nonce_key(&addr).to_vec(),
            value: (!code.is_empty()).then(|| 1u64.to_be_bytes().to_vec()),
        },
    ];
    if !code.is_empty() {
        writes.push(flat::Write {
            key: code_key(&addr).to_vec(),
            value: Some(code.to_vec()),
        });
        writes.push(flat::Write {
            key: code_hash_key(&addr).to_vec(),
            value: Some(keccak256(code).to_vec()),
        });
    }
    writes
}

struct Case {
    state: FlatState,
    block: OrderedBlock,
}

fn case(seed: u64) -> Case {
    let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    let keys = (1..=6u8)
        .map(|i| SigningKey::from_slice(&[i; 32]).expect("key"))
        .collect::<Vec<_>>();
    let senders = keys.iter().map(address).collect::<Vec<_>>();
    let contracts = [
        COUNTER,
        KEYED,
        COINBASE_READER,
        REVERTER,
        DESTRUCTOR,
        FORWARDER,
    ];
    let contract_addresses = (0..contracts.len())
        .map(|i| [0xc0 + i as u8; 20])
        .collect::<Vec<_>>();
    let coinbase = match rng.below(3) {
        0 => senders[0],
        1 => contract_addresses[1],
        _ => [0xd2; 20],
    };
    let mut writes = Vec::new();
    for sender in &senders {
        writes.extend(account_writes(
            *sender,
            U256::from(rng.below(3) + 1) * U256::from(10u64).pow(U256::from(16)),
            &[],
        ));
    }
    for (addr, code) in contract_addresses.iter().zip(contracts) {
        writes.extend(account_writes(*addr, U256::from(1000), code));
    }
    let mut state = FlatState::new();
    state.apply(0, &writes).expect("pre-state");

    let mut nonces = vec![0u64; keys.len()];
    let len = 2 + rng.below(40) as usize;
    let gas_limit = if rng.below(3) == 0 {
        200_000 + rng.below(400_000)
    } else {
        30_000_000
    };
    let mut txs = Vec::with_capacity(len);
    for _ in 0..len {
        let from = rng.below(keys.len() as u64) as usize;
        let nonce = match rng.below(20) {
            0 => nonces[from] + 1,
            1 => nonces[from].saturating_sub(1),
            _ => nonces[from],
        };
        if nonce == nonces[from] {
            nonces[from] += 1;
        }
        let word = |value: U256| value.to_be_bytes::<32>().to_vec();
        let (to, input, gas) = match rng.below(8) {
            0 => (
                TxKind::Call(senders[rng.below(senders.len() as u64) as usize].into()),
                Vec::new(),
                21_000,
            ),
            1 => (TxKind::Call(coinbase.into()), Vec::new(), 30_000),
            2 => (
                TxKind::Create,
                init_code(if rng.below(2) == 0 {
                    COUNTER
                } else {
                    DESTRUCTOR
                }),
                150_000,
            ),
            3 => {
                let mut input = word(U256::from(rng.below(4)));
                input.extend(word(U256::from(rng.below(3))));
                (TxKind::Call(contract_addresses[1].into()), input, 60_000)
            }
            4 => {
                let target = [senders[0], coinbase, contract_addresses[0]][rng.below(3) as usize];
                let mut input = vec![0; 12];
                input.extend_from_slice(&target);
                (TxKind::Call(contract_addresses[5].into()), input, 80_000)
            }
            _ => {
                let contract = [0, 2, 3, 4][rng.below(4) as usize];
                (
                    TxKind::Call(contract_addresses[contract].into()),
                    Vec::new(),
                    60_000,
                )
            }
        };
        let gas_limit_tx = if rng.below(15) == 0 {
            gas_limit + 1
        } else {
            gas
        };
        let value = match rng.below(10) {
            0 => U256::from(10u64).pow(U256::from(17)),
            1..=4 => U256::from(rng.below(1000)),
            _ => U256::ZERO,
        };
        txs.push(sign(
            &keys[from],
            TxEip1559 {
                chain_id: CHAIN_ID,
                nonce,
                max_priority_fee_per_gas: rng.below(5) as u128,
                max_fee_per_gas: 7 + rng.below(20) as u128,
                gas_limit: gas_limit_tx,
                to,
                value,
                access_list: Default::default(),
                input: Bytes::from(input),
            },
        ));
    }
    Case {
        state,
        block: OrderedBlock {
            context: BlockContext {
                number: 5,
                timestamp: 1_700_000_000,
                time_nanos: 1_700_000_000_000_000_000,
                gas_limit,
                chain_id: CHAIN_ID,
                coinbase,
                base_fee: U256::from(7).to_be_bytes::<32>(),
                prevrandao: [1; 32],
                parent_hash: [2; 32],
                epoch: None,
                closing_epoch: None,
            },
            txs,
        },
    }
}

fn chain() -> ChainSpec {
    ChainSpec {
        chain_id: CHAIN_ID,
        forks: ForkSchedule::AMSTERDAM_AT_GENESIS,
        h_batch: Some(0),
    }
}

#[test]
fn production_block_stm_accepts_wide_base_fee() {
    let sender = hex!("f39fd6e51aad88f6f4ce6ab8827279cfffb92266");
    let recipient = hex!("00000000000000000000000000000000000000a5");
    let coinbase = hex!("00000000000000000000000000000000000000cb");
    let block = OrderedBlock {
        context: BlockContext {
            number: 1,
            timestamp: 1,
            time_nanos: 1_000_000_000,
            gas_limit: 30_000_000,
            chain_id: 713_700,
            coinbase,
            base_fee: (U256::ONE << 64usize).to_be_bytes(),
            prevrandao: [0; 32],
            parent_hash: [0; 32],
            epoch: None,
            closing_epoch: None,
        },
        txs: vec![hex!("02f86e830ae3e48001890100000000000000018252089400000000000000000000000000000000000000a50180c080a0a2a4af84f35e9725f611969dfaeb80af2ecb4deb7cf6ccf23cf7321b68de8531a01ca26df5b5f058fe9c8e77fecc6b0fef320393dc0008d0d1f7dc560f1ae45434").to_vec()],
    };
    let mut state = FlatState::default();
    state
        .apply(0, &account_writes(sender, U256::ONE << 90usize, &[]))
        .expect("sender");
    let output = execute_block_over(
        &BlockStm::default(),
        &NoNatives,
        &mut state,
        &|_| None,
        &block,
        &ChainSpec {
            chain_id: 713_700,
            forks: ForkSchedule::AMSTERDAM_AT_GENESIS,
            h_batch: None,
        },
    )
    .expect("wide base fee");
    let [receipt] = output.receipts.as_slice() else {
        panic!("expected one receipt, got {output:?}");
    };
    assert!(receipt.status);
    assert_eq!(receipt.gas_used, 21_000);
    assert_eq!(output.gas_used, 21_000);
    assert_eq!(state.balance(&recipient).unwrap(), U256::ONE);
    assert_eq!(
        state.balance(&coinbase).unwrap(),
        U256::from(387381625547900583957000u128)
    );
    assert_eq!(receipt.logs.len(), 1);
}

const INTERPRETERS: [Interpreter; 2] = [Interpreter::Revm, Interpreter::Evm2];

fn engine(interpreter: Interpreter) -> BlockStm {
    BlockStm {
        workers: NonZeroUsize::new(4).expect("workers"),
        min_txs: 0,
        min_gas: 0,
        interpreter,
    }
}

fn execution_env(context: &BlockContext) -> Env {
    Env {
        chain_id: CHAIN_ID,
        spec: chain().spec_at(0),
        number: context.number,
        timestamp: context.timestamp,
        time_nanos: context.time_nanos,
        gas_limit: context.gas_limit,
        coinbase: context.coinbase.into(),
        base_fee: U256::from_be_bytes(context.base_fee),
        prevrandao: context.prevrandao.into(),
        parent_hash: context.parent_hash.into(),
        epoch: None,
        closing_epoch: None,
    }
}

/// Runs all engines on `block` over `state` and returns the sequential
/// engine's output. They must give the same outcomes and leave every account
/// the same, code included: `AccountInfo` equality skips code. An engine may
/// list an unchanged account or slot the other leaves out, and an account
/// without code may hold `None` or empty code.
fn engines_agree(state: &FlatState, block: &OrderedBlock, case: &str) -> Option<EngineOutput> {
    let txs = decode_block(&block.txs, &chain()).txs;
    let env = execution_env(&block.context);
    // Built from entries, so the state indexes its code as a node's does.
    let state = FlatState::over(Arc::new(state.entries()), state.lattice().clone()).unwrap();
    let sequential = Sequential.execute(&env, &txs, &state, &NoNatives);
    let (block_stm, evm2_block_stm) = (engine(Interpreter::Revm), engine(Interpreter::Evm2));
    #[cfg(feature = "exact-repair")]
    let repair = axion_blockstm::ExactRepair::new(block_stm);
    #[cfg(feature = "exact-repair")]
    let evm2_repair = axion_blockstm::ExactRepair::new(evm2_block_stm);
    #[cfg(feature = "exact-repair")]
    let predictive = axion_blockstm::ExactRepair::with_mode(block_stm, 13);
    #[cfg(feature = "exact-repair")]
    let split = axion_blockstm::ExactRepair::with_mode(evm2_block_stm, 14);
    #[cfg(feature = "exact-repair")]
    let cached = axion_blockstm::ExactRepair::with_mode(block_stm, 20);
    #[cfg(feature = "exact-repair")]
    let quiet = axion_blockstm::ExactRepair::with_mode(block_stm, 27);
    #[cfg(feature = "exact-repair")]
    let certified = axion_blockstm::ExactRepair::with_mode(block_stm, 31);
    #[cfg(feature = "exact-repair")]
    let evm2_prefix = axion_blockstm::ExactRepair::with_mode(evm2_block_stm, 26);
    #[cfg(feature = "exact-repair")]
    let detached = axion_blockstm::ExactRepair::with_mode(block_stm, 32);
    #[cfg(feature = "exact-repair")]
    let projection = axion_blockstm::ExactRepair::with_mode(block_stm, 22);
    #[cfg(feature = "exact-repair")]
    let components = axion_blockstm::ExactRepair::with_mode(block_stm, 18);
    #[cfg(feature = "exact-repair")]
    let evm2_components = axion_blockstm::ExactRepair::with_mode(evm2_block_stm, 18);
    for (name, other) in [
        ("block-stm", &block_stm as &dyn Engine),
        #[cfg(feature = "exact-repair")]
        ("exact-repair", &repair as &dyn Engine),
        #[cfg(feature = "exact-repair")]
        ("evm2-exact-repair", &evm2_repair as &dyn Engine),
        #[cfg(feature = "exact-repair")]
        ("predictive", &predictive as &dyn Engine),
        #[cfg(feature = "exact-repair")]
        ("evm2-split", &split as &dyn Engine),
        #[cfg(feature = "exact-repair")]
        ("cached", &cached as &dyn Engine),
        #[cfg(feature = "exact-repair")]
        ("quiet", &quiet as &dyn Engine),
        #[cfg(feature = "exact-repair")]
        ("certified", &certified as &dyn Engine),
        #[cfg(feature = "exact-repair")]
        ("evm2_prefix", &evm2_prefix as &dyn Engine),
        #[cfg(feature = "exact-repair")]
        ("detached", &detached as &dyn Engine),
        #[cfg(feature = "exact-repair")]
        ("projection", &projection as &dyn Engine),
        #[cfg(feature = "exact-repair")]
        ("components", &components as &dyn Engine),
        #[cfg(feature = "exact-repair")]
        ("evm2-components", &evm2_components as &dyn Engine),
        ("evm2", &Evm2Sequential as &dyn Engine),
        ("evm2-block-stm", &evm2_block_stm as &dyn Engine),
    ] {
        let actual = other.execute(&env, &txs, &state, &NoNatives);
        let (sequential, actual) = match (&sequential, actual) {
            (Ok(sequential), Ok(actual)) => (sequential, actual),
            (sequential, actual) => {
                assert_eq!(
                    actual.err().map(|e| e.to_string()),
                    sequential.as_ref().err().map(|e| e.to_string()),
                    "{case} ({name})"
                );
                continue;
            }
        };
        assert_same_effects(&state, &actual, sequential, case, name);
    }
    sequential.ok()
}

// A read of an unchanged slot may appear in the sequential journal.
// Compare the resolved values of the union of keys, including resets.
fn assert_same_effects(
    state: &FlatState,
    actual: &EngineOutput,
    sequential: &EngineOutput,
    case: &str,
    name: &str,
) {
    assert_eq!(actual.outcomes, sequential.outcomes, "{case} ({name})");
    let code = |info: &Option<AccountInfo>| {
        info.as_ref()
            .map(|info| info.code.clone().filter(|code| !code.is_empty()))
    };
    for address in actual.changes.keys().chain(sequential.changes.keys()) {
        let changes = [actual, sequential].map(|output| output.changes.get(address));
        let [info, expected] = changes.map(|change| {
            change.map_or_else(
                || state.account(*address).unwrap(),
                |change| change.info.clone(),
            )
        });
        assert_eq!(info, expected, "{case} ({name}): {address}");
        assert_eq!(code(&info), code(&expected), "{case} ({name}): {address}");
        let reset =
            |change: Option<&AccountChange>| change.is_some_and(|change| change.storage_reset);
        assert_eq!(
            reset(changes[0]),
            reset(changes[1]),
            "{case} ({name}): {address}"
        );
        let slot = |change: Option<&AccountChange>, slot: U256| match change
            .and_then(|change| change.storage.get(&slot))
        {
            Some(value) => *value,
            None if reset(change) => U256::ZERO,
            None => PreState::storage(state, *address, slot).unwrap(),
        };
        for key in changes
            .iter()
            .flatten()
            .flat_map(|change| change.storage.keys())
        {
            let values = changes.map(|change| slot(change, *key));
            assert_eq!(
                values[0], values[1],
                "{case} ({name}): {address} slot {key}"
            );
        }
    }
}

#[cfg(feature = "exact-repair")]
#[test]
fn exact_repair_distinguishes_shifts_zero_transitions_and_reverts() {
    let target = [0xc0; 20];
    let mut senders = Vec::new();
    let mut raw = Vec::new();
    // Distinct senders isolate the shared slot from sender nonce conflicts.
    for i in 1..=16u8 {
        let key = SigningKey::from_slice(&[i; 32]).expect("key");
        senders.extend(account_writes(
            address(&key),
            U256::from(10u64.pow(18)),
            &[],
        ));
        raw.push(sign(
            &key,
            TxEip1559 {
                chain_id: CHAIN_ID,
                max_priority_fee_per_gas: 1,
                max_fee_per_gas: 10,
                gas_limit: 150_000,
                to: TxKind::Call(target.into()),
                ..Default::default()
            },
        ));
    }
    let block = OrderedBlock {
        context: BlockContext {
            number: 5,
            timestamp: 1_700_000_000,
            time_nanos: 1_700_000_000_000_000_000,
            gas_limit: 30_000_000,
            chain_id: CHAIN_ID,
            coinbase: [0xd2; 20],
            base_fee: U256::from(7).to_be_bytes::<32>(),
            prevrandao: [1; 32],
            parent_hash: [2; 32],
            epoch: None,
            closing_epoch: None,
        },
        txs: raw,
    };
    let env = execution_env(&block.context);
    let txs = decode_block(&block.txs, &chain()).txs;
    assert_eq!(txs.len(), block.txs.len());
    for (code, opening) in [(COUNTER, 11u64), (COUNTER, 0), (REVERTER, 11)] {
        let mut writes = account_writes(target, U256::ZERO, code);
        if opening != 0 {
            writes.push(flat::Write {
                key: axion_state_layout::storage_key(&target, &[0; 32]).to_vec(),
                value: Some(U256::from(opening).to_be_bytes::<32>().to_vec()),
            });
        }
        let mut state = FlatState::new();
        writes.extend_from_slice(&senders);
        state.apply(0, &writes).expect("pre-state");
        let expected = engines_agree(&state, &block, "shared counter").expect("engines");
        let repair = axion_blockstm::ExactRepair::new(engine(Interpreter::Revm));
        let (actual, stats) = repair
            .execute_with_stats(&env, &txs, &state, &NoNatives)
            .expect("exact repair");
        assert_eq!(actual.outcomes, expected.outcomes);
        assert!(!stats.sequential);
        assert_eq!(stats.accepted + stats.repaired + stats.retried, txs.len());
        if code == REVERTER {
            assert_eq!(stats.accepted, txs.len());
            assert_eq!(stats.repaired, 0);
            for outcome in &actual.outcomes {
                let Outcome::Executed(ExecutionResult::Revert { .. }) = outcome else {
                    panic!("expected revert, got {outcome:?}");
                };
            }
        } else {
            assert_eq!(
                actual.changes[&Address::from(target)].storage[&U256::ZERO],
                U256::from(opening + txs.len() as u64)
            );
            if opening == 0 {
                assert_eq!(
                    stats.retried,
                    txs.len() - 1,
                    "zero-to-nonzero invalidates gas"
                );
            } else {
                assert_eq!(
                    stats.repaired,
                    txs.len() - 1,
                    "expected actual storage repairs"
                );
            }
        }
    }
}

#[cfg(feature = "exact-repair")]
fn four_key_calls(
    code: &[u8],
    repeat_sender: bool,
) -> (FlatState, Vec<axion_evm_tx::DecodedTx>, Env) {
    keyed_calls(code, repeat_sender, |i| {
        [1 + i % 4, if i <= 21 { 1 + (i / 4) % 2 } else { i }]
    })
}

#[cfg(feature = "exact-repair")]
fn keyed_calls(
    code: &[u8],
    repeat_sender: bool,
    arguments: impl Fn(u8) -> [u8; 2],
) -> (FlatState, Vec<axion_evm_tx::DecodedTx>, Env) {
    keyed_selectors(code, repeat_sender, false, arguments)
}

#[cfg(feature = "exact-repair")]
fn keyed_selectors(
    code: &[u8],
    repeat_sender: bool,
    mixed: bool,
    arguments: impl Fn(u8) -> [u8; 2],
) -> (FlatState, Vec<axion_evm_tx::DecodedTx>, Env) {
    let target = [0xc0; 20];
    let mut writes = account_writes(target, U256::ZERO, code);
    let mut raw = Vec::new();
    for i in 1..=128u8 {
        let again = repeat_sender && i == 22;
        let signer = if again { 21 } else { i };
        let key = SigningKey::from_slice(&[signer; 32]).unwrap();
        if !again {
            writes.extend(account_writes(
                address(&key),
                U256::from(10u64.pow(18)),
                &[],
            ));
        }
        let mut input = vec![0; 68];
        if mixed {
            input[3] = i % 3;
        }
        let [first, second] = arguments(i);
        input[35] = first;
        input[67] = second;
        raw.push(sign(
            &key,
            TxEip1559 {
                chain_id: CHAIN_ID,
                max_priority_fee_per_gas: 1,
                max_fee_per_gas: 10,
                nonce: u64::from(again),
                gas_limit: if i == 45 {
                    7_500_000
                } else if i > 21 {
                    250_000
                } else {
                    110_000
                },
                to: TxKind::Call(target.into()),
                input: input.into(),
                ..Default::default()
            },
        ));
    }
    let mut state = FlatState::new();
    state.apply(0, &writes).unwrap();
    let state = FlatState::over(Arc::new(state.entries()), state.lattice().clone()).unwrap();
    let txs = decode_block(&raw, &chain()).txs;
    let env = execution_env(&BlockContext {
        number: 5,
        timestamp: 1_700_000_000,
        time_nanos: 1_700_000_000_000_000_000,
        gas_limit: 8_000_000,
        chain_id: CHAIN_ID,
        coinbase: [0xd2; 20],
        base_fee: U256::from(7).to_be_bytes::<32>(),
        prevrandao: [1; 32],
        parent_hash: [2; 32],
        epoch: None,
        closing_epoch: None,
    });
    (state, txs, env)
}

#[cfg(feature = "exact-repair")]
#[test]
fn bypass_learns_from_stm_without_running_a_training_prefix() {
    // All keys are disjoint at first. The same field then determines
    // four long chains before becoming disjoint again. The contract, ABI
    // and selector stay fixed. Only the observed field values change.
    let code = hex!("6004358054600101805f52905560205ff3");
    let cold = keyed_calls(&code, false, |i| [i, 1 + (i / 4) % 2]);
    let hot = keyed_calls(&code, false, |i| [1 + i % 4, 1 + (i / 4) % 2]);
    for vm in INTERPRETERS {
        for mode in [36, 37] {
            let strategy = axion_blockstm::ExactRepair::with_mode(engine(vm), mode);
            for (step, (state, txs, env)) in [&cold, &hot, &cold].into_iter().enumerate() {
                let mut env = *env;
                env.gas_limit = 30_000_000;
                let oracle = Sequential.execute(&env, txs, state, &NoNatives).unwrap();
                let (out, st) = strategy
                    .execute_with_stats(&env, txs, state, &NoNatives)
                    .unwrap();
                assert_eq!(out.outcomes, oracle.outcomes);
                assert_eq!(out.changes, oracle.changes);
                if step == 1 {
                    assert_eq!((st.admission, st.projection, st.chains), (9, 1, 4));
                    if mode == 37 {
                        assert_eq!((st.basis, st.pairs), (1, 128 * 31));
                        assert!((2..=8).contains(&st.ordered));
                    } else {
                        assert_eq!(st.ordered, 20);
                    }
                } else {
                    assert_eq!((st.admission, st.action, st.route), (11, 1, 1));
                    assert_eq!((st.basis, st.pairs), (1, 0));
                    assert_eq!((st.ordered, st.samples, st.prefix_ns), (0, 0, 0));
                    if mode == 37 {
                        assert_eq!((st.joined, st.projection), (20, 1));
                    } else {
                        assert_eq!(st.joined, 0);
                    }
                }
            }
        }
    }
}

#[cfg(feature = "exact-repair")]
#[test]
fn predicted_handoffs_respect_real_sender_chains_and_refusals() {
    // At first the true label is unique. It repeats after 32 calls.
    // The first 20 calls are indistinguishable from a private road.
    // Sender 21's actual nonce successor takes priority over call 53.
    let code = hex!("6004358054600101805f52905560205ff3");
    for repeat in [false, true] {
        let (state, txs, env) = keyed_calls(&code, repeat, |i| [1 + i % 32, 1 + (i / 4) % 2]);
        for gas_limit in [8_000_000, 30_000_000] {
            let env = Env { gas_limit, ..env };
            let oracle = Sequential.execute(&env, &txs, &state, &NoNatives).unwrap();
            assert_eq!(
                matches!(oracle.outcomes[44], Outcome::Rejected(_)),
                gas_limit == 8_000_000
            );
            for vm in INTERPRETERS {
                for mode in [38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52] {
                    let strategy = axion_blockstm::ExactRepair::with_mode(engine(vm), mode);
                    let (out, st) = strategy
                        .execute_with_stats(&env, &txs, &state, &NoNatives)
                        .unwrap();
                    assert_eq!((st.admission, st.basis, st.pairs), (11, 1, 128 * 3));
                    assert_eq!(st.parked, 96 - usize::from(repeat));
                    assert_eq!(out.outcomes, oracle.outcomes);
                    assert_eq!(out.changes, oracle.changes);
                }
            }
        }
    }
}

#[cfg(feature = "exact-repair")]
#[test]
fn a_wrong_handoff_can_never_substitute_for_validation() {
    // The first 20 calls increment arg0. Later calls share arg1,
    // undoing the apparent independence of the 32 predicted groups.
    let code = hex!("601460043511600f576004356013565b6024355b8054600101805f52905560205ff3");
    let (state, txs, mut env) = keyed_calls(&code, false, |i| {
        let first = if i <= 20 { i } else { 21 + i % 32 };
        [first, 60 + (i / 4) % 2]
    });
    env.gas_limit = 30_000_000;
    let oracle = Sequential.execute(&env, &txs, &state, &NoNatives).unwrap();
    for vm in INTERPRETERS {
        for mode in [38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52] {
            let strategy = axion_blockstm::ExactRepair::with_mode(engine(vm), mode);
            for step in 0..3 {
                let (out, st) = strategy
                    .execute_with_stats(&env, &txs, &state, &NoNatives)
                    .unwrap();
                if step == 0 {
                    assert_eq!(st.parked, 108 - 32);
                    assert_eq!(st.admission, 11);
                }
                assert_eq!(out.outcomes, oracle.outcomes);
                assert_eq!(out.changes, oracle.changes);
            }
        }
    }
}

#[cfg(feature = "exact-repair")]
#[test]
fn complete_sample_keeps_prefix_and_obeys_gas_and_batch_checks() {
    // The true key is constant even though both input labels vary.
    let code = hex!("5f8054600101805f52905560205ff3");
    for repeat in [true, false] {
        let (state, txs, env) = four_key_calls(&code, repeat);
        let oracle = Sequential.execute(&env, &txs, &state, &NoNatives).unwrap();
        assert!(matches!(oracle.outcomes[44], Outcome::Rejected(_)));
        for vm in INTERPRETERS {
            let strategy = axion_blockstm::ExactRepair::with_mode(engine(vm), 37);
            for _ in 0..2 {
                let (out, st) = strategy
                    .execute_with_stats(&env, &txs, &state, &NoNatives)
                    .unwrap();
                assert_eq!(out.outcomes, oracle.outcomes);
                assert_eq!(out.changes, oracle.changes);
                assert_eq!((st.admission, st.route, st.chains), (9, 0, 1));
                assert_eq!((st.ordered, st.retried, st.detached), (txs.len(), 0, 0));
                assert!(!st.sequential, "the original prefix should be retained");
            }
        }
    }
}

#[cfg(feature = "exact-repair")]
#[test]
fn adaptive_projection_is_only_a_queue_hint() {
    // All samples modify slot[arg0]. Vary the multiplicity after the
    // retained prefix. In the last case the suffix actually increments
    // slot[arg1], although the only surviving hypothesis predicts arg0.
    for (private, hidden) in [(false, false), (true, false), (true, true)] {
        let code = if hidden {
            // If arg0 <= 20 load arg0. Otherwise load arg1.
            hex!("601460043511600f576004356013565b6024355b8054600101805f52905560205ff3").to_vec()
        } else {
            hex!("6004358054600101805f52905560205ff3").to_vec()
        };
        let (state, txs, mut env) = keyed_calls(&code, hidden, |i| {
            let first = match (private, i <= 20) {
                (true, true) => i,
                (true, false) => 21 + i % 4,
                (false, true) => 1 + i % 4,
                (false, false) => 1,
            };
            [first, 30 + (i / 4) % 2]
        });
        env.gas_limit = 30_000_000;
        let oracle = Sequential.execute(&env, &txs, &state, &NoNatives).unwrap();
        assert!(oracle
            .outcomes
            .iter()
            .all(|o| matches!(o, Outcome::Executed(r) if r.is_success())));
        for vm in INTERPRETERS {
            for mode in [33, 34, 35] {
                let engine = axion_blockstm::ExactRepair::with_mode(engine(vm), mode);
                let (out, st) = engine
                    .execute_with_stats(&env, &txs, &state, &NoNatives)
                    .unwrap();
                assert_eq!(out.outcomes, oracle.outcomes);
                assert_eq!(out.changes, oracle.changes);
                assert_eq!(st.route, if private { 26 } else { 32 });
                assert_eq!(st.sparse, usize::from(private && mode >= 34));
                if !private {
                    assert_eq!(st.largest, 113);
                    assert!(st.detached > 0);
                } else if mode >= 34 {
                    assert_eq!((st.projection, st.chains), (1, 4));
                    if !hidden {
                        assert_eq!(st.ordered, if mode == 35 { 4 } else { 20 });
                    }
                    if hidden {
                        // Sender 21's second nonce forces a missing update
                        // before the next speculative read of slot 31.
                        assert!(st.retried > 0);
                    } else {
                        assert_eq!(st.retried, 0);
                    }
                }
            }
        }
    }
}

#[cfg(feature = "exact-repair")]
#[test]
fn a_cold_sparse_guess_can_be_challenged_before_stm() {
    // The second word is unique. The first determines four hot keys.
    // The third case includes a discarded read and private writes.
    for (code, veto, miss) in [
        (&hex!("6004358054600101805f52905560205ff3")[..], 1, 0),
        (&hex!("6024358054600101805f52905560205ff3")[..], 0, 0),
        (
            &hex!("60043554506024358054600101805f52905560205ff3")[..],
            1,
            1,
        ),
    ] {
        let (state, txs, mut env) = keyed_calls(code, false, |i| [1 + i % 4, 64 + i]);
        env.gas_limit = 30_000_000;
        let oracle = Sequential.execute(&env, &txs, &state, &NoNatives).unwrap();
        for vm in INTERPRETERS {
            for mode in [43, 44, 45, 46, 47, 48, 49, 50, 51, 52] {
                let strategy = axion_blockstm::ExactRepair::with_mode(engine(vm), mode);
                let (out, st) = strategy
                    .execute_with_stats(&env, &txs, &state, &NoNatives)
                    .unwrap();
                assert_same_effects(&state, &out, &oracle, "cold address veto", "first visit");
                assert_eq!((st.basis, st.veto, st.miss), (2, veto, miss));
                if veto == 1 {
                    assert_eq!((st.address_fit, st.projection, st.ordered), (20, 1, 0));
                } else {
                    assert_eq!(st.route, 1);
                }
                if miss == 1 {
                    // No retries reveal the false sharing. The next
                    // visit must learn from actual storage effects.
                    assert_eq!(st.retried, 0);
                    for visit in 1..=3 {
                        let (out, st) = strategy
                            .execute_with_stats(&env, &txs, &state, &NoNatives)
                            .unwrap();
                        assert_same_effects(&state, &out, &oracle, "false sharing", "later visit");
                        assert_eq!((st.address_fit, st.veto), (0, 0));
                        if visit == 1 {
                            assert_eq!(st.ordered, 20);
                        }
                    }
                }
            }
        }
    }
}

#[cfg(feature = "exact-repair")]
#[test]
fn a_cached_sparse_rule_is_checked_on_the_first_hot_batch() {
    // When word one is below 21, the contract uses that word. Otherwise
    // it uses word two. Keep the same selector, code and target throughout.
    let code = hex!("601460043511600f576004356013565b6024355b8054600101805f52905560205ff3");
    let cold = keyed_calls(&code, false, |i| [32 + i % 4, 64 + i]);
    let hot = keyed_calls(&code, false, |i| [1 + i % 4, 64 + i]);
    for vm in INTERPRETERS {
        let strategy = axion_blockstm::ExactRepair::with_mode(engine(vm), 44);
        for ((state, txs, env), stage) in [(&cold, 0), (&hot, 1), (&hot, 2)] {
            let mut env = *env;
            env.gas_limit = 30_000_000;
            let oracle = Sequential.execute(&env, txs, state, &NoNatives).unwrap();
            let (out, st) = strategy
                .execute_with_stats(&env, txs, state, &NoNatives)
                .unwrap();
            assert_same_effects(state, &out, &oracle, "cached address veto", "mode 44");
            match stage {
                0 => assert_eq!((st.route, st.projection, st.veto), (1, 2, 0)),
                1 => assert_eq!(
                    (st.basis, st.veto, st.address_fit, st.projection),
                    (2, 1, 20, 1)
                ),
                _ => assert_eq!(
                    (st.basis, st.veto, st.address_fit, st.projection),
                    (1, 0, 0, 1)
                ),
            }
        }
    }
}

#[cfg(feature = "exact-repair")]
#[test]
fn opening_key_projection_validates_hidden_dependencies_and_recovers() {
    // Contrast a useful first read with a discarded load followed by
    // updates to a hidden slot. Repeat senders and gas refusals must
    // leave both outcomes and writes identical to the serial VM.
    for (code, hidden) in [
        (&hex!("6004358054600101805f52905560205ff3")[..], false),
        (&hex!("60043554505f8054600101805f52905560205ff3")[..], true),
        (
            &hex!("60043554506024358054600101805f52905560205ff3")[..],
            true,
        ),
    ] {
        for repeat in [true, false] {
            let (state, txs, mut env) = keyed_calls(code, repeat, |i| [1 + i % 4, 9 + i % 3]);
            if !repeat {
                env.gas_limit = 30_000_000;
            }
            let oracle = Sequential.execute(&env, &txs, &state, &NoNatives).unwrap();
            for vm in INTERPRETERS {
                let strategy = axion_blockstm::ExactRepair::with_mode(engine(vm), 42);
                let mut expensive = false;
                for visit in 0..3 {
                    let (out, st) = strategy
                        .execute_with_stats(&env, &txs, &state, &NoNatives)
                        .unwrap();
                    assert_same_effects(&state, &out, &oracle, "opening key", "mode 42");
                    if visit == 0 {
                        assert_eq!(st.address_fit, 20);
                        assert_eq!(st.projection, 1);
                        if !hidden && !repeat {
                            assert_eq!((st.retried, st.ordered), (0, 0));
                        }
                        expensive = st.retried > txs.len() / 8;
                    } else if expensive {
                        assert_eq!(st.address_fit, 0);
                        if visit == 1 {
                            assert!(st.ordered >= 20);
                        }
                    }
                }
            }
        }
    }
}

#[cfg(feature = "exact-repair")]
#[test]
fn short_chains_survive_publication_and_refusals() {
    // The first 80 calls update four hot keys. Each of the remaining
    // 24 keys occurs twice, 24 indices apart, outside the training set.
    let code = hex!("6004358054600101805f52905560205ff3");
    for repeat in [false, true] {
        let (state, txs, env) = keyed_selectors(&code, repeat, true, |i| {
            [
                if i <= 80 { 1 + i % 4 } else { 5 + i % 24 },
                60 + (i / 4) % 2,
            ]
        });
        for vm in INTERPRETERS {
            for mode in [44, 45, 46, 47, 48, 49, 50, 51, 52] {
                let strategy = axion_blockstm::ExactRepair::with_mode(engine(vm), mode);
                for gas_limit in [30_000_000, 8_000_000, 30_000_000] {
                    let env = Env { gas_limit, ..env };
                    let oracle = Sequential.execute(&env, &txs, &state, &NoNatives).unwrap();
                    let (out, st) = strategy
                        .execute_with_stats(&env, &txs, &state, &NoNatives)
                        .unwrap();
                    assert_same_effects(&state, &out, &oracle, "short chains", "replay");
                    if mode == 44 {
                        assert_eq!((st.chains, st.linked), (4, 80));
                    } else {
                        assert_eq!((st.chains, st.linked), (28, 128));
                        if !repeat && gas_limit == 30_000_000 {
                            assert_eq!((st.retried, st.ordered + st.verified), (0, 128));
                            if matches!(mode, 50..=52) && vm == Interpreter::Revm {
                                assert_eq!((st.route, st.discarded), (mode, 0));
                            }
                        }
                    }
                }
            }
        }
    }
}

#[cfg(feature = "exact-repair")]
#[test]
fn cached_mixed_plan_expires_and_a_wrong_plan_is_evicted_after_publication() {
    // All batches have identical code, destination and selector mix.
    // The branch switches key fields when the first argument exceeds 20.
    let code = hex!("601460043511600f576004356013565b6024355b8054600101805f52905560205ff3");
    let first = keyed_selectors(&code, false, true, |i| [1 + i % 4, 9 + i % 3]);
    let second = keyed_selectors(&code, false, true, |i| [32 + i % 4, 9 + i % 3]);
    for vm in INTERPRETERS {
        let strategy = axion_blockstm::ExactRepair::with_mode(engine(vm), 47);
        for step in 0..=11 {
            let (state, txs, env) = if step < 9 { &first } else { &second };
            let env = Env {
                gas_limit: 30_000_000,
                ..*env
            };
            let oracle = Sequential.execute(&env, txs, state, &NoNatives).unwrap();
            let (out, st) = strategy
                .execute_with_stats(&env, txs, state, &NoNatives)
                .unwrap();
            assert_same_effects(state, &out, &oracle, "mixed selectors", "cached plan");
            assert_eq!(st.projection, if step < 10 { 1 } else { 2 });
            match step {
                0 | 8 | 10 => assert_eq!((st.ordered, st.refit), (20, 1)),
                9 => assert_eq!((st.ordered, st.miss), (0, 1)),
                _ => assert_eq!(
                    (st.ordered, st.joined, st.verified, st.miss),
                    (0, 20, 128, 0)
                ),
            }
        }
    }
}

#[cfg(feature = "exact-repair")]
#[test]
fn an_expired_projection_needs_a_full_check_and_a_constant_sample_does_not_renew_it() {
    let code = hex!("6004358054600101805f52905560205ff3");
    let training = keyed_selectors(&code, false, true, |i| [1 + i % 4, 9 + i % 3]);
    let concentrated = keyed_selectors(&code, false, true, |i| {
        [if i <= 20 { 1 } else { 1 + i % 4 }, 9 + i % 3]
    });
    for (vm, mode) in [
        (Interpreter::Revm, 47),
        (Interpreter::Evm2, 47),
        (Interpreter::Revm, 51),
    ] {
        let strategy = axion_blockstm::ExactRepair::with_mode(engine(vm), mode);
        for step in 0..=9 {
            let (state, txs, env) = if step == 8 { &concentrated } else { &training };
            let env = Env {
                gas_limit: 30_000_000,
                ..*env
            };
            let oracle = Sequential.execute(&env, txs, state, &NoNatives).unwrap();
            let (out, st) = strategy
                .execute_with_stats(&env, txs, state, &NoNatives)
                .unwrap();
            assert_same_effects(state, &out, &oracle, "expiry", "clique");
            assert_eq!((st.projection, st.chains), (1, 4));
            assert_eq!(st.ordered, if (1..=7).contains(&step) { 0 } else { 20 });
        }
    }
}

#[cfg(feature = "exact-repair")]
#[test]
fn a_successful_prefix_refit_replaces_the_old_rule() {
    let code = hex!("601460043511600f576004356013565b6024355b8054600101805f52905560205ff3");
    let first = keyed_calls(&code, false, |i| [1 + i % 4, 9 + i % 3]);
    let second = keyed_calls(&code, false, |i| [32 + i % 4, 9 + i % 3]);
    for vm in INTERPRETERS {
        let strategy = axion_blockstm::ExactRepair::with_mode(engine(vm), 47);
        for (step, (state, txs, env)) in [&first, &second, &second].into_iter().enumerate() {
            let env = Env {
                gas_limit: 30_000_000,
                ..*env
            };
            let oracle = Sequential.execute(&env, txs, state, &NoNatives).unwrap();
            let (out, st) = strategy
                .execute_with_stats(&env, txs, state, &NoNatives)
                .unwrap();
            assert_same_effects(state, &out, &oracle, "prefix refit", "switch");
            assert_eq!(st.projection, if step == 0 { 1 } else { 2 });
            assert_eq!(st.refit, usize::from(step < 2));
            if step == 1 {
                assert_eq!(st.miss, 1);
            }
        }
    }
}

#[cfg(feature = "exact-repair")]
#[test]
fn adaptive_models_survive_switches_and_repeated_senders() {
    // Reuse each model across shuffled, separately initialized batches.
    // The target and code hash remain the same. A call uses its first
    // argument for values <= 20, and its second argument otherwise.
    let code = hex!("601460043511600f576004356013565b6024355b8054600101805f52905560205ff3");
    let engines = INTERPRETERS
        .into_iter()
        .flat_map(|vm| {
            [
                33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52,
            ]
            .map(|mode| axion_blockstm::ExactRepair::with_mode(engine(vm), mode))
        })
        .collect::<Vec<_>>();
    let mut rng = Rng(0x6125);
    for seed in 0..16 {
        let values: [[u8; 2]; 128] = std::array::from_fn(|j| {
            let first = match (seed % 4, j < 20) {
                (0, true) => j as u8 + 1,
                (1, true) => 1 + j as u8 % 4,
                (1, false) => 1,
                (2, _) => 21 + rng.below(9) as u8,
                _ => 1 + rng.below(24) as u8,
            };
            [first, 30 + rng.below(3) as u8]
        });
        let (state, txs, mut env) =
            keyed_calls(&code, seed % 3 == 2, |i| values[usize::from(i - 1)]);
        if seed % 3 != 0 {
            env.gas_limit = 30_000_000;
        }
        let oracle = Sequential.execute(&env, &txs, &state, &NoNatives).unwrap();
        for executor in &engines {
            let (out, stats) = executor
                .execute_with_stats(&env, &txs, &state, &NoNatives)
                .unwrap();
            assert!(matches!(stats.admission, 9 | 11));
            assert_eq!(out.outcomes, oracle.outcomes, "seed {seed}");
            assert_eq!(out.changes, oracle.changes, "seed {seed}");
        }
    }
}

#[cfg(feature = "exact-repair")]
#[test]
fn gas_refusal_invalidates_a_prevalidated_suffix() {
    // All four paths are independent except for their own previous writes.
    // The oversized order fits at the snapshot but fails at its actual
    // position. Later small orders still fit and need the corrected prefix.
    let code = [
        &[0x7f][..],
        &[0xef; 32],
        &hex!("60043554600117"),
        &hex!("81900a").repeat(4),
        &hex!("905060020180600435555f5260205ff3"),
    ]
    .concat();
    let (state, txs, env) = four_key_calls(&code, false);
    let expected = Sequential.execute(&env, &txs, &state, &NoNatives).unwrap();
    assert!(matches!(
        expected.outcomes[44],
        Outcome::Rejected(Refusal::GasLimitReached)
    ));
    assert!(expected.outcomes[45..]
        .iter()
        .all(|o| matches!(o,Outcome::Executed(r) if r.is_success())));
    for vm in [Interpreter::Revm, Interpreter::Evm2] {
        let engine = axion_blockstm::ExactRepair::with_mode(engine(vm), 20);
        let (actual, stats) = engine
            .execute_with_stats(&env, &txs, &state, &NoNatives)
            .unwrap();
        assert_eq!(stats.chains, 4);
        assert_eq!(stats.verified, 43);
        assert!(stats.retried > 0);
        assert_eq!(actual.outcomes, expected.outcomes);
        assert_eq!(actual.changes, expected.changes);
    }
    for (vm, mode) in INTERPRETERS
        .into_iter()
        .flat_map(|vm| [26, 29, 30, 31, 32, 33, 34].map(|mode| (vm, mode)))
    {
        let prefix = axion_blockstm::ExactRepair::with_mode(engine(vm), mode);
        let mut ample = env;
        ample.gas_limit = 20_000_000;
        let mut tight = env;
        tight.gas_limit = 110_000;
        // A refusal after prevalidation must invalidate the affected suffix.
        // A refusal in the retained prefix must restart and evict its hint.
        for (context, cold, restart) in [
            (&ample, true, false),
            (&ample, false, false),
            (&tight, false, true),
            (&ample, true, false),
            (&env, false, false),
            (&env, true, false),
        ] {
            let oracle = Sequential
                .execute(context, &txs, &state, &NoNatives)
                .unwrap();
            let (output, st) = prefix
                .execute_with_stats(context, &txs, &state, &NoNatives)
                .unwrap();
            assert_eq!(output.outcomes, oracle.outcomes);
            assert_eq!(output.changes, oracle.changes);
            assert_eq!(st.admission, 9);
            assert_eq!(st.sequential, restart);
            if !restart {
                assert_eq!(st.projection, 1);
                assert_eq!(st.refit, usize::from(cold));
                assert_eq!(st.samples, 0);
                assert_eq!(st.route, if mode >= 33 { 26 } else { mode });
                if context == &ample && st.route >= 30 {
                    assert!(st.certified > 0);
                    if mode == 32 {
                        assert!(st.detached > 0);
                    }
                }
                if context == &env {
                    assert_eq!(st.detached, 0);
                    // After 20 calls the large order is already ineligible.
                    // After the short warm prefix it fits speculatively,
                    // then fails at publication and invalidates later runs.
                    if cold {
                        assert_eq!(st.verified, 0);
                        assert_eq!(st.retried, 0);
                    } else {
                        assert!(st.verified > 0);
                        assert!(st.retried > 0);
                        assert_eq!(st.restores, usize::from(st.route >= 29));
                    }
                }
            }
        }
    }
}

#[cfg(feature = "exact-repair")]
#[test]
fn observing_another_sender_forces_publication_of_account_updates() {
    // First detach sender 21. Only from call 64 onward do we look up
    // its balance. Other lanes must see the debit from that earlier call.
    let watched = address(&SigningKey::from_slice(&[21; 32]).unwrap());
    let mut code = hex!("6004355460010160043555").to_vec(); // ++slot[arg0]
    code.extend_from_slice(&hex!("604060243510602c5773")); // jump if arg1 < 64, PUSH20
    code.extend_from_slice(&watched);
    code.extend_from_slice(&hex!("315f52")); // BALANCE and store it at memory 0
    assert_eq!(code.len(), 0x2c);
    code.extend_from_slice(&hex!("5b60205ff3")); // return one word
    for mode in [32, 33, 34, 35] {
        let (state, txs, mut env) = if mode == 32 {
            four_key_calls(&code, false)
        } else {
            // Use the same first 20 calls and a dominant label in the suffix.
            // This reaches the deferred sender path through the selector.
            keyed_calls(&code, false, |i| {
                [
                    if i <= 20 { 1 + i % 4 } else { 1 },
                    if i <= 21 { 1 + (i / 4) % 2 } else { i },
                ]
            })
        };
        env.gas_limit = 20_000_000;
        let oracle = Sequential.execute(&env, &txs, &state, &NoNatives).unwrap();
        let balance = |i: usize| {
            let Outcome::Executed(result) = &oracle.outcomes[i] else {
                panic!("unexpected refusal")
            };
            U256::from_be_slice(result.output().unwrap())
        };
        assert_eq!(balance(62), U256::ZERO);
        let debited = oracle.changes[&Address::from(watched)]
            .info
            .as_ref()
            .unwrap()
            .balance;
        assert!(debited < U256::from(10u64.pow(18)));
        assert_eq!(balance(63), debited);
        assert_eq!(balance(127), debited);
        for vm in INTERPRETERS {
            let executor = axion_blockstm::ExactRepair::with_mode(engine(vm), mode);
            for _ in 0..2 {
                let (out, st) = executor
                    .execute_with_stats(&env, &txs, &state, &NoNatives)
                    .unwrap();
                assert_eq!(st.admission, 9);
                assert_eq!(st.route, 32);
                assert_eq!(st.detached, 0);
                assert_eq!(out.outcomes, oracle.outcomes);
                assert_eq!(out.changes, oracle.changes);
            }
        }
    }
}

#[cfg(feature = "exact-repair")]
#[test]
fn learned_lanes_must_validate_hidden_suffix_writes() {
    // Calls 1..21 expose four independent chains. The remaining calls share
    // slot zero and write a marker addressed by both the lane and the value.
    let code = [
        &hex!("601660243510601557")[..], // if arg1 < 22, jump to the private path
        &hex!("5f54600101805f55"),       // next = ++slot[0]
        &hex!("806022565b"),             // duplicate next, jump to marker
        &hex!("600435546001016004355500"), // ++slot[arg0], STOP
        &hex!("5b8060043560081b0155"),   // slot[(arg0 << 8) + next] = next
        &hex!("805f5260205fa060205ff3"), // emit and return next
    ]
    .concat();
    for repeat in [false, true] {
        let (state, txs, mut env) = four_key_calls(&code, repeat);
        env.gas_limit = 30_000_000;
        let oracle = Sequential.execute(&env, &txs, &state, &NoNatives).unwrap();
        let storage = &oracle.changes[&Address::from([0xc0; 20])].storage;
        assert_eq!(storage[&U256::ZERO], U256::from(107));
        assert!(!storage.contains_key(&U256::from(0x401)));
        for (i, outcome) in oracle.outcomes[21..].iter().enumerate() {
            let Outcome::Executed(result) = outcome else {
                panic!("unexpected refusal")
            };
            assert_eq!(result.logs().len(), 1);
            assert_eq!(
                U256::from_be_slice(result.output().unwrap()),
                U256::from(i + 1)
            );
        }
        for vm in INTERPRETERS {
            for mode in 29..=34 {
                let executor = axion_blockstm::ExactRepair::with_mode(engine(vm), mode);
                let (out, st) = executor
                    .execute_with_stats(&env, &txs, &state, &NoNatives)
                    .unwrap();
                assert_eq!((st.admission, st.projection, st.chains), (9, 1, 4));
                assert_eq!(out.outcomes, oracle.outcomes);
                assert_eq!(out.changes, oracle.changes);
                if repeat {
                    // Call 22 is the second nonce of sender 21. Speculative
                    // call 23 must therefore omit it and write stale 0x401.
                    assert!(st.retried > 0);
                    assert_eq!(st.restores, usize::from(st.route >= 29));
                }
            }
        }
    }
}

#[cfg(feature = "exact-repair")]
#[test]
fn component_hints_cannot_hide_a_shared_slot_or_override_global_gas() {
    // Five interleaved first arguments really do identify five distinct
    // counters. Every call also reads and writes a *second*, shared slot.
    // A stale read can change a success (with a log) into a revert, which
    // must discard both writes and the log but retain the revert bytes.
    let code = [
        &hex!("6004355460010160043555")[..], // ++slot[arg0]
        &hex!("5f54600101805f55"),           // next = ++slot[0]
        &hex!("805f5260205fa0"),             // mstore(0, next), LOG0
        &hex!("60243514602557"),             // if next == arg1, jump to 0x25
        &hex!("60205ff3"),                   // return next
        &hex!("5b60205ffd"),                 // revert with next
    ]
    .concat();
    let target = [0xc0; 20];
    let mut writes = account_writes(target, U256::ZERO, &code);
    let mut txs = Vec::new();
    for i in 1..=160u8 {
        let key = SigningKey::from_slice(&[i; 32]).expect("key");
        writes.extend(account_writes(
            address(&key),
            U256::from(10u64.pow(18)),
            &[],
        ));
        let mut input = vec![0; 68];
        input[..4].copy_from_slice(&[1, 2, 3, 4]);
        input[35] = 1 + i % 5;
        if i % 4 == 0 {
            // Only the canonical prefix has exactly i/4 - 1 earlier reverts.
            input[67] = i - i / 4 + 1;
        }
        txs.push(sign(
            &key,
            TxEip1559 {
                chain_id: CHAIN_ID,
                max_priority_fee_per_gas: 1,
                max_fee_per_gas: 10,
                gas_limit: 250_000, // Opening two storage slots costs 144,000 gas alone.
                to: TxKind::Call(target.into()),
                input: input.into(),
                ..Default::default()
            },
        ));
    }
    let mut state = FlatState::new();
    state.apply(0, &writes).expect("pre-state");
    let mut block = OrderedBlock {
        context: BlockContext {
            number: 5,
            timestamp: 1_700_000_000,
            time_nanos: 1_700_000_000_000_000_000,
            gas_limit: 30_000_000,
            chain_id: CHAIN_ID,
            coinbase: [0xd2; 20],
            base_fee: U256::from(7).to_be_bytes::<32>(),
            prevrandao: [1; 32],
            parent_hash: [2; 32],
            epoch: None,
            closing_epoch: None,
        },
        txs,
    };
    // Force the naive grouping too, to exercise withdrawal of tentative
    // versions even when the adaptive policy discovers the hidden edge.
    let check_naive = |block: &OrderedBlock, expected: &EngineOutput| {
        let txs = decode_block(&block.txs, &chain()).txs;
        let env = execution_env(&block.context);
        let state = FlatState::over(Arc::new(state.entries()), state.lattice().clone()).unwrap();
        for vm in [Interpreter::Revm, Interpreter::Evm2] {
            let engine = axion_blockstm::ExactRepair::with_mode(engine(vm), 19);
            let (out, stats) = engine
                .execute_with_stats(&env, &txs, &state, &NoNatives)
                .unwrap();
            assert_eq!(stats.chains, 5);
            assert_eq!(stats.action, 3);
            assert_eq!(out.outcomes, expected.outcomes);
            assert_eq!(out.changes, expected.changes);
        }
    };
    let full = engines_agree(&state, &block, "hidden shared slot").expect("full road");
    check_naive(&block, &full);
    assert_eq!(full.outcomes.len(), 160);
    for (j, out) in full.outcomes.iter().enumerate() {
        let Outcome::Executed(result) = out else {
            panic!("unexpected refusal at {j}: {out:?}");
        };
        assert_eq!(result.is_success(), j % 4 != 3);
        assert_eq!(
            U256::from_be_slice(result.output().expect("return or revert bytes")),
            U256::from(j + 1 - j / 4)
        );
    }
    let storage = &full.changes[&Address::from(target)].storage;
    assert_eq!(storage[&U256::ZERO], U256::from(120));
    for slot in 1..=5 {
        assert_eq!(storage[&U256::from(slot)], U256::from(24));
    }

    block.context.gas_limit = 3_000_000;
    let cut = engines_agree(&state, &block, "gas exhausted mid-component").expect("partial road");
    check_naive(&block, &cut);
    let boundary = cut
        .outcomes
        .iter()
        .position(|o| matches!(o, Outcome::Rejected(_)))
        .expect("gas exhaustion");
    assert!(boundary > 0);
    assert_eq!(&cut.outcomes[..boundary], &full.outcomes[..boundary]);
    assert!(cut.outcomes[boundary..]
        .iter()
        .all(|o| matches!(o, Outcome::Rejected(Refusal::GasLimitReached))));
}

#[test]
fn block_stm_matches_sequential_execution() {
    let chain = chain();
    let mut executed = 0;
    for seed in 0..400 {
        let Case { state, block } = case(seed);
        engines_agree(&state, &block, &format!("seed {seed}"));
        let mut sequential_state = state.clone();
        let sequential =
            execute_block(&mut sequential_state, &block, &chain).map_err(|e| format!("{e:?}"));
        for interpreter in INTERPRETERS {
            let engine = engine(interpreter);
            let case = format!("seed {seed} ({interpreter:?})");
            let mut based =
                FlatState::over(Arc::new(state.entries()), state.lattice().clone()).unwrap();
            assert_eq!(
                execute_block_with(&engine, &mut based, &block, &chain)
                    .map_err(|e| format!("{e:?}")),
                sequential,
                "{case}"
            );
            assert_eq!(based.checksum(), sequential_state.checksum(), "{case}");
            let sequential_rows = sequential_state.entries();
            for key in state.entries().keys().chain(sequential_rows.keys()) {
                let row = sequential_rows.get(key);
                assert_eq!(based.row(key).unwrap().as_deref(), row, "{case}");
            }
            for _ in 0..3 {
                let mut parallel_state = state.clone();
                let parallel = execute_block_with(&engine, &mut parallel_state, &block, &chain)
                    .map_err(|e| format!("{e:?}"));
                assert_eq!(parallel, sequential, "{case}");
                assert_eq!(
                    parallel_state.entries(),
                    sequential_state.entries(),
                    "{case}"
                );
            }
        }
        if let Ok(output) = &sequential {
            executed += output.receipts.iter().filter(|r| r.status).count();
        }
    }
    assert!(executed > 2_000, "only {executed} transactions succeeded");
}

#[test]
fn block_stm_runs_code_set_earlier_in_the_block() {
    let keys = (1..=4u8)
        .map(|i| SigningKey::from_slice(&[i; 32]).expect("key"))
        .collect::<Vec<_>>();
    let senders = keys.iter().map(address).collect::<Vec<_>>();
    let counter = [0xc0; 20];
    let mut writes = account_writes(counter, U256::ZERO, COUNTER);
    for sender in &senders {
        writes.extend(account_writes(
            *sender,
            U256::from(10u64).pow(U256::from(17)),
            &[],
        ));
    }
    let mut state = FlatState::new();
    state.apply(0, &writes).expect("pre-state");

    let call = |nonce, to: [u8; 20], input: Vec<u8>| TxEip1559 {
        chain_id: CHAIN_ID,
        nonce,
        max_priority_fee_per_gas: 1,
        max_fee_per_gas: 10,
        gas_limit: 150_000,
        to: TxKind::Call(to.into()),
        value: U256::ZERO,
        access_list: Default::default(),
        input: Bytes::from(input),
    };
    let created = Address::from(senders[0]).create(0);
    let authorization = Authorization {
        chain_id: U256::from(CHAIN_ID),
        address: counter.into(),
        nonce: 0,
    };
    let authorization = {
        let signature = ecdsa(&keys[3], authorization.signature_hash());
        authorization.into_signed(signature)
    };
    let delegate = TxEip7702 {
        chain_id: CHAIN_ID,
        nonce: 0,
        gas_limit: 100_000,
        max_fee_per_gas: 10,
        max_priority_fee_per_gas: 1,
        to: senders[2].into(),
        value: U256::ZERO,
        access_list: Default::default(),
        input: Bytes::new(),
        authorization_list: vec![authorization],
    };
    let delegate = {
        let signature = ecdsa(&keys[2], delegate.signature_hash());
        let mut raw = Vec::new();
        TxEnvelope::Eip7702(delegate.into_signed(signature)).encode_2718(&mut raw);
        raw
    };
    let block = OrderedBlock {
        context: BlockContext {
            number: 5,
            timestamp: 1_700_000_000,
            time_nanos: 1_700_000_000_000_000_000,
            gas_limit: 30_000_000,
            chain_id: CHAIN_ID,
            coinbase: [0xd2; 20],
            base_fee: U256::from(7).to_be_bytes::<32>(),
            prevrandao: [1; 32],
            parent_hash: [2; 32],
            epoch: None,
            closing_epoch: None,
        },
        txs: vec![
            sign(
                &keys[0],
                TxEip1559 {
                    to: TxKind::Create,
                    ..call(0, [0; 20], init_code(COUNTER))
                },
            ),
            sign(&keys[1], call(0, created.into(), Vec::new())),
            delegate,
            sign(&keys[1], call(1, senders[3], Vec::new())),
        ],
    };

    engines_agree(&state, &block, "code set earlier").expect("engines");
    let mut sequential_state = state.clone();
    let sequential = execute_block(&mut sequential_state, &block, &chain()).expect("sequential");
    assert!(sequential.receipts.iter().all(|r| r.status));
    let slot0 =
        |addr: &[u8; 20]| U256::from_be_bytes(sequential_state.storage(addr, &[0; 32]).unwrap());
    assert_eq!(slot0(&created.into()), U256::from(2));
    assert_eq!(slot0(&senders[3]), U256::from(1));
    for interpreter in INTERPRETERS {
        for _ in 0..20 {
            let mut parallel_state = state.clone();
            let parallel =
                execute_block_with(&engine(interpreter), &mut parallel_state, &block, &chain());
            assert_eq!(parallel.expect("parallel"), sequential);
            assert_eq!(parallel_state.entries(), sequential_state.entries());
        }
    }
}

#[test]
fn an_untouched_contract_coinbase_ends_alike_on_both_engines() {
    let coinbase = [0xcb; 20];
    let keys = [7u8, 8].map(|i| SigningKey::from_slice(&[i; 32]).expect("key"));
    let mut writes = account_writes(coinbase, U256::ZERO, &[0x00]);
    for key in &keys {
        writes.extend(account_writes(address(key), U256::from(10u64.pow(18)), &[]));
    }
    let mut state = FlatState::new();
    state.apply(0, &writes).expect("pre-state");
    let txs = keys
        .iter()
        .map(|key| {
            sign(
                key,
                TxEip1559 {
                    chain_id: CHAIN_ID,
                    nonce: 0,
                    max_priority_fee_per_gas: 1,
                    max_fee_per_gas: 8,
                    gas_limit: 21_000,
                    to: TxKind::Call(Address::repeat_byte(0x99)),
                    value: U256::from(1),
                    access_list: Default::default(),
                    input: Bytes::new(),
                },
            )
        })
        .collect();
    let block = OrderedBlock {
        context: BlockContext {
            number: 5,
            timestamp: 1_700_000_000,
            time_nanos: 1_700_000_000_000_000_000,
            gas_limit: 30_000_000,
            chain_id: CHAIN_ID,
            coinbase,
            base_fee: U256::from(7).to_be_bytes::<32>(),
            prevrandao: [1; 32],
            parent_hash: [2; 32],
            epoch: None,
            closing_epoch: None,
        },
        txs,
    };
    let sequential = engines_agree(&state, &block, "contract coinbase").expect("engines");
    let info = sequential.changes[&Address::from(coinbase)].info.as_ref();
    assert!(info.and_then(|info| info.code.as_ref()).is_some());
}
#[test]
fn a_destroyed_account_keeps_its_balance_on_every_engine() {
    let keys = [7u8, 8].map(|i| SigningKey::from_slice(&[i; 32]).expect("key"));
    let mut writes = Vec::new();
    for key in &keys {
        writes.extend(account_writes(address(key), U256::from(10u64.pow(18)), &[]));
    }
    let mut state = FlatState::new();
    state.apply(0, &writes).expect("pre-state");
    // A creation whose init code is SELFDESTRUCT(ADDRESS), and a transfer.
    let txs = [
        (TxKind::Create, vec![0x30, 0xff]),
        (TxKind::Call(Address::repeat_byte(0x99)), vec![]),
    ]
    .into_iter()
    .zip(&keys)
    .map(|((to, input), key)| {
        sign(
            key,
            TxEip1559 {
                chain_id: CHAIN_ID,
                nonce: 0,
                max_priority_fee_per_gas: 1,
                max_fee_per_gas: 8,
                gas_limit: 100_000,
                to,
                value: U256::from(1000),
                access_list: Default::default(),
                input: input.into(),
            },
        )
    })
    .collect();
    let block = OrderedBlock {
        context: BlockContext {
            number: 5,
            timestamp: 1_700_000_000,
            time_nanos: 1_700_000_000_000_000_000,
            gas_limit: 30_000_000,
            chain_id: CHAIN_ID,
            coinbase: [0xcb; 20],
            base_fee: U256::from(7).to_be_bytes::<32>(),
            prevrandao: [1; 32],
            parent_hash: [2; 32],
            epoch: None,
            closing_epoch: None,
        },
        txs,
    };
    let sequential = engines_agree(&state, &block, "destroyed account").expect("engines");
    let created = Address::from(address(&keys[0])).create(0);
    let info = sequential.changes[&created].info.as_ref();
    assert_eq!(info.map(|info| info.balance), Some(U256::from(1000)));
}

#[test]
fn balance_credit_overflow_halts_all_engines() {
    let coinbase = [0xee; 20];
    let recipient = Address::repeat_byte(0xdd);
    let destructor = Address::repeat_byte(0xcc);
    let keys: Vec<SigningKey> = (1u8..=2)
        .map(|seed| SigningKey::from_slice(&[seed; 32]).expect("key"))
        .collect();
    let senders: Vec<[u8; 20]> = keys.iter().map(address).collect();

    let make_state = |coinbase_bal: U256, recipient_bal: U256, destructor_bal: U256| {
        let mut writes = Vec::new();
        for sender in &senders {
            writes.extend(account_writes(*sender, U256::from(1_000_000_000u64), &[]));
        }
        if !coinbase_bal.is_zero() {
            writes.extend(account_writes(coinbase, coinbase_bal, &[]));
        }
        if !recipient_bal.is_zero() {
            writes.extend(account_writes(recipient.0 .0, recipient_bal, &[]));
        }
        if !destructor_bal.is_zero() {
            writes.extend(account_writes(destructor.0 .0, destructor_bal, DESTRUCTOR));
        }
        let mut state = FlatState::new();
        state.apply(0, &writes).expect("pre-state");
        state
    };

    let make_block = |base_fee: u64, txs: Vec<Vec<u8>>| OrderedBlock {
        context: BlockContext {
            number: 1,
            timestamp: 1_700_000_000,
            time_nanos: 1_700_000_000_000_000_000,
            gas_limit: 30_000_000,
            chain_id: CHAIN_ID,
            coinbase,
            base_fee: U256::from(base_fee).to_be_bytes::<32>(),
            prevrandao: [1; 32],
            parent_hash: [2; 32],
            epoch: None,
            closing_epoch: None,
        },
        txs,
    };

    let tx = |key: &SigningKey, to: Address, value: U256, max_fee: u128, tip: u128| {
        sign(
            key,
            TxEip1559 {
                chain_id: CHAIN_ID,
                nonce: 0,
                max_priority_fee_per_gas: tip,
                max_fee_per_gas: max_fee,
                gas_limit: 50_000,
                to: TxKind::Call(to),
                value,
                access_list: Default::default(),
                input: Bytes::new(),
            },
        )
    };

    // 1. Direct value transfer overflow.
    // 2. Base-fee credit overflow on coinbase.
    // 3. Tip credit overflow on coinbase (base_fee = 0).
    // 4. Parallel fee accumulation overflow in Block-STM (two txs, neither touching coinbase).
    // 5. SELFDESTRUCT balance transfer overflow to coinbase.
    let cases: Vec<(&str, FlatState, OrderedBlock)> = vec![
        (
            "value transfer",
            make_state(U256::ZERO, U256::MAX, U256::ZERO),
            make_block(
                0,
                vec![
                    tx(&keys[0], recipient, U256::from(1), 0, 0),
                    tx(&keys[1], Address::repeat_byte(0x01), U256::ZERO, 0, 0),
                ],
            ),
        ),
        (
            "base fee credit",
            make_state(U256::MAX, U256::ZERO, U256::ZERO),
            make_block(
                1,
                vec![
                    tx(&keys[0], Address::repeat_byte(0x01), U256::ZERO, 1, 0),
                    tx(&keys[1], Address::repeat_byte(0x02), U256::ZERO, 1, 0),
                ],
            ),
        ),
        (
            "tip credit",
            make_state(U256::MAX, U256::ZERO, U256::ZERO),
            make_block(
                0,
                vec![
                    tx(&keys[0], Address::repeat_byte(0x01), U256::ZERO, 1, 1),
                    tx(&keys[1], Address::repeat_byte(0x02), U256::ZERO, 1, 1),
                ],
            ),
        ),
        (
            "cumulative fee credit",
            make_state(U256::MAX - U256::from(21_000u64), U256::ZERO, U256::ZERO),
            make_block(
                1,
                vec![
                    tx(&keys[0], Address::repeat_byte(0x01), U256::ZERO, 1, 0),
                    tx(&keys[1], Address::repeat_byte(0x02), U256::ZERO, 1, 0),
                ],
            ),
        ),
        (
            "selfdestruct transfer",
            make_state(U256::MAX, U256::ZERO, U256::from(1)),
            make_block(
                0,
                vec![
                    tx(&keys[0], destructor, U256::ZERO, 0, 0),
                    tx(&keys[1], Address::repeat_byte(0x02), U256::ZERO, 0, 0),
                ],
            ),
        ),
    ];

    let chain = ChainSpec {
        chain_id: CHAIN_ID,
        forks: ForkSchedule::AMSTERDAM_AT_GENESIS,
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
    let engines: [(&str, &dyn Engine); 4] = [
        ("sequential", &Sequential),
        ("block-stm", &blockstm),
        ("evm2", &Evm2Sequential),
        ("evm2-block-stm", &evm2_blockstm),
    ];

    for (name, state, block) in cases {
        for (engine_name, engine) in engines {
            let mut s = state.clone();
            let err = execute_block_with(engine, &mut s, &block, &chain)
                .expect_err(&format!("{name} on {engine_name} must halt"));
            assert!(
                matches!(
                    err,
                    axion_executor::BlockError::Engine(EngineError::BalanceOverflow)
                ),
                "{name} on {engine_name}: expected BalanceOverflow, got {err:?}"
            );
        }
    }
}

#[test]
fn evm2_matches_sequential_refusals_and_halts() {
    let key = SigningKey::from_slice(&[7u8; 32]).expect("key");
    let sender = address(&key);
    let mut state = FlatState::new();
    let mut writes = account_writes(sender, U256::from(10u64).pow(U256::from(18)), &[]);
    // Contract that attempts SSTORE with <= 2300 gas left.
    let sstore = [0x60, 0x01, 0x60, 0x00, 0x55, 0x00];
    let target = [0xd0; 20];
    writes.extend(account_writes(target, U256::ZERO, &sstore));
    state.apply(0, &writes).expect("pre-state");

    let block = OrderedBlock {
        context: BlockContext {
            number: 1,
            timestamp: 1_700_000_000,
            time_nanos: 1_700_000_000_000_000_000,
            gas_limit: 30_000_000,
            chain_id: CHAIN_ID,
            coinbase: [0xee; 20],
            base_fee: U256::from(7).to_be_bytes::<32>(),
            prevrandao: [1; 32],
            parent_hash: [2; 32],
            epoch: None,
            closing_epoch: None,
        },
        txs: vec![
            // 1. Intrinsic gas too low (gas_limit 20_000 < 21_000).
            sign(
                &key,
                TxEip1559 {
                    chain_id: CHAIN_ID,
                    nonce: 0,
                    max_priority_fee_per_gas: 0,
                    max_fee_per_gas: 7,
                    gas_limit: 20_000,
                    to: TxKind::Call(Address::from(target)),
                    value: U256::ZERO,
                    access_list: Default::default(),
                    input: Bytes::new(),
                },
            ),
            // 2. CREATE whose init code ends in STOP.
            sign(
                &key,
                TxEip1559 {
                    chain_id: CHAIN_ID,
                    nonce: 0,
                    max_priority_fee_per_gas: 0,
                    max_fee_per_gas: 7,
                    gas_limit: 100_000,
                    to: TxKind::Create,
                    value: U256::ZERO,
                    access_list: Default::default(),
                    input: Bytes::from_static(&[0x00]),
                },
            ),
            // 3. SSTORE with <= 2300 gas remaining -> ReentrancySentryOOG.
            sign(
                &key,
                TxEip1559 {
                    chain_id: CHAIN_ID,
                    nonce: 1,
                    max_priority_fee_per_gas: 0,
                    max_fee_per_gas: 7,
                    gas_limit: 22_000,
                    to: TxKind::Call(Address::from(target)),
                    value: U256::ZERO,
                    access_list: Default::default(),
                    input: Bytes::new(),
                },
            ),
            // 4. Priority fee above the max fee.
            sign(
                &key,
                TxEip1559 {
                    chain_id: CHAIN_ID,
                    nonce: 2,
                    max_priority_fee_per_gas: 8,
                    max_fee_per_gas: 7,
                    gas_limit: 21_000,
                    to: TxKind::Call(Address::from(target)),
                    value: U256::ZERO,
                    access_list: Default::default(),
                    input: Bytes::new(),
                },
            ),
        ],
    };
    let output = engines_agree(
        &state,
        &block,
        "halt, create stop, intrinsic gas, priority fee",
    )
    .expect("engines");
    let [intrinsic, create, sentry, priority] = output.outcomes.as_slice() else {
        panic!("4 outcomes: {:?}", output.outcomes);
    };
    assert!(
        matches!(
            intrinsic,
            Outcome::Rejected(Refusal::Invalid(
                InvalidTransaction::CallGasCostMoreThanGasLimit {
                    initial_gas: 21_000,
                    gas_limit: 20_000,
                }
            ))
        ),
        "{intrinsic:?}"
    );
    assert!(
        matches!(
            create,
            Outcome::Executed(ExecutionResult::Success {
                reason: SuccessReason::Return,
                ..
            })
        ),
        "{create:?}"
    );
    assert!(
        matches!(
            sentry,
            Outcome::Executed(ExecutionResult::Halt {
                reason: HaltReason::OutOfGas(OutOfGasError::ReentrancySentry),
                ..
            })
        ),
        "{sentry:?}"
    );
    assert!(
        matches!(
            priority,
            Outcome::Rejected(Refusal::Invalid(
                InvalidTransaction::PriorityFeeGreaterThanMaxFee
            ))
        ),
        "{priority:?}"
    );
}

#[cfg(feature = "exact-repair")]
#[test]
fn private_slots_merge_reads_and_reject_cross_lane_reads() {
    // All workers first read slot[arg1], then increment and return
    // slot[arg0]. A late alias only affects the reader, never its writes.
    let code = hex!("60243554506004358054600101805f52905560205ff3");
    for alias in [false, true] {
        let (state, txs, env) = keyed_selectors(&code, false, true, |i| {
            let other = if alias && i > 80 { 1 + (i + 1) % 4 } else { 77 };
            [1 + i % 4, other]
        });
        let env = Env {
            gas_limit: 30_000_000,
            ..env
        };
        let oracle = Sequential.execute(&env, &txs, &state, &NoNatives).unwrap();
        for mode in [48, 49, 50, 51, 52] {
            let strategy = axion_blockstm::ExactRepair::with_mode(engine(Interpreter::Revm), mode);
            let (out, stats) = strategy
                .execute_with_stats(&env, &txs, &state, &NoNatives)
                .unwrap();
            assert_same_effects(&state, &out, &oracle, "private read", "replay");
            if matches!(mode, 50..=52) {
                assert_eq!(stats.discarded > 0, alias);
                assert_eq!(stats.route == mode, !alias);
            }
        }
    }
}

#[cfg(feature = "exact-repair")]
#[test]
fn private_slots_discard_before_fee_publication_on_refusal_or_miner_read() {
    for miner in [false, true] {
        // A late transaction exceeds remaining gas. Alternatively add a
        // COINBASE BALANCE read to an otherwise eligible increment.
        let code = if miner {
            hex!("4131506004358054600101805f52905560205ff3").to_vec()
        } else {
            hex!("6004358054600101805f52905560205ff3").to_vec()
        };
        let (state, txs, mut env) = keyed_selectors(&code, false, true, |i| [1 + i % 4, 9]);
        if miner {
            env.gas_limit = 30_000_000;
        } else {
            env.gas_limit = 8_450_000;
        }
        let oracle = Sequential.execute(&env, &txs, &state, &NoNatives).unwrap();
        for mode in [50, 51, 52] {
            let strategy = axion_blockstm::ExactRepair::with_mode(engine(Interpreter::Revm), mode);
            let (out, stats) = strategy
                .execute_with_stats(&env, &txs, &state, &NoNatives)
                .unwrap();
            assert_same_effects(&state, &out, &oracle, "private abort", "replay");
            assert_ne!(stats.route, mode);
            assert!(stats.discarded > 0);
            if !miner {
                assert!(matches!(
                    out.outcomes[44],
                    Outcome::Rejected(Refusal::GasLimitReached)
                ));
            }
        }
    }
}

#[cfg(feature = "exact-repair")]
#[test]
fn private_cache_retrains_after_a_write_alias_and_expires_after_seven_uses() {
    // The first field determines writes until a branch starts writing
    // the second. The old partition then sends the same slot to many lanes.
    let code = hex!("601460043511600f576004356013565b6024355b8054600101805f52905560205ff3");
    let first = keyed_selectors(&code, false, true, |i| [1 + i % 4, 9 + i % 3]);
    let second = keyed_selectors(&code, false, true, |i| [32 + i % 4, 9 + i % 3]);
    let strategy = axion_blockstm::ExactRepair::with_mode(engine(Interpreter::Revm), 51);
    for step in 0..=11 {
        let (state, txs, env) = if step < 9 { &first } else { &second };
        let env = Env {
            gas_limit: 30_000_000,
            ..*env
        };
        let oracle = Sequential.execute(&env, txs, state, &NoNatives).unwrap();
        let (out, st) = strategy
            .execute_with_stats(&env, txs, state, &NoNatives)
            .unwrap();
        assert_same_effects(state, &out, &oracle, "private cache", "changed key");
        assert_eq!(st.projection, if step < 10 { 1 } else { 2 });
        match step {
            0 | 8 | 10 => assert_eq!((st.ordered, st.refit, st.route), (20, 1, 51)),
            9 => {
                assert_eq!((st.discarded, st.miss), (128, 1));
                assert_ne!(st.route, 51);
            }
            _ => assert_eq!(
                (st.ordered, st.verified, st.route, st.discarded),
                (0, 128, 51, 0)
            ),
        }
    }
}

#[cfg(feature = "exact-repair")]
#[test]
fn private_cache_rejects_history_reads_even_without_a_foreign_account_load() {
    // At block 5, BLOCKHASH(3) reads the history contract directly
    // through storage(). No foreign basic() call guards this access.
    let code = hex!("600340506004358054600101805f52905560205ff3");
    let (state, txs, mut env) = keyed_selectors(&code, false, true, |i| [1 + i % 4, 9]);
    env.gas_limit = 30_000_000;
    let oracle = Sequential.execute(&env, &txs, &state, &NoNatives).unwrap();
    let strategy = axion_blockstm::ExactRepair::with_mode(engine(Interpreter::Revm), 51);
    for step in 0..3 {
        let (out, st) = strategy
            .execute_with_stats(&env, &txs, &state, &NoNatives)
            .unwrap();
        assert_same_effects(&state, &out, &oracle, "private history", "replay");
        assert_ne!(st.route, 51);
        assert!(st.discarded > 0);
        assert_eq!(st.retried, 0);
        if step == 1 {
            assert_eq!((st.ordered, st.miss), (0, 1));
        } else {
            assert_eq!((st.ordered, st.refit), (20, 1));
        }
    }
}

#[cfg(feature = "exact-repair")]
#[test]
fn private_components_check_the_actual_slots_even_with_a_single_selector() {
    // TIMESTAMP makes the static estimate abstain. A diagnostic within
    // each group sees a chain in both cases. The second program ignores
    // the group key and makes all four chains increment the same slot.
    for alias in [false, true] {
        let code = if alias {
            hex!("42505f8054600101805f52905560205ff3").to_vec()
        } else {
            hex!("42506004358054600101805f52905560205ff3").to_vec()
        };
        let (state, txs, mut env) = keyed_calls(&code, false, |i| [1 + i % 4, 9]);
        env.gas_limit = 30_000_000;
        let oracle = Sequential.execute(&env, &txs, &state, &NoNatives).unwrap();
        let strategy = axion_blockstm::ExactRepair::with_mode(engine(Interpreter::Revm), 52);
        for _ in 0..2 {
            let (out, st) = strategy
                .execute_with_stats(&env, &txs, &state, &NoNatives)
                .unwrap();
            assert_same_effects(&state, &out, &oracle, "private components", "replay");
            assert_eq!((st.chains, st.linked), (4, 128));
            assert_eq!(st.route == 52, !alias);
            assert_eq!(st.discarded, if alias { 128 } else { 0 });
        }
        if !alias {
            env.gas_limit = 8_450_000;
            let oracle = Sequential.execute(&env, &txs, &state, &NoNatives).unwrap();
            let (out, st) = strategy
                .execute_with_stats(&env, &txs, &state, &NoNatives)
                .unwrap();
            assert_same_effects(&state, &out, &oracle, "private gas", "replay");
            assert_ne!(st.route, 52);
            assert_eq!(st.discarded, 128);
            assert!(matches!(
                out.outcomes[44],
                Outcome::Rejected(Refusal::GasLimitReached)
            ));
        }
    }
}
