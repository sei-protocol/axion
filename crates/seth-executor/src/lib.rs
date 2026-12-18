//! Executes one ordered road block of raw Ethereum transactions against the
//! FlatKV state and produces the receipts and the state hash (chapter 03,
//! TARGET [Giga]).

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;
use std::ops::Bound::{Included, Unbounded};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use alloy_primitives::{keccak256, map, Address, Bloom, Bytes, B256, U256};
use rayon::prelude::*;
use revm::state::Bytecode;
#[cfg(feature = "pq")]
use seth_engine::pq::Registry;
use seth_engine::{
    effective_gas_price, AccountChange, Engine, EngineOutput, Env, Natives, Outcome, Overlay,
    PreState, Sequential,
};
use seth_evm_tx::{check_chain_id, decode_with, TxError};
use seth_lthash::LtHash;
#[cfg(feature = "pq")]
pub use seth_sip5::REGISTRY;
use seth_state_layout::{balance_key, code_hash_key, code_key, flat, nonce_key, storage_key};
use seth_types::{BlockContext, OrderedBlock};

#[cfg(feature = "pq")]
mod authorization;
mod cut;
mod state;

pub use revm::state::AccountInfo;
pub use seth_engine::{NoNatives, Refusal, Rejection, SpecId, StateReadError};
pub use seth_evm_tx::{DecodedTx, Path, Signed, RECOVERED};

// Below these sizes, sender recovery and lattice hashing stay on the
// calling thread, where they cost less than waking the thread pool.
const PARALLEL_TXS: usize = 2;
const PARALLEL_WRITES: usize = 32;

/// Executor configuration for the Giga EVM-only state transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainSpec {
    pub chain_id: u64,
    pub spec: SpecId,
    /// The height from which a batch is authorized: never, when `None`.
    pub h_batch: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Log {
    pub address: [u8; 20],
    pub topics: Vec<[u8; 32]>,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Receipt {
    pub tx_type: u8,
    pub status: bool,
    pub gas_used: u64,
    pub cumulative_gas_used: u64,
    pub effective_gas_price: U256,
    pub logs: Vec<Log>,
    pub bloom: [u8; 256],
    pub tx_hash: [u8; 32],
    pub tx_index: u64,
    pub sender: [u8; 20],
    pub contract_address: Option<[u8; 20]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockOutput {
    /// The receipts of the executed transactions, in block order.
    pub receipts: Vec<Receipt>,
    /// The position in the block of the transaction of each receipt.
    pub txs: Vec<usize>,
    pub gas_used: u64,
    pub writes: Vec<flat::Write>,
    pub evm_lattice: [u8; 32],
    /// The transactions the block rejected without running them, in order.
    pub rejected: Vec<Rejected>,
}

impl BlockOutput {
    /// Takes the executed transactions out of the block's `txs`, in receipt order.
    pub fn take_executed<T: Default>(&self, txs: &mut [T]) -> Vec<T> {
        self.txs
            .iter()
            .map(|&position| std::mem::take(&mut txs[position]))
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InvalidTx {
    Decode(String),
    WrongChainId {
        have: u64,
        want: u64,
    },
    FeeCapBelowBaseFee {
        fee_cap: Box<U256>,
        base_fee: Box<U256>,
    },
    Ethereum(String),
}

#[derive(Debug)]
pub enum BlockError {
    ZeroGasLimit,
    InvalidTx {
        index: usize,
        tx_hash: Option<[u8; 32]>,
        reason: InvalidTx,
    },
    Internal(String),
    State(StateReadError),
    Engine(seth_engine::EngineError),
}

impl From<StateReadError> for BlockError {
    fn from(error: StateReadError) -> Self {
        Self::State(error)
    }
}

impl fmt::Display for BlockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::State(error) => error.fmt(f),
            Self::Engine(error) => error.fmt(f),
            Self::Internal(message) => f.write_str(message),
            _ => write!(f, "{self:?}"),
        }
    }
}

impl std::error::Error for BlockError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::State(error) => Some(error),
            Self::Engine(error) => Some(error),
            _ => None,
        }
    }
}

/// Executes `block` with the [`Sequential`] reference engine.
pub fn execute_block(
    state: &mut FlatState,
    block: &OrderedBlock,
    chain: &ChainSpec,
) -> Result<BlockOutput, BlockError> {
    execute_block_with(&Sequential, state, block, chain)
}

/// Executes `block` with `engine`. On error the state is unchanged.
pub fn execute_block_with(
    engine: &dyn Engine,
    state: &mut FlatState,
    block: &OrderedBlock,
    chain: &ChainSpec,
) -> Result<BlockOutput, BlockError> {
    execute_block_over(engine, &NoNatives, state, &|_| None, block, chain)
}

/// [`execute_block_with`], where an account with no state reads as `absent`
/// says instead of as empty.
pub fn execute_block_over(
    engine: &dyn Engine,
    natives: &dyn Natives,
    state: &mut FlatState,
    absent: &Absent,
    block: &OrderedBlock,
    chain: &ChainSpec,
) -> Result<BlockOutput, BlockError> {
    let planned = plan_block(engine, natives, state, absent, block, chain)?;
    state.apply(block.context.number, &planned.writes)?;
    Ok(BlockOutput {
        receipts: planned.receipts,
        txs: planned.txs,
        gas_used: planned.gas_used,
        evm_lattice: state.checksum(),
        writes: planned.writes,
        rejected: planned.rejected,
    })
}

/// A block's receipts and `evm` store writes, not yet applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Planned {
    pub receipts: Vec<Receipt>,
    /// The position in the block of the transaction of each receipt.
    pub txs: Vec<usize>,
    pub gas_used: u64,
    pub writes: Vec<flat::Write>,
    /// The transactions the block rejected without running them, in order.
    pub rejected: Vec<Rejected>,
}

/// A transaction a block rejected without running it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rejected {
    pub hash: [u8; 32],
    pub sender: [u8; 20],
    pub nonce: u64,
    pub gas_limit: u64,
    pub refusal: Refusal,
}

/// Executes `block` on `state` without changing it.
pub fn plan_block(
    engine: &dyn Engine,
    natives: &dyn Natives,
    state: &FlatState,
    absent: &Absent,
    block: &OrderedBlock,
    chain: &ChainSpec,
) -> Result<Planned, BlockError> {
    let decoded = decode_block(&block.txs, chain)?;
    plan_decoded(
        engine,
        natives,
        state.view(),
        absent,
        &block.context,
        &decoded,
        chain,
    )
}

/// Decodes a block's transactions and recovers their senders, which needs
/// no state, so it can run before the block's turn to execute.
pub fn decode_block(txs: &[Vec<u8>], chain: &ChainSpec) -> Result<Vec<DecodedTx>, BlockError> {
    decode_block_with(txs, chain, Path::Block, &|_| None)
}

/// [`decode_block`], taking each sender `known` has for a transaction's hash
/// instead of recovering it.
pub fn decode_block_with(
    txs: &[Vec<u8>],
    chain: &ChainSpec,
    path: Path,
    known: &(dyn Fn(&[u8; 32]) -> Option<[u8; 20]> + Sync),
) -> Result<Vec<DecodedTx>, BlockError> {
    let decode_one = |(index, raw): (usize, &Vec<u8>)| decode_tx(index, raw, chain, path, known);
    if txs.len() < PARALLEL_TXS {
        txs.iter().enumerate().map(decode_one).collect()
    } else {
        txs.par_iter().enumerate().map(decode_one).collect()
    }
}

/// Decodes a transaction offered for blocks at up to `base_fee`, refusing
/// one that would make a block invalid or whose fee cap is below `base_fee`.
pub fn admit(raw: &[u8], chain: &ChainSpec, base_fee: U256) -> Result<DecodedTx, BlockError> {
    let tx = decode_tx(0, raw, chain, Path::Admission, &|_| None)?;
    check_fee_cap(&tx, base_fee)?;
    Ok(tx)
}

/// [`admit`] for a transaction already decoded, so its sender is not
/// recovered again.
pub fn admit_decoded(
    tx: DecodedTx,
    chain: &ChainSpec,
    base_fee: U256,
) -> Result<DecodedTx, BlockError> {
    let tx = validate_decoded(0, tx, chain)?;
    check_fee_cap(&tx, base_fee)?;
    Ok(tx)
}

/// SIP-5 authorization of a block's transactions.
#[derive(Default)]
struct Authorization {
    /// Why SIP-5 refuses each, `None` for one it permits; empty when it
    /// permits all.
    refused: Vec<Option<&'static str>>,
    whole: Vec<Vec<usize>>,
}

/// Executes a block of transactions [`decode_block`] decoded on `state`
/// without changing it.
pub fn plan_decoded(
    engine: &dyn Engine,
    natives: &dyn Natives,
    state: View<'_>,
    absent: &Absent,
    context: &BlockContext,
    decoded: &[DecodedTx],
    chain: &ChainSpec,
) -> Result<Planned, BlockError> {
    plan_input(
        engine,
        natives,
        state,
        absent,
        context,
        Input::Ordered(decoded),
        chain,
    )
}

/// Authorize a cut before resolving nonce conflicts. Transaction positions
/// in the plan refer to the original cut, not the candidate or execution order.
pub fn plan_cut(
    engine: &dyn Engine,
    natives: &dyn Natives,
    state: View<'_>,
    absent: &Absent,
    context: &BlockContext,
    decoded: Vec<DecodedTx>,
    chain: &ChainSpec,
) -> Result<(Planned, seth_ordering::Removed), BlockError> {
    let mut cut = cut::Cut::new(decoded);
    let mut plan = plan_input(
        engine,
        natives,
        state,
        absent,
        context,
        Input::Cut(&mut cut),
        chain,
    )?;
    for position in &mut plan.txs {
        *position = cut.positions[*position];
    }
    Ok((plan, cut.removed))
}

enum Input<'a> {
    Ordered(&'a [DecodedTx]),
    Cut(&'a mut cut::Cut),
}

impl Input<'_> {
    fn txs(&self) -> &[DecodedTx] {
        match self {
            Self::Ordered(txs) => txs,
            Self::Cut(cut) => &cut.txs,
        }
    }

    /// Save refusals before ordering removes those transactions from the cut.
    /// Already ordered input keeps its original slots through execution.
    fn order(
        &mut self,
        state: View<'_>,
        base_fee: U256,
        auth: &mut Authorization,
    ) -> Result<Vec<Rejected>, BlockError> {
        let mut denied = Vec::new();
        if let Input::Cut(cut) = self {
            for (tx, reason) in cut.txs.iter().zip(&auth.refused) {
                if let Some(why) = reason {
                    denied.push(Rejected {
                        hash: tx.hash,
                        sender: tx.sender,
                        nonce: tx.nonce(),
                        gas_limit: tx.gas_limit(),
                        refusal: Refusal::Unauthorized(why),
                    });
                }
            }
            cut.order(state, base_fee, auth)?;
        }
        Ok(denied)
    }
}

#[cfg(not(feature = "pq"))]
pub const REGISTRY: Address =
    alloy_primitives::address!("0000000000000000000000000000000000005105");

/// Slot zero stores the registration height plus one, even for height zero.
/// Check resumed state as well as genesis before starting a node.
pub fn require_classical_state(state: View<'_>) -> Result<(), BlockError> {
    let height = state
        .storage(&REGISTRY.into_array(), &[0; 32])
        .map_err(|e| BlockError::Engine(seth_engine::EngineError::State(e)))?;
    if height != [0; 32] {
        return Err(BlockError::Internal(
            "SIP-5 registry requires a build with --features pq".into(),
        ));
    }
    Ok(())
}

fn plan_input(
    engine: &dyn Engine,
    natives: &dyn Natives,
    state: View<'_>,
    absent: &Absent,
    context: &BlockContext,
    mut input: Input<'_>,
    chain: &ChainSpec,
) -> Result<Planned, BlockError> {
    let env = environment(context, chain)?;
    let pre = WithAbsent { state, absent };
    #[cfg(not(feature = "pq"))]
    require_classical_state(state)?;
    #[cfg(feature = "pq")]
    let active = authorization::active(&pre, input.txs())?;
    #[cfg(feature = "pq")]
    let natives: &dyn Natives = &Registry::new(natives, active);
    let begun = seth_engine::begin_block(&env, &pre, natives).map_err(BlockError::Engine)?;
    let start = Overlay {
        base: &pre,
        changes: &begun,
    };
    #[cfg(feature = "pq")]
    let mut auth = authorization::authorize(&mut input, &env, &start, chain.h_batch, active)?;
    #[cfg(not(feature = "pq"))]
    let mut auth = Authorization::default();
    let mut denied = input.order(state, env.base_fee, &mut auth)?;
    let decoded = input.txs();
    let mut output = execute_authorized(engine, &env, decoded, &start, natives, &auth.refused)?;
    let changes = seth_engine::merge(begun, std::mem::take(&mut output.changes));
    let over = Overlay {
        base: &pre,
        changes: &changes,
    };
    if output.outcomes.len() != decoded.len() {
        return Err(BlockError::Internal(
            "engine returned the wrong number of outcomes".to_owned(),
        ));
    }
    let ended = seth_engine::end_block(&env, &over, natives, &[]).map_err(BlockError::Engine)?;
    output.changes = seth_engine::merge(changes, ended);

    // Positions count refusals too. Receipt indices count only executed transactions.
    let cumulative_gas = output
        .outcomes
        .iter()
        .scan(0u64, |cumulative, outcome| {
            if let Outcome::Executed(result) = outcome {
                *cumulative = cumulative.saturating_add(result.tx_gas_used());
            }
            Some(*cumulative)
        })
        .collect::<Vec<_>>();
    let cumulative = cumulative_gas.last().copied().unwrap_or(0);
    let executed: Vec<_> = output
        .outcomes
        .iter()
        .enumerate()
        .filter_map(|(position, outcome)| match outcome {
            Outcome::Executed(result) => Some((position, result)),
            Outcome::Rejected(_) => None,
        })
        .collect();
    let to_receipt = |(index, &(position, result)): (usize, &(usize, _))| {
        let tx = &decoded[position];
        let effective = effective_gas_price(tx, env.base_fee);
        receipt(
            tx,
            index as u64,
            cumulative_gas[position],
            effective,
            result,
        )
    };
    let receipts: Vec<_> = if executed.len() < PARALLEL_TXS {
        executed.iter().enumerate().map(to_receipt).collect()
    } else {
        executed.par_iter().enumerate().map(to_receipt).collect()
    };
    let txs = executed.iter().map(|&(position, _)| position).collect();
    let mut rejected = rejected(decoded, &output.outcomes);
    rejected.append(&mut denied);
    let writes = diff_writes(state, absent, &output.changes)?;
    rayon::spawn(move || drop(output));
    Ok(Planned {
        receipts,
        txs,
        gas_used: cumulative,
        writes,
        rejected,
    })
}

fn environment(context: &BlockContext, chain: &ChainSpec) -> Result<Env, BlockError> {
    if context.gas_limit == 0 {
        return Err(BlockError::ZeroGasLimit);
    }
    Ok(Env {
        chain_id: chain.chain_id,
        spec: chain.spec,
        number: context.number,
        timestamp: context.timestamp,
        time_nanos: context.time_nanos,
        gas_limit: context.gas_limit,
        coinbase: Address::from(context.coinbase),
        base_fee: U256::from_be_slice(&context.base_fee),
        prevrandao: B256::from(context.prevrandao),
        parent_hash: B256::from(context.parent_hash),
        epoch: context.epoch,
        closing_epoch: context.closing_epoch,
    })
}

fn execute_authorized(
    engine: &dyn Engine,
    env: &Env,
    decoded: &[DecodedTx],
    start: &dyn PreState,
    natives: &dyn Natives,
    refused: &[Option<&'static str>],
) -> Result<EngineOutput, BlockError> {
    if refused.iter().all(Option::is_none) {
        engine.execute(env, decoded, start, natives)
    } else {
        // The engines run only what SIP-5 permits. A refusal is the rare
        // case, so it alone pays for copying the rest.
        let permitted: Vec<DecodedTx> = decoded
            .iter()
            .zip(refused)
            .filter(|(_, refused)| refused.is_none())
            .map(|(tx, _)| tx.clone())
            .collect();
        engine
            .execute(env, &permitted, start, natives)
            .map(|mut output| {
                let mut ran = std::mem::take(&mut output.outcomes).into_iter();
                output.outcomes = refused
                    .iter()
                    .filter_map(|refused| match refused {
                        Some(why) => Some(Outcome::Rejected(Refusal::Unauthorized(why))),
                        None => ran.next(),
                    })
                    .collect();
                output
            })
    }
    .map_err(BlockError::Engine)
}

fn validate_decoded(
    index: usize,
    tx: DecodedTx,
    chain: &ChainSpec,
) -> Result<DecodedTx, BlockError> {
    if let Err(error) = check_chain_id(&tx, chain.chain_id) {
        return Err(invalid(
            index,
            &tx,
            match error {
                TxError::ChainIdMismatch { actual, .. } => InvalidTx::WrongChainId {
                    have: actual,
                    want: chain.chain_id,
                },
                other => InvalidTx::Decode(other.to_string()),
            },
        ));
    }
    if !matches!(tx.tx_type(), 0 | 1 | 2 | 4) {
        #[cfg(feature = "pq")]
        if matches!(tx.tx_type(), 0x70..=0x73 | seth_sip5::PQ_RELAY_TX_TYPE) {
            return Ok(tx);
        }
        return Err(unsupported_type(index, &tx));
    }
    Ok(tx)
}

fn decode_tx(
    index: usize,
    raw: &[u8],
    chain: &ChainSpec,
    path: Path,
    known: &dyn Fn(&[u8; 32]) -> Option<[u8; 20]>,
) -> Result<DecodedTx, BlockError> {
    let tx = decode_with(raw, path, known).map_err(|error| BlockError::InvalidTx {
        index,
        tx_hash: None,
        reason: InvalidTx::Decode(error.to_string()),
    })?;
    validate_decoded(index, tx, chain)
}

fn check_fee_cap(tx: &DecodedTx, base_fee: U256) -> Result<(), BlockError> {
    let fee_cap = U256::from(tx.max_fee_per_gas());
    if fee_cap < base_fee {
        return Err(invalid(
            0,
            tx,
            InvalidTx::FeeCapBelowBaseFee {
                fee_cap: Box::new(fee_cap),
                base_fee: Box::new(base_fee),
            },
        ));
    }
    Ok(())
}

/// Why a block is not valid whose transaction `index` is `tx`, of a type the
/// chain does not have.
pub fn unsupported_type(index: usize, tx: &DecodedTx) -> BlockError {
    let reason = format!("unsupported transaction type {}", tx.tx_type());
    invalid(index, tx, InvalidTx::Decode(reason))
}

fn invalid(index: usize, tx: &DecodedTx, reason: InvalidTx) -> BlockError {
    BlockError::InvalidTx {
        index,
        tx_hash: Some(tx.hash),
        reason,
    }
}

/// The transactions of `decoded` that `outcomes` rejected.
fn rejected(decoded: &[DecodedTx], outcomes: &[Outcome]) -> Vec<Rejected> {
    decoded
        .iter()
        .zip(outcomes)
        .filter_map(|(tx, outcome)| match outcome {
            Outcome::Rejected(refusal) => Some(Rejected {
                hash: tx.hash,
                sender: tx.sender,
                nonce: tx.nonce(),
                gas_limit: tx.gas_limit(),
                refusal: refusal.clone(),
            }),
            Outcome::Executed(_) => None,
        })
        .collect()
}

fn receipt(
    tx: &DecodedTx,
    index: u64,
    cumulative: u64,
    effective: U256,
    result: &revm::context::result::ExecutionResult,
) -> Receipt {
    let logs = result
        .logs()
        .iter()
        .map(|log| Log {
            address: log.address.into_array(),
            topics: log.topics().iter().map(|topic| topic.0).collect(),
            data: log.data.data.to_vec(),
        })
        .collect::<Vec<_>>();
    let mut bloom = Bloom::ZERO;
    for log in result.logs() {
        bloom.accrue_log(log);
    }
    Receipt {
        tx_type: tx.tx_type(),
        status: result.is_success(),
        gas_used: result.tx_gas_used(),
        cumulative_gas_used: cumulative,
        effective_gas_price: effective,
        logs,
        bloom: *bloom.0,
        tx_hash: tx.hash,
        tx_index: index,
        sender: tx.sender,
        contract_address: tx
            .to()
            .is_none()
            .then(|| Address::from(tx.sender).create(tx.nonce()).into_array()),
    }
}

#[cfg(test)]
mod tests;
