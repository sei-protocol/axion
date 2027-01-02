//! Executes one ordered road block of raw Ethereum transactions against the
//! FlatKV state and produces the receipts and the state hash (chapter 03,
//! TARGET [Giga]).

use std::fmt;

use alloy_primitives::{keccak256, Address, Bloom, B256, U256};
use axion_engine::{
    effective_gas_price, BlockFees, Engine, EngineOutput, Env, Natives, Outcome, Overlay, PreState,
    Sequential,
};
use axion_evm_tx::{check_chain_id, decode_with, TxError};
use axion_state_layout::flat;
pub use axion_state_layout::registry::{ParameterWords as RegistryParameterWords, REGISTRY};
use axion_types::{BlockContext, OrderedBlock};
#[cfg(feature = "pq")]
use pq::Registry;
use rayon::prelude::*;

#[cfg(feature = "pq")]
mod authorization;
mod cut;
#[cfg(feature = "pq")]
pub mod pq;

use axion_flat_state::{diff_compact, diff_staged, diff_writes, FlatStateError, WithAbsent};

pub use axion_engine::{
    ForkSchedule, Log, NoNatives, Receipt, Refusal, Rejection, SpecId, StateReadError,
};
pub use axion_evm_tx::{DecodedTx, Path, Signed, RECOVERED};
pub use axion_flat_state::{
    Absent, EvmWrites, FlatState, Layer, Pending, Prior, Row, RowChange, Rows, SharedChange,
    SharedKey, SharedRow, StagedEvm, View, Visit, VisitError,
};
pub use revm::state::AccountInfo;

// Below this size, sender recovery stays on the calling thread, where it costs
// less than waking the thread pool.
const PARALLEL_TXS: usize = 2;

/// Executor configuration for the Giga EVM-only state transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainSpec {
    pub chain_id: u64,
    pub forks: ForkSchedule,
    /// The height from which a batch is authorized: never, when `None`.
    pub h_batch: Option<u64>,
}

impl ChainSpec {
    /// Resolves the active EVM fork for a block at `timestamp` (Unix seconds).
    #[inline]
    pub const fn spec_at(&self, timestamp: u64) -> SpecId {
        self.forks.spec_at(timestamp)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockOutput<W = Vec<flat::Write>> {
    /// The receipts of the executed transactions, in block order.
    pub receipts: Vec<Receipt>,
    /// The position in the block of the transaction of each receipt.
    pub txs: Vec<usize>,
    pub gas_used: u64,
    pub writes: W,
    pub evm_lattice: [u8; 32],
    /// The transactions the block rejected without running them, in order.
    pub rejected: Vec<Rejected>,
}

impl<W> BlockOutput<W> {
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

/// A transaction of a committed block that no block may hold, which the block
/// drops before it orders the rest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dropped {
    /// The position in the block.
    pub index: usize,
    /// `None` when the bytes do not decode.
    pub tx_hash: Option<[u8; 32]>,
    pub reason: InvalidTx,
}

impl From<Dropped> for BlockError {
    fn from(tx: Dropped) -> Self {
        Self::InvalidTx {
            index: tx.index,
            tx_hash: tx.tx_hash,
            reason: tx.reason,
        }
    }
}

/// The transactions of a committed block.
#[derive(Debug, Default)]
pub struct DecodedTxs {
    /// Those the block executes or rejects, in the order of the block.
    pub txs: Vec<DecodedTx>,
    /// The rest, in the order of the block.
    pub dropped: Vec<Dropped>,
}

impl DecodedTxs {
    /// The position in the block of each of `txs`, or `None` when nothing was
    /// dropped and each has its own.
    fn positions(&self) -> Option<Vec<usize>> {
        let mut dropped = self.dropped.iter().map(|tx| tx.index).peekable();
        dropped.peek()?;
        let all = 0..self.txs.len() + self.dropped.len();
        Some(
            all.filter(|index| dropped.next_if_eq(index).is_none())
                .collect(),
        )
    }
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
    Engine(axion_engine::EngineError),
}

impl From<StateReadError> for BlockError {
    fn from(error: StateReadError) -> Self {
        Self::State(error)
    }
}

impl From<FlatStateError> for BlockError {
    fn from(error: FlatStateError) -> Self {
        match error {
            FlatStateError::Internal(message) => Self::Internal(message),
            FlatStateError::State(error) => Self::State(error),
        }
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
pub struct Planned<W = Vec<flat::Write>> {
    pub receipts: Vec<Receipt>,
    /// The position in the block of the transaction of each receipt.
    pub txs: Vec<usize>,
    pub gas_used: u64,
    pub writes: W,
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
    let decoded = decode_block(&block.txs, chain);
    let (mut plan, ()) = plan_input(
        engine,
        natives,
        state.view(),
        absent,
        &block.context,
        Input::Ordered(&decoded.txs),
        &decoded.dropped,
        chain,
        writes_only,
    )?;
    if let Some(positions) = decoded.positions() {
        for position in &mut plan.txs {
            *position = positions[*position];
        }
    }
    Ok(plan)
}

/// Decodes a block's transactions and recovers their senders, which needs
/// no state, so it can run before the block's turn to execute. It drops each
/// one that does not decode, so every node drops the same ones and executes
/// the rest: a validator's lane block can commit any bytes.
pub fn decode_block(txs: &[Vec<u8>], chain: &ChainSpec) -> DecodedTxs {
    decode_block_with(txs, chain, Path::Block, &|_| None)
}

/// [`decode_block`], taking a cached sender when available. Identical
/// classical envelopes in this block may share one lookup and recovery.
/// Every occurrence is still passed to ordering or recorded as dropped.
pub fn decode_block_with(
    txs: &[Vec<u8>],
    chain: &ChainSpec,
    path: Path,
    known: &(dyn Fn(&[u8; 32]) -> Option<[u8; 20]> + Sync),
) -> DecodedTxs {
    let decode_one = |(index, raw): (usize, &Vec<u8>)| decode_tx(index, raw, chain, path, known);
    let copies = repeated_envelopes(txs);
    let decoded: Vec<_> = if txs.len() < PARALLEL_TXS {
        txs.iter().enumerate().map(decode_one).collect()
    } else if !copies.is_empty() {
        let mut results: Vec<_> = txs
            .par_iter()
            .enumerate()
            .map(|(i, raw)| (copies[i] == i).then(|| decode_one((i, raw))))
            .collect();
        for (i, &first) in copies.iter().enumerate() {
            if first != i {
                let mut copy = results[first].clone().expect("first occurrence decoded");
                if let Err(error) = &mut copy {
                    error.index = i;
                }
                results[i] = Some(copy);
            }
        }
        return compact_decoded(
            results
                .into_iter()
                .map(|r| r.expect("every occurrence decoded")),
        );
    } else if path == Path::Follow && (64..=1024).contains(&txs.len()) {
        // A cache hit needs no recovery. Keep a run of hits on the
        // current worker, then share the tail after the first miss.
        // Bound both the serial work and the cost of one initial miss
        // relative to the road. Cache lookups consume their entries.
        let mut results = Vec::with_capacity(txs.len());
        for (i, raw) in txs.iter().enumerate() {
            if !small_classical(raw) {
                break;
            }
            let hit = std::cell::Cell::new(false);
            results.push(decode_tx(i, raw, chain, path, &|hash| {
                let sender = known(hash);
                hit.set(sender.is_some());
                sender
            }));
            if !hit.get() {
                break;
            }
        }
        let start = results.len();
        if start < txs.len() {
            // Slice before splitting. Rayon's skip also schedules the
            // skipped range for any side effects in the iterator.
            results.par_extend(
                txs[start..]
                    .par_iter()
                    .enumerate()
                    .map(|(i, raw)| decode_one((start + i, raw))),
            );
        }
        results
    } else {
        txs.par_iter().enumerate().map(decode_one).collect()
    };
    compact_decoded(decoded.into_iter())
}

fn compact_decoded(decoded: impl Iterator<Item = Result<DecodedTx, Dropped>>) -> DecodedTxs {
    // Consuming the ordered results lets Vec compact successes in place
    // when the layouts allow it. Each failure keeps its original index.
    let mut dropped = Vec::new();
    let txs = decoded
        .filter_map(|result| match result {
            Ok(tx) => Some(tx),
            Err(error) => {
                dropped.push(error);
                None
            }
        })
        .collect();
    DecodedTxs { txs, dropped }
}

fn small_classical(raw: &[u8]) -> bool {
    raw.len() <= 4096 && matches!(raw.first(), Some(1 | 2 | 4 | 0xc0..))
}

/// Index only small classical envelopes. The last two bytes usually
/// spread signed inputs across slots, but never establish identity:
/// compare the entire slice before sharing any work. A short probe
/// limit and an ordered overflow map also bound work on equal suffixes.
fn repeated_envelopes(txs: &[Vec<u8>]) -> Vec<usize> {
    let mut copies = Vec::new();
    if txs.len() < 2 {
        return copies;
    }
    let mut slots = Vec::new();
    let mut overflow = std::collections::BTreeMap::<&[u8], usize>::new();
    for (i, raw) in txs.iter().enumerate() {
        if !small_classical(raw) {
            continue;
        }
        if slots.is_empty() {
            // At most one slot per possible suffix. Zero means vacant.
            slots = vec![0; 4 * txs.len().min(1 << 14).next_power_of_two()];
        }
        let mask = slots.len() - 1;
        let hint = raw
            .last_chunk()
            .map_or(0, |tail| u16::from_be_bytes(*tail) as usize);
        let first = (0..4)
            .find_map(|offset| {
                let slot = &mut slots[(hint + offset) & mask];
                if *slot == 0 {
                    *slot = i + 1;
                    return Some(i);
                }
                (&txs[*slot - 1] == raw).then_some(*slot - 1)
            })
            .unwrap_or_else(|| *overflow.entry(raw).or_insert(i));
        if first != i {
            if copies.is_empty() {
                copies.extend(0..txs.len());
            }
            copies[i] = first;
        }
    }
    copies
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
        &[],
        chain,
        writes_only,
    )
    .map(|(plan, ())| plan)
}

/// A cut and its optional SIP-5 permutation. Owning the input keeps the
/// permutation tied to the exact transactions from which it was computed.
pub struct PreparedCut {
    decoded: DecodedTxs,
    gas_priority: Option<cut::GasPriority>,
    local_nonces: bool,
    #[cfg(feature = "pq")]
    candidates: Option<cut::Candidates>,
}

impl From<DecodedTxs> for PreparedCut {
    fn from(decoded: DecodedTxs) -> Self {
        Self {
            decoded,
            gas_priority: None,
            local_nonces: false,
            #[cfg(feature = "pq")]
            candidates: None,
        }
    }
}

impl PreparedCut {
    /// Prefer the current worker for small nonce scans when other
    /// workers are busy sealing the parent. Does not read state early.
    pub fn prefer_local_nonce_reads(&mut self) {
        self.local_nonces = true;
    }

    /// Rank only well-formed PQ cuts. Activation, budget checks and
    /// authorization still run after begin-block on the original input.
    pub fn rank(&mut self, base_fee: U256) {
        #[cfg(feature = "pq")]
        {
            let txs = &self.decoded.txs;
            if !txs.is_empty()
                && self.decoded.dropped.is_empty()
                && txs.iter().all(|t| t.pq.is_some())
            {
                self.candidates = Some(cut::Candidates::rank(txs, base_fee));
            }
        }
        #[cfg(not(feature = "pq"))]
        let _ = base_fee;
    }

    /// Protect the reconstructed suffix against gas starvation, without
    /// changing which bids win authorization or a nonce conflict. The offset
    /// refers to raw inputs and includes dropped ordinary transactions.
    pub fn reserve_suffix_gas(&mut self, first: usize, limit: u64) {
        let dropped = self.decoded.dropped.partition_point(|d| d.index < first);
        self.gas_priority = cut::GasPriority::new(&self.decoded.txs, first - dropped, limit);
    }

    /// A Sedna suffix may need filtering. Any edit invalidates both plans.
    pub fn decoded_mut(&mut self) -> &mut DecodedTxs {
        self.gas_priority = None;
        #[cfg(feature = "pq")]
        {
            self.candidates = None;
        }
        &mut self.decoded
    }
}

/// Authorize a cut before resolving nonce conflicts. Transaction positions
/// in the plan refer to the original cut, dropped transactions included, not
/// to the candidate or execution order.
pub fn plan_cut(
    engine: &dyn Engine,
    natives: &dyn Natives,
    state: View<'_>,
    absent: &Absent,
    context: &BlockContext,
    decoded: impl Into<PreparedCut>,
    chain: &ChainSpec,
) -> Result<(Planned, axion_ordering::Removed), BlockError> {
    plan_cut_with::<false, _, _>(
        engine,
        natives,
        state,
        absent,
        context,
        decoded,
        chain,
        writes_only,
    )
    .map(|(plan, removed, (), _)| (plan, removed))
}

/// An independently signed candidate waiting for a predecessor or road gas.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NonceGap {
    /// Original cut position, including any earlier dropped inputs.
    pub index: usize,
    pub sender: [u8; 20],
    pub nonce: u64,
    pub hash: [u8; 32],
    pub gas_limit: u64,
}

/// As [`plan_cut`], also returning nonce gaps in original cut order.
/// When protecting a suffix, include members displaced by prefix gas.
/// A member of a SIP-5 batch cannot be resubmitted independently.
pub fn plan_cut_with_gaps(
    engine: &dyn Engine,
    natives: &dyn Natives,
    state: View<'_>,
    absent: &Absent,
    context: &BlockContext,
    decoded: impl Into<PreparedCut>,
    chain: &ChainSpec,
) -> Result<(Planned, axion_ordering::Removed, Vec<NonceGap>), BlockError> {
    plan_cut_with::<true, _, _>(
        engine,
        natives,
        state,
        absent,
        context,
        decoded,
        chain,
        writes_only,
    )
    .map(|(plan, removed, (), gaps)| (plan, removed, gaps))
}

/// Like [`plan_cut`], also prepare the physical EVM rows from the same
/// pre-state reads. Restage if the caller changes any logical writes.
pub fn plan_cut_staged(
    engine: &dyn Engine,
    natives: &dyn Natives,
    state: View<'_>,
    absent: &Absent,
    context: &BlockContext,
    decoded: impl Into<PreparedCut>,
    chain: &ChainSpec,
) -> Result<(Planned, axion_ordering::Removed, Pending), BlockError> {
    plan_cut_with::<false, _, _>(
        engine,
        natives,
        state,
        absent,
        context,
        decoded,
        chain,
        diff_staged,
    )
    .map(|(plan, removed, staged, _)| (plan, removed, staged))
}

/// Execute a cut for a follower. The logical writes are available through
/// the staged rows until the caller applies them.
pub fn plan_cut_compact(
    engine: &dyn Engine,
    natives: &dyn Natives,
    state: View<'_>,
    absent: &Absent,
    context: &BlockContext,
    decoded: impl Into<PreparedCut>,
    chain: &ChainSpec,
) -> Result<(Planned<()>, axion_ordering::Removed, StagedEvm), BlockError> {
    plan_cut_with::<false, _, _>(
        engine,
        natives,
        state,
        absent,
        context,
        decoded,
        chain,
        |state, absent, changes, height| Ok(((), diff_compact(state, absent, changes, height)?)),
    )
    .map(|(plan, removed, staged, _)| (plan, removed, staged))
}

// The normal executor only needs logical writes. The pipelined executor
// also needs a pending view on which to plan the following road.
type Materialise<W, T> = fn(
    View<'_>,
    &Absent,
    &std::collections::BTreeMap<Address, axion_engine::AccountChange>,
    u64,
) -> Result<(W, T), FlatStateError>;

fn writes_only(
    state: View<'_>,
    absent: &Absent,
    changes: &std::collections::BTreeMap<Address, axion_engine::AccountChange>,
    _height: u64,
) -> Result<(Vec<flat::Write>, ()), FlatStateError> {
    Ok((diff_writes(state, absent, changes)?, ()))
}

type CutResult<W, T> = (Planned<W>, axion_ordering::Removed, T, Vec<NonceGap>);

#[allow(clippy::too_many_arguments)]
fn plan_cut_with<const REPORT: bool, W: Send, T: Send>(
    engine: &dyn Engine,
    natives: &dyn Natives,
    state: View<'_>,
    absent: &Absent,
    context: &BlockContext,
    decoded: impl Into<PreparedCut>,
    chain: &ChainSpec,
    materialise: Materialise<W, T>,
) -> Result<CutResult<W, T>, BlockError> {
    let prepared = decoded.into();
    let decoded = prepared.decoded;
    let positions = decoded.positions();
    let mut cut = cut::Cut::new(decoded.txs);
    cut.gaps = REPORT.then(Vec::new);
    cut.gas_priority = prepared.gas_priority;
    cut.local_nonces = prepared.local_nonces;
    #[cfg(feature = "pq")]
    {
        cut.prepared = prepared.candidates;
    }
    let rows = state.account_rows(cut.txs.len());
    let (mut plan, staged) = plan_input(
        engine,
        natives,
        rows.view(),
        absent,
        context,
        Input::Cut(&mut cut),
        &decoded.dropped,
        chain,
        materialise,
    )?;
    for position in &mut plan.txs {
        *position = cut.positions[*position];
        if let Some(positions) = &positions {
            *position = positions[*position];
        }
    }
    let mut gaps = cut.gaps.unwrap_or_default();
    if REPORT {
        // An ordinary predecessor can unlock a protected member in SIP-6
        // but consume the gas needed to run it. Keep the original position
        // even when deduplication chose an identical ordinary copy.
        if let Some(priority) = &cut.gas_priority {
            let limited: std::collections::HashSet<_> = plan
                .rejected
                .iter()
                .filter(|r| {
                    matches!(
                        r.refusal.reason(),
                        Rejection::GasLimitReached | Rejection::NonceTooHigh
                    ) && priority.contains(&r.hash)
                })
                .map(|r| r.hash)
                .collect();
            if !limited.is_empty() {
                for (tx, &index) in cut.txs.iter().zip(&cut.positions) {
                    if limited.contains(&tx.hash) && axion_evm_tx::batch_of(tx).is_none() {
                        gaps.push(NonceGap {
                            index,
                            sender: tx.sender,
                            nonce: tx.nonce(),
                            hash: tx.hash,
                            gas_limit: tx.gas_limit(),
                        });
                    }
                }
            }
        }
        if let Some(positions) = &positions {
            for gap in &mut gaps {
                gap.index = positions[gap.index];
            }
        }
        gaps.sort_unstable_by_key(|gap| gap.index);
    }
    Ok((plan, cut.removed, staged, gaps))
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

/// Check resumed state as well as genesis before starting a classical node.
pub fn require_classical_state(state: View<'_>) -> Result<(), BlockError> {
    let params = RegistryParameterWords::read(|slot| {
        state
            .storage(&REGISTRY.into_array(), &slot.to_be_bytes())
            .map(U256::from_be_bytes)
    })
    .map_err(|e| BlockError::Engine(axion_engine::EngineError::State(e)))?;
    if params.active() {
        return Err(BlockError::Internal(
            "SIP-5 registry requires a build with --features pq".into(),
        ));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn plan_input<W: Send, T: Send>(
    engine: &dyn Engine,
    natives: &dyn Natives,
    state: View<'_>,
    absent: &Absent,
    context: &BlockContext,
    mut input: Input<'_>,
    #[cfg_attr(not(feature = "pq"), allow(unused_variables))] dropped: &[Dropped],
    chain: &ChainSpec,
    materialise: Materialise<W, T>,
) -> Result<(Planned<W>, T), BlockError> {
    let env = environment(context, chain)?;
    let pre = WithAbsent { state, absent };
    #[cfg(not(feature = "pq"))]
    require_classical_state(state)?;
    let begun = axion_engine::begin_block(&env, &pre, natives).map_err(BlockError::Engine)?;
    let start = Overlay {
        base: &pre,
        changes: &begun,
    };
    #[cfg(feature = "pq")]
    let active = authorization::active(&start, input.txs(), dropped)?;
    #[cfg(feature = "pq")]
    let natives: &dyn Natives = &Registry::new(natives, active);
    #[cfg(feature = "pq")]
    let mut auth = authorization::authorize(&mut input, &env, &start, chain.h_batch, active)?;
    #[cfg(not(feature = "pq"))]
    let mut auth = Authorization::default();
    let mut denied = input.order(state, env.base_fee, &mut auth)?;
    let decoded = input.txs();
    let mut output = execute_authorized(engine, &env, decoded, &start, natives, &auth.refused)?;
    let changes = axion_engine::merge(begun, std::mem::take(&mut output.changes));
    let over = Overlay {
        base: &pre,
        changes: &changes,
    };
    if output.outcomes.len() != decoded.len() {
        return Err(BlockError::Internal(
            "engine returned the wrong number of outcomes".to_owned(),
        ));
    }
    // Only final executions get receipts and pay fees. A charged revert
    // contributes its post-refund gas just like a successful execution.
    let mut executed = Vec::with_capacity(decoded.len());
    let mut gas_used = 0u64;
    let mut tips = U256::ZERO;
    let mut prices = natives
        .needs_tip_total()
        .then(|| Vec::with_capacity(decoded.len()));
    let mut rejected = Vec::new();
    for (position, outcome) in output.outcomes.iter_mut().enumerate() {
        let result = match outcome {
            Outcome::Executed(result) => result,
            Outcome::Rejected(refusal) => {
                let tx = &decoded[position];
                rejected.push(Rejected {
                    hash: tx.hash,
                    sender: tx.sender,
                    nonce: tx.nonce(),
                    gas_limit: tx.gas_limit(),
                    refusal: refusal.clone(),
                });
                continue;
            }
        };
        let gas = result.tx_gas_used();
        gas_used = gas_used
            .checked_add(gas)
            .ok_or_else(|| BlockError::Internal("cumulative receipt gas overflow".into()))?;
        if let Some(prices) = &mut prices {
            let price = effective_gas_price(&decoded[position], env.base_fee);
            let tip = price.checked_sub(env.base_fee).ok_or_else(|| {
                BlockError::Internal("executed transaction below base fee".into())
            })?;
            tips = tip
                .checked_mul(U256::from(gas))
                .and_then(|amount| tips.checked_add(amount))
                .ok_or_else(|| BlockError::Internal("block tip total overflow".into()))?;
            prices.push(price);
        }
        executed.push((position, result, gas_used));
    }
    let fees = BlockFees {
        gas_used,
        tips: prices.as_ref().map(|_| tips),
    };
    let ended =
        axion_engine::end_block(&env, &over, natives, &[], fees).map_err(BlockError::Engine)?;
    output.changes = axion_engine::merge(changes, ended);

    // Begin building the larger state diff on this worker. Other workers
    // can start on receipts as the diff fans out.
    let (writes, (receipts, txs)) = rayon::join(
        || materialise(state, absent, &output.changes, context.number),
        || {
            let txs = executed.iter().map(|(position, _, _)| *position).collect();
            let to_receipt = |cache: &mut BloomInputs, (index, item): (usize, (usize, _, u64))| {
                let (position, result, cumulative) = item;
                let tx = &decoded[position];
                // Without tip accounting, pricing stays in the parallel receipt
                // pass. Otherwise reuse the exact price used in the block sum.
                let effective = match &prices {
                    Some(prices) => prices[index],
                    None => effective_gas_price(tx, env.base_fee),
                };
                receipt(tx, index as u64, cumulative, effective, result, cache)
            };
            let receipts: Vec<_> = if executed.len() < PARALLEL_TXS {
                let mut cache = BloomInputs::default();
                executed
                    .into_iter()
                    .enumerate()
                    .map(|item| to_receipt(&mut cache, item))
                    .collect()
            } else {
                executed
                    .into_par_iter()
                    .enumerate()
                    // Amortise scheduling and each fresh log cache over
                    // a run of adjacent receipts.
                    .with_min_len(64)
                    .map_init(BloomInputs::default, to_receipt)
                    .collect()
            };
            (receipts, txs)
        },
    );
    let (writes, staged) = writes?;
    rejected.append(&mut denied);
    rayon::spawn(move || drop(output));
    Ok((
        Planned {
            receipts,
            txs,
            gas_used,
            writes,
            rejected,
        },
        staged,
    ))
}

fn environment(context: &BlockContext, chain: &ChainSpec) -> Result<Env, BlockError> {
    if context.gas_limit == 0 {
        return Err(BlockError::ZeroGasLimit);
    }
    Ok(Env {
        chain_id: chain.chain_id,
        spec: chain.spec_at(context.timestamp),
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

fn validate_decoded(index: usize, tx: DecodedTx, chain: &ChainSpec) -> Result<DecodedTx, Dropped> {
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
        if axion_pq_auth::is_transaction_type(tx.tx_type()) {
            return Ok(tx);
        }
        return Err(unsupported(index, &tx));
    }
    Ok(tx)
}

fn decode_tx(
    index: usize,
    raw: &[u8],
    chain: &ChainSpec,
    path: Path,
    known: &dyn Fn(&[u8; 32]) -> Option<[u8; 20]>,
) -> Result<DecodedTx, Dropped> {
    let tx = decode_with(raw, path, known).map_err(|error| Dropped {
        index,
        tx_hash: None,
        reason: InvalidTx::Decode(error.to_string()),
    })?;
    validate_decoded(index, tx, chain)
}

fn check_fee_cap(tx: &DecodedTx, base_fee: U256) -> Result<(), BlockError> {
    let fee_cap = tx.fee_cap();
    if fee_cap < base_fee {
        return Err(invalid(
            0,
            tx,
            InvalidTx::FeeCapBelowBaseFee {
                fee_cap: Box::new(fee_cap),
                base_fee: Box::new(base_fee),
            },
        )
        .into());
    }
    Ok(())
}

/// Why no block may hold `tx`, its transaction `index`, of a type the chain
/// does not have.
pub fn unsupported_type(index: usize, tx: &DecodedTx) -> BlockError {
    unsupported(index, tx).into()
}

fn unsupported(index: usize, tx: &DecodedTx) -> Dropped {
    let reason = format!("unsupported transaction type {}", tx.tx_type());
    invalid(index, tx, InvalidTx::Decode(reason))
}

fn invalid(index: usize, tx: &DecodedTx, reason: InvalidTx) -> Dropped {
    Dropped {
        index,
        tx_hash: Some(tx.hash),
        reason,
    }
}

/// Receipts in a batch often share an emitter and event signatures.
/// Each parallel chunk keeps a bounded cache of their hashes. A hit
/// requires exact equality. Colliding topics replace the previous entry.
#[derive(Default)]
struct BloomInputs {
    emitter: Option<(Address, B256)>,
    topics: [Option<(B256, B256)>; 16],
}

impl BloomInputs {
    fn accrue(&mut self, bloom: &mut Bloom, address: Address, topics: &[B256]) {
        let hash = match self.emitter {
            Some((key, hash)) if key == address => hash,
            _ => self.emitter.insert((address, keccak256(address))).1,
        };
        bloom.m3_2048_hashed(&hash);
        for &topic in topics {
            let at = usize::from(topic[0] ^ topic[31]) % self.topics.len();
            let entry = &mut self.topics[at];
            let hash = match *entry {
                Some((key, hash)) if key == topic => hash,
                _ => entry.insert((topic, keccak256(topic))).1,
            };
            bloom.m3_2048_hashed(&hash);
        }
    }
}

fn receipt(
    tx: &DecodedTx,
    index: u64,
    cumulative: u64,
    effective: U256,
    result: &mut revm::context::result::ExecutionResult,
    cache: &mut BloomInputs,
) -> Receipt {
    use revm::context::result::ExecutionResult;

    let mut bloom = Bloom::ZERO;
    // The engine output is dropped after this pass. Let the receipt
    // take ownership of topic and payload buffers where possible.
    let events = match result {
        ExecutionResult::Success { logs, .. }
        | ExecutionResult::Revert { logs, .. }
        | ExecutionResult::Halt { logs, .. } => std::mem::take(logs),
    };
    // Size the outer buffer explicitly. Collecting from the owned vector
    // can retain four event slots for each single-log receipt.
    let mut logs = Vec::with_capacity(events.len());
    for event in events {
        let (topics, data) = event.data.split();
        cache.accrue(&mut bloom, event.address, &topics);
        logs.push(Log {
            address: event.address.into_array(),
            topics: topics.into_iter().map(|topic| topic.0).collect(),
            data: data.into(),
        });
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
        to: tx.to(),
        contract_address: tx
            .to()
            .is_none()
            .then(|| Address::from(tx.sender).create(tx.nonce()).into_array()),
    }
}

#[cfg(test)]
mod tests;
