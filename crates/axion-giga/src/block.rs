//! Executes one giga-testnet-0 block the way sei-chain's EVM-only app does,
//! and computes the app hash its validators vote on.

use alloy_primitives::{hex, keccak256, U256};
use axion_engine::{Engine, Natives, NoNatives};
use axion_executor::{
    decode_block_with, plan_cut_compact, plan_cut_staged, AccountInfo, BlockError, BlockOutput,
    ChainSpec, DecodedTx, DecodedTxs, Dropped, FlatState, ForkSchedule, Path, Pending, Planned,
    SharedChange, StagedEvm, View,
};
use axion_gov::distribution::{Participation, ParticipationRoad};
use axion_gov::Governance;
use axion_ordering::Removed;
use axion_p2p::rewards::Evidence;
use axion_state_layout::flat::{physical_key, value_header, Write};
#[cfg(feature = "zero-downtime-upgrades")]
use axion_state_layout::storage_key;
use axion_types::BlockContext;
use rayon::ThreadPool;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[cfg(feature = "bud-proofs")]
use crate::apphash::{bud_payload, BudError, BudProof, BudStateProof, BudTree, OwnedBudlet};
use crate::apphash::{compute_bud_hash, executed_receipt_hash, AppHashData, Budlet, Hash};
use crate::autobahn::{Alloc, Genesis};
use crate::base_fee::{Rules, FEE_COLLECTOR};
use crate::block_info::{
    block_info_writes, decode_base_fee, decode_scheduled_base_fees, BASE_FEE_KEY, BLOCK_INFO_STORE,
    CHAIN_ID_KEY, EVMONLY_STORE, GAS_LIMIT_KEY, GAS_USED_KEY, GENESIS_ALLOC_KEY,
    SCHEDULED_BASE_FEES_KEY,
};
use crate::epochs::{ConsensusParams, EpochError, EpochParams, Registry, EPOCH_KEY, EPOCH_STORE};

mod road_gas;
pub use road_gas::RoadGas;
#[cfg(feature = "sedna")]
pub mod sedna;
#[cfg(feature = "sedna")]
pub use sedna::{gas_after_retries, GasTurn};

/// The balance an account with no state reads as on giga-testnet-0, which
/// started without `evm_alloc`.
pub fn missing_account_balance() -> U256 {
    U256::from(1) << 200
}

/// Separate misc rows, included in state and BUD hashes but not the EVM lattice.
pub const SEDNA_STORE: &str = "sedna";
pub const SEDNA_ACTIVATION: &[u8] = b"activation";

/// Bind genesis, local stores and imported snapshots to the same rules.
/// V9 requires a fresh chain. Earlier activation rows are incompatible.
pub fn sedna_activation_marker(height: u64) -> Vec<u8> {
    [b"sedna-height-v9".as_slice(), &height.to_be_bytes()].concat()
}

/// What a network fixes for every block.
#[derive(Debug, Clone)]
pub struct Network {
    pub evm: ChainSpec,
    /// The balance an account with no state reads as, or `None` if it reads
    /// as no account.
    pub missing_account_balance: Option<U256>,
    /// The genesis consensus max gas, which every block executes at.
    pub gas_limit: u64,
    /// The contracts a network with `evm_governance` runs.
    pub governance: Option<Arc<Governance>>,
    /// The height whose block sets up the protocol accounts, or `None` for a
    /// chain this node did not see start.
    pub initial_height: Option<u64>,
    /// First road with Sedna semantics. Absent on existing networks.
    pub sedna_height: Option<u64>,
    /// The balances a network with `evm_alloc` credits at its initial height.
    pub alloc: Option<Arc<Alloc>>,
    /// The epochs of an Autobahn network, whose registry row its roads
    /// write, or `None` for a chain that writes none.
    pub epochs: Option<Arc<EpochParams>>,
    /// Genesis `protocol_version` (`0` = legacy, `1` = zero-downtime upgrades opt-in).
    #[cfg(feature = "zero-downtime-upgrades")]
    pub genesis_protocol_version: u64,
    /// Shared `[V_min, V_max]` protocol version range supported by this binary.
    #[cfg(feature = "zero-downtime-upgrades")]
    pub supported_protocol_versions: crate::epochs::SupportedProtocolVersions,
    /// Genesis hash signed by reward contributors on a participating chain.
    pub reward_domain: Option<Hash>,
}

impl Network {
    pub fn participation(&self) -> Option<Participation> {
        self.governance
            .as_ref()?
            .distribution
            .as_ref()?
            .participation
    }

    pub fn sedna_active(&self, height: u64) -> bool {
        self.sedna_height.is_some_and(|first| height >= first)
    }

    /// Check imported snapshots as well as locally saved heads. A snapshot
    /// taken since activation must carry this network's activation row.
    pub fn check_sedna_state(&self, state: &FlatState, next: u64) -> Result<(), String> {
        let key = physical_key(SEDNA_STORE, SEDNA_ACTIVATION).1;
        let row = state.view().shared_row(&key).map_err(|e| e.to_string())?;
        let expected = self.sedna_height.filter(|&first| first < next);
        match (expected, row) {
            (None, None) => {}
            (Some(first), Some(row))
                if row.value().get(value_header(0).len()..)
                    == Some(sedna_activation_marker(first).as_slice()) => {}
            _ => return Err("Sedna activation mismatch in restored state".into()),
        }
        #[cfg(not(feature = "pq"))]
        if self.sedna_height.is_some() {
            axion_executor::require_classical_state(state.view()).map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    /// Whether `state` (or genesis `alloc` at `initial_height`) has an active SIP-5 registry.
    pub fn pq_active(&self, state: View<'_>, height: u64) -> Result<bool, BlockError> {
        if self.initial_height == Some(height) {
            if let Some(alloc) = &self.alloc {
                let storage = alloc
                    .accounts
                    .iter()
                    .find(|(address, _)| *address == axion_executor::REGISTRY)
                    .map(|(_, account)| &account.storage[..])
                    .unwrap_or_default();
                let active = axion_executor::RegistryParameterWords::read(
                    |slot| -> Result<U256, std::convert::Infallible> {
                        Ok(storage
                            .binary_search_by_key(&slot, |&(key, _)| key)
                            .map_or(U256::ZERO, |index| storage[index].1))
                    },
                )
                .is_ok_and(|params| params.active());
                if active {
                    return Ok(true);
                }
            }
        }
        let params = axion_executor::RegistryParameterWords::read(|slot| {
            state
                .storage(&axion_executor::REGISTRY.into_array(), &slot.to_be_bytes())
                .map(U256::from_be_bytes)
        })
        .map_err(|e| BlockError::Engine(axion_engine::EngineError::State(e)))?;
        Ok(params.active())
    }

    /// Canonical roads per production opportunity, if tracking is enabled.
    pub fn production_window(&self) -> Option<u64> {
        self.governance
            .as_ref()?
            .distribution
            .as_ref()?
            .production_window
    }

    /// The native contracts every block runs with.
    pub fn natives(&self) -> &dyn Natives {
        match &self.governance {
            Some(governance) => governance.as_ref(),
            None => &NoNatives,
        }
    }

    /// giga-testnet-0, whose genesis sets the gas limit.
    pub fn giga_testnet_0(gas_limit: u64) -> Self {
        Self {
            evm: ChainSpec {
                chain_id: 713_715,
                forks: ForkSchedule::AMSTERDAM_AT_GENESIS,
                h_batch: None,
            },
            missing_account_balance: Some(missing_account_balance()),
            gas_limit,
            governance: None,
            initial_height: None,
            sedna_height: None,
            alloc: None,
            epochs: None,
            #[cfg(feature = "zero-downtime-upgrades")]
            genesis_protocol_version: 0,
            #[cfg(feature = "zero-downtime-upgrades")]
            supported_protocol_versions: crate::epochs::SupportedProtocolVersions::compiled(),
            reward_domain: None,
        }
    }
}

/// The hashes a block builds on.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Tip {
    pub app_hash: Hash,
    pub block_hash: Hash,
}

/// A finalized road block, its transactions in lane-header order.
///
/// [`plan`] executes them in SIP-6 canonical order.
#[derive(Debug, Clone)]
pub struct Block {
    pub height: u64,
    /// Unix seconds.
    pub timestamp: u64,
    /// [`unix_nanos`] of the block's time.
    pub time_nanos: u64,
    /// [`prevrandao`] of the block's time.
    pub prevrandao: Hash,
    pub hash: Hash,
    pub txs: Vec<Vec<u8>>,
}

/// The time `nanos` past Unix second `seconds` in Unix nanoseconds, modulo
/// 2^64.
pub fn unix_nanos(seconds: u64, nanos: u32) -> u64 {
    seconds
        .wrapping_mul(1_000_000_000)
        .wrapping_add(nanos.into())
}

/// `PREVRANDAO` of a block at `nanos` past Unix second `seconds`: Keccak-256
/// of [`unix_nanos`] as 8 big-endian bytes.
pub fn prevrandao(seconds: u64, nanos: u32) -> Hash {
    keccak256(unix_nanos(seconds, nanos).to_be_bytes()).0
}

/// Retained BUD tree and sorted budlets from sealing one road, so proofs
/// can be served without re-hashing the block's mutations.
#[cfg(feature = "bud-proofs")]
#[derive(Debug, Clone)]
pub struct BudBlock {
    pub app_data: AppHashData,
    pub budlets: Vec<OwnedBudlet>,
    pub tree: BudTree,
}

#[cfg(feature = "bud-proofs")]
impl BudBlock {
    /// Generates a BUD inclusion proof for `key`, or `None` if `key` was not
    /// modified in this road.
    pub fn prove(&self, key: &[u8]) -> Result<Option<BudProof>, BudError> {
        self.tree.prove_owned(&self.budlets, key)
    }

    /// Generates a BUD state proof for `key`, or `None` if `key` was not
    /// modified in this road.
    pub fn state_proof(&self, key: &[u8]) -> Result<Option<BudStateProof>, BudError> {
        let Some(proof) = self.prove(key)? else {
            return Ok(None);
        };
        BudStateProof::new(self.app_data, proof).map(Some)
    }

    /// Approximate heap footprint in bytes for cache accounting.
    pub fn heap_bytes(&self) -> usize {
        let budlets_bytes: usize = self
            .budlets
            .iter()
            .map(OwnedBudlet::heap_bytes)
            .sum::<usize>()
            .saturating_add(self.budlets.capacity() * std::mem::size_of::<OwnedBudlet>());
        std::mem::size_of::<Self>()
            .saturating_add(budlets_bytes)
            .saturating_add(self.tree.heap_bytes())
    }
}

#[derive(Debug, Clone)]
pub struct Executed<W = Vec<Write>> {
    pub output: BlockOutput<W>,
    pub state_hash: Hash,
    pub bud_hash: Hash,
    pub receipt_hash: Hash,
    pub app_data: AppHashData,
    #[cfg(feature = "bud-proofs")]
    pub bud_block: Option<Arc<BudBlock>>,
    pub tip: Tip,
    /// The base fee schedule the block's `block_info` rows hold: its own base
    /// fee, then those of the blocks after it.
    pub base_fees: Vec<U256>,
    /// The transactions the canonical order left out, by reason.
    pub removed: Removed,
    /// Whether this road wrote an updated epoch registry row.
    pub epoch_written: bool,
    /// Per-road Sedna execution and retry-queue stats when Sedna is active.
    #[cfg(feature = "sedna")]
    pub sedna_stats: Option<sedna::RoadStats>,
}

/// Why [`execute`] failed, and so what `state` holds afterwards.
#[derive(Debug)]
pub enum ExecuteError {
    /// The block does not execute; `state` is unchanged.
    Invalid(BlockError),
    /// The executed block could not be applied; `state` is unchanged.
    Apply(BlockError),
}

/// Executes `block` on `state` and writes its `block_info` rows.
pub fn execute(
    engine: &dyn Engine,
    state: &mut FlatState,
    network: &Network,
    tip: &Tip,
    block: Block,
) -> Result<Executed, ExecuteError> {
    let plan = plan(engine, state, network, tip, decode(network, block))?;
    commit(state, network, tip, plan)
}

/// A block with its transactions decoded and their senders recovered.
pub struct Decoded {
    block: Block,
    txs: DecodedTxs,
    producers: Option<Vec<[u8; 32]>>,
    evidence: Option<Vec<Evidence>>,
    #[cfg(feature = "sedna")]
    sedna: Option<sedna::Road>,
    #[cfg(all(feature = "sedna", feature = "pq"))]
    preview: Option<Box<SuffixPreview>>,
}

#[cfg(all(feature = "sedna", feature = "pq"))]
struct SuffixPreview {
    chain: ChainSpec,
    raw: Vec<Vec<u8>>,
    suffix: DecodedTxs,
}

impl Decoded {
    /// Parse ordinary SIP-5 envelopes without touching the sender cache.
    /// A preview has no effect on which transactions enter the suffix.
    #[cfg(all(feature = "sedna", feature = "pq"))]
    pub fn preview_sedna<'a>(
        &mut self,
        network: &Network,
        payloads: impl Iterator<Item = &'a [u8]>,
    ) {
        // Bound extra wire storage and parsed envelopes on the private road.
        // These are work limits only. Any miss uses the normal decoder.
        const MAX_BYTES: usize = 32 * 1024 * 1024;
        const MAX_ENVELOPES: usize = 8_192;
        use rayon::prelude::*;

        self.preview = None;
        let mut eligible = Vec::new();
        let mut left = MAX_BYTES;
        for payload in payloads {
            if payload.first() != Some(&0x70)
                || payload.len() > left
                || eligible.len() >= MAX_ENVELOPES
            {
                return;
            }
            left -= payload.len();
            eligible.push(payload);
        }
        if eligible.is_empty() {
            return;
        }
        // Check the whole suffix before copying. One microbatch anywhere
        // changes its member positions when the payloads are expanded.
        let raw: Vec<_> = eligible
            .into_par_iter()
            .with_min_len(64)
            .map(<[u8]>::to_vec)
            .collect();
        let suffix = decode_block_with(&raw, &network.evm, Path::Follow, &|_| None);
        self.preview = Some(Box::new(SuffixPreview {
            chain: network.evm,
            raw,
            suffix,
        }));
    }

    /// Append reconstructed transactions in wire order, including each member
    /// of a microbatch. Check their individual reservations after EVM decoding
    /// so sender recovery runs once and receipt positions stay aligned.
    /// Pass the decoder's remaining gas after all solve attempts, including
    /// failed ones. Only a road without solves may omit this budget.
    /// Each reconstructed member keeps its own reservation and the inclusive
    /// expiry of the envelope that supplied it. Positions include dropped inputs.
    #[cfg(feature = "sedna")]
    pub fn with_sedna_members(
        mut self,
        network: &Network,
        known: &(dyn Fn(&[u8; 32]) -> Option<[u8; 20]> + Sync),
        changes: Vec<Write>,
        payloads: impl Iterator<Item = (Vec<u8>, u64, u64)>,
        remaining_gas: Option<u64>,
    ) -> Self {
        let first = self.block.txs.len();
        let count = payloads.size_hint().0;
        self.block.txs.reserve(count);
        let mut members = Vec::with_capacity(count);
        for (raw, limit, expiry) in payloads {
            self.block.txs.push(raw);
            members.push((limit, expiry));
        }
        let road = self
            .sedna
            .insert(sedna::Road::new(changes, first, members, remaining_gas));
        let limits = &road.members;
        // Drop the preview here even if the parent left no gas. Never
        // carry a second copy into the execution queue.
        #[cfg(feature = "pq")]
        let preview = self.preview.take();
        if limits.is_empty() {
            return self;
        }
        let raw = &self.block.txs[first..];
        let decode = || decode_block_with(raw, &network.evm, Path::Follow, known);
        #[cfg(feature = "pq")]
        let suffix = preview
            .filter(|p| p.chain == network.evm && p.raw == raw)
            .map_or_else(decode, |p| p.suffix);
        #[cfg(not(feature = "pq"))]
        let suffix = decode();
        // A valid suffix has one decoded transaction per limit. On shard-only
        // roads keep the decoder's allocation instead of moving the whole cut.
        if suffix.dropped.is_empty()
            && suffix
                .txs
                .iter()
                .zip(limits)
                .all(|(tx, &(limit, _))| tx.gas_limit() <= limit)
        {
            if self.txs.txs.is_empty() {
                self.txs.txs = suffix.txs;
            } else {
                self.txs.txs.extend(suffix.txs);
            }
            return self;
        }
        let mut dropped = suffix.dropped.into_iter().peekable();
        let mut txs = suffix.txs.into_iter();
        for (offset, &(limit, _)) in limits.iter().enumerate() {
            let index = first + offset;
            if let Some(mut bad) = dropped.next_if(|d| d.index == offset) {
                bad.index = index;
                self.txs.dropped.push(bad);
                continue;
            }
            let tx = txs
                .next()
                .expect("one result per reconstructed transaction");
            if tx.gas_limit() <= limit {
                self.txs.txs.push(tx);
            } else {
                self.txs.dropped.push(Dropped {
                    index,
                    tx_hash: Some(tx.hash),
                    reason: axion_executor::InvalidTx::Ethereum(
                        "exceeds Sedna gas reservation".into(),
                    ),
                });
            }
        }
        self
    }

    /// Attach the advancing lane keys from a verified canonical road.
    /// An empty list is an observed quiet road. Missing data is an error
    /// on a chain that tracks production.
    pub fn with_producers(mut self, producers: Vec<[u8; 32]>) -> Self {
        self.producers = Some(producers);
        self
    }

    pub fn producers(&self) -> Option<&[[u8; 32]]> {
        self.producers.as_deref()
    }

    /// The records in committed lane order, independently of the local QC.
    /// As with producers, an observed empty list differs from missing input.
    pub fn with_reward_evidence(mut self, records: Vec<Evidence>) -> Self {
        self.evidence = Some(records);
        self
    }

    pub fn block(&self) -> &Block {
        &self.block
    }

    /// Consume the decoded road for inspection. Planning needs intact input
    /// positions and signed bytes for any member waiting for its nonce.
    pub fn into_txs(self) -> Vec<Vec<u8>> {
        self.block.txs
    }

    /// The decoded transactions, without those the block drops.
    pub fn txs(&self) -> &[DecodedTx] {
        &self.txs.txs
    }

    /// The transactions the block drops because they do not decode.
    pub fn dropped(&self) -> &[Dropped] {
        &self.txs.dropped
    }
}

/// Decodes `block`'s transactions for [`plan`]. It needs no state, so it
/// can run while earlier blocks execute.
pub fn decode(network: &Network, block: Block) -> Decoded {
    decode_with(network, block, &|_| None)
}

/// [`decode`], taking each sender `known` has for a transaction's hash
/// instead of recovering it.
pub fn decode_with(
    network: &Network,
    block: Block,
    known: &(dyn Fn(&[u8; 32]) -> Option<[u8; 20]> + Sync),
) -> Decoded {
    let txs = decode_block_with(&block.txs, &network.evm, Path::Follow, known);
    Decoded {
        block,
        txs,
        #[cfg(feature = "sedna")]
        sedna: None,
        #[cfg(all(feature = "sedna", feature = "pq"))]
        preview: None,
        producers: None,
        evidence: None,
    }
}

/// A block executed on a state without changing it, and the rows it changes.
#[derive(Debug)]
pub struct Plan {
    raw: Vec<Vec<u8>>,
    height: u64,
    hash: Hash,
    planned: Planned<()>,
    base_fees: Vec<U256>,
    changes: Changes,
    for_follow: bool,
    removed: Removed,
    epoch_written: bool,
    #[cfg(feature = "sedna")]
    sedna_stats: Option<sedna::RoadStats>,
}

// Followers need only physical rows. Retain the ordered logical writes
// for ordinary plans, tracked Sedna cuts and protocol upgrade clears.
#[derive(Debug)]
enum Changes {
    Compact(StagedEvm),
    Owned(Pending, Vec<Write>),
}

impl Changes {
    fn pending(&self) -> &Pending {
        match self {
            Self::Compact(evm) => evm.pending(),
            Self::Owned(pending, _) => pending,
        }
    }

    fn into_owned(self) -> (Pending, Vec<Write>) {
        match self {
            Self::Compact(evm) => {
                let writes = evm.writes().to_vec();
                (evm.into_pending(), writes)
            }
            Self::Owned(pending, writes) => (pending, writes),
        }
    }
}

impl Plan {
    /// All original input positions followed by any due Sedna retries.
    /// The receipt indices refer to this exact sequence.
    pub fn take_txs(&mut self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.raw)
    }

    /// The rows the plan changes.
    pub fn pending(&self) -> &Pending {
        self.changes.pending()
    }
}

/// The hashes of a [`Plan`] on the state it was made on, for [`apply`].
#[derive(Debug)]
pub struct Seal {
    evm_lattice: Hash,
    state_hash: Hash,
    bud_hash: Hash,
    receipt_hash: Hash,
    app_data: AppHashData,
    #[cfg(feature = "bud-proofs")]
    bud_block: Option<Arc<BudBlock>>,
    tip: Tip,
}

impl Seal {
    /// The 177-byte `AppHashData` record sealed for this road.
    pub fn app_data(&self) -> AppHashData {
        self.app_data
    }

    /// The retained BUD tree and sorted budlets, when sealed with retention enabled.
    #[cfg(feature = "bud-proofs")]
    pub fn bud_block(&self) -> Option<&Arc<BudBlock>> {
        self.bud_block.as_ref()
    }
}

/// Executes `block` on `state` without changing it, for [`commit`] to apply.
pub fn plan(
    engine: &dyn Engine,
    state: &FlatState,
    network: &Network,
    tip: &Tip,
    mut decoded: Decoded,
) -> Result<Plan, ExecuteError> {
    let child = prepare_on(state.view(), network, &tip.block_hash, None, &mut decoded)?;
    finish_plan(engine, network, child, Some(tip.app_hash), false)
}

/// Like [`plan`], but leave logical writes borrowed from staged rows for
/// [`apply_for_follow`]. Pipelined successors inherit this choice.
pub fn plan_for_follow(
    engine: &dyn Engine,
    state: &FlatState,
    network: &Network,
    tip: &Tip,
    mut decoded: Decoded,
) -> Result<Plan, ExecuteError> {
    let child = prepare_on(state.view(), network, &tip.block_hash, None, &mut decoded)?;
    finish_plan(engine, network, child, Some(tip.app_hash), true)
}

/// Everything derived from the post-parent view and the verified cut.
/// No begin-block effects can run until participation is bound to the seal.
struct Prepared<'a> {
    state: View<'a>,
    block: &'a mut Block,
    txs: axion_executor::PreparedCut,
    epoch_registry: Option<Registry>,
    scheduled: Vec<U256>,
    rules: Rules,
    context: BlockContext,
    #[cfg(feature = "zero-downtime-upgrades")]
    versions: (u64, u64),
    #[cfg(feature = "sedna")]
    sedna: sedna::Road,
    #[cfg(all(feature = "pq", feature = "sedna"))]
    resolved: bool,
    activities: Activities<'a>,
}

fn prepare_on<'a>(
    state: View<'a>,
    network: &Network,
    parent_hash: &Hash,
    parent_base_fees: Option<&[U256]>,
    decoded: &'a mut Decoded,
) -> Result<Prepared<'a>, ExecuteError> {
    let block = &mut decoded.block;
    #[cfg(feature = "sedna")]
    let sedna = decoded.sedna.take();
    #[cfg(feature = "sedna")]
    let resolved = sedna.is_some();
    #[cfg(not(feature = "sedna"))]
    let resolved = false;
    if network.sedna_active(block.height) != resolved {
        return Err(internal(
            "road decoder does not match Sedna activation".into(),
        ));
    }
    let scheduled = match parent_base_fees {
        Some(fees) => fees.to_vec(),
        None => scheduled_base_fees(state)?,
    };
    #[cfg(feature = "sedna")]
    let sedna = {
        let mut road = sedna.unwrap_or_default();
        if resolved {
            #[cfg(not(feature = "pq"))]
            axion_executor::require_classical_state(state).map_err(ExecuteError::Invalid)?;
            road.release(state, network, block, &mut decoded.txs, scheduled[1])?;
            if network.sedna_height == Some(block.height) {
                road.changes.push(Write {
                    key: SEDNA_ACTIVATION.to_vec(),
                    value: Some(sedna_activation_marker(block.height)),
                });
            }
        }
        road
    };
    let epoch_registry = match &network.epochs {
        Some(_) => crate::epochs::read(state).map_err(|e| internal(e.to_string()))?,
        None => None,
    };
    // A programmatically assembled network need not have gone through
    // genesis validation. Check the active epoch's length before executing a road.
    if let Some(d) = network
        .governance
        .as_ref()
        .and_then(|gov| gov.distribution.as_ref())
    {
        let length = epoch_registry
            .as_ref()
            .and_then(|r| r.epoch_at(block.height))
            .map(|e| e.params.epoch_length)
            .or_else(|| network.epochs.as_ref().map(|e| e.params.epoch_length))
            .unwrap_or(0);
        d.validate_epoch_length(length)
            .map_err(|e| ExecuteError::Invalid(BlockError::Internal(e)))?;
    }
    let rules = Rules::on(state).map_err(|e| internal(e.to_string()))?;
    let context = block_context(
        network,
        epoch_registry.as_ref(),
        block,
        parent_hash,
        scheduled[1],
    );
    #[cfg(feature = "zero-downtime-upgrades")]
    let versions = match &network.epochs {
        Some(params) => {
            let (v, next_v) = params
                .active_and_next_protocol_versions(
                    state,
                    block.height,
                    network.genesis_protocol_version,
                )
                .map_err(|e| internal(e.to_string()))?;
            network
                .supported_protocol_versions
                .check(v)
                .map_err(|e| internal(e.to_string()))?;
            (v, next_v)
        }
        None => (0, 0),
    };
    let activities = activities(
        network,
        epoch_registry.as_ref(),
        block,
        decoded.producers.as_deref(),
        decoded.evidence.take(),
    )?;
    Ok(Prepared {
        state,
        block,
        txs: std::mem::take(&mut decoded.txs).into(),
        epoch_registry,
        scheduled,
        rules,
        context,
        #[cfg(feature = "zero-downtime-upgrades")]
        versions,
        #[cfg(feature = "sedna")]
        sedna,
        #[cfg(all(feature = "pq", feature = "sedna"))]
        resolved,
        activities,
    })
}

fn finish_plan(
    engine: &dyn Engine,
    network: &Network,
    child: Prepared<'_>,
    parent_app_hash: Option<Hash>,
    for_follow: bool,
) -> Result<Plan, ExecuteError> {
    let Prepared {
        state,
        block,
        txs,
        epoch_registry,
        scheduled,
        rules,
        context,
        #[cfg(feature = "zero-downtime-upgrades")]
            versions: (active_protocol_version, next_protocol_version),
        #[cfg(feature = "sedna")]
        mut sedna,
        #[cfg(all(feature = "pq", feature = "sedna"))]
        resolved,
        activities: (production, checked),
    } = child;
    let participation = if let Some(checked) = checked {
        let parent_app_hash = parent_app_hash
            .ok_or_else(|| internal("participation requires the sealed parent app hash".into()))?;
        Some((
            checked.params,
            ParticipationRoad {
                height: block.height,
                header_hash: block.hash,
                parent_app_hash,
                committee: checked.committee,
                votes: checked.votes,
            },
        ))
    } else {
        None
    };
    let absent = network
        .missing_account_balance
        .map(AccountInfo::from_balance);
    #[cfg(feature = "zero-downtime-upgrades")]
    let block_gov = network
        .governance
        .as_deref()
        .map(|g| g.for_protocol_version(active_protocol_version, next_protocol_version));
    #[cfg(feature = "zero-downtime-upgrades")]
    let base_natives: &dyn Natives = match &block_gov {
        Some(g) => g,
        None => &NoNatives,
    };
    #[cfg(not(feature = "zero-downtime-upgrades"))]
    let base_natives: &dyn Natives = network.natives();
    let genesis = Genesis {
        protocol_accounts: network.initial_height == Some(block.height),
        production,
        participation,
        alloc: network
            .alloc
            .as_deref()
            .filter(|a| a.height == block.height),
        natives: base_natives,
    };
    let natives =
        if genesis.protocol_accounts || genesis.alloc.is_some() || genesis.production.is_some() {
            &genesis as &dyn Natives
        } else {
            base_natives
        };
    // On Axion PQ, Sedna payloads are hidden until post-finality reconstruction,
    // so malformed, over-gas, or classical reconstructed payloads are dropped
    // without invalidating the road block.
    #[cfg(feature = "sedna")]
    let mut txs = txs;
    #[cfg(all(feature = "pq", feature = "sedna"))]
    let sedna_remap = if resolved
        && network
            .pq_active(state, block.height)
            .map_err(ExecuteError::Invalid)?
    {
        strip_sedna_invalid_pq(txs.decoded_mut(), sedna.first_tx)
    } else {
        None
    };
    // A solve reservation alone would still let a higher-tip ordinary
    // transaction exhaust the road before the protected winner can run.
    #[cfg(feature = "sedna")]
    if network.sedna_active(block.height) && GasTurn::at(block.height) != GasTurn::Ordinary {
        txs.reserve_suffix_gas(sedna.first_tx, context.gas_limit);
    }
    // The cut still contains nonce conflicts. Authorization must precede ordering.
    let absent = move |_| absent.clone();
    #[cfg(feature = "sedna")]
    let track = !sedna.members.is_empty();
    #[cfg(not(feature = "sedna"))]
    let track = false;
    #[allow(unused_mut)]
    let (mut planned, removed, changes, mut gaps) = if for_follow && !track {
        let (plan, removed, staged) =
            plan_cut_compact(engine, natives, state, &absent, &context, txs, &network.evm)
                .map_err(ExecuteError::Invalid)?;
        (plan, removed, Changes::Compact(staged), Vec::new())
    } else {
        let (plan, removed, pending, gaps) = if track {
            // The gap tracker needs positions in the original signed input.
            let (plan, removed, gaps) = axion_executor::plan_cut_with_gaps(
                engine,
                natives,
                state,
                &absent,
                &context,
                txs,
                &network.evm,
            )
            .map_err(ExecuteError::Invalid)?;
            let pending = state
                .stage(block.height, &[("evm", &plan.writes)])
                .map_err(|error| ExecuteError::Apply(error.into()))?;
            (plan, removed, pending, gaps)
        } else {
            let (plan, removed, pending) =
                plan_cut_staged(engine, natives, state, &absent, &context, txs, &network.evm)
                    .map_err(ExecuteError::Invalid)?;
            (plan, removed, pending, Vec::new())
        };
        (
            Planned {
                receipts: plan.receipts,
                txs: plan.txs,
                gas_used: plan.gas_used,
                writes: (),
                rejected: plan.rejected,
            },
            removed,
            Changes::Owned(pending, plan.writes),
            gaps,
        )
    };
    #[cfg(all(feature = "pq", feature = "sedna"))]
    if let Some(remap) = sedna_remap {
        for position in &mut planned.txs {
            *position = remap[*position];
        }
        for gap in &mut gaps {
            gap.index = remap[gap.index];
        }
    }
    #[cfg(feature = "sedna")]
    sedna.retain_gaps(state, block, gaps)?;
    #[cfg(feature = "sedna")]
    let sedna_stats = network.sedna_active(block.height).then(|| {
        let mut executed_txs = 0u64;
        let mut executed_gas = 0u64;
        for (&pos, receipt) in planned.txs.iter().zip(&planned.receipts) {
            if pos >= sedna.first_tx {
                executed_txs += 1;
                executed_gas += receipt.gas_used;
            }
        }
        sedna::RoadStats {
            executed_txs,
            executed_gas,
            gas_turn: sedna::GasTurn::at(block.height),
            retry: sedna.retry_stats(),
        }
    });
    #[cfg(not(feature = "sedna"))]
    drop(gaps);
    let base_fees = rules.schedule(&scheduled, planned.gas_used, network.gas_limit);
    let block_info = block_info_writes(
        &base_fees[0],
        planned.gas_used,
        network.gas_limit,
        &base_fees[1..],
    );
    let epochs = epoch_writes(
        network,
        state,
        epoch_registry,
        block.height,
        changes.pending(),
    )?;
    #[cfg(feature = "zero-downtime-upgrades")]
    let (epochs, clears) = epochs;
    let epoch_written = !epochs.is_empty();
    let misc = misc_writes(network, block);
    let stores: &[(&str, &[Write])] = &[
        (EVMONLY_STORE, &misc),
        (BLOCK_INFO_STORE, &block_info),
        (EPOCH_STORE, &epochs),
        #[cfg(feature = "sedna")]
        (SEDNA_STORE, &sedna.changes),
    ];
    #[cfg(feature = "zero-downtime-upgrades")]
    let changes = if clears.is_empty() {
        changes
    } else {
        let (pending, mut writes) = changes.into_owned();
        let pending = stage_upgrade_clears(state, block.height, pending, &mut writes, clears)?;
        Changes::Owned(pending, writes)
    };
    let changes = match changes {
        Changes::Compact(evm) => evm
            .stage_onto(state, block.height, stores)
            .map(Changes::Compact),
        Changes::Owned(pending, writes) => state
            .stage_onto(pending, block.height, stores)
            .map(|pending| Changes::Owned(pending, writes)),
    }
    .map_err(|error| ExecuteError::Apply(error.into()))?;
    Ok(Plan {
        raw: std::mem::take(&mut block.txs),
        height: block.height,
        hash: block.hash,
        planned,
        base_fees,
        changes,
        for_follow,
        removed,
        epoch_written,
        #[cfg(feature = "sedna")]
        sedna_stats,
    })
}

#[cfg(all(feature = "pq", feature = "sedna"))]
fn strip_sedna_invalid_pq(txs: &mut DecodedTxs, first_tx: usize) -> Option<Vec<usize>> {
    let total = txs.txs.len() + txs.dropped.len();
    if first_tx >= total {
        return None;
    }
    // The usual PQ-only suffix leaves every position unchanged. Avoid
    // allocating two index vectors and moving the entire ordinary prefix.
    let allowed = |tx: &DecodedTx| matches!(tx.tx_type(), 0x70 | 0x71 | 0x72 | 0x74 | 0x76);
    if txs.dropped.is_empty() && txs.txs[first_tx..].iter().all(allowed) {
        return None;
    }
    let mut dropped = txs.dropped.iter().map(|d| d.index).peekable();
    let orig_indices: Vec<usize> = (0..total)
        .filter(|index| dropped.next_if_eq(index).is_none())
        .collect();
    let mut kept_txs = Vec::with_capacity(txs.txs.len());
    let mut remap = Vec::with_capacity(txs.txs.len());
    let mut stripped = false;
    for (orig, tx) in orig_indices.into_iter().zip(std::mem::take(&mut txs.txs)) {
        if orig >= first_tx && !allowed(&tx) {
            stripped = true;
            continue;
        }
        kept_txs.push(tx);
        remap.push(orig);
    }
    txs.txs = kept_txs;
    let before = txs.dropped.len();
    txs.dropped.retain(|d| d.index < first_tx);
    if txs.dropped.len() != before {
        stripped = true;
    }
    stripped.then_some(remap)
}

/// Signature checks use the source committee. Only reward accounting
/// needs the canonical app hash, which the seal may still be computing.
struct CheckedParticipation {
    params: Participation,
    committee: Option<Vec<([u8; 32], u64)>>,
    votes: Vec<axion_gov::distribution::VerifiedVote>,
}

type Activities<'a> = (
    Option<axion_gov::distribution::Production<'a>>,
    Option<CheckedParticipation>,
);

/// Only the verified cut supplies activity. Never consult a local commit
/// or application certificate, whose selection of signers can vary by node.
fn activities<'a>(
    network: &Network,
    registry: Option<&Registry>,
    block: &Block,
    producers: Option<&'a [[u8; 32]]>,
    evidence: Option<Vec<Evidence>>,
) -> Result<Activities<'a>, ExecuteError> {
    let params = network.participation();
    if params.is_some() != evidence.is_some() {
        return Err(ExecuteError::Invalid(BlockError::Internal(
            "missing or unexpected reward evidence input".into(),
        )));
    }
    if network.production_window().is_none() {
        return Ok((None, None));
    }
    let height = block.height;
    let producers = producers.ok_or_else(|| {
        ExecuteError::Invalid(BlockError::Internal(
            "missing verified production input".into(),
        ))
    })?;
    let epochs = network
        .epochs
        .as_ref()
        .ok_or_else(|| internal("missing production epochs".into()))?;
    // Only the first road runs before the registry is written. Production
    // and evidence must use the same schedule as the block context.
    let genesis;
    let registry = match registry {
        Some(row) => row,
        None if height == epochs.first_road => {
            genesis = epochs.genesis().map_err(|e| internal(e.to_string()))?;
            &genesis
        }
        None => return Err(internal("missing production registry".into())),
    };
    let epoch = registry
        .epoch_at(height)
        .ok_or_else(|| internal("production road outside the epoch schedule".into()))?;
    let road_in_epoch = height - epoch.first_road;
    let members = (road_in_epoch == 0).then_some(&epoch.members);
    let production = axion_gov::distribution::Production {
        road_in_epoch,
        committee: members.map(|ms| ms.iter().map(|m| m.key).collect()),
        producers,
    };
    let participation = if let Some((params, evidence)) = params.zip(evidence) {
        let domain = network
            .reward_domain
            .ok_or_else(|| internal("missing reward domain".into()))?;
        let votes = verify_evidence(
            registry,
            epochs.first_road,
            height,
            params.evidence_grace,
            domain,
            &evidence,
        )?;
        Some(CheckedParticipation {
            params,
            committee: members.map(|ms| ms.iter().map(|m| (m.key, m.weight)).collect()),
            votes,
        })
    } else {
        None
    };
    Ok((Some(production), participation))
}

/// The registry retained in application state includes the previous
/// committee at rollover. Both signatures use the source epoch's keys.
fn verify_evidence(
    registry: &Registry,
    first_road: u64,
    height: u64,
    grace: u64,
    domain: Hash,
    records: &[Evidence],
) -> Result<Vec<axion_gov::distribution::VerifiedVote>, ExecuteError> {
    use axion_p2p::verify::{Committee, Epoch, Member};
    use rayon::prelude::*;
    use std::collections::BTreeMap;

    if records.len() > axion_types::MAX_VALIDATORS * axion_p2p::rewards::MAX_LANE_RECORDS {
        return Err(internal("reward record count above road limit".into()));
    }
    let mut sources = BTreeMap::new();
    for record in records {
        let Some(road) = record
            .road()
            .filter(|r| *r < height && height - *r <= grace)
        else {
            continue;
        };
        if road < first_road {
            continue;
        }
        let epoch = registry
            .epoch_at(road)
            .ok_or_else(|| internal("missing reward source committee".into()))?;
        let index = epoch.index;
        if sources.contains_key(&index) || record.epoch() != Some(index) {
            continue;
        }
        let members = epoch
            .members
            .iter()
            .map(|m| Member {
                key: m.key,
                joined: m.joined,
                weight: m.weight,
            })
            .collect();
        let committee = Committee::new(epoch.chain_id, members)
            .map_err(|e| internal(e.to_string()))?
            .with_lane_limits(epoch.params.lanes);
        sources.insert(
            index,
            Epoch {
                index,
                first_road: epoch.first_road,
                next_road: epoch.next_road,
                committee,
            },
        );
    }
    // Preserve committed order when applying the per-member view bound.
    Ok(records
        .par_iter()
        .filter_map(|record| {
            let road = record.road()?;
            if road >= height || height - road > grace {
                return None;
            }
            let v = record.verify(domain, sources.get(&record.epoch()?)?)?;
            Some(axion_gov::distribution::VerifiedVote {
                key: v.key,
                road: v.road,
                epoch: v.epoch,
                view: v.view,
                commitment: v.commitment,
            })
        })
        .collect())
}

fn block_context(
    network: &Network,
    epoch_registry: Option<&Registry>,
    block: &Block,
    parent_hash: &Hash,
    base_fee: U256,
) -> BlockContext {
    let (epoch, closing_epoch) = match (epoch_registry, &network.epochs) {
        (Some(registry), _) => (
            registry.epoch_of(block.height),
            registry.closing_epoch(block.height),
        ),
        (None, Some(params)) => (
            params.epoch_of(block.height),
            params.closing_epoch(block.height),
        ),
        (None, None) => (None, None),
    };
    BlockContext {
        number: block.height,
        timestamp: block.timestamp,
        time_nanos: block.time_nanos,
        gas_limit: network.gas_limit,
        chain_id: network.evm.chain_id,
        coinbase: FEE_COLLECTOR,
        base_fee: base_fee.to_be_bytes(),
        prevrandao: block.prevrandao,
        parent_hash: *parent_hash,
        epoch,
        closing_epoch,
    }
}

fn misc_writes(network: &Network, block: &Block) -> Vec<Write> {
    let mut misc = vec![Write {
        key: CHAIN_ID_KEY.to_vec(),
        value: Some(network.evm.chain_id.to_be_bytes().to_vec()),
    }];
    if let Some(alloc) = network.alloc.as_ref().filter(|a| a.height == block.height) {
        misc.push(Write {
            key: GENESIS_ALLOC_KEY.to_vec(),
            value: Some(alloc.digest().to_vec()),
        });
    }
    misc
}

/// A closing road may clear an upgrade slot written earlier in the same
/// road. Replay in write order against the original view in that case.
#[cfg(feature = "zero-downtime-upgrades")]
fn stage_upgrade_clears(
    state: View<'_>,
    height: u64,
    staged: Pending,
    writes: &mut Vec<Write>,
    clears: Vec<Write>,
) -> Result<Pending, ExecuteError> {
    if clears.is_empty() {
        return Ok(staged);
    }
    drop(staged);
    writes.extend(clears);
    state
        .stage(height, &[("evm", writes)])
        .map_err(|error| ExecuteError::Apply(error.into()))
}

/// The new committee and epoch params depend on staking and governance changes
/// made by this very block.
#[cfg(not(feature = "zero-downtime-upgrades"))]
fn epoch_writes(
    network: &Network,
    state: View<'_>,
    before: Option<Registry>,
    height: u64,
    writes: &Pending,
) -> Result<Vec<Write>, ExecuteError> {
    Ok(match &network.epochs {
        Some(params) => params
            .row_on_with_params(
                before,
                height,
                |slot| {
                    storage_after(
                        state,
                        writes,
                        axion_gov::staking::ADDRESS.into_array(),
                        slot,
                    )
                    .map(U256::from_be_bytes)
                },
                || {
                    let stored = axion_gov::params::read_autobahn_with(|slot| {
                        storage_after(state, writes, axion_gov::params::ADDRESS.into_array(), slot)
                    })?;
                    stored.map(ConsensusParams::from_autobahn).transpose()
                },
            )
            .map_err(|e| internal(e.to_string()))?
            .map(|row| Write {
                key: EPOCH_KEY.to_vec(),
                value: Some(row),
            })
            .into_iter()
            .collect(),
        None => Vec::new(),
    })
}

/// The new committee and epoch params depend on staking and governance changes
/// made by this very block.
/// Returns `(epoch_store_writes, evm_upgrade_slot_clears)`.
#[cfg(feature = "zero-downtime-upgrades")]
fn epoch_writes(
    network: &Network,
    state: View<'_>,
    before: Option<Registry>,
    height: u64,
    writes: &Pending,
) -> Result<(Vec<Write>, Vec<Write>), ExecuteError> {
    let Some(params) = &network.epochs else {
        return Ok((Vec::new(), Vec::new()));
    };
    let closing = match before.as_ref() {
        Some(reg) => reg
            .epochs()
            .iter()
            .any(|e| e.next_road.checked_sub(1) == Some(height)),
        None => params.closing_epoch(height).is_some(),
    };
    let Some(registry) = params
        .registry_on_with_params(
            before,
            height,
            network.genesis_protocol_version,
            |slot| {
                storage_after(
                    state,
                    writes,
                    axion_gov::staking::ADDRESS.into_array(),
                    slot,
                )
                .map(U256::from_be_bytes)
            },
            || {
                let stored = axion_gov::params::read_autobahn_with(|slot| {
                    storage_after(state, writes, axion_gov::params::ADDRESS.into_array(), slot)
                })?;
                stored.map(ConsensusParams::from_autobahn).transpose()
            },
        )
        .map_err(|e| internal(e.to_string()))?
    else {
        return Ok((Vec::new(), Vec::new()));
    };
    let mut evm_clears = Vec::new();
    let registry = if closing {
        let upgrade_addr = axion_gov::upgrade::ADDRESS.into_array();
        let read_u64 = |slot: U256| -> Result<u64, ExecuteError> {
            storage_after(state, writes, upgrade_addr, slot)
                .map(|b| U256::from_be_bytes(b).as_limbs()[0])
                .map_err(|e| internal(e.to_string()))
        };
        let pending = axion_gov::upgrade::PendingProtocolUpgrade {
            plan_id: read_u64(U256::from(axion_gov::upgrade::SLOT_PENDING_PLAN_ID))?,
            version: read_u64(U256::from(axion_gov::upgrade::SLOT_PENDING_VERSION))?,
            earliest_epoch: read_u64(U256::from(axion_gov::upgrade::SLOT_EARLIEST_EPOCH))?,
            expiry_epoch: read_u64(U256::from(axion_gov::upgrade::SLOT_EXPIRY_EPOCH))?,
            min_readiness_bps: read_u64(U256::from(axion_gov::upgrade::SLOT_MIN_READINESS_BPS))?,
        };
        let newest = registry
            .epochs()
            .last()
            .ok_or_else(|| internal("empty epoch registry".to_owned()))?;
        let current_version = newest.protocol_version;
        let target_epoch = newest.index;
        let weights: Vec<([u8; 32], u64)> =
            newest.members.iter().map(|m| (m.key, m.weight)).collect();
        let plan_id = pending.plan_id;
        let mut signal_err: Option<ExecuteError> = None;
        let outcome = axion_gov::upgrade::evaluate_readiness_pure(
            current_version,
            target_epoch,
            pending,
            &weights,
            |key| match read_u64(axion_gov::upgrade::validator_signal_slot(plan_id, key)) {
                Ok(v) => v,
                Err(e) => {
                    if signal_err.is_none() {
                        signal_err = Some(e);
                    }
                    0
                }
            },
        );
        if let Some(err) = signal_err {
            return Err(err);
        }
        if outcome.cleared {
            for slot_num in [
                axion_gov::upgrade::SLOT_PENDING_VERSION,
                axion_gov::upgrade::SLOT_EARLIEST_EPOCH,
                axion_gov::upgrade::SLOT_EXPIRY_EPOCH,
                axion_gov::upgrade::SLOT_MIN_READINESS_BPS,
                axion_gov::upgrade::SLOT_PENDING_PLAN_ID,
            ] {
                let slot = U256::from(slot_num).to_be_bytes::<32>();
                evm_clears.push(Write {
                    key: storage_key(&upgrade_addr, &slot).to_vec(),
                    value: None,
                });
            }
        }
        if outcome.activated {
            registry
                .with_newest_protocol_version(outcome.next_version)
                .map_err(|e| internal(e.to_string()))?
        } else {
            registry
        }
    } else {
        registry
    };
    Ok((
        vec![Write {
            key: EPOCH_KEY.to_vec(),
            value: Some(registry.encode()),
        }],
        evm_clears,
    ))
}

/// `address`'s storage `slot` once the block whose EVM writes are `writes` has
/// executed on `state`.
fn storage_after(
    state: View<'_>,
    writes: &Pending,
    address: [u8; 20],
    slot: U256,
) -> Result<[u8; 32], EpochError> {
    let slot = slot.to_be_bytes::<32>();
    match writes.storage_change(&address, &slot) {
        Some(value) => Ok(value),
        None => state
            .storage(&address, &slot)
            .map_err(|e| EpochError::from(e.to_string())),
    }
}

/// The highest base fee `base_fees`, a block's schedule, sets for the blocks
/// after it: what a transaction must pay to be eligible at each of them.
pub fn admission_base_fee(base_fees: &[U256]) -> U256 {
    base_fees.iter().skip(1).copied().max().unwrap_or_default()
}

/// The base fee schedule the `block_info` rows in `state` hold, or the genesis
/// one before the first block writes the rows.
pub fn scheduled_base_fees(state: View<'_>) -> Result<Vec<U256>, ExecuteError> {
    let base_fee_key = physical_key(BLOCK_INFO_STORE, BASE_FEE_KEY).1;
    let sched_key = physical_key(BLOCK_INFO_STORE, SCHEDULED_BASE_FEES_KEY).1;
    let base_fee_row = state
        .shared_row(&base_fee_key)
        .map_err(|e| internal(e.to_string()))?;
    let sched_row = state
        .shared_row(&sched_key)
        .map_err(|e| internal(e.to_string()))?;
    match (base_fee_row, sched_row) {
        (None, None) => Ok(Rules::genesis_schedule()),
        (Some(bf), Some(sched)) => {
            let hdr = value_header(0).len();
            let base_fee = bf
                .value()
                .get(hdr..)
                .and_then(decode_base_fee)
                .ok_or_else(|| internal("malformed block_info/base_fee row".to_owned()))?;
            let scheduled = sched
                .value()
                .get(hdr..)
                .and_then(decode_scheduled_base_fees)
                .ok_or_else(|| {
                    internal("malformed block_info/scheduled_base_fees row".to_owned())
                })?;
            let mut fees = Vec::with_capacity(1 + scheduled.len());
            fees.push(base_fee);
            fees.extend(scheduled);
            Ok(fees)
        }
        _ => Err(internal("incomplete block_info base fee rows".to_owned())),
    }
}

fn internal(error: String) -> ExecuteError {
    ExecuteError::Apply(BlockError::Internal(error))
}

/// Hashes a [`plan`] made on `state` and `tip` without changing either.
pub fn seal(
    state: &FlatState,
    network: &Network,
    tip: &Tip,
    plan: &Plan,
) -> Result<Seal, ExecuteError> {
    seal_inner(state, network, tip, plan, false)
}

/// Like [`seal`], and when `retain_bud` is true also keeps the sorted budlets
/// and built BUD Merkle tree on the returned [`Seal`] with zero extra hashing.
#[cfg(feature = "bud-proofs")]
pub fn seal_with_bud(
    state: &FlatState,
    network: &Network,
    tip: &Tip,
    plan: &Plan,
    retain_bud: bool,
) -> Result<Seal, ExecuteError> {
    seal_inner(state, network, tip, plan, retain_bud)
}

fn seal_inner(
    state: &FlatState,
    network: &Network,
    tip: &Tip,
    plan: &Plan,
    #[cfg_attr(not(feature = "bud-proofs"), allow(unused_variables))] retain_bud: bool,
) -> Result<Seal, ExecuteError> {
    let pending = plan.pending();
    state
        .check_staged(pending)
        .map_err(|e| ExecuteError::Apply(BlockError::Internal(e)))?;
    let changes = pending.shared_changes();
    let receipts = || {
        executed_receipt_hash(&plan.planned.receipts)
            .map_err(|e| ExecuteError::Apply(BlockError::Internal(e.to_owned())))
    };
    let bud = || {
        #[cfg(feature = "bud-proofs")]
        if retain_bud {
            let (budlets, tree) = budlets_tree(changes).map_err(ExecuteError::Apply)?;
            return Ok((tree.bud_hash(), Some((budlets, tree))));
        }
        let hash = budlets_hash(changes).map_err(ExecuteError::Apply)?;
        Ok::<_, ExecuteError>((
            hash,
            #[cfg(feature = "bud-proofs")]
            None,
        ))
    };
    let lattices = || {
        // Split the current road's Sedna rows before filling the full delta
        // cache. The parent lattice is the starting point for both hashes.
        #[cfg(feature = "sedna")]
        let without_sedna = if network.sedna_active(plan.height) {
            pending.delta_without_prefix(b"sedna/")
        } else {
            None
        };
        let mut lattice = state.lattice().clone();
        lattice.merge(pending.delta());
        let state_hash = lattice.checksum();
        // The EVM lattice is the state's without the misc rows.
        #[cfg(feature = "sedna")]
        if let Some(delta) = without_sedna {
            lattice.clone_from(state.lattice());
            lattice.merge(&delta);
        }
        let misc = [CHAIN_ID_KEY, GENESIS_ALLOC_KEY]
            .map(|key| (EVMONLY_STORE, key))
            .into_iter()
            .chain(
                [
                    BASE_FEE_KEY,
                    GAS_USED_KEY,
                    GAS_LIMIT_KEY,
                    SCHEDULED_BASE_FEES_KEY,
                ]
                .map(|key| (BLOCK_INFO_STORE, key)),
            )
            .chain([(EPOCH_STORE, EPOCH_KEY)]);
        for (store, key) in misc {
            let key = physical_key(store, key).1;
            if let Ok(at) = changes.binary_search_by(|(k, _, _)| k.as_ref().cmp(&key)) {
                let (_, old, new) = &changes[at];
                let new = new.as_ref().map(|row| row.value());
                let old = old.as_ref().map(|row| row.value());
                lattice.update(&key, new, old);
            }
        }
        let evm_lattice = lattice.checksum();

        (state_hash, evm_lattice)
    };
    // These commitments read the same immutable plan. Check the results in
    // canonical order even when their computation overlaps.
    let (bud, (receipts, (state_hash, evm_lattice))) = if changes.len() >= 256 {
        rayon::join(bud, || rayon::join(receipts, lattices))
    } else {
        (bud(), (receipts(), lattices()))
    };
    let receipt_hash = receipts?;
    #[cfg(feature = "bud-proofs")]
    let (bud_hash, bud_tree) = bud?;
    #[cfg(not(feature = "bud-proofs"))]
    let (bud_hash,) = bud?;
    let app_data = AppHashData {
        chain_id: network.evm.chain_id,
        height: plan.height,
        block_hash: plan.hash,
        state_hash,
        bud_hash,
        receipt_hash,
        previous: tip.app_hash,
    };
    let app_hash = app_data.hash();
    #[cfg(feature = "bud-proofs")]
    let bud_block = bud_tree.map(|(budlets, tree)| {
        Arc::new(BudBlock {
            app_data,
            budlets,
            tree,
        })
    });
    Ok(Seal {
        evm_lattice,
        state_hash,
        bud_hash,
        receipt_hash,
        app_data,
        #[cfg(feature = "bud-proofs")]
        bud_block,
        tip: Tip {
            app_hash,
            block_hash: plan.hash,
        },
    })
}

/// Applies a [`plan`] made on `state` with its [`seal`].
pub fn apply(state: &mut FlatState, plan: Plan, seal: Seal) -> Result<Executed, ExecuteError> {
    apply_inner(state, plan, seal, Changes::into_owned)
}

/// Like [`apply`], omitting the owned logical writes that the follower
/// does not retain. The seal already commits to them.
pub fn apply_for_follow(
    state: &mut FlatState,
    plan: Plan,
    seal: Seal,
) -> Result<Executed<()>, ExecuteError> {
    apply_inner(state, plan, seal, |changes| match changes {
        Changes::Compact(evm) => (evm.into_pending(), ()),
        Changes::Owned(pending, _) => (pending, ()),
    })
}

fn apply_inner<W>(
    state: &mut FlatState,
    plan: Plan,
    seal: Seal,
    unpack: impl FnOnce(Changes) -> (Pending, W),
) -> Result<Executed<W>, ExecuteError> {
    let Plan {
        hash,
        planned,
        base_fees,
        changes,
        removed,
        epoch_written,
        #[cfg(feature = "sedna")]
        sedna_stats,
        ..
    } = plan;
    if seal.tip.block_hash != hash {
        return Err(ExecuteError::Apply(BlockError::Internal(
            "seal of another block".to_owned(),
        )));
    }
    let (pending, writes) = unpack(changes);
    state
        .apply_pending(pending)
        .map_err(|e| ExecuteError::Apply(BlockError::Internal(e)))?;
    Ok(Executed {
        output: BlockOutput {
            receipts: planned.receipts,
            txs: planned.txs,
            gas_used: planned.gas_used,
            evm_lattice: seal.evm_lattice,
            writes,
            rejected: planned.rejected,
        },
        state_hash: seal.state_hash,
        bud_hash: seal.bud_hash,
        receipt_hash: seal.receipt_hash,
        app_data: seal.app_data,
        #[cfg(feature = "bud-proofs")]
        bud_block: seal.bud_block,
        tip: seal.tip,
        base_fees,
        removed,
        epoch_written,
        #[cfg(feature = "sedna")]
        sedna_stats,
    })
}

/// Applies a [`plan`] made on `state` and `tip`, and hashes the result.
pub fn commit(
    state: &mut FlatState,
    network: &Network,
    tip: &Tip,
    plan: Plan,
) -> Result<Executed, ExecuteError> {
    let seal = seal(state, network, tip, &plan)?;
    apply(state, plan, seal)
}

/// Executes `next` on the state that `plan`, made on `state`, leaves.
/// Weighted participation requires the parent's sealed app hash. Use
/// [`seal_and_plan`] for that profile.
pub fn plan_next(
    engine: &dyn Engine,
    state: &FlatState,
    network: &Network,
    plan: &Plan,
    next: Decoded,
) -> Result<Plan, ExecuteError> {
    plan_next_inner(engine, state, network, plan, next, false)
}

fn plan_next_inner(
    engine: &dyn Engine,
    state: &FlatState,
    network: &Network,
    plan: &Plan,
    mut next: Decoded,
    sealing: bool,
) -> Result<Plan, ExecuteError> {
    let mut child = prepare_after(state, network, plan, &mut next)?;
    // Parallel reads still pay when workers are idle or lookups may do I/O.
    if sealing && plan.for_follow && state.base().is_none() {
        child.txs.prefer_local_nonce_reads();
    }
    finish_plan(engine, network, child, None, plan.for_follow)
}

fn prepare_after<'a>(
    state: &'a FlatState,
    network: &Network,
    plan: &'a Plan,
    next: &'a mut Decoded,
) -> Result<Prepared<'a>, ExecuteError> {
    let after = state
        .after(plan.pending())
        .map_err(|e| ExecuteError::Apply(BlockError::Internal(e)))?;
    prepare_on(after, network, &plan.hash, Some(&plan.base_fees), next)
}

/// A stage's result, how long it ran, and when it ended since the stages
/// beside it began.
pub type Timed<T> = (Result<T, ExecuteError>, Duration, Duration);

/// Seals a [`plan`] made on `state` and `tip` on `sealer` while `next`
/// executes on the state the plan leaves. Weighted participation overlaps
/// preparation with sealing and waits for the sealed hash before begin-block.
/// Durations count active work. End times include scheduling and join waits.
pub fn seal_and_plan(
    engine: &dyn Engine,
    sealer: &ThreadPool,
    state: &FlatState,
    network: &Network,
    tip: &Tip,
    plan: &Plan,
    next: Decoded,
) -> (Timed<Seal>, Timed<Plan>) {
    seal_and_plan_inner(engine, sealer, state, network, tip, plan, next, false)
}

/// Like [`seal_and_plan`], and when `retain_bud` is true keeps the sorted
/// budlets and built BUD Merkle tree on the returned [`Seal`].
#[cfg(feature = "bud-proofs")]
#[allow(clippy::too_many_arguments)]
pub fn seal_and_plan_with_bud(
    engine: &dyn Engine,
    sealer: &ThreadPool,
    state: &FlatState,
    network: &Network,
    tip: &Tip,
    plan: &Plan,
    next: Decoded,
    retain_bud: bool,
) -> (Timed<Seal>, Timed<Plan>) {
    seal_and_plan_inner(engine, sealer, state, network, tip, plan, next, retain_bud)
}

#[allow(clippy::too_many_arguments)]
fn seal_and_plan_inner(
    engine: &dyn Engine,
    sealer: &ThreadPool,
    state: &FlatState,
    network: &Network,
    tip: &Tip,
    plan: &Plan,
    next: Decoded,
    retain_bud: bool,
) -> (Timed<Seal>, Timed<Plan>) {
    let mut sealed = None;
    let began = Instant::now();
    let mut seal = || {
        let started = Instant::now();
        let seal = seal_inner(state, network, tip, plan, retain_bud);
        sealed = Some((seal, started.elapsed(), began.elapsed()));
    };
    if network.participation().is_some() {
        let mut next = next;
        let (child, preparation) = sealer.in_place_scope(|scope| {
            scope.spawn(|_| seal());
            let started = Instant::now();
            let child = prepare_after(state, network, plan, &mut next).map(|mut child| {
                // A reconstructed Sedna suffix may still be filtered.
                if !network.sedna_active(child.block.height) {
                    child.txs.rank(child.scheduled[1]);
                }
                child
            });
            (child, started.elapsed())
        });
        // A vote in r+1 may refer to the exact post-state of r. A failed
        // parent seal takes precedence even if preparation failed as well.
        let sealed = sealed.expect("the seal ran");
        let started = Instant::now();
        let following = match &sealed.0 {
            Ok(s) => child.and_then(|c| {
                finish_plan(engine, network, c, Some(s.tip.app_hash), plan.for_follow)
            }),
            Err(_) => Err(internal("parent seal failed".into())),
        };
        return (
            sealed,
            (following, preparation + started.elapsed(), began.elapsed()),
        );
    }
    let next = sealer.in_place_scope(|scope| {
        scope.spawn(|_| seal());
        let started = Instant::now();
        let next = plan_next_inner(engine, state, network, plan, next, true);
        (next, started.elapsed(), began.elapsed())
    });
    (sealed.expect("the seal ran"), next)
}

/// Hash-only sealing keeps just one digest per row. The proof path still
/// retains the owned budlets and every level of their tree.
fn budlets_hash(rows: &[SharedChange]) -> Result<Hash, BlockError> {
    use rayon::prelude::*;

    if !rows.is_sorted_by(|a, b| a.0 < b.0) {
        return Err(BlockError::Internal(
            "BUD keys are not strictly increasing".into(),
        ));
    }
    let mut hashes = Vec::with_capacity(rows.len());
    if rows.len() < 256 {
        let mut buf = Vec::new();
        for row in rows {
            hashes.push(row_leaf(row, &mut buf)?);
        }
    } else {
        // Keep scratch local to a run of rows. Return the first bad
        // header in key order, regardless of worker completion order.
        hashes.resize(rows.len(), [0; 32]);
        let error = rows
            .par_chunks(64)
            .zip(hashes.par_chunks_mut(64))
            .find_map_first(|(rows, hashes)| {
                let mut buf = Vec::new();
                for (row, hash) in rows.iter().zip(hashes) {
                    match row_leaf(row, &mut buf) {
                        Ok(value) => *hash = value,
                        Err(e) => return Some(e),
                    }
                }
                None
            });
        if let Some(e) = error {
            return Err(e);
        }
    }
    Ok(compute_bud_hash(
        hashes.len() as u64,
        crate::apphash::root_of(hashes),
    ))
}

fn row_leaf((key, old, new): &SharedChange, buf: &mut Vec<u8>) -> Result<Hash, BlockError> {
    let malformed =
        || BlockError::Internal(format!("malformed stored value at {}", hex::encode(key)));
    buf.clear();
    if let Some(stored) = new {
        axion_bud::append_bud_payload(stored.value(), buf).ok_or_else(malformed)?;
    }
    let split = buf.len();
    let since = match old {
        Some(stored) => axion_bud::append_bud_payload(stored.value(), buf).ok_or_else(malformed)?,
        None => 0,
    };
    let (value, previous) = buf.split_at(split);
    Budlet {
        key,
        value,
        previous,
        not_modified_since: since,
    }
    .leaf_hash()
    .map_err(|e| BlockError::Internal(e.to_string()))
}

/// Builds the sorted owned budlets and retained BUD Merkle tree for the rows a
/// block changes, already sorted in key order.
#[cfg(feature = "bud-proofs")]
fn budlets_tree(changes: &[SharedChange]) -> Result<(Vec<OwnedBudlet>, BudTree), BlockError> {
    let malformed = |key: &[u8]| {
        BlockError::Internal(format!("malformed stored value at {}", hex::encode(key)))
    };
    let mut budlets = Vec::with_capacity(changes.len());
    for (key, old, new) in changes {
        let value = match new {
            Some(row) => bud_payload(row.value()).ok_or_else(|| malformed(key))?.0,
            None => Vec::new(),
        };
        let (previous, since) = match old {
            Some(stored) => bud_payload(stored.value()).ok_or_else(|| malformed(key))?,
            None => (Vec::new(), 0),
        };
        budlets.push(OwnedBudlet {
            key: key.to_vec(),
            value,
            previous,
            not_modified_since: since,
        });
    }
    let tree = BudTree::from_owned(&budlets).map_err(|e| BlockError::Internal(e.to_string()))?;
    Ok((budlets, tree))
}

#[cfg(test)]
mod tests;
