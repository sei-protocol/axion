//! Cross-height deterministic symbol accumulator and decoder (arXiv:2512.17045v2 §4–5).

use std::collections::{hash_map, BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

pub(crate) const MAX_REPAIR_ROWS: usize = 16;

/// Phase 1 consensus limits. Closed IDs count until their inclusive expiry
/// because removing them sooner would allow the same payload to execute twice.
pub const MAX_RETAINED_IDS: usize = 262_144;
/// Maximum total bytes of retained symbols and their serialized indices. Per-entry metadata
/// and the expiry index are bounded separately by `MAX_RETAINED_IDS`.
pub const MAX_RETAINED_SYMBOL_BYTES: usize = 256 * 1024 * 1024;
/// Bound the deletion work concentrated at one expiry, including closed IDs.
/// Each expiry additionally needs at most 512 pages of 16 IDs.
pub const MAX_EXPIRY_ROWS: usize = 8192;

mod checkpoint;
pub use checkpoint::Change;

use rayon::prelude::*;

use crate::bundle::{self, LaneKey, PreHeader, SIGMA_LEN};
use crate::codec::{self, CodecError};

/// V9 per-road reconstruction budget in weighted work units. Admission
/// bounds a full generic solve, including repairs, to 1/8 of this budget.
pub const MAX_ROAD_DECODE_OPS: u64 = 150_000_000;

/// One signed transaction or microbatch reconstructed and commitment-verified at `height`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedPayload {
    pub tx_id: [u8; 32],
    pub height: u64,
    /// Inclusive deadline signed by the sender, also for nonce-gap retries.
    pub expiry: u64,
    pub payload: Vec<u8>,
    pub gas_limit: u64,
    /// PIVOT-K pivotal prefix counts (`I*`, first `K = decode_threshold`
    /// distinct symbols in deterministic resolution order), sorted by lane.
    /// This includes temporary rows used to complete a decode at capacity.
    /// Extra rows needed to resolve a rank-deficient prefix do not change `I*`.
    pub pivotal_shares: Vec<(LaneKey, u16)>,
    /// Provisional PIVOT-K allocations (`shares * (bounty / K)`) sorted by lane
    /// (arXiv:2603.17614v1 §5). The remainder `bounty % K` stays unallocated.
    /// Empty when `bounty < K`. These are informational only. The accumulator
    /// never reserves funds or transfers balances.
    pub pivotal_payouts: Vec<(LaneKey, u64)>,
}

/// Summary of ingesting all Sedna bundles from one finalized road block.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RoadOutcome {
    /// Gas left from the supplied solve budget, including the cost of failed solves.
    pub remaining_gas: Option<u64>,
    /// Payloads decoded at this height, ordered deterministically by `tx_id`.
    /// The caller expands microbatches before normal transaction processing.
    pub decoded: Vec<DecodedPayload>,
    /// Finalized bundles that failed decoding or `Ver = 1` and were dropped.
    pub dropped_invalid: usize,
    /// Verified bundles whose new rows did not fit. No partial entry is saved.
    pub dropped_capacity: usize,
    /// Verified finalized bundle positions, including repeated copies.
    pub verified_bundles: usize,
    /// Distinct bundles reusing a complete local signature check.
    /// Telemetry only. Never part of consensus or checkpoints.
    pub reused_checks: usize,
    /// Total serialized bytes of verified finalized bundles.
    pub verified_bytes: usize,
    /// Distinct payload IDs admitted to the accumulator for the first time.
    pub new_payloads: usize,
    /// New payloads retained below the symbol threshold after their first road.
    pub incomplete_first_road: usize,
    /// Ready payloads still queued at road end, counted once per road waited.
    pub deferred_payload_roads: usize,
    /// New symbol value bytes emitted for checkpoints, including indices and lane keys.
    pub checkpoint_symbol_bytes: usize,
    /// Pending and closed IDs pruned at the end of their expiry road.
    pub expired: usize,
    /// Payloads whose reconstruction failed commitment check or codec invariants.
    pub decode_failed: usize,
    /// Ready payloads whose reconstruction was rank-deficient (underdetermined).
    pub decode_underdetermined: usize,
    /// Retained payload IDs (pending + closed) in the accumulator at road end.
    pub retained_ids: usize,
    /// Retained symbol bytes in the accumulator at road end.
    pub retained_symbol_bytes: usize,
}

struct Symbol {
    index: u32,
    lane: LaneKey,
    bytes: bytes::Bytes,
}

/// Rows stay in first-arrival order for checkpoint slots and PIVOT-K.
/// Only the worker's borrowed view is sorted for reconstruction.
#[derive(Default)]
struct Symbols {
    rows: Vec<Symbol>,
    // Most rounds fit in one word. Arbitrary rateless repair indices
    // must not require allocation proportional to the largest index.
    prefix: u64,
    extra: BTreeSet<u32>,
}

impl Symbols {
    fn len(&self) -> usize {
        self.rows.len()
    }

    fn contains(&self, index: u32) -> bool {
        if (1..=u64::BITS).contains(&index) {
            self.prefix & (1 << (index - 1)) != 0
        } else {
            self.extra.contains(&index)
        }
    }

    // Both the wire and checkpoint decoders require nonzero, distinct indices.
    fn push(&mut self, index: u32, lane: LaneKey, bytes: bytes::Bytes) {
        debug_assert!(index > 0 && !self.contains(index));
        if index <= u64::BITS {
            self.prefix |= 1 << (index - 1);
        } else {
            self.extra.insert(index);
        }
        self.rows.push(Symbol { index, lane, bytes });
    }

    fn last_index(&self) -> u32 {
        self.extra
            .last()
            .copied()
            .unwrap_or_else(|| u64::BITS - self.prefix.leading_zeros())
    }
}

enum EntryState {
    Pending {
        pre: PreHeader,
        commitment: [u8; 32],
        symbols: Symbols,
        /// Number of `sym/<tx_id>/<slot>` rows already committed in checkpoint state.
        persisted_slots: u16,
    },
    /// Already decoded (or failed commitment check) and kept until `expiry` so
    /// late/duplicate bundles cannot re-trigger execution.
    Closed,
}

// Finalized height, completion number on this lane, original road position.
type Ready = (u64, u32, u32);

/// A verified bundle that can complete an entry without storing its symbol rows.
struct Finishing {
    ready: Ready,
    lane: LaneKey,
    rows: bundle::CandidateRows,
}

struct Entry {
    ready_since: Option<Ready>,
    state: EntryState,
}

fn max_rows(pre: &PreHeader) -> usize {
    usize::from(pre.decode_threshold) + MAX_REPAIR_ROWS
}

fn row_bytes(pre: &PreHeader) -> usize {
    usize::from(pre.symbol_len) + bundle::SYMBOL_META_OVERHEAD + std::mem::size_of::<LaneKey>()
}

struct PivotK {
    shares: Vec<(LaneKey, u16)>,
    payouts: Vec<(LaneKey, u64)>,
}

/// Computes the deterministic PIVOT-K pivotal prefix `I*` (first `K` distinct
/// symbols in resolution order) and uniform `B / K` per-symbol bounty split
/// across the lanes that first contributed them (arXiv:2603.17614v1 §5).
fn compute_pivot_k(pre: &PreHeader, rows: &[Symbol], finishing: Option<&Finishing>) -> PivotK {
    let k = usize::from(pre.decode_threshold);
    let mut counts: BTreeMap<LaneKey, u16> = BTreeMap::new();
    // Scratch rows were deduplicated against retained rows at admission.
    let retained = rows.iter().map(|row| row.lane);
    let scratch = finishing
        .into_iter()
        .flat_map(|b| std::iter::repeat_n(b.lane, b.rows.len()));
    for lane in retained.chain(scratch).take(k) {
        *counts.entry(lane).or_insert(0) += 1;
    }
    let per_symbol = pre.bounty / k as u64;
    let shares: Vec<(LaneKey, u16)> = counts.iter().map(|(&l, &c)| (l, c)).collect();
    let payouts: Vec<(LaneKey, u64)> = if per_symbol == 0 {
        Vec::new()
    } else {
        counts
            .into_iter()
            .map(|(l, c)| (l, u64::from(c).saturating_mul(per_symbol)))
            .collect()
    };
    PivotK { shares, payouts }
}

impl Entry {
    /// Keep only rows this ID can accept, in their original order.
    /// The parser already rules out duplicate indices inside one wire.
    fn additions(&self, incoming: &mut bundle::CandidateRows) -> Option<usize> {
        let EntryState::Pending { pre, symbols, .. } = &self.state else {
            return None;
        };
        incoming.retain(|(j, _)| !symbols.contains(*j));
        incoming.truncate(max_rows(pre) - symbols.len());
        (!incoming.is_empty()).then_some(symbols.len())
    }

    fn retained_bytes(&self) -> usize {
        match &self.state {
            EntryState::Pending { pre, symbols, .. } => symbols.len() * row_bytes(pre),
            EntryState::Closed => 0,
        }
    }
}

// Only tests inject smaller limits. Nodes cannot tune these locally.
#[derive(Clone, Copy)]
struct Capacity {
    max_ids: usize,
    free_symbol_bytes: usize,
    used_symbol_bytes: usize,
}

impl Capacity {
    const INITIAL: Self = Self {
        max_ids: MAX_RETAINED_IDS,
        free_symbol_bytes: MAX_RETAINED_SYMBOL_BYTES,
        used_symbol_bytes: 0,
    };

    fn charge(&mut self, bytes: usize) -> bool {
        let Some(remaining) = self.free_symbol_bytes.checked_sub(bytes) else {
            return false;
        };
        self.free_symbol_bytes = remaining;
        self.used_symbol_bytes += bytes;
        true
    }

    fn release(&mut self, bytes: usize) {
        self.free_symbol_bytes += bytes;
        self.used_symbol_bytes -= bytes;
    }
}

#[derive(Default)]
struct ExpiryBucket {
    ids: Vec<[u8; 32]>,
    symbols: usize,
}

impl ExpiryBucket {
    fn fits(&self, additional_rows: usize) -> bool {
        self.ids.len() + self.symbols + additional_rows <= MAX_EXPIRY_ROWS
    }
}

/// Stateless, owned inputs for one finalized road, safe to prepare while
/// its parent is executing. Raw wire buffers can be dropped before the wait.
/// Authentication can also run before the parent wait. Only ingestion changes state.
pub struct PreparedRoad {
    height: u64,
    order: Vec<(usize, usize)>,
    candidates: Vec<Option<bundle::Candidate>>,
    signatures: bundle::RoadSignatures,
    checks: Option<bundle::RoadChecks>,
}

// Only large roads amortize a temporary ID table and shared row pages.
const BULK_WIRES: usize = 1_024;

type Wire<'a> = (LaneKey, &'a [u8]);

struct DistinctBundles<'a> {
    wires: Vec<&'a Wire<'a>>,
    order: Vec<(usize, usize)>,
}

impl<'a> DistinctBundles<'a> {
    fn new(bundles: &'a [Wire<'a>]) -> Self {
        // Lane blocks normally arrive contiguously. Split only when no
        // validator reappears later, so duplicate checks never cross runs.
        // Fall back for small or highly fragmented roads.
        const MIN_AVERAGE_RUN: usize = 16;
        if bundles.len() < BULK_WIRES {
            return Self::index(bundles);
        }
        let mut seen = std::collections::HashSet::new();
        let mut lanes = Vec::new();
        for lane in bundles.chunk_by(|a, b| a.0 == b.0) {
            if !seen.insert(lane[0].0) || lanes.len() >= bundles.len() / MIN_AVERAGE_RUN {
                return Self::index(bundles);
            }
            lanes.push(lane);
        }
        if lanes.len() == 1 {
            return Self::index(bundles);
        }
        // Indexed collection keeps the original lane order. Offset each
        // local index by the number of preceding distinct wires, not positions.
        let parts: Vec<_> = lanes.into_par_iter().map(Self::index).collect();
        let mut all = Self {
            wires: Vec::with_capacity(parts.iter().map(|p| p.wires.len()).sum()),
            order: Vec::with_capacity(bundles.len()),
        };
        for part in parts {
            let base = all.wires.len();
            all.order
                .extend(part.order.into_iter().map(|(i, n)| (base + i, n)));
            all.wires.extend(part.wires);
        }
        all
    }

    /// Bring related round proofs into the same parsing job. A stable
    /// counting pass on two untrusted ID bytes only changes work placement.
    /// Keep every original lane position (including repeats) in `order`.
    fn cluster_rounds(&mut self) {
        let n = self.wires.len();
        if n < BULK_WIRES
            || !self
                .wires
                .iter()
                .take(64)
                .any(|wire| bundle::has_round_flag(wire.1))
        {
            return;
        }
        let bins = n.min(1 << 16).next_power_of_two();
        let mut offsets = vec![0usize; bins];
        let mut positions = Vec::with_capacity(n);
        for (_, wire) in &self.wires {
            let prefix = match wire {
                [_, a, b, ..] => u16::from_be_bytes([*a, *b]),
                _ => 0,
            };
            let bin = usize::from(prefix) & (bins - 1);
            offsets[bin] += 1;
            positions.push(bin);
        }
        let mut next = 0;
        for offset in &mut offsets {
            let count = *offset;
            *offset = next;
            next += count;
        }
        let mut sorted = vec![self.wires[0]; n];
        for (position, &wire) in positions.iter_mut().zip(&self.wires) {
            let offset = &mut offsets[*position];
            *position = *offset;
            sorted[*offset] = wire;
            *offset += 1;
        }
        self.wires = sorted;
        for (index, _) in &mut self.order {
            *index = positions[*index];
        }
    }

    fn index(bundles: &'a [Wire<'a>]) -> Self {
        // Preserve every finalized position for metrics and scheduling, but
        // parse and verify an exact repeat only once. Include the actual lane
        // so a misplaced copy cannot borrow another lane's successful check.
        // Almost every lane has just one wire per ID. Index a short prefix
        // (type and ID) first, then compare the entire wire on a hit. For
        // repairs or conflicting copies with the same prefix use full-wire
        // hashing instead of scanning a growing list of variants.
        let capacity = bundles.len().min(65_536);
        let mut distinct: Vec<&Wire> = Vec::with_capacity(capacity);
        let mut first = HashMap::with_capacity(capacity);
        let mut variants = HashMap::new();
        let mut order = Vec::with_capacity(bundles.len());
        for wire @ (lane, raw) in bundles {
            let prefix = &raw[..raw.len().min(1 + 32)];
            let index = match first.entry((lane, prefix)) {
                hash_map::Entry::Vacant(slot) => {
                    let index = distinct.len();
                    slot.insert(index);
                    distinct.push(wire);
                    index
                }
                hash_map::Entry::Occupied(slot) => {
                    let index = *slot.get();
                    if distinct[index].1 == *raw {
                        index
                    } else {
                        *variants.entry(wire).or_insert_with(|| {
                            distinct.push(wire);
                            distinct.len() - 1
                        })
                    }
                }
            };
            order.push((index, raw.len()));
        }
        Self {
            wires: distinct,
            order,
        }
    }
}

impl PreparedRoad {
    pub fn new(height: u64, bundles: &[(LaneKey, &[u8])]) -> Self {
        let mut indexed = DistinctBundles::new(bundles);
        indexed.cluster_rounds();
        let bulk = indexed.wires.len() >= BULK_WIRES;
        Self::parse(height, indexed, bulk)
    }

    fn parse(height: u64, indexed: DistinctBundles<'_>, pooled: bool) -> Self {
        let DistinctBundles {
            wires: distinct,
            order,
        } = indexed;
        // Reject malformed IDs and lane metadata before either signature check.
        let headers = bundle::RoadHeaders::new(distinct.len());
        // Bound partially filled pages even when few wires survive parsing.
        let min_job = if pooled {
            (distinct.len() / 64).min(256)
        } else {
            1
        };
        let candidates: Vec<_> = distinct
            .par_iter()
            .enumerate()
            .with_min_len(min_job)
            .map_init(
                || bundle::ParseScratch::new(pooled),
                |scratch, (i, &&(lane, raw))| headers.prepare(i, raw, lane, height, scratch).ok(),
            )
            .collect();

        Self {
            height,
            order,
            candidates,
            signatures: headers.finish(),
            checks: None,
        }
    }

    /// Check the immutable candidates before waiting for the applied parent.
    /// The cache only reuses exact admission receipts. No gas, priority or
    /// checkpoint decisions are made until the accumulator consumes this road.
    pub fn authenticate(&mut self, cache: &bundle::IngressCache) {
        self.checks
            .get_or_insert_with(|| self.signatures.verify(&self.candidates, Some(cache)));
    }

    /// Drop an entirely rejected shard list before the pipeline's parent
    /// wait. Count positions, including repeated wires. If any candidate
    /// survived, retain every position for deterministic scheduling.
    pub fn discard_if_all_rejected(&mut self) -> usize {
        if self.candidates.iter().any(Option::is_some) {
            return 0;
        }
        let rejected = self.order.len();
        self.order = Vec::new();
        self.candidates = Vec::new();
        rejected
    }

    pub fn is_empty(&self) -> bool {
        self.order.is_empty()
    }
}

/// Deterministic Sedna state machine held alongside chain execution state.
pub struct Accumulator {
    entries: HashMap<[u8; 32], Entry>,
    capacity: Capacity,
    /// Oldest road first, then round-robin by completing lane.
    deferred: BTreeSet<(Ready, [u8; 32])>,
    decode_ops_budget: u64,
    ingress: Option<Arc<bundle::IngressCache>>,
    // Append in consensus order, rewriting only new and expired pages.
    expiry: BTreeMap<u64, ExpiryBucket>,
    dirty: BTreeSet<[u8; 32]>,
    /// Newly appended `(tx_id, start_slot..end_slot)` symbol rows for this road.
    dirty_symbols: Vec<([u8; 32], std::ops::Range<u16>)>,
    /// Previously persisted `sym/<tx_id>/0..count` rows to delete when an entry closes or expires.
    deleted_slots: BTreeMap<[u8; 32], u16>,
    pages: BTreeSet<(u64, usize)>,
}

/// A finalized road whose rows have been ingested in order, awaiting its gas
/// budget. Owns the accumulator so a partial road cannot be checkpointed or
/// followed by another road before [`Self::solve`].
#[must_use]
pub struct FoldedRoad {
    accumulator: Accumulator,
    pending: PendingRoad,
}

struct PendingRoad {
    height: u64,
    outcome: RoadOutcome,
    finishing: BTreeMap<[u8; 32], Finishing>,
    pooled: bool,
    preview: Option<Preview>,
}

enum DecodeOutcome {
    Verified(Vec<u8>, PivotK),
    BadCommitment,
    Underdetermined,
    Fatal,
}

struct Preview {
    cost: u64,
    results: Vec<([u8; 32], DecodeOutcome)>,
}

impl FoldedRoad {
    /// Reconstruct privately while waiting for the parent gas budget. Do
    /// this only for an entirely fresh queue that fits one road's limits.
    /// Even if the parent leaves no gas, no old backlog is decoded again.
    pub fn predecode(&mut self, gas_limit: u64) {
        let acc = &self.accumulator;
        let pending = &mut self.pending;
        if pending.preview.is_some()
            || acc
                .deferred
                .first()
                .is_none_or(|&((height, _, _), _)| height != pending.height)
        {
            return;
        }
        let (ids, left) = acc.select(&pending.finishing, gas_limit);
        if ids.len() == acc.deferred.len() {
            pending.preview = Some(Preview {
                cost: gas_limit - left,
                results: acc.reconstruct(&pending.finishing, &ids),
            });
        }
    }

    /// Verified bytes in payload ID order. A smaller parent budget can
    /// still remove any of these before execution.
    pub fn preview_payloads(&self) -> impl Iterator<Item = &[u8]> {
        self.pending
            .preview
            .iter()
            .flat_map(|preview| &preview.results)
            .filter_map(|(_, outcome)| match outcome {
                DecodeOutcome::Verified(payload, _) => Some(payload.as_slice()),
                _ => None,
            })
    }

    /// Apply the solve budget, prune expired entries and finish the checkpoint
    /// changes for this road. Extract them before folding the next road.
    pub fn solve(self, gas: u64) -> (Accumulator, RoadOutcome) {
        let mut accumulator = self.accumulator;
        let outcome = accumulator.solve_road(self.pending, gas);
        (accumulator, outcome)
    }
}

/// One working entry per ID. The header index is for lookup only. All
/// observable decisions still use the original finalized positions.
struct RoadSlots {
    index: Vec<Vec<usize>>,
    entries: Vec<Option<([u8; 32], Entry)>>,
}
impl Default for Accumulator {
    fn default() -> Self {
        Self::new()
    }
}

impl Accumulator {
    pub fn new() -> Self {
        Self::with_decode_budget(MAX_ROAD_DECODE_OPS)
    }

    pub fn with_decode_budget(decode_ops_budget: u64) -> Self {
        Self {
            entries: HashMap::new(),
            capacity: Capacity::INITIAL,
            deferred: BTreeSet::new(),
            expiry: BTreeMap::new(),
            dirty: BTreeSet::new(),
            dirty_symbols: Vec::new(),
            deleted_slots: BTreeMap::new(),
            pages: BTreeSet::new(),
            decode_ops_budget,
            ingress: None,
        }
    }

    /// Supply only this validator's local successes. Replay and recovery
    /// use the same validation rules with an empty cache.
    pub fn with_ingress_cache(mut self, ingress: Arc<bundle::IngressCache>) -> Self {
        self.ingress = Some(ingress);
        self
    }

    pub fn has_deferred(&self) -> bool {
        !self.deferred.is_empty()
    }

    pub fn retained_ids(&self) -> usize {
        self.entries.len()
    }

    pub fn retained_symbol_bytes(&self) -> usize {
        self.capacity.used_symbol_bytes
    }

    pub fn pending_count(&self) -> usize {
        self.entries
            .values()
            .filter(|e| matches!(e.state, EntryState::Pending { .. }))
            .count()
    }

    /// Ingests all Sedna bundles from finalized road `height`.
    ///
    /// `bundles` MUST be supplied in deterministic `(lane, intra_block_position)`
    /// order so per-`(txID, j)` deduplication matches every other validator
    /// (§4 Deduplication order, §5.1 Lemma 1).
    ///
    /// Deliberate Autobahn deviation from §5.1 Lemma 1: bundles with `Ver = 0`
    /// are deterministically dropped here rather than invalidating the finalized
    /// road block, matching `sei-chain` / `specs#71` so a single Byzantine lane
    /// proposer cannot halt finality.
    pub fn ingest_road(&mut self, height: u64, bundles: &[(LaneKey, &[u8])]) -> RoadOutcome {
        self.ingest_road_with_gas(height, bundles, u64::MAX)
    }

    /// Reserve reconstruction gas against the budget left by the ordinary cut.
    pub fn ingest_road_with_gas(
        &mut self,
        height: u64,
        bundles: &[(LaneKey, &[u8])],
        after_plain: u64,
    ) -> RoadOutcome {
        self.ingest_prepared_road(PreparedRoad::new(height, bundles), after_plain)
    }

    // Only batch accounting if the whole cut fits even when every ID
    // is new and retains its full repair allowance. This includes headers
    // that later fail verification. Nothing is reserved by this check.
    fn road_slots(&self, signatures: &bundle::RoadSignatures, n: usize) -> Option<RoadSlots> {
        if n < BULK_WIRES {
            return None;
        }
        // With few lanes per signature the extra table costs more than it saves.
        let count = signatures.headers().map(|s| s.len()).sum::<usize>();
        if count > n / 4 || count > self.capacity.max_ids.saturating_sub(self.entries.len()) {
            return None;
        }
        // Different valid repair rounds can name the same ID. Give
        // them one slot, independent of the order the workers ran in.
        let mut ids = HashMap::with_capacity(count);
        let mut expiries = BTreeMap::<u64, usize>::new();
        let mut free = self.capacity.free_symbol_bytes;
        let mut index = Vec::new();
        for shard in signatures.headers() {
            let mut offsets = Vec::with_capacity(shard.len());
            for input in shard {
                let next = ids.len();
                let id = match ids.entry(input.tx_id) {
                    hash_map::Entry::Vacant(slot) => {
                        let pre = &input.header.pre;
                        let rows = max_rows(pre);
                        free = free.checked_sub(rows.checked_mul(row_bytes(pre))?)?;
                        *expiries.entry(pre.expiry).or_default() += 1 + rows;
                        slot.insert(next);
                        next
                    }
                    hash_map::Entry::Occupied(slot) => *slot.get(),
                };
                offsets.push(id);
            }
            index.push(offsets);
        }
        for (expiry, extra) in expiries {
            if self
                .expiry
                .get(&expiry)
                .map_or(extra > MAX_EXPIRY_ROWS, |bucket| !bucket.fits(extra))
            {
                return None;
            }
        }
        let mut entries = Vec::with_capacity(ids.len());
        entries.resize_with(ids.len(), || None);
        Some(RoadSlots { index, entries })
    }

    /// Check each distinct lane bundle once in parallel. State changes and
    /// reconstruction priority still follow the full finalized order.
    pub fn ingest_prepared_road(&mut self, prepared: PreparedRoad, gas: u64) -> RoadOutcome {
        let pending = self.fold(prepared);
        self.solve_road(pending, gas)
    }

    /// Ingest verified rows in finalized order while the parent state needed
    /// to calculate the solve budget is still being applied.
    pub fn fold_road(mut self, prepared: PreparedRoad) -> FoldedRoad {
        let pending = self.fold(prepared);
        FoldedRoad {
            accumulator: self,
            pending,
        }
    }

    fn fold(&mut self, prepared: PreparedRoad) -> PendingRoad {
        let PreparedRoad {
            height,
            order,
            mut candidates,
            signatures,
            checks,
        } = prepared;
        let bundle::RoadChecks {
            verified,
            reused_checks,
        } = checks.unwrap_or_else(|| signatures.verify(&candidates, self.ingress.as_deref()));
        let mut outcome = RoadOutcome {
            reused_checks,
            ..Default::default()
        };
        self.dirty.clear();
        self.dirty_symbols.clear();
        self.deleted_slots.clear();
        self.pages.clear();
        let mut turns = BTreeMap::<LaneKey, u32>::new();
        // When durable storage is full, lend a bounded amount of this road's
        // already verified input to solves for existing, incomplete IDs.
        // These rows never enter the checkpoint or its byte accounting.
        let mut finishing = BTreeMap::new();
        let mut scratch_left = bundle::MAX_BUNDLE_LEN;
        let mut slots = self.road_slots(&signatures, candidates.len());
        for (position, (index, raw_len)) in order.into_iter().enumerate() {
            if !verified[index] {
                outcome.dropped_invalid += 1;
                continue;
            }
            let b = candidates[index].as_mut().expect("verified candidate");
            outcome.verified_bundles += 1;
            outcome.verified_bytes += raw_len;
            // Only the first verified copy contributes rows. Capacity cannot
            // increase during ingestion, so a later copy cannot fit either.
            if b.symbols.is_empty() {
                continue;
            }
            let mut priority = || {
                let turn = turns.entry(b.lane).or_default();
                let key = (height, *turn, position as u32);
                *turn += 1;
                key
            };

            // In finalized order, charge only the distinct rows we will
            // actually store. A header cannot reserve space for future symbols.
            // Preflight the entire update before creating an entry or index.
            let input = signatures.header(b);
            let pre = input.header.pre;
            let mut incoming = std::mem::take(&mut b.symbols);
            let mut create = |bucket: &mut ExpiryBucket| {
                outcome.new_payloads += 1;
                let ids = &mut bucket.ids;
                self.pages
                    .insert((pre.expiry, ids.len() / checkpoint::PAGE));
                ids.push(input.tx_id);
                Entry {
                    ready_since: None,
                    state: EntryState::Pending {
                        pre,
                        commitment: input.header.commitment,
                        // Most round lanes contribute one row. This is only
                        // an allocation hint. Charge only distinct rows and
                        // trim sparse survivors after the solve.
                        symbols: Symbols {
                            rows: Vec::with_capacity(
                                signatures.row_hint(b).min(max_rows(&pre)).min(32),
                            ),
                            ..Symbols::default()
                        },
                        persisted_slots: 0,
                    },
                }
            };

            let entry = if let Some(slots) = &mut slots {
                let index = b.group(&slots.index);
                let (_, entry) = slots.entries[index].get_or_insert_with(|| {
                    // Append the expiry ID on its first accepted position.
                    let entry = self
                        .entries
                        .remove(&input.tx_id)
                        .unwrap_or_else(|| create(self.expiry.entry(pre.expiry).or_default()));
                    (input.tx_id, entry)
                });
                if entry.additions(&mut incoming).is_none() {
                    continue;
                }
                entry
            } else {
                let full = self.entries.len() >= self.capacity.max_ids;
                let slot = self.entries.entry(input.tx_id);
                let existing = match &slot {
                    hash_map::Entry::Occupied(slot) => {
                        let Some(len) = slot.get().additions(&mut incoming) else {
                            continue;
                        };
                        len
                    }
                    hash_map::Entry::Vacant(_) if full => {
                        outcome.dropped_capacity += 1;
                        continue;
                    }
                    hash_map::Entry::Vacant(_) => {
                        incoming.truncate(max_rows(&pre));
                        0
                    }
                };
                if finishing.contains_key(&input.tx_id) {
                    // Keep only the first finishing bundle in finalized order.
                    outcome.dropped_capacity += 1;
                    continue;
                }
                let bucket = self.expiry.entry(pre.expiry).or_default();
                let new_id = matches!(&slot, hash_map::Entry::Vacant(_));
                if !bucket.fits(incoming.len() + usize::from(new_id))
                    || !self.capacity.charge(incoming.len() * row_bytes(&pre))
                {
                    let can_finish = matches!(&slot, hash_map::Entry::Occupied(s)
                    if s.get().ready_since.is_none())
                        && existing + incoming.len() >= usize::from(pre.decode_threshold);
                    if can_finish && raw_len <= scratch_left {
                        scratch_left -= raw_len;
                        let ready = priority();
                        finishing.insert(
                            input.tx_id,
                            Finishing {
                                ready,
                                lane: b.lane,
                                rows: incoming,
                            },
                        );
                        self.deferred.insert((ready, input.tx_id));
                    } else {
                        outcome.dropped_capacity += 1;
                    }
                    continue;
                }
                bucket.symbols += incoming.len();
                slot.or_insert_with(|| create(bucket))
            };
            let EntryState::Pending {
                symbols,
                persisted_slots,
                ..
            } = &mut entry.state
            else {
                unreachable!("closed entries skipped above");
            };
            // The first append after a checkpoint marks the entire ID dirty.
            if symbols.len() == usize::from(*persisted_slots) {
                self.dirty.insert(input.tx_id);
            }
            for (j, y) in incoming {
                symbols.push(j, b.lane, y);
            }
            if entry.ready_since.is_none() && symbols.len() >= usize::from(pre.decode_threshold) {
                let ready = priority();
                entry.ready_since = Some(ready);
                self.deferred.insert((ready, input.tx_id));
            }
        }

        if let Some(slots) = slots {
            // Previously retained rows already count against both limits.
            // Every entry is back in the map before solving or expiring IDs.
            for (tx_id, entry) in slots.entries.into_iter().flatten() {
                if let EntryState::Pending {
                    pre,
                    symbols,
                    persisted_slots,
                    ..
                } = &entry.state
                {
                    let added = symbols.len() - usize::from(*persisted_slots);
                    let bytes = added * row_bytes(pre);
                    self.capacity.free_symbol_bytes -= bytes;
                    self.capacity.used_symbol_bytes += bytes;
                    self.expiry
                        .get_mut(&pre.expiry)
                        .expect("indexed ID")
                        .symbols += added;
                }
                self.entries.insert(tx_id, entry);
            }
        }

        PendingRoad {
            height,
            outcome,
            finishing,
            pooled: candidates.len() >= BULK_WIRES,
            preview: None,
        }
    }

    fn select(
        &self,
        finishing: &BTreeMap<[u8; 32], Finishing>,
        mut gas: u64,
    ) -> (Vec<[u8; 32]>, u64) {
        // Count actual candidates, never proposer totals, duplicates, or
        // incomplete bundles. Repairs do not reset readiness.
        let mut budgeted = Vec::new();
        let mut left = self.decode_ops_budget;
        for &(_, tx_id) in &self.deferred {
            if gas == 0 || left == 0 {
                break;
            }
            let entry = self.entries.get(&tx_id).expect("ready entry");
            let EntryState::Pending { pre, symbols, .. } = &entry.state else {
                unreachable!("only pending entries are queued");
            };
            let Some(remaining) = gas.checked_sub(pre.gas_limit) else {
                continue;
            };
            let extra = finishing.get(&tx_id).map_or(&[][..], |b| b.rows.as_slice());
            // Only the temporary bundle is sorted. A surplus repair anywhere
            // among the retained rows also forces the generic solver.
            let last = symbols.last_index();
            let last = last.max(extra.last().map_or(0, |&(j, _)| j));
            let width = u64::from(pre.symbol_len);
            let k = (SIGMA_LEN as u64 + u64::from(pre.payload_len)).div_ceil(width);
            let ops = bundle::solve_work(k, width, symbols.len() + extra.len(), last);
            // Only deliberately tiny test budgets allow an oversized first solve.
            if ops > left && !budgeted.is_empty() {
                break;
            }
            gas = remaining;
            left = left.saturating_sub(ops);
            budgeted.push(tx_id);
        }
        // The output order remains tx_id order within the chosen set.
        budgeted.sort_unstable();
        (budgeted, gas)
    }

    fn reconstruct(
        &self,
        finishing: &BTreeMap<[u8; 32], Finishing>,
        budgeted: &[[u8; 32]],
    ) -> Vec<([u8; 32], DecodeOutcome)> {
        budgeted
            .par_iter()
            .map(|&tx_id| {
                let EntryState::Pending {
                    pre,
                    commitment,
                    symbols,
                    ..
                } = &self.entries.get(&tx_id).expect("ready entry").state
                else {
                    unreachable!("only pending entries are queued");
                };
                let msg_len = SIGMA_LEN + pre.payload_len as usize;
                let extra = finishing.get(&tx_id);
                let mut pairs: Vec<(u32, &[u8])> = symbols
                    .rows
                    .iter()
                    .map(|row| (row.index, row.bytes.as_ref()))
                    .collect();
                if let Some(extra) = extra {
                    pairs.extend(extra.rows.iter().map(|(j, y)| (*j, y.as_ref())));
                }
                pairs.sort_unstable_by_key(|&(j, _)| j);
                let res = match codec::decode(
                    pre.variant,
                    msg_len,
                    usize::from(pre.symbol_len),
                    &pairs,
                ) {
                    Ok(msg) => {
                        let sigma: [u8; SIGMA_LEN] = msg[..SIGMA_LEN].try_into().unwrap();
                        let payload = msg[SIGMA_LEN..].to_vec();
                        if bundle::commit(&sigma, &payload) == *commitment {
                            DecodeOutcome::Verified(
                                payload,
                                compute_pivot_k(pre, &symbols.rows, extra),
                            )
                        } else {
                            DecodeOutcome::BadCommitment
                        }
                    }
                    Err(CodecError::Underdetermined) => DecodeOutcome::Underdetermined,
                    Err(_) => DecodeOutcome::Fatal,
                };
                (tx_id, res)
            })
            .collect()
    }

    fn solve_road(&mut self, pending: PendingRoad, gas: u64) -> RoadOutcome {
        let PendingRoad {
            height,
            mut outcome,
            mut finishing,
            pooled,
            preview,
        } = pending;
        let (decoded_results, gas) = match preview {
            Some(all) if all.cost <= gas => (all.results, gas - all.cost),
            Some(mut all) => {
                // A smaller budget can skip a large reservation and still
                // admit a later one. Match the exact sorted subset by ID.
                let (ids, left) = self.select(&finishing, gas);
                let mut selected = ids.into_iter().peekable();
                all.results
                    .retain(|(id, _)| selected.next_if_eq(id).is_some());
                debug_assert!(selected.next().is_none());
                (all.results, left)
            }
            None => {
                let (ids, left) = self.select(&finishing, gas);
                (self.reconstruct(&finishing, &ids), left)
            }
        };
        outcome.remaining_gas = Some(gas);
        for (&tx_id, bundle) in &finishing {
            self.deferred.remove(&(bundle.ready, tx_id));
        }
        for &(tx_id, _) in &decoded_results {
            if finishing.contains_key(&tx_id) {
                continue;
            }
            let entry = self.entries.get_mut(&tx_id).expect("ready entry");
            let since = entry.ready_since.take().expect("queued entry");
            self.deferred.remove(&(since, tx_id));
            self.dirty.insert(tx_id);
        }
        // Release row buffers on the pool after the serial accounting pass.
        let mut retired = Vec::with_capacity(decoded_results.len());
        for (tx_id, res) in decoded_results {
            let Some(entry) = self.entries.get_mut(&tx_id) else {
                continue;
            };
            match res {
                DecodeOutcome::Verified(payload, pivot) => {
                    let EntryState::Pending { pre, .. } = &entry.state else {
                        unreachable!("only pending entries are decoded");
                    };
                    outcome.decoded.push(DecodedPayload {
                        gas_limit: pre.gas_limit,
                        tx_id,
                        height,
                        expiry: pre.expiry,
                        payload,
                        pivotal_shares: pivot.shares,
                        pivotal_payouts: pivot.payouts,
                    });
                }
                DecodeOutcome::BadCommitment | DecodeOutcome::Fatal => {
                    outcome.decode_failed += 1;
                }
                // Keep existing rows charged until the ID closes or expires.
                DecodeOutcome::Underdetermined => {
                    outcome.decode_underdetermined += 1;
                    continue;
                }
            }
            if finishing.remove(&tx_id).is_some() {
                self.dirty.insert(tx_id);
            }
            self.capacity.release(entry.retained_bytes());
            if let EntryState::Pending {
                pre,
                symbols,
                persisted_slots,
                ..
            } = std::mem::replace(&mut entry.state, EntryState::Closed)
            {
                self.expiry
                    .get_mut(&pre.expiry)
                    .expect("indexed entry")
                    .symbols -= symbols.len();
                if persisted_slots > 0 {
                    self.deleted_slots.insert(tx_id, persisted_slots);
                }
                retired.push(symbols);
            }
        }
        retired.into_par_iter().with_min_len(32).for_each(drop);

        // Unscheduled or rank-deficient attempts leave the original rows intact.
        outcome.dropped_capacity += finishing.len();
        // Prune expired entries at the end of `height`.
        outcome.expired = self.prune_expired(height);
        outcome.deferred_payload_roads = self.deferred.len();
        outcome.retained_ids = self.retained_ids();
        outcome.retained_symbol_bytes = self.retained_symbol_bytes();

        // Emit only newly appended symbol rows for entries that remain pending.
        for &id in &self.dirty {
            if let Some(Entry {
                state:
                    EntryState::Pending {
                        pre,
                        symbols,
                        persisted_slots,
                        ..
                    },
                ..
            }) = self.entries.get_mut(&id)
            {
                // Multiple lanes can carry the same row, or hit the cap.
                // Don't retain an entire round's allocation for a tiny prefix.
                if *persisted_slots == 0 && symbols.rows.capacity() > (2 * symbols.len()).max(4) {
                    symbols.rows.shrink_to(symbols.len().max(4));
                }
                let total = symbols.len() as u16;
                if *persisted_slots < total {
                    if pooled {
                        for row in &mut symbols.rows[usize::from(*persisted_slots)..] {
                            bundle::RowPool::detach(&mut row.bytes);
                        }
                    }
                    // Distinguish waiting for more rows from waiting for a solve.
                    // Use the existing checkpoint cursor, also valid after restore.
                    if *persisted_slots == 0 && total < pre.decode_threshold {
                        outcome.incomplete_first_road += 1;
                    }
                    outcome.checkpoint_symbol_bytes +=
                        usize::from(total - *persisted_slots) * row_bytes(pre);
                    self.dirty_symbols.push((id, *persisted_slots..total));
                    *persisted_slots = total;
                }
            }
        }

        outcome
    }

    /// Prune even on roads without bundles, recording deletions for the next save.
    pub fn prune_expired(&mut self, height: u64) -> usize {
        let mut expired = 0;
        while self
            .expiry
            .first_key_value()
            .is_some_and(|(&h, _)| h <= height)
        {
            let (expiry, ExpiryBucket { ids, .. }) = self.expiry.pop_first().unwrap();
            self.pages
                .extend((0..ids.len().div_ceil(checkpoint::PAGE)).map(|page| (expiry, page)));
            expired += ids.len();
            for id in ids {
                let entry = self.entries.remove(&id).expect("indexed live entry");
                self.capacity.release(entry.retained_bytes());
                if let EntryState::Pending {
                    persisted_slots, ..
                } = entry.state
                {
                    if persisted_slots > 0 {
                        self.deleted_slots.insert(id, persisted_slots);
                    }
                }
                if let Some(since) = entry.ready_since {
                    self.deferred.remove(&(since, id));
                }
                self.dirty.insert(id);
            }
        }

        expired
    }
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::SigningKey;

    use super::*;
    use crate::bundle::{build_bundles, Bundle, SendParams};
    use crate::codec::Variant;

    #[test]
    fn predecode_defers_selection_and_checkpointing_until_parent_gas_is_known() {
        let sk = SigningKey::from_bytes(&[27; 32]);
        let make = |nonce, gas_limit| {
            let params = SendParams {
                variant: Variant::Mds,
                nonce,
                expiry: 10,
                fee_per_byte: 0,
                gas_limit,
                bounty: 42,
                symbol_len: 128,
                decode_threshold: 2,
                symbols_per_lane: 1,
                lanes: &[[0; 32], [1; 32]],
                sigma: [4; SIGMA_LEN],
            };
            build_bundles(&sk, &params, &[7; 128]).unwrap()
        };
        let (first, a) = make(1, 42_000);
        let (second, b) = make(2, 21_000);
        let raw: Vec<_> = a.iter().chain(&b).map(|b| (b.lane, b.encode())).collect();
        let input: Vec<_> = raw
            .iter()
            .map(|(lane, raw)| (*lane, raw.as_slice()))
            .collect();
        let full = 2 * bundle::solve_work(2, 128, 2, 2);
        let mut crowded =
            Accumulator::with_decode_budget(full).fold_road(PreparedRoad::new(1, &input));
        crowded.predecode(62_999);
        assert!(crowded.pending.preview.is_none());

        // Simulate inconsistent rows after authentication. A failed
        // commitment consumes gas only when the parent selects that ID.
        for gas in [21_000, 63_000] {
            let mut folded =
                Accumulator::with_decode_budget(full).fold_road(PreparedRoad::new(1, &input));
            let EntryState::Pending { commitment, .. } =
                &mut folded.accumulator.entries.get_mut(&first).unwrap().state
            else {
                unreachable!()
            };
            commitment[0] ^= 1;
            folded.predecode(63_000);
            assert_eq!(folded.preview_payloads().count(), 1);
            let (acc, out) = folded.solve(gas);
            assert_eq!(out.remaining_gas, Some(0));
            assert_eq!(out.decoded.len(), 1);
            assert_eq!(out.decoded[0].tx_id, second);
            assert_eq!(acc.has_deferred(), gas == 21_000);
        }
        // Both IDs complete on the same lane. A smaller parent budget
        // can skip the first and still select the cheaper second ID.
        for (ops, gas, expected) in [
            (full, 0, vec![]),
            (full, 21_000, vec![second]),
            (full, 42_000, vec![first]),
            (full, 63_000, vec![first.min(second), first.max(second)]),
            (full - 1, 63_000, vec![first]),
        ] {
            let mut reference = Accumulator::with_decode_budget(ops);
            let mut folded =
                Accumulator::with_decode_budget(ops).fold_road(PreparedRoad::new(1, &input));
            folded.predecode(63_000);
            assert_eq!(folded.pending.preview.is_some(), ops == full);
            let (mut acc, out) = folded.solve(gas);
            assert_eq!(out, reference.ingest_road_with_gas(1, &input, gas));
            assert_eq!(
                out.decoded.iter().map(|tx| tx.tx_id).collect::<Vec<_>>(),
                expected
            );
            let changes = acc.take_changes();
            assert_eq!(changes, reference.take_changes());

            if acc.has_deferred() {
                let rows: BTreeMap<_, _> = changes
                    .into_iter()
                    .map(|c| (c.key, c.value.unwrap()))
                    .collect();
                let restored = Accumulator::restore(2, |k| Ok(rows.get(k).cloned())).unwrap();
                let mut next = restored.fold_road(PreparedRoad::new(2, &[]));
                next.predecode(63_000);
                assert!(next.pending.preview.is_none());
                let (mut resumed, out) = next.solve(63_000);
                assert_eq!(out, reference.ingest_road_with_gas(2, &[], 63_000));
                assert_eq!(resumed.take_changes(), reference.take_changes());
                assert!(!resumed.has_deferred());
            }
        }
    }

    #[test]
    fn bulk_and_per_wire_accounting_agree_on_repairs_priority_and_expiry() {
        use crate::bundle::build_round_bundles_from;

        const IDS: usize = 96;
        const GAS: u64 = 160_000;
        let key = SigningKey::from_bytes(&[37; 32]);
        let lanes: Vec<_> = (1..=12).map(|i| [i; 32]).collect();
        let make = |nonce, start| {
            let params = SendParams {
                variant: Variant::Rateless,
                nonce,
                expiry: 4,
                fee_per_byte: 0,
                gas_limit: GAS,
                bounty: 601,
                symbol_len: 64,
                decode_threshold: 6,
                symbols_per_lane: 2,
                lanes: &lanes,
                sigma: [7; SIGMA_LEN],
            };
            build_round_bundles_from(&key, &params, &[1; 320], start)
                .unwrap()
                .1
                .into_iter()
                .map(|b| b.encode())
                .collect::<Vec<_>>()
        };
        let wires: Vec<_> = (0..IDS as u64).map(|i| make(i, 1)).collect();
        let mut bulk = Accumulator::new();
        let mut reference = Accumulator::new();
        // Force per-wire checks without actually rejecting any IDs.
        reference.capacity.max_ids = IDS;
        // Enter the large road with one closed and one partial ID.
        let mut prefix = Vec::new();
        for (i, &lane) in lanes[..3].iter().enumerate() {
            prefix.push((lane, wires[0][i].as_slice()));
            if i < 2 {
                prefix.push((lane, wires[1][i].as_slice()));
            }
        }
        let repair = make(2, 4);
        let mut full = vec![(lanes[0], repair[0].as_slice()), (lanes[0], &[][..])];
        for (i, &lane) in lanes.iter().enumerate() {
            // Different crossing lanes and an exact repeat at each lane.
            for (id, row) in wires.iter().enumerate().rev() {
                if i != 1 || id % 2 == 0 {
                    full.push((lane, row[i].as_slice()));
                }
            }
            full.push(*full.last().unwrap());
        }
        let mut checkpoint = BTreeMap::new();
        for (h, input, gas) in [
            (1, prefix.as_slice(), GAS),
            (2, full.as_slice(), 33 * GAS),
            (3, &[][..], u64::MAX),
            (4, &[][..], 0),
        ] {
            let road = PreparedRoad::new(h, input);
            if h == 2 {
                let slots = |a: &Accumulator| {
                    a.road_slots(&road.signatures, road.candidates.len())
                        .is_some()
                };
                assert!(slots(&bulk));
                assert!(!slots(&reference));
                let mut limited = Accumulator::new();
                limited.capacity.free_symbol_bytes = 1;
                assert!(!slots(&limited));
                limited.capacity = Capacity::INITIAL;
                limited.expiry.entry(4).or_default().symbols = MAX_EXPIRY_ROWS;
                assert!(!slots(&limited));
            }
            let mut folded = bulk.fold_road(road);
            folded.predecode(IDS as u64 * GAS);
            let (next, got) = folded.solve(gas);
            bulk = next;
            // The reference parses in lane order with neither shared pages
            // nor proof cache, even when the optimized road is large.
            let unclustered = PreparedRoad::parse(h, DistinctBundles::index(input), false);
            assert_eq!(got, reference.ingest_prepared_road(unclustered, gas));
            assert_eq!(
                bulk.capacity.free_symbol_bytes,
                reference.capacity.free_symbol_bytes
            );
            let changes = bulk.take_changes();
            assert_eq!(changes, reference.take_changes());
            if h <= 2 {
                for change in changes {
                    if let Some(value) = change.value {
                        checkpoint.insert(change.key, value);
                    } else {
                        checkpoint.remove(&change.key);
                    }
                }
            }
            if h == 2 {
                assert_eq!(got.decoded.len(), 33);
                assert_eq!(got.deferred_payload_roads, IDS - 34);
                assert!(bulk.entries.values().all(|e| match &e.state {
                    EntryState::Closed => true,
                    EntryState::Pending { symbols, .. } =>
                        symbols.rows.iter().all(|row| row.bytes.is_unique()),
                }));
                bulk = Accumulator::restore(3, |key| Ok(checkpoint.get(key).cloned())).unwrap();
            }
        }
        assert!(bulk.entries.is_empty());
        assert_eq!(bulk.capacity.free_symbol_bytes, MAX_RETAINED_SYMBOL_BYTES);
    }

    #[test]
    fn row_membership_and_maximum_match_sorted_indices() {
        let mut symbols = Symbols::default();
        let mut seen = BTreeSet::new();
        for index in [1, 64, 63, 1, 65, 64, 255, 65, 256, 2, u32::MAX, 127] {
            assert_eq!(symbols.contains(index), seen.contains(&index));
            if seen.insert(index) {
                symbols.push(index, [0; 32], bytes::Bytes::new());
            }
            assert_eq!(symbols.len(), seen.len());
            assert_eq!(symbols.last_index(), *seen.last().unwrap());
        }
    }

    #[test]
    fn clustered_proofs_preserve_positions_across_collisions_and_invalid_wires() {
        let mut wires = Vec::new();
        for i in 0..BULK_WIRES {
            let mut raw = vec![0; bundle::BUNDLE_HEADER_OVERHEAD];
            raw[0] = bundle::BUNDLE_TYPE_BYTE;
            // Deliberately put many distinct IDs in each bin.
            raw[2] = 15 - (i % 16) as u8;
            raw[3..11].copy_from_slice(&(i as u64).to_be_bytes());
            raw[1 + 32 + 32] = 0x80;
            wires.push(raw);
        }
        let mut input: Vec<_> = wires.iter().map(|w| ([1; 32], w.as_slice())).collect();
        input.extend_from_within(0..32);
        input.push(([2; 32], wires[0].as_slice()));
        input.push(([3; 32], &[]));
        input.push(([3; 32], &[1]));
        let mut indexed = DistinctBundles::new(&input);
        let before = indexed.wires.clone();
        indexed.cluster_rounds();
        assert_ne!(indexed.wires, before);
        assert_eq!(indexed.order.len(), input.len());
        for (expected, (index, len)) in input.iter().zip(indexed.order) {
            assert_eq!(indexed.wires[index], expected);
            assert_eq!(len, expected.1.len());
        }
    }

    #[test]
    fn lane_dedup_preserves_distinct_wires_and_every_finalized_position() {
        // Same prefix with different tails, short wires and exact repeats.
        // Use the same input on different lanes and non-sorted lane keys.
        let wires: Vec<_> = (0..40u8)
            .map(|i| {
                let mut raw = vec![i / 4; 33];
                raw.extend(std::iter::repeat_n(i, usize::from(i)));
                raw
            })
            .collect();
        let mut input = Vec::new();
        for lane in [5, 1, 8, 2] {
            for i in 0..400 {
                let raw = &wires[i % wires.len()];
                let n = if i < 33 { i } else { raw.len() };
                input.push(([lane; 32], &raw[..n]));
            }
        }
        let check = |input: &[Wire<'_>]| {
            let expected = DistinctBundles::index(input);
            let actual = DistinctBundles::new(input);
            assert_eq!(actual.wires, expected.wires);
            assert_eq!(actual.order, expected.order);
        };
        check(&input);
        // A later block from the first validator must share its earlier slots.
        input.extend_from_within(..400);
        check(&input);
        input.rotate_left(77);
        check(&input);
    }

    #[test]
    fn decodes_across_two_heights_and_ignores_duplicates() {
        let sk = SigningKey::from_bytes(&[11u8; 32]);
        let payload = b"evm-tx-payload-spanning-two-roads".repeat(16);
        let params = SendParams {
            variant: Variant::Rateless,
            nonce: 1,
            expiry: 10,
            fee_per_byte: 5,
            gas_limit: 21_000,
            bounty: 0,
            symbol_len: 128,
            decode_threshold: 6,
            symbols_per_lane: 2,
            lanes: &[[0; 32], [1; 32], [2; 32], [3; 32], [4; 32]],
            sigma: [5u8; SIGMA_LEN],
        };
        let (tx_id, bundles) = build_bundles(&sk, &params, &payload).unwrap();
        let raw: Vec<(LaneKey, Vec<u8>)> = bundles.iter().map(|b| (b.lane, b.encode())).collect();

        let mut acc = Accumulator::default();

        // Height 1: only 2 lanes (4 symbols < 6) + a garbage bundle.
        let r1 = acc.ingest_road(
            1,
            &[
                (raw[0].0, raw[0].1.as_slice()),
                (raw[1].0, raw[1].1.as_slice()),
                ([0; 32], &[bundle::BUNDLE_TYPE_BYTE, 1, 2, 3]),
            ],
        );
        assert!(r1.decoded.is_empty());
        assert_eq!(r1.verified_bundles, 2);
        assert_eq!((r1.new_payloads, r1.incomplete_first_road), (1, 1));
        assert_eq!(r1.deferred_payload_roads, 0);
        assert_eq!(r1.checkpoint_symbol_bytes, 4 * (128 + 36));
        assert_eq!(r1.dropped_invalid, 1);
        assert_eq!(acc.pending_count(), 1);

        // Height 2: duplicate lane 0 + lane 2 (reaches 6 distinct symbols -> decodes!).
        let r2 = acc.ingest_road(
            2,
            &[
                (raw[0].0, raw[0].1.as_slice()),
                (raw[2].0, raw[2].1.as_slice()),
            ],
        );
        assert_eq!(r2.decoded.len(), 1);
        assert_eq!(r2.decoded[0].tx_id, tx_id);
        assert_eq!((r2.new_payloads, r2.incomplete_first_road), (0, 0));
        assert_eq!(r2.checkpoint_symbol_bytes, 0);
        assert_eq!(r2.decoded[0].height, 2);
        assert_eq!(r2.decoded[0].payload, payload);
        assert_eq!(acc.pending_count(), 0);

        // Height 3: late bundle from lane 3 must NOT re-emit the decoded tx.
        let r3 = acc.ingest_road(3, &[(raw[3].0, raw[3].1.as_slice())]);
        assert!(r3.decoded.is_empty());
        assert_eq!(r3.verified_bundles, 1);
    }
    #[test]
    fn road_decode_budget_defers_excess_candidates_deterministically() {
        let sk = SigningKey::from_bytes(&[12u8; 32]);
        let payload_a = b"budget-test-tx-alpha".repeat(20);
        let payload_b = b"budget-test-tx-beta!".repeat(20);
        let make = |nonce: u64, sigma: [u8; SIGMA_LEN], payload: &[u8]| {
            let params = SendParams {
                variant: Variant::Rateless,
                nonce,
                expiry: 10,
                fee_per_byte: 0,
                gas_limit: 21_000,
                bounty: 0,
                symbol_len: 128,
                decode_threshold: 5,
                symbols_per_lane: 2,
                lanes: &[[0; 32], [1; 32], [2; 32]],
                sigma,
            };
            build_bundles(&sk, &params, payload).unwrap()
        };
        let (id_a, ba) = make(1, [1u8; SIGMA_LEN], &payload_a);
        let (id_b, bb) = make(2, [2u8; SIGMA_LEN], &payload_b);
        let raw: Vec<(LaneKey, Vec<u8>)> = ba
            .iter()
            .chain(bb.iter())
            .map(|b| (b.lane, b.encode()))
            .collect();
        let refs: Vec<(LaneKey, &[u8])> = raw.iter().map(|(l, r)| (*l, r.as_slice())).collect();

        // Budget of 1 op allows exactly one candidate per road (always makes progress).
        let mut acc = Accumulator::with_decode_budget(1);
        let r1 = acc.ingest_road(1, &refs);
        assert_eq!(r1.decoded.len(), 1);
        assert_eq!(r1.decoded[0].tx_id, id_a);
        assert_eq!((r1.new_payloads, r1.incomplete_first_road), (2, 0));
        assert_eq!(r1.deferred_payload_roads, 1);
        assert_eq!(r1.checkpoint_symbol_bytes, 6 * (128 + 36));
        assert!(acc.has_deferred());

        let rows: BTreeMap<_, _> = acc
            .take_changes()
            .into_iter()
            .map(|c| (c.key, c.value.unwrap()))
            .collect();
        let mut acc = Accumulator::restore(2, |k| Ok(rows.get(k).cloned())).unwrap();
        assert!(acc.has_deferred());

        // Next road with zero new bundles decodes the deferred transaction.
        let r2 = acc.ingest_road(2, &[]);
        assert_eq!(r2.decoded.len(), 1);
        assert_eq!(r2.decoded[0].tx_id, id_b);
        assert_eq!(r2.deferred_payload_roads, 0);
        assert_eq!(r2.checkpoint_symbol_bytes, 0);
        assert!(!acc.has_deferred());
        let updates = acc.take_changes();
        assert_eq!(updates.len(), 7); // 1 closed metadata row + 6 deleted symbol rows.
        assert_eq!(updates[0].value, Some(vec![0]));
        assert!(updates[1..].iter().all(|c| c.value.is_none()));
    }

    #[test]
    fn prefix_budget_boundary_includes_the_last_retained_or_temporary_row() {
        // At width 512 V8 used the generic charge of 33,280. V9 fits
        // two prefix solves in 50,176 units, but still only one repair.
        check_prefix_boundary(512, 25_088);
        check_prefix_boundary(1024, 33_280);
    }

    fn check_prefix_boundary(width: usize, price: u64) {
        let key = SigningKey::from_bytes(&[71; 32]);
        let lanes: Vec<_> = (0..8).map(|i| [i; 32]).collect();
        let payload = vec![3; 8 * width - SIGMA_LEN];
        let make = |nonce, first, lanes: &[LaneKey]| {
            let params = SendParams {
                variant: Variant::Rateless,
                nonce,
                expiry: 10,
                fee_per_byte: 0,
                gas_limit: 21_000,
                bounty: 0,
                symbol_len: width as u16,
                decode_threshold: 8,
                symbols_per_lane: 1,
                lanes,
                sigma: [9; 32],
            };
            crate::build_bundles_from(&key, &params, &payload, first)
                .unwrap()
                .1
        };
        let initial: Vec<_> = (0..2)
            .flat_map(|nonce| make(nonce, 1, &lanes[..7]))
            .map(|b| (b.lane, b.encode()))
            .collect();
        let input: Vec<_> = initial
            .iter()
            .map(|(lane, raw)| (*lane, raw.as_slice()))
            .collect();
        let first = make(0, 8, &lanes[7..])[0].encode();
        for scratch in [false, true] {
            for (last, budget, decoded) in [
                (255, price * 2, 2),
                (255, price * 2 - 1, 1),
                (256, price * 2, 1),
            ] {
                let mut acc = Accumulator::with_decode_budget(budget);
                if scratch {
                    acc.capacity.free_symbol_bytes = 14 * (width + 36);
                }
                assert_eq!(acc.ingest_road(1, &input).incomplete_first_road, 2);
                acc.take_changes();
                let next = make(1, last, &lanes[7..])[0].encode();
                let out = acc.ingest_road(2, &[(lanes[7], &first), (lanes[7], &next)]);
                assert_eq!(out.decoded.len(), decoded);
                assert_eq!(out.dropped_capacity, if scratch { 2 - decoded } else { 0 });
                assert_eq!(
                    out.deferred_payload_roads,
                    if scratch { 0 } else { 2 - decoded }
                );
            }
        }
    }

    #[test]
    fn pivot_k_pays_only_first_k_symbols_and_survives_restore() {
        let sk = SigningKey::from_bytes(&[19u8; 32]);
        let lanes: [LaneKey; 4] = [[1; 32], [2; 32], [3; 32], [4; 32]];
        let payload = vec![0x5a; 320];
        let params = SendParams {
            variant: Variant::Rateless,
            nonce: 7,
            expiry: 20,
            fee_per_byte: 0,
            gas_limit: 21_000,
            bounty: 600,
            symbol_len: 64,
            decode_threshold: 6,
            symbols_per_lane: 2,
            lanes: &lanes,
            sigma: [8u8; SIGMA_LEN],
        };
        let (tx_id, bundles) = build_bundles(&sk, &params, &payload).unwrap();
        let raw: Vec<Vec<u8>> = bundles.iter().map(|b| b.encode()).collect();

        // Road 1: lanes[0] (2 syms) and lanes[1] (2 syms) arrive -> 4 < K=6.
        let mut acc = Accumulator::new();
        acc.ingest_road(1, &[(lanes[0], &raw[0]), (lanes[1], &raw[1])]);
        let stored: BTreeMap<_, _> = acc
            .take_changes()
            .into_iter()
            .map(|c| (c.key, c.value.unwrap()))
            .collect();
        let mut restored = Accumulator::restore(2, |k| Ok(stored.get(k).cloned())).unwrap();

        // Road 2: lanes[2] (2 syms, completes K=6) and lanes[3] (2 redundant tail syms).
        let out = restored.ingest_road(2, &[(lanes[2], &raw[2]), (lanes[3], &raw[3])]);
        assert_eq!(out.decoded.len(), 1);
        let dec = &out.decoded[0];
        assert_eq!(dec.tx_id, tx_id);
        // Only the first K=6 symbols (lanes 0, 1, 2) are pivotal; lane 3 is redundant tail.
        assert_eq!(
            dec.pivotal_shares,
            vec![(lanes[0], 2), (lanes[1], 2), (lanes[2], 2)]
        );
        assert_eq!(
            dec.pivotal_payouts,
            vec![(lanes[0], 200), (lanes[1], 200), (lanes[2], 200)]
        );
    }

    #[test]
    fn pivot_k_splits_partial_bundle_and_truncates_remainder() {
        let sk = SigningKey::from_bytes(&[23u8; 32]);
        let lanes: [LaneKey; 4] = [[1; 32], [2; 32], [3; 32], [4; 32]];
        let payload = vec![0x33; 256];
        let params = SendParams {
            variant: Variant::Rateless,
            nonce: 9,
            expiry: 20,
            fee_per_byte: 0,
            gas_limit: 21_000,
            bounty: 53,
            symbol_len: 64,
            decode_threshold: 5,
            symbols_per_lane: 2,
            lanes: &lanes,
            sigma: [4u8; SIGMA_LEN],
        };
        let (_, bundles) = build_bundles(&sk, &params, &payload).unwrap();
        let raw: Vec<Vec<u8>> = bundles.iter().map(|b| b.encode()).collect();

        let mut acc = Accumulator::new();
        // 3 bundles x 2 symbols = 6 symbols; K=5 cuts through lane 2's bundle (2, 2, 1).
        let input = [
            (lanes[0], raw[0].as_slice()),
            (lanes[1], raw[1].as_slice()),
            (lanes[2], raw[2].as_slice()),
        ];
        let out = acc.ingest_road(1, &input);
        assert_eq!(out.decoded.len(), 1);
        let dec = &out.decoded[0];
        assert_eq!(
            dec.pivotal_shares,
            vec![(lanes[0], 2), (lanes[1], 2), (lanes[2], 1)]
        );
        // 53 / 5 = 10 per symbol (remainder 3 unallocated).
        assert_eq!(
            dec.pivotal_payouts,
            vec![(lanes[0], 20), (lanes[1], 20), (lanes[2], 10)]
        );

        // Only the first of the two scratch rows belongs to the pivotal prefix.
        let mut capped = Accumulator::new();
        capped.capacity.free_symbol_bytes = 4 * row_bytes(&bundles[0].header.pre);
        assert_eq!(capped.ingest_road(1, &input), out);
        assert_eq!(capped.take_changes(), acc.take_changes());
    }

    #[test]
    fn sparse_round_does_not_retain_the_whole_lane_allocation() {
        let sk = SigningKey::from_bytes(&[23; 32]);
        let lanes: Vec<_> = (0..21).map(|i| [i; 32]).collect();
        let params = SendParams {
            variant: Variant::Rateless,
            nonce: 1,
            expiry: 20,
            fee_per_byte: 0,
            gas_limit: 21_000,
            bounty: 0,
            symbol_len: 64,
            decode_threshold: 9,
            symbols_per_lane: 1,
            lanes: &lanes,
            sigma: [6; SIGMA_LEN],
        };
        let (id, bundles) = bundle::build_round_bundles_from(&sk, &params, &[11; 512], 1).unwrap();
        let raw: Vec<_> = bundles.iter().map(Bundle::encode).collect();
        let input: Vec<_> = lanes
            .iter()
            .copied()
            .zip(raw.iter().map(Vec::as_slice))
            .collect();
        let mut capped = Accumulator::new();
        capped.capacity.free_symbol_bytes = row_bytes(&bundles[0].header.pre);
        let out = capped.ingest_road(1, &input);
        assert_eq!(out.dropped_capacity, lanes.len() - 1);
        assert_eq!(out.incomplete_first_road, 1);
        let EntryState::Pending { symbols, .. } = &capped.entries[&id].state else {
            panic!("expected an incomplete payload");
        };
        assert_eq!(symbols.len(), 1);
        assert!(symbols.rows.capacity() <= 4);
        let mut single = Accumulator::new();
        single.ingest_road(1, &input[..1]);
        assert_eq!(single.take_changes(), capped.take_changes());
    }

    #[test]
    fn cached_checks_preserve_replay_and_checkpoint_without_a_deposit() {
        let sk = SigningKey::from_bytes(&[7; 32]);
        let lanes = [[1; 32], [2; 32], [3; 32]];
        let params = SendParams {
            variant: Variant::Rateless,
            nonce: 1,
            expiry: 10,
            fee_per_byte: 0,
            gas_limit: 21_000,
            bounty: 10,
            symbol_len: 64,
            decode_threshold: 2,
            symbols_per_lane: 1,
            lanes: &lanes,
            sigma: [7; SIGMA_LEN],
        };
        let (_, b) = build_bundles(&sk, &params, &[11; 64]).unwrap();
        let cache = Arc::new(bundle::IngressCache::default());
        cache.remember(b[1].verify_for_admission().unwrap());
        let mut damaged = b[1].clone();
        damaged.symbols[0].1[1] ^= 1;
        let mut forged = b[1].clone();
        forged.header.header_sig[1] ^= 1;
        let wire = [
            damaged.encode(),
            forged.encode(),
            b[0].encode(),
            b[1].encode(),
            b[2].encode(),
        ];
        let input: Vec<_> = [(1, 0), (1, 1), (2, 3), (0, 2), (1, 3), (1, 3), (2, 4)]
            .iter()
            .map(|&(lane, i)| (lanes[lane], wire[i].as_slice()))
            .collect();
        for height in [1, 10, 11] {
            let mut cold = Accumulator::default();
            let mut warm = Accumulator::default().with_ingress_cache(cache.clone());
            let reference = cold.ingest_road(height, &input);
            let prepared = PreparedRoad::new(height, &input);
            let mut actual = warm.ingest_prepared_road(prepared, u64::MAX);
            let live = usize::from(height <= params.expiry);
            assert_eq!(std::mem::take(&mut actual.reused_checks), live);
            assert_eq!(actual, reference);
            assert_eq!(actual.verified_bundles, 4 * live);
            assert_eq!(actual.dropped_invalid, input.len() - 4 * live);
            assert_eq!(actual.decoded.len(), live);
            assert_eq!(cold.take_changes(), warm.take_changes());
        }
    }

    #[test]
    fn shared_header_keeps_lane_validation_and_reconstruction_independent() {
        let sk = SigningKey::from_bytes(&[17; 32]);
        let lanes = [[1; 32], [2; 32], [3; 32], [4; 32]];
        let params = SendParams {
            variant: Variant::Mds,
            nonce: 1,
            expiry: 20,
            fee_per_byte: 0,
            gas_limit: 21_000,
            bounty: 0,
            symbol_len: 64,
            decode_threshold: 2,
            symbols_per_lane: 1,
            lanes: &lanes,
            sigma: [6; SIGMA_LEN],
        };
        let payload = [0x11; 64];
        let (_, mut bundles) = build_bundles(&sk, &params, &payload).unwrap();
        // A forged header and a mutated symbol must neither borrow a valid
        // signature check nor prevent reconstruction from the other lanes.
        bundles[1].header.header_sig[0] ^= 1;
        bundles[2].symbols[0].1[0] ^= 1;
        let raw: Vec<_> = bundles.iter().map(Bundle::encode).collect();
        let input: Vec<_> = lanes
            .iter()
            .copied()
            .zip(raw.iter().map(Vec::as_slice))
            .collect();
        let out = Accumulator::default().ingest_road(1, &input);
        assert_eq!(out.verified_bundles, 2);
        assert_eq!(out.dropped_invalid, 2);
        assert_eq!(out.decoded.len(), 1);
        let tx = &out.decoded[0];
        assert_eq!(tx.payload, payload);
        assert_eq!(tx.pivotal_shares, [(lanes[0], 1), (lanes[3], 1)]);
    }

    #[test]
    fn repeated_zero_bid_bundles_cannot_multiply_gas_reservations_or_executions() {
        let sk = SigningKey::from_bytes(&[29u8; 32]);
        let lanes: [LaneKey; 4] = [[1; 32], [2; 32], [3; 32], [4; 32]];
        let params = SendParams {
            variant: Variant::Mds,
            nonce: 1,
            expiry: 20,
            fee_per_byte: 0,
            gas_limit: 21_000,
            bounty: 0,
            symbol_len: 64,
            decode_threshold: 2,
            symbols_per_lane: 1,
            lanes: &lanes,
            sigma: [6u8; SIGMA_LEN],
        };
        let (_, bundles) = build_bundles(&sk, &params, &[0x11; 64]).unwrap();
        let raw: Vec<Vec<u8>> = bundles.iter().map(|b| b.encode()).collect();

        // Verify two distinct lane bundles among many repeats, but charge
        // only one reconstruction to this road's gas budget.
        let cache = Arc::new(bundle::IngressCache::default());
        cache.remember(bundles[0].verify_for_admission().unwrap());
        cache.remember(bundles[1].verify_for_admission().unwrap());
        let mut input = vec![(lanes[0], raw[0].as_slice()); 2048];
        input.push((lanes[1], &raw[1]));
        let mut acc = Accumulator::default().with_ingress_cache(cache);
        let out = acc.ingest_road_with_gas(1, &input, params.gas_limit);
        assert_eq!(out.verified_bundles, input.len());
        assert_eq!(out.verified_bytes, raw[0].len() * 2048 + raw[1].len());
        assert_eq!(out.reused_checks, 2);
        assert_eq!(out.dropped_invalid, 0);
        assert_eq!(out.dropped_capacity, 0);
        assert_eq!(out.decoded.len(), 1);
        assert_eq!(
            out.decoded[0].pivotal_shares,
            [(lanes[0], 1), (lanes[1], 1)]
        );
        assert!(!acc.has_deferred());
        acc.take_changes();
        let replay = acc.ingest_road(2, &input);
        assert_eq!(replay.verified_bundles, input.len());
        assert!(replay.decoded.is_empty());
        assert!(acc.take_changes().is_empty());
    }
}
