//! Cross-height deterministic symbol accumulator and decoder (arXiv:2512.17045v2 §4–5).

use std::collections::{hash_map, BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, OnceLock};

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

use crate::bundle::{self, Bundle, LaneKey, PreHeader, SIGMA_LEN};
use crate::codec::{self, CodecError};
use crate::FeeQuote;

/// Per-road elimination budget in GF(256) elements, including both the
/// coefficient matrix and symbol bytes. Each admitted solve fits in 1/8.
pub const MAX_ROAD_DECODE_OPS: u64 = 150_000_000;

/// One transaction payload reconstructed and commitment-verified at `height`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedPayload {
    pub tx_id: [u8; 32],
    pub height: u64,
    pub payload: Vec<u8>,
    pub gas_limit: u64,
    /// PIVOT-K pivotal prefix counts (`I*`, first `K = decode_threshold`
    /// distinct symbols in deterministic resolution order), sorted by lane.
    /// This includes temporary rows used to complete a decode at capacity.
    /// Extra rows needed to resolve a rank-deficient prefix do not change `I*`.
    pub pivotal_shares: Vec<(LaneKey, u16)>,
    /// Provisional PIVOT-K allocations (`shares * (bounty / K)`) sorted by lane
    /// (arXiv:2603.17614v1 §5). The remainder `bounty % K` stays unallocated.
    /// Empty when `bounty < K`. The sender declares the bounty and the accumulator
    /// reserves no funds. Settlement must verify funding before crediting lanes
    /// (`TODO(sedna-fees)`).
    pub pivotal_payouts: Vec<(LaneKey, u64)>,
}

/// Summary of ingesting all Sedna bundles from one finalized road block.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RoadOutcome {
    /// Payloads decoded at this height, ordered deterministically by `tx_id`.
    /// Callers may feed these straight into SIP-6 canonical ordering (`Cut::order`).
    pub decoded: Vec<DecodedPayload>,
    /// Finalized bundles that failed decoding or `Ver = 1` and were dropped.
    pub dropped_invalid: usize,
    /// Per-deposit charges issued by the stateful pipeline in finalized order.
    pub fees: BTreeMap<[u8; 20], u128>,
    /// Verified bundles whose new rows did not fit. No partial entry is saved.
    pub dropped_capacity: usize,
    /// Verified finalized bundles processed (charged bandwidth fees in full spec).
    pub verified_bundles: usize,
    /// Distinct funded bundles reusing a complete local signature check.
    /// Telemetry only. Never persisted or included in fee decisions.
    pub reused_checks: usize,
    /// Total serialized bytes of verified finalized bundles.
    pub verified_bytes: usize,
    /// Pending and closed IDs pruned at the end of their expiry road.
    pub expired: usize,
}

enum EntryState {
    Pending {
        pre: PreHeader,
        commitment: [u8; 32],
        /// First verified symbol per index `j` in `(height, lane, position)` order.
        symbols: BTreeMap<u32, Vec<u8>>,
        /// Insertion order of retained `(index, first_lane)` pairs, addressing
        /// `sym/<tx_id>/<slot>` and identifying the PIVOT-K decoding prefix `I*`.
        symbol_order: Vec<(u32, LaneKey)>,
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
    rows: Vec<(u32, Vec<u8>)>,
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
fn compute_pivot_k(
    pre: &PreHeader,
    symbol_order: &[(u32, LaneKey)],
    finishing: Option<&Finishing>,
) -> PivotK {
    let k = usize::from(pre.decode_threshold);
    let mut counts: BTreeMap<LaneKey, u16> = BTreeMap::new();
    // Scratch rows were deduplicated against retained rows at admission.
    let retained = symbol_order.iter().map(|&(_, lane)| lane);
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
}

impl Capacity {
    const INITIAL: Self = Self {
        max_ids: MAX_RETAINED_IDS,
        free_symbol_bytes: MAX_RETAINED_SYMBOL_BYTES,
    };

    fn charge(&mut self, bytes: usize) -> bool {
        let Some(remaining) = self.free_symbol_bytes.checked_sub(bytes) else {
            return false;
        };
        self.free_symbol_bytes = remaining;
        true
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

// Bound parallel work for a single deposit independently of the road size.
const VERIFY_WINDOW: usize = 16;

/// Check a contiguous window only when the payer can afford every position
/// in it, including repeats. Settle the window before deciding whether the
/// next position fits. Failed checks release their reservation. A position
/// that still cannot fit is skipped, since a cheaper one may follow it.
fn verify_payer(
    mut positions: &[(usize, &FeeQuote)],
    mut verify_window: impl FnMut(&[(usize, &FeeQuote)]) -> u128,
) {
    let mut spent = 0u128;
    while !positions.is_empty() {
        let mut reserved = spent;
        let mut len = 0;
        for (_, payment) in positions.iter().take(VERIFY_WINDOW) {
            if payment.amount > payment.balance.saturating_sub(reserved) {
                break;
            }
            reserved += payment.amount;
            len += 1;
        }
        if len == 0 {
            positions = &positions[1..];
            continue;
        }
        let (window, rest) = positions.split_at(len);
        spent += verify_window(window);
        positions = rest;
    }
}

/// Stateless, owned inputs for one finalized road, safe to prepare while
/// its parent is executing. Raw wire buffers can be dropped before the wait.
/// No signature is checked and no ledger balance is read at this stage.
pub struct PreparedRoad {
    height: u64,
    order: Vec<(usize, usize)>,
    candidates: Vec<Option<(Bundle, FeeQuote)>>,
}

impl PreparedRoad {
    pub fn new(height: u64, bundles: &[(LaneKey, &[u8])]) -> Self {
        // Preserve every finalized position for payment and scheduling, but
        // parse and verify an exact repeat only once. Include the actual lane
        // so a misplaced copy cannot borrow another lane's successful check.
        let mut distinct = Vec::new();
        let mut seen = HashMap::new();
        let mut order = Vec::with_capacity(bundles.len());
        for &input in bundles {
            let index = seen.entry(input).or_insert_with(|| {
                distinct.push(input);
                distinct.len() - 1
            });
            order.push((*index, input.1.len()));
        }
        drop(seen);
        // Bind the ID to its header before looking up any deposit. Reject
        // cheap failures before either Ed25519 check. No funds are reserved yet.
        let candidates: Vec<_> = distinct
            .par_iter()
            .map(|&(lane, raw)| {
                let b = Bundle::decode(raw).ok()?;
                b.check_accounting(Some(lane), height, 0).ok()?;
                b.check_id().ok()?;
                Some((b, FeeQuote::default()))
            })
            .collect();

        Self {
            height,
            order,
            candidates,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.order.is_empty()
    }

    /// At the absolute price floor, could any candidate need a balance?
    pub fn needs_ledger(&self) -> bool {
        self.candidates
            .iter()
            .flatten()
            .any(|(b, _)| b.fee(1).is_some())
    }
}

/// Deterministic Sedna state machine held alongside chain execution state.
pub struct Accumulator {
    entries: HashMap<[u8; 32], Entry>,
    capacity: Capacity,
    /// Oldest road first, then round-robin by completing lane.
    deferred: BTreeSet<(Ready, [u8; 32])>,
    min_fee_per_byte: u64,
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

impl Default for Accumulator {
    fn default() -> Self {
        Self::new(0)
    }
}

impl Accumulator {
    pub fn new(min_fee_per_byte: u64) -> Self {
        Self::with_decode_budget(min_fee_per_byte, MAX_ROAD_DECODE_OPS)
    }

    pub fn with_decode_budget(min_fee_per_byte: u64, decode_ops_budget: u64) -> Self {
        Self {
            entries: HashMap::new(),
            capacity: Capacity::INITIAL,
            deferred: BTreeSet::new(),
            expiry: BTreeMap::new(),
            dirty: BTreeSet::new(),
            dirty_symbols: Vec::new(),
            deleted_slots: BTreeMap::new(),
            pages: BTreeSet::new(),
            min_fee_per_byte,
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

    // The codec and replay harnesses have no ledger.
    fn ingest_road_with_gas(
        &mut self,
        height: u64,
        bundles: &[(LaneKey, &[u8])],
        after_plain: u64,
    ) -> RoadOutcome {
        self.ingest_paid_road(height, bundles, after_plain, |_| {
            Ok(Some(FeeQuote::default()))
        })
        .expect("infallible local fee check")
    }

    /// Authorize in finalized order before touching the accumulator. A read
    /// failure aborts the whole transition. Invalid or unpaid bundles have
    /// no effect on gas, priority, or retained state.
    pub fn ingest_paid_road(
        &mut self,
        height: u64,
        bundles: &[(LaneKey, &[u8])],
        gas: u64,
        quote: impl FnMut(&Bundle) -> Result<Option<FeeQuote>, String>,
    ) -> Result<RoadOutcome, String> {
        self.ingest_prepared_road(PreparedRoad::new(height, bundles), gas, quote)
    }

    /// Finish a prepared road after the applied parent's balances are available.
    pub fn ingest_prepared_road(
        &mut self,
        prepared: PreparedRoad,
        mut gas: u64,
        mut quote: impl FnMut(&Bundle) -> Result<Option<FeeQuote>, String>,
    ) -> Result<RoadOutcome, String> {
        let PreparedRoad {
            height,
            order,
            mut candidates,
        } = prepared;
        for item in &mut candidates {
            let Some((bundle, payment)) = item else {
                continue;
            };
            if bundle.header.pre.fee_per_byte < self.min_fee_per_byte {
                *item = None;
                continue;
            }
            match quote(bundle)? {
                Some(q) if q.amount <= q.balance => *payment = q,
                _ => *item = None,
            }
        }
        // A payer's positions must stay in finalized order, including repeats.
        // Different payers are independent. Free codec/replay inputs can also
        // run in parallel without serializing on the default payer.
        let mut by_payer = HashMap::<_, Vec<_>>::new();
        for &(index, _) in &order {
            if let Some((_, payment)) = &candidates[index] {
                if payment.amount > 0 {
                    by_payer
                        .entry(payment.payer)
                        .or_default()
                        .push((index, payment));
                }
            }
        }
        let to_verify = candidates.iter().flatten().map(|(b, _)| b);
        let signatures = bundle::RoadSignatures::new(to_verify);
        // Seed all matching headers before other lanes start. A cache hit
        // can only substitute for signature work inside the funded window.
        let cached = self.ingress.as_ref().map(|cache| {
            candidates
                .iter()
                .map(|item| {
                    item.as_ref()
                        .is_some_and(|(b, _)| signatures.seed(b, cache))
                })
                .collect::<Vec<_>>()
        });
        let hit = |index: usize| cached.as_ref().is_some_and(|v| v[index]);
        let verified: Vec<_> = (0..candidates.len()).map(|_| OnceLock::new()).collect();
        let verify = |index: usize| {
            *verified[index].get_or_init(|| {
                candidates[index]
                    .as_ref()
                    .is_some_and(|(b, _)| hit(index) || signatures.verify(b))
            })
        };
        candidates.par_iter().enumerate().for_each(|(index, item)| {
            if item.as_ref().is_some_and(|(_, p)| p.amount == 0) {
                verify(index);
            }
        });
        by_payer.into_par_iter().for_each(|(_, positions)| {
            verify_payer(&positions, |window| {
                let charge = |&(index, payment): &(usize, &FeeQuote)| {
                    if verify(index) {
                        payment.amount
                    } else {
                        0
                    }
                };
                if let [one] = window {
                    charge(one)
                } else {
                    window.par_iter().map(charge).sum()
                }
            });
        });
        drop(signatures);
        let mut outcome = RoadOutcome::default();
        for (index, (item, result)) in candidates.iter_mut().zip(verified).enumerate() {
            if result.into_inner() != Some(true) {
                *item = None;
            } else if hit(index) {
                outcome.reused_checks += 1;
            }
        }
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
        for (position, (index, raw_len)) in order.into_iter().enumerate() {
            let Some((b, payment)) = &mut candidates[index] else {
                outcome.dropped_invalid += 1;
                continue;
            };

            // Debit in finalized order, before deduplication or capacity
            // checks. Invalid signatures never displace a funded inclusion.
            if payment.amount > 0 {
                let spent = outcome.fees.entry(payment.payer).or_default();
                if payment.amount > payment.balance.saturating_sub(*spent) {
                    outcome.dropped_invalid += 1;
                    continue;
                }
                *spent += payment.amount;
            }
            outcome.verified_bundles += 1;
            outcome.verified_bytes += raw_len;
            // Only the first paid copy contributes rows. Capacity cannot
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
            let pre = b.header.pre;
            let mut incoming = std::mem::take(&mut b.symbols);
            let full = self.entries.len() >= self.capacity.max_ids;
            let slot = self.entries.entry(b.tx_id);
            let existing = match &slot {
                hash_map::Entry::Occupied(slot) => {
                    let EntryState::Pending { symbols, .. } = &slot.get().state else {
                        continue;
                    };
                    incoming.retain(|(j, _)| !symbols.contains_key(j));
                    symbols.len()
                }
                hash_map::Entry::Vacant(_) if full => {
                    outcome.dropped_capacity += 1;
                    continue;
                }
                hash_map::Entry::Vacant(_) => 0,
            };
            incoming.truncate(max_rows(&pre) - existing);
            if incoming.is_empty() {
                continue;
            }
            if finishing.contains_key(&b.tx_id) {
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
                        b.tx_id,
                        Finishing {
                            ready,
                            lane: b.lane,
                            rows: incoming,
                        },
                    );
                    self.deferred.insert((ready, b.tx_id));
                } else {
                    outcome.dropped_capacity += 1;
                }
                continue;
            }
            bucket.symbols += incoming.len();
            let entry = slot.or_insert_with(|| {
                let ids = &mut bucket.ids;
                self.pages
                    .insert((pre.expiry, ids.len() / checkpoint::PAGE));
                ids.push(b.tx_id);
                Entry {
                    ready_since: None,
                    state: EntryState::Pending {
                        pre,
                        commitment: b.header.commitment,
                        symbols: BTreeMap::new(),
                        symbol_order: Vec::new(),
                        persisted_slots: 0,
                    },
                }
            });
            let EntryState::Pending {
                symbols,
                symbol_order,
                ..
            } = &mut entry.state
            else {
                unreachable!("closed entries skipped above");
            };
            for (j, y) in incoming {
                symbol_order.push((j, b.lane));
                symbols.insert(j, y);
            }
            self.dirty.insert(b.tx_id);
            if entry.ready_since.is_none() && symbols.len() >= usize::from(pre.decode_threshold) {
                let ready = priority();
                entry.ready_since = Some(ready);
                self.deferred.insert((ready, b.tx_id));
            }
        }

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
            let rows = symbols.len() + finishing.get(&tx_id).map_or(0, |b| b.rows.len());
            let ops = pre.decode_ops(rows);
            // Only deliberately tiny test budgets allow an oversized first solve.
            if ops > left && !budgeted.is_empty() {
                break;
            }
            gas = remaining;
            left = left.saturating_sub(ops);
            budgeted.push(tx_id);
        }
        for (&tx_id, bundle) in &finishing {
            self.deferred.remove(&(bundle.ready, tx_id));
        }
        for &tx_id in &budgeted {
            if finishing.contains_key(&tx_id) {
                continue;
            }
            let entry = self.entries.get_mut(&tx_id).expect("ready entry");
            let since = entry.ready_since.take().expect("queued entry");
            self.deferred.remove(&(since, tx_id));
            self.dirty.insert(tx_id);
        }
        // The output order remains tx_id order within the chosen set.
        budgeted.sort_unstable();

        enum DecodeOutcome {
            Verified(Vec<u8>),
            BadCommitment,
            Underdetermined,
            Fatal,
        }

        let decoded_results: Vec<([u8; 32], DecodeOutcome)> = budgeted
            .par_iter()
            .filter_map(|&tx_id| {
                let EntryState::Pending {
                    pre,
                    commitment,
                    symbols,
                    ..
                } = &self.entries.get(&tx_id)?.state
                else {
                    return None;
                };
                let msg_len = SIGMA_LEN + pre.payload_len as usize;
                let mut pairs: Vec<(u32, &[u8])> =
                    symbols.iter().map(|(&j, y)| (j, y.as_slice())).collect();
                if let Some(extra) = finishing.get(&tx_id) {
                    pairs.extend(extra.rows.iter().map(|(j, y)| (*j, y.as_slice())));
                    pairs.sort_unstable_by_key(|&(j, _)| j);
                }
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
                            DecodeOutcome::Verified(payload)
                        } else {
                            DecodeOutcome::BadCommitment
                        }
                    }
                    Err(CodecError::Underdetermined) => DecodeOutcome::Underdetermined,
                    Err(_) => DecodeOutcome::Fatal,
                };
                Some((tx_id, res))
            })
            .collect();

        for (tx_id, res) in decoded_results {
            let Some(entry) = self.entries.get_mut(&tx_id) else {
                continue;
            };
            match res {
                DecodeOutcome::Verified(payload) => {
                    let EntryState::Pending {
                        pre, symbol_order, ..
                    } = &entry.state
                    else {
                        unreachable!("only pending entries are decoded");
                    };
                    let pivot = compute_pivot_k(pre, symbol_order, finishing.get(&tx_id));
                    outcome.decoded.push(DecodedPayload {
                        gas_limit: pre.gas_limit,
                        tx_id,
                        height,
                        payload,
                        pivotal_shares: pivot.shares,
                        pivotal_payouts: pivot.payouts,
                    });
                }
                DecodeOutcome::BadCommitment | DecodeOutcome::Fatal => {}
                // Keep existing rows charged until the ID closes or expires.
                DecodeOutcome::Underdetermined => continue,
            }
            if finishing.remove(&tx_id).is_some() {
                self.dirty.insert(tx_id);
            }
            self.capacity.free_symbol_bytes += entry.retained_bytes();
            if let EntryState::Pending {
                pre,
                symbols,
                persisted_slots,
                ..
            } = &entry.state
            {
                self.expiry
                    .get_mut(&pre.expiry)
                    .expect("indexed entry")
                    .symbols -= symbols.len();
                if *persisted_slots > 0 {
                    self.deleted_slots.insert(tx_id, *persisted_slots);
                }
            }
            entry.state = EntryState::Closed;
        }

        // Unscheduled or rank-deficient attempts leave the original rows intact.
        outcome.dropped_capacity += finishing.len();
        // Prune expired entries at the end of `height`.
        outcome.expired = self.prune_expired(height);

        // Emit only newly appended symbol rows for entries that remain pending.
        for &id in &self.dirty {
            if let Some(Entry {
                state:
                    EntryState::Pending {
                        symbol_order,
                        persisted_slots,
                        ..
                    },
                ..
            }) = self.entries.get_mut(&id)
            {
                let total = symbol_order.len() as u16;
                if *persisted_slots < total {
                    self.dirty_symbols.push((id, *persisted_slots..total));
                    *persisted_slots = total;
                }
            }
        }

        Ok(outcome)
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
                self.capacity.free_symbol_bytes += entry.retained_bytes();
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
    use crate::bundle::{build_bundles, SendParams};
    use crate::codec::Variant;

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

        let mut acc = Accumulator::new(1);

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
                fee_per_byte: 1,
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
        let mut acc = Accumulator::with_decode_budget(0, 1);
        let r1 = acc.ingest_road(1, &refs);
        assert_eq!(r1.decoded.len(), 1);
        assert_eq!(r1.decoded[0].tx_id, id_a);
        assert!(acc.has_deferred());

        let rows: BTreeMap<_, _> = acc
            .take_changes()
            .into_iter()
            .map(|c| (c.key, c.value.unwrap()))
            .collect();
        let mut acc = Accumulator::restore(0, 2, |k| Ok(rows.get(k).cloned())).unwrap();
        assert!(acc.has_deferred());

        // Next road with zero new bundles decodes the deferred transaction.
        let r2 = acc.ingest_road(2, &[]);
        assert_eq!(r2.decoded.len(), 1);
        assert_eq!(r2.decoded[0].tx_id, id_b);
        assert!(!acc.has_deferred());
        let updates = acc.take_changes();
        assert_eq!(updates.len(), 7); // 1 closed metadata row + 6 deleted symbol rows.
        assert_eq!(updates[0].value, Some(vec![0]));
        assert!(updates[1..].iter().all(|c| c.value.is_none()));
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
            fee_per_byte: 1,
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
        let mut acc = Accumulator::new(0);
        acc.ingest_road(1, &[(lanes[0], &raw[0]), (lanes[1], &raw[1])]);
        let stored: BTreeMap<_, _> = acc
            .take_changes()
            .into_iter()
            .map(|c| (c.key, c.value.unwrap()))
            .collect();
        let mut restored = Accumulator::restore(0, 2, |k| Ok(stored.get(k).cloned())).unwrap();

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
            fee_per_byte: 1,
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

        let mut acc = Accumulator::new(0);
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
        let mut capped = Accumulator::new(0);
        capped.capacity.free_symbol_bytes = 4 * row_bytes(&bundles[0].header.pre);
        assert_eq!(capped.ingest_road(1, &input), out);
        assert_eq!(capped.take_changes(), acc.take_changes());
    }

    #[test]
    fn payer_verification_scans_once_across_failures_and_skips_unfunded_work() {
        let quote = FeeQuote {
            payer: [1; 20],
            amount: 10,
            balance: 10,
        };
        let positions: Vec<_> = (0..2048).map(|index| (index, &quote)).collect();
        let mut checks = 0;
        verify_payer(&positions, |window| {
            assert_eq!(window.len(), 1);
            assert_eq!(window[0].0, checks);
            checks += 1;
            if checks == 1024 {
                quote.amount
            } else {
                0
            }
        });
        assert_eq!(checks, 1024);
    }

    #[test]
    fn failed_windows_preserve_the_first_funded_position() {
        let quote = FeeQuote {
            payer: [1; 20],
            amount: 1,
            balance: VERIFY_WINDOW as u128 + 2,
        };
        let positions: Vec<_> = (0..4 * VERIFY_WINDOW).map(|i| (i, &quote)).collect();
        let mut windows = Vec::new();
        verify_payer(&positions, |window| {
            windows.push((window[0].0, window.len()));
            // The first window fails. Every later position is valid.
            if window[0].0 == 0 {
                0
            } else {
                window.len() as u128
            }
        });
        assert_eq!(
            windows,
            [
                (0, VERIFY_WINDOW),
                (VERIFY_WINDOW, VERIFY_WINDOW),
                (2 * VERIFY_WINDOW, 2)
            ]
        );
    }

    #[test]
    fn payer_verification_counts_repeats_and_keeps_affordable_suffix() {
        let small = FeeQuote {
            payer: [1; 20],
            amount: 3,
            balance: 9,
        };
        let large = FeeQuote { amount: 5, ..small };
        let mut funded = Vec::new();
        verify_payer(
            &[(0, &small), (0, &small), (1, &large), (2, &small)],
            |window| {
                funded.extend(window.iter().map(|&(index, _)| index));
                window.iter().map(|(_, p)| p.amount).sum()
            },
        );
        assert_eq!(funded, [0, 0, 2]);
    }

    #[test]
    fn cached_checks_preserve_payment_replay_and_checkpoint() {
        let sk = SigningKey::from_bytes(&[7; 32]);
        let lanes = [[1; 32], [2; 32], [3; 32]];
        let params = SendParams {
            variant: Variant::Rateless,
            nonce: 1,
            expiry: 10,
            fee_per_byte: 500,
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
        for (height, balance, expected) in
            [(1, 9, 0), (1, 10, 0), (1, 20, 1), (1, 40, 1), (11, 40, 0)]
        {
            let quote = |_: &Bundle| {
                Ok(Some(FeeQuote {
                    payer: [8; 20],
                    amount: 10,
                    balance,
                }))
            };
            let mut cold = Accumulator::new(1);
            let mut warm = Accumulator::new(1).with_ingress_cache(cache.clone());
            let reference = cold
                .ingest_paid_road(height, &input, u64::MAX, quote)
                .unwrap();
            let prepared = PreparedRoad::new(height, &input);
            assert_eq!(prepared.needs_ledger(), height <= 10);
            let mut actual = warm
                .ingest_prepared_road(prepared, u64::MAX, quote)
                .unwrap();
            assert_eq!(std::mem::take(&mut actual.reused_checks), expected);
            assert_eq!(actual, reference);
            assert_eq!(
                actual.verified_bundles,
                if height > 10 {
                    0
                } else {
                    (balance / 10) as usize
                }
            );
            assert_eq!(cold.take_changes(), warm.take_changes());
        }
    }

    #[test]
    fn shared_header_keeps_lane_payment_and_reconstruction_independent() {
        let sk = SigningKey::from_bytes(&[17; 32]);
        let lanes = [[1; 32], [2; 32], [3; 32], [4; 32]];
        let params = SendParams {
            variant: Variant::Mds,
            nonce: 1,
            expiry: 20,
            fee_per_byte: 1,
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
        // The first window has one valid lane and one forged header. A bad
        // symbol in the next window must leave the last lane able to pay.
        bundles[1].header.header_sig[0] ^= 1;
        bundles[2].symbols[0].1[0] ^= 1;
        let raw: Vec<_> = bundles.iter().map(Bundle::encode).collect();
        let input: Vec<_> = lanes
            .iter()
            .copied()
            .zip(raw.iter().map(Vec::as_slice))
            .collect();
        let out = Accumulator::new(1)
            .ingest_paid_road(1, &input, u64::MAX, |_| {
                Ok(Some(FeeQuote {
                    payer: [1; 20],
                    amount: 10,
                    balance: 20,
                }))
            })
            .unwrap();
        assert_eq!(out.verified_bundles, 2);
        assert_eq!(out.dropped_invalid, 2);
        assert_eq!(out.fees, BTreeMap::from([([1; 20], 20)]));
        assert_eq!(out.decoded.len(), 1);
        let tx = &out.decoded[0];
        assert_eq!(tx.payload, payload);
        assert_eq!(tx.pivotal_shares, [(lanes[0], 1), (lanes[3], 1)]);
    }

    #[test]
    fn deposit_verification_bounds_valid_flood_without_displacing_after_invalid_sig() {
        let sk = SigningKey::from_bytes(&[29u8; 32]);
        let lanes: [LaneKey; 4] = [[1; 32], [2; 32], [3; 32], [4; 32]];
        let params = SendParams {
            variant: Variant::Mds,
            nonce: 1,
            expiry: 20,
            fee_per_byte: 1,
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

        // Balance covers only 1 inclusion: later distinct bundles sharing the
        // deposit are not included (and skipped after wave 1 exhausts balance).
        let mut acc = Accumulator::new(1);
        let out = acc
            .ingest_paid_road(
                1,
                &[
                    (lanes[0], &raw[0]),
                    (lanes[1], &raw[1]),
                    (lanes[2], &raw[2]),
                    (lanes[3], &raw[3]),
                ],
                u64::MAX,
                |_| {
                    Ok(Some(FeeQuote {
                        payer: [0xaa; 20],
                        amount: 10,
                        balance: 10,
                    }))
                },
            )
            .unwrap();
        assert_eq!(out.verified_bundles, 1);
        assert_eq!(out.dropped_invalid, 3);
        assert_eq!(out.fees, BTreeMap::from([([0xaa; 20], 10)]));

        // An invalid-signature bundle before a valid bundle must not displace
        // the funded valid bundle in wave 2.
        let mut forged = bundles[0].clone();
        forged.bundle_sig[0] ^= 1;
        let forged_raw = forged.encode();
        let mut acc = Accumulator::new(1);
        let out = acc
            .ingest_paid_road(
                1,
                &[
                    (lanes[0], &forged_raw),
                    (lanes[1], &raw[1]),
                    (lanes[2], &raw[2]),
                ],
                u64::MAX,
                |_| {
                    Ok(Some(FeeQuote {
                        payer: [0xbb; 20],
                        amount: 10,
                        balance: 10,
                    }))
                },
            )
            .unwrap();
        assert_eq!(out.verified_bundles, 1);
        assert_eq!(out.dropped_invalid, 2);
        assert_eq!(out.fees, BTreeMap::from([([0xbb; 20], 10)]));
        assert_eq!(acc.pending_count(), 1);
    }
}
