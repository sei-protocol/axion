//! Cross-height deterministic symbol accumulator and decoder (arXiv:2512.17045v2 §4–5).

use std::collections::{hash_map, BTreeMap, BTreeSet, HashMap};

const MAX_REPAIR_ROWS: usize = 16;

/// Phase 1 consensus limits. Closed IDs count until their inclusive expiry
/// because removing them sooner would allow the same payload to execute twice.
pub const MAX_RETAINED_IDS: usize = 262_144;
/// Maximum total bytes of retained symbols and their serialized indices. Per-entry metadata
/// and the expiry index are bounded separately by `MAX_RETAINED_IDS`.
pub const MAX_RETAINED_SYMBOL_BYTES: usize = 256 * 1024 * 1024;

mod checkpoint;
pub use checkpoint::Change;

use rayon::prelude::*;

use crate::bundle::{self, Bundle, LaneKey, PreHeader, SIGMA_LEN};
use crate::codec::{self, CodecError};

/// Per-road elimination budget in GF(256) elements, including both the
/// coefficient matrix and the symbol bytes. A single larger solve may run
/// alone to ensure progress. Its size is bounded by the wire limits.
pub const MAX_ROAD_DECODE_OPS: u64 = 150_000_000;

/// One transaction payload reconstructed and commitment-verified at `height`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedPayload {
    pub tx_id: [u8; 32],
    pub height: u64,
    pub payload: Vec<u8>,
    pub gas_limit: u64,
}

/// Summary of ingesting all Sedna bundles from one finalized road block.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RoadOutcome {
    /// Payloads decoded at this height, ordered deterministically by `tx_id`.
    /// Callers may feed these straight into SIP-6 canonical ordering (`Cut::order`).
    pub decoded: Vec<DecodedPayload>,
    /// Finalized bundles that failed decoding or `Ver = 1` and were dropped.
    pub dropped_invalid: usize,
    /// Verified bundles whose new rows did not fit. No partial entry is saved.
    pub dropped_capacity: usize,
    /// Verified finalized bundles processed (charged bandwidth fees in full spec).
    pub verified_bundles: usize,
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
        /// Insertion order of retained symbol indices, addressing `sym/<tx_id>/<slot>`.
        symbol_order: Vec<u32>,
        /// Number of `sym/<tx_id>/<slot>` rows already committed in checkpoint state.
        persisted_slots: u16,
        // TODO(sedna-phase2-pivot-k): Record the first `κ` distinct bundles
        // (proposer lane + bundle bytes) that form the decoding prefix so
        // PIVOT-K can split the pivotal bounty evenly among them
        // (arXiv:2603.17614v1 §5).
    },
    /// Already decoded (or failed commitment check) and kept until `expiry` so
    /// late/duplicate bundles cannot re-trigger execution.
    Closed,
}

struct Entry {
    ready_since: Option<u64>,
    state: EntryState,
}

fn max_rows(pre: &PreHeader) -> usize {
    usize::from(pre.decode_threshold) + MAX_REPAIR_ROWS
}

fn row_bytes(pre: &PreHeader) -> usize {
    usize::from(pre.symbol_len) + bundle::SYMBOL_META_OVERHEAD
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

/// Deterministic Sedna state machine held alongside chain execution state.
pub struct Accumulator {
    entries: HashMap<[u8; 32], Entry>,
    capacity: Capacity,
    /// Ready in (first ready road, tx_id) order, including deferred work.
    deferred: BTreeSet<(u64, [u8; 32])>,
    min_fee_per_byte: u64,
    decode_ops_budget: u64,
    // Append in consensus order, rewriting only new and expired pages.
    expiry: BTreeMap<u64, Vec<[u8; 32]>>,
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
        }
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
        self.ingest_road_with_headroom(height, bundles, u64::MAX)
    }

    /// Deferred IDs have no gas reservation in the current road. Only select
    /// them when the finalized lane payloads have left enough gas unused.
    pub fn ingest_road_with_headroom(
        &mut self,
        height: u64,
        bundles: &[(LaneKey, &[u8])],
        mut deferred_gas: u64,
    ) -> RoadOutcome {
        self.dirty.clear();
        self.dirty_symbols.clear();
        self.deleted_slots.clear();
        self.pages.clear();
        let mut outcome = RoadOutcome::default();

        // Verify bundles in parallel while preserving exact `(lane, position)`
        // order for deterministic per-`(txID, j)` deduplication below.
        let min_fee = self.min_fee_per_byte;
        let verified: Vec<Option<(usize, Bundle)>> = bundles
            .par_iter()
            .map(|&(lane, raw)| {
                let b = Bundle::decode(raw).ok()?;
                b.verify_crypto().ok()?;
                b.check_accounting(Some(lane), height, min_fee).ok()?;
                Some((raw.len(), b))
            })
            .collect();

        for item in verified {
            let Some((raw_len, b)) = item else {
                outcome.dropped_invalid += 1;
                continue;
            };

            outcome.verified_bundles += 1;
            outcome.verified_bytes += raw_len;

            // TODO(sedna-fees): Aggregate `b.header.pre.fee_per_byte * raw_len`
            // per sender into a pre-execution debit map and deduct once per unique
            // sender from FlatKV before EVM execution (even for duplicates or
            // late bundles after `Closed`, per paper §4–5).

            // In finalized order, charge only the distinct rows we will
            // actually store. A header cannot reserve space for future symbols.
            // Preflight the entire update before creating an entry or index.
            let pre = b.header.pre;
            let mut incoming = b.symbols;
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
            if !self.capacity.charge(incoming.len() * row_bytes(&pre)) {
                outcome.dropped_capacity += 1;
                continue;
            }
            let entry = slot.or_insert_with(|| {
                let ids = self.expiry.entry(pre.expiry).or_default();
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
                symbol_order.push(j);
                symbols.insert(j, y);
            }
            self.dirty.insert(b.tx_id);
            if entry.ready_since.is_none() && symbols.len() >= usize::from(pre.decode_threshold) {
                entry.ready_since = Some(height);
                self.deferred.insert((height, b.tx_id));
            }
        }

        // Serve older work first if it fits. Fresh candidates already have
        // a lane reservation. A full road can skip the entire backlog.
        let mut budgeted = Vec::new();
        let mut left = self.decode_ops_budget;
        let start = if deferred_gas == 0 { height } else { 0 };
        for &(since, tx_id) in self.deferred.range((start, [0; 32])..) {
            let entry = self.entries.get(&tx_id).expect("ready entry");
            let EntryState::Pending { pre, symbols, .. } = &entry.state else {
                unreachable!("only pending entries are queued");
            };
            if since < height {
                let Some(gas) = deferred_gas.checked_sub(pre.gas_limit) else {
                    continue;
                };
                deferred_gas = gas;
            }
            let width = usize::from(pre.symbol_len);
            let k = (SIGMA_LEN + pre.payload_len as usize).div_ceil(width) as u64;
            // Each pivot updates at most 'rows' rows of [A | B].
            let ops = k * symbols.len() as u64 * (k + width as u64);
            if !budgeted.is_empty() && ops > left {
                break;
            }
            left = left.saturating_sub(ops);
            budgeted.push(tx_id);
        }
        for &tx_id in &budgeted {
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
                let pairs: Vec<(u32, &[u8])> =
                    symbols.iter().map(|(&j, y)| (j, y.as_slice())).collect();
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
                    let EntryState::Pending { pre, .. } = &entry.state else {
                        unreachable!("only pending entries are decoded");
                    };
                    outcome.decoded.push(DecodedPayload {
                        gas_limit: pre.gas_limit,
                        tx_id,
                        height,
                        payload,
                    });
                }
                DecodeOutcome::BadCommitment | DecodeOutcome::Fatal => {}
                // Keep existing rows charged until the ID closes or expires.
                DecodeOutcome::Underdetermined => continue,
            }
            self.capacity.free_symbol_bytes += entry.retained_bytes();
            if let EntryState::Pending {
                persisted_slots, ..
            } = &entry.state
            {
                if *persisted_slots > 0 {
                    self.deleted_slots.insert(tx_id, *persisted_slots);
                }
            }
            entry.state = EntryState::Closed;
        }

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
            let (expiry, ids) = self.expiry.pop_first().unwrap();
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
        assert_eq!(r1.decoded[0].tx_id, id_a.min(id_b));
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
        assert_eq!(r2.decoded[0].tx_id, id_a.max(id_b));
        assert!(!acc.has_deferred());
        let updates = acc.take_changes();
        assert_eq!(updates.len(), 7); // 1 closed metadata row + 6 deleted symbol rows.
        assert_eq!(updates[0].value, Some(vec![0]));
        assert!(updates[1..].iter().all(|c| c.value.is_none()));
    }
}
