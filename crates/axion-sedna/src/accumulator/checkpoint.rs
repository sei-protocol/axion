//! Logical rows for a committed accumulator. Entries live until their inclusive
//! expiry, even after decoding. A paged index bounds recovery to one expiry
//! window and the live entries, independent of retained EVM history.

use super::{Accumulator, Capacity, Entry, EntryState};
use crate::bundle::{compute_tx_id, PreHeader, MAX_EXPIRY_WINDOW, PRE_HEADER_LEN};
use crate::codec::{Variant, MDS_SYMBOLS};

// Bound a one-ID append to a 512-byte expiry-index rewrite.
pub(super) const PAGE: usize = 16;

/// A logical Sedna row, or a deletion when the value is absent.
#[derive(Debug, PartialEq, Eq)]
pub struct Change {
    pub key: Vec<u8>,
    pub value: Option<Vec<u8>>,
}

fn index_key(expiry: u64, page: usize) -> Vec<u8> {
    [
        b"index/".as_slice(),
        &expiry.to_be_bytes(),
        &(page as u64).to_be_bytes(),
    ]
    .concat()
}

fn entry_key(id: &[u8; 32]) -> Vec<u8> {
    [b"tx/".as_slice(), id].concat()
}

fn symbol_key(id: &[u8; 32], slot: u16) -> Vec<u8> {
    [b"sym/".as_slice(), id, &slot.to_be_bytes()].concat()
}

fn encode_symbol(index: u32, lane: crate::bundle::LaneKey, symbol: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + lane.len() + symbol.len());
    out.extend(index.to_be_bytes());
    out.extend(lane);
    out.extend(symbol);
    out
}

impl Entry {
    fn encode_meta(&self) -> Vec<u8> {
        let EntryState::Pending {
            pre,
            commitment,
            symbols,
            ..
        } = &self.state
        else {
            return vec![0];
        };
        // 0 is closed, 1 is waiting for symbols, 2 is ready but deferred.
        // Symbols live in separate `sym/<tx_id>/<slot>` rows so each new symbol
        // writes O(1) bytes instead of rewriting the full entry.
        let mut out = Vec::with_capacity(1 + 16 + PRE_HEADER_LEN + 32 + 2);
        if let Some((since, turn, position)) = self.ready_since {
            out.push(2);
            out.extend(since.to_be_bytes());
            out.extend(turn.to_be_bytes());
            out.extend(position.to_be_bytes());
        } else {
            out.push(1);
        }
        out.extend(pre.encode());
        out.extend(commitment);
        out.extend((symbols.len() as u16).to_be_bytes());
        out
    }

    fn decode(
        id: &[u8; 32],
        expiry: u64,
        bytes: &[u8],
        read: &mut impl FnMut(&[u8]) -> Result<Option<Vec<u8>>, String>,
    ) -> Result<Self, String> {
        if bytes == [0] {
            return Ok(Self {
                ready_since: None,
                state: EntryState::Closed,
            });
        }
        let (&tag, body) = bytes.split_first().ok_or("malformed Sedna entry")?;
        let (ready_since, body) = match tag {
            1 => (None, body),
            2 => {
                let (since, body) = body
                    .split_first_chunk::<8>()
                    .ok_or("malformed Sedna entry")?;
                let (order, body) = body
                    .split_first_chunk::<8>()
                    .ok_or("missing Sedna ready order")?;
                let turn = u32::from_be_bytes(order[..4].try_into().unwrap());
                let position = u32::from_be_bytes(order[4..].try_into().unwrap());
                if turn > position {
                    return Err("invalid Sedna ready order".into());
                }
                (Some((u64::from_be_bytes(*since), turn, position)), body)
            }
            _ => return Err("malformed Sedna entry".into()),
        };
        if body.len() != PRE_HEADER_LEN + 32 + 2 {
            return Err("malformed Sedna entry".into());
        }
        let pre = PreHeader::decode(body).map_err(|_| "malformed Sedna entry")?;
        let commitment: [u8; 32] = body[PRE_HEADER_LEN..PRE_HEADER_LEN + 32]
            .try_into()
            .unwrap();
        let count = u16::from_be_bytes(
            body[PRE_HEADER_LEN + 32..PRE_HEADER_LEN + 34]
                .try_into()
                .unwrap(),
        );
        if pre.expiry != expiry
            || compute_tx_id(&pre, &commitment) != *id
            || count == 0
            || (tag == 2 && usize::from(count) < usize::from(pre.decode_threshold))
            || usize::from(count) > super::max_rows(&pre)
        {
            return Err("malformed Sedna entry".into());
        }
        let width = 4 + 32 + usize::from(pre.symbol_len);
        let mut symbols = super::Symbols {
            rows: Vec::with_capacity(usize::from(count)),
            ..Default::default()
        };
        for slot in 0..count {
            let row = read(&symbol_key(id, slot))?.ok_or("missing Sedna symbol")?;
            if row.len() != width {
                return Err("malformed Sedna symbol".into());
            }
            let index = u32::from_be_bytes(row[..4].try_into().unwrap());
            let lane: crate::bundle::LaneKey = row[4..36].try_into().unwrap();
            if index == 0
                || (pre.variant == Variant::Mds && index > MDS_SYMBOLS as u32)
                || symbols.contains(index)
            {
                return Err("malformed Sedna symbol".into());
            }
            symbols.push(index, lane, bytes::Bytes::copy_from_slice(&row[36..]));
        }
        Ok(Self {
            ready_since,
            state: EntryState::Pending {
                pre,
                commitment,
                symbols,
                persisted_slots: count,
            },
        })
    }
}

impl Accumulator {
    /// Extract the last ingested road's changes before ingesting its successor.
    /// The caller commits them with this road, never with the read-ahead cursor.
    pub fn take_changes(&mut self) -> Vec<Change> {
        let mut changes = Vec::with_capacity(
            self.pages.len()
                + self.dirty.len()
                + self.dirty_symbols.len()
                + self.deleted_slots.len(),
        );
        for (expiry, page) in std::mem::take(&mut self.pages) {
            let value = self.expiry.get(&expiry).map(|bucket| {
                let ids = &bucket.ids;
                let start = page * PAGE;
                ids[start..ids.len().min(start + PAGE)].concat()
            });
            changes.push(Change {
                key: index_key(expiry, page),
                value,
            });
        }
        for id in std::mem::take(&mut self.dirty) {
            changes.push(Change {
                key: entry_key(&id),
                value: self.entries.get(&id).map(Entry::encode_meta),
            });
        }
        for (id, slots) in std::mem::take(&mut self.dirty_symbols) {
            let Some(Entry {
                state: EntryState::Pending { symbols, .. },
                ..
            }) = self.entries.get(&id)
            else {
                continue;
            };
            for slot in slots {
                let row = &symbols.rows[usize::from(slot)];
                changes.push(Change {
                    key: symbol_key(&id, slot),
                    value: Some(encode_symbol(row.index, row.lane, &row.bytes)),
                });
            }
        }
        for (id, count) in std::mem::take(&mut self.deleted_slots) {
            for slot in 0..count {
                changes.push(Change {
                    key: symbol_key(&id, slot),
                    value: None,
                });
            }
        }
        changes
    }

    /// An indexed row missing from the applied state is a fatal storage error.
    pub fn restore(
        next: u64,
        read: impl FnMut(&[u8]) -> Result<Option<Vec<u8>>, String>,
    ) -> Result<Self, String> {
        Self::restore_with_capacity(next, Capacity::INITIAL, read)
    }

    // Rebuild byte usage from authenticated entries. Never truncate a
    // checkpoint to fit, which would change the next road's execution.
    fn restore_with_capacity(
        next: u64,
        capacity: Capacity,
        mut read: impl FnMut(&[u8]) -> Result<Option<Vec<u8>>, String>,
    ) -> Result<Self, String> {
        let mut acc = Self {
            capacity,
            ..Self::new()
        };
        for expiry in next..=next.saturating_add(MAX_EXPIRY_WINDOW - 1) {
            let mut page = 0;
            while let Some(bytes) = read(&index_key(expiry, page))? {
                if bytes.is_empty() || bytes.len() > PAGE * 32 || !bytes.len().is_multiple_of(32) {
                    return Err("malformed Sedna expiry index".into());
                }
                if bytes.len() / 32 > acc.capacity.max_ids - acc.entries.len() {
                    return Err("Sedna checkpoint exceeds retained ID limit".into());
                }
                let bucket = acc.expiry.entry(expiry).or_default();
                for &id in bytes.as_chunks::<32>().0 {
                    let row = read(&entry_key(&id))?.ok_or("missing Sedna entry")?;
                    let entry = Entry::decode(&id, expiry, &row, &mut read)?;
                    let slots = match &entry.state {
                        EntryState::Pending { symbols, .. } => symbols.len(),
                        EntryState::Closed => 0,
                    };
                    if !bucket.fits(1 + slots) {
                        return Err("Sedna checkpoint exceeds per-expiry row limit".into());
                    }
                    bucket.symbols += slots;
                    if !acc.capacity.charge(entry.retained_bytes()) {
                        return Err("Sedna checkpoint exceeds symbol byte limit".into());
                    }
                    if let Some(since) = entry.ready_since {
                        if since.0 >= next || expiry - since.0 > MAX_EXPIRY_WINDOW {
                            return Err("invalid deferred Sedna height".into());
                        }
                        acc.deferred.insert((since, id));
                    }
                    if acc.entries.insert(id, entry).is_some() {
                        return Err("duplicate Sedna expiry index entry".into());
                    }
                    bucket.ids.push(id);
                }
                if bytes.len() < PAGE * 32 {
                    break;
                }
                page += 1;
            }
        }
        Ok(acc)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{build_bundles, LaneKey, PreparedRoad, SendParams, Variant};
    use ed25519_dalek::SigningKey;
    use std::collections::BTreeMap;

    fn pair(nonce: u64, expiry: u64) -> ([u8; 32], [Vec<u8>; 2]) {
        pair_with_bounty(nonce, expiry, 0)
    }

    fn pair_with_bounty(nonce: u64, expiry: u64, bounty: u64) -> ([u8; 32], [Vec<u8>; 2]) {
        let params = SendParams {
            variant: Variant::Mds,
            nonce,
            expiry,
            fee_per_byte: 0,
            gas_limit: 21_000,
            bounty,
            symbol_len: 128,
            decode_threshold: 2,
            symbols_per_lane: 1,
            lanes: &[[0; 32], [1; 32]],
            sigma: [4; 32],
        };
        let (id, bundles) =
            build_bundles(&SigningKey::from_bytes(&[1; 32]), &params, &[7; 128]).unwrap();
        (id, [bundles[0].encode(), bundles[1].encode()])
    }

    const ROW_BYTES: usize = 128 + 4 + 32;

    #[test]
    fn restored_rows_decode_by_index_but_reward_by_arrival() {
        let key = SigningKey::from_bytes(&[29; 32]);
        let payload = [12; 128];
        for high in [65, 256] {
            let mut bundles = Vec::new();
            for (lane, index) in [(0, high), (1, 64), (2, 1), (3, high), (4, 64)] {
                let params = SendParams {
                    variant: Variant::Rateless,
                    nonce: 0,
                    expiry: 10,
                    fee_per_byte: 0,
                    gas_limit: 21_000,
                    bounty: 101,
                    symbol_len: 128,
                    decode_threshold: 2,
                    symbols_per_lane: 1,
                    lanes: &[[lane; 32]],
                    sigma: [4; 32],
                };
                let (_, rows) = crate::build_bundles_from(&key, &params, &payload, index).unwrap();
                bundles.extend(rows);
            }
            let id = bundles[0].tx_id;
            let raw: Vec<_> = bundles.iter().map(|b| b.encode()).collect();
            let refs: Vec<_> = bundles
                .iter()
                .zip(&raw)
                .map(|(b, wire)| (b.lane, wire.as_slice()))
                .collect();
            let mut live = Accumulator::new();
            let deferred = live.ingest_road_with_gas(1, &refs[..3], 0);
            assert_eq!(deferred.deferred_payload_roads, 1);
            let mut saved: BTreeMap<_, _> = live
                .take_changes()
                .into_iter()
                .map(|c| (c.key, c.value.unwrap()))
                .collect();
            for (slot, b) in bundles[..3].iter().enumerate() {
                let (index, bytes) = &b.symbols[0];
                assert_eq!(
                    saved[&symbol_key(&id, slot as u16)],
                    encode_symbol(*index, b.lane, bytes)
                );
            }
            // Make the first arrival inconsistent. It is surplus in the
            // sorted solve but still pivotal in the original sequence.
            saved.get_mut(&symbol_key(&id, 0)).unwrap()[36] ^= 1;
            let mut restored = Accumulator::restore(2, |k| Ok(saved.get(k).cloned())).unwrap();
            let result = restored.ingest_road(2, &refs[3..]);
            assert_eq!(result, live.ingest_road(2, &refs[3..]));
            assert_eq!(result.decoded[0].payload, payload);
            assert_eq!(
                result.decoded[0].pivotal_payouts,
                [([0; 32], 50), ([1; 32], 50)]
            );
            assert_eq!(restored.take_changes(), live.take_changes());
            assert_eq!(
                restored.capacity.free_symbol_bytes,
                Capacity::INITIAL.free_symbol_bytes
            );
        }
    }

    #[test]
    fn preflight_binds_the_id_and_only_verified_rows_reach_the_checkpoint() {
        use crate::Bundle;

        let (_, a) = pair(1, 8);
        let mut bad = Bundle::decode(&a[0]).unwrap();
        let crate::BundleAuth::Signature(sig) = &mut bad.auth else {
            unreachable!()
        };
        sig[0] ^= 1;
        let invalid = bad.encode();
        bad.tx_id[0] ^= 1;
        let wrong_id = bad.encode();
        let mut acc = Accumulator::default();
        let out = acc.ingest_road(
            1,
            &[
                ([0; 32], &wrong_id),
                ([0; 32], &invalid),
                ([1; 32], &a[0]),
                ([0; 32], &a[0]),
                ([0; 32], &a[0]),
            ],
        );
        assert_eq!(out.verified_bundles, 2);
        assert_eq!(out.dropped_invalid, 3);
        assert_eq!(acc.pending_count(), 1);
        let mut clean = Accumulator::default();
        clean.ingest_road(1, &[([0; 32], &a[0])]);
        assert_eq!(acc.take_changes(), clean.take_changes());
        assert_eq!(acc.ingest_road(2, &[([1; 32], &a[1])]).decoded.len(), 1);
        assert_eq!(clean.ingest_road(2, &[([1; 32], &a[1])]).decoded.len(), 1);
        assert_eq!(acc.take_changes(), clean.take_changes());
    }

    #[test]
    fn expiry_quota_counts_closed_ids_and_symbol_rows_across_restart() {
        use crate::accumulator::MAX_EXPIRY_ROWS;

        let (id, a) = pair(1, 8);
        let (_, b) = pair(2, 8);
        let (_, c) = pair(3, 9);
        let mut seed = Accumulator::default();
        seed.ingest_road(1, &[([0; 32], &a[0])]);
        let mut rows: BTreeMap<_, _> = seed
            .take_changes()
            .into_iter()
            .map(|c| (c.key, c.value.unwrap()))
            .collect();
        // Fill the remaining space at this expiry with closed IDs.
        for n in 1..MAX_EXPIRY_ROWS - 1 {
            let mut closed = [0; 32];
            closed[..8].copy_from_slice(&(n as u64).to_be_bytes());
            rows.entry(index_key(8, n / PAGE))
                .or_default()
                .extend(closed);
            rows.insert(entry_key(&closed), vec![0]);
        }
        let mut acc = Accumulator::restore(2, |k| Ok(rows.get(k).cloned())).unwrap();
        let out = acc.ingest_road(2, &[([0; 32], &b[0]), ([0; 32], &c[0]), ([1; 32], &a[1])]);
        assert_eq!(out.dropped_capacity, 1);
        assert_eq!(out.decoded[0].tx_id, id);
        assert_eq!(out.decoded[0].pivotal_shares, [([0; 32], 1), ([1; 32], 1)]);
        assert!(out.decoded[0].pivotal_payouts.is_empty());
        assert_eq!(acc.pending_count(), 1);
        assert_eq!(acc.expiry[&8].symbols, 0);
        acc.take_changes();
        assert_eq!(acc.prune_expired(8), MAX_EXPIRY_ROWS - 1);
        assert_eq!(
            acc.take_changes().len(),
            MAX_EXPIRY_ROWS - 1 + MAX_EXPIRY_ROWS.div_ceil(PAGE)
        );

        // One more ID in the original checkpoint would exceed the quota.
        rows.get_mut(&index_key(8, (MAX_EXPIRY_ROWS - 1) / PAGE))
            .unwrap()
            .extend([255; 32]);
        rows.insert(entry_key(&[255; 32]), vec![0]);
        assert!(Accumulator::restore(2, |k| Ok(rows.get(k).cloned()))
            .is_err_and(|e| e.contains("per-expiry")));
    }

    #[test]
    fn charge_only_stored_rows_and_release_bytes_exactly_once() {
        let (id, a) = pair(1, 8);
        let (_, b) = pair(2, 5);
        let (_, c) = pair(3, 10);
        let mut acc = Accumulator::default();
        acc.capacity.free_symbol_bytes = 2 * ROW_BYTES;
        let first = acc.ingest_road(1, &[([0; 32], &a[0]), ([0; 32], &b[0]), ([0; 32], &c[0])]);
        assert_eq!(first.dropped_capacity, 1);
        assert_eq!(first.verified_bundles, 3);
        assert_eq!(acc.capacity.free_symbol_bytes, 0);
        assert_eq!(acc.take_changes().len(), 6); // Two indices, two entries, two symbol rows.
        let retry = acc.ingest_road_with_gas(
            2,
            &[([0; 32], &a[0]), ([1; 32], &a[1]), ([0; 32], &c[0])],
            0,
        );
        assert_eq!(retry.dropped_capacity, 2); // The duplicate consumed nothing.
        assert!(acc.take_changes().is_empty());
        assert!(!acc.has_deferred());
        let finish = acc.ingest_road(3, &[([1; 32], &a[1])]);
        assert_eq!(finish.decoded[0].tx_id, id);
        assert_eq!(finish.dropped_capacity, 0);
        assert_eq!(acc.capacity.free_symbol_bytes, ROW_BYTES);
        assert_eq!(
            acc.take_changes(),
            vec![
                Change {
                    key: entry_key(&id),
                    value: Some(vec![0])
                },
                Change {
                    key: symbol_key(&id, 0),
                    value: None
                },
            ]
        );
        assert_eq!(acc.prune_expired(5), 1);
        assert_eq!(acc.capacity.free_symbol_bytes, 2 * ROW_BYTES);
        assert_eq!(acc.ingest_road(7, &[([0; 32], &c[0])]).dropped_capacity, 0);
        assert_eq!(acc.prune_expired(8), 1); // Closed A releases no bytes twice.
        assert_eq!(acc.capacity.free_symbol_bytes, ROW_BYTES);
        assert_eq!(acc.prune_expired(10), 1);
        assert_eq!(acc.capacity.free_symbol_bytes, 2 * ROW_BYTES);
    }

    #[test]
    fn folded_temporary_rows_wait_for_gas_and_never_enter_the_checkpoint() {
        let (id, wires) = pair(1, 3);
        let mut live = Accumulator::new();
        live.capacity.free_symbol_bytes = ROW_BYTES;
        let limits = live.capacity;
        live.ingest_road(1, &[([0; 32], &wires[0])]);
        let saved: BTreeMap<_, _> = live
            .take_changes()
            .into_iter()
            .map(|c| (c.key, c.value.unwrap()))
            .collect();
        let finish = [([1; 32], wires[1].as_slice())];
        // A short budget must leave exactly the original checkpoint. The
        // same finishing bundle can then solve on the inclusive expiry road.
        for (height, gas) in [(2, 20_999), (3, 21_000)] {
            let restored =
                Accumulator::restore_with_capacity(height, limits, |k| Ok(saved.get(k).cloned()))
                    .unwrap();
            let mut folded = restored.fold_road(PreparedRoad::new(height, &finish));
            folded.predecode(21_000);
            let expected = live.ingest_road_with_gas(height, &finish, gas);
            let (mut resumed, got) = folded.solve(gas);
            assert_eq!(got, expected);
            assert!(!resumed.has_deferred());
            assert_eq!(got.checkpoint_symbol_bytes, 0);
            let changes = resumed.take_changes();
            assert_eq!(changes, live.take_changes());
            if height == 2 {
                assert!(got.decoded.is_empty());
                assert_eq!(got.remaining_gas, Some(gas));
                assert_eq!(got.dropped_capacity, 1);
                assert!(changes.is_empty());
                assert_eq!(resumed.capacity.free_symbol_bytes, 0);
            } else {
                assert_eq!(got.decoded[0].tx_id, id);
                assert_eq!(got.remaining_gas, Some(0));
                assert_eq!(got.expired, 1);
                assert_eq!(changes.len(), saved.len());
                assert!(changes
                    .iter()
                    .all(|c| c.value.is_none() && saved.contains_key(&c.key)));
                assert_eq!(resumed.capacity.free_symbol_bytes, ROW_BYTES);
            }
        }
    }

    #[test]
    fn full_store_completion_respects_decode_budget_and_restart() {
        let mut pairs = [pair_with_bounty(1, 8, 101), pair_with_bounty(2, 8, 101)];
        pairs.sort_by_key(|(id, _)| *id);
        let initial: Vec<_> = pairs
            .iter()
            .map(|(_, b)| ([0; 32], b[0].as_slice()))
            .collect();
        let finish: Vec<_> = pairs
            .iter()
            .map(|(_, b)| ([1; 32], b[1].as_slice()))
            .collect();
        let limits = Capacity {
            max_ids: 2,
            free_symbol_bytes: 2 * ROW_BYTES,
            used_symbol_bytes: 0,
        };
        let mut live = Accumulator::with_decode_budget(1);
        live.capacity = limits;
        live.ingest_road(1, &initial);
        let mut saved: BTreeMap<_, _> = live
            .take_changes()
            .into_iter()
            .map(|c| (c.key, c.value.unwrap()))
            .collect();
        let mut restored =
            Accumulator::restore_with_capacity(2, limits, |k| Ok(saved.get(k).cloned())).unwrap();
        restored.decode_ops_budget = 1;
        let result = live.ingest_road(2, &finish);
        assert_eq!(result, restored.ingest_road(2, &finish));
        assert_eq!(result.decoded.len(), 1);
        assert_eq!(result.decoded[0].tx_id, pairs[0].0);
        // One retained row and one scratch row each earn half the rounded bounty.
        let shares = [([0; 32], 1), ([1; 32], 1)];
        let payouts = [([0; 32], 50), ([1; 32], 50)];
        assert_eq!(result.decoded[0].pivotal_shares, shares);
        assert_eq!(result.decoded[0].pivotal_payouts, payouts);
        assert_eq!(result.dropped_capacity, 1);
        assert!(!live.has_deferred());
        let changes = live.take_changes();
        assert_eq!(changes, restored.take_changes());
        for c in changes {
            if let Some(v) = c.value {
                saved.insert(c.key, v);
            } else {
                saved.remove(&c.key);
            }
        }
        let mut again =
            Accumulator::restore_with_capacity(3, limits, |k| Ok(saved.get(k).cloned())).unwrap();
        assert_eq!(again.capacity.free_symbol_bytes, ROW_BYTES);
        let retry = again.ingest_road(3, &finish[1..]);
        assert_eq!(retry, live.ingest_road(3, &finish[1..]));
        assert_eq!(retry.decoded[0].tx_id, pairs[1].0);
        // Space is available for the second row on retry. Attribution is identical.
        assert_eq!(retry.decoded[0].pivotal_shares, shares);
        assert_eq!(retry.decoded[0].pivotal_payouts, payouts);
        assert_eq!(again.capacity.free_symbol_bytes, 2 * ROW_BYTES);
    }

    #[test]
    fn header_threshold_cannot_reserve_missing_rows() {
        let params = SendParams {
            variant: Variant::Rateless,
            nonce: 77,
            expiry: 100,
            fee_per_byte: 0,
            gas_limit: 21_000,
            bounty: 0,
            symbol_len: 128,
            decode_threshold: 33,
            symbols_per_lane: 2,
            lanes: &[[0; 32], [1; 32]],
            sigma: [1; 32],
        };
        let (_, b) = build_bundles(&SigningKey::from_bytes(&[1; 32]), &params, &[7; 64]).unwrap();
        let mut acc = Accumulator::default();
        acc.capacity.free_symbol_bytes = 3 * ROW_BYTES;
        let first = acc.ingest_road(1, &[([0; 32], &b[0].encode())]);
        assert_eq!(first.dropped_capacity, 0);
        assert_eq!(acc.capacity.free_symbol_bytes, ROW_BYTES);
        acc.take_changes();
        // A two-row update that doesn't fit must not insert just one row.
        assert_eq!(
            acc.ingest_road(2, &[([1; 32], &b[1].encode())])
                .dropped_capacity,
            1
        );
        assert!(acc.take_changes().is_empty());
        assert_eq!(acc.capacity.free_symbol_bytes, ROW_BYTES);
    }

    #[test]
    fn id_limit_keeps_closed_ids_until_expiry_and_allows_completion() {
        let (_, a) = pair(1, 3);
        let (_, b) = pair(2, 10);
        let mut acc = Accumulator::default();
        acc.capacity.max_ids = 1;
        acc.ingest_road(1, &[([0; 32], &a[0])]);
        let finish = acc.ingest_road(2, &[([0; 32], &b[0]), ([1; 32], &a[1])]);
        assert_eq!(finish.dropped_capacity, 1);
        assert_eq!(finish.decoded.len(), 1);
        let last = acc.ingest_road(3, &[([0; 32], &a[0]), ([0; 32], &b[0]), ([1; 32], &a[1])]);
        assert_eq!(last.dropped_capacity, 1);
        assert_eq!(last.expired, 1);
        assert!(last.decoded.is_empty());
        assert_eq!(acc.ingest_road(4, &[([0; 32], &b[0])]).dropped_capacity, 0);
        assert_eq!(acc.pending_count(), 1);
    }

    #[test]
    fn saturated_checkpoint_restores_the_same_admission_decisions() {
        let (_, a) = pair(1, 10);
        let (_, b) = pair(2, 10);
        let (_, c) = pair(3, 10);
        let (_, d) = pair(4, 10);
        let mut live = Accumulator::with_decode_budget(1);
        live.ingest_road(
            1,
            &[
                ([0; 32], &a[0]),
                ([0; 32], &b[0]),
                ([0; 32], &c[0]),
                ([1; 32], &a[1]),
                ([1; 32], &b[1]),
            ],
        );
        // One closed, one deferred, one incomplete. Only the latter two hold bytes.
        assert!(live.has_deferred());
        assert_eq!(live.pending_count(), 2);
        let rows: BTreeMap<_, _> = live
            .take_changes()
            .into_iter()
            .map(|c| (c.key, c.value.unwrap()))
            .collect();
        let restore = |max_ids, free_symbol_bytes| {
            Accumulator::restore_with_capacity(
                2,
                Capacity {
                    max_ids,
                    free_symbol_bytes,
                    used_symbol_bytes: 0,
                },
                |k| Ok(rows.get(k).cloned()),
            )
        };
        assert!(restore(2, 3 * ROW_BYTES).is_err());
        assert!(restore(4, 3 * ROW_BYTES - 1).is_err());
        let mut resumed = restore(4, 3 * ROW_BYTES).unwrap();
        assert_eq!(resumed.capacity.free_symbol_bytes, 0);
        let original = live.capacity.free_symbol_bytes;
        assert_eq!(
            original,
            Capacity::INITIAL.free_symbol_bytes - 3 * ROW_BYTES
        );
        live.capacity = Capacity {
            max_ids: 4,
            free_symbol_bytes: 0,
            used_symbol_bytes: live.capacity.used_symbol_bytes,
        };
        resumed.decode_ops_budget = 1;
        let next: &[(LaneKey, &[u8])] = &[([0; 32], &d[0]), ([0; 32], &c[0])];
        let expected = live.ingest_road(2, next);
        assert_eq!(expected.dropped_capacity, 1);
        assert_eq!(resumed.ingest_road(2, next), expected);
        assert_eq!(resumed.take_changes(), live.take_changes());
        assert_eq!(resumed.capacity.free_symbol_bytes, 2 * ROW_BYTES);
    }

    #[test]
    fn oldest_ready_has_priority_over_fresh_and_duplicate_bundles() {
        let (a_id, a) = pair(1, 10);
        let (b_id, b) = pair(2, 10);
        let mut acc = Accumulator::default();
        let first = acc.ingest_road_with_gas(1, &[([0; 32], &a[0]), ([1; 32], &a[1])], 0);
        assert!(first.decoded.is_empty());
        let saved: BTreeMap<_, _> = acc
            .take_changes()
            .into_iter()
            .map(|row| (row.key, row.value.unwrap()))
            .collect();
        let mut acc = Accumulator::restore(2, |k| Ok(saved.get(k).cloned())).unwrap();
        assert!(acc.ingest_road_with_gas(2, &[], 20_999).decoded.is_empty());
        let next = acc.ingest_road_with_gas(3, &[([0; 32], &b[0]), ([1; 32], &b[1])], 21_000);
        assert_eq!(next.decoded.len(), 1);
        assert_eq!(next.decoded[0].tx_id, a_id);
        let repeat = acc.ingest_road_with_gas(4, &[([0; 32], &a[0])], 21_000);
        assert_eq!(repeat.decoded[0].tx_id, b_id);
        assert!(!acc.has_deferred());
    }

    #[test]
    fn lane_turns_survive_restore_and_ignore_sender_chosen_ids() {
        let mut items = [pair(1, 10), pair(2, 10), pair(3, 10)];
        items.sort_by_key(|p| p.0);
        let [(low, a), (mid, b), (high, c)] = items;
        let mut acc = Accumulator::with_decode_budget(520);
        // Lane 0 completes the largest ID first and then the smallest.
        // Lane 1 must get its first turn before lane 0 gets a second.
        acc.ingest_road(1, &[([1; 32], &c[1]), ([1; 32], &a[1]), ([0; 32], &b[0])]);
        let mut saved: BTreeMap<_, _> = acc
            .take_changes()
            .into_iter()
            .map(|row| (row.key, row.value.unwrap()))
            .collect();
        let next = acc.ingest_road(2, &[([0; 32], &c[0]), ([0; 32], &a[0]), ([1; 32], &b[1])]);
        assert_eq!(next.decoded[0].tx_id, high);
        for row in acc.take_changes() {
            if let Some(v) = row.value {
                saved.insert(row.key, v);
            } else {
                saved.remove(&row.key);
            }
        }
        let mut restored = Accumulator::restore(3, |k| Ok(saved.get(k).cloned())).unwrap();
        restored.decode_ops_budget = 520;
        assert_eq!(restored.ingest_road(3, &[]).decoded[0].tx_id, mid);
        assert_eq!(restored.ingest_road(4, &[]).decoded[0].tx_id, low);
    }

    #[test]
    fn a_verified_repair_renews_gas_without_resetting_queue_age() {
        let make = |nonce| {
            let params = SendParams {
                variant: Variant::Mds,
                nonce,
                expiry: 3,
                fee_per_byte: 0,
                gas_limit: 21_000,
                bounty: 0,
                symbol_len: 128,
                decode_threshold: 2,
                symbols_per_lane: 1,
                lanes: &[[0; 32], [1; 32], [2; 32]],
                sigma: [4; 32],
            };
            build_bundles(&SigningKey::from_bytes(&[1; 32]), &params, &[7; 128]).unwrap()
        };
        let mut txs = [make(1), make(2), make(3)];
        txs.sort_by_key(|(id, _)| *id);
        let raw: Vec<_> = txs[1..]
            .iter()
            .flat_map(|(_, b)| b[..2].iter().map(|b| (b.lane, b.encode())))
            .collect();
        let road: Vec<_> = raw.iter().map(|(l, b)| (*l, b.as_slice())).collect();
        let mut live = Accumulator::with_decode_budget(1);
        let first = live.ingest_road_with_gas(1, &road, 84_000);
        assert_eq!(first.decoded[0].tx_id, txs[1].0);
        let saved: BTreeMap<_, _> = live
            .take_changes()
            .into_iter()
            .map(|row| (row.key, row.value.unwrap()))
            .collect();
        let mut acc = Accumulator::restore(2, |k| Ok(saved.get(k).cloned())).unwrap();
        acc.decode_ops_budget = 1;
        let repair = txs[2].1[2].encode();
        // A bundle addressed to another lane cannot reserve gas.
        let wrong = acc.ingest_road_with_gas(2, &[([1; 32], &repair)], 0);
        assert_eq!(wrong.dropped_invalid, 1);
        assert!(wrong.decoded.is_empty());
        assert!(acc.take_changes().is_empty());
        // On the expiry road a fresh, lower ID and an older repair compete
        // for one solve. Only the repair has been ready since road 1.
        let fresh = &txs[0].1;
        let last = acc.ingest_road_with_gas(
            3,
            &[
                ([0; 32], &fresh[0].encode()),
                ([1; 32], &fresh[1].encode()),
                ([2; 32], &repair),
            ],
            63_000,
        );
        assert_eq!(last.decoded.len(), 1);
        assert_eq!(last.decoded[0].tx_id, txs[2].0);
        assert_eq!(last.expired, 3);
    }

    #[test]
    fn append_after_restore_and_close_on_expiry_delete_every_slot() {
        let lanes: Vec<_> = (0..65).map(|i| [i; 32]).collect();
        let params = SendParams {
            variant: Variant::Mds,
            nonce: 11,
            expiry: 4,
            fee_per_byte: 0,
            gas_limit: 21_000,
            bounty: 0,
            symbol_len: 64,
            decode_threshold: 65,
            symbols_per_lane: 1,
            lanes: &lanes,
            sigma: [3; 32],
        };
        let payload = [7; 4096];
        let (id, bundles) =
            build_bundles(&SigningKey::from_bytes(&[1; 32]), &params, &payload).unwrap();
        let raw: Vec<_> = bundles.iter().map(|b| b.encode()).collect();
        let refs: Vec<_> = lanes
            .iter()
            .copied()
            .zip(raw.iter().map(Vec::as_slice))
            .collect();
        let mut acc = Accumulator::default();
        acc.ingest_road(1, &refs[..62]);
        let mut saved: BTreeMap<_, _> = acc
            .take_changes()
            .into_iter()
            .map(|c| (c.key, c.value.unwrap()))
            .collect();
        assert_eq!(saved.len(), 62 + 2);
        for n in 1..=2u16 {
            acc.ingest_road(u64::from(n) + 1, &[refs[0], refs[61 + usize::from(n)]]);
            let writes = acc.take_changes();
            assert_eq!(writes.len(), 2);
            let bytes: usize = writes
                .iter()
                .map(|c| c.key.len() + c.value.as_ref().unwrap().len())
                .sum();
            assert_eq!(bytes, 289); // Includes both keys and both values.
            assert!(bytes < raw[0].len());
            for c in writes {
                assert!(c.key == entry_key(&id) || c.key == symbol_key(&id, 61 + n));
                saved.insert(c.key, c.value.unwrap());
            }
            assert_eq!(saved[&symbol_key(&id, 61 + n)].len(), 100);
            acc = Accumulator::restore(u64::from(n) + 2, |k| Ok(saved.get(k).cloned())).unwrap();
        }
        let mut incomplete = saved.clone();
        incomplete.insert(symbol_key(&id, 1), saved[&symbol_key(&id, 2)].clone());
        assert!(Accumulator::restore(4, |k| Ok(incomplete.get(k).cloned())).is_err());
        // Close and expire in the same road. No intermediate append survives.
        let last = acc.ingest_road(4, &refs[64..]);
        assert_eq!(last.decoded[0].payload, payload);
        assert_eq!(last.expired, 1);
        for c in acc.take_changes() {
            assert!(c.value.is_none());
            assert!(saved.remove(&c.key).is_some());
        }
        assert!(saved.is_empty());
    }

    #[test]
    fn appending_an_id_rewrites_only_the_last_small_index_page() {
        let mut acc = Accumulator::new();
        let mut saved = BTreeMap::new();
        for i in 0..=PAGE {
            let (_, pair) = pair(i as u64, 80);
            acc.ingest_road(i as u64 + 1, &[([0; 32], &pair[0])]);
            let writes = acc.take_changes();
            assert_eq!(writes.len(), 3);
            for c in writes {
                let bytes = c.value.unwrap();
                if c.key.starts_with(b"index/") {
                    assert_eq!(c.key, index_key(80, i / PAGE));
                    assert!(bytes.len() <= 512);
                }
                saved.insert(c.key, bytes);
            }
        }
        let mut restored =
            Accumulator::restore(PAGE as u64 + 2, |k| Ok(saved.get(k).cloned())).unwrap();
        assert_eq!(restored.prune_expired(80), PAGE + 1);
        for c in restored.take_changes() {
            assert!(c.value.is_none());
            assert!(saved.remove(&c.key).is_some());
        }
        assert!(saved.is_empty());
    }

    #[test]
    fn restart_includes_deferred_work_from_before_the_replay_window() {
        // At next=1002 the old replay started at road 2, missing A's first
        // symbol. A used up the budget just before expiring on road 1001.
        let end = 1 + MAX_EXPIRY_WINDOW;
        let (id_a, a) = pair(1, end);
        let (id_b, b) = (2u64..100)
            .map(|n| pair(n, end + 2))
            .find(|(id, _)| id_a < *id)
            .expect("find nonce with id_a < id_b");
        assert!(id_a < id_b);
        let mut stored = BTreeMap::new();
        let mut live = Accumulator::with_decode_budget(1);
        let mut replay = Accumulator::with_decode_budget(1);
        live.ingest_road(1, &[([0; 32], &a[0])]);
        for row in live.take_changes() {
            stored.insert(row.key, row.value.unwrap());
        }
        for road in 2..end {
            live.ingest_road(road, &[]);
            replay.ingest_road(road, &[]);
        }
        let last: &[(LaneKey, &[u8])] = &[([0; 32], &b[0]), ([1; 32], &a[1]), ([1; 32], &b[1])];
        let full = live.ingest_road(end, last);
        assert_eq!(full.decoded[0].tx_id, id_a);
        assert_eq!(full.expired, 1);
        assert_eq!(replay.ingest_road(end, last).decoded[0].tx_id, id_b);
        for row in live.take_changes() {
            if let Some(value) = row.value {
                stored.insert(row.key, value);
            } else {
                stored.remove(&row.key);
            }
        }
        let mut restored = Accumulator::restore(end + 1, |k| Ok(stored.get(k).cloned())).unwrap();
        restored.decode_ops_budget = 1;
        let expected = live.ingest_road(end + 1, &[]);
        assert_eq!(expected.decoded.len(), 1);
        assert_eq!(expected.decoded[0].tx_id, id_b);
        assert!(replay.ingest_road(end + 1, &[]).decoded.is_empty());
        assert_eq!(restored.ingest_road(end + 1, &[]), expected);
        assert_eq!(restored.take_changes(), live.take_changes());
    }

    #[test]
    fn recovered_ready_order_and_symbol_work_survive_new_arrivals() {
        let mut pairs = [pair(1, 10), pair(2, 10), pair(3, 10)];
        pairs.sort_by_key(|p| p.0);
        let [(low, c), (mid, a), (high, b)] = pairs;
        // A solve costs 2 * 2 * (2 + 128) = 520 including the symbols.
        let mut acc = Accumulator::with_decode_budget(520);
        let first = acc.ingest_road(
            1,
            &[
                ([0; 32], &a[0]),
                ([0; 32], &b[0]),
                ([1; 32], &a[1]),
                ([1; 32], &b[1]),
            ],
        );
        assert_eq!(first.decoded.len(), 1);
        assert_eq!(first.decoded[0].tx_id, mid);
        let saved: BTreeMap<_, _> = acc
            .take_changes()
            .into_iter()
            .map(|c| (c.key, c.value.unwrap()))
            .collect();
        let mut acc = Accumulator::restore(2, |k| Ok(saved.get(k).cloned())).unwrap();
        acc.decode_ops_budget = 520;
        let second = acc.ingest_road(2, &[([0; 32], &c[0]), ([1; 32], &c[1])]);
        assert_eq!(second.decoded.len(), 1);
        assert_eq!(second.decoded[0].tx_id, high);
        assert_eq!(acc.ingest_road(3, &[]).decoded[0].tx_id, low);
    }

    #[test]
    fn pending_and_closed_entries_survive_recovery_until_expiry() {
        let expiry = 1 + MAX_EXPIRY_WINDOW;
        let params = SendParams {
            variant: Variant::Rateless,
            nonce: 1,
            expiry,
            fee_per_byte: 0,
            gas_limit: 21_000,
            bounty: 0,
            symbol_len: 64,
            decode_threshold: 6,
            symbols_per_lane: 2,
            lanes: &[[1; 32], [2; 32], [3; 32]],
            sigma: [7; 32],
        };
        let (id, bundles) =
            build_bundles(&SigningKey::from_bytes(&[1; 32]), &params, &[42; 128]).unwrap();
        let raw: Vec<_> = bundles.iter().map(|b| b.encode()).collect();
        let input: Vec<_> = raw
            .iter()
            .enumerate()
            .map(|(i, b)| (params.lanes[i], b.as_slice()))
            .collect();
        let mut acc = Accumulator::new();
        acc.ingest_road(1, &input[..2]);
        let mut stored: BTreeMap<_, _> = acc
            .take_changes()
            .into_iter()
            .map(|w| (w.key, w.value.unwrap()))
            .collect();
        let mut after_restart =
            Accumulator::restore(2, |key| Ok(stored.get(key).cloned())).unwrap();
        assert_eq!(after_restart.pending_count(), 1);
        let finished = acc.ingest_road(2, &input[2..]);
        assert_eq!(finished.decoded.len(), 1);
        assert_eq!(after_restart.ingest_road(2, &input[2..]), finished);
        for row in after_restart.take_changes() {
            if let Some(value) = row.value {
                stored.insert(row.key, value);
            } else {
                stored.remove(&row.key);
            }
        }
        let mut closed = Accumulator::restore(3, |key| Ok(stored.get(key).cloned())).unwrap();
        assert!(closed.ingest_road(3, &input).decoded.is_empty());
        assert_eq!(closed.ingest_road(expiry, &[]).expired, 1);
        for row in closed.take_changes() {
            assert!(row.value.is_none());
            stored.remove(&row.key);
        }
        assert!(stored.is_empty());
        stored.insert(index_key(expiry, 0), id.to_vec());
        assert!(Accumulator::restore(3, |key| Ok(stored.get(key).cloned())).is_err());
    }

    #[test]
    fn appending_a_symbol_writes_only_metadata_and_the_new_row() {
        let lanes: Vec<LaneKey> = (0..100).map(|i| [i as u8; 32]).collect();
        let params = SendParams {
            variant: Variant::Rateless,
            nonce: 9,
            expiry: 50,
            fee_per_byte: 0,
            gas_limit: 21_000,
            bounty: 0,
            symbol_len: 320,
            decode_threshold: 201,
            symbols_per_lane: 2,
            lanes: &lanes,
            sigma: [3; 32],
        };
        let (id, bundles) =
            build_bundles(&SigningKey::from_bytes(&[2; 32]), &params, &[9; 54_048]).unwrap();
        let raw: Vec<_> = bundles.iter().map(|b| b.encode()).collect();
        let mut acc = Accumulator::new();
        let first: Vec<_> = raw[..99]
            .iter()
            .enumerate()
            .map(|(i, b)| (lanes[i], b.as_slice()))
            .collect();
        acc.ingest_road(1, &first);
        let mut stored: BTreeMap<_, _> = acc
            .take_changes()
            .into_iter()
            .map(|c| (c.key, c.value.unwrap()))
            .collect();
        assert_eq!(stored.len(), 1 + 1 + 198);

        // Adding one 2-symbol bundle must not rewrite the 198 existing symbol rows.
        acc.ingest_road(2, &[(lanes[99], raw[99].as_slice())]);
        let delta = acc.take_changes();
        assert_eq!(delta.len(), 3); // 1 metadata row + 2 new symbol rows.
        let written: usize = delta
            .iter()
            .map(|c| c.value.as_ref().map_or(0, Vec::len))
            .sum();
        assert!(written < 900, "unexpected write amplification: {written} B");
        for row in delta {
            stored.insert(row.key, row.value.unwrap());
        }
        let restored = Accumulator::restore(3, |k| Ok(stored.get(k).cloned())).unwrap();
        assert_eq!(restored.pending_count(), 1);
        assert!(restored.entries.contains_key(&id));
        // Missing symbol row must fail restore.
        stored.remove(&symbol_key(&id, 199));
        assert!(Accumulator::restore(3, |k| Ok(stored.get(k).cloned())).is_err());
    }
}
