//! Logical rows for a committed accumulator. Entries live until their inclusive
//! expiry, even after decoding. A paged index bounds recovery to one expiry
//! window and the live entries, independent of retained EVM history.

use super::{Accumulator, Entry, EntryState};
use crate::bundle::{compute_tx_id, PreHeader, MAX_EXPIRY_WINDOW, PRE_HEADER_LEN};
use std::collections::BTreeMap;

pub(super) const PAGE: usize = 1024;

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

impl Entry {
    fn encode(&self) -> Vec<u8> {
        let EntryState::Pending {
            pre,
            commitment,
            symbols,
        } = &self.state
        else {
            return vec![0];
        };
        // 0 is closed, 1 is waiting for symbols, 2 is ready but deferred.
        let mut out = vec![1];
        if let Some(since) = self.ready_since {
            out[0] = 2;
            out.extend(since.to_be_bytes());
        }
        out.extend(pre.encode());
        out.extend(commitment);
        for (index, symbol) in symbols {
            out.extend(index.to_be_bytes());
            out.extend(symbol);
        }
        out
    }

    fn decode(id: &[u8; 32], expiry: u64, bytes: &[u8]) -> Option<Self> {
        if bytes == [0] {
            return Some(Self {
                ready_since: None,
                state: EntryState::Closed,
            });
        }
        let (&tag, body) = bytes.split_first()?;
        let (ready_since, body) = match tag {
            1 => (None, body),
            2 => {
                let (since, body) = body.split_first_chunk::<8>()?;
                (Some(u64::from_be_bytes(*since)), body)
            }
            _ => return None,
        };
        let pre = PreHeader::decode(body).ok()?;
        let commitment = body
            .get(PRE_HEADER_LEN..PRE_HEADER_LEN + 32)?
            .try_into()
            .ok()?;
        if pre.expiry != expiry || compute_tx_id(&pre, &commitment) != *id {
            return None;
        }
        let rows = &body[PRE_HEADER_LEN + 32..];
        let width = 4 + usize::from(pre.symbol_len);
        if rows.is_empty()
            || (tag == 2 && rows.len() / width < usize::from(pre.decode_threshold))
            || !rows.len().is_multiple_of(width)
            || rows.len() / width > usize::from(pre.decode_threshold) + super::MAX_REPAIR_ROWS
        {
            return None;
        }
        let mut symbols = BTreeMap::new();
        let mut last = 0;
        for row in rows.chunks_exact(width) {
            let index = u32::from_be_bytes(row[..4].try_into().ok()?);
            if index <= last {
                return None;
            }
            symbols.insert(index, row[4..].to_vec());
            last = index;
        }
        Some(Self {
            ready_since,
            state: EntryState::Pending {
                pre,
                commitment,
                symbols,
            },
        })
    }
}

impl Accumulator {
    /// Extract the last ingested road's changes before ingesting its successor.
    /// The caller commits them with this road, never with the read-ahead cursor.
    pub fn take_changes(&mut self) -> Vec<Change> {
        let mut changes = Vec::with_capacity(self.pages.len() + self.dirty.len());
        for (expiry, page) in std::mem::take(&mut self.pages) {
            let value = self.expiry.get(&expiry).map(|ids| {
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
                value: self.entries.get(&id).map(Entry::encode),
            });
        }
        changes
    }

    /// An indexed row missing from the applied state is a fatal storage error.
    pub fn restore(
        min_fee_per_byte: u64,
        next: u64,
        mut read: impl FnMut(&[u8]) -> Result<Option<Vec<u8>>, String>,
    ) -> Result<Self, String> {
        let mut acc = Self::new(min_fee_per_byte);
        for expiry in next..=next.saturating_add(MAX_EXPIRY_WINDOW - 1) {
            let mut page = 0;
            while let Some(bytes) = read(&index_key(expiry, page))? {
                if bytes.is_empty() || bytes.len() > PAGE * 32 || !bytes.len().is_multiple_of(32) {
                    return Err("malformed Sedna expiry index".into());
                }
                let ids = acc.expiry.entry(expiry).or_default();
                for &id in bytes.as_chunks::<32>().0 {
                    let row = read(&entry_key(&id))?.ok_or("missing Sedna entry")?;
                    let entry = Entry::decode(&id, expiry, &row).ok_or("malformed Sedna entry")?;
                    if let Some(since) = entry.ready_since {
                        if since >= next || expiry - since > MAX_EXPIRY_WINDOW {
                            return Err("invalid deferred Sedna height".into());
                        }
                        acc.deferred.insert((since, id));
                    }
                    if acc.entries.insert(id, entry).is_some() {
                        return Err("duplicate Sedna expiry index entry".into());
                    }
                    ids.push(id);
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
    use crate::{build_bundles, LaneKey, SendParams, Variant};
    use ed25519_dalek::SigningKey;

    fn pair(nonce: u64, expiry: u64) -> ([u8; 32], [Vec<u8>; 2]) {
        let params = SendParams {
            variant: Variant::Mds,
            nonce,
            expiry,
            fee_per_byte: 1,
            gas_limit: 21_000,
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

    #[test]
    fn restart_includes_deferred_work_from_before_the_replay_window() {
        // At next=1002 the old replay started at road 2, missing A's first
        // symbol. A used up the budget just before expiring on road 1001.
        let end = 1 + MAX_EXPIRY_WINDOW;
        let (id_a, a) = pair(1, end);
        let (id_b, b) = pair(2, end + 2);
        assert!(id_a < id_b);
        let mut stored = BTreeMap::new();
        let mut live = Accumulator::with_decode_budget(0, 1);
        let mut replay = Accumulator::with_decode_budget(0, 1);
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
        let mut restored =
            Accumulator::restore(0, end + 1, |k| Ok(stored.get(k).cloned())).unwrap();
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
        let mut acc = Accumulator::with_decode_budget(0, 520);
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
        let mut acc = Accumulator::restore(0, 2, |k| Ok(saved.get(k).cloned())).unwrap();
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
            fee_per_byte: 1,
            gas_limit: 21_000,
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
        let mut acc = Accumulator::new(0);
        acc.ingest_road(1, &input[..2]);
        let mut stored: BTreeMap<_, _> = acc
            .take_changes()
            .into_iter()
            .map(|w| (w.key, w.value.unwrap()))
            .collect();
        let mut after_restart =
            Accumulator::restore(0, 2, |key| Ok(stored.get(key).cloned())).unwrap();
        assert_eq!(after_restart.pending_count(), 1);
        let finished = acc.ingest_road(2, &input[2..]);
        assert_eq!(finished.decoded.len(), 1);
        assert_eq!(after_restart.ingest_road(2, &input[2..]), finished);
        for row in after_restart.take_changes() {
            stored.insert(row.key, row.value.unwrap());
        }
        let mut closed = Accumulator::restore(0, 3, |key| Ok(stored.get(key).cloned())).unwrap();
        assert!(closed.ingest_road(3, &input).decoded.is_empty());
        assert_eq!(closed.ingest_road(expiry, &[]).expired, 1);
        for row in closed.take_changes() {
            assert!(row.value.is_none());
            stored.remove(&row.key);
        }
        assert!(stored.is_empty());
        stored.insert(index_key(expiry, 0), id.to_vec());
        assert!(Accumulator::restore(0, 3, |key| Ok(stored.get(key).cloned())).is_err());
    }
}
