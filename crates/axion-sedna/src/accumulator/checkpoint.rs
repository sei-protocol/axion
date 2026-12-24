//! Logical rows for a committed accumulator. Entries live until their inclusive
//! expiry, even after decoding. A paged index bounds recovery to one expiry
//! window and the live entries, independent of retained EVM history.

use super::{Accumulator, Entry, EntryState};
use crate::bundle::{compute_tx_id, PreHeader, MAX_EXPIRY_WINDOW, PRE_HEADER_LEN};
use std::collections::BTreeMap;

pub(super) const PAGE: usize = 1024;

/// A logical Sedna row, or a deletion when the value is absent.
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
    fn encode(&self, deferred: bool) -> Vec<u8> {
        let EntryState::Pending {
            pre,
            commitment,
            symbols,
        } = &self.state
        else {
            return vec![0];
        };
        // 0 is closed, 1 is waiting for symbols, 2 is ready but deferred.
        let mut out = vec![if deferred { 2 } else { 1 }];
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
                state: EntryState::Closed,
            });
        }
        let (&tag, body) = bytes.split_first()?;
        if !matches!(tag, 1 | 2) {
            return None;
        }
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
                value: self
                    .entries
                    .get(&id)
                    .map(|entry| entry.encode(self.deferred.contains(&id))),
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
                    if row.first() == Some(&2) {
                        acc.deferred.insert(id);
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
    use crate::{build_bundles, SendParams, Variant};
    use ed25519_dalek::SigningKey;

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
            lanes: &[1, 2, 3],
            sigma: [7; 32],
        };
        let (id, bundles) =
            build_bundles(&SigningKey::from_bytes(&[1; 32]), &params, &[42; 128]).unwrap();
        let raw: Vec<_> = bundles.iter().map(|b| b.encode()).collect();
        let input: Vec<_> = raw
            .iter()
            .enumerate()
            .map(|(i, b)| (i as u32 + 1, b.as_slice()))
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
