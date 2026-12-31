//! Emit logical EVM writes and, when requested, the corresponding FlatKV
//! rows from the same pre-state reads. Neither operation changes the view.

use std::borrow::Cow;
use std::collections::BTreeMap;

use alloy_primitives::{keccak256, Address, B256, U256};
use axion_engine::{AccountChange, StateReadError};
use axion_state_layout::{balance_key, code_hash_key, code_key, flat, nonce_key, storage_key};
use rayon::prelude::*;

use crate::{Absent, FlatStateError, Pending, RowChange, View, PARALLEL_WRITES};

/// Each worker owns consecutive addresses. Logical fields have separate
/// key prefixes, but nonce, balance and code hash share one physical row.
#[derive(Default)]
struct Batch {
    // Keep parallel runs separate until the final prefix merge. This avoids
    // copying a large contract's slots through a second per-account buffer.
    slots: Vec<Slots>,
    code: Vec<flat::Write>,
    hashes: Vec<flat::Write>,
    nonces: Vec<flat::Write>,
    balances: Vec<flat::Write>,
    code_rows: Vec<RowChange>,
    accounts: Vec<RowChange>,
}

#[derive(Default)]
struct Slots {
    writes: Vec<flat::Write>,
    rows: Vec<RowChange>,
}

pub fn diff_writes(
    original: View<'_>,
    absent: &Absent,
    changes: &BTreeMap<Address, AccountChange>,
) -> Result<Vec<flat::Write>, FlatStateError> {
    Ok(diff(original, absent, changes, None)?.0)
}

/// Like [`diff_writes`] followed by staging just those writes at `height`.
/// The engine supplies one final change per address and per slot. Arbitrary
/// store writes, including duplicate keys, still go through [`View::stage`].
pub fn diff_staged(
    original: View<'_>,
    absent: &Absent,
    changes: &BTreeMap<Address, AccountChange>,
    height: u64,
) -> Result<(Vec<flat::Write>, Pending), FlatStateError> {
    let (writes, rows) = diff(original, absent, changes, Some(height))?;
    Ok((writes, original.stage_rows(rows)))
}

fn diff(
    original: View<'_>,
    absent: &Absent,
    changes: &BTreeMap<Address, AccountChange>,
    height: Option<u64>,
) -> Result<(Vec<flat::Write>, Vec<RowChange>), FlatStateError> {
    let mut batches = if changes.len() <= PARALLEL_WRITES {
        let mut batch = Batch::default();
        for (addr, change) in changes {
            batch.account(original, absent, addr, change, height)?;
        }
        vec![batch]
    } else {
        let accounts: Vec<_> = changes.iter().collect();
        accounts
            .par_chunks(PARALLEL_WRITES)
            .map(|chunk| {
                let mut batch = Batch::default();
                for &(addr, change) in chunk {
                    batch.account(original, absent, addr, change, height)?;
                }
                Ok(batch)
            })
            .collect::<Result<Vec<_>, FlatStateError>>()?
    };

    // The maps already order addresses and big-endian slots. Concatenating
    // in prefix order gives both canonical orders without sorting or grouping.
    let slots: usize = batches
        .iter()
        .flat_map(|b| &b.slots)
        .map(|part| part.writes.len())
        .sum();
    let fields: usize = batches
        .iter()
        .map(|b| b.code.len() + b.hashes.len() + b.nonces.len() + b.balances.len())
        .sum();
    let mut writes = Vec::with_capacity(slots + fields);
    let mut rows = if height.is_some() {
        let accounts: usize = batches
            .iter()
            .map(|b| b.code_rows.len() + b.accounts.len())
            .sum();
        // Giga appends its chain ID immediately after these rows.
        Vec::with_capacity(slots + accounts + 1)
    } else {
        Vec::new()
    };
    for part in batches.iter_mut().flat_map(|b| &mut b.slots) {
        writes.append(&mut part.writes);
        rows.append(&mut part.rows);
    }
    for b in &mut batches {
        writes.append(&mut b.code);
        rows.append(&mut b.code_rows);
    }
    for b in &mut batches {
        writes.append(&mut b.hashes);
        rows.append(&mut b.accounts);
    }
    for b in &mut batches {
        writes.append(&mut b.nonces);
    }
    for mut b in batches {
        writes.append(&mut b.balances);
    }
    Ok((writes, rows))
}

impl Batch {
    fn account(
        &mut self,
        original: View<'_>,
        absent: &Absent,
        address: &Address,
        change: &AccountChange,
        height: Option<u64>,
    ) -> Result<(), FlatStateError> {
        let addr = address.into_array();
        let key = flat::account_row_key(&addr);
        let stored = original.row(&key)?;
        let parsed = stored
            .as_ref()
            .and_then(|row| flat::AccountRow::parse(&row.1));
        // A synthetic balance is visible to the engine, but must never leak
        // into the physical row when only a nonce or code change was emitted.
        let old_balance = match parsed {
            Some(row) => U256::from_be_bytes(row.balance),
            None => absent(*address).map_or(U256::ZERO, |info| info.balance),
        };
        let mut row = parsed.unwrap_or_default();
        let old_nonce = u64::from_be_bytes(row.nonce);
        let code_key_raw = flat::code_row_key(&addr);
        let code_row = original.row(&code_key_raw)?;
        let old_code = code_row
            .as_ref()
            .and_then(|row| row.1.get(9..))
            .unwrap_or_default();
        let info = change.info.as_ref();
        let new_balance = info.map_or(U256::ZERO, |i| i.balance);
        let new_nonce = info.map_or(0, |i| i.nonce);
        let new_code: &[u8] = match info {
            None => &[],
            Some(i)
                if i.code_hash == revm::primitives::KECCAK_EMPTY || i.code_hash == B256::ZERO =>
            {
                &[]
            }
            Some(i) => {
                if let Some(code) = &i.code {
                    code.original_byte_slice()
                } else if keccak256(old_code) == i.code_hash {
                    old_code
                } else {
                    return Err(FlatStateError::Internal(format!(
                        "code for hash {} not found",
                        i.code_hash
                    )));
                }
            }
        };
        let code_changed = new_code != old_code;
        if new_balance != old_balance {
            row.balance = new_balance.to_be_bytes();
            self.balances.push(flat::Write {
                key: balance_key(&addr).to_vec(),
                value: (!new_balance.is_zero()).then(|| row.balance.to_vec()),
            });
        }
        if new_nonce != old_nonce {
            row.nonce = new_nonce.to_be_bytes();
            self.nonces.push(flat::Write {
                key: nonce_key(&addr).to_vec(),
                value: (new_nonce != 0).then(|| row.nonce.to_vec()),
            });
        }
        if code_changed {
            row.code_hash = if new_code.is_empty() {
                [0; 32]
            } else {
                keccak256(new_code).0
            };
            self.code.push(flat::Write {
                key: code_key(&addr).to_vec(),
                value: (!new_code.is_empty()).then(|| new_code.to_vec()),
            });
            self.hashes.push(flat::Write {
                key: code_hash_key(&addr).to_vec(),
                value: (!new_code.is_empty()).then(|| row.code_hash.to_vec()),
            });
            if let Some(height) = height {
                let encoded = flat::code_value(height, new_code).map(|v| (flat::Database::Code, v));
                self.code_rows.push((
                    code_key_raw.to_vec(),
                    code_row.map(Cow::into_owned),
                    encoded,
                ));
            }
        }
        if let Some(height) = height {
            if new_balance != old_balance || new_nonce != old_nonce || code_changed {
                self.accounts.push((
                    key.to_vec(),
                    stored.map(Cow::into_owned),
                    row.encode(height).map(|v| (flat::Database::Account, v)),
                ));
            }
        }

        // Only a reset needs the union with old slots. Explicit writes win over
        // implicit deletions, including when a reset restores the original value.
        let mut storage = Cow::Borrowed(&change.storage);
        if change.storage_reset {
            for slot in original.storage_slots(&addr)? {
                storage
                    .to_mut()
                    .entry(U256::from_be_bytes(slot))
                    .or_default();
            }
        }
        if storage.is_empty() {
            return Ok(());
        }
        if storage.len() <= PARALLEL_WRITES {
            if self.slots.is_empty() {
                self.slots.push(Slots::default());
            }
            let part = self.slots.last_mut().unwrap();
            for (slot, value) in storage.iter() {
                part.push(original, &addr, slot, value, height)?;
            }
        } else {
            // A single contract can own almost all of the block's writes.
            let slots: Vec<_> = storage.iter().collect();
            let parts = slots
                .par_chunks(PARALLEL_WRITES)
                .map(|chunk| {
                    let mut part = Slots {
                        writes: Vec::with_capacity(chunk.len()),
                        rows: Vec::with_capacity(if height.is_some() { chunk.len() } else { 0 }),
                    };
                    for &(slot, value) in chunk {
                        part.push(original, &addr, slot, value, height)?;
                    }
                    Ok(part)
                })
                .collect::<Result<Vec<_>, StateReadError>>()?;
            self.slots.extend(parts);
        }
        Ok(())
    }
}

impl Slots {
    fn push(
        &mut self,
        original: View<'_>,
        addr: &[u8; 20],
        slot: &U256,
        value: &U256,
        height: Option<u64>,
    ) -> Result<(), StateReadError> {
        let slot = slot.to_be_bytes::<32>();
        let key = flat::storage_row_key(addr, &slot);
        let old = original.row(&key)?;
        let new = value.to_be_bytes::<32>();
        if crate::view::slot_value(old.as_deref()) == new {
            return Ok(());
        }
        self.writes.push(flat::Write {
            key: storage_key(addr, &slot).to_vec(),
            value: (!value.is_zero()).then(|| new.to_vec()),
        });
        if let Some(height) = height {
            self.rows.push((
                key.to_vec(),
                old.map(Cow::into_owned),
                flat::storage_value(height, &new).map(|v| (flat::Database::Storage, v)),
            ));
        }
        Ok(())
    }
}
