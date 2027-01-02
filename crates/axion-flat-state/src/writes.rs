//! Emit logical EVM writes and, when requested, the corresponding FlatKV
//! rows from the same pre-state reads. Neither operation changes the view.

use std::borrow::Cow;
use std::collections::BTreeMap;

use alloy_primitives::{keccak256, Address, B256, U256};
use axion_engine::{AccountChange, StateReadError};
use axion_state_layout::{balance_key, code_hash_key, code_key, flat, nonce_key, storage_key};
use rayon::prelude::*;

use crate::compact::{Fields, StagedEvm};
use crate::{Absent, FlatStateError, Pending, SharedChange, View, PARALLEL_WRITES};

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
    code_rows: Vec<SharedChange>,
    accounts: Vec<SharedChange>,
    fields: Vec<Fields>,
}

#[derive(Default)]
struct Slots {
    writes: Vec<flat::Write>,
    rows: Vec<SharedChange>,
}

pub fn diff_writes(
    original: View<'_>,
    absent: &Absent,
    changes: &BTreeMap<Address, AccountChange>,
) -> Result<Vec<flat::Write>, FlatStateError> {
    Ok(diff::<false>(original, absent, changes, None)?.writes)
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
    let diff = diff::<false>(original, absent, changes, Some(height))?;
    Ok((diff.writes, original.stage_rows(diff.rows)))
}

/// Stage only physical rows and the field selection needed to read the
/// corresponding logical writes without allocating their keys and values.
pub fn diff_compact(
    original: View<'_>,
    absent: &Absent,
    changes: &BTreeMap<Address, AccountChange>,
    height: u64,
) -> Result<StagedEvm, FlatStateError> {
    let diff = diff::<true>(original, absent, changes, Some(height))?;
    Ok(StagedEvm {
        pending: original.stage_rows(diff.rows),
        slots: diff.slots,
        codes: diff.codes,
        fields: diff.fields,
    })
}

struct Diff {
    writes: Vec<flat::Write>,
    rows: Vec<SharedChange>,
    slots: usize,
    codes: usize,
    fields: Vec<Fields>,
}

fn diff<const COMPACT: bool>(
    original: View<'_>,
    absent: &Absent,
    changes: &BTreeMap<Address, AccountChange>,
    height: Option<u64>,
) -> Result<Diff, FlatStateError> {
    let mut batches = if changes.len() <= PARALLEL_WRITES {
        let mut batch = Batch::default();
        for (addr, change) in changes {
            batch.account::<COMPACT>(original, absent, addr, change, height)?;
        }
        vec![batch]
    } else {
        let accounts: Vec<_> = changes.iter().collect();
        let mut batches = Vec::new();
        batches.resize_with(accounts.len().div_ceil(PARALLEL_WRITES), Batch::default);
        accounts
            .par_chunks(PARALLEL_WRITES)
            .zip(batches.par_iter_mut())
            .try_for_each(|(chunk, batch)| {
                // Each account can emit at most one physical account row.
                // Reserve once per worker range, including the field masks.
                if height.is_some() {
                    batch.accounts.reserve_exact(chunk.len());
                }
                if COMPACT {
                    batch.fields.reserve_exact(chunk.len());
                }
                for &(addr, change) in chunk {
                    batch.account::<COMPACT>(original, absent, addr, change, height)?;
                }
                Ok::<_, FlatStateError>(())
            })?;
        batches
    };

    // The maps already order addresses and big-endian slots. Concatenating
    // in prefix order gives both canonical orders without sorting or grouping.
    let slots: usize = batches
        .iter()
        .flat_map(|b| &b.slots)
        .map(|part| {
            if COMPACT {
                part.rows.len()
            } else {
                part.writes.len()
            }
        })
        .sum();
    let codes: usize = batches.iter().map(|b| b.code_rows.len()).sum();
    let accounts: usize = batches.iter().map(|b| b.accounts.len()).sum();
    let mut rows = if height.is_some() {
        // Giga appends its chain ID immediately after these rows.
        Vec::with_capacity(slots + codes + accounts + 1)
    } else {
        Vec::new()
    };
    let mut fields = Vec::with_capacity(if COMPACT { accounts } else { 0 });
    let mut writes = if COMPACT {
        Vec::new()
    } else {
        let n: usize = batches
            .iter()
            .map(|b| b.code.len() + b.hashes.len() + b.nonces.len() + b.balances.len())
            .sum();
        Vec::with_capacity(slots + n)
    };
    for part in batches.iter_mut().flat_map(|b| &mut b.slots) {
        if !COMPACT {
            writes.append(&mut part.writes);
        }
        rows.append(&mut part.rows);
    }
    for b in &mut batches {
        if !COMPACT {
            writes.append(&mut b.code);
        }
        rows.append(&mut b.code_rows);
    }
    for b in &mut batches {
        if COMPACT {
            fields.append(&mut b.fields);
        } else {
            writes.append(&mut b.hashes);
        }
        rows.append(&mut b.accounts);
    }
    if !COMPACT {
        for b in &mut batches {
            writes.append(&mut b.nonces);
        }
        for b in &mut batches {
            writes.append(&mut b.balances);
        }
    }
    Ok(Diff {
        writes,
        rows,
        slots,
        codes,
        fields,
    })
}

impl Batch {
    fn account<const COMPACT: bool>(
        &mut self,
        original: View<'_>,
        absent: &Absent,
        address: &Address,
        change: &AccountChange,
        height: Option<u64>,
    ) -> Result<(), FlatStateError> {
        let addr = address.into_array();
        let key = flat::account_row_key(&addr);
        let stored = original.account_prior(&key)?;
        let parsed = stored.value().and_then(flat::AccountRow::parse);
        // A synthetic balance is visible to the engine, but must never leak
        // into the physical row when only a nonce or code change was emitted.
        let old_balance = match parsed {
            Some(row) => U256::from_be_bytes(row.balance),
            None => absent(*address).map_or(U256::ZERO, |info| info.balance),
        };
        let mut row = parsed.unwrap_or_default();
        let old_nonce = u64::from_be_bytes(row.nonce);
        let code_key_raw = flat::code_row_key(&addr);
        let code_row = original.account_prior(&code_key_raw)?;
        let old_code = code_row
            .value()
            .and_then(|row| row.get(9..))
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
            if !COMPACT {
                self.balances.push(flat::Write {
                    key: balance_key(&addr).to_vec(),
                    value: (!new_balance.is_zero()).then(|| row.balance.to_vec()),
                });
            }
        }
        if new_nonce != old_nonce {
            row.nonce = new_nonce.to_be_bytes();
            if !COMPACT {
                self.nonces.push(flat::Write {
                    key: nonce_key(&addr).to_vec(),
                    value: (new_nonce != 0).then(|| row.nonce.to_vec()),
                });
            }
        }
        if code_changed {
            row.code_hash = if new_code.is_empty() {
                [0; 32]
            } else {
                keccak256(new_code).0
            };
            if !COMPACT {
                self.code.push(flat::Write {
                    key: code_key(&addr).to_vec(),
                    value: (!new_code.is_empty()).then(|| new_code.to_vec()),
                });
                self.hashes.push(flat::Write {
                    key: code_hash_key(&addr).to_vec(),
                    value: (!new_code.is_empty()).then(|| row.code_hash.to_vec()),
                });
            }
            if let Some(height) = height {
                let encoded = flat::code_value(height, new_code).map(|v| (flat::Database::Code, v));
                self.code_rows
                    .push(code_row.change(&code_key_raw, encoded.map(crate::SharedRow::new)));
            }
        }
        if let Some(height) = height {
            if new_balance != old_balance || new_nonce != old_nonce || code_changed {
                if COMPACT {
                    self.fields.push(Fields {
                        balance: new_balance != old_balance,
                        nonce: new_nonce != old_nonce,
                        code_hash: code_changed,
                    });
                }
                self.accounts.push(stored.change(
                    &key,
                    row.encode_with(height, |v| {
                        crate::SharedRow::from_slice(flat::Database::Account, v)
                    }),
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
                part.push::<COMPACT>(original, &addr, slot, value, height)?;
            }
        } else {
            // A single contract can own almost all of the block's writes.
            let slots: Vec<_> = storage.iter().collect();
            let first = self.slots.len();
            self.slots.resize_with(
                first + slots.len().div_ceil(PARALLEL_WRITES),
                Slots::default,
            );
            slots
                .par_chunks(PARALLEL_WRITES)
                .zip(self.slots[first..].par_iter_mut())
                .try_for_each(|(chunk, part)| {
                    if !COMPACT {
                        part.writes.reserve_exact(chunk.len());
                    }
                    if height.is_some() {
                        part.rows.reserve_exact(chunk.len());
                    }
                    for &(slot, value) in chunk {
                        part.push::<COMPACT>(original, &addr, slot, value, height)?;
                    }
                    Ok::<_, StateReadError>(())
                })?;
        }
        Ok(())
    }
}

impl Slots {
    fn push<const COMPACT: bool>(
        &mut self,
        original: View<'_>,
        addr: &[u8; 20],
        slot: &U256,
        value: &U256,
        height: Option<u64>,
    ) -> Result<(), StateReadError> {
        let slot = slot.to_be_bytes::<32>();
        let key = flat::storage_row_key(addr, &slot);
        let old = original.prior(&key)?;
        let new = value.to_be_bytes::<32>();
        if crate::view::slot_value(old.value()) == new {
            return Ok(());
        }
        if !COMPACT {
            self.writes.push(flat::Write {
                key: storage_key(addr, &slot).to_vec(),
                value: (!value.is_zero()).then(|| new.to_vec()),
            });
        }
        if let Some(height) = height {
            self.rows.push(old.change(
                &key,
                flat::storage_value_with(height, &new, |v| {
                    crate::SharedRow::from_slice(flat::Database::Storage, v)
                }),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::FlatState;
    use revm::state::AccountInfo;

    #[test]
    fn chunked_account_writes_match_sorted_serial_writes() {
        let address = |i: usize| Address::from([i as u8; 20]);
        let state =
            FlatState::with_account(1, address(1).into_array(), U256::from(8), 1, vec![], [])
                .unwrap();
        let check = |state: &FlatState, changes: &BTreeMap<Address, AccountChange>| {
            let mut expected = Vec::new();
            for (address, change) in changes {
                let one = BTreeMap::from([(*address, change.clone())]);
                expected.extend(diff_writes(state.view(), &|_| None, &one).unwrap());
            }
            expected.sort_by(|a, b| a.key.cmp(&b.key));
            assert_eq!(
                diff_writes(state.view(), &|_| None, changes).unwrap(),
                expected
            );
        };
        let mut changes = BTreeMap::new();
        let counts = [
            PARALLEL_WRITES - 1,
            PARALLEL_WRITES,
            2 * PARALLEL_WRITES + 1,
        ];
        for i in 1..=counts[2] {
            let info = AccountInfo {
                balance: U256::from(i % 3),
                nonce: (i % 5) as u64,
                ..Default::default()
            };
            changes.insert(
                address(i),
                AccountChange {
                    info: (i != 1).then_some(info),
                    ..Default::default()
                },
            );
            if counts.contains(&i) {
                check(&state, &changes);
            }
        }

        // Include removal of existing code and storage, plus a new slot.
        let contract = address(PARALLEL_WRITES);
        let state = FlatState::with_account(
            1,
            contract.into_array(),
            U256::ZERO,
            0,
            vec![0x60, 0, 0],
            [([1; 32], [2; 32])],
        )
        .unwrap();
        let change = changes.get_mut(&contract).unwrap();
        change.storage_reset = true;
        change.storage.insert(U256::from(5), U256::from(7));
        check(&state, &changes);
    }
}
