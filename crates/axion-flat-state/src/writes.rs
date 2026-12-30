//! Translates engine account changes into key-ordered FlatKV writes.
//! Reads the original view without mutating it or writing to disk.

use std::borrow::Cow;
use std::collections::BTreeMap;

use alloy_primitives::{keccak256, Address, B256, U256};
use axion_engine::{AccountChange, StateReadError};
use axion_state_layout::{balance_key, code_hash_key, code_key, flat, nonce_key, storage_key};
use rayon::prelude::*;

use crate::{Absent, FlatStateError, View, PARALLEL_WRITES};

#[derive(Default)]
struct AccountWrites {
    storage: Vec<flat::Write>,
    code: Option<flat::Write>,
    code_hash: Option<flat::Write>,
    nonce: Option<flat::Write>,
    balance: Option<flat::Write>,
}

pub fn diff_writes(
    original: View<'_>,
    absent: &Absent,
    changes: &BTreeMap<Address, AccountChange>,
) -> Result<Vec<flat::Write>, FlatStateError> {
    let per_account = |(address, change): (&Address, &AccountChange)| {
        account_writes(original, absent, address, change)
    };
    let mut accounts = if changes.len() < PARALLEL_WRITES {
        changes
            .iter()
            .map(per_account)
            .collect::<Result<Vec<_>, _>>()?
    } else {
        changes
            .par_iter()
            .map(per_account)
            .collect::<Result<Vec<_>, _>>()?
    };

    // Both BTreeMap traversals preserve address and big-endian slot order,
    // including Rayon collection. Emit each logical prefix in order once.
    let len = accounts
        .iter()
        .map(|a| {
            a.storage.len()
                + a.code.is_some() as usize
                + a.code_hash.is_some() as usize
                + a.nonce.is_some() as usize
                + a.balance.is_some() as usize
        })
        .sum();
    let mut writes = Vec::with_capacity(len);
    for account in &mut accounts {
        writes.append(&mut account.storage);
    }
    writes.extend(accounts.iter_mut().filter_map(|a| a.code.take()));
    writes.extend(accounts.iter_mut().filter_map(|a| a.code_hash.take()));
    writes.extend(accounts.iter_mut().filter_map(|a| a.nonce.take()));
    writes.extend(accounts.into_iter().filter_map(|a| a.balance));
    Ok(writes)
}

fn account_writes(
    original: View<'_>,
    absent: &Absent,
    address: &Address,
    change: &AccountChange,
) -> Result<AccountWrites, FlatStateError> {
    let addr = address.into_array();
    // Like FlatKV, only changed fields are merged into the stored row, so an
    // absent account's balance is stored only once it changes.
    let (old_balance, old_nonce) = match original.account_row(&addr)? {
        Some(row) => (
            U256::from_be_bytes(row.balance),
            u64::from_be_bytes(row.nonce),
        ),
        None => (absent(*address).map_or(U256::ZERO, |info| info.balance), 0),
    };
    let code_row = original.row(&flat::code_row_key(&addr))?;
    let old_code = code_row
        .as_ref()
        .and_then(|row| row.1.get(9..))
        .unwrap_or_default();
    let info = change.info.as_ref();
    let new_balance = info.map_or(U256::ZERO, |i| i.balance);
    let new_nonce = info.map_or(0, |i| i.nonce);
    let new_code: &[u8] = match info {
        None => &[],
        Some(i) if i.code_hash == revm::primitives::KECCAK_EMPTY || i.code_hash == B256::ZERO => {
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
    let mut writes = AccountWrites::default();
    if new_balance != old_balance {
        writes.balance = Some(flat::Write {
            key: balance_key(&addr).to_vec(),
            value: (!new_balance.is_zero()).then(|| new_balance.to_be_bytes::<32>().to_vec()),
        });
    }
    if new_nonce != old_nonce {
        writes.nonce = Some(flat::Write {
            key: nonce_key(&addr).to_vec(),
            value: (new_nonce != 0).then(|| new_nonce.to_be_bytes().to_vec()),
        });
    }
    if new_code != old_code {
        writes.code = Some(flat::Write {
            key: code_key(&addr).to_vec(),
            value: (!new_code.is_empty()).then(|| new_code.to_vec()),
        });
        writes.code_hash = Some(flat::Write {
            key: code_hash_key(&addr).to_vec(),
            value: (!new_code.is_empty()).then(|| keccak256(new_code).to_vec()),
        });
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
    let slot_write =
        |(slot, value): (&U256, &U256)| -> Result<Option<flat::Write>, StateReadError> {
            let slot = slot.to_be_bytes::<32>();
            let old = original.storage(&addr, &slot)?;
            let new = value.to_be_bytes::<32>();
            Ok((old != new).then(|| flat::Write {
                key: storage_key(&addr, &slot).to_vec(),
                value: (!value.is_zero()).then(|| new.to_vec()),
            }))
        };
    if storage.len() < PARALLEL_WRITES {
        for entry in storage.iter() {
            writes.storage.extend(slot_write(entry)?);
        }
    } else {
        writes.storage = storage
            .par_iter()
            .filter_map(|entry| slot_write(entry).transpose())
            .collect::<Result<Vec<_>, _>>()?;
    }
    Ok(writes)
}
