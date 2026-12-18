//! Translates engine account changes into key-ordered FlatKV writes.
//! Reads the original view without mutating it or writing to disk.

use std::collections::BTreeMap;

use alloy_primitives::{keccak256, Address, B256, U256};
use rayon::prelude::*;
use seth_engine::AccountChange;
use seth_state_layout::{balance_key, code_hash_key, code_key, flat, nonce_key, storage_key};

use super::{Absent, View};
use crate::{BlockError, StateReadError, PARALLEL_WRITES};

pub(crate) fn diff_writes(
    original: View<'_>,
    absent: &Absent,
    changes: &BTreeMap<Address, AccountChange>,
) -> Result<Vec<flat::Write>, BlockError> {
    let per_account = |(address, change): (&Address, &AccountChange)| {
        let mut writes = Vec::new();
        account_writes(original, absent, address, change, &mut writes).map(|()| writes)
    };
    let mut writes = if changes.len() < PARALLEL_WRITES {
        changes
            .iter()
            .map(per_account)
            .collect::<Result<Vec<_>, _>>()?
    } else {
        changes
            .par_iter()
            .map(per_account)
            .collect::<Result<Vec<_>, _>>()?
    }
    .into_iter()
    .flatten()
    .collect::<Vec<_>>();
    if writes.len() < PARALLEL_WRITES {
        writes.sort_by(|left, right| left.key.cmp(&right.key));
    } else {
        writes.par_sort_by(|left, right| left.key.cmp(&right.key));
    }
    Ok(writes)
}

fn account_writes(
    original: View<'_>,
    absent: &Absent,
    address: &Address,
    change: &AccountChange,
    writes: &mut Vec<flat::Write>,
) -> Result<(), BlockError> {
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
    let old_code = original.code(&addr)?;
    let info = change.info.clone().unwrap_or_default();
    let new_code =
        if info.code_hash == revm::primitives::KECCAK_EMPTY || info.code_hash == B256::ZERO {
            Vec::new()
        } else if let Some(code) = &info.code {
            code.original_byte_slice().to_vec()
        } else if keccak256(&old_code) == info.code_hash {
            old_code.clone()
        } else {
            return Err(BlockError::Internal(format!(
                "code for hash {} not found",
                info.code_hash
            )));
        };
    let new_balance = info.balance;
    let new_nonce = info.nonce;
    let storage = &change.storage;
    if new_balance != old_balance {
        writes.push(flat::Write {
            key: balance_key(&addr).to_vec(),
            value: if new_balance.is_zero() {
                None
            } else {
                Some(new_balance.to_be_bytes::<32>().to_vec())
            },
        });
    }
    if new_nonce != old_nonce {
        writes.push(flat::Write {
            key: nonce_key(&addr).to_vec(),
            value: if new_nonce == 0 {
                None
            } else {
                Some(new_nonce.to_be_bytes().to_vec())
            },
        });
    }
    if new_code != old_code {
        writes.push(flat::Write {
            key: code_key(&addr).to_vec(),
            value: if new_code.is_empty() {
                None
            } else {
                Some(new_code.clone())
            },
        });
        writes.push(flat::Write {
            key: code_hash_key(&addr).to_vec(),
            value: if new_code.is_empty() {
                None
            } else {
                Some(keccak256(&new_code).to_vec())
            },
        });
    }
    let mut slots = storage
        .keys()
        .map(|key| key.to_be_bytes::<32>())
        .collect::<Vec<_>>();
    if change.storage_reset {
        slots.extend(original.storage_slots(&addr)?);
        slots.sort_unstable();
        slots.dedup();
    }
    let slot_write = |slot: &[u8; 32]| -> Result<Option<flat::Write>, StateReadError> {
        let old = original.storage(&addr, slot)?;
        let new = storage
            .get(&U256::from_be_slice(slot))
            .map(|value| value.to_be_bytes::<32>())
            .unwrap_or(if change.storage_reset { [0; 32] } else { old });
        Ok((old != new).then(|| flat::Write {
            key: storage_key(&addr, slot).to_vec(),
            value: (new != [0; 32]).then(|| new.to_vec()),
        }))
    };
    if slots.len() < PARALLEL_WRITES {
        for slot in &slots {
            writes.extend(slot_write(slot)?);
        }
    } else {
        let more = slots
            .par_iter()
            .filter_map(|slot| slot_write(slot).transpose())
            .collect::<Result<Vec<_>, _>>()?;
        writes.extend(more);
    }
    Ok(())
}
