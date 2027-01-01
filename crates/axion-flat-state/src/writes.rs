//! Translates engine account changes into key-ordered FlatKV writes.
//! Reads the original view without mutating it or writing to disk.

use std::collections::BTreeMap;

use alloy_primitives::{keccak256, Address, B256, U256};
use axion_engine::{AccountChange, StateReadError};
use axion_state_layout::{
    balance_key, code_hash_key, code_key, flat, nonce_key, storage_key, BALANCE_PREFIX,
    NONCE_PREFIX,
};
use rayon::prelude::*;

use crate::{Absent, FlatStateError, View, PARALLEL_WRITES};

pub fn diff_writes(
    original: View<'_>,
    absent: &Absent,
    changes: &BTreeMap<Address, AccountChange>,
) -> Result<Vec<flat::Write>, FlatStateError> {
    let mut writes = Vec::new();
    if changes.len() < PARALLEL_WRITES {
        for (address, change) in changes {
            account_writes(original, absent, address, change, &mut writes)?;
        }
    } else {
        // Keep the map's address order across workers and reuse one buffer
        // per chunk for all its accounts.
        let accounts: Vec<_> = changes.iter().collect();
        let width = (accounts.len() / rayon::current_num_threads()).clamp(1, PARALLEL_WRITES);
        let chunks: Vec<_> = accounts
            .par_chunks(width)
            .map(|chunk| {
                let mut out = Vec::with_capacity(2 * chunk.len());
                for &(address, change) in chunk {
                    account_writes(original, absent, address, change, &mut out)?;
                }
                Ok(out)
            })
            .collect::<Result<_, FlatStateError>>()?;

        // With only nonce and balance writes, each prefix is already in
        // key order. Contracts can also write code and storage, so keep
        // the general sort for those blocks.
        writes.reserve(chunks.iter().map(Vec::len).sum());
        if chunks
            .iter()
            .flatten()
            .all(|w| matches!(w.key[0], NONCE_PREFIX | BALANCE_PREFIX))
        {
            let mut balances = Vec::with_capacity(changes.len());
            for write in chunks.into_iter().flatten() {
                if write.key[0] == NONCE_PREFIX {
                    writes.push(write);
                } else {
                    balances.push(write);
                }
            }
            writes.extend(balances);
            return Ok(writes);
        }
        writes.extend(chunks.into_iter().flatten());
    }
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
) -> Result<(), FlatStateError> {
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
            return Err(FlatStateError::Internal(format!(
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
                account_writes(state.view(), &|_| None, address, change, &mut expected).unwrap();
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
