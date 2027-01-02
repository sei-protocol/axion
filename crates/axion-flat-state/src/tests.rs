use std::sync::Arc;

use alloy_primitives::{keccak256, Address, U256};
use axion_engine::{AccountChange, PreState};
use axion_state_layout::{balance_key, code_hash_key, code_key, flat, nonce_key, storage_key};
use revm::state::AccountInfo;

use crate::{
    diff_writes, FlatState, Layer, MissingCode, Rows, SharedKey, SharedRow, PARALLEL_WRITES,
};

#[test]
fn account_point_reads_and_layer_scans_match_the_ordered_rows() {
    // Include keys on both sides of the physical account range, including
    // short and extended keys which have the same prefix as an account.
    let mut state = FlatState::new();
    let mut writes = Vec::new();
    let address = |i: u8| {
        let mut addr = [0; 20];
        addr[19] = i;
        addr
    };
    for i in 0..=255 {
        let address = address(i);
        writes.push(flat::Write {
            key: nonce_key(&address).to_vec(),
            value: Some((u64::from(i) + 1).to_be_bytes().to_vec()),
        });
        writes.push(flat::Write {
            key: storage_key(&address, &[i; 32]).to_vec(),
            value: Some(vec![i; 32]),
        });
    }
    state.apply(1, &writes).unwrap();
    let mut rows = state.entries();
    let key = flat::account_row_key(&address(32));
    let extended = [key.as_slice(), &[40]].concat();
    // With 64 shards this longer key shares a shard with accounts 0 and
    // 64, so it must also interleave with them when saving.
    for extra in [key[..24].to_vec(), extended.clone(), b"misc/key".to_vec()] {
        rows.insert(extra, (flat::Database::Misc, vec![1]));
    }
    let mut state = FlatState::from_entries(rows.clone());
    assert_eq!(state.entries(), rows);
    assert_eq!(state.held(), (rows.len(), 0));
    assert!(!state.is_empty());
    let layer = state.freeze();
    assert!(state.is_empty());
    for (key, value) in &rows {
        assert_eq!(layer.get(key).unwrap().as_ref(), Some(value));
    }
    for n in 0..=key.len() {
        let prefix = &key[..n];
        assert_eq!(
            layer.prefixed(prefix).unwrap(),
            rows.prefixed(prefix).unwrap()
        );
    }
    for prefix in [b"evm/\x03".as_slice(), b"evm/\x07", &extended] {
        assert_eq!(
            layer.prefixed(prefix).unwrap(),
            rows.prefixed(prefix).unwrap()
        );
    }
    let mut expected: Vec<_> = rows
        .iter()
        .map(|(key, row)| (key.as_slice(), Some(row)))
        .collect();
    expected.sort_by_key(|(key, _)| crate::shard(key));
    assert_eq!(layer.changes().collect::<Vec<_>>(), expected);
    assert_eq!(state.nonce(&address(32)).unwrap(), 33);
}

#[test]
fn applying_rows_one_at_a_time_matches_a_batch() {
    // Rewrite and delete base rows, insert new ones, then reverse the
    // changes. Compare cached, freshly computed and direct shard routing.
    let writes = |offset: usize| {
        (0..1025_usize)
            .map(|i| flat::Write {
                key: i.to_be_bytes().to_vec(),
                value: (!(i + offset).is_multiple_of(3)).then(|| vec![offset as u8; 8]),
            })
            .collect::<Vec<_>>()
    };
    for based in [false, true] {
        let mut batch = FlatState::new();
        batch.apply_store("misc", 1, &writes(0)).unwrap();
        if based {
            batch.rebase(Arc::new(batch.entries()));
        }
        let mut single = batch.clone();
        let mut unsealed = batch.clone();
        for (height, offset) in [(2, 1), (3, 2), (4, 0)] {
            let writes = writes(offset);
            let pending = batch.view().stage(height, &[("misc", &writes)]).unwrap();
            pending.delta();
            batch.apply_pending(pending).unwrap();
            unsealed.apply_store("misc", height, &writes).unwrap();
            for write in &writes {
                single
                    .apply_store("misc", height, std::slice::from_ref(write))
                    .unwrap();
            }
            single.apply_store("misc", height, &[]).unwrap();
            for other in [&batch, &unsealed] {
                assert_eq!(single.rows, other.rows);
                assert_eq!(single.checksum(), other.checksum());
            }
        }
    }
}

#[test]
fn a_frozen_state_reads_through_its_layer_until_saved() {
    let key = |addr: u8| flat::physical_key("evm", &balance_key(&[addr; 20])).1;
    let write = |addr: u8, value: Option<u8>| flat::Write {
        key: balance_key(&[addr; 20]).to_vec(),
        value: value.map(|v| vec![v; 32]),
    };
    let mut state = FlatState::new();
    state
        .apply(1, &[write(1, Some(1)), write(2, Some(2))])
        .unwrap();
    let mut disk = state.entries();
    let mut state = FlatState::over(Arc::new(disk.clone()), state.lattice().clone()).unwrap();
    state
        .apply(2, &[write(1, None), write(3, Some(3))])
        .unwrap();
    assert_eq!(state.held(), (1, 1));
    let mut want = state.clone();

    let layer = state.freeze();
    assert!(state.entries().is_empty());
    assert_eq!(state.held(), (0, 0));
    state
        .apply(3, &[write(2, Some(4)), write(3, None)])
        .unwrap();
    assert_eq!(state.held(), (1, 1));
    want.apply(3, &[write(2, Some(4)), write(3, None)]).unwrap();
    let check = |state: &FlatState| {
        assert_eq!(state.checksum(), want.checksum());
        for addr in 1..=3 {
            assert_eq!(
                state.row(&key(addr)).unwrap(),
                want.row(&key(addr)).unwrap(),
                "row {addr}"
            );
        }
    };
    check(&state);
    assert_eq!(layer.prefixed(b"evm/").unwrap().len(), 2);

    for (key, row) in layer.changes() {
        match row {
            Some(row) => disk.insert(key.to_vec(), row.clone()),
            None => disk.remove(key),
        };
    }
    let stale = Arc::new(Layer {
        rows: Default::default(),
        base: None,
    });
    state.unfreeze(&stale, Arc::new(flat::Entries::new()));
    check(&state);
    state.unfreeze(&layer, Arc::new(disk));
    check(&state);
}

#[test]
fn a_successor_shares_prior_rows_without_pinning_the_saved_layer() {
    let address = Address::repeat_byte(7);
    let addr = address.into_array();
    let word = |n: u8| U256::from(n).to_be_bytes::<32>();
    let write = |slot, value| flat::Write {
        key: storage_key(&addr, &word(slot)).to_vec(),
        value: (value != 0).then(|| word(value).to_vec()),
    };
    let mut state = FlatState::new();
    state
        .apply(1, &[write(1, 1), write(2, 2), write(3, 3)])
        .unwrap();
    let first = [write(1, 4), write(2, 0)];
    let parent = state.view().stage(2, &[("evm", &first)]).unwrap();
    let change = AccountChange {
        storage: [
            (U256::from(1), U256::ZERO),
            (U256::from(2), U256::from(5)),
            (U256::from(3), U256::from(6)),
        ]
        .into(),
        ..Default::default()
    };
    let after = state.after(&parent).unwrap();
    let child = crate::diff_compact(after, &|_| None, &[(address, change)].into(), 3)
        .unwrap()
        .into_pending();
    let rows = child.shared_changes();
    assert_eq!(rows[0].0.as_ptr(), parent.shared_changes()[0].0.as_ptr());
    assert_eq!(rows[1].0.as_ptr(), parent.shared_changes()[1].0.as_ptr());
    let overwritten = rows[0].1.as_ref().unwrap();
    assert!(SharedRow::ptr_eq(
        overwritten,
        parent.shared_changes()[0].2.as_ref().unwrap()
    ));
    assert!(
        rows[1].1.is_none(),
        "the parent deletion masks the original"
    );
    let untouched = state.row(&rows[2].0).unwrap().unwrap();
    assert_eq!(rows[2].1.as_ref().unwrap().1.as_ptr(), untouched.1.as_ptr());

    // The parent stages before a rebase and applies to the same rows on disk.
    let mut reference = FlatState::from_entries(state.entries());
    state.rebase(Arc::new(reference.entries()));
    state.apply_pending(parent).unwrap();
    reference.apply(2, &first).unwrap();
    let layer = state.freeze();
    let weak = Arc::downgrade(&layer);
    let second = [write(1, 0), write(2, 5), write(3, 6)];
    let frozen = state.view().stage(3, &[("evm", &second)]).unwrap();
    assert!(SharedRow::ptr_eq(
        overwritten,
        frozen.shared_changes()[0].1.as_ref().unwrap()
    ));
    // The frozen overwrite and tombstone both lend their original keys.
    // The third row is backed by the rebased entries, which own no handles.
    for i in [0, 1] {
        assert_eq!(rows[i].0.as_ptr(), frozen.shared_changes()[i].0.as_ptr());
    }
    assert_eq!(rows, frozen.shared_changes());

    state.unfreeze(&layer, Arc::new(reference.entries()));
    drop(layer);
    assert!(weak.upgrade().is_none());
    // Hash only after the save has released the layer.
    assert_eq!(child.delta(), frozen.delta());
    state.apply_pending(child).unwrap();
    reference.apply(3, &second).unwrap();
    assert_eq!(state.held(), (2, 1));
    assert_eq!(state.checksum(), reference.checksum());
    for (key, _, _) in frozen.shared_changes() {
        assert_eq!(state.row(key).unwrap(), reference.row(key).unwrap());
    }
}

#[test]
fn a_missing_contract_code_row_is_a_state_error() {
    use std::error::Error;

    let addr = [0x23; 20];
    let hash = keccak256([0x60, 0, 0]);
    let mut state = FlatState::new();
    state
        .apply(
            0,
            &[flat::Write {
                key: code_hash_key(&addr).to_vec(),
                value: Some(hash.to_vec()),
            }],
        )
        .unwrap();

    for error in [
        state.account(addr.into()).unwrap_err(),
        state.account_without_code(addr.into()).unwrap_err(),
        state.code_by_hash(hash).unwrap_err(),
    ] {
        assert!(error.source().unwrap().is::<MissingCode>());
    }
}

#[test]
fn reads_of_a_contract_share_its_analyzed_code() {
    let addr = [0x22; 20];
    let code = vec![0x60, 0x03, 0x56, 0x5b, 0x00];
    let mut state = FlatState::new();
    state
        .apply(
            0,
            &[
                flat::Write {
                    key: code_key(&addr).to_vec(),
                    value: Some(code.clone()),
                },
                flat::Write {
                    key: code_hash_key(&addr).to_vec(),
                    value: Some(keccak256(&code).to_vec()),
                },
            ],
        )
        .expect("contract state");
    let read = || {
        PreState::account(&state, Address::from(addr))
            .unwrap()
            .and_then(|info| info.code)
            .expect("contract code")
    };
    let (first, second) = (read(), read());
    assert_eq!(first.original_byte_slice(), code.as_slice());
    assert_eq!(first.bytecode_ptr(), second.bytecode_ptr());
}

#[test]
fn an_account_read_without_code_points_at_its_code() {
    let (contract, eoa) = ([0x24; 20], [0x25; 20]);
    let code = vec![0x60, 0x00, 0x00];
    let mut state = FlatState::new();
    state
        .apply(
            0,
            &[
                flat::Write {
                    key: code_key(&contract).to_vec(),
                    value: Some(code.clone()),
                },
                flat::Write {
                    key: code_hash_key(&contract).to_vec(),
                    value: Some(keccak256(&code).to_vec()),
                },
                flat::Write {
                    key: balance_key(&eoa).to_vec(),
                    value: Some(vec![1; 32]),
                },
            ],
        )
        .expect("state");
    let full = PreState::account(&state, Address::from(contract))
        .unwrap()
        .expect("contract");
    let bare = state
        .account_without_code(Address::from(contract))
        .unwrap()
        .expect("contract");
    assert_eq!(bare.code, None);
    assert_eq!(full.code, Some(state.code_by_hash(bare.code_hash).unwrap()));
    assert_eq!(AccountInfo { code: None, ..full }, bare);
    assert_eq!(
        state.account_without_code(Address::from(eoa)).unwrap(),
        PreState::account(&state, Address::from(eoa)).unwrap()
    );
}

fn check_diff_staged(
    view: crate::View<'_>,
    absent: &crate::Absent,
    changes: &std::collections::BTreeMap<Address, AccountChange>,
    height: u64,
) -> (Vec<flat::Write>, crate::Pending) {
    let expected = diff_writes(view, absent, changes).unwrap();
    // Force generic stable grouping, even for an ordered storage prefix.
    let reference = view
        .stage(height, &[("evm", &expected), ("misc", &[])])
        .unwrap();
    let (writes, staged) = crate::diff_staged(view, absent, changes, height).unwrap();
    assert_eq!(writes, expected);
    assert_eq!(staged.changes(), reference.changes());
    assert_eq!(staged.delta(), reference.delta());
    let compact = crate::diff_compact(view, absent, changes, height).unwrap();
    assert_eq!(compact.writes().to_vec(), expected);
    assert_eq!(compact.pending().changes(), reference.changes());
    assert_eq!(compact.pending().delta(), reference.delta());
    (writes, staged)
}

#[test]
fn sender_rows_reuse_successful_reads_from_ordering_through_staging() {
    use crate::Row;
    use axion_engine::StateReadError;
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

    const SENDER: [u8; 20] = [7; 20];
    #[derive(Default)]
    struct Counting {
        rows: flat::Entries,
        accounts: AtomicUsize,
        codes: AtomicUsize,
    }
    impl Rows for Counting {
        fn get(&self, key: &[u8]) -> Result<Option<Row>, StateReadError> {
            if key == flat::account_row_key(&SENDER) {
                self.accounts.fetch_add(1, Relaxed);
            } else {
                assert_eq!(key, flat::code_row_key(&SENDER));
                if self.codes.fetch_add(1, Relaxed) == 0 {
                    return Err(StateReadError::new("temporary code read failure"));
                }
            }
            Ok(self.rows.get(key).cloned())
        }

        fn prefixed(&self, _: &[u8]) -> Result<Vec<(Vec<u8>, Row)>, StateReadError> {
            unreachable!()
        }
    }

    let mut state = FlatState::new();
    let nonce = flat::Write {
        key: nonce_key(&SENDER).to_vec(),
        value: Some(7u64.to_be_bytes().to_vec()),
    };
    state.apply(1, &[nonce]).unwrap();
    let backing = Arc::new(Counting {
        rows: state.entries(),
        ..Default::default()
    });
    state.rebase(backing.clone());
    let senders = state.view().account_rows(2);
    let view = senders.view();
    assert_eq!(backing.accounts.load(Relaxed), 0);
    assert_eq!(view.nonce(&SENDER).unwrap(), 7);
    assert_eq!(backing.codes.load(Relaxed), 0);
    let address = Address::from(SENDER);
    assert!(view.account_without_code(address).is_err());
    let mut info = view.account_without_code(address).unwrap().unwrap();
    assert_eq!(info.nonce, 7);
    info.nonce += 1;
    let change = AccountChange {
        info: Some(info),
        ..Default::default()
    };
    let changes = [(address, change)].into();
    let expected = diff_writes(view, &|_| None, &changes).unwrap();
    let (writes, staged) = crate::diff_staged(view, &|_| None, &changes, 2).unwrap();
    let compact = crate::diff_compact(view, &|_| None, &changes, 2).unwrap();
    assert_eq!(expected, writes);
    assert_eq!(compact.pending().changes(), staged.changes());
    assert_eq!(backing.accounts.load(Relaxed), 1);
    assert_eq!(backing.codes.load(Relaxed), 2);
    assert_eq!(state.after(&staged).unwrap().nonce(&SENDER).unwrap(), 8);
}

#[test]
fn sender_rows_respect_pending_deletions_and_preserve_their_keys() {
    let addr = [9; 20];
    let nonce = |n: u64| flat::Write {
        key: nonce_key(&addr).to_vec(),
        value: (n != 0).then(|| n.to_be_bytes().to_vec()),
    };
    let mut state = FlatState::new();
    state.apply(1, &[nonce(7)]).unwrap();
    let parent = state.view().stage(2, &[("evm", &[nonce(0)])]).unwrap();
    let senders = state.after(&parent).unwrap().account_rows(1);
    let view = senders.view();
    assert_eq!(view.nonce(&addr).unwrap(), 0);
    assert!(view.account(addr.into()).unwrap().is_none());
    let change = AccountChange {
        info: Some(AccountInfo {
            nonce: 1,
            ..Default::default()
        }),
        ..Default::default()
    };
    let changes = [(Address::from(addr), change)].into();
    let child = crate::diff_compact(view, &|_| None, &changes, 3).unwrap();
    let (key, old, _) = &child.pending().shared_changes()[0];
    assert!(old.is_none());
    assert_eq!(key.as_ptr(), parent.shared_changes()[0].0.as_ptr());
    assert_eq!(state.view().nonce(&addr).unwrap(), 7);
}

#[test]
fn compact_writes_distinguish_implicit_balance_deletes_from_unchanged_balances() {
    let state = FlatState::new();
    let absent = |_| Some(AccountInfo::from_balance(U256::from(9)));
    let with_nonce = |balance: u64| AccountChange {
        info: Some(AccountInfo {
            nonce: 7,
            ..AccountInfo::from_balance(U256::from(balance))
        }),
        ..Default::default()
    };
    let changes = [
        (Address::from([1; 20]), AccountChange::default()),
        (Address::from([2; 20]), with_nonce(9)),
        (Address::from([3; 20]), with_nonce(0)),
    ]
    .into();
    let (writes, pending) = check_diff_staged(state.view(), &absent, &changes, 1);
    let nonce = |seed| flat::Write {
        key: nonce_key(&[seed; 20]).to_vec(),
        value: Some(7u64.to_be_bytes().to_vec()),
    };
    let delete = |seed| flat::Write {
        key: balance_key(&[seed; 20]).to_vec(),
        value: None,
    };
    assert_eq!(writes, [nonce(2), nonce(3), delete(1), delete(3)]);
    // The first delete has neither an old nor a new physical row. The
    // other two rows have identical payloads but different logical writes.
    let rows = pending.changes();
    assert_eq!(rows.len(), 3);
    assert!(rows[0].1.is_none() && rows[0].2.is_none());
    assert_eq!(rows[1].2, rows[2].2);
}

#[test]
fn compact_writes_survive_metadata_before_and_after_the_evm_rows() {
    let state = FlatState::new();
    let view = state.view();
    let mut info = AccountInfo::from_bytecode(revm::state::Bytecode::new_raw(
        vec![0x60, 0x00, 0x00].into(),
    ));
    info.balance = U256::from(5);
    info.nonce = 3;
    let change = AccountChange {
        info: Some(info),
        storage: [(U256::from(1), U256::from(2))].into(),
        ..Default::default()
    };
    let changes = [(Address::from([7; 20]), change)].into();
    let expected = diff_writes(view, &|_| None, &changes).unwrap();
    let misc = [flat::Write {
        key: b"metadata".to_vec(),
        value: Some(vec![1; 8]),
    }];
    let mut compact = crate::diff_compact(view, &|_| None, &changes, 1).unwrap();
    for store in ["evmonly", "autobahn"] {
        compact = compact.stage_onto(view, 1, &[(store, &misc)]).unwrap();
        assert_eq!(compact.writes().to_vec(), expected);
    }
    let reference = view
        .stage(
            1,
            &[("autobahn", &misc), ("evm", &expected), ("evmonly", &misc)],
        )
        .unwrap();
    assert_eq!(compact.pending().changes(), reference.changes());
    assert_eq!(compact.pending().delta(), reference.delta());
    let other = FlatState::new();
    assert!(compact.stage_onto(other.view(), 1, &[]).is_err());
    for store in ["evm", "evm/extra"] {
        let compact = crate::diff_compact(view, &|_| None, &changes, 1).unwrap();
        assert!(compact.stage_onto(view, 1, &[(store, &misc)]).is_err());
    }
}

#[test]
fn staged_storage_distinguishes_a_reset_from_an_untouched_slot() {
    let address = Address::repeat_byte(11);
    let slot = U256::from(2);
    let addr = address.into_array();
    let key = slot.to_be_bytes();
    let mut state = FlatState::new();
    state
        .apply(
            1,
            &[flat::Write {
                key: storage_key(&addr, &key).to_vec(),
                value: Some(vec![1; 32]),
            }],
        )
        .unwrap();
    let change = AccountChange {
        storage_reset: true,
        storage: [(U256::from(3), U256::from(4))].into(),
        ..Default::default()
    };
    let changes = [(address, change)].into();
    let staged = crate::diff_compact(state.view(), &|_| None, &changes, 2).unwrap();
    let pending = staged.pending();
    for pass in 0..2 {
        if pass == 1 {
            // Repeat with the follow-on view's index installed.
            state.after(pending).unwrap();
        }
        assert_eq!(pending.storage_change(&addr, &key), Some([0; 32]));
        assert_eq!(pending.storage_change(&addr, &[0; 32]), None);
        assert_eq!(
            pending.storage_change(&addr, &U256::from(3).to_be_bytes()),
            Some(U256::from(4).to_be_bytes())
        );
    }
}

#[test]
fn diff_emits_exact_logical_key_order_across_parallel_thresholds() {
    let code = vec![0x60, 0x00, 0x00];
    let source = Address::from([0xff; 20]);
    let state = FlatState::with_account(1, source.into_array(), U256::from(5), 7, code.clone(), [])
        .unwrap();
    let info = PreState::account(&state, source).unwrap().unwrap();
    for count in [2, PARALLEL_WRITES + 1] {
        let mut expected = Vec::new();
        let mut changes = std::collections::BTreeMap::new();
        for seed in (1..=count as u8).rev() {
            let addr = [seed; 20];
            let mut change = AccountChange {
                info: Some(info.clone()),
                ..Default::default()
            };
            for (key, value) in [
                (
                    balance_key(&addr),
                    info.balance.to_be_bytes::<32>().to_vec(),
                ),
                (nonce_key(&addr), info.nonce.to_be_bytes().to_vec()),
                (code_hash_key(&addr), keccak256(&code).to_vec()),
                (code_key(&addr), code.clone()),
            ] {
                expected.push(flat::Write {
                    key: key.to_vec(),
                    value: Some(value),
                });
            }
            // Cross a byte boundary in slot ordering and include a no-op.
            for i in 0..=count {
                let slot = U256::from(254 + i);
                let value = U256::from(i);
                change.storage.insert(slot, value);
                if i != 0 {
                    expected.push(flat::Write {
                        key: storage_key(&addr, &slot.to_be_bytes()).to_vec(),
                        value: Some(value.to_be_bytes::<32>().to_vec()),
                    });
                }
            }
            changes.insert(Address::from(addr), change);
        }
        expected.sort_by(|a, b| a.key.cmp(&b.key));
        let (writes, _) = check_diff_staged(state.view(), &|_| None, &changes, 2);
        assert_eq!(writes, expected);
    }
}

#[test]
fn diff_reset_only_deletes_unrestored_slots_and_checks_hash_only_code() {
    let addr = [7; 20];
    let state = FlatState::with_account(
        1,
        addr,
        U256::ZERO,
        1,
        vec![0x60, 0x00],
        [([1; 32], [2; 32]), ([3; 32], [4; 32]), ([5; 32], [6; 32])],
    )
    .unwrap();
    let address = Address::from(addr);
    let mut info = state.account_without_code(address).unwrap().unwrap();
    info.code = None;
    let mut change = AccountChange {
        info: Some(info),
        storage_reset: true,
        storage: [
            (U256::from_be_bytes([1; 32]), U256::from_be_bytes([2; 32])),
            (U256::from_be_bytes([5; 32]), U256::ZERO),
            (U256::from_be_bytes([7; 32]), U256::from_be_bytes([8; 32])),
        ]
        .into(),
    };
    let diff =
        |change| check_diff_staged(state.view(), &|_| None, &[(address, change)].into(), 2).0;
    let write = |slot, value| flat::Write {
        key: storage_key(&addr, &[slot; 32]).to_vec(),
        value,
    };
    assert_eq!(
        diff(change.clone()),
        [write(3, None), write(5, None), write(7, Some(vec![8; 32]))]
    );
    change.storage_reset = false;
    assert_eq!(
        diff(change.clone()),
        [write(5, None), write(7, Some(vec![8; 32]))]
    );
    change.info.as_mut().unwrap().code_hash = keccak256([0xfe]);
    let bad = [(address, change)].into();
    assert!(matches!(
        diff_writes(state.view(), &|_| None, &bad),
        Err(crate::FlatStateError::Internal(_))
    ));
    assert!(matches!(
        crate::diff_staged(state.view(), &|_| None, &bad, 2),
        Err(crate::FlatStateError::Internal(_))
    ));
    assert!(matches!(
        crate::diff_compact(state.view(), &|_| None, &bad, 2),
        Err(crate::FlatStateError::Internal(_))
    ));
}

#[test]
fn diff_staged_reads_pending_code_and_slots_and_preserves_implicit_balances() {
    let mut state = FlatState::new();
    let mut reference = state.clone();
    let contract = Address::from([1; 20]);
    let sender = Address::from([2; 20]);
    let absent = move |addr| (addr == sender).then(|| AccountInfo::from_balance(U256::from(9)));
    let code = revm::state::Bytecode::new_raw(vec![0x60, 0x00, 0x00].into());
    let deploy = AccountInfo::from_bytecode(code.clone());
    let mut account = AccountChange {
        info: absent(sender),
        ..Default::default()
    };
    let unchanged = [(sender, account.clone())].into();
    let (noop, empty) = check_diff_staged(state.view(), &absent, &unchanged, 1);
    assert!(noop.is_empty() && empty.changes().is_empty());

    account.info.as_mut().unwrap().nonce = 1;
    let create = AccountChange {
        info: Some(deploy.clone()),
        storage: [(U256::from(1), U256::from(2))].into(),
        ..Default::default()
    };
    let first = [(contract, create), (sender, account)].into();
    let (writes, parent) = check_diff_staged(state.view(), &absent, &first, 1);
    reference.apply(1, &writes).unwrap();
    let view = state.after(&parent).unwrap();
    assert_eq!(view.code_by_hash(deploy.code_hash).unwrap(), code);
    // The unmodified implicit balance must not leak into a new nonce row.
    assert_eq!(view.balance(&sender.into_array()).unwrap(), U256::ZERO);
    let remove = AccountChange {
        storage_reset: true,
        ..Default::default()
    };
    let second = [(contract, remove)].into();
    let (writes, child) = check_diff_staged(view, &absent, &second, 2);
    reference.apply(2, &writes).unwrap();
    state.apply_pending(parent).unwrap();
    state.apply_pending(child).unwrap();
    assert_eq!(state.entries(), reference.entries());
    assert_eq!(state.checksum(), reference.checksum());
}

#[test]
fn parallel_lattice_update_matches_recomputed_checksum() {
    let mut state = FlatState::new();
    let balance = |seed: u8| flat::Write {
        key: balance_key(&[seed; 20]).to_vec(),
        value: Some(vec![seed; 32]),
    };
    let writes = (1..=PARALLEL_WRITES as u8 * 2)
        .map(balance)
        .collect::<Vec<_>>();
    state.apply(1, &writes).expect("insert");
    let updates = writes
        .iter()
        .enumerate()
        .map(|(index, write)| flat::Write {
            key: write.key.clone(),
            value: (index % 2 == 0).then(|| vec![0xee; 32]),
        })
        .collect::<Vec<_>>();
    state.apply(2, &updates).expect("update and delete");
    let recomputed = FlatState::from_entries(state.entries());
    assert_eq!(state.checksum(), recomputed.checksum());
}

#[test]
fn pending_rows_read_and_apply_as_applied_ones() {
    let (addr, slot) = ([7; 20], [1; 32]);
    let mut state =
        FlatState::with_account(1, addr, U256::from(5), 1, vec![0x60], [(slot, [2; 32])])
            .expect("genesis");
    let balance = |seed: u8, value: Option<Vec<u8>>| flat::Write {
        key: balance_key(&[seed; 20]).to_vec(),
        value,
    };
    let storage = |slot: [u8; 32], value: Option<[u8; 32]>| flat::Write {
        key: storage_key(&addr, &slot).to_vec(),
        value: value.map(|v| v.to_vec()),
    };
    let first = (1..=PARALLEL_WRITES as u8 * 2)
        .map(|seed| balance(seed, Some(vec![seed; 32])))
        .chain([storage(slot, None), storage([3; 32], Some([4; 32]))])
        .collect::<Vec<_>>();
    let second = (1..=PARALLEL_WRITES as u8)
        .map(|seed| balance(seed, (seed % 2 == 0).then(|| vec![0xee; 32])))
        .chain([storage([3; 32], Some([5; 32]))])
        .collect::<Vec<_>>();
    let mut applied = state.clone();
    applied.apply(2, &first).expect("first");

    let pending = state.view().stage(2, &[("evm", &first)]).expect("stage");
    let view = state.after(&pending).expect("staged on state");
    for seed in [1, 2, PARALLEL_WRITES as u8 * 2] {
        assert_eq!(
            view.balance(&[seed; 20]).unwrap(),
            applied.balance(&[seed; 20]).unwrap()
        );
    }
    assert_eq!(view.storage(&addr, &slot).unwrap(), [0; 32]);
    assert_eq!(view.storage(&addr, &[3; 32]).unwrap(), [4; 32]);
    assert_eq!(
        view.storage_slots(&addr).unwrap(),
        applied.storage_slots(&addr).unwrap()
    );
    assert_eq!(
        PreState::account(&view, Address::from(addr)).unwrap(),
        PreState::account(&applied, Address::from(addr)).unwrap()
    );
    let next = view
        .stage(3, &[("evm", &second)])
        .expect("stage on pending");
    applied.apply(3, &second).expect("second");

    let mut other = state.clone();
    let sibling = state.view().stage(2, &[("evm", &first)]).expect("sibling");
    other.apply_pending(sibling).expect("sibling");
    assert!(other.after(&pending).is_err());
    assert!(other.apply_pending(next).is_err());
    let next = state
        .after(&pending)
        .expect("staged on state")
        .stage(3, &[("evm", &second)])
        .expect("stage on pending");
    state.apply_pending(pending).expect("first");
    state.apply_pending(next).expect("second");
    assert_eq!(state.entries(), applied.entries());
    assert_eq!(state.checksum(), applied.checksum());
}

#[test]
fn stages_onto_as_in_one_go() {
    let addr = [7; 20];
    let state = FlatState::with_account(1, addr, U256::from(5), 1, vec![0x60], []).expect("state");
    // The single-store pass merges ordered account fields. Staging
    // both stores together goes through the general physical key sort.
    let fields = 1..=PARALLEL_WRITES as u8 * 2;
    let account_count = fields.clone().filter(|i| i % 2 != 0 || i % 3 != 0).count();
    let nonces = fields
        .clone()
        .filter(|i| i % 2 != 0)
        .map(|seed| flat::Write {
            key: axion_state_layout::nonce_key(&[seed; 20]).to_vec(),
            value: (seed != 7).then(|| vec![seed; 8]),
        });
    let balances = fields.filter(|i| i % 3 != 0).map(|seed| flat::Write {
        key: balance_key(&[seed; 20]).to_vec(),
        value: Some(vec![seed; 32]),
    });
    let evm: Vec<_> = nonces.chain(balances).collect();
    let misc = vec![flat::Write {
        key: b"cursor".to_vec(),
        value: Some(vec![1; 8]),
    }];
    let view = state.view();
    let whole = view
        .stage(2, &[("evm", &evm), ("misc", &misc)])
        .expect("whole");
    let staged = view.stage(2, &[("evm", &evm)]).expect("evm");
    // A materialised compatibility view must not hide appended rows.
    assert_eq!(staged.changes().len(), account_count);
    staged.delta(); // Extending the plan must also refresh its shard destinations.
    let onto = view
        .stage_onto(staged, 2, &[("misc", &misc)])
        .expect("onto");
    assert_eq!(onto.changes(), whole.changes());
    assert_eq!(onto.delta(), whole.delta());
    let staged = view.stage(2, &[("evm", &evm)]).expect("evm");
    assert!(view
        .stage_onto(staged, 2, &[("evm", &evm[evm.len() - 1..])])
        .is_err());
    let staged = view.stage(2, &[("evm", &evm)]).expect("evm");
    let both = view
        .stage_onto(staged, 2, &[("misc", &misc), ("autobahn", &misc)])
        .unwrap();
    let whole = view
        .stage(2, &[("misc", &misc), ("evm", &evm), ("autobahn", &misc)])
        .unwrap();
    assert_eq!(both.changes(), whole.changes());
    assert_eq!(both.delta(), whole.delta());
    let other = FlatState::default();
    let staged = other.view().stage(2, &[("evm", &evm)]).expect("other");
    assert!(view.stage_onto(staged, 2, &[("misc", &misc)]).is_err());
}

#[test]
fn excluding_a_prefix_preserves_the_full_delta_cold_and_warm() {
    let write = |i: usize, byte: Option<u8>| flat::Write {
        key: i.to_be_bytes().to_vec(),
        value: byte.map(|v| vec![v; 64]),
    };
    let mut state = FlatState::new();
    state
        .apply_store("sedna", 1, &[write(0, Some(1)), write(1, Some(2))])
        .unwrap();
    let before = [write(0, Some(3))];
    let after = [write(0, Some(4)), write(1, Some(5))];
    let view = state.view();
    let outside = view
        .stage(2, &[("misc", &before), ("sedna2", &after)])
        .unwrap();
    assert!(outside.delta_without_prefix(b"sedna/").is_none());
    for count in [2, PARALLEL_WRITES * 2, 1025] {
        let rows: Vec<_> = (0..count)
            .map(|i| write(i, (i != 0).then_some(6)))
            .collect();
        let stage = || {
            view.stage(
                2,
                &[("misc", &before), ("sedna", &rows), ("sedna2", &after)],
            )
            .unwrap()
        };
        let reference = stage();
        let mut expected = state.clone();
        expected.apply_pending(stage()).unwrap();
        for warm in [false, true] {
            let pending = stage();
            if warm {
                assert_eq!(pending.delta(), reference.delta());
            }
            assert_eq!(
                pending.delta_without_prefix(b"sedna/").as_ref(),
                Some(outside.delta())
            );
            assert_eq!(pending.delta(), reference.delta());
            assert!(pending.delta_without_prefix(b"").unwrap().is_empty());

            // Excluding Sedna from one hash must still route every stored
            // row, including the excluded range and rows on either side.
            let mut applied = state.clone();
            applied.apply_pending(pending).unwrap();
            assert_eq!(applied.rows, expected.rows);
            assert_eq!(applied.checksum(), expected.checksum());
        }
    }
}

#[test]
fn empty_stage_onto_keeps_rows_but_refreshes_revision() {
    let mut state = FlatState::new();
    let writes = [flat::Write {
        key: balance_key(&[1; 20]).to_vec(),
        value: Some(vec![7; 32]),
    }];
    let view = state.view();
    let staged = view.stage(2, &[("evm", &writes)]).unwrap();
    let shared = staged.shared_changes().as_ptr();
    let rows = staged.changes().as_ptr();
    let delta = staged.delta().clone();
    let child = state.after(&staged).unwrap().stage(3, &[]).unwrap();
    let extended = view.stage_onto(staged, 2, &[("misc", &[])]).unwrap();
    assert_eq!(extended.shared_changes().as_ptr(), shared);
    assert_eq!(extended.changes().as_ptr(), rows);
    assert_eq!(extended.delta(), &delta);
    let other = FlatState::new().view().stage(2, &[]).unwrap();
    assert!(view.stage_onto(other, 2, &[]).is_err());
    state.apply_pending(extended).unwrap();
    assert_eq!(
        state.balance(&[1; 20]).unwrap(),
        U256::from_be_bytes([7; 32])
    );
    assert!(state.apply_pending(child).is_err());
}

#[test]
fn apply_pending_with_rejects_overlap_and_hands_off_revision() {
    let addr = [9; 20];
    let mut state =
        FlatState::with_account(1, addr, U256::from(10), 1, vec![0x60], []).expect("state");
    let mut sequential = state.clone();

    let evm = vec![flat::Write {
        key: balance_key(&[1; 20]).to_vec(),
        value: Some(vec![1; 32]),
    }];
    let extra_writes = vec![flat::Write {
        key: b"cursor".to_vec(),
        value: Some(vec![2; 8]),
    }];
    let follow_up = vec![flat::Write {
        key: balance_key(&[2; 20]).to_vec(),
        value: Some(vec![3; 32]),
    }];

    // Duplicate-row rejection leaves the state untouched.
    let before_checksum = state.checksum();
    let before_entries = state.entries();
    let p_dup = state.view().stage(2, &[("evm", &evm)]).expect("p_dup");
    let e_dup = state.view().stage(2, &[("evm", &evm)]).expect("e_dup");
    assert!(state.apply_pending_with(p_dup, e_dup).is_err());
    assert_eq!(state.checksum(), before_checksum);
    assert_eq!(state.entries(), before_entries);

    // Stage `pending` and disjoint `extra` on `state`, plus a child on `after(pending)`
    // that only touches rows disjoint from `extra`.
    let pending = state.view().stage(2, &[("evm", &evm)]).expect("pending");
    let extra = state
        .view()
        .stage(2, &[("misc", &extra_writes)])
        .expect("extra");
    let next = state
        .after(&pending)
        .expect("after")
        .stage(3, &[("evm", &follow_up)])
        .expect("next");

    state
        .apply_pending_with(pending, extra)
        .expect("apply_pending_with");

    // Sequential reference: apply `evm`, then `extra_writes`, then `follow_up`.
    let seq_p = sequential.view().stage(2, &[("evm", &evm)]).expect("seq_p");
    sequential.apply_pending(seq_p).expect("seq apply p");
    let seq_e = sequential
        .view()
        .stage(2, &[("misc", &extra_writes)])
        .expect("seq_e");
    sequential.apply_pending(seq_e).expect("seq apply e");
    assert_eq!(state.checksum(), sequential.checksum());
    assert_eq!(state.entries(), sequential.entries());

    // Revision hand-off: `next` staged on `after(pending)` applies cleanly.
    state.apply_pending(next).expect("apply next");
    sequential.apply(3, &follow_up).expect("seq follow_up");
    assert_eq!(state.checksum(), sequential.checksum());
    assert_eq!(state.entries(), sequential.entries());
}

#[test]
fn unique_slot_prefix_and_fallback_match_grouped_staging() {
    let addr = [0x22; 20];
    let state =
        FlatState::with_account(1, addr, U256::from(3), 9, vec![], [([1; 32], [19; 32])]).unwrap();
    let mut writes: Vec<_> = (1..=PARALLEL_WRITES as u8 * 2)
        .map(|n| flat::Write {
            key: storage_key(&addr, &[n; 32]).to_vec(),
            value: (n % 3 != 1).then(|| vec![n; 32]),
        })
        .collect();
    let check = |writes: &[flat::Write]| {
        let view = state.view();
        let staged = view.stage(2, &[("evm", writes)]).unwrap();
        // Two stores force the stable, fully grouped path on identical data.
        let ref_staged = view.stage(2, &[("evm", writes), ("misc", &[])]).unwrap();
        assert_eq!(staged.changes(), ref_staged.changes());
        assert_eq!(staged.delta(), ref_staged.delta());
    };
    check(&writes);
    writes.extend([
        flat::Write {
            key: nonce_key(&addr).to_vec(),
            value: Some(12u64.to_be_bytes().to_vec()),
        },
        flat::Write {
            key: balance_key(&addr).to_vec(),
            value: None,
        },
        flat::Write {
            key: nonce_key(&addr).to_vec(),
            value: None,
        },
    ]);
    check(&writes);
    let mut malformed = writes.clone();
    malformed[0].value = Some(vec![1; 31]);
    assert!(state.view().stage(2, &[("evm", &malformed)]).is_err());
    let mut duplicate = writes[0].clone();
    duplicate.value = Some(vec![17; 32]);
    writes.insert(1, duplicate);
    check(&writes);
    writes.remove(1);
    writes.swap(0, 1);
    check(&writes);
    writes.swap(0, 1);
    writes.push(flat::Write {
        key: vec![1],
        value: Some(vec![42]),
    });
    check(&writes);
}

#[test]
fn shared_keys_follow_byte_order_for_borrowed_lookups_and_ranges() {
    use std::collections::BTreeMap;
    use std::ops::Bound::{Excluded, Included};

    // The longer storage key precedes the account key by its prefix.
    let keys: &[&[u8]] = &[
        b"",
        b"\0\xff",
        b"evm/",
        &flat::storage_row_key(&[7; 20], &[0xff; 32]),
        &flat::account_row_key(&[7; 20]),
        b"misc",
        b"misc/",
        b"misc/\0",
        b"misc/\0\xff",
        b"misc/\xff",
        b"misc0",
        b"\xff",
    ];
    let rows: BTreeMap<_, _> = keys
        .iter()
        .rev()
        .map(|&key| (SharedKey::from(key), key))
        .collect();
    assert_eq!(rows.keys().map(|k| k.as_ref()).collect::<Vec<_>>(), keys);
    for &key in keys {
        assert_eq!(rows.get(key), Some(&key));
    }
    assert_eq!(rows.get(b"misc/\x01".as_slice()), None);
    let bounds = (Included(b"misc/".as_slice()), Excluded(b"misc0".as_slice()));
    let matching = rows.range::<[u8], _>(bounds).map(|(_, &key)| key);
    assert!(matching.eq(keys.iter().copied().filter(|key| key.starts_with(b"misc/"))));
}

#[test]
fn packed_rows_survive_staging_sealing_and_apply_without_materialising() {
    use axion_state_layout::flat::Database;
    let addr = [7; 20];
    let mut state = FlatState::with_account(
        1,
        addr,
        U256::from(5),
        1,
        vec![],
        [([1; 32], [8; 32]), ([2; 32], [9; 32])],
    )
    .unwrap();
    let mut info = AccountInfo::from_balance(U256::from(7));
    info.nonce = 2;
    let change = AccountChange {
        info: Some(info),
        storage: [
            (U256::from_be_bytes([1; 32]), U256::ZERO),
            (U256::from_be_bytes([2; 32]), U256::from_be_bytes([3; 32])),
        ]
        .into(),
        ..Default::default()
    };
    let changes = [(Address::from(addr), change)].into();
    let staged = crate::diff_compact(state.view(), &|_| None, &changes, 2).unwrap();
    let mut expected = state.clone();
    expected.apply(2, &staged.writes().to_vec()).unwrap();
    let pending = staged.into_pending();
    let after = state.after(&pending).unwrap();
    assert_eq!(after.nonce(&addr).unwrap(), 2);
    assert_eq!(after.balance(&addr).unwrap(), U256::from(7));
    assert_eq!(after.storage(&addr, &[1; 32]).unwrap(), [0; 32]);
    assert_eq!(after.storage(&addr, &[2; 32]).unwrap(), [3; 32]);
    let _ = pending.delta();
    let rows = pending.shared_changes();
    assert_eq!(rows.len(), 3);
    for (_, old, new) in rows {
        assert!(!old.as_ref().unwrap().materialised());
        assert!(!new.as_ref().is_some_and(SharedRow::materialised));
    }
    assert!(rows[0].2.is_none());
    let slot = rows[1].2.clone().unwrap();
    let account = rows[2].2.clone().unwrap();
    assert_eq!(slot.database(), Database::Storage);
    assert_eq!(slot.value().len(), 41);
    assert_eq!(account.database(), Database::Account);
    assert_eq!(account.value().len(), 49);
    state.apply_pending(pending).unwrap();
    assert_eq!(state.checksum(), expected.checksum());
    let layer = state.freeze();
    let retained = layer
        .get_shared(&flat::storage_row_key(&addr, &[2; 32]))
        .unwrap()
        .unwrap();
    assert!(SharedRow::ptr_eq(&slot, &retained));
    assert_eq!(state.storage(&addr, &[2; 32]).unwrap(), [3; 32]);
    assert!(!account.materialised() && !slot.materialised());
    let duplicate = SharedRow::from_slice(Database::Storage, slot.value());
    // An explicit legacy borrow may produce a Vec. It must leave the
    // immutable value and the equality semantics of all handles unchanged.
    let bytes = slot.value().as_ptr();
    assert_eq!(retained.as_ref(), &duplicate.to_row());
    assert!(slot.materialised() && !duplicate.materialised());
    assert_eq!(bytes, slot.value().as_ptr());
    assert_eq!(slot, duplicate);
    assert_ne!(slot, SharedRow::from_slice(Database::Misc, slot.value()));
    assert_eq!(
        std::mem::size_of::<SharedRow>(),
        std::mem::size_of::<usize>()
    );
}

#[test]
fn legacy_borrows_share_one_stable_copy_across_threads() {
    use std::sync::Barrier;
    let row = SharedRow::from_slice(flat::Database::Storage, &[37; 41]);
    let barrier = Barrier::new(8);
    assert!(!row.materialised());
    std::thread::scope(|scope| {
        let readers: Vec<_> = (0..8)
            .map(|_| {
                scope.spawn(|| {
                    barrier.wait();
                    let legacy = row.as_ref();
                    assert_eq!(legacy.0, row.database());
                    assert_eq!(legacy.1.as_slice(), row.value());
                    legacy
                })
            })
            .collect();
        for reader in readers {
            assert!(std::ptr::eq(reader.join().unwrap(), row.as_ref()));
        }
    });
    assert!(row.materialised());
}

#[test]
fn routed_overwrites_keep_base_deletions_separate_from_fresh_rows() {
    // The first half already lives in a frozen layer. Deleting a fresh
    // slot removes it outright. Deleting a restored base slot must mask
    // it again, including after several live-to-live overwrites.
    let pool = |width| {
        rayon::ThreadPoolBuilder::new()
            .num_threads(width)
            .build()
            .unwrap()
    };
    let local = pool(1);
    let parallel = pool(4);
    let addr = [13; 20];
    for n in [512_usize, 513, 1024, 1025, 2049] {
        let seed = n / 2;
        let batch = |len: usize, value: u8| {
            (0..len)
                .map(|i| flat::Write {
                    key: storage_key(&addr, &U256::from(i).to_be_bytes()).to_vec(),
                    value: (value != 0).then(|| vec![value; 32]),
                })
                .collect::<Vec<_>>()
        };
        let mut a = FlatState::new();
        a.apply(1, &batch(seed, 1)).unwrap();
        let base = a.freeze();
        let mut b = a.clone();
        for (i, value) in [2_u8, 3, 0, 0, 4, 5, 0].into_iter().enumerate() {
            let writes = batch(n, value);
            let height = i as u64 + 2;
            local.install(|| a.apply(height, &writes).unwrap());
            parallel.install(|| {
                let staged = b.view().stage(height, &[("evm", &writes)]).unwrap();
                staged.delta();
                b.apply_pending(staged).unwrap();
            });
            assert_eq!(a.rows, b.rows);
            assert_eq!(a.checksum(), b.checksum());
            assert_eq!(b.held(), if value == 0 { (0, seed) } else { (n, 0) });
            let fresh: usize = b.rows.0.iter().map(|shard| shard.fresh.len()).sum();
            assert_eq!(fresh, if value == 0 { 0 } else { n - seed });
            for j in [0, seed - 1, seed, n - 1] {
                assert_eq!(
                    b.storage(&addr, &U256::from(j).to_be_bytes()).unwrap(),
                    [value; 32]
                );
            }
        }
        let deletions = b.freeze();
        assert_eq!(deletions.shared_changes().count(), seed);
        for (key, value) in deletions.shared_changes() {
            assert!(value.is_none());
            assert!(base.get_shared(key).unwrap().is_some());
        }
        assert!(deletions.prefixed(b"evm/").unwrap().is_empty());
    }
}
