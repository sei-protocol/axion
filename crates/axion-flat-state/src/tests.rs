use std::sync::Arc;

use alloy_primitives::{keccak256, Address, U256};
use axion_engine::PreState;
use axion_state_layout::{balance_key, code_hash_key, code_key, flat, storage_key};
use revm::state::AccountInfo;

use crate::{FlatState, Layer, MissingCode, Rows, Shards, PARALLEL_WRITES};

#[test]
fn applying_rows_one_at_a_time_matches_a_batch() {
    let row = || Some((flat::Database::Misc, vec![1]));
    for based in [false, true] {
        let mut single = Shards::default();
        let mut batch = Shards::default();
        let base_row = if based { row() } else { None };
        for changes in [
            vec![(vec![1], None, row()), (vec![2], base_row, None)],
            vec![(vec![1], row(), None), (vec![2], None, row())],
        ] {
            batch.apply(changes.clone(), based);
            for change in changes {
                single.apply(vec![change], based);
            }
            single.apply(vec![], based);
            assert_eq!(single, batch);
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
    let onto = view
        .stage_onto(staged, 2, &[("misc", &misc)])
        .expect("onto");
    assert_eq!(onto.changes(), whole.changes());
    assert_eq!(onto.delta(), whole.delta());
    let staged = view.stage(2, &[("evm", &evm)]).expect("evm");
    assert!(view.stage_onto(staged, 2, &[("evm", &evm[..1])]).is_err());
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
    for count in [2, PARALLEL_WRITES * 2] {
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
        }
    }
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
