use super::state::MissingCode;
use super::*;
use alloy_consensus::{SignableTransaction, Signed, TxEip1559, TxEip7702, TxEnvelope, TxLegacy};
use alloy_eips::{eip2718::Encodable2718, eip7702::Authorization};
use alloy_primitives::{address, hex, keccak256, Bytes, Signature, TxKind};
use k256::ecdsa::SigningKey;
use seth_evm_tx::decode;
use seth_lthash::LtHash;
use seth_state_layout::{balance_key, code_hash_key, code_key, nonce_key, storage_key};
use std::sync::Arc;

#[test]
#[cfg(feature = "pq")]
fn a_sip5_surcharge_is_checked_as_the_gas_the_engines_charge_for_it() {
    let env = Env {
        chain_id: 1,
        spec: SpecId::AMSTERDAM,
        number: 1,
        timestamp: 0,
        time_nanos: 0,
        gas_limit: 30_000_000,
        coinbase: Address::ZERO,
        base_fee: U256::from(1),
        prevrandao: B256::ZERO,
        parent_hash: B256::ZERO,
        epoch: None,
        closing_epoch: None,
    };
    let tx = |gas_limit| {
        let tx = seth_pq_auth::tx::PqAuthTx {
            hash_id: seth_pq_auth::tx::KECCAK_256,
            leaves: Bytes::from(vec![0; 64]),
            relay: None,
            fees: seth_pq_auth::tx::Fees {
                chain_id: 1,
                nonce: 1,
                max_priority_fee_per_gas: 1,
                max_fee_per_gas: 1,
                gas_limit,
            },
            to: TxKind::Call(Address::ZERO),
            value: U256::ZERO,
            data: Bytes::from_static(&[1, 0, 2]),
            access_list: Default::default(),
            authorization_list: Vec::new(),
            sender: Address::repeat_byte(7),
            alg_id: seth_pq_auth::SLH_DSA_SHAKE_192F,
            batch: Some(seth_pq_auth::tx::Batch {
                first_nonce: 1,
                count: 2,
            }),
            classical_signature: Bytes::new(),
            pq_signature: Bytes::from(vec![
                0;
                seth_pq_auth::lengths(seth_pq_auth::SLH_DSA_SHAKE_192F)
                    .unwrap()
                    .1
            ]),
        };
        seth_evm_tx::decode(&tx.encode()).unwrap()
    };
    let gas = seth_engine::initial_gas(&tx(10_000_000), env.spec).unwrap();
    let charged = gas.initial_total_gas().max(gas.floor_gas());
    assert!(charged > 2_000_000);
    assert_eq!(seth_engine::check_tx(&env, &tx(charged)), Ok(()));
    let short = tx(charged - 1);
    assert_eq!(
        seth_engine::check_tx(&env, &short).unwrap_err(),
        seth_engine::initial_gas(&short, env.spec).unwrap_err()
    );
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
fn a_delete_of_an_absent_row_is_not_saved() {
    let mut state = FlatState::over(Arc::new(flat::Entries::new()), LtHash::new()).unwrap();
    let addr = [1; 20];
    let mut write = flat::Write {
        key: storage_key(&addr, &[0; 32]).to_vec(),
        value: None,
    };
    let empty = state.checksum();
    state.apply(1, std::slice::from_ref(&write)).unwrap();
    assert_eq!(state.checksum(), empty);
    assert_eq!(state.freeze().changes().count(), 0);

    state.apply(2, std::slice::from_ref(&write)).unwrap();
    write.value = Some(vec![1; 32]);
    state.apply(3, std::slice::from_ref(&write)).unwrap();
    assert_eq!(state.storage(&addr, &[0; 32]).unwrap(), [1; 32]);
    assert_ne!(state.checksum(), empty);
    write.value = None;
    state.apply(4, &[write]).unwrap();
    assert_eq!(state.checksum(), empty);
    assert_eq!(state.freeze().changes().count(), 0);
}

#[test]
fn deletes_only_the_base_rows_it_must() {
    let key = |addr: u8| flat::physical_key("evm", &balance_key(&[addr; 20])).1;
    let write = |addr: u8, value: Option<u8>| flat::Write {
        key: balance_key(&[addr; 20]).to_vec(),
        value: value.map(|v| vec![v; 32]),
    };
    let mut want = FlatState::new();
    want.apply(1, &[write(1, Some(1))]).unwrap();
    let base = Arc::new(want.entries());
    let mut state = FlatState::over(base, want.lattice().clone()).unwrap();
    let mut block = 1;
    let mut apply = |state: &mut FlatState, want: &mut FlatState, addr, value| {
        block += 1;
        state.apply(block, &[write(addr, value)]).unwrap();
        want.apply(block, &[write(addr, value)]).unwrap();
    };
    let check = |state: &FlatState, want: &FlatState, deleted: u8| {
        let deletes = state.changes().filter(|(_, row)| row.is_none());
        let deletes: Vec<_> = deletes.map(|(key, _)| key.to_vec()).collect();
        assert_eq!(deletes, [key(deleted)]);
        assert_eq!(state.checksum(), want.checksum());
        for addr in 1..=3 {
            let (got, wanted) = (state.row(&key(addr)), want.row(&key(addr)));
            assert_eq!(got.unwrap(), wanted.unwrap(), "row {addr}");
        }
    };

    for i in 0..2_000 {
        apply(&mut state, &mut want, 2 + (i % 200) as u8, Some(1));
        apply(&mut state, &mut want, 2 + (i % 200) as u8, None);
    }
    assert_eq!(state.changes().count(), 0, "churn holds no rows");
    // A base row deleted, written again and deleted again stays deleted.
    for value in [None, Some(2), None] {
        apply(&mut state, &mut want, 1, value);
    }
    apply(&mut state, &mut want, 1, None);
    // A new row deleted and written again reads as written.
    for value in [Some(3), None, Some(4)] {
        apply(&mut state, &mut want, 2, value);
    }
    check(&state, &want, 1);

    // Rows held before a save are in the base after it.
    let _saving = state.freeze();
    apply(&mut state, &mut want, 2, None);
    apply(&mut state, &mut want, 3, Some(5));
    apply(&mut state, &mut want, 3, None);
    check(&state, &want, 2);
}

#[test]
fn deleting_an_absent_row_does_not_create_a_tombstone() {
    let write = |addr: u8, value| flat::Write {
        key: balance_key(&[addr; 20]).to_vec(),
        value,
    };
    let mut base = FlatState::new();
    base.apply(1, &[write(1, Some(vec![1; 32]))]).unwrap();
    let mut state = FlatState::over(Arc::new(base.entries()), base.lattice().clone()).unwrap();

    state.apply(2, &[write(2, None)]).unwrap();
    assert_eq!(state.changes().count(), 0);
    assert_eq!(state.checksum(), base.checksum());

    state.apply(3, &[write(1, None)]).unwrap();
    let checksum = state.checksum();
    state.apply(4, &[write(1, None), write(2, None)]).unwrap();
    let key = flat::physical_key("evm", &balance_key(&[1; 20])).1;
    assert_eq!(
        state.changes().collect::<Vec<_>>(),
        [(key.as_slice(), None)]
    );
    assert_eq!(state.checksum(), checksum);
    let layer = state.freeze();
    assert!(layer.get(&key).unwrap().is_none());
    assert!(layer.prefixed(b"evm/").unwrap().is_empty());
}

#[test]
fn rows_over_a_base_match_rows_without_one() {
    let key = |addr: u8| flat::physical_key("evm", &balance_key(&[addr; 20])).1;
    let write = |addr: u8, value: Option<u8>| flat::Write {
        key: balance_key(&[addr; 20]).to_vec(),
        value: value.map(|v| vec![v; 32]),
    };
    let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = move |n: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed % n
    };
    let check = |state: &FlatState, want: &FlatState, block: u64| {
        assert_eq!(state.checksum(), want.checksum(), "checksum at {block}");
        for addr in 0..6 {
            let (got, wanted) = (state.row(&key(addr)), want.row(&key(addr)));
            assert_eq!(got.unwrap(), wanted.unwrap(), "row {addr} at {block}");
        }
    };
    let mut want = FlatState::new();
    let mut disk = flat::Entries::new();
    let mut saved = want.lattice().clone();
    let mut state = FlatState::over(Arc::new(disk.clone()), saved.clone()).unwrap();
    let mut since = Vec::new();
    for block in 1..=3_000u64 {
        let mut writes = Vec::new();
        for addr in 0..6 {
            if next(3) == 0 {
                let value = next(3) as u8;
                writes.push(write(addr, (value != 0).then_some(value)));
            }
        }
        want.apply(block, &writes).unwrap();
        state.apply(block, &writes).unwrap();
        since.push((block, writes));
        if block % 50 == 0 {
            let layer = state.freeze();
            check(&state, &want, block);
            if block % 150 == 0 {
                // The save fails, and a restart executes again from the
                // last save.
                state = FlatState::over(Arc::new(disk.clone()), saved.clone()).unwrap();
                for (block, writes) in &since {
                    state.apply(*block, writes).unwrap();
                }
            } else {
                for (key, row) in layer.changes() {
                    match row {
                        Some(row) => disk.insert(key.to_vec(), row.clone()),
                        None => disk.remove(key),
                    };
                }
                assert_eq!(disk, want.entries(), "saved rows at {block}");
                state.unfreeze(&layer, Arc::new(disk.clone()));
                (saved, since) = (want.lattice().clone(), Vec::new());
            }
        }
        check(&state, &want, block);
    }
}

#[test]
fn failed_apply_leaves_state_unchanged() {
    let mut state = FlatState::new();
    let writes = [
        flat::Write {
            key: balance_key(&[1; 20]).to_vec(),
            value: Some(vec![1; 32]),
        },
        flat::Write {
            key: nonce_key(&[2; 20]).to_vec(),
            value: Some(vec![1; 3]),
        },
    ];
    assert!(state.apply(1, &writes).is_err());
    assert!(state.entries().is_empty());
    assert_eq!(state.checksum(), FlatState::new().checksum());

    state.apply(1, &writes[..1]).unwrap();
    let base = Arc::new(state.entries());
    let mut over = FlatState::over(base, state.lattice().clone()).unwrap();
    assert!(over.apply(2, &writes).is_err());
    assert_eq!(over.changes().count(), 0);
    assert_eq!(over.checksum(), state.checksum());
}

#[test]
fn malformed_delegation_code_is_read_as_legacy_code() {
    let addr = [0x23; 20];
    let code = vec![0xef, 0x01, 0x00, 0x01];
    let mut state = FlatState::new();
    state
        .apply(
            0,
            &[flat::Write {
                key: code_key(&addr).to_vec(),
                value: Some(code.clone()),
            }],
        )
        .expect("malformed code is stored");
    let read = PreState::account(&state, Address::from(addr))
        .unwrap()
        .and_then(|info| info.code)
        .expect("contract code");
    assert!(read.is_legacy());
    assert_eq!(read.original_byte_slice(), code.as_slice());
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
    let evm = (1..=PARALLEL_WRITES as u8 * 2)
        .map(|seed| flat::Write {
            key: balance_key(&[seed; 20]).to_vec(),
            value: Some(vec![seed; 32]),
        })
        .collect::<Vec<_>>();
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

fn block(txs: Vec<Vec<u8>>) -> OrderedBlock {
    OrderedBlock {
        context: seth_types::BlockContext {
            number: 5,
            timestamp: 1_700_000_000,
            time_nanos: 1_700_000_000_000_000_000,
            gas_limit: 30_000_000,
            chain_id: 713_715,
            coinbase: [0xd2; 20],
            base_fee: {
                let mut value = [0; 32];
                value[31] = 7;
                value
            },
            prevrandao: [1; 32],
            parent_hash: [2; 32],
            epoch: None,
            closing_epoch: None,
        },
        txs,
    }
}

#[test]
fn classical_state_rejects_registry_parameters_without_allowed_schemes() {
    let state = FlatState::with_account(
        0,
        REGISTRY.into_array(),
        U256::ZERO,
        0,
        Vec::new(),
        [(U256::from(3).to_be_bytes(), U256::ONE.to_be_bytes())],
    )
    .unwrap();
    assert!(require_classical_state(state.view()).is_err());
    #[cfg(not(feature = "pq"))]
    {
        let chain = ChainSpec {
            chain_id: 713_715,
            spec: SpecId::AMSTERDAM,
            h_batch: None,
        };
        let mut state = state;
        let result = execute_block(&mut state, &block(vec![signed_transfer().0]), &chain);
        assert!(matches!(
            result,
            Err(BlockError::Internal(message))
                if message == "SIP-5 registry requires a build with --features pq"
        ));
    }
}

#[test]
fn classical_state_ignores_reserved_registration_height() {
    require_classical_state(FlatState::new().view()).unwrap();
    let state = FlatState::with_account(
        4,
        REGISTRY.into_array(),
        U256::ZERO,
        0,
        Vec::new(),
        [([0; 32], U256::ONE.to_be_bytes())],
    )
    .unwrap();
    require_classical_state(state.view()).unwrap();
    #[cfg(not(feature = "pq"))]
    {
        let chain = ChainSpec {
            chain_id: 713_715,
            spec: SpecId::AMSTERDAM,
            h_batch: None,
        };
        let mut state = state;
        let result = execute_block(&mut state, &block(vec![signed_transfer().0]), &chain);
        assert!(result.is_ok());
    }
}

#[cfg(feature = "pq")]
#[test]
fn genesis_setup_enables_pq_before_authorizing_the_first_block() {
    use seth_engine::{HookError, NativeCall, NativeOutcome, NativeState};
    use seth_pq::account::Key;
    use seth_pq_auth::state::{Binding, Params};
    use seth_pq_auth::tx::{Fees, PqAuthTx, KECCAK_256};
    use seth_pq_auth::{ML_DSA_65, SOLO};

    struct Genesis(Vec<(U256, U256)>, Address);
    impl Natives for Genesis {
        fn addresses(&self) -> &[Address] {
            &[]
        }
        fn required_gas(&self, _: Address, _: &[u8]) -> u64 {
            unreachable!()
        }
        fn run(&self, _: &NativeCall<'_>, _: &mut dyn NativeState) -> NativeOutcome {
            unreachable!()
        }
        fn set_up(&self, _: &Env, state: &mut dyn NativeState) -> Result<(), HookError> {
            state.set_nonce(REGISTRY, 1);
            state.add_balance(self.1, U256::from(10_000_000));
            for &(slot, word) in &self.0 {
                state.put_storage(REGISTRY, slot, word);
            }
            Ok(())
        }
    }

    let key = Key::from_seed(ML_DSA_65, &[1; 32]).unwrap();
    let pk = key.public();
    let sender = seth_pq_auth::pq_address(ML_DSA_65, &pk);
    let mut registry = Params::genesis(0, 0).words();
    registry.extend(
        Binding {
            alg: ML_DSA_65,
            transition_mode: SOLO,
            migration_nonce: 0,
            activate_height: 0,
            key_hash: keccak256(&pk).0,
        }
        .words(sender, &pk, None),
    );
    let chain = ChainSpec {
        chain_id: 713_715,
        spec: SpecId::AMSTERDAM,
        h_batch: None,
    };
    let genesis = Genesis(registry, sender);
    let execute = |raw| {
        execute_block_over(
            &seth_engine::Sequential,
            &genesis,
            &mut FlatState::new(),
            &|_| None,
            &block(vec![raw]),
            &chain,
        )
    };
    let mut tx = PqAuthTx {
        fees: Fees {
            chain_id: chain.chain_id,
            nonce: 0,
            max_priority_fee_per_gas: 0,
            max_fee_per_gas: 10,
            gas_limit: 600_000,
        },
        to: TxKind::Call(Address::repeat_byte(2)),
        value: U256::ONE,
        data: Bytes::new(),
        access_list: Default::default(),
        authorization_list: Vec::new(),
        sender,
        alg_id: ML_DSA_65,
        batch: None,
        relay: None,
        hash_id: KECCAK_256,
        leaves: Bytes::new(),
        classical_signature: Bytes::new(),
        pq_signature: Bytes::new(),
    };
    tx.pq_signature = key.sign(tx.message().as_slice()).into();
    assert!(execute(tx.encode()).unwrap().receipts[0].status);
    assert!(matches!(
        execute(signed_transfer().0),
        Err(BlockError::InvalidTx { .. })
    ));
}

#[test]
fn admits_what_a_block_may_hold() {
    let (raw, _) = signed_transfer();
    let chain = |chain_id| ChainSpec {
        chain_id,
        spec: SpecId::AMSTERDAM,
        h_batch: Some(0),
    };
    let cap = U256::from(seth_evm_tx::decode(&raw).unwrap().max_fee_per_gas());
    assert!(admit(&raw, &chain(713_715), U256::ZERO).is_ok());
    assert!(admit(&raw, &chain(713_715), cap).is_ok());
    assert!(admit(&raw, &chain(713_715), cap + U256::ONE).is_err());
    assert!(admit(&raw, &chain(1), U256::ZERO).is_err());
    assert!(admit(&[0x02], &chain(713_715), U256::ZERO).is_err());
    let decoded = || DecodedTx {
        sender: [9; 20],
        ..seth_evm_tx::decode(&raw).unwrap()
    };
    let admitted = admit_decoded(decoded(), &chain(713_715), U256::ZERO).unwrap();
    assert_eq!(admitted.sender, [9; 20]);
    assert!(admit_decoded(decoded(), &chain(713_715), cap + U256::ONE).is_err());
    assert!(admit_decoded(decoded(), &chain(1), U256::ZERO).is_err());
}

#[test]
fn decodes_a_known_sender_without_recovering_it() {
    let (raw, sender) = signed_transfer();
    let hash = keccak256(&raw).0;
    let chain = ChainSpec {
        chain_id: 713_715,
        spec: SpecId::AMSTERDAM,
        h_batch: Some(0),
    };
    let txs = [raw];
    let known = |h: &[u8; 32]| (*h == hash).then_some([9; 20]);
    assert_eq!(
        decode_block_with(&txs, &chain, Path::Block, &known).unwrap()[0].sender,
        [9; 20]
    );
    assert_eq!(decode_block(&txs, &chain).unwrap()[0].sender, sender);
}

fn signed_transfer() -> (Vec<u8>, [u8; 20]) {
    transfer_at(0)
}

fn transfer_at(nonce: u64) -> (Vec<u8>, [u8; 20]) {
    sign(TxEip1559 {
        chain_id: 713_715,
        nonce,
        max_priority_fee_per_gas: 1,
        max_fee_per_gas: 10,
        gas_limit: 21_000,
        to: TxKind::Call(address!("1111111111111111111111111111111111111111")),
        value: U256::from(100u64),
        access_list: Default::default(),
        input: Bytes::new(),
    })
}

fn sign<T: SignableTransaction<Signature>>(tx: T) -> (Vec<u8>, [u8; 20])
where
    TxEnvelope: From<Signed<T>>,
{
    let signer = SigningKey::from_slice(&[1; 32]).expect("signer");
    let hash = tx.signature_hash();
    let (sig, recid) = signer
        .sign_prehash_recoverable(hash.as_slice())
        .expect("signature");
    let signature = Signature::new(
        U256::from_be_slice(&sig.to_bytes()[..32]),
        U256::from_be_slice(&sig.to_bytes()[32..]),
        recid.is_y_odd(),
    );
    let mut raw = Vec::new();
    TxEnvelope::from(tx.into_signed(signature)).encode_2718(&mut raw);
    let sender = decode(&raw).expect("decode").sender;
    (raw, sender)
}

#[test]
fn eip7702_zero_authorization_clears_delegation_code() {
    let signer = SigningKey::from_slice(&[1; 32]).expect("signer");
    let authority = SigningKey::from_slice(&[2; 32]).expect("authority");
    let public_key = authority.verifying_key().to_encoded_point(false);
    let authority_address: [u8; 20] = keccak256(&public_key.as_bytes()[1..])[12..]
        .try_into()
        .expect("address");
    let designator = {
        let mut code = vec![0xef, 0x01, 0x00];
        code.extend_from_slice(&[0x11; 20]);
        code
    };
    let authorization = Authorization {
        chain_id: U256::from(713_715),
        address: Address::ZERO,
        nonce: 0,
    }
    .into_signed({
        let hash = Authorization {
            chain_id: U256::from(713_715),
            address: Address::ZERO,
            nonce: 0,
        }
        .signature_hash();
        let (sig, recid) = authority
            .sign_prehash_recoverable(hash.as_slice())
            .expect("authorization signature");
        Signature::new(
            U256::from_be_slice(&sig.to_bytes()[..32]),
            U256::from_be_slice(&sig.to_bytes()[32..]),
            recid.is_y_odd(),
        )
    });
    let tx = TxEip7702 {
        chain_id: 713_715,
        nonce: 0,
        gas_limit: 100_000,
        max_fee_per_gas: 10,
        max_priority_fee_per_gas: 1,
        to: address!("1111111111111111111111111111111111111111"),
        value: U256::ZERO,
        access_list: Default::default(),
        input: Bytes::new(),
        authorization_list: vec![authorization],
    };
    let hash = tx.signature_hash();
    let (sig, recid) = signer
        .sign_prehash_recoverable(hash.as_slice())
        .expect("transaction signature");
    let mut raw = Vec::new();
    TxEnvelope::Eip7702(tx.into_signed(Signature::new(
        U256::from_be_slice(&sig.to_bytes()[..32]),
        U256::from_be_slice(&sig.to_bytes()[32..]),
        recid.is_y_odd(),
    )))
    .encode_2718(&mut raw);
    let sender = decode(&raw).expect("decode").sender;
    let mut state = FlatState::with_account(0, sender, U256::from(2_000_000u64), 0, Vec::new(), [])
        .expect("sender state");
    state
        .apply(
            0,
            &[
                flat::Write {
                    key: code_key(&authority_address).to_vec(),
                    value: Some(designator),
                },
                flat::Write {
                    key: code_hash_key(&authority_address).to_vec(),
                    value: Some(
                        keccak256({
                            let mut code = vec![0xef, 0x01, 0x00];
                            code.extend_from_slice(&[0x11; 20]);
                            code
                        })
                        .to_vec(),
                    ),
                },
            ],
        )
        .expect("authority state");
    let output = execute_block(
        &mut state,
        &block(vec![raw]),
        &ChainSpec {
            chain_id: 713_715,
            spec: SpecId::AMSTERDAM,
            h_batch: Some(0),
        },
    )
    .expect("clear delegation");
    assert!(state.code(&authority_address).unwrap().is_empty());
    assert_eq!(state.code_hash(&authority_address).unwrap(), None);
    assert!(output
        .writes
        .iter()
        .any(|write| write.key == code_key(&authority_address) && write.value.is_none()));
    assert!(output
        .writes
        .iter()
        .any(|write| { write.key == code_hash_key(&authority_address) && write.value.is_none() }));
}

#[test]
fn empty_state_has_stable_checksum() {
    assert_eq!(FlatState::new().checksum(), LtHash::new().checksum());
}

#[test]
fn empty_block_succeeds_without_mutating_state() {
    let mut state = FlatState::new();
    let before = state.clone();
    let output = execute_block(
        &mut state,
        &block(Vec::new()),
        &ChainSpec {
            chain_id: 713_715,
            spec: SpecId::AMSTERDAM,
            h_batch: Some(0),
        },
    )
    .expect("empty block");
    assert!(output.receipts.is_empty());
    assert_eq!(output.gas_used, 0);
    assert!(output.writes.is_empty());
    assert_eq!(state.entries(), before.entries());
    assert_eq!(state.checksum(), before.checksum());
}

fn wide_fee_context(base_fee: [u8; 32]) -> BlockContext {
    BlockContext {
        number: 1,
        timestamp: 1,
        time_nanos: 1,
        gas_limit: 30_000_000,
        chain_id: 713_715,
        coinbase: [0; 20],
        base_fee,
        prevrandao: [0; 32],
        parent_hash: [0; 32],
        epoch: None,
        closing_epoch: None,
    }
}

#[test]
fn transaction_validation_compares_the_full_base_fee() {
    let env = Env {
        chain_id: 713_715,
        spec: SpecId::AMSTERDAM,
        number: 1,
        timestamp: 1,
        time_nanos: 1,
        gas_limit: 30_000_000,
        coinbase: Address::ZERO,
        base_fee: U256::ONE << 64usize,
        prevrandao: B256::ZERO,
        parent_hash: B256::ZERO,
        epoch: None,
        closing_epoch: None,
    };
    let tx = |max_fee_per_gas| {
        let (raw, _) = sign(TxEip1559 {
            chain_id: env.chain_id,
            max_fee_per_gas,
            gas_limit: 21_000,
            to: TxKind::Call(Address::ZERO),
            ..Default::default()
        });
        decode(&raw).unwrap()
    };
    assert!(seth_engine::check_tx(&env, &tx(u128::from(u64::MAX))).is_err());
    assert!(seth_engine::check_tx(&env, &tx(1u128 << 64)).is_ok());
}

#[test]
fn transfer_with_wide_base_fee_matches_giga() {
    let sender = Address::from(hex!("f39fd6e51aad88f6f4ce6ab8827279cfffb92266"));
    let recipient = hex!("00000000000000000000000000000000000000a5");
    let coinbase = hex!("00000000000000000000000000000000000000cb");
    let mut context = wide_fee_context((U256::ONE << 64usize).to_be_bytes());
    context.chain_id = 713_700;
    context.time_nanos = 1_000_000_000;
    context.coinbase = coinbase;
    let block = OrderedBlock {
        context,
        txs: vec![hex!("02f86e830ae3e48001890100000000000000018252089400000000000000000000000000000000000000a50180c080a0a2a4af84f35e9725f611969dfaeb80af2ecb4deb7cf6ccf23cf7321b68de8531a01ca26df5b5f058fe9c8e77fecc6b0fef320393dc0008d0d1f7dc560f1ae45434").to_vec()],
    };
    let mut state = FlatState::default();
    let output = execute_block_over(
        &Sequential,
        &NoNatives,
        &mut state,
        &move |address| {
            (address == sender).then(|| AccountInfo {
                balance: U256::ONE << 90usize,
                ..Default::default()
            })
        },
        &block,
        &ChainSpec {
            chain_id: 713_700,
            spec: SpecId::AMSTERDAM,
            h_batch: None,
        },
    )
    .unwrap();
    let [receipt] = output.receipts.as_slice() else {
        panic!("expected one receipt, got {output:?}");
    };
    let vector = (
        u8::from(receipt.status),
        receipt.gas_used,
        output.gas_used,
        state.balance(&recipient).unwrap(),
        state.balance(&coinbase).unwrap(),
        receipt.logs.len(),
    );
    eprintln!(
        "status={} gas={} block_gas={} recipient={} coinbase={} logs={}",
        vector.0, vector.1, vector.2, vector.3, vector.4, vector.5
    );
    assert_eq!(
        vector,
        (
            1,
            21_000,
            21_000,
            U256::ONE,
            U256::from(387381625547900583957000u128),
            1
        )
    );
}

#[test]
fn empty_block_accepts_wide_base_fee() {
    let mut fee = [0; 32];
    fee[23] = 1;
    let state = FlatState::default();
    let absent = |_: Address| None;
    let result = plan_decoded(
        &Sequential,
        &NoNatives,
        state.view(),
        &absent,
        &wide_fee_context(fee),
        &[],
        &ChainSpec {
            chain_id: 713_715,
            spec: SpecId::AMSTERDAM,
            h_batch: None,
        },
    );
    assert!(result.is_ok(), "wide base fee was rejected: {result:?}");
}

#[test]
fn unprotected_legacy_transaction_invalidates_the_block() {
    let (raw, sender) = sign(TxLegacy {
        chain_id: None,
        nonce: 0,
        gas_price: 10,
        gas_limit: 21_000,
        to: TxKind::Call(address!("1111111111111111111111111111111111111111")),
        value: U256::from(100u64),
        input: Bytes::new(),
    });
    let mut state = FlatState::with_account(0, sender, U256::from(1_000_000u64), 0, Vec::new(), [])
        .expect("state");
    let before = state.clone();
    let chain = ChainSpec {
        chain_id: 713_715,
        spec: SpecId::AMSTERDAM,
        h_batch: Some(0),
    };
    let error = execute_block(&mut state, &block(vec![raw.clone()]), &chain).unwrap_err();
    assert!(
        matches!(
            &error,
            BlockError::InvalidTx { index: 0, reason: InvalidTx::Decode(reason), .. }
                if reason == "unprotected Ethereum transaction"
        ),
        "{error:?}"
    );
    assert_eq!(state.checksum(), before.checksum());
    assert!(admit(&raw, &chain, U256::ZERO).is_err());
}

#[test]
fn a_rejected_transaction_has_no_receipt() {
    let (raw, sender) = signed_transfer();
    let chain = ChainSpec {
        chain_id: 713_715,
        spec: SpecId::AMSTERDAM,
        h_batch: Some(0),
    };
    // Stale, then with too low a balance.
    for (nonce, balance) in [(1, 1_000_000u64), (0, 1)] {
        let mut state =
            FlatState::with_account(0, sender, U256::from(balance), nonce, Vec::new(), [])
                .expect("state");
        let output =
            execute_block(&mut state, &block(vec![raw.clone()]), &chain).expect("rejection");
        assert!(
            output.receipts.is_empty() && output.txs.is_empty(),
            "nonce {nonce}"
        );
    }
}

#[test]
fn a_stale_transaction_over_the_block_gas_is_refused_for_gas() {
    let (raw, sender) = signed_transfer();
    let mut state = FlatState::with_account(0, sender, U256::from(1_000_000u64), 1, Vec::new(), [])
        .expect("state");
    let mut block = block(vec![raw]);
    block.context.gas_limit = 20_999;
    let chain = ChainSpec {
        chain_id: 713_715,
        spec: SpecId::PRAGUE,
        h_batch: Some(0),
    };
    let output = execute_block(&mut state, &block, &chain).expect("rejection");
    assert!(output.receipts.is_empty());
    assert_eq!(output.rejected[0].refusal, Refusal::GasLimitReached);
}

#[test]
fn receipt_indices_skip_rejections_but_input_positions_do_not() {
    let (first, sender) = transfer_at(0);
    let (second, _) = transfer_at(1);
    let mut state =
        FlatState::with_account(0, sender, U256::from(1_000_000u64), 0, Vec::new(), []).unwrap();
    let chain = ChainSpec {
        chain_id: 713_715,
        spec: SpecId::AMSTERDAM,
        h_batch: Some(0),
    };
    let output = execute_block(
        &mut state,
        &block(vec![first.clone(), first, second]),
        &chain,
    )
    .unwrap();
    assert_eq!(output.txs, [0, 2]);
    assert_eq!(output.rejected.len(), 1);
    assert_eq!(output.receipts.len(), 2);
    let (a, b) = (&output.receipts[0], &output.receipts[1]);
    assert_eq!((a.tx_index, b.tx_index), (0, 1));
    assert_eq!(a.cumulative_gas_used, a.gas_used);
    assert_eq!(b.cumulative_gas_used, a.gas_used + b.gas_used);
    assert_eq!(output.gas_used, b.cumulative_gas_used);
}

#[test]
fn replayed_transaction_is_rejected_without_gas() {
    let (raw, sender) = signed_transfer();
    let mut state = FlatState::with_account(0, sender, U256::from(1_000_000u64), 0, Vec::new(), [])
        .expect("state");
    let block = block(vec![raw.clone(), raw]);
    let output = execute_block(
        &mut state,
        &block,
        &ChainSpec {
            chain_id: 713_715,
            spec: SpecId::AMSTERDAM,
            h_batch: Some(0),
        },
    )
    .expect("transfer");
    assert_eq!(output.receipts.len(), 1);
    assert!(output.receipts[0].status);
    assert_eq!(output.gas_used, output.receipts[0].gas_used);
    assert!(output
        .writes
        .windows(2)
        .all(|writes| writes[0].key <= writes[1].key));
    assert!(output
        .writes
        .iter()
        .all(|write| !matches!(write.value.as_deref(), Some(value) if value.is_empty())));
    assert_eq!(state.nonce(&sender).unwrap(), 1);
    assert_eq!(
        state
            .balance(&address!("1111111111111111111111111111111111111111").into_array())
            .unwrap(),
        U256::from(100)
    );
    assert_eq!(
        state.balance(&[0xd2; 20]).unwrap(),
        U256::from(output.receipts[0].gas_used as u128 * 8)
    );
}

#[test]
fn failed_creation_reports_its_contract_address() {
    let (raw, sender) = sign(TxEip1559 {
        chain_id: 713_715,
        nonce: 0,
        max_priority_fee_per_gas: 1,
        max_fee_per_gas: 10,
        gas_limit: 100_000,
        to: TxKind::Create,
        value: U256::ZERO,
        access_list: Default::default(),
        // PUSH1 0 PUSH1 0 REVERT
        input: Bytes::from_static(&[0x60, 0x00, 0x60, 0x00, 0xfd]),
    });
    let mut state = FlatState::new();
    let balance = U256::from(10_000_000u64).to_be_bytes::<32>().to_vec();
    state
        .apply(
            1,
            &[flat::Write {
                key: balance_key(&sender).to_vec(),
                value: Some(balance),
            }],
        )
        .expect("fund sender");
    let output = execute_block(
        &mut state,
        &block(vec![raw]),
        &ChainSpec {
            chain_id: 713_715,
            spec: SpecId::AMSTERDAM,
            h_batch: Some(0),
        },
    )
    .expect("creation");
    assert!(!output.receipts[0].status);
    assert_eq!(
        output.receipts[0].contract_address,
        Some(Address::from(sender).create(0).into_array())
    );
}

#[test]
fn accounts_without_state_read_as_funded() {
    let funded = U256::from(1u8) << 200;
    let (raw, sender) = signed_transfer();
    let mut state = FlatState::new();
    let output = execute_block_over(
        &Sequential,
        &NoNatives,
        &mut state,
        &move |_| Some(AccountInfo::from_balance(funded)),
        &block(vec![raw]),
        &ChainSpec {
            chain_id: 713_715,
            spec: SpecId::AMSTERDAM,
            h_batch: Some(0),
        },
    )
    .expect("transfer");
    assert!(output.receipts[0].status);
    let fee = U256::from(output.receipts[0].gas_used * 8);
    assert_eq!(
        state.balance(&sender).unwrap(),
        funded - fee - U256::from(100)
    );
    assert_eq!(
        state
            .balance(&address!("1111111111111111111111111111111111111111").into_array())
            .unwrap(),
        funded + U256::from(100)
    );
    assert_eq!(state.balance(&[0xd2; 20]).unwrap(), funded + fee);
}

#[test]
fn executing_from_the_same_pre_state_is_deterministic() {
    let (raw, sender) = signed_transfer();
    let initial = FlatState::with_account(0, sender, U256::from(1_000_000u64), 0, Vec::new(), [])
        .expect("state");
    let block = block(vec![raw]);
    let chain = ChainSpec {
        chain_id: 713_715,
        spec: SpecId::AMSTERDAM,
        h_batch: Some(0),
    };
    let mut first_state = initial.clone();
    let mut second_state = initial;
    let first = execute_block(&mut first_state, &block, &chain).expect("first");
    let second = execute_block(&mut second_state, &block, &chain).expect("second");
    assert_eq!(first, second);
    assert_eq!(first_state.entries(), second_state.entries());
    assert_eq!(first_state.checksum(), second_state.checksum());
}
