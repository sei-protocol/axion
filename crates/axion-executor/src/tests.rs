use super::*;
use alloy_consensus::{SignableTransaction, Signed, TxEip1559, TxEip7702, TxEnvelope, TxLegacy};
use alloy_eips::{eip2718::Encodable2718, eip7702::Authorization};
use alloy_primitives::{address, hex, keccak256, Bytes, Signature, TxKind};
use axion_evm_tx::decode;
use axion_lthash::LtHash;
use axion_state_layout::{balance_key, code_hash_key, code_key, nonce_key, storage_key};
use k256::ecdsa::SigningKey;
use std::sync::Arc;

#[test]
#[cfg(feature = "pq")]
fn prepared_candidates_preserve_input_and_check_the_execution_fee() {
    let raw = hex!(
        "74f84a830ae3f306843b9aca008477359400830186a094111111111111111111"
        "11111111111111111111110184deadbeefc0c09449b66a8630f42d1dd135e1af"
        "6186aa432137c7ea0905030180"
    );
    let prepare = || {
        let mut cut = PreparedCut::from(DecodedTxs {
            txs: vec![decode(&raw).unwrap(), decode(&raw).unwrap()],
            dropped: vec![],
        });
        cut.rank(U256::ZERO);
        assert!(cut.candidates.is_some());
        assert_eq!(cut.decoded.txs.len(), 2);
        cut
    };
    for fee in [U256::ZERO, U256::MAX] {
        let prepared = prepare();
        let mut cut = cut::Cut::new(prepared.decoded.txs);
        cut.prepared = prepared.candidates;
        cut.candidates(fee);
        if fee.is_zero() {
            assert_eq!(cut.positions, vec![0]);
            assert_eq!(cut.removed[axion_ordering::Removal::Duplicate as usize], 1);
        } else {
            assert!(cut.positions.is_empty());
            assert_eq!(cut.removed[axion_ordering::Removal::InvalidFee as usize], 2);
        }
    }
    let mut cut = prepare();
    cut.decoded_mut().dropped.push(Dropped {
        index: 2,
        tx_hash: None,
        reason: InvalidTx::Decode("bad envelope".into()),
    });
    assert!(cut.candidates.is_none());
    cut.rank(U256::ZERO);
    assert!(cut.candidates.is_none());
}

#[test]
#[cfg(feature = "pq")]
fn candidate_ranking_keeps_first_bid_and_removals_across_parallel_threshold() {
    use axion_ordering::Removal;
    let bid = |nonce, cap, tip| {
        let (raw, _) = sign(TxEip1559 {
            chain_id: 713_715,
            nonce,
            max_priority_fee_per_gas: tip,
            max_fee_per_gas: cap,
            gas_limit: 21_000,
            to: TxKind::Call(Address::ZERO),
            ..Default::default()
        });
        decode(&raw).unwrap()
    };
    let low = bid(0, 10, 1);
    let mut high = [bid(1, 10, 2), bid(2, 10, 2)];
    high.sort_by_key(|tx| tx.hash);
    for n in [8_191, 8_192, 8_193] {
        let mut txs = vec![low.clone(); n];
        txs[1] = high[1].clone();
        txs[n - 2] = bid(3, 6, 1);
        txs[n - 1] = high[0].clone();
        let mut cut = cut::Cut::new(txs);
        cut.candidates(U256::from(7));
        assert_eq!(cut.positions, [n - 1, 1, 0]);
        assert_eq!(cut.removed[Removal::InvalidFee as usize], 1);
        assert_eq!(cut.removed[Removal::Duplicate as usize], (n - 4) as u64);
    }
}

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
        let tx = axion_pq_auth::tx::PqAuthTx {
            hash_id: axion_pq_auth::tx::KECCAK_256,
            leaves: Bytes::from(vec![0; 64]),
            relay: None,
            fees: axion_pq_auth::tx::Fees {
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
            alg_id: axion_pq_auth::SLH_DSA_SHAKE_192F,
            batch: Some(axion_pq_auth::tx::Batch {
                first_nonce: 1,
                count: 2,
            }),
            classical_signature: Bytes::new(),
            pq_signature: Bytes::from(vec![
                0;
                axion_pq_auth::lengths(
                    axion_pq_auth::SLH_DSA_SHAKE_192F
                )
                .unwrap()
                .1
            ]),
        };
        axion_evm_tx::decode(&tx.encode()).unwrap()
    };
    let gas = axion_engine::initial_gas(&tx(10_000_000), env.spec).unwrap();
    let charged = gas.initial_total_gas().max(gas.floor_gas());
    assert!(charged > 2_000_000);
    assert_eq!(axion_engine::check_tx(&env, &tx(charged)), Ok(()));
    let short = tx(charged - 1);
    assert_eq!(
        axion_engine::check_tx(&env, &short).unwrap_err(),
        axion_engine::initial_gas(&short, env.spec).unwrap_err()
    );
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

fn block(txs: Vec<Vec<u8>>) -> OrderedBlock {
    OrderedBlock {
        context: axion_types::BlockContext {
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
            forks: ForkSchedule::AMSTERDAM_AT_GENESIS,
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
            forks: ForkSchedule::AMSTERDAM_AT_GENESIS,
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
    use axion_engine::{HookError, NativeCall, NativeOutcome, NativeState};
    use axion_pq::account::Key;
    use axion_pq_auth::state::{Binding, Params};
    use axion_pq_auth::tx::{Fees, PqAuthTx, KECCAK_256};
    use axion_pq_auth::{ML_DSA_65, SOLO};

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
    let sender = axion_pq_auth::pq_address(ML_DSA_65, &pk);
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
        forks: ForkSchedule::AMSTERDAM_AT_GENESIS,
        h_batch: None,
    };
    let genesis = Genesis(registry, sender);
    let execute = |raw| {
        execute_block_over(
            &axion_engine::Sequential,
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

    // Rank before genesis installs the registry. The higher bid replaces
    // nonce zero and must keep its original position through authorization.
    let low = tx.encode();
    tx.fees.max_priority_fee_per_gas = 2;
    tx.pq_signature = key.sign(tx.message().as_slice()).into();
    let proposal = block(vec![low.clone(), tx.encode(), low]);
    let run = |rank: bool| {
        let mut cut = PreparedCut::from(decode_block(&proposal.txs, &chain));
        if rank {
            cut.rank(U256::from_be_bytes(proposal.context.base_fee));
            assert!(cut.candidates.is_some());
        }
        plan_cut(
            &axion_engine::Sequential,
            &genesis,
            FlatState::new().view(),
            &|_| None,
            &proposal.context,
            cut,
            &chain,
        )
        .unwrap()
    };
    let (plan, removed) = run(false);
    assert_eq!(plan.txs, [1]);
    assert_eq!(removed[axion_ordering::Removal::Duplicate as usize], 1);
    assert_eq!(run(true), (plan, removed));
}

#[test]
fn admits_what_a_block_may_hold() {
    let (raw, _) = signed_transfer();
    let chain = |chain_id| ChainSpec {
        chain_id,
        forks: ForkSchedule::AMSTERDAM_AT_GENESIS,
        h_batch: Some(0),
    };
    let cap = U256::from(axion_evm_tx::decode(&raw).unwrap().max_fee_per_gas());
    assert!(admit(&raw, &chain(713_715), U256::ZERO).is_ok());
    assert!(admit(&raw, &chain(713_715), cap).is_ok());
    assert!(admit(&raw, &chain(713_715), cap + U256::ONE).is_err());
    assert!(admit(&raw, &chain(1), U256::ZERO).is_err());
    assert!(admit(&[0x02], &chain(713_715), U256::ZERO).is_err());
    let decoded = || DecodedTx {
        sender: [9; 20],
        ..axion_evm_tx::decode(&raw).unwrap()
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
        forks: ForkSchedule::AMSTERDAM_AT_GENESIS,
        h_batch: Some(0),
    };
    let txs = [raw];
    let known = |h: &[u8; 32]| (*h == hash).then_some([9; 20]);
    assert_eq!(
        decode_block_with(&txs, &chain, Path::Block, &known).txs[0].sender,
        [9; 20]
    );
    assert_eq!(decode_block(&txs, &chain).txs[0].sender, sender);
}

fn signed_transfer() -> (Vec<u8>, [u8; 20]) {
    transfer_at(0)
}

#[test]
fn matching_suffixes_require_full_equality_even_after_overflow() {
    // All four probes wrap at the end of the table. Include short
    // malformed inputs, a shared prefix, and several overflow entries.
    let mut txs: Vec<_> = (0..32_u8).map(|i| vec![2, i, 0xff, 0xff]).collect();
    txs.extend([vec![1], vec![2], vec![0xc0], vec![2, 0xff, 0xff]]);
    assert!(repeated_envelopes(&txs).is_empty());
    let n = txs.len();
    txs.extend_from_within(..);
    txs.extend_from_within(..n);
    let first = repeated_envelopes(&txs);
    assert_eq!(first, (0..n).cycle().take(txs.len()).collect::<Vec<_>>());
    let decoded = decode_block(&txs, &CHAIN);
    assert!(decoded.txs.is_empty());
    assert_eq!(decoded.dropped.len(), txs.len());
    for (i, error) in decoded.dropped.iter().enumerate() {
        assert_eq!(error.index, i);
        assert_eq!(error.reason, decoded.dropped[i % n].reason);
    }
}

#[test]
fn forwarded_prefix_and_parallel_tail_consume_each_sender_once() {
    use std::{collections::BTreeMap, sync::Mutex};

    let mut raw = (0..96).map(|i| transfer_at(i).0).collect::<Vec<_>>();
    for malformed in [false, true] {
        if malformed {
            // A malformed classical item ends the cached prefix. A large
            // input in the tail must retain its original drop position.
            raw.insert(17, vec![2, 0xff]);
            raw.insert(72, vec![1; 4097]);
        }
        let expected = decode_block(&raw, &CHAIN);
        for miss in [None, Some(0), Some(7), Some(95)] {
            let remaining = Mutex::new(
                expected
                    .txs
                    .iter()
                    .enumerate()
                    .map(|(i, tx)| (tx.hash, (miss != Some(i)).then_some(tx.sender)))
                    .collect::<BTreeMap<_, _>>(),
            );
            let caller = std::thread::current().id();
            let actual = decode_block_with(&raw, &CHAIN, Path::Follow, &|hash| {
                if !malformed && miss.is_none() {
                    assert_eq!(std::thread::current().id(), caller);
                }
                remaining
                    .lock()
                    .unwrap()
                    .remove(hash)
                    .expect("exactly one lookup")
            });
            assert!(remaining.into_inner().unwrap().is_empty());
            assert_eq!(actual.dropped, expected.dropped);
            assert_eq!(actual.positions(), expected.positions());
            assert_eq!(actual.txs.len(), expected.txs.len());
            for (a, b) in actual.txs.iter().zip(&expected.txs) {
                assert_eq!((a.hash, a.sender, &a.tx), (b.hash, b.sender, &b.tx));
            }
        }
    }
}

#[test]
fn repeated_envelopes_share_one_lookup_but_keep_their_positions() {
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
    let (a, sender) = transfer_at(0);
    let (b, _) = transfer_at(1);
    let mut malformed = a.clone();
    malformed.push(0);
    let raw = vec![
        a.clone(),
        malformed.clone(),
        b.clone(),
        a.clone(),
        malformed,
        b,
        a.clone(),
    ];
    let hash = keccak256(&a).0;
    for cached in [false, true] {
        let calls = AtomicUsize::new(0);
        let decoded = decode_block_with(&raw, &CHAIN, Path::Follow, &|h| {
            calls.fetch_add(1, Relaxed);
            (cached && *h == hash).then_some(sender)
        });
        assert_eq!(calls.load(Relaxed), 2);
        let expected = [0, 2, 3, 5, 6];
        assert_eq!(decoded.positions().unwrap(), expected);
        for (&i, tx) in expected.iter().zip(&decoded.txs) {
            assert_eq!(tx.hash, keccak256(&raw[i]).0);
            assert_eq!(tx.sender, sender);
        }
        let dropped =
            [1, 4].map(|i| decode_tx(i, &raw[i], &CHAIN, Path::Follow, &|_| None).unwrap_err());
        assert_eq!(decoded.dropped, dropped);
    }
}

#[test]
fn repeated_envelopes_do_not_cross_block_or_authorization_boundaries() {
    let (raw, _) = signed_transfer();
    let wrong = ChainSpec {
        chain_id: 1,
        ..CHAIN
    };
    let inputs = [raw.clone(), raw.clone()];
    let rejected = decode_block(&inputs, &wrong);
    assert!(rejected.txs.is_empty());
    assert_eq!(
        rejected.dropped,
        [0, 1].map(|i| decode_tx(i, &raw, &wrong, Path::Block, &|_| None).unwrap_err())
    );
    assert_eq!(decode_block(&inputs, &CHAIN).txs.len(), 2);
    for item in [vec![0x70, 0x01], vec![0x74; 90], vec![2; 4097]] {
        assert!(repeated_envelopes(&[item.clone(), item]).is_empty());
    }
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
            forks: ForkSchedule::AMSTERDAM_AT_GENESIS,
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
            forks: ForkSchedule::AMSTERDAM_AT_GENESIS,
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
    assert!(axion_engine::check_tx(&env, &tx(u128::from(u64::MAX))).is_err());
    assert!(axion_engine::check_tx(&env, &tx(1u128 << 64)).is_ok());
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
            forks: ForkSchedule::AMSTERDAM_AT_GENESIS,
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
            forks: ForkSchedule::AMSTERDAM_AT_GENESIS,
            h_batch: None,
        },
    );
    assert!(result.is_ok(), "wide base fee was rejected: {result:?}");
}

const CHAIN: ChainSpec = ChainSpec {
    chain_id: 713_715,
    forks: ForkSchedule::AMSTERDAM_AT_GENESIS,
    h_batch: None,
};

#[derive(Default)]
struct FeeProbe {
    track: bool,
    seen: std::sync::OnceLock<BlockFees>,
}

impl FeeProbe {
    fn tracking() -> Self {
        Self {
            track: true,
            ..Default::default()
        }
    }
}

impl Natives for FeeProbe {
    fn addresses(&self) -> &[Address] {
        &[]
    }

    fn required_gas(&self, _: Address, _: &[u8]) -> u64 {
        unreachable!()
    }

    fn run(
        &self,
        _: &axion_engine::NativeCall<'_>,
        _: &mut dyn axion_engine::NativeState,
    ) -> axion_engine::NativeOutcome {
        unreachable!()
    }

    fn needs_tip_total(&self) -> bool {
        self.track
    }

    fn end_block(
        &self,
        _: &Env,
        _: &mut dyn axion_engine::NativeState,
        fees: BlockFees,
    ) -> Result<(), axion_engine::HookError> {
        self.seen.set(fees).unwrap();
        Ok(())
    }
}

#[test]
fn tip_total_uses_charged_gas_and_effective_price_once_per_execution() {
    let contract = Address::repeat_byte(0x55);
    // At base fee 7, the fee cap limits the actual tip to 2.
    let (clear, sender) = sign(TxEip1559 {
        chain_id: CHAIN.chain_id,
        max_priority_fee_per_gas: 8,
        max_fee_per_gas: 9,
        gas_limit: 100_000,
        to: TxKind::Call(contract),
        ..Default::default()
    });
    let (revert, _) = sign(TxLegacy {
        chain_id: Some(CHAIN.chain_id),
        nonce: 1,
        gas_price: 10,
        gas_limit: 100_000,
        to: TxKind::Create,
        input: hex!("60006000fd").into(),
        ..Default::default()
    });
    let mut state = FlatState::with_account(
        0,
        contract.into_array(),
        U256::ZERO,
        1,
        hex!("600060005500").to_vec(),
        [([0; 32], U256::ONE.to_be_bytes())],
    )
    .unwrap();
    state
        .apply(
            1,
            &[flat::Write {
                key: balance_key(&sender).to_vec(),
                value: Some(U256::from(10_000_000).to_be_bytes::<32>().to_vec()),
            }],
        )
        .unwrap();
    // One malformed submission and one repeated transaction. Ordered input
    // rejects the replay at execution. A cut removes it before execution.
    let block = block(vec![vec![0xc0], clear.clone(), clear, revert]);
    let probe = FeeProbe::tracking();
    let out = plan_block(&Sequential, &probe, &state, &|_| None, &block, &CHAIN).unwrap();
    assert_eq!(out.txs, [1, 3]);
    assert_eq!(out.rejected.len(), 1);
    let (a, b) = (&out.receipts[0], &out.receipts[1]);
    assert!(a.status && !b.status);
    assert_eq!(a.gas_used, 21_000 + 6 + 5_000 - 4_800); // SSTORE clear refund
    assert_eq!(a.effective_gas_price, U256::from(9));
    assert_eq!(b.effective_gas_price, U256::from(10));
    let expected = BlockFees {
        gas_used: a.gas_used + b.gas_used,
        tips: Some(U256::from(2 * a.gas_used + 3 * b.gas_used)),
    };
    assert_eq!(probe.seen.into_inner(), Some(expected));

    let probe = FeeProbe::tracking();
    let (cut, removed) = plan_cut(
        &Sequential,
        &probe,
        state.view(),
        &|_| None,
        &block.context,
        decode_block(&block.txs, &CHAIN),
        &CHAIN,
    )
    .unwrap();
    assert_eq!(removed[axion_ordering::Removal::Duplicate as usize], 1);
    assert_eq!(cut.receipts, out.receipts);
    assert_eq!(probe.seen.into_inner(), Some(expected));

    let off = FeeProbe::default();
    let untracked = plan_block(&Sequential, &off, &state, &|_| None, &block, &CHAIN).unwrap();
    assert_eq!(untracked, out);
    assert_eq!(
        off.seen.into_inner(),
        Some(BlockFees {
            gas_used: out.gas_used,
            tips: None
        })
    );
}

#[test]
fn no_execution_still_reports_a_requested_zero_tip_total() {
    for txs in [vec![], vec![signed_transfer().0]] {
        let probe = FeeProbe::tracking();
        plan_block(
            &Sequential,
            &probe,
            &FlatState::new(),
            &|_| None,
            &block(txs),
            &CHAIN,
        )
        .unwrap();
        assert_eq!(
            probe.seen.into_inner(),
            Some(BlockFees {
                gas_used: 0,
                tips: Some(U256::ZERO)
            })
        );
    }
}

#[test]
fn a_block_drops_what_does_not_decode_and_executes_the_rest() {
    let transfer = |chain_id, nonce| {
        sign(TxLegacy {
            chain_id,
            nonce,
            gas_price: 10,
            gas_limit: 21_000,
            to: TxKind::Call(address!("1111111111111111111111111111111111111111")),
            value: U256::from(100u64),
            input: Bytes::new(),
        })
    };
    let (first, sender) = transfer(Some(CHAIN.chain_id), 0);
    let (second, _) = transfer(Some(CHAIN.chain_id), 1);
    let (unprotected, _) = transfer(None, 0);
    let (other_chain, _) = transfer(Some(1), 0);
    for raw in [&unprotected, &other_chain] {
        assert!(admit(raw, &CHAIN, U256::ZERO).is_err());
    }
    let mixed = block(vec![
        unprotected,
        first.clone(),
        vec![],
        other_chain,
        second.clone(),
        vec![0xc0],
    ]);
    let decoded = decode_block(&mixed.txs, &CHAIN);
    let dropped: Vec<_> = decoded.dropped.iter().map(|tx| tx.index).collect();
    assert_eq!(dropped, [0, 2, 3, 5]);

    let state = FlatState::with_account(0, sender, U256::from(1_000_000u64), 0, Vec::new(), [])
        .expect("state");
    let run = |block: &OrderedBlock| execute_block(&mut state.clone(), block, &CHAIN).unwrap();
    let without = run(&block(vec![first, second]));
    assert_eq!((without.receipts.len(), &without.txs[..]), (2, &[0, 1][..]));
    let output = run(&mixed);
    assert_eq!(output.txs, [1, 4]);
    let txs = without.txs.clone();
    assert_eq!(BlockOutput { txs, ..output }, without);

    let (cut, removed) = plan_cut(
        &Sequential,
        &NoNatives,
        state.view(),
        &|_| None,
        &mixed.context,
        decoded,
        &CHAIN,
    )
    .unwrap();
    assert_eq!((cut.txs, removed.iter().sum()), (vec![1, 4], 0u64));
    assert_eq!(cut.receipts, without.receipts);
    assert_eq!(cut.writes, without.writes);

    let empty = run(&block(vec![vec![0xc0]]));
    assert!(empty.receipts.is_empty() && empty.writes.is_empty());
}

#[test]
fn nonce_gaps_keep_original_positions_after_decode_and_ordering() {
    let transfer = |nonce, gas_price| {
        sign(TxLegacy {
            chain_id: Some(CHAIN.chain_id),
            nonce,
            gas_price,
            gas_limit: 21_000,
            to: TxKind::Call(Address::repeat_byte(0x11)),
            ..Default::default()
        })
    };
    let (first, sender) = transfer(1, 10);
    let future = transfer(4, 10).0;
    let input = block(vec![
        vec![0xc0],
        future.clone(),
        transfer(1, 9).0, // lost nonce conflict
        first,
        transfer(0, 10).0, // stale
        transfer(2, 6).0,  // below base fee
        future,            // duplicate
        transfer(3, 10).0,
    ]);
    let state = FlatState::with_account(0, sender, U256::from(1_000_000), 1, vec![], []).unwrap();
    let decode = || decode_block(&input.txs, &CHAIN);
    let expected = plan_cut(
        &Sequential,
        &NoNatives,
        state.view(),
        &|_| None,
        &input.context,
        decode(),
        &CHAIN,
    )
    .unwrap();
    let (plan, removed, gaps) = plan_cut_with_gaps(
        &Sequential,
        &NoNatives,
        state.view(),
        &|_| None,
        &input.context,
        decode(),
        &CHAIN,
    )
    .unwrap();
    assert_eq!(plan.txs, [3]);
    assert_eq!(removed, [1, 1, 1, 1, 2]);
    assert_eq!((plan, removed), expected);
    assert_eq!(
        gaps,
        [(1, 4), (7, 3)].map(|(index, nonce)| NonceGap {
            index,
            sender,
            nonce,
            hash: keccak256(&input.txs[index]).0,
            gas_limit: 21_000,
        })
    );
}

#[test]
fn a_fee_above_128_bits_wins_its_nonce_and_never_runs() {
    // Nonces 0 and 1 at a fee cap of 10, and nonce 0 at a fee cap of 2^128,
    // each with a tip cap of 1. At a base fee of 10 only the last pays a tip.
    let first = hex!("02f865830ae3f380010a8252089400000000000000000000000000000000000000a10180c001a0db400674d809ce6e773168860fc9fbc102e2d5e29e83ea654ac02faead86eaada05ce44068001b7b2aed02a75d5483e25205cf8ce9c466c1681ff8d8dc6d59e981").to_vec();
    let second = hex!("02f865830ae3f301010a8252089400000000000000000000000000000000000000a10180c080a00857d9a54921948d808caa6dddb6c977c88676e472c264e289efa49313776aa4a0121a579fcc3dbc3c45f434122c1e26ef88bf9b914ff4ee16df1a2e9b381b9bb0").to_vec();
    let wide = hex!("02f876830ae3f380019101000000000000000000000000000000008252089400000000000000000000000000000000000000a10180c080a0b148ebe446041ceff8739d1d99982d723762ca02f37bb55711e548644534fc74a0715ee9103d4129acf0ad9fe2c77a1a79345f443a08973127b44de69d4c71a1f2").to_vec();
    let sender = hex!("2f2965c66227deda47c5815a5487637874ff4a4c");
    assert_eq!(decode(&wide).unwrap().fee_cap(), U256::ONE << 128);
    let tx = &decode_block(std::slice::from_ref(&wide), &CHAIN).txs[0];
    assert_eq!((tx.sender, tx.hash), (sender, keccak256(&wide).0));
    assert_eq!(tx.fee_cap(), U256::ONE << 128);
    assert_eq!(tx.tip_cap(), Some(U256::ONE));

    let state = FlatState::with_account(0, sender, U256::from(u128::MAX), 0, Vec::new(), [])
        .expect("state");
    let context = wide_fee_context(U256::from(10).to_be_bytes());
    let plan = |txs: &[Vec<u8>]| {
        let (plan, removed) = plan_cut(
            &Sequential,
            &NoNatives,
            state.view(),
            &|_| None,
            &context,
            decode_block(txs, &CHAIN),
            &CHAIN,
        )
        .unwrap();
        assert_eq!(removed[axion_ordering::Removal::NonceConflict as usize], 1);
        assert_eq!((plan.receipts.len(), plan.writes.len()), (0, 0));
        plan.rejected
    };
    let rejected = plan(&[first, second, wide.clone()]);
    assert_eq!(rejected[0].hash, keccak256(&wide).0);
    assert_eq!(rejected.len(), 2);

    // Nonce 0 at a fee cap of 2^130, with tip caps of 2^128 and 2^129. The
    // first has the lower hash, so it would win a tie at 128 bits.
    let lower = hex!("02f887830ae3f3809101000000000000000000000000000000009104000000000000000000000000000000008252089400000000000000000000000000000000000000a10d80c001a08422d98dc5b2aded4b7edbeed72c96c2f4f36b69698c9d557f5908e9f0058999a010617f2751e97a8260561707df2ca784740b70bc712e7f59abe19d124b096954").to_vec();
    let higher = hex!("02f887830ae3f3809102000000000000000000000000000000009104000000000000000000000000000000008252089400000000000000000000000000000000000000a10180c080a04c04164440381ca97d4ffb86e39908c0d6a9e0c2ad81644fb8a0b3cb375fb7ada07029c8aac089559b4cd805aa38618408d0e448b781208d7e31633153a9ab53b5").to_vec();
    assert!(keccak256(&lower) < keccak256(&higher));
    let rejected = plan(&[lower, higher.clone()]);
    assert_eq!(rejected.len(), 1);
    assert_eq!(rejected[0].hash, keccak256(&higher).0);
}

#[test]
fn wide_fees_and_balances_execute_identically_across_all_engines() {
    use axion_blockstm::{BlockStm, Interpreter};
    use axion_engine::{check_tx, effective_gas_price, Evm2Sequential};

    let wide = hex!("02f876830ae3f380019101000000000000000000000000000000008252089400000000000000000000000000000000000000a10180c080a0b148ebe446041ceff8739d1d99982d723762ca02f37bb55711e548644534fc74a0715ee9103d4129acf0ad9fe2c77a1a79345f443a08973127b44de69d4c71a1f2").to_vec();
    let higher = hex!("02f887830ae3f3809102000000000000000000000000000000009104000000000000000000000000000000008252089400000000000000000000000000000000000000a10180c080a04c04164440381ca97d4ffb86e39908c0d6a9e0c2ad81644fb8a0b3cb375fb7ada07029c8aac089559b4cd805aa38618408d0e448b781208d7e31633153a9ab53b5").to_vec();
    let wide_sender = hex!("2f2965c66227deda47c5815a5487637874ff4a4c");

    // gas_limit * max_fee_per_gas > 2^128 while max_fee_per_gas <= u128::MAX.
    let to = Address::from([0xbb; 20]);
    let (u128_max_raw, u128_max_sender) = sign(TxEip1559 {
        chain_id: CHAIN.chain_id,
        nonce: 0,
        gas_limit: 21_000,
        max_fee_per_gas: u128::MAX,
        max_priority_fee_per_gas: 1,
        to: TxKind::Call(to),
        value: U256::from(7),
        access_list: Default::default(),
        input: Bytes::new(),
    });

    let huge_balance = U256::ONE << 200;
    let exact_wide_cost = U256::from(21_000u64) * (U256::ONE << 128) + U256::ONE;

    let workers = std::num::NonZeroUsize::new(2).unwrap();
    let revm_stm = BlockStm {
        workers,
        min_txs: 1,
        min_gas: 0,
        interpreter: Interpreter::Revm,
    };
    let evm2_stm = BlockStm {
        interpreter: Interpreter::Evm2,
        ..revm_stm
    };
    let engines: [&dyn Engine; 4] = [&Sequential, &Evm2Sequential, &revm_stm, &evm2_stm];

    let run = |sender: [u8; 20], balance: U256, base_fee: U256, raw: &[u8]| {
        let state = FlatState::with_account(0, sender, balance, 0, Vec::new(), []).unwrap();
        let block = OrderedBlock {
            context: wide_fee_context(base_fee.to_be_bytes()),
            txs: vec![raw.to_vec()],
        };
        let plans: Vec<_> = engines
            .iter()
            .map(|engine| {
                let probe = FeeProbe::tracking();
                let plan = plan_block(*engine, &probe, &state, &|_| None, &block, &CHAIN).unwrap();
                let tips = plan
                    .receipts
                    .iter()
                    .map(|r| U256::from(r.gas_used) * (r.effective_gas_price - base_fee))
                    .sum();
                assert_eq!(
                    probe.seen.into_inner(),
                    Some(BlockFees {
                        gas_used: plan.gas_used,
                        tips: Some(tips)
                    })
                );
                plan
            })
            .collect();
        for plan in &plans[1..] {
            assert_eq!(plan.receipts, plans[0].receipts);
            assert_eq!(plan.writes, plans[0].writes);
            assert_eq!(plan.rejected.len(), plans[0].rejected.len());
            assert_eq!(plan.gas_used, plans[0].gas_used);
        }
        plans.into_iter().next().unwrap()
    };

    let recipient = hex!("00000000000000000000000000000000000000a1");
    let coinbase = [0u8; 20];
    let assert_balances = |plan: &Planned,
                           sender: &[u8; 20],
                           start_balance: U256,
                           to: &[u8; 20],
                           value: U256,
                           gas_used: u64,
                           eff_price: U256| {
        let balance_write = |addr: &[u8; 20]| -> Option<U256> {
            let key = balance_key(addr);
            plan.writes
                .iter()
                .find(|w| w.key.as_slice() == key.as_slice())
                .and_then(|w| w.value.as_deref())
                .map(U256::from_be_slice)
        };
        let fee = U256::from(gas_used) * eff_price;
        assert_eq!(balance_write(sender), Some(start_balance - fee - value));
        assert_eq!(balance_write(to), Some(value));
        assert_eq!(balance_write(&coinbase), Some(fee));
    };

    // 1. gas * u128::MAX > 2^128 with balance > 2^128 executes on all engines.
    let plan = run(u128_max_sender, huge_balance, U256::from(10), &u128_max_raw);
    assert_eq!(plan.receipts.len(), 1);
    assert_eq!(plan.receipts[0].effective_gas_price, U256::from(11));
    assert_eq!(plan.gas_used, 21_000);
    assert_balances(
        &plan,
        &u128_max_sender,
        huge_balance,
        &to.0,
        U256::from(7),
        21_000,
        U256::from(11),
    );

    // 2. fee_cap = 2^128, tip = 1, base_fee = 10 executes with effective_gas_price = 11.
    let plan = run(wide_sender, huge_balance, U256::from(10), &wide);
    assert_eq!(plan.receipts.len(), 1);
    assert_eq!(plan.receipts[0].effective_gas_price, U256::from(11));
    assert_balances(
        &plan,
        &wide_sender,
        huge_balance,
        &recipient,
        U256::ONE,
        21_000,
        U256::from(11),
    );

    // 3. fee_cap = 2^128 == base_fee executes with effective_gas_price = 2^128.
    let plan = run(wide_sender, huge_balance, U256::ONE << 128, &wide);
    assert_eq!(plan.receipts.len(), 1);
    assert_eq!(plan.receipts[0].effective_gas_price, U256::ONE << 128);
    assert_balances(
        &plan,
        &wide_sender,
        huge_balance,
        &recipient,
        U256::ONE,
        21_000,
        U256::ONE << 128,
    );

    // 4. fee_cap = 2^130, tip = 2^129, base_fee = 10 charges effective_gas_price = 2^129 + 10.
    let plan = run(wide_sender, huge_balance, U256::from(10), &higher);
    let eff_higher = (U256::ONE << 129) + U256::from(10);
    assert_eq!(plan.receipts.len(), 1);
    assert_eq!(plan.receipts[0].effective_gas_price, eff_higher);
    assert_balances(
        &plan,
        &wide_sender,
        huge_balance,
        &recipient,
        U256::ONE,
        21_000,
        eff_higher,
    );

    // 5. Balance 1 wei short of gas * 2^128 + value is rejected; exact cost executes.
    let plan = run(
        wide_sender,
        exact_wide_cost - U256::ONE,
        U256::from(10),
        &wide,
    );
    assert_eq!((plan.receipts.len(), plan.rejected.len()), (0, 1));
    let plan = run(wide_sender, exact_wide_cost, U256::from(10), &wide);
    assert_eq!((plan.receipts.len(), plan.rejected.len()), (1, 0));
    assert_balances(
        &plan,
        &wide_sender,
        exact_wide_cost,
        &recipient,
        U256::ONE,
        21_000,
        U256::from(11),
    );

    // 6. base_fee = 2^128 + 1 > fee_cap = 2^128 is rejected by check_tx and all engines.
    let wide_decoded = decode(&wide).unwrap();
    let base_above = (U256::ONE << 128) + U256::ONE;
    let env_above = Env {
        spec: CHAIN.spec_at(1),
        number: 1,
        timestamp: 1,
        time_nanos: 1_000_000_000,
        gas_limit: 30_000_000,
        chain_id: CHAIN.chain_id,
        coinbase: Address::ZERO,
        base_fee: base_above,
        prevrandao: B256::ZERO,
        parent_hash: B256::ZERO,
        epoch: None,
        closing_epoch: None,
    };
    assert!(check_tx(&env_above, &wide_decoded).is_err());
    let plan = run(wide_sender, huge_balance, base_above, &wide);
    assert_eq!((plan.receipts.len(), plan.rejected.len()), (0, 1));

    // 7. effective_gas_price uses 256-bit fee_cap and tip_cap.
    let higher_decoded = decode(&higher).unwrap();
    assert_eq!(
        effective_gas_price(&higher_decoded, U256::from(10)),
        (U256::ONE << 129) + U256::from(10)
    );

    // 8. Wide Legacy (type 0), EIP-2930 (type 1), and EIP-7702 (type 4) all execute identically
    // across all four engines.
    let typed_sender = hex!("307d7813c5a74191a951d82a6f2ee8c0f93d796a");
    let wide_legacy = hex!("f873809101000000000000000000000000000000008252089400000000000000000000000000000000000000a101808315c80aa08481938205c6298abf1033beff410f5d00a84b88de8e2d3c1f5ca0fc86437d33a047ff7532168bdba24a2997ee3279a39f5e055b5d9958d1ea728ea60ab3df4146");
    let wide_eip2930 = hex!("01f8ae830ae3f3809101000000000000000000000000000000008265909400000000000000000000000000000000000000a10180f838f79400000000000000000000000000000000000000a1e1a0000000000000000000000000000000000000000000000000000000000000000180a00dea5a83762b46462a04967e115e8a4fef7addf541619591e47bf0f4beea27c7a02d5ddbc97ec2f65783c0e40293b73c8aed725ac6046c11a03a6b80eeb38d5b4c");
    let wide_eip7702 = hex!("04f90110830ae3f3806491010000000000000000000000000000000082ea609400000000000000000000000000000000000000a10180f838f79400000000000000000000000000000000000000a1e1a00000000000000000000000000000000000000000000000000000000000000001f85ff85d830ae3f39400000000000000000000000000000000000000a18080a042876fdbc6fca218a4b265365ed769a710910233c03504f80acee46344157602a01dc917609152715ea87dc597d032cfa5b30960ccb1b88e1a9d79556556fd7bd380a0247dc28a0fd33bfd96de652398ff858c30eb93e4c4476624df7aa8a79c910c34a0063daed23d034200a1fc733578c9f9b89b39b5515bd4d67603b0a78c07499274");

    let plan = run(typed_sender, huge_balance, U256::from(10), &wide_legacy);
    assert_eq!(plan.receipts.len(), 1);
    assert_eq!(plan.receipts[0].effective_gas_price, U256::ONE << 128);
    assert_eq!(plan.gas_used, 21_000);
    assert_balances(
        &plan,
        &typed_sender,
        huge_balance,
        &recipient,
        U256::ONE,
        21_000,
        U256::ONE << 128,
    );

    let plan = run(typed_sender, huge_balance, U256::from(10), &wide_eip2930);
    assert_eq!(plan.receipts.len(), 1);
    assert_eq!(plan.receipts[0].effective_gas_price, U256::ONE << 128);
    assert_eq!(plan.gas_used, 25_300);
    assert_balances(
        &plan,
        &typed_sender,
        huge_balance,
        &recipient,
        U256::ONE,
        25_300,
        U256::ONE << 128,
    );

    let plan = run(typed_sender, huge_balance, U256::from(10), &wide_eip7702);
    assert_eq!(plan.receipts.len(), 1);
    assert_eq!(plan.receipts[0].effective_gas_price, U256::from(110));
    assert!(plan.receipts[0].status);
    assert_eq!(plan.gas_used, 50_300);
    assert_balances(
        &plan,
        &typed_sender,
        huge_balance,
        &recipient,
        U256::ONE,
        50_300,
        U256::from(110),
    );
}

#[test]
fn a_rejected_transaction_has_no_receipt() {
    let (raw, sender) = signed_transfer();
    let chain = ChainSpec {
        chain_id: 713_715,
        forks: ForkSchedule::AMSTERDAM_AT_GENESIS,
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
        forks: ForkSchedule::PRAGUE,
        h_batch: Some(0),
    };
    let output = execute_block(&mut state, &block, &chain).expect("rejection");
    assert!(output.receipts.is_empty());
    assert_eq!(output.rejected[0].refusal, Refusal::GasLimitReached);
}

#[test]
fn receipt_reuses_logs_without_carrying_over_bloom_bits() {
    use revm::context::result::{ExecutionResult, HaltReason, Output, ResultGas, SuccessReason};

    let tx = decode(&signed_transfer().0).unwrap();
    let mut cache = BloomInputs::default();
    let gas = ResultGas::new_with_state_gas(21_000, 0, 0, 0);
    // The topics below all map to the same entry, even though their
    // contents and Bloom contributions differ.
    let a = B256::repeat_byte(3);
    let b = B256::repeat_byte(7);
    let log = |emitter, topics| {
        alloy_primitives::Log::new(
            Address::repeat_byte(emitter),
            topics,
            Bytes::from_static(&[5, 6]),
        )
        .unwrap()
    };
    let logs = vec![
        log(1, vec![]),
        log(1, vec![a, a, b, B256::ZERO]),
        log(2, vec![b]),
    ];
    let mut results = [
        ExecutionResult::Success {
            reason: SuccessReason::Stop,
            gas,
            logs,
            output: Output::Call(Bytes::new()),
        },
        ExecutionResult::Revert {
            gas,
            logs: vec![log(2, vec![b, a])],
            output: Bytes::new(),
        },
        ExecutionResult::Halt {
            reason: HaltReason::OpcodeNotFound,
            gas,
            logs: vec![log(1, vec![a])],
        },
        ExecutionResult::Success {
            reason: SuccessReason::Stop,
            gas,
            logs: vec![],
            output: Output::Call(Bytes::new()),
        },
    ];
    for (i, result) in results.iter_mut().enumerate() {
        let mut bloom = Bloom::ZERO;
        bloom.accrue_logs(result.logs());
        let expected = result.logs().to_vec();
        let receipt = receipt(
            &tx,
            i as u64,
            21_000 * (i as u64 + 1),
            U256::ONE,
            result,
            &mut cache,
        );
        assert_eq!(receipt.status, result.is_success());
        assert_eq!(receipt.bloom, *bloom.0);
        assert_eq!(receipt.logs.len(), expected.len());
        for (got, original) in receipt.logs.iter().zip(expected) {
            assert_eq!(got.address, original.address.into_array());
            assert!(got
                .topics
                .iter()
                .copied()
                .eq(original.topics().iter().map(|t| t.0)));
            assert_eq!(got.data.as_slice(), original.data.data.as_ref());
        }
    }
}

#[test]
fn receipt_indices_skip_rejections_but_input_positions_do_not() {
    let (first, sender) = transfer_at(0);
    let (second, _) = transfer_at(1);
    let mut state =
        FlatState::with_account(0, sender, U256::from(1_000_000u64), 0, Vec::new(), []).unwrap();
    let chain = ChainSpec {
        chain_id: 713_715,
        forks: ForkSchedule::AMSTERDAM_AT_GENESIS,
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
fn receipt_order_survives_parallel_chunks_and_interleaved_rejections() {
    let (_, sender) = signed_transfer();
    let mut state =
        FlatState::with_account(0, sender, U256::from(40_000_000u64), 0, Vec::new(), []).unwrap();
    // The second submission of each nonce is rejected. Keep an odd
    // number of receipts so the parallel chunks have uneven lengths.
    let txs = (0..129)
        .flat_map(|nonce| {
            let (raw, _) = transfer_at(nonce);
            [raw.clone(), raw]
        })
        .collect();
    let input = block(txs);
    let chain = ChainSpec {
        chain_id: 713_715,
        forks: ForkSchedule::AMSTERDAM_AT_GENESIS,
        h_batch: Some(0),
    };
    let output = execute_block(&mut state, &input, &chain).unwrap();
    assert_eq!(output.receipts.len(), 129);
    assert_eq!(output.rejected.len(), 129);
    let mut cumulative = 0;
    for (i, receipt) in output.receipts.iter().enumerate() {
        cumulative += receipt.gas_used;
        assert_eq!(output.txs[i], i * 2);
        assert_eq!(receipt.tx_index, i as u64);
        assert_eq!(receipt.tx_hash, keccak256(&input.txs[i * 2]).0);
        assert_eq!(receipt.cumulative_gas_used, cumulative);
        assert_eq!(output.rejected[i].nonce, i as u64);
        assert_eq!(output.rejected[i].hash, receipt.tx_hash);
    }
    assert_eq!(output.gas_used, cumulative);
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
            forks: ForkSchedule::AMSTERDAM_AT_GENESIS,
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
            forks: ForkSchedule::AMSTERDAM_AT_GENESIS,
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
            forks: ForkSchedule::AMSTERDAM_AT_GENESIS,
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
        forks: ForkSchedule::AMSTERDAM_AT_GENESIS,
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

#[test]
fn fork_schedule_gates_osaka_and_sei_amsterdam_by_block_timestamp() {
    let key = SigningKey::from_slice(&[0x55; 32]).expect("key");
    let point = key.verifying_key().to_encoded_point(false);
    let sender: [u8; 20] = keccak256(&point.as_bytes()[1..])[12..].try_into().unwrap();
    let clz_addr = [0xf1; 20];
    let dupn_addr = [0xf2; 20];
    // PUSH1 1, CLZ (0x1e), PUSH1 0, SSTORE, STOP
    let clz_code = vec![0x60, 0x01, 0x1e, 0x60, 0x00, 0x55, 0x00];
    // EIP-8024 DUPN 0x80 duplicates the 17th stack item (0x2a) into slot 0.
    let mut dupn_code = vec![0x60, 0x2a];
    for _ in 0..16 {
        dupn_code.extend_from_slice(&[0x60, 0x01]);
    }
    dupn_code.extend_from_slice(&[0xe6, 0x80, 0x60, 0x00, 0x55, 0x00]);

    let sign = |nonce: u64, gas_limit: u64, to: [u8; 20]| {
        let tx = TxEip1559 {
            chain_id: 713_715,
            nonce,
            gas_limit,
            max_fee_per_gas: 10,
            max_priority_fee_per_gas: 1,
            to: TxKind::Call(to.into()),
            ..Default::default()
        };
        let (sig, recid) = key
            .sign_prehash_recoverable(tx.signature_hash().as_slice())
            .unwrap();
        let signature = Signature::from_bytes_and_parity(&sig.to_bytes(), recid.is_y_odd());
        let mut raw = Vec::new();
        TxEnvelope::Eip1559(tx.into_signed(signature)).encode_2718(&mut raw);
        raw
    };

    let mut pre = FlatState::new();
    let mut writes = vec![
        flat::Write {
            key: balance_key(&sender).to_vec(),
            value: Some(U256::from(10u64.pow(18)).to_be_bytes::<32>().to_vec()),
        },
        flat::Write {
            key: code_key(&clz_addr).to_vec(),
            value: Some(clz_code.clone()),
        },
        flat::Write {
            key: code_hash_key(&clz_addr).to_vec(),
            value: Some(keccak256(&clz_code).to_vec()),
        },
        flat::Write {
            key: code_key(&dupn_addr).to_vec(),
            value: Some(dupn_code.clone()),
        },
        flat::Write {
            key: code_hash_key(&dupn_addr).to_vec(),
            value: Some(keccak256(&dupn_code).to_vec()),
        },
    ];
    writes.push(flat::Write {
        key: nonce_key(&clz_addr).to_vec(),
        value: Some(1u64.to_be_bytes().to_vec()),
    });
    writes.push(flat::Write {
        key: nonce_key(&dupn_addr).to_vec(),
        value: Some(1u64.to_be_bytes().to_vec()),
    });
    pre.apply(0, &writes).unwrap();

    let chain = ChainSpec {
        chain_id: 713_715,
        forks: ForkSchedule {
            osaka_time: Some(1_000),
            sei_amsterdam_time: Some(2_000),
        },
        h_batch: None,
    };

    for (timestamp, clz_ok, dupn_ok, high_gas_ok) in [
        (999, false, false, true),
        (1_000, true, false, false),
        (2_000, true, true, false),
    ] {
        let mut op_state = pre.clone();
        let mut op_block = block(vec![
            sign(0, 100_000, clz_addr),
            sign(1, 100_000, dupn_addr),
        ]);
        op_block.context.timestamp = timestamp;
        let out = execute_block(&mut op_state, &op_block, &chain).unwrap();
        assert_eq!(out.receipts.len(), 2, "ts={timestamp}");
        assert_eq!(out.receipts[0].status, clz_ok, "clz ts={timestamp}");
        assert_eq!(out.receipts[1].status, dupn_ok, "dupn ts={timestamp}");

        let mut cap_state = pre.clone();
        let mut cap_block = block(vec![sign(0, 20_000_000, [0xa9; 20])]);
        cap_block.context.timestamp = timestamp;
        let cap_out = execute_block(&mut cap_state, &cap_block, &chain).unwrap();
        assert_eq!(
            cap_out.receipts.len(),
            usize::from(high_gas_ok),
            "gas cap ts={timestamp}"
        );
    }
}
