//! Store and recorder tests check durable rows, network identity and history
//! retention, including reads while a batch is queued for disk.

use super::*;
use axion_state_layout::flat::Write;
use axion_state_layout::{balance_key, nonce_key};
use axion_storage::history::tests::{road, shared};

#[test]
fn reads_saved_rows_from_disk_and_saves_only_changed_ones() {
    for backend in [Backend::Redb, Backend::Changelog] {
        reads_saved_rows_from(backend);
    }
}

#[test]
fn refuses_the_state_of_another_backend() {
    let dir = env::temp_dir().join(format!("axion-follow-backends-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    drop(Backend::Changelog.open(&dir, Retention::ALL).unwrap());
    assert!(Backend::Redb.open(&dir, Retention::ALL).is_err());
    assert!(Backend::Redb.build(&dir, |_| Ok(())).is_err());
    Backend::Changelog.open(&dir, Retention::ALL).unwrap();
    fs::remove_dir_all(&dir).unwrap();
}

fn reads_saved_rows_from(backend: Backend) {
    let dir = env::temp_dir().join(format!("axion-follow-{backend:?}-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let store: Arc<dyn Store> = Arc::from(backend.open(&dir, Retention::ALL).unwrap());
    assert!(store.load().unwrap().is_none());
    let account = [1; 20];
    let write = |key: &[u8], value: Option<&[u8]>| Write {
        key: key.to_vec(),
        value: value.map(<[u8]>::to_vec),
    };
    let blocks = [
        vec![
            write(&balance_key(&account), Some(&[1; 32])),
            write(&nonce_key(&account), Some(&[0, 0, 0, 0, 0, 0, 0, 1])),
            write(&storage_key(&account, &[1; 32]), Some(&[2; 32])),
            write(&storage_key(&account, &[2; 32]), Some(&[3; 32])),
        ],
        vec![
            write(&balance_key(&account), Some(&[4; 32])),
            write(&storage_key(&account, &[1; 32]), None),
        ],
    ];
    let mut want = FlatState::new();
    let mut chain = chain();
    assert_eq!(chain.keep_from(), 7);
    chain.store = Some(store.clone());
    assert_eq!(chain.keep_from(), 1);
    for (height, writes) in (1..).zip(&blocks) {
        want.apply(height, writes).unwrap();
        chain.state.apply(height, writes).unwrap();
        assert_eq!(chain.state.checksum(), want.checksum());
        for write in blocks.iter().flatten() {
            let key = flat::physical_key("evm", &write.key).1;
            assert_eq!(chain.state.row(&key).unwrap(), want.row(&key).unwrap());
        }
        let changed = chain.state.changes().count();
        assert_eq!(
            changed,
            [3, 2][height as usize - 1],
            "rows changed in block {height}"
        );
        chain.save().unwrap();
        assert!(chain.state.is_empty());
    }
    chain.hashes.checked = 8;
    assert_eq!(chain.keep_from(), 7);
    let (next, checked, tip, computed, state) = store.load().unwrap().unwrap();
    assert_eq!((next, checked), (9, 6));
    assert_eq!(
        computed.iter().collect::<Vec<_>>(),
        chain.hashes.computed.range(7..).collect::<Vec<_>>()
    );
    assert_eq!(
        (tip.app_hash, tip.legacy_hash, tip.block_hash),
        ([5; 32], [6; 32], [7; 32])
    );
    assert!(state.entries().is_empty());
    assert_eq!(state.checksum(), want.checksum());
    assert_eq!(state.changes().count(), 0);
    for (key, row) in &want.entries() {
        assert_eq!(state.row(key).unwrap().as_deref(), Some(row));
    }
    assert_eq!(state.storage(&account, &[1; 32]).unwrap(), [0; 32]);
    assert_eq!(state.storage(&account, &[2; 32]).unwrap(), [3; 32]);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn prunes_the_history_below_a_road_as_it_records() {
    let dir = env::temp_dir().join(format!("axion-follow-prune-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let store = RedbStore::open(&dir, Retention::ALL).unwrap();
    // Road 4's first transaction hash is road 5's second one.
    let roads: Vec<_> = (2..=5).map(road).collect();
    for road in &roads {
        store
            .record(&shared(std::slice::from_ref(road)), road.number)
            .unwrap();
    }
    for road in &roads {
        let kept = road.number == 5;
        assert_eq!(store.road(road.number).unwrap().is_some(), kept);
        assert_eq!(store.road_by_hash(&road.hash).unwrap().is_some(), kept);
    }
    // Until its road is indexed, a transaction is not found yet, and
    // its hash finds no other road: road 4's first is road 5's second.
    for road in &roads[..3] {
        assert!(store
            .tx(&road.receipts[0].tx_hash, u64::MAX)
            .unwrap()
            .is_none());
    }
    store.index(&shared(&roads)).unwrap();
    let indexed = |store: &RedbStore| {
        assert!(store
            .tx(&roads[1].receipts[0].tx_hash, u64::MAX)
            .unwrap()
            .is_none());
        let (road, index) = store
            .tx(&roads[2].receipts[0].tx_hash, u64::MAX)
            .unwrap()
            .unwrap();
        assert_eq!((road, index), (5, 1));
    };
    indexed(&store);
    drop(store);
    indexed(&RedbStore::open(&dir, Retention::ALL).unwrap());
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn keeps_sei_chains_lookback_window_by_default() {
    let dir = env::temp_dir().join(format!("axion-follow-default-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let keep = Retention {
        roads: HISTORY,
        prune: false,
    };
    let record = |seed, number| {
        let road = Road {
            number,
            ..road(seed)
        };
        let store = RedbStore::open(&dir, Retention::ALL).unwrap();
        store.record(&shared(&[road]), 0).unwrap();
    };
    record(1, 1);
    record(2, 4_320_000);
    assert!(RedbStore::open(&dir, keep).is_ok());
    record(3, 4_320_001);
    assert!(RedbStore::open(&dir, keep).is_err());
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn records_queued_roads_in_one_write_and_serves_them_meanwhile() {
    let dir = env::temp_dir().join(format!("axion-follow-recorder-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let store: Arc<dyn Store> = Arc::new(RedbStore::open(&dir, Retention::ALL).unwrap());
    let recorder = Recorder::spawn(store.clone(), true);
    let recorded = || {
        let m = &METRICS;
        (
            m.record_roads.load(Relaxed),
            axion_storage::METRICS.record_bytes.load(Relaxed),
        )
    };
    let before = recorded();
    let roads: Vec<_> = (2..=5).map(road).collect();
    for road in &roads {
        recorder.push(Arc::new(road.clone()), 4).unwrap();
        // Roads below 4 may be pruned as soon as they are written.
        if road.number >= 4 {
            assert!(
                recorder.road(road.number).is_some() || store.road(road.number).unwrap().is_some()
            );
        }
    }
    recorder.wait_indexed().unwrap();
    assert_eq!(recorder.status(), (0, false));
    let after = recorded();
    assert!(after.0 >= before.0 + 4 && after.1 > before.1);
    assert!(recorder.road(5).is_none());
    for road in &roads {
        let kept = road.number >= 4;
        assert_eq!(store.road(road.number).unwrap().is_some(), kept);
        assert_eq!(store.road_by_hash(&road.hash).unwrap().is_some(), kept);
    }
    let (road, index) = store
        .tx(&roads[2].receipts[0].tx_hash, u64::MAX)
        .unwrap()
        .unwrap();
    assert_eq!((road, index), (5, 1));
    drop(recorder);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn resuming_requires_the_same_fee_accounting() {
    use axion_gov::{distribution, params, Governance};

    let committee = Committee::new(
        713715,
        vec![Member {
            key: [1; 32],
            joined: 0,
            weight: 1,
        }],
    )
    .unwrap();
    let network = Network::giga_testnet_0(30_000_000);
    let legacy = fingerprint(&committee, 1, &network);
    let followed = |d: &distribution::Genesis| {
        let mut network = network.clone();
        let gov = Governance::new(Default::default(), Default::default(), Default::default())
            .with_distribution(d.clone());
        network.governance = Some(Arc::new(gov));
        fingerprint(&committee, 1, &network)
    };
    let mut d = distribution::Genesis {
        track_collected_fees: false,
        settlement_offset: None,
        production_window: None,
        participation: None,
        params: params::Distribution {
            dao_address: Address::repeat_byte(7),
            withdraw_addr_enabled: true,
        },
        release_schedule: vec![distribution::ReleasePeriod {
            start_time: 1,
            end_time: 3,
            amount: U256::from(100),
        }],
    };
    assert_eq!(followed(&d), legacy);
    d.track_collected_fees = true;
    let tracked = followed(&d);
    let dir = tempfile::tempdir().unwrap();
    let store = RedbStore::open(dir.path(), Retention::ALL).unwrap();
    store.check_committee(&tracked, true).unwrap();
    drop(store);

    let store = RedbStore::open(dir.path(), Retention::ALL).unwrap();
    store.check_committee(&followed(&d), false).unwrap();
    assert!(store.check_committee(&legacy, false).is_err());
    let mut deferred = d.clone();
    deferred.settlement_offset = Some(0);
    let first = followed(&deferred);
    assert!(store.check_committee(&first, false).is_err());
    deferred.settlement_offset = Some(1);
    let second = followed(&deferred);
    assert_ne!(second, first);
    deferred.production_window = Some(1);
    let production = followed(&deferred);
    assert_ne!(production, second);
    let mut scored = deferred.clone();
    scored.participation = Some(distribution::Participation {
        activity_weights: [1, 2, 3],
        evidence_grace: 1,
    });
    let paying = followed(&scored);
    assert_ne!(paying, production);
    scored
        .participation
        .as_mut()
        .unwrap()
        .activity_weights
        .swap(0, 1);
    assert_ne!(followed(&scored), paying);
    assert!(store.check_committee(&paying, false).is_err());
    deferred.production_window = Some(2);
    assert_ne!(followed(&deferred), production);
    let mut changed = d.clone();
    changed.params.dao_address = Address::repeat_byte(8);
    assert_ne!(followed(&changed), tracked);
    let mut changed = d.clone();
    changed.params.withdraw_addr_enabled = false;
    assert_ne!(followed(&changed), tracked);
    d.release_schedule[0].amount += U256::ONE;
    assert_ne!(followed(&d), tracked);
}

#[test]
fn keeps_the_committee_its_state_followed() {
    let dir = env::temp_dir().join(format!("axion-follow-committee-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let committee = |key| {
        let member = Member {
            key,
            joined: 0,
            weight: 1,
        };
        Committee::new(713715, vec![member]).unwrap()
    };
    let network = |chain_id, gas_limit| {
        let mut network = Network::giga_testnet_0(gas_limit);
        network.evm.chain_id = chain_id;
        network
    };
    let check = |store: &RedbStore, key, first_road, (chain_id, gas_limit), fresh| {
        let followed = fingerprint(&committee(key), first_road, &network(chain_id, gas_limit));
        store.check_committee(&followed, fresh)
    };
    let testnet = (713_715, 30_000_000);
    let store = RedbStore::open(&dir, Retention::ALL).unwrap();
    assert!(check(&store, [1; 32], 1, testnet, false).is_err());
    check(&store, [1; 32], 1, testnet, true).unwrap();
    assert!(!store.has_tip().unwrap());
    assert!(store.load().unwrap().is_none());
    drop(store);
    let store = RedbStore::open(&dir, Retention::ALL).unwrap();
    check(&store, [1; 32], 1, testnet, false).unwrap();
    assert!(check(&store, [2; 32], 1, testnet, false).is_err());
    assert!(check(&store, [1; 32], 2, testnet, false).is_err());
    assert!(check(&store, [1; 32], 1, (1, 30_000_000), false).is_err());
    assert!(check(&store, [1; 32], 1, (713_715, 1), false).is_err());
    let mut funded = network(713_715, 30_000_000);
    funded.alloc = Some(Arc::new(Alloc::from_balances(
        1,
        vec![(
            alloy_primitives::Address::ZERO,
            alloy_primitives::U256::from(1),
        )],
    )));
    let followed = fingerprint(&committee([1; 32]), 1, &funded);
    assert!(store.check_committee(&followed, false).is_err());
    let registry = |length| {
        let mut n = network(713_715, 30_000_000);
        n.epochs = Some(Arc::new(epoch_params(
            1,
            ConsensusParams {
                epoch_length: length,
                ..Default::default()
            },
            &committee([1; 32]),
        )));
        fingerprint(&committee([1; 32]), 1, &n)
    };
    let refused = store.check_committee(&registry(20), false).unwrap_err();
    assert!(refused.to_string().contains("reset the network"));
    assert_ne!(registry(20), registry(21));
    fs::remove_dir_all(&dir).unwrap();
}
