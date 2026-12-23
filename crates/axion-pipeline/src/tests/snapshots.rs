//! Snapshot tests check lazy file opening and that a restored follower can
//! continue from the state and proof it wrote to disk.

use super::*;
use axion_giga::block::decode;

#[test]
fn follows_on_from_the_snapshot_it_wrote() {
    use axion_state_layout::{balance_key, flat::Write};

    let (epochs, proof, app_hash) = snapshot::tests::golden();
    let block = |height| Block {
        height,
        timestamp: 1_700_000_000 + height,
        time_nanos: (1_700_000_000 + height) * 1_000_000_000,
        prevrandao: [0; 32],
        hash: match height {
            150 => snapshot::tests::golden_road_hash(),
            _ => [height as u8; 32],
        },
        txs: Vec::new(),
    };
    let run = |c: &mut Chain, road| {
        let (sealed, _) =
            c.hash_and_execute_next(c.execute_road(decode(&c.network, block(road))), None);
        c.apply_road(sealed).unwrap();
    };
    let mut source = chain();
    source.hashes.computed.clear();
    (source.next, source.hashes.checked) = (150, 149);
    import::tests::add_registry(&mut source.state);
    let write = Write {
        key: balance_key(&[1; 20]).to_vec(),
        value: Some([1; 32].to_vec()),
    };
    source.state.apply(149, &[write]).unwrap();
    run(&mut source, 150);
    // The app hash the committee signed for road 150.
    source.tip.app_hash = app_hash;
    source.hashes.computed.get_mut(&150).unwrap().app = app_hash;

    let dir = env::temp_dir().join(format!("axion-follow-restored-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let (data, snapshots) = (dir.join("source"), dir.join("snapshots"));
    fs::create_dir_all(&data).unwrap();
    fs::create_dir_all(&snapshots).unwrap();
    for stale in [
        "00000000000000000001.tar.zst",
        "00000000000000000002.tar.zst",
        "x.tmp",
    ] {
        fs::write(snapshots.join(stale), b"").unwrap();
    }
    let store = Backend::Redb.open(&data, Retention::ALL).unwrap();
    source.store = Some(Arc::from(store));
    let producer = snapshot::Producer::new(
        snapshots.clone(),
        "test".into(),
        50,
        (1, DEFAULT_EPOCH_LENGTH),
    )
    .unwrap();
    source.snapshots = Some(producer);
    let (qc, blocks) = (proof.commit_qc.clone().unwrap(), proof.lane_blocks.clone());
    source.snapshots.as_mut().unwrap().verified(150, qc, blocks);
    assert!(source.snapshot_due());
    source.save().unwrap();
    source
        .receive_qc(150, app_hash, proof.app_qc.as_ref().unwrap())
        .unwrap();
    source.snapshots.as_mut().unwrap().wait();
    let mut held: Vec<_> = fs::read_dir(&snapshots)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    held.sort();
    assert_eq!(
        held,
        ["00000000000000000002.tar.zst", &snapshot::file_name(150)]
    );
    let archive = fs::read(snapshots.join(snapshot::file_name(150))).unwrap();
    let dir = dir.join("restored");
    fs::create_dir_all(&dir).unwrap();
    let gas_limit = source.network.gas_limit;
    let (store, _) = snapshot::open(
        Backend::Redb,
        &dir,
        Retention::ALL,
        &archive[..],
        &epochs,
        import::tests::chain(gas_limit),
        b"committee",
    )
    .unwrap();
    let mut restored = chain();
    restored.resume(&*store).unwrap();
    assert_eq!((restored.next, restored.hashes.checked), (151, 150));
    for chain in [&mut source, &mut restored] {
        for road in [151, 152] {
            run(chain, road);
        }
    }
    assert_eq!(restored.hashes.computed[&152], source.hashes.computed[&152]);
    for road in [151, 152] {
        restored
            .receive(road, source.hashes.computed[&road].app)
            .unwrap();
    }
    restored.settle().unwrap();
    assert_eq!(restored.hashes.checked, 152);
    fs::remove_dir_all(dir.parent().unwrap()).unwrap();
}

#[test]
fn opens_a_snapshot_file_only_once_read() {
    let path = env::temp_dir().join(format!("axion-follow-lazy-{}", std::process::id()));
    let _ = fs::remove_file(&path);
    let mut lazy = OpenOnRead {
        path: path.clone(),
        file: None,
    };
    assert!(lazy.read(&mut [0]).is_err());
    fs::write(&path, b"x").unwrap();
    let mut byte = [0];
    assert_eq!((lazy.read(&mut byte).unwrap(), byte), (1, *b"x"));
    fs::remove_file(&path).unwrap();
}
