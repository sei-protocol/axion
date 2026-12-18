use super::*;
#[tokio::test(flavor = "multi_thread")]
async fn saves_the_head_on_a_graceful_stop() {
    let dir = env::temp_dir().join(format!("seth-follow-stop-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let store: Arc<dyn Store> = Arc::new(RedbStore::open(&dir, Retention::ALL).unwrap());
    let mut chain = chain();
    chain.store = Some(store.clone());
    let head = 1234;
    for road in chain.next..=head {
        let write = Write {
            key: balance_key(&[(road % 7) as u8; 20]).to_vec(),
            value: Some(road.to_be_bytes().repeat(4)),
        };
        chain.state.apply(road, &[write]).unwrap();
        chain.tip.app_hash = [(road % 251) as u8; 32];
        chain.next = road + 1;
        if chain.save_due() {
            chain.start_save();
        }
    }
    let (tip, checksum) = (chain.tip, chain.state.checksum());
    let rpc = Rpc::new(chain);
    save_head(&rpc, Some(Instant::now() + STOP_SAVE_WITHIN))
        .await
        .unwrap();
    drop(rpc);
    let (next, _, saved, _, state) = store.load().unwrap().unwrap();
    assert_eq!(next, head + 1);
    assert_eq!(saved.app_hash, tip.app_hash);
    assert_eq!(state.checksum(), checksum);
    fs::remove_dir_all(&dir).unwrap();
}

/// Records nothing until its sender drops, so a save waits.
struct Held(Mutex<std::sync::mpsc::Receiver<()>>);

impl History for Held {
    fn record(&self, _: &[Arc<Road>], _: u64) -> storage::Result<()> {
        let _ = self.0.lock().unwrap().recv();
        Ok(())
    }
    fn merge(&self, _: u64) -> storage::Result<bool> {
        Ok(false)
    }
    fn road(&self, _: u64) -> storage::Result<Option<Road>> {
        Ok(None)
    }
    fn road_by_hash(&self, _: &[u8; 32]) -> storage::Result<Option<Road>> {
        Ok(None)
    }
    fn first(&self) -> storage::Result<Option<u64>> {
        Ok(None)
    }
    fn tx(&self, _: &[u8; 32], _: u64) -> storage::Result<Option<(u64, usize)>> {
        Ok(None)
    }
    fn sync(&self) -> storage::Result<()> {
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn leaves_late_saves_and_records_to_the_exit() {
    let dir = env::temp_dir().join(format!("seth-follow-late-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let store: Arc<dyn Store> = Arc::new(RedbStore::open(&dir, Retention::ALL).unwrap());
    let (release, held) = std::sync::mpsc::channel();
    let held = Arc::new(Held(Mutex::new(held)));
    let recorder = Arc::new(Recorder::spawn(held.clone(), true));
    let mut chain = chain();
    chain.store = Some(store.clone());
    chain.recorder = Some(recorder.clone());
    let saved = chain.saves.saved;
    recorder.push(Arc::new(road(chain.next - 1)), 0).unwrap();
    let rpc = Rpc::new(chain);
    save_head(&rpc, Some(Instant::now())).await.unwrap();
    assert!(
        rpc.chain().saves.running.is_none(),
        "a save started past the deadline"
    );
    save_head(&rpc, Some(Instant::now() + Duration::from_secs(1)))
        .await
        .unwrap();
    let late = tokio::spawn({
        let rpc = rpc.clone();
        async move { save_head(&rpc, Some(Instant::now() + Duration::from_millis(50))).await }
    });
    let late = tokio::time::timeout(Duration::from_secs(5), late).await;
    late.expect("waited past the deadline for the running save")
        .unwrap()
        .unwrap();
    assert!(!recorder
        .wait_recorded_until(Instant::now() + Duration::from_millis(50))
        .unwrap());
    let chain = rpc.chain();
    assert!(chain.saves.writing());
    assert_eq!(chain.saves.saved, saved);
    let head = chain.next;
    drop((chain, release));
    rpc.chain_mut().finish_save(true).unwrap();
    assert_eq!(store.load().unwrap().unwrap().0, head);
    drop(rpc);
    fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn serves_readers_while_a_stop_waits_for_a_save() {
    let dir = env::temp_dir().join(format!("seth-follow-wait-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let store: Arc<dyn Store> = Arc::new(RedbStore::open(&dir, Retention::ALL).unwrap());
    let (release, held) = std::sync::mpsc::channel();
    let recorder = Arc::new(Recorder::spawn(Arc::new(Held(Mutex::new(held))), true));
    let mut chain = chain();
    chain.store = Some(store.clone());
    chain.recorder = Some(recorder.clone());
    recorder.push(Arc::new(road(chain.next - 1)), 0).unwrap();
    chain.start_save();
    let head = chain.next;
    let rpc = Rpc::new(chain);
    let stop = tokio::spawn({
        let rpc = rpc.clone();
        async move { save_head(&rpc, Some(Instant::now() + STOP_SAVE_WITHIN)).await }
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    let read = tokio::task::spawn_blocking({
        let rpc = rpc.clone();
        move || rpc.chain().next
    });
    let read = tokio::time::timeout(Duration::from_secs(5), read).await;
    drop(release);
    assert_eq!(read.expect("a reader waited for the save").unwrap(), head);
    stop.await.unwrap().unwrap();
    assert_eq!(store.load().unwrap().unwrap().0, head);
    drop(rpc);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn queues_a_snapshot_save_behind_a_running_one() {
    let dir = env::temp_dir().join(format!("seth-follow-queued-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let store: Arc<dyn Store> = Arc::new(RedbStore::open(&dir, Retention::ALL).unwrap());
    let (release, held) = std::sync::mpsc::channel();
    let recorder = Arc::new(Recorder::spawn(Arc::new(Held(Mutex::new(held))), true));
    let mut chain = chain();
    chain.store = Some(store.clone());
    chain.recorder = Some(recorder.clone());
    let snapshots = dir.join("snapshots");
    let every = 10;
    let producer =
        snapshot::Producer::new(snapshots, "test".into(), every, (1, DEFAULT_EPOCH_LENGTH));
    chain.snapshots = Some(producer.unwrap());
    recorder.push(Arc::new(road(chain.next - 1)), 0).unwrap();
    chain.start_save();
    let writes = [Write {
        key: balance_key(&[1; 20]).to_vec(),
        value: Some([1; 32].to_vec()),
    }];
    let mut want = FlatState::new();
    want.apply(chain.next, &writes).unwrap();
    chain.state.apply(chain.next, &writes).unwrap();
    chain.next = every + 1;
    assert!(chain.snapshot_due());
    chain.start_snapshot_save();
    assert!(
        chain.saves.queued.is_some(),
        "the snapshot waited for the running save"
    );
    drop(release);
    chain.finish_save(true).unwrap();
    assert!(
        chain.saves.running.is_some(),
        "the snapshot's save did not start"
    );
    chain.finish_save(true).unwrap();
    assert_eq!(chain.saves.saved, every);
    assert!(!chain.snapshot_due());
    assert_eq!(store.load().unwrap().unwrap().0, every + 1);
    assert!(chain.state.is_empty());
    let key = flat::physical_key("evm", &writes[0].key).1;
    assert_eq!(chain.state.row(&key).unwrap(), want.row(&key).unwrap());
    drop((chain, recorder));
    fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn serves_readers_while_a_halt_saves_the_chain() {
    let dir = env::temp_dir().join(format!("seth-follow-halt-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let store: Arc<dyn Store> = Arc::new(RedbStore::open(&dir, Retention::ALL).unwrap());
    let (release, held) = std::sync::mpsc::channel();
    let recorder = Arc::new(Recorder::spawn(Arc::new(Held(Mutex::new(held))), true));
    let mut chain = chain();
    let (due, sealed) = upgrade_due(&mut chain);
    chain.store = Some(store.clone());
    chain.recorder = Some(recorder.clone());
    recorder.push(Arc::new(road(chain.next - 1)), 0).unwrap();
    let (head, tip) = (chain.next, chain.tip);
    let rpc = Rpc::new(chain);
    let halted = tokio::spawn({
        let rpc = rpc.clone();
        async move {
            let halt = rpc.chain_mut().apply_road(sealed).unwrap_err();
            save_and_halt(&rpc, halt).await
        }
    });
    let read = tokio::task::spawn_blocking({
        let rpc = rpc.clone();
        move || {
            let until = Instant::now() + Duration::from_secs(5);
            loop {
                let chain = rpc.chain();
                if chain.saves.running.is_some() || Instant::now() >= until {
                    return chain.saves.running.is_some().then_some(chain.next);
                }
                drop(chain);
                thread::sleep(Duration::from_millis(1));
            }
        }
    });
    let read = tokio::time::timeout(Duration::from_secs(5), read).await;
    drop(release);
    let read = read.expect("a reader waited for the save").unwrap();
    assert_eq!(read, Some(head), "no save ran before the halt");
    let halt = halted.await.unwrap();
    assert!(matches!(halt, Halt::Upgrade { plan, .. } if plan == due));
    let (next, _, saved, ..) = store.load().unwrap().unwrap();
    assert_eq!((next, saved), (head, tip));
    drop(rpc);
    fs::remove_dir_all(&dir).unwrap();
}
