//! Follow one validator until it disconnects, a road fails, or an upgrade is due.
use super::*;

type Certificates = mpsc::Receiver<Result<(u64, Hash, AppQc)>>;
type Roads = mpsc::Receiver<Result<Fetched>>;

/// Follows one peer, fetching lane blocks it lacks from the other `peers`,
/// until it fails or the chain diverges.
pub(super) async fn follow_peer(
    rpc: &Rpc<Chain>,
    peer: &Peer,
    peers: &[Peer],
    seed: &[u8; 32],
) -> Halt {
    let (mux, run) = match connect(peer, seed).await {
        Ok(c) => c,
        Err(e) => return Halt::Unreachable(e),
    };
    let mut dials = JoinSet::new();
    for other in peers.iter().filter(|p| p.address != peer.address) {
        let (other, seed) = (other.clone(), *seed);
        dials.spawn(async move { connect(&other, &seed).await });
    }
    let (others, other_runs): (Vec<_>, Vec<_>) =
        dials.join_all().await.into_iter().flatten().unzip();
    METRICS.peers.store(1 + others.len() as u64, Relaxed);
    let (tx, mut rx) = mpsc::channel::<Result<(u64, Hash, AppQc)>>(QUEUED_APP_QCS);
    let (epochs, from, next) = {
        let chain = rpc.chain();
        (chain.epochs.clone(), chain.hashes.checked + 1, chain.next)
    };
    // A member executes the lane blocks consensus has already brought it.
    let held = rpc.chain().validator.clone().map(|node| -> Held {
        Arc::new(move |index, offset| {
            let node = node.clone();
            Box::pin(async move {
                let pos = LaneBlockPos {
                    index: Some(index),
                    offset: Some(offset),
                };
                Data::block(&*node, &pos).await.ok().flatten()
            })
        })
    });
    let follower = Follower::new(mux.clone(), epochs.clone(), next);
    let app_qcs = tokio::spawn(read_certificates(mux.clone(), epochs, from, tx));
    let halt = async {
        let follower = tokio::time::timeout(DIAL_TIMEOUT, follower)
            .await
            .map_err(|_| Error::new(ErrorKind::TimedOut, "no FullCommitQC stream"))??;
        let follower = follower.with_others(others);
        let follower = match held {
            Some(held) => follower.with_held(held),
            None => follower,
        };
        let (roads_tx, mut roads) = mpsc::channel(DECODED_AHEAD);
        let (network, every, senders, recoverer, saved_rows) = {
            let chain = rpc.chain();
            (
                chain.network.clone(),
                chain
                    .snapshots
                    .as_ref()
                    .map(|s| s.every())
                    .or_else(|| chain.state_sync.as_ref().map(|s| s.every())),
                chain.senders.clone(),
                chain.recoverer.clone(),
                chain.saved_rows.clone(),
            )
        };
        let decoding = decode_roads(
            follower, network, every, senders, recoverer, saved_rows, roads_tx,
        );
        let _decoding = Aborting(tokio::spawn(decoding));
        follow(rpc, &mut roads, &mut rx, next).await
    }
    .await;
    app_qcs.abort();
    run.abort();
    other_runs.iter().for_each(JoinHandle::abort);
    match halt {
        Ok(never) => match never {},
        Err(h) => h,
    }
}

async fn read_certificates(
    mux: Mux,
    epochs: Registry,
    from: u64,
    tx: mpsc::Sender<Result<(u64, Hash, AppQc)>>,
) {
    let result = async {
        let qcs = stream_app_qcs(&mux, from).await?;
        loop {
            let qc = qcs.recv_msg::<AppQc>().await?;
            let road = qc.vote.as_ref().and_then(|v| v.road_index);
            let road = road.ok_or_else(|| invalid("AppQC without road index"))?;
            let epoch = epochs
                .epoch(road)
                .ok_or_else(|| invalid(format!("no committee for road {road}")))?;
            let vote = verify_app_qc(&qc, &epoch).map_err(invalid)?;
            let hash = vote.app_hash.unwrap_or_default().try_into();
            let hash: Hash = hash.map_err(|_| invalid("app hash is not 32 bytes"))?;
            if tx.send(Ok((road, hash, qc))).await.is_err() {
                return Ok::<_, Error>(());
            }
        }
    };
    if let Err(e) = result.await {
        let _ = tx.send(Err(e)).await;
    }
}

/// Execute in road order. Hashing can overlap the next execution, but the
/// head, history and saves only advance after applying the current road.
async fn follow(
    rpc: &Rpc<Chain>,
    roads: &mut Roads,
    certificates: &mut Certificates,
    next: u64,
) -> std::result::Result<std::convert::Infallible, Halt> {
    let (mut logged, mut logged_road) = (Instant::now(), next);
    // The road executed ahead on the state the last one left, and the
    // error that the stream ended with after it.
    let (mut ahead, mut failed) = (None, None);
    let mut lap = Lap::start();
    // When the lane blocks of each road fetched and not yet executed were
    // created, in road order.
    let mut executing = VecDeque::new();
    loop {
        let awaits = {
            let chain = rpc.chain();
            if chain.unchecked() >= KEEP {
                let why = format!(
                    "no AppQC within {KEEP} roads of road {}",
                    chain.hashes.checked
                );
                return Err(invalid(why).into());
            }
            chain.awaits_app_qc()
        };
        if awaits {
            await_app_qc(rpc, certificates).await?;
            lap.step(Step::AppQc);
            continue;
        }

        let executed = match ahead.take() {
            Some(executed) => executed,
            None => {
                if let Some(e) = failed.take() {
                    return Err(e);
                }
                let road = receive_road(roads).await?;
                lap.step(Step::Input);
                let road = keep_proving(rpc, road, &mut executing);
                let executed = rpc.chain().execute_road(road);
                lap.step(Step::Plan);
                executed
            }
        };
        // Never wait for lookahead. A stream error belongs to the next
        // iteration, after this road has been recorded and announced.
        let next = match roads.try_recv() {
            Ok(Ok(road)) => Some(keep_proving(rpc, road, &mut executing)),
            Ok(Err(e)) => {
                failed = Some(e.into());
                None
            }
            Err(_) => None,
        };
        let (hashed, next) = rpc.chain().hash_and_execute_next(executed, next);
        lap.step(Step::Seal);
        ahead = next;
        // Only an execution failure saves the previous head before halting.
        // A failed certificate check must propagate without saving this head.
        let halted = 'apply: {
            let mut chain = rpc.chain_mut();
            if let Err(halt) = chain.apply_road(hashed) {
                break 'apply Some(halt);
            }
            let now = SystemTime::now().duration_since(UNIX_EPOCH);
            let created = executing.pop_front().unwrap_or_default();
            METRICS
                .execute_latency
                .observe(&created, now.unwrap_or_default());
            check_available(&mut chain, certificates)?;
            if logged.elapsed() >= LOG_INTERVAL {
                let rate = (chain.next - logged_road) as f64 / logged.elapsed().as_secs_f64();
                info!(
                    road = chain.next - 1,
                    checked = chain.hashes.checked,
                    roads_per_sec = rate.round(),
                    "app hash matches the committee"
                );
                (logged, logged_road) = (Instant::now(), chain.next);
            }
            chain.finish_save(false)?;
            None
        };
        if let Some(halt) = halted {
            return Err(save_and_halt(rpc, halt).await);
        }
        lap.step(Step::Extend);
        hand_off_and_record(rpc)?;
        lap.step(Step::Record);
        schedule_save(rpc).await?;
        rpc.announce();
        lap.step(Step::Save);
    }
}

async fn receive_road(roads: &mut Roads) -> Result<Fetched> {
    let road = match roads.try_recv() {
        Ok(road) => Some(road),
        Err(_) => {
            METRICS
                .idle_since
                .store(metrics::unix_now().unwrap_or(0), Relaxed);
            roads.recv().await
        }
    };
    // A stall ends the stream with an error; the idle mark
    // stays, so a stopped chain keeps the follower ready
    // while it moves to the next peer.
    if matches!(road, Some(Ok(_))) {
        METRICS.idle_since.store(0, Relaxed);
        METRICS.unserved_road.store(0, Relaxed);
    }
    road.ok_or_else(|| invalid("road stream ended"))?
}

/// Waits for the next AppQC and checks it, so execution stays within
/// [`KEEP`] roads of the last checked one.
async fn await_app_qc(rpc: &Rpc<Chain>, rx: &mut Certificates) -> std::result::Result<(), Halt> {
    let checked = rpc.chain().hashes.checked;
    let started = Instant::now();
    let qc = tokio::time::timeout(STALL, rx.recv()).await;
    Metrics::add_nanos(&METRICS.app_qc_wait_nanos, started.elapsed());
    let qc = qc.map_err(|_| invalid(format!("no AppQC since road {checked}")))?;
    let (road, hash, qc) = qc.ok_or_else(|| invalid("AppQC stream ended"))??;
    let mut chain = rpc.chain_mut();
    chain.receive_qc(road, hash, &qc)?;
    chain.settle()
}

/// Check queued certificates before making room for more from the peer.
/// This runs under the same write lock as apply and never waits for input.
fn check_available(chain: &mut Chain, rx: &mut Certificates) -> std::result::Result<(), Halt> {
    chain.settle()?;
    while chain.hashes.signed.len() < QUEUED_APP_QCS {
        match rx.try_recv() {
            Ok(qc) => {
                let (road, hash, qc) = qc?;
                chain.receive_qc(road, hash, &qc)?;
            }
            Err(TryRecvError::Empty) => break,
            Err(TryRecvError::Disconnected) => return Err(invalid("AppQC stream ended").into()),
        }
    }
    Ok(())
}

/// The recorder may wait for room. Release the chain before pushing.
fn hand_off_and_record(rpc: &Rpc<Chain>) -> std::result::Result<(), Halt> {
    let record = {
        let chain = rpc.chain();
        chain.hand_off()?;
        chain.head_record()
    };
    if let Some((recorder, road, keep_from)) = record {
        let index = road.number;
        recorder
            .push(road, keep_from)
            .map_err(|e| Halt::Fatal(format!("recording road {index}: {e}")))?;
    }
    Ok(())
}

/// The save covers the head, so it starts once the head is recorded.
/// A snapshot needs a save of its own road, which queues behind a
/// running save. Only a second snapshot due before that one
/// finishes waits, without holding RPC readers up.
async fn schedule_save(rpc: &Rpc<Chain>) -> std::result::Result<(), Halt> {
    while {
        let chain = rpc.chain();
        chain.snapshot_due() && chain.saves.queued.is_some()
    } {
        tokio::time::sleep(SAVE_POLL).await;
        rpc.chain_mut().finish_save(false)?;
    }
    let mut chain = rpc.chain_mut();
    if chain.snapshot_due() {
        chain.start_snapshot_save();
    } else if chain.save_due() {
        chain.start_save();
    }
    Ok(())
}

#[tokio::test]
async fn records_the_road_ahead_before_reporting_a_stream_error_without_an_app_qc() {
    let dir = tempfile::tempdir().unwrap();
    let store: Arc<dyn Store> =
        Arc::new(store::RedbStore::open(dir.path(), Retention::ALL).unwrap());
    let recorder = Arc::new(Recorder::spawn(store.clone(), true));
    let mut chain = crate::tests::chain();
    chain.recorder = Some(recorder.clone());
    let (tx, mut roads) = mpsc::channel(3);
    let (_sender, mut certificates) = mpsc::channel(1);
    for height in 9..=10 {
        let block = Block {
            height,
            timestamp: height,
            time_nanos: height * 1_000_000_000,
            prevrandao: [0; 32],
            hash: [height as u8; 32],
            txs: vec![],
        };
        let decoded = seth_giga::block::decode(&chain.network, block);
        tx.try_send(Ok((decoded, None, vec![]))).unwrap();
    }
    tx.try_send(Err(invalid("end of input"))).unwrap();

    let rpc = Rpc::new(chain);
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        follow(&rpc, &mut roads, &mut certificates, 9),
    )
    .await
    .unwrap();
    assert!(matches!(result, Err(Halt::Peer(e)) if e.to_string() == "end of input"));
    recorder.flush_indexed().unwrap();
    assert!(store.road(10).unwrap().is_some());
    let chain = rpc.chain();
    assert_eq!(chain.head.as_ref().unwrap().number, 10);
    assert_eq!(chain.hashes.checked, 6);
}
