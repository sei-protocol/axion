//! Follow one validator until it disconnects, a road fails, or an upgrade is due.
//! Peers authenticate before streaming; waits and recorder backpressure run
//! without the chain lock, while commits and AppQC checks take its write side.
use std::collections::VecDeque;
use std::io::{Error, ErrorKind, Result};
use std::path::Path;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axion_giga::apphash::Hash;
use axion_p2p::autobahn::{AppQc, LaneBlockPos};
use axion_p2p::follow::{skipped_road, Epochs, Follower, Held};
use axion_p2p::giga::{client_config, stream_app_qcs, BULK_KINDS, SYNC_KINDS};
use axion_p2p::handshake::{handshake, handshake_tls, Giga, Role, Sip9Params};
use axion_p2p::hot;
use axion_p2p::mux::Mux;
use axion_p2p::serve::Data;
use axion_p2p::tcp;
use axion_p2p::tls::{self, Plane};
use axion_p2p::verify::verify_app_qc;
use axion_rpc::Rpc;
use tokio::sync::mpsc::{self, error::TryRecvError};
use tokio::task::{JoinHandle, JoinSet};
use tracing::{error, info, warn};

use crate::app_hash::KEEP;
use crate::chain::Chain;
use crate::decoding::{decode_roads, keep_proving, Aborting, Fetched, DECODED_AHEAD, STALL};
use crate::epochs::Registry;
use crate::failure::{invalid, Halt};
use crate::metrics::{self, Lap, Metrics, Step, METRICS};
use crate::saves::{halt_for_upgrade, save_and_halt, SAVE_POLL};

#[cfg(test)]
use axion_storage::store;

#[cfg(test)]
use crate::{recorder::Recorder, Retention, Store};
#[cfg(test)]
use axion_giga::block::Block;

type Certificates = mpsc::Receiver<Result<(u64, Hash, AppQc)>>;
type Roads = mpsc::Receiver<Result<Fetched>>;

/// Follows one peer, fetching lane blocks it lacks from the other `peers`,
/// until it fails or the chain diverges.
async fn follow_peer(rpc: &Arc<Rpc<Chain>>, peer: &Peer, peers: &[Peer], seed: &[u8; 32]) -> Halt {
    let (chain_id, known, road) = {
        let chain = rpc.chain();
        let chain_id = chain.network.evm.chain_id;
        (chain_id, chain.epochs.clone(), chain.next)
    };
    let (mux, _run) = match connect(peer, seed, chain_id, &known, road).await {
        Ok(c) => c,
        Err(e) => return Halt::Unreachable(e),
    };
    let (others, _runs) = connect_others(peers, &peer.address, *seed, chain_id, &known, road).await;
    METRICS.peers.store(1 + others.len() as u64, Relaxed);
    let (tx, mut rx) = mpsc::channel::<Result<(u64, Hash, AppQc)>>(QUEUED_APP_QCS);
    let (epochs, mut from, next, participation) = {
        let chain = rpc.chain();
        (
            chain.epochs.clone(),
            chain.hashes.checked + 1,
            chain.next,
            chain.network.participation().is_some(),
        )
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
    let follower = Follower::new(mux.clone(), epochs.clone(), next, participation);
    let _app_qcs = Aborting(tokio::spawn(async move {
        read_certificates(mux, epochs, &mut from, tx, |road, hash, qc| {
            (road, hash, qc)
        })
        .await
    }));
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
                chain.state_sync.as_ref().map(|s| s.every()),
                chain.senders.clone(),
                chain.recoverer.clone(),
                chain.saved_rows.clone(),
            )
        };
        #[cfg(feature = "sedna")]
        let accumulator = restore_applied_sedna(rpc, next).await?;
        #[cfg(feature = "sedna")]
        let (applied_tx, applied_rx) = tokio::sync::watch::channel(next);
        let decoding = decode_roads(
            follower,
            network,
            #[cfg(feature = "sedna")]
            accumulator,
            #[cfg(feature = "sedna")]
            Arc::clone(rpc),
            #[cfg(feature = "sedna")]
            applied_rx,
            every,
            senders,
            recoverer,
            saved_rows,
            roads_tx,
        );
        let _decoding = Aborting(tokio::spawn(decoding));
        follow(
            rpc,
            &mut roads,
            &mut rx,
            next,
            #[cfg(feature = "sedna")]
            applied_tx,
        )
        .await
    }
    .await;
    match halt {
        Ok(never) => match never {},
        Err(h) => h,
    }
}

/// Pin the logical head across short reads. The last saved state can lag
/// execution, and cloning FlatState would copy every unsaved EVM row.
#[cfg(feature = "sedna")]
struct SednaHead<'a> {
    rpc: &'a Rpc<Chain>,
    next: u64,
    tip: axion_giga::block::Tip,
}

#[cfg(feature = "sedna")]
impl SednaHead<'_> {
    fn lock(&self) -> std::result::Result<std::sync::RwLockReadGuard<'_, Chain>, String> {
        let chain = self.rpc.chain();
        if (chain.next, chain.tip) != (self.next, self.tip) {
            return Err("applied head changed during Sedna recovery".into());
        }
        Ok(chain)
    }

    fn rows(&self) -> impl FnMut(&[u8]) -> std::result::Result<Option<Vec<u8>>, String> + '_ {
        let mut batch = None;
        let (mut reads, mut bytes) = (0, 0);
        move |key| {
            let chain = match &batch {
                Some(chain) => chain,
                None => batch.insert(self.lock()?),
            };
            let row = crate::decoding::read_sedna_row(&chain.state, key)?;
            reads += 1;
            bytes += row.as_ref().map_or(0, Vec::len);
            if reads >= 64 || bytes >= 1 << 20 {
                batch = None;
                (reads, bytes) = (0, 0);
            }
            Ok(row)
        }
    }
}

#[cfg(feature = "sedna")]
async fn restore_applied_sedna(
    rpc: &Arc<Rpc<Chain>>,
    next: u64,
) -> std::result::Result<axion_sedna::Accumulator, Halt> {
    use axion_sedna::{Accumulator, MIN_FEE_PER_BYTE};

    let tip = rpc.chain().tip;
    let reader = Arc::clone(rpc);
    let acc = tokio::task::spawn_blocking(move || {
        let head = SednaHead {
            rpc: &reader,
            next,
            tip,
        };
        {
            let chain = head.lock()?;
            chain.network.check_sedna_state(&chain.state, next)?;
            if !chain.network.sedna_active(next.saturating_sub(1)) {
                return Ok(Accumulator::new(MIN_FEE_PER_BYTE));
            }
        }
        let rows = head.rows();
        Accumulator::restore(MIN_FEE_PER_BYTE, next, rows)
    })
    .await
    .map_err(|e| Halt::Fatal(format!("Sedna recovery worker failed: {e}")))?
    .map_err(Halt::Fatal)?;
    // Recheck after the worker releases its final batch.
    drop(SednaHead { rpc, next, tip }.lock().map_err(Halt::Fatal)?);
    Ok(acc)
}

async fn read_certificates<T>(
    mux: Mux,
    epochs: Registry,
    from: &mut u64,
    tx: mpsc::Sender<Result<T>>,
    pack: fn(u64, Hash, AppQc) -> T,
) {
    let result = async {
        let qcs = stream_app_qcs(&mux, *from).await?;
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
            if tx.send(Ok(pack(road, hash, qc))).await.is_err() {
                return Ok::<_, Error>(());
            }
            if road == *from {
                *from = road.saturating_add(1);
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
    #[cfg(feature = "sedna")] applied: tokio::sync::watch::Sender<u64>,
) -> std::result::Result<std::convert::Infallible, Halt> {
    let (mut logged, mut logged_road) = (Instant::now(), next);
    // The road executed ahead on the state the last one left, and the
    // error that the stream ended with after it.
    let (mut ahead, mut failed) = (None, None);
    let mut first_road = true;
    let mut lap = Lap::start();
    // When the lane blocks of each road fetched and not yet executed were
    // created, in road order, along with the road height and receive time.
    let mut executing = VecDeque::new();
    // Executed roads awaiting an AppQC, for certify stage latency.
    let mut certifying: VecDeque<(u64, Vec<Duration>)> = VecDeque::new();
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
            observe_certified(&mut certifying, rpc.chain().hashes.checked);
            lap.step(Step::AppQc);
            continue;
        }

        let executed = match ahead.take() {
            Some(executed) => executed,
            None => {
                if let Some(e) = failed.take() {
                    return Err(e);
                }
                let road = receive_road(roads, first_road, &METRICS).await?;
                first_road = false;
                lap.step(Step::Input);
                let road = keep_proving(rpc, road, &mut executing);
                let executed = rpc.chain().execute_road(road);
                lap.step(Step::Plan);
                executed
            }
        };
        // Never wait for lookahead. A stream error belongs to the next
        // iteration, after this road has been recorded and announced.
        let next = match lookahead(roads, &METRICS) {
            Some(Ok(road)) => Some(keep_proving(rpc, road, &mut executing)),
            Some(Err(e)) => {
                failed = Some(e.into());
                None
            }
            None => None,
        };
        let (hashed, next) = rpc.chain().hash_and_execute_next(executed, next);
        lap.step(Step::Seal);
        ahead = next;
        // Certificate failures bypass the final-save path.
        let halted = 'apply: {
            let mut chain = rpc.chain_mut();
            if let Err(halt) = chain.apply_road(hashed) {
                break 'apply Some(halt);
            }
            #[cfg(feature = "sedna")]
            applied.send_replace(chain.next);
            let now = SystemTime::now().duration_since(UNIX_EPOCH);
            if let Some((height, created, received)) = executing.pop_front() {
                METRICS
                    .receive_to_execute_latency
                    .observe(received.elapsed());
                METRICS
                    .execute_latency
                    .observe(&created, now.unwrap_or_default());
                if certifying.len() >= KEEP as usize {
                    certifying.pop_front();
                }
                certifying.push_back((height, created));
            }
            check_available(&mut chain, certificates)?;
            observe_certified(&mut certifying, chain.hashes.checked);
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

fn observe_certified(certifying: &mut VecDeque<(u64, Vec<Duration>)>, checked: u64) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    while certifying.front().is_some_and(|(h, _)| *h <= checked) {
        if let Some((_, created)) = certifying.pop_front() {
            METRICS.certify_latency.observe(&created, now);
        }
    }
}

/// A miss can be hidden entirely by sealing and applying the current road.
fn lookahead(roads: &mut Roads, metrics: &Metrics) -> Option<Result<Fetched>> {
    let next = roads.try_recv();
    let counter = match &next {
        Ok(Ok(_)) => &metrics.lookahead_ready,
        Ok(Err(_)) => &metrics.lookahead_error,
        Err(TryRecvError::Empty) => &metrics.lookahead_empty,
        Err(TryRecvError::Disconnected) => &metrics.lookahead_closed,
    };
    counter.fetch_add(1, Relaxed);
    next.ok()
}

async fn receive_road(roads: &mut Roads, first: bool, metrics: &Metrics) -> Result<Fetched> {
    let road = match roads.try_recv() {
        Ok(road) => Some(road),
        Err(_) => {
            metrics
                .idle_since
                .store(metrics::unix_now().unwrap_or(0), Relaxed);
            // Start only here, after the AppQC gate and a second empty poll.
            let started = (!first).then(Instant::now);
            let road = roads.recv().await;
            if let (Some(start), Some(Ok((_, _, _, fetched)))) = (started, &road) {
                metrics.road_input_wait(start, *fetched, Instant::now());
            }
            road
        }
    };
    // Keep the idle mark across peer retries; readiness also checks the
    // head, road availability and AppQC lag.
    if matches!(road, Some(Ok(_))) {
        metrics.idle_since.store(0, Relaxed);
        metrics.unserved_road.store(0, Relaxed);
    }
    road.ok_or_else(|| invalid("road stream ended"))?
}

/// Waits for the next AppQC and checks it, so execution stays within
/// [`KEEP`] roads of the last checked one.
async fn await_app_qc(rpc: &Rpc<Chain>, rx: &mut Certificates) -> std::result::Result<(), Halt> {
    let checked = rpc.chain().hashes.checked;
    let started = Instant::now();
    let deadline = tokio::time::Instant::now() + STALL;
    loop {
        let qc = tokio::select! {
            biased;
            _ = tokio::time::sleep_until(deadline) => return Err(invalid(format!("no AppQC since road {checked}")).into()),
            qc = rx.recv() => qc,
        };
        let (road, hash, qc) = qc.ok_or_else(|| invalid("AppQC stream ended"))??;
        let mut chain = rpc.chain_mut();
        chain.receive_qc(road, hash, &qc)?;
        chain.settle()?;
        if chain.hashes.checked > checked || !chain.awaits_app_qc() {
            Metrics::add_nanos(&METRICS.app_qc_wait_nanos, started.elapsed());
            return Ok(());
        }
    }
}

/// Check queued certificates before making room for more from the peer.
/// This runs under the same write lock as apply and never waits for input.
fn check_available(chain: &mut Chain, rx: &mut Certificates) -> std::result::Result<(), Halt> {
    chain.settle()?;
    for _ in chain.hashes.signed.len()..QUEUED_APP_QCS {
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
    #[cfg(feature = "bud-proofs")]
    let (record, bud_record) = {
        let chain = rpc.chain();
        chain.hand_off()?;
        (chain.head_record(), chain.head_bud_record())
    };
    #[cfg(not(feature = "bud-proofs"))]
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
    #[cfg(feature = "bud-proofs")]
    if let Some((bud_recorder, block, keep_from)) = bud_record {
        bud_recorder.push(block, keep_from);
    }
    Ok(())
}

/// Schedule after enqueueing the head. The save worker waits for recording;
/// the store syncs history before committing state.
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

#[cfg(all(test, feature = "sedna"))]
#[test]
fn sedna_releases_each_batch_and_refuses_a_replaced_head() {
    let rpc = Rpc::new(crate::tests::chain());
    let tip = rpc.chain().tip;
    let head = SednaHead {
        rpc: &rpc,
        next: 9,
        tip,
    };
    let mut read = head.rows();
    for _ in 0..64 {
        assert!(read(b"missing").unwrap().is_none());
    }
    // The reader is still live. A writer must be able to acquire the lock
    // now, and changing only the hash must invalidate the next batch.
    let writer = Arc::clone(&rpc);
    let (tx, rx) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        writer.chain_mut().tip.app_hash[0] ^= 1;
        let _ = tx.send(());
    });
    rx.recv_timeout(Duration::from_secs(5)).unwrap();
    worker.join().unwrap();
    assert!(read(b"missing").unwrap_err().contains("head changed"));
}

#[cfg(all(test, feature = "sedna"))]
#[tokio::test]
async fn sedna_loads_unsaved_activation_and_reads_the_index_off_the_runtime() {
    use axion_executor::{Row, Rows, StateReadError};
    use axion_giga::block::{SEDNA_ACTIVATION, SEDNA_STORE};
    use axion_state_layout::flat::Write;
    use std::sync::atomic::AtomicUsize;
    use std::thread;

    struct Reads(thread::ThreadId, AtomicUsize);
    impl Rows for Reads {
        fn get(&self, key: &[u8]) -> std::result::Result<Option<Row>, StateReadError> {
            if key.starts_with(b"sedna/index/") {
                assert_ne!(thread::current().id(), self.0);
                self.1.fetch_add(1, Relaxed);
            }
            Ok(None)
        }
        fn prefixed(&self, _: &[u8]) -> std::result::Result<Vec<(Vec<u8>, Row)>, StateReadError> {
            Ok(Vec::new())
        }
    }
    let mut chain = crate::tests::chain();
    chain.network.sedna_height = Some(8);
    let reads = Arc::new(Reads(thread::current().id(), AtomicUsize::new(0)));
    chain.state.rebase(reads.clone());
    chain
        .state
        .apply_store(
            SEDNA_STORE,
            8,
            &[Write {
                key: SEDNA_ACTIVATION.to_vec(),
                value: Some(axion_giga::block::sedna_activation_marker(8)),
            }],
        )
        .unwrap();
    let rpc = Rpc::new(chain);
    let restored = restore_applied_sedna(&rpc, 9).await.unwrap();
    assert_eq!(restored.pending_count(), 0);
    assert!(reads.1.load(Relaxed) > 64);
    assert!(matches!(
        restore_applied_sedna(&rpc, 10).await,
        Err(Halt::Fatal(_))
    ));
}

#[tokio::test]
async fn repeated_app_qcs_do_not_extend_the_wait() {
    let mut chain = crate::tests::chain();
    chain.next = chain.hashes.checked + KEEP / 2 + 1;
    let rpc = Rpc::new(chain);
    let (tx, mut rx) = mpsc::channel(1);
    tokio::time::pause();
    let start = tokio::time::Instant::now();
    let repeat = async {
        loop {
            tokio::time::sleep(STALL / 3).await;
            tx.send(Ok((5, [0; 32], AppQc::default()))).await.unwrap();
        }
    };
    tokio::select! {
        result = await_app_qc(&rpc, &mut rx) => assert!(matches!(result, Err(Halt::Peer(_)))),
        _ = repeat => unreachable!(),
    }
    assert!((STALL..STALL * 2).contains(&start.elapsed()));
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
        let decoded = axion_giga::block::decode(&chain.network, block);
        tx.try_send(Ok((decoded, None, vec![], Instant::now())))
            .unwrap();
    }
    tx.try_send(Err(invalid("end of input"))).unwrap();

    let rpc = Rpc::new(chain);
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        follow(
            &rpc,
            &mut roads,
            &mut certificates,
            9,
            #[cfg(feature = "sedna")]
            tokio::sync::watch::channel(9).0,
        ),
    )
    .await
    .unwrap();
    assert!(matches!(result, Err(Halt::Peer(e)) if e.to_string() == "end of input"));
    recorder.wait_indexed().unwrap();
    assert!(store.road(10).unwrap().is_some());
    let chain = rpc.chain();
    assert_eq!(chain.head.as_ref().unwrap().number, 10);
    assert_eq!(chain.hashes.checked, 6);
}

#[cfg(feature = "bud-proofs")]
#[tokio::test]
async fn records_bud_proofs_during_follow_and_save() {
    let dir = tempfile::tempdir().unwrap();
    let store: Arc<dyn Store> =
        Arc::new(store::RedbStore::open(dir.path(), Retention::ALL).unwrap());
    let recorder = Arc::new(Recorder::spawn(store.clone(), true));
    let bud_store = Arc::new(axion_storage::bud::BudStore::open(dir.path()).unwrap());
    let bud_recorder = Arc::new(crate::bud_recorder::BudRecorder::spawn(bud_store.clone()));

    let mut chain = crate::tests::chain();
    chain.store = Some(store.clone());
    chain.recorder = Some(recorder.clone());
    chain.bud_history = 100;
    chain.bud_store = Some(bud_store.clone());
    chain.bud_recorder = Some(bud_recorder.clone());

    let (tx, mut roads) = mpsc::channel(4);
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
        let decoded = axion_giga::block::decode(&chain.network, block);
        tx.try_send(Ok((decoded, None, vec![], Instant::now())))
            .unwrap();
    }
    tx.try_send(Err(invalid("end of input"))).unwrap();

    let rpc = Rpc::new(chain);
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        follow(
            &rpc,
            &mut roads,
            &mut certificates,
            9,
            #[cfg(feature = "sedna")]
            tokio::sync::watch::channel(9).0,
        ),
    )
    .await
    .unwrap();
    assert!(matches!(result, Err(Halt::Peer(e)) if e.to_string() == "end of input"));

    // Exercise the save path flushing bud_recorder and bud_store.
    rpc.chain_mut().start_save();
    rpc.chain_mut().finish_save(true).unwrap();

    for height in 9..=10 {
        let block = bud_store
            .load(height)
            .unwrap()
            .expect("BUD block persisted");
        assert_eq!(block.app_data.height, height);
        assert!(!block.budlets.is_empty());
        let key = &block.budlets[0].key;
        let sp = bud_store
            .state_proof(height, key)
            .unwrap()
            .expect("state proof");
        assert!(sp.verify(&block.app_data.hash(), block.app_data.chain_id));
    }
}

#[cfg(feature = "bud-proofs")]
#[tokio::test(flavor = "multi_thread")]
async fn bud_proofs_rpc_serves_verifiable_proofs_handles_errors_and_survives_restart() {
    use axion_giga::apphash::{BudProof, BudStateProof};
    use jsonrpsee::core::client::{ClientT, Error as ClientError};
    use jsonrpsee::http_client::HttpClientBuilder;
    use jsonrpsee::rpc_params;
    use serde_json::Value;

    let dir = tempfile::tempdir().unwrap();
    let store: Arc<dyn Store> =
        Arc::new(store::RedbStore::open(dir.path(), Retention::ALL).unwrap());
    let recorder = Arc::new(Recorder::spawn(store.clone(), true));
    let bud_store = Arc::new(axion_storage::bud::BudStore::open(dir.path()).unwrap());
    let bud_recorder = Arc::new(crate::bud_recorder::BudRecorder::spawn(bud_store.clone()));
    let bud_cache = Arc::new(crate::bud_cache::BudCache::new(16 << 20));

    let mut chain = crate::tests::chain();
    let chain_id = chain.network.evm.chain_id;
    chain.store = Some(store.clone());
    chain.recorder = Some(recorder.clone());
    chain.bud_history = 100;
    chain.bud_store = Some(bud_store.clone());
    chain.bud_recorder = Some(bud_recorder.clone());
    chain.bud_cache = Some(bud_cache);

    let (tx, mut roads) = mpsc::channel(4);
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
        let decoded = axion_giga::block::decode(&chain.network, block);
        tx.try_send(Ok((decoded, None, vec![], Instant::now())))
            .unwrap();
    }
    tx.try_send(Err(invalid("end of input"))).unwrap();

    let rpc = Rpc::new(chain);
    let _ = tokio::time::timeout(
        Duration::from_secs(5),
        follow(
            &rpc,
            &mut roads,
            &mut certificates,
            9,
            #[cfg(feature = "sedna")]
            tokio::sync::watch::channel(9).0,
        ),
    )
    .await
    .unwrap();
    rpc.chain_mut().start_save();
    rpc.chain_mut().finish_save(true).unwrap();

    let b9 = bud_store.load(9).unwrap().expect("road 9 persisted");
    let b10 = bud_store.load(10).unwrap().expect("road 10 persisted");
    let key9_hex = format!("0x{}", hex::encode(&b9.budlets[0].key));
    let key10_hex = format!("0x{}", hex::encode(&b10.budlets[0].key));

    let (addr, server) = axion_rpc::serve(rpc.clone(), ([127, 0, 0, 1], 0).into())
        .await
        .unwrap();
    let client = HttpClientBuilder::default()
        .build(format!("http://{addr}"))
        .unwrap();

    // 1. Valid sei_getBudProof for block 9.
    let res: Value = client
        .request("sei_getBudProof", rpc_params!["0x9", &key9_hex])
        .await
        .unwrap();
    assert_eq!(res["blockNumber"], "0x9");
    let proof_hex = res["proof"].as_str().unwrap().strip_prefix("0x").unwrap();
    let bud_proof = BudProof::deserialize(&hex::decode(proof_hex).unwrap()).unwrap();
    assert!(bud_proof.verify(&b9.app_data.bud_hash).unwrap());

    // 2. Valid sei_getBudStateProof for "latest" (block 10).
    let res: Value = client
        .request("sei_getBudStateProof", rpc_params!["latest", &key10_hex])
        .await
        .unwrap();
    assert_eq!(res["blockNumber"], "0xa");
    let sp_hex = res["proof"].as_str().unwrap().strip_prefix("0x").unwrap();
    let state_proof = BudStateProof::deserialize(&hex::decode(sp_hex).unwrap()).unwrap();
    assert!(state_proof.verify(&b10.app_data.hash(), chain_id));

    // 3. Key not mutated in block 9 returns null.
    let absent: Value = client
        .request("sei_getBudProof", rpc_params!["0x9", "0xdeadbeef"])
        .await
        .unwrap();
    assert!(absent.is_null());

    // 4. Ahead-of-head height returns error.
    let Err(ClientError::Call(err)) = client
        .request::<Value, _>("sei_getBudProof", rpc_params!["0x999", &key9_hex])
        .await
    else {
        panic!("expected ahead-of-head error");
    };
    assert!(err.message().contains("ahead of head"), "{}", err.message());

    // 5. Unavailable / pruned height returns error.
    let Err(ClientError::Call(err)) = client
        .request::<Value, _>("sei_getBudProof", rpc_params!["0x1", &key9_hex])
        .await
    else {
        panic!("expected unavailable error");
    };
    assert!(err.message().contains("not available"), "{}", err.message());

    // 6. Empty and oversized keys return -32602 Invalid params.
    let Err(ClientError::Call(err)) = client
        .request::<Value, _>("sei_getBudProof", rpc_params!["0x9", "0x"])
        .await
    else {
        panic!("expected invalid params for empty key");
    };
    assert_eq!(err.code(), -32602);

    let huge_key = format!("0x{}", "aa".repeat(axion_rpc::MAX_BUD_KEY_BYTES + 1));
    let Err(ClientError::Call(err)) = client
        .request::<Value, _>("sei_getBudProof", rpc_params!["0x9", huge_key])
        .await
    else {
        panic!("expected invalid params for oversized key");
    };
    assert_eq!(err.code(), -32602);

    drop(client);
    server.stop().unwrap();
    server.stopped().await;
    drop(rpc);
    drop(bud_recorder);
    // Ensure all server connection tasks have released their Arc<BudStore>
    // before reopening bud.redb.
    let mut bud_store = bud_store;
    for _ in 0..50 {
        match Arc::try_unwrap(bud_store) {
            Ok(owned) => {
                drop(owned);
                break;
            }
            Err(arc) => {
                bud_store = arc;
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    }

    // 7. Restart: reopen bud.redb with head_bud = None and a cold BudCache.
    let reopened = Arc::new(axion_storage::bud::BudStore::open(dir.path()).unwrap());
    let reopened_for_prune = reopened.clone();
    let mut restarted = crate::tests::chain();
    restarted.next = 11;
    restarted.bud_history = 100;
    restarted.bud_store = Some(reopened);
    restarted.bud_cache = Some(Arc::new(crate::bud_cache::BudCache::new(16 << 20)));
    let (addr2, _server2) = axion_rpc::serve(Rpc::new(restarted), ([127, 0, 0, 1], 0).into())
        .await
        .unwrap();
    let client2 = HttpClientBuilder::default()
        .build(format!("http://{addr2}"))
        .unwrap();
    let res2: Value = client2
        .request("sei_getBudStateProof", rpc_params!["0x9", &key9_hex])
        .await
        .unwrap();
    let sp2_hex = res2["proof"].as_str().unwrap().strip_prefix("0x").unwrap();
    let sp2 = BudStateProof::deserialize(&hex::decode(sp2_hex).unwrap()).unwrap();
    assert!(sp2.verify(&b9.app_data.hash(), chain_id));

    // 7b. Pruning road 9 in bud.redb must not serve a stale cached hit.
    reopened_for_prune.record(&[], 10).unwrap();
    let Err(ClientError::Call(err)) = client2
        .request::<Value, _>("sei_getBudStateProof", rpc_params!["0x9", &key9_hex])
        .await
    else {
        panic!("expected unavailable error after pruning warm cached road 9");
    };
    assert!(err.message().contains("not available"), "{}", err.message());

    // 8. Node with bud_history = 0 returns disabled error.
    let (addr3, _server3) =
        axion_rpc::serve(Rpc::new(crate::tests::chain()), ([127, 0, 0, 1], 0).into())
            .await
            .unwrap();
    let client3 = HttpClientBuilder::default()
        .build(format!("http://{addr3}"))
        .unwrap();
    let Err(ClientError::Call(err)) = client3
        .request::<Value, _>("sei_getBudProof", rpc_params!["0x1", &key9_hex])
        .await
    else {
        panic!("expected disabled error");
    };
    assert!(err.message().contains("not enabled"), "{}", err.message());
}

#[cfg(not(feature = "bud-proofs"))]
#[tokio::test(flavor = "multi_thread")]
async fn bud_proofs_rpc_not_registered_without_feature() {
    use jsonrpsee::core::client::{ClientT, Error as ClientError};
    use jsonrpsee::http_client::HttpClientBuilder;
    use jsonrpsee::rpc_params;
    use serde_json::Value;

    let (addr, _server) =
        axion_rpc::serve(Rpc::new(crate::tests::chain()), ([127, 0, 0, 1], 0).into())
            .await
            .unwrap();
    let client = HttpClientBuilder::default()
        .build(format!("http://{addr}"))
        .unwrap();
    for method in ["sei_getBudProof", "sei_getBudStateProof"] {
        let Err(ClientError::Call(err)) = client
            .request::<Value, _>(method, rpc_params!["0x1", "0x01"])
            .await
        else {
            panic!("expected Method not found for {method}");
        };
        assert_eq!(err.code(), -32601);
    }
}

pub const DIAL_TIMEOUT: Duration = Duration::from_secs(10);
pub const RECONNECT: Duration = Duration::from_secs(1);

/// The most AppQCs queued ahead of execution. More than one lets a new
/// validator's AppQCs in ahead of a distant one an earlier validator sent.
pub(super) const QUEUED_APP_QCS: usize = 64;
const LOG_INTERVAL: Duration = Duration::from_secs(10);

#[derive(Clone)]
pub struct Peer {
    pub validator_key: [u8; 32],
    pub node_key: [u8; 32],
    pub address: String,
    /// Optional hex-decoded RFC 7250 SPKI DER to pin during TLS handshakes.
    pub tls_rpk: Option<Vec<u8>>,
}

/// How following each validator last ended, to tell when none of them
/// serves the follower's next road any more.
pub(super) struct Skips(Vec<Ended>);

#[derive(Clone, Copy, PartialEq)]
enum Ended {
    Otherwise,
    Unreachable,
    Skipped(u64),
}

impl Skips {
    pub(super) fn new(validators: usize) -> Self {
        Skips(vec![Ended::Otherwise; validators])
    }

    /// Notes how following validator `peer` ended, and returns the road it
    /// skipped once every validator either skipped that road on its latest
    /// stream or could not be reached since.
    pub(super) fn note(&mut self, peer: usize, halt: &Halt) -> Option<u64> {
        self.0[peer] = match halt {
            Halt::Unreachable(_) => Ended::Unreachable,
            Halt::Peer(e) => skipped_road(e).map_or(Ended::Otherwise, Ended::Skipped),
            _ => Ended::Otherwise,
        };
        let Ended::Skipped(road) = self.0[peer] else {
            return None;
        };
        let unserved = |e: &Ended| matches!(e, Ended::Unreachable) || *e == Ended::Skipped(road);
        self.0.iter().all(unserved).then_some(road)
    }
}

fn verify_peer(peer: &Peer, remote: &axion_p2p::handshake::Peer) -> Result<()> {
    if remote.node_key != peer.node_key {
        return Err(invalid("peer has a different node key"));
    }
    if hot::enabled() {
        match &remote.validator {
            Some(claim) if claim.key == peer.validator_key => {}
            Some(_) => return Err(invalid("peer has a different validator key")),
            None => return Err(invalid("peer did not prove its validator key")),
        }
    }
    Ok(())
}

/// Connects to a peer, returning its mux and the task that drives it.
async fn connect(
    peer: &Peer,
    seed: &[u8; 32],
    chain_id: u64,
    epochs: &Registry,
    road: u64,
) -> Result<(Mux, Aborting<()>)> {
    let (mux, run) = if tls::enabled() {
        let epoch = epochs.epoch(road).map_or(0, |e| e.index);
        connect_tls(peer, seed, chain_id.to_string().as_bytes(), epoch).await
    } else {
        connect_secret(peer, seed, chain_id, epochs, road).await
    }?;
    Ok((mux, Aborting(run)))
}

async fn connect_others(
    peers: &[Peer],
    primary: &str,
    seed: [u8; 32],
    chain_id: u64,
    epochs: &Registry,
    road: u64,
) -> (Vec<Mux>, Vec<Aborting<()>>) {
    let mut dials = JoinSet::new();
    for other in peers.iter().filter(|p| p.address != primary) {
        let (other, epochs) = (other.clone(), epochs.clone());
        dials.spawn(async move { connect(&other, &seed, chain_id, &epochs, road).await });
    }
    dials.join_all().await.into_iter().flatten().unzip()
}

#[doc(hidden)]
pub async fn connect_tls(
    peer: &Peer,
    seed: &[u8; 32],
    network_id: &[u8],
    epoch: u64,
) -> Result<(Mux, JoinHandle<()>)> {
    let timed_out = |_| Error::new(ErrorKind::TimedOut, "handshake timed out");
    let mux = Mux::new(client_config());
    let run = mux.clone();
    let local = tls::Identity::from_seed(seed, tls::sig_alg())?;
    async fn open_plane(
        peer: &Peer,
        plane: Plane,
        local: &tls::Identity,
        pin: Option<&[u8]>,
        seed: &[u8; 32],
        network_id: &[u8],
        epoch: u64,
    ) -> Result<(
        axion_p2p::secret::SecretConnection<tls::Io>,
        axion_p2p::handshake::Sip9Peer,
        Vec<u8>,
    )> {
        let (conn, rpk) = tls::connect(tcp::dial(&peer.address).await?, plane, local, pin).await?;
        let params = Sip9Params {
            role: Role::Client,
            network_id,
            epoch,
            plane,
            client_spki: local.rpk(),
            server_spki: &rpk,
            node_seed: seed,
            self_addr: None,
            validator: None,
            pex_addrs: &[],
        };
        let (conn, remote) = handshake_tls(conn, &params).await?;
        verify_peer(peer, &remote.to_peer())?;
        Ok((conn, remote, rpk))
    }
    // SIP-9 §5: open Control, wait for raw 0x00, attach Bulk and Sync
    // concurrently pinning the Control SPKI and sending raw 32-byte C0,
    // then wait for raw 0x01 Ready on Control before enabling RPC dispatch.
    let (conn, bulk, sync) = tokio::time::timeout(DIAL_TIMEOUT, async {
        let (mut conn, remote, peer_rpk) = open_plane(
            peer,
            Plane::Control,
            &local,
            peer.tls_rpk.as_deref(),
            seed,
            network_id,
            epoch,
        )
        .await?;
        let mut phase = [0u8; 1];
        conn.reader.read_exact(&mut phase).await?;
        if phase[0] != 0x00 {
            return Err(invalid("unexpected SIP-9 attach byte"));
        }
        let c0 = conn.challenge;
        let attach = |plane: Plane| {
            let local = &local;
            let peer_rpk = &peer_rpk;
            let remote = &remote;
            async move {
                let (mut aux, aux_remote, _) =
                    open_plane(peer, plane, local, Some(peer_rpk), seed, network_id, epoch).await?;
                if !remote.same_identity(&aux_remote) {
                    return Err(invalid("auxiliary plane reached a different peer identity"));
                }
                aux.writer.write(&c0).await?;
                aux.writer.flush().await?;
                Ok::<_, Error>(aux)
            }
        };
        let (bulk, sync) = tokio::try_join!(attach(Plane::Bulk), attach(Plane::Sync))?;
        let mut ready = [0u8; 1];
        conn.reader.read_exact(&mut ready).await?;
        if ready[0] != 0x01 {
            return Err(invalid("unexpected SIP-9 ready byte"));
        }
        Ok::<_, Error>((conn, bulk, sync))
    })
    .await
    .map_err(timed_out)??;
    let run = tokio::spawn(async move {
        let _ = run
            .run_three_planes(
                (conn.reader, conn.writer),
                (bulk.reader, bulk.writer),
                (sync.reader, sync.writer),
                &BULK_KINDS,
                &SYNC_KINDS,
            )
            .await;
    });
    Ok((mux, run))
}

#[doc(hidden)]
pub async fn connect_secret(
    peer: &Peer,
    seed: &[u8; 32],
    chain_id: u64,
    epochs: &impl Epochs,
    road: u64,
) -> Result<(Mux, JoinHandle<()>)> {
    let timed_out = |_| Error::new(ErrorKind::TimedOut, "handshake timed out");
    let (conn, remote) = tokio::time::timeout(DIAL_TIMEOUT, async {
        let giga =
            Giga::dial(chain_id, peer.node_key, Some(peer.validator_key)).with_epochs(epochs, road);
        handshake(tcp::dial(&peer.address).await?, seed, None, &giga).await
    })
    .await
    .map_err(timed_out)??;
    let config = client_config();
    let mux = Mux::new(if remote.validator.is_some_and(|v| v.sync_only) {
        axion_p2p::giga::sync_only(config)
    } else {
        config
    });
    let run = mux.clone();
    let run = tokio::spawn(async move {
        let _ = run.run(conn.reader, conn.writer).await;
    });
    Ok((mux, run))
}

pub async fn follow_peers(
    rpc: &Arc<Rpc<Chain>>,
    peers: &[Peer],
    seed: &[u8; 32],
    data: Option<&Path>,
) -> std::result::Result<(), String> {
    let mut skips = Skips::new(peers.len());
    for (i, peer) in peers.iter().enumerate().cycle() {
        let halt = follow_peer(rpc, peer, peers, seed).await;
        METRICS.peers.store(0, Relaxed);
        if let Some(road) = skips.note(i, &halt) {
            if METRICS.unserved_road.swap(road, Relaxed) != road {
                error!(target: "axion_follow::startup", road, "no validator serves the next road any more");
            }
        }
        match halt {
            Halt::Fatal(why) => return Err(why),
            Halt::Upgrade { plan, block } => return Err(halt_for_upgrade(data, &plan, block)),
            Halt::Peer(e) | Halt::Unreachable(e) => {
                METRICS.peer_switches.fetch_add(1, Relaxed);
                warn!(target: "axion_follow::startup", peer = %peer.address, error = %e, "trying the next validator");
            }
        }
        tokio::time::sleep(RECONNECT).await;
    }
    unreachable!("peers is not empty")
}

/// Tries reachable peers in turn on a stall and streams verified
/// `RoadBlock`s and `AppQc`s starting at `start_road` (`S + 1`) into channels
/// suitable for [`crate::road_buffer::buffer_during_import`].
///
/// Dropping the returned receivers or aborting the returned `JoinHandle` shuts
/// down all peer connections and helper tasks cleanly.
pub fn spawn_road_buffer_streams(
    peers: Vec<Peer>,
    seed: [u8; 32],
    chain_id: u64,
    epochs: Registry,
    start_road: u64,
    participation: bool,
) -> (
    mpsc::Receiver<Result<axion_p2p::follow::RoadBlock>>,
    mpsc::Receiver<Result<crate::road_buffer::BufferedAppQc>>,
    JoinHandle<()>,
) {
    let (road_tx, road_rx) = mpsc::channel(DECODED_AHEAD);
    let (qc_tx, qc_rx) = mpsc::channel(QUEUED_APP_QCS);
    let task = tokio::spawn(async move {
        if epochs.epoch(start_road).is_none() {
            return;
        }
        let mut connected = None;
        for peer in &peers {
            match connect(peer, &seed, chain_id, &epochs, start_road).await {
                Ok((mux, run)) => {
                    connected = Some((&peer.address, mux, run));
                    break;
                }
                Err(e) => {
                    warn!(peer = %peer.address, error = %e, "road buffer prefetch peer unreachable");
                }
            }
        }
        let Some((primary_addr, mux, _run)) = connected else {
            return;
        };
        let (others, _runs) =
            connect_others(&peers, primary_addr, seed, chain_id, &epochs, start_road).await;

        let mut next = start_road;
        let mut next_qc = start_road;
        let sources: Vec<_> = std::iter::once(mux).chain(others).collect();
        for (i, mux) in sources.iter().enumerate() {
            let follower = Follower::new(mux.clone(), epochs.clone(), next, participation);
            let Ok(Ok(follower)) = tokio::time::timeout(DIAL_TIMEOUT, follower).await else {
                continue;
            };
            let blocks = sources[i + 1..].iter().chain(&sources[..i]);
            let mut follower = follower.with_others(blocks.cloned().collect());
            let reading = read_certificates(
                mux.clone(),
                epochs.clone(),
                &mut next_qc,
                qc_tx.clone(),
                |road, app_hash, qc| crate::road_buffer::BufferedAppQc { road, app_hash, qc },
            );
            tokio::pin!(reading);
            let mut reading_qcs = true;
            loop {
                let fetch = tokio::time::timeout(STALL, follower.next());
                tokio::pin!(fetch);
                let fetched = loop {
                    tokio::select! {
                        _ = road_tx.closed() => return,
                        _ = &mut reading, if reading_qcs => reading_qcs = false,
                        result = &mut fetch => break result,
                    }
                };
                let Ok(road) = fetched else { break };
                if let Ok(block) = &road {
                    next = block.road.index().saturating_add(1);
                }
                let failed = road.is_err();
                if road_tx.send(road).await.is_err() || failed {
                    return;
                }
            }
        }
    });
    (road_rx, qc_rx, task)
}

/// Replays the contiguous prefix of buffered roads (`S + 1..`) and interleaves
/// buffered `AppQc`s onto `chain` right after snapshot import finishes.
///
/// Stops before exceeding the tracker's `KEEP / 2` unchecked-road window (or
/// before a Sedna-active road in `sedna` builds) so the live follower can
/// continue from `chain.next`.
///
/// Returns the number of buffered roads executed and applied.
pub fn replay_buffered_roads(
    chain: &mut Chain,
    buffer: crate::road_buffer::RoadBuffer,
) -> std::result::Result<usize, String> {
    if buffer.start_road() != chain.next {
        return Err(format!(
            "road buffer starts at {}, but restored chain expects {}",
            buffer.start_road(),
            chain.next
        ));
    }
    let has_production = chain.network.production_window().is_some();
    let has_participation = chain.network.participation().is_some();
    let (roads, app_qcs) = buffer.into_parts();
    let mut pending_qcs: std::collections::BTreeMap<u64, crate::road_buffer::BufferedAppQc> =
        app_qcs.into_iter().map(|c| (c.road, c)).collect();
    let mut replayed = 0usize;
    for mut road in roads {
        let height = road.road.header.index.unwrap_or(chain.next);
        #[cfg(feature = "sedna")]
        if chain.network.sedna_active(height) {
            break;
        }
        if chain.awaits_app_qc() {
            break;
        }
        let verified_qc = chain.state_sync.is_some().then(|| road.qc.clone());
        let producers = if has_production {
            Some(
                crate::decoding::producer_keys(&road.road.header.lane_ranges)
                    .map_err(|e| e.to_string())?,
            )
        } else {
            None
        };
        let evidence = crate::decoding::committed_evidence(&mut road.blocks, has_participation)
            .map_err(|e| e.to_string())?;
        let block = crate::decoding::road_block(road).map_err(|e| e.to_string())?;
        let mut decoded = axion_giga::block::decode(&chain.network, block);
        if let Some(keys) = producers {
            decoded = decoded.with_producers(keys);
        }
        if let Some(records) = evidence {
            decoded = decoded.with_reward_evidence(
                records
                    .iter()
                    .filter_map(|b| axion_p2p::rewards::Evidence::from_bytes(b))
                    .collect(),
            );
        }
        let (sealed, _) = chain.hash_and_execute_next(chain.execute_road(decoded), None);
        chain.apply_road(sealed).map_err(|h| format!("{h:?}"))?;
        chain.hand_off().map_err(|h| format!("{h:?}"))?;
        if let Some((recorder, record, keep_from)) = chain.head_record() {
            recorder
                .push(record, keep_from)
                .map_err(|e| format!("recording road {height}: {e}"))?;
        }
        #[cfg(feature = "bud-proofs")]
        if let Some((bud_recorder, block, keep_from)) = chain.head_bud_record() {
            bud_recorder.push(block, keep_from);
        }
        if let Some(qc) = verified_qc {
            if let Some(s) = &mut chain.state_sync {
                s.verified(height, qc, vec![]);
            }
        }
        while let Some(entry) = pending_qcs.first_entry() {
            if *entry.key() > height {
                break;
            }
            let cert = entry.remove();
            if cert.road > chain.hashes.checked {
                chain
                    .receive_qc(cert.road, cert.app_hash, &cert.qc)
                    .map_err(|h| format!("{h:?}"))?;
            }
        }
        chain.settle().map_err(|h| format!("{h:?}"))?;
        chain.finish_save(false).map_err(|h| format!("{h:?}"))?;
        if chain.snapshot_due() {
            chain.start_snapshot_save();
        } else if chain.save_due() {
            chain.start_save();
        }
        replayed += 1;
    }
    for (_, cert) in pending_qcs {
        if cert.road > chain.hashes.checked && cert.road < chain.next {
            chain
                .receive_qc(cert.road, cert.app_hash, &cert.qc)
                .map_err(|h| format!("{h:?}"))?;
        }
    }
    chain.settle().map_err(|h| format!("{h:?}"))?;
    Ok(replayed)
}

#[cfg(test)]
mod input_tests {
    use super::*;
    use axion_giga::block::{decode, Network};

    fn fetched() -> Fetched {
        let block = Block {
            height: 1,
            timestamp: 1,
            time_nanos: 1_000_000_000,
            prevrandao: [0; 32],
            hash: [0; 32],
            txs: vec![],
        };
        let road = decode(&Network::giga_testnet_0(1), block);
        (road, None, vec![], Instant::now())
    }

    #[tokio::test]
    async fn lookahead_distinguishes_ready_empty_error_and_closed() {
        let m = Metrics::new();
        let (tx, mut rx) = mpsc::channel(2);
        assert!(lookahead(&mut rx, &m).is_none());
        tx.send(Ok(fetched())).await.unwrap();
        tx.send(Err(invalid("next road failed"))).await.unwrap();
        drop(tx);
        assert!(matches!(lookahead(&mut rx, &m), Some(Ok(_))));
        assert!(matches!(lookahead(&mut rx, &m), Some(Err(_))));
        assert!(lookahead(&mut rx, &m).is_none());
        assert_eq!(m.lookahead_ready.load(Relaxed), 1);
        assert_eq!(m.lookahead_empty.load(Relaxed), 1);
        assert_eq!(m.lookahead_error.load(Relaxed), 1);
        assert_eq!(m.lookahead_closed.load(Relaxed), 1);
    }

    #[tokio::test]
    async fn input_wait_excludes_startup_hidden_misses_and_stream_end() {
        let m = Metrics::new();
        let (tx, mut rx) = mpsc::channel(1);
        // Poll the receiver before the sender, without relying on a delay.
        let (first, sent) =
            tokio::join!(biased; receive_road(&mut rx, true, &m), tx.send(Ok(fetched())));
        sent.unwrap();
        first.unwrap();
        assert!(lookahead(&mut rx, &m).is_none());
        tx.send(Ok(fetched())).await.unwrap();
        receive_road(&mut rx, false, &m).await.unwrap();
        assert_eq!(m.road_input_waits.load(Relaxed), 0);

        assert!(lookahead(&mut rx, &m).is_none());
        let (next, sent) =
            tokio::join!(biased; receive_road(&mut rx, false, &m), tx.send(Ok(fetched())));
        sent.unwrap();
        next.unwrap();
        assert_eq!(m.idle_since.load(Relaxed), 0);
        drop(tx);
        assert!(receive_road(&mut rx, false, &m).await.is_err());
        assert_eq!(m.road_input_waits.load(Relaxed), 1);
    }
}
