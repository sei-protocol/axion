//! Replays pre-signed roads through the follow loop's stages, with no
//! network, and reports each stage's time per road.
//!
//! `AXION_FOLLOW_BENCH=<dirs> ROAD=<txs> cargo test --release -p axion-pipeline
//! follow_bench -- --ignored --nocapture`, each dir holding `genesis.txt` and
//! `txs.bin` from sei-load's offline generator. `KNOWN=1` hands decoding the
//! senders up front, as a member that admitted them; `STORE=1` records into
//! a history database as a validator does.

use std::sync::mpsc::sync_channel;

use alloy_primitives::{keccak256, U256};
use axion_executor::decode_block;
use axion_giga::epochs::DEFAULT_EPOCH_LENGTH;
use axion_state_layout::flat::Write;
use axion_state_layout::{balance_key, code_hash_key, code_key, storage_key};

use std::sync::atomic::Ordering::Relaxed;
use std::sync::Arc;
use std::time::{Duration, Instant};
use std::{env, fs};

use axion_blockstm::BlockStm;
use axion_executor::FlatState;
use axion_giga::block::{Block, Network, Tip};
use axion_p2p::follow::Genesis;
use axion_p2p::verify::{Committee, Member};

use axion_admission::{Published, SenderRecovery};
use axion_storage::store::RedbStore;
use axion_storage::{self as storage, Retention, Store};

use crate::app_hash::AppHashTracker;
use crate::chain::Chain;
use crate::decoding::{SavedRows, DECODED_AHEAD};
use crate::epochs::Registry;
use crate::metrics::METRICS;
use crate::pools::{decode_apart, recoverer, sealer};
use crate::recorder::Recorder;
use crate::saves::SaveState;
use crate::VALIDATOR_HISTORY;

fn arr<const N: usize>(s: &str) -> [u8; N] {
    let mut out = [0; N];
    let b = hex::decode(s).expect("hex");
    out[N - b.len()..].copy_from_slice(&b);
    out
}

fn genesis(text: &str) -> FlatState {
    let mut writes = Vec::new();
    let write = |key: &[u8], value: Vec<u8>| Write {
        key: key.to_vec(),
        value: Some(value),
    };
    for line in text.lines() {
        let f: Vec<&str> = line.split(' ').collect();
        let addr: [u8; 20] = arr(f[1]);
        if f[0] != "A" {
            writes.push(write(
                &storage_key(&addr, &arr(f[2])),
                arr::<32>(f[3]).to_vec(),
            ));
            continue;
        }
        let balance = U256::from_be_bytes::<32>(arr(f[2]));
        if !balance.is_zero() {
            writes.push(write(
                &balance_key(&addr),
                balance.to_be_bytes::<32>().to_vec(),
            ));
        }
        if let Some(code) = f.get(3).filter(|c| !c.is_empty()) {
            let code = hex::decode(code).expect("code");
            writes.push(write(&code_hash_key(&addr), keccak256(&code).to_vec()));
            writes.push(write(&code_key(&addr), code));
        }
    }
    let mut state = FlatState::new();
    state.apply(0, &writes).expect("genesis");
    state
}

fn txs(dir: &str) -> Vec<Vec<u8>> {
    let raw = fs::read(format!("{dir}/txs.bin")).expect("txs");
    let (mut txs, mut at) = (Vec::new(), 0);
    while at < raw.len() {
        let len = u32::from_be_bytes(raw[at..at + 4].try_into().expect("len")) as usize;
        txs.push(raw[at + 4..at + 4 + len].to_vec());
        at += 4 + len;
    }
    txs
}

fn bench_chain(state: FlatState, store: Option<Arc<RedbStore>>) -> Chain {
    let genesis = Genesis {
        committee: Committee::new(vec![Member {
            key: [1; 32],
            joined: 0,
            weight: 1,
        }])
        .unwrap(),
        first_road: 1,
        length: DEFAULT_EPOCH_LENGTH,
    };
    let recorder = store
        .clone()
        .map(|s| Arc::new(Recorder::spawn(s as Arc<dyn storage::History>, true)));
    let recoverer = recoverer(false).unwrap();
    Chain {
        engine: Box::new(BlockStm::default()),
        network: Network::giga_testnet_0(u64::MAX / 4),
        epochs: Registry::open(genesis, None).unwrap(),
        state,
        tip: Tip::default(),
        head: None,
        head_gas_limited: std::collections::HashSet::new(),
        next: 1,
        started: 1,
        hashes: AppHashTracker::default(),
        store: store.map(|s| s as Arc<dyn Store>),
        recorder,
        recent_roads: Arc::default(),
        validator: None,
        routes: Arc::default(),
        published: Published::new(),
        senders: Arc::default(),
        snapshots: None,
        state_sync: None,
        sealer: sealer().unwrap(),
        recovering: SenderRecovery::new(recoverer.clone()),
        recoverer,
        saved_rows: SavedRows::default(),
        saves: SaveState::default(),
        save_before_halt: false,
        history: VALIDATOR_HISTORY,
    }
}

/// Time spent in each stage of the follow loop.
#[derive(Default)]
struct Stages {
    decode: Duration,
    wait: Duration,
    seal: Duration,
    extend: Duration,
    hand_off: Duration,
    record: Duration,
    save: Duration,
}

#[test]
#[ignore = "a benchmark that needs AXION_FOLLOW_BENCH"]
fn follow_bench() {
    let dirs = env::var("AXION_FOLLOW_BENCH").expect("AXION_FOLLOW_BENCH");
    let road: usize = env::var("ROAD").map_or(2000, |r| r.parse().expect("ROAD"));
    for dir in dirs.split(',') {
        let txs = txs(dir);
        let state = genesis(&fs::read_to_string(format!("{dir}/genesis.txt")).expect("genesis"));
        let data = env::temp_dir().join(format!("axion-follow-bench-{}", std::process::id()));
        let _ = fs::remove_dir_all(&data);
        let store = env::var_os("STORE").map(|_| {
            fs::create_dir_all(&data).unwrap();
            let keep = Retention {
                roads: VALIDATOR_HISTORY,
                prune: true,
            };
            Arc::new(RedbStore::open(&data, keep).unwrap())
        });
        let mut chain = bench_chain(state, store);
        if env::var_os("KNOWN").is_some() {
            let known = decode_block(&txs, &chain.network.evm).expect("decode");
            for tx in known {
                chain.senders.keep(tx.hash, tx.sender, 1);
            }
        }
        let (roads_tx, roads) = sync_channel(DECODED_AHEAD);
        let decoding = {
            let (network, senders) = (chain.network.clone(), chain.senders.clone());
            let recoverer = chain.recoverer.clone();
            let blocks: Vec<Vec<Vec<u8>>> = txs.chunks(road).map(<[_]>::to_vec).collect();
            std::thread::spawn(move || {
                let mut decode = Duration::ZERO;
                for (i, txs) in blocks.into_iter().enumerate() {
                    let height = i as u64 + 1;
                    let block = Block {
                        height,
                        timestamp: 1_700_000_000 + height,
                        time_nanos: (1_700_000_000 + height) * 1_000_000_000,
                        prevrandao: [0; 32],
                        hash: keccak256(height.to_be_bytes()).0,
                        txs,
                    };
                    let started = Instant::now();
                    let take = |hash: &[u8; 32]| senders.take(hash);
                    let decoded = decode_apart(&recoverer, &network, block, &take);
                    decode += started.elapsed();
                    if roads_tx.send(decoded).is_err() {
                        break;
                    }
                }
                decode
            })
        };
        let mut s = Stages::default();
        let (mut ahead, mut n, mut roads_run) = (None, 0usize, 0u64);
        let all = Instant::now();
        loop {
            let started = Instant::now();
            let planned = match ahead.take() {
                Some(planned) => planned,
                None => match roads.recv() {
                    Ok(road) => {
                        s.wait += started.elapsed();
                        let t = Instant::now();
                        let planned = chain.execute_road(road);
                        s.seal += t.elapsed();
                        planned
                    }
                    Err(_) => break,
                },
            };
            let next = roads.try_recv().ok();
            let t = Instant::now();
            let (sealed, next) = chain.hash_and_execute_next(planned, next);
            ahead = next;
            let t1 = Instant::now();
            chain.apply_road(sealed).map_err(|_| "extend").unwrap();
            chain.settle().map_err(|_| "settle").unwrap();
            chain.finish_save(false).map_err(|_| "save").unwrap();
            let t2 = Instant::now();
            chain.hand_off().map_err(|_| "hand off").unwrap();
            let record = chain.head_record();
            let t3 = Instant::now();
            if let Some((recorder, road, keep_from)) = record {
                recorder.push(road, keep_from).unwrap();
            }
            let t4 = Instant::now();
            if chain.save_due() {
                chain.start_save();
            }
            s.seal += t1 - t;
            s.extend += t2 - t1;
            s.hand_off += t3 - t2;
            s.record += t4 - t3;
            s.save += t4.elapsed();
            n += chain.head.as_ref().map_or(0, |r| r.txs.len());
            roads_run += 1;
        }
        let t = Instant::now();
        if let Some(recorder) = &chain.recorder {
            recorder.wait_recorded().unwrap();
        }
        chain.finish_save(true).map_err(|_| "save").unwrap();
        s.save += t.elapsed();
        let secs = all.elapsed().as_secs_f64();
        let nanos = |m: &std::sync::atomic::AtomicU64| Duration::from_nanos(m.swap(0, Relaxed));
        let (plan_d, seal_d, apply_d) = (
            nanos(&METRICS.plan_nanos),
            nanos(&METRICS.seal_nanos),
            nanos(&METRICS.apply_nanos),
        );
        s.decode = decoding.join().unwrap();
        let ms = |d: Duration| d.as_secs_f64() * 1e3 / roads_run as f64;
        println!(
            "{dir} road={road} roads={roads_run} txs={n} tx/s={:.0} ms/road: decode={:.2} wait={:.2} \
             seal+plan={:.2} (plan={:.2} seal={:.2}) extend={:.2} (apply={:.2}) hand_off={:.2} record={:.2} save={:.2} app={}",
            n as f64 / secs,
            ms(s.decode),
            ms(s.wait),
            ms(s.seal),
            ms(plan_d),
            ms(seal_d),
            ms(s.extend),
            ms(apply_d),
            ms(s.hand_off),
            ms(s.record),
            ms(s.save),
            &hex::encode(chain.tip.app_hash)[..16],
        );
        let _ = fs::remove_dir_all(&data);
    }
}
