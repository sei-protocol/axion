//! Controlled replay using the follower's sender cache, pools and Chain.
//! No networking, AppQCs, disk recording or external arrival delays.
//! AXION_FOLLOW_ENGINE_TIME=1 adds one row per replay with the configured
//! engine's invocation count and total elapsed nanoseconds inside planning.
//! AXION_FOLLOW_CPU_TIME=1 reports Linux process CPU nanoseconds across
//! all threads during the same interval as wall time.
//! AXION_FOLLOW_OVERLAP_TIME=1 measures the common wall time of engine
//! execution and decoding. Requires AXION_FOLLOW_ENGINE_TIME=1.
//! AXION_FOLLOW_SEAL_TIME=1 measures the common wall time of engine
//! execution and parent sealing. Requires AXION_FOLLOW_ENGINE_TIME=1.
//! AXION_FOLLOW_POOL_TIME=1 adds Linux worker CPU time and runnable
//! wait time for each of the execution, recovery and sealing pools.
use super::{bench_chain, decode_apart, genesis, txs, Block, Chain, Network, Tip, DECODED_AHEAD};
use crate::metrics::{Metrics, METRICS};
use alloy_primitives::keccak256;
use axion_blockstm::{BlockStm, ExactRepair};
use axion_engine::{Engine, EngineError, EngineOutput, Env, Natives, PreState, Sequential};
use axion_evm_tx::{DecodedTx, Path, Signed, RECOVERED};
use axion_giga::block::execute;
use axion_storage::Computed;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::mpsc::{sync_channel, TryRecvError, TrySendError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use std::{env, fs};

type Span = (Instant, Instant);

// Each producer is serial, so its intervals are ordered and disjoint.
// A decode can span several engine invocations or vice versa.
fn intersection(mut engine: &[Span], mut decode: &[Span]) -> Duration {
    let mut total = Duration::ZERO;
    while let (Some(&(a, b)), Some(&(c, d))) = (engine.first(), decode.first()) {
        total += b.min(d).saturating_duration_since(a.max(c));
        if b <= d {
            engine = &engine[1..];
        }
        if d <= b {
            decode = &decode[1..];
        }
    }
    total
}

#[test]
fn engine_decode_intersection_excludes_idle_gaps() {
    let start = Instant::now();
    let t = |n| start + Duration::from_nanos(n);
    let engine = [(t(2), t(5)), (t(7), t(12)), (t(13), t(14))];
    let decode = [(t(0), t(2)), (t(3), t(8)), (t(9), t(12)), (t(14), t(20))];
    // [3,5), [7,8), [9,12). Touching endpoints contribute nothing.
    assert_eq!(intersection(&engine, &decode), Duration::from_nanos(6));
    assert_eq!(intersection(&decode, &engine), Duration::from_nanos(6));
    assert_eq!(intersection(&engine, &[]), Duration::ZERO);
    assert_eq!(intersection(&engine, &engine), Duration::from_nanos(9));
}

#[derive(Default)]
struct EngineTimes {
    spans: Option<Mutex<Vec<Span>>>,
    calls: AtomicU64,
    nanos: AtomicU64,
}

struct TimedEngine {
    inner: Box<dyn Engine + Send>,
    times: Arc<EngineTimes>,
}

impl Engine for TimedEngine {
    fn execute(
        &self,
        env: &Env,
        txs: &[DecodedTx],
        state: &dyn PreState,
        natives: &dyn Natives,
    ) -> Result<EngineOutput, EngineError> {
        let start = Instant::now();
        let result = self.inner.execute(env, txs, state, natives);
        let end = Instant::now();
        Metrics::add_nanos(&self.times.nanos, end - start);
        if let Some(spans) = &self.times.spans {
            spans.lock().unwrap().push((start, end));
        }
        self.times.calls.fetch_add(1, Relaxed);
        result
    }
}

#[derive(Default)]
struct Times {
    first: Duration,
    empty: Duration,
    stalls: usize,
    ready: usize,
    full: Duration,
    decode: Duration,
    wall: Duration,
    cpu: Option<Duration>,
    decodes: Vec<Span>,
    seals: Vec<Span>,
}

fn process_cpu() -> Duration {
    #[cfg(target_os = "linux")]
    {
        use rustix::time::{clock_gettime, ClockId};
        Duration::try_from(clock_gettime(ClockId::ProcessCPUTime)).unwrap()
    }
    #[cfg(not(target_os = "linux"))]
    panic!("AXION_FOLLOW_CPU_TIME=1 requires Linux")
}

// Discover the actual persistent workers once per chain, before the
// ready barrier. Sampling their counters must not enqueue timed jobs.
struct PoolWorkers([Vec<std::path::PathBuf>; 3]);

impl PoolWorkers {
    fn new(chain: &Chain) -> Self {
        fn task(_: rayon::BroadcastContext<'_>) -> std::path::PathBuf {
            fs::canonicalize("/proc/thread-self")
                .expect("AXION_FOLLOW_POOL_TIME=1 requires Linux procfs")
                .join("schedstat")
        }
        Self([
            rayon::broadcast(task),
            chain.recoverer.broadcast(task),
            chain.sealer.broadcast(task),
        ])
    }

    fn sample(&self) -> [u64; 6] {
        let mut totals = [0; 6];
        for (pool, counters) in self.0.iter().zip(totals.as_chunks_mut::<2>().0) {
            for path in pool {
                // schedstat starts with time on CPU, then time runnable
                // but waiting to run, in nanoseconds. Both are cumulative.
                let stat = fs::read_to_string(path).expect("worker schedstat");
                let mut fields = stat.split_whitespace();
                for total in &mut *counters {
                    *total += fields
                        .next()
                        .expect("schedstat field")
                        .parse::<u64>()
                        .unwrap();
                }
            }
        }
        totals
    }
}

fn block(i: usize, txs: &[Vec<u8>]) -> Block {
    let height = i as u64 + 1;
    Block {
        height,
        timestamp: 1_700_000_000 + height,
        time_nanos: (1_700_000_000 + height) * 1_000_000_000,
        prevrandao: [0; 32],
        hash: keccak256(height.to_be_bytes()).0,
        txs: txs.to_vec(),
    }
}

fn reference(text: &str, blocks: &[Block]) -> Vec<(Tip, Computed, u64)> {
    let mut state = genesis(text);
    let mut tip = Tip::default();
    let network = Network::giga_testnet_0(u64::MAX / 4);
    blocks
        .iter()
        .map(|b| {
            let out = execute(&Sequential, &mut state, &network, &tip, b.clone()).unwrap();
            assert_eq!(out.output.receipts.len(), b.txs.len());
            tip = out.tip;
            (
                tip,
                Computed {
                    app: tip.app_hash,
                    state: out.state_hash,
                    bud: out.bud_hash,
                    receipts: out.receipt_hash,
                },
                out.output.gas_used,
            )
        })
        .collect()
}

// The inline control decodes the next road synchronously before sealing.
// Both paths keep the usual overlap between sealing and planning.
fn replay(
    chain: &mut Chain,
    blocks: Vec<Block>,
    inline: bool,
    expected: &[(Tip, Computed, u64)],
    time_cpu: bool,
    time_overlap: bool,
    time_seal: bool,
) -> Times {
    let recoverer = chain.recoverer.clone();
    let network = chain.network.clone();
    let senders = chain.senders.clone();
    let decode = move |block| decode_apart(&recoverer, &network, block, &|h| senders.take(h));
    let mut times = Times::default();
    let n = blocks.len();
    let (send, receive) = sync_channel(DECODED_AHEAD);
    let mut input = blocks.into_iter();
    let mut ahead = None;
    let mut decodes = Vec::with_capacity(if time_overlap { n } else { 0 });
    if time_seal {
        times.seals.reserve(n);
    }
    let cpu_start = time_cpu.then(process_cpu);
    let start = Instant::now();
    let producer = if inline {
        None
    } else {
        let decode = decode.clone();
        let pending = std::mem::take(&mut input);
        let mut spans = std::mem::take(&mut decodes);
        Some(std::thread::spawn(move || {
            let (mut decoding, mut full) = (Duration::ZERO, Duration::ZERO);
            for b in pending {
                let t = Instant::now();
                let decoded = decode(b);
                let end = Instant::now();
                decoding += end - t;
                if time_overlap {
                    spans.push((t, end));
                }
                match send.try_send(decoded) {
                    Ok(()) => (),
                    Err(TrySendError::Full(road)) => {
                        let t = Instant::now();
                        send.send(road).unwrap();
                        full += t.elapsed();
                    }
                    Err(TrySendError::Disconnected(_)) => panic!("consumer stopped"),
                }
            }
            (decoding, full, spans)
        }))
    };
    for (i, (tip, computed, gas)) in expected.iter().enumerate() {
        let mut sync_decode = || {
            let t = Instant::now();
            let road = decode(input.next().unwrap());
            let end = Instant::now();
            times.decode += end - t;
            if time_overlap {
                decodes.push((t, end));
            }
            road
        };
        let planned = match ahead.take() {
            Some(plan) => plan,
            None => {
                let road = if i == 0 {
                    let road = if inline {
                        sync_decode()
                    } else {
                        receive.recv().unwrap()
                    };
                    times.first = start.elapsed();
                    road
                } else {
                    match receive.try_recv() {
                        Ok(road) => road,
                        Err(TryRecvError::Empty) => {
                            let t = Instant::now();
                            let road = receive.recv().unwrap();
                            times.empty += t.elapsed();
                            times.stalls += 1;
                            road
                        }
                        Err(TryRecvError::Disconnected) => panic!("missing road"),
                    }
                };
                chain.execute_road(road)
            }
        };
        let next = if i + 1 == n {
            None
        } else if inline {
            Some(sync_decode())
        } else {
            let next = receive.try_recv().ok();
            times.ready += usize::from(next.is_some());
            next
        };
        let (sealed, next) = chain.hash_and_execute_next(planned, next);
        if time_seal {
            times.seals.push(sealed.plan.as_ref().unwrap().1.seal_span);
        }
        ahead = next;
        chain.apply_road(sealed).map_err(|_| "apply").unwrap();
        chain.settle().map_err(|_| "settle").unwrap();
        chain.hand_off().map_err(|_| "hand off").unwrap();
        assert_eq!(&chain.tip, tip);
        let head = chain.head.as_ref().unwrap();
        assert_eq!(head.number, i as u64 + 1);
        assert_eq!(head.gas_used, *gas);
        assert_eq!(chain.hashes.computed.get(&head.number), Some(computed));
    }
    if let Some(thread) = producer {
        (times.decode, times.full, decodes) = thread.join().unwrap();
    }
    times.wall = start.elapsed();
    times.cpu = cpu_start.map(|before| process_cpu() - before);
    times.decodes = decodes;
    times
}

#[test]
#[ignore = "set AXION_FOLLOW_BENCH to signed fixture directories and run alone"]
fn signed_overlap() {
    // The follower lowers the priority of all three worker pools. The
    // test binary otherwise lowers only the recovery and sealing pools.
    if env::var("AXION_FOLLOW_BULK").is_ok_and(|v| v == "1") {
        rayon::ThreadPoolBuilder::new()
            .start_handler(|_| crate::priority::bulk())
            .build_global()
            .expect("run signed_overlap alone in a fresh process");
    }
    let number = |name, default| env::var(name).map_or(default, |v| v.parse::<usize>().unwrap());
    let road = number("ROAD", 500);
    let mode = number("ENGINE", 51);
    let passes = number("PASSES", 4);
    let step = env::var("AXION_FOLLOW_STEP").is_ok_and(|v| v == "1");
    let emit_oracle = env::var("AXION_FOLLOW_ORACLE").is_ok_and(|v| v == "1");
    let time_engine = env::var("AXION_FOLLOW_ENGINE_TIME").is_ok_and(|v| v == "1");
    let time_cpu = env::var("AXION_FOLLOW_CPU_TIME").is_ok_and(|v| v == "1");
    let time_pools = env::var("AXION_FOLLOW_POOL_TIME").is_ok_and(|v| v == "1");
    let time_seal = env::var("AXION_FOLLOW_SEAL_TIME").is_ok_and(|v| v == "1");
    let time_overlap = env::var("AXION_FOLLOW_OVERLAP_TIME").is_ok_and(|v| v == "1");
    assert!(
        !(time_overlap || time_seal) || time_engine,
        "overlap timing requires engine timing"
    );
    assert!(matches!(mode, 1 | 51) && passes > 0 && road > 0);
    let profiles = env::var("PROFILES").unwrap_or_else(|_| "inline,0,50,100".into());
    let profiles: Vec<_> = profiles.split(',').collect();
    for dir in env::var("AXION_FOLLOW_BENCH").unwrap().split(',') {
        let name = dir.rsplit('/').next().unwrap();
        let txs = txs(dir);
        assert!(!txs.is_empty());
        let text = fs::read_to_string(format!("{dir}/genesis.txt")).unwrap();
        let blocks: Vec<_> = txs
            .chunks(road)
            .enumerate()
            .map(|(i, x)| block(i, x))
            .collect();
        let expected = reference(&text, &blocks);
        // Compare both binaries' sequential results outside the timed replay.
        if emit_oracle {
            for (i, (tip, computed, gas)) in expected.iter().enumerate() {
                println!(
                    "oracle,{name},{i},{gas},{:?},{:?},{:?},{:?},{:?}",
                    tip.app_hash, tip.legacy_hash, computed.state, computed.bud, computed.receipts
                );
            }
        }
        let signed: Vec<_> = txs
            .into_iter()
            .map(|raw| Signed::decode(raw).unwrap())
            .collect();
        for pass in 0..passes {
            for j in 0..profiles.len() {
                let at = if j % 2 == 0 {
                    j / 2
                } else {
                    profiles.len() - j.div_ceil(2)
                };
                let profile = profiles[(at + pass) % profiles.len()];
                let inline = profile == "inline";
                let known = if inline {
                    0
                } else {
                    profile.parse::<usize>().unwrap()
                };
                assert!(known <= 100);
                let mut chain = bench_chain(genesis(&text), None);
                let pools = time_pools.then(|| PoolWorkers::new(&chain));
                if mode == 51 {
                    chain.engine = Box::new(ExactRepair::with_mode(BlockStm::default(), mode));
                }
                let engine_times = time_engine.then(|| {
                    Arc::new(EngineTimes {
                        spans: (time_overlap || time_seal)
                            .then(|| Mutex::new(Vec::with_capacity(blocks.len()))),
                        ..EngineTimes::default()
                    })
                });
                if let Some(times) = &engine_times {
                    chain.engine = Box::new(TimedEngine {
                        inner: chain.engine,
                        times: Arc::clone(times),
                    });
                }
                // Model successful RPCs verified before the first road arrives.
                for (i, tx) in signed.iter().enumerate() {
                    if i * known / 100 != (i + 1) * known / 100 {
                        chain.senders.keep_forwarded(tx, 1);
                    }
                }
                let recovered = &RECOVERED[Path::Follow as usize].count;
                let taken = &axion_admission::METRICS.forwarded_senders_taken;
                let (r, h) = (recovered.load(Relaxed), taken.load(Relaxed));
                let stages = || {
                    [
                        METRICS.plan_nanos.load(Relaxed),
                        METRICS.seal_nanos.load(Relaxed),
                        METRICS.apply_nanos.load(Relaxed),
                        METRICS.plan_seal_wait_nanos.load(Relaxed),
                        METRICS.seal_plan_wait_nanos.load(Relaxed),
                    ]
                };
                // The driver alternates two builds on complete replays so that
                // each keeps its normal overlap within a fixture. All setup and
                // the handshake finish before either timer starts.
                if step {
                    use std::io::{self, Write};
                    println!("ready,{name},{mode},{pass},{profile}");
                    io::stdout().flush().unwrap();
                    let mut line = String::new();
                    io::stdin().read_line(&mut line).unwrap();
                    assert_eq!(line.trim(), "go");
                }
                let previous = pools.as_ref().map(PoolWorkers::sample);
                let before = stages();
                let times = replay(
                    &mut chain,
                    blocks.clone(),
                    inline,
                    &expected,
                    time_cpu,
                    time_overlap,
                    time_seal,
                );
                let mut elapsed = stages();
                if let (Some(pools), Some(previous)) = (pools, previous) {
                    let mut delta = pools.sample();
                    for (nanos, start) in delta.iter_mut().zip(previous) {
                        *nanos = nanos
                            .checked_sub(start)
                            .expect("worker counters went backwards");
                    }
                    let [ec, ew, rc, rw, sc, sw] = delta;
                    println!(
                        "pool_time,{name},{mode},{pass},{profile},{ec},{ew},{rc},{rw},{sc},{sw}"
                    );
                }
                for (value, start) in elapsed.iter_mut().zip(before) {
                    *value -= start;
                }
                let [plan, seal, apply, wait_seal, wait_plan] = elapsed;
                let misses = recovered.load(Relaxed) - r;
                let hits = taken.load(Relaxed) - h;
                assert_eq!((misses + hits) as usize, signed.len());
                assert_eq!(
                    hits as usize,
                    signed.len() * known / 100,
                    "expected distinct classical transactions fitting the forwarding cache"
                );
                if let Some(cpu) = times.cpu {
                    println!("cpu_time,{name},{mode},{pass},{profile},{}", cpu.as_nanos());
                }
                if let Some(engine) = engine_times {
                    if let Some(spans) = &engine.spans {
                        let spans = spans.lock().unwrap();
                        assert_eq!(spans.len(), blocks.len());
                        let report = |stage: &str, intervals: &[Span], limit: u128| {
                            assert_eq!(intervals.len(), blocks.len());
                            let overlap = intersection(&spans, intervals).as_nanos();
                            assert!(overlap <= limit);
                            assert!(overlap <= u128::from(engine.nanos.load(Relaxed)));
                            println!("engine_{stage}_ns,{name},{mode},{pass},{profile},{overlap}");
                            overlap
                        };
                        if time_overlap {
                            let common = report("decode", &times.decodes, times.decode.as_nanos());
                            assert!(!inline || common == 0);
                        }
                        if time_seal {
                            report("seal", &times.seals, u128::from(seal));
                        }
                    }
                    println!(
                        "engine_time,{name},{mode},{pass},{profile},{},{}",
                        engine.calls.load(Relaxed),
                        engine.nanos.load(Relaxed)
                    );
                }
                println!("overlap,{name},{mode},{pass},{profile},{},{hits},{misses},{},{},{},{},{},{},{},{plan},{seal},{apply},{wait_seal},{wait_plan}",
                    blocks.len(), times.ready, times.stalls, times.wall.as_nanos(),
                    times.first.as_nanos(), times.empty.as_nanos(), times.decode.as_nanos(),
                    times.full.as_nanos());
            }
        }
    }
}
