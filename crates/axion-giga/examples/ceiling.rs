//! Executes pre-signed roads offline and reports how many transactions a
//! second Axion decodes, executes and commits.
//!
//! `ceiling <dirs> <road sizes> <threads>`, each a comma-separated list. Each
//! dir holds `genesis.txt` and `txs.bin` from sei-load's offline generator.
//! Generate CLOB orders with a 1,000,000 gas limit: a new slot costs 72,000
//! gas, so at 200,000 each order runs out of gas.
//! `SEQUENTIAL` runs without Block-STM, `EVM2` sequentially on evm2,
//! `EVM2_BLOCK_STM` Block-STM on evm2, and `MIN_GAS` overrides the gas floor.
//! `EXACT_REPAIR=1` selects ordered speculative execution with --features exact-repair.
//! `PIPELINE=n` seals each road on `n` more threads while the next executes;
//! `seal` is the time sealing took, and `wait` the part of it execution
//! waited on, which is also in `plan`.

use std::time::{Duration, Instant};
use std::{env, fs};

use alloy_primitives::{hex, keccak256, U256};
use axion_blockstm::{BlockStm, Interpreter};
use axion_engine::{Engine, Sequential};
use axion_executor::FlatState;
use axion_giga::block::{
    apply, commit, decode, plan, plan_next, seal, Block, Executed, Network, Tip,
};
use axion_state_layout::flat::Write;
use axion_state_layout::{balance_key, code_hash_key, code_key, storage_key};

// The allocator axion-follow runs with.
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn arr<const N: usize>(s: &str) -> [u8; N] {
    let mut out = [0; N];
    let b = hex::decode(s).expect("hex");
    out[N - b.len()..].copy_from_slice(&b);
    out
}

fn genesis(text: &str) -> FlatState {
    let mut writes = Vec::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split(' ').collect();
        let addr: [u8; 20] = arr(f[1]);
        match f[0] {
            "A" => {
                let bal = U256::from_be_bytes::<32>(arr(f[2]));
                if !bal.is_zero() {
                    writes.push(Write {
                        key: balance_key(&addr).to_vec(),
                        value: Some(bal.to_be_bytes::<32>().to_vec()),
                    });
                }
                if f.len() > 3 && !f[3].is_empty() {
                    let code = hex::decode(f[3]).expect("code");
                    writes.push(Write {
                        key: code_hash_key(&addr).to_vec(),
                        value: Some(keccak256(&code).to_vec()),
                    });
                    writes.push(Write {
                        key: code_key(&addr).to_vec(),
                        value: Some(code),
                    });
                }
            }
            _ => writes.push(Write {
                key: storage_key(&addr, &arr(f[2])).to_vec(),
                value: Some(arr::<32>(f[3]).to_vec()),
            }),
        }
    }
    let mut state = FlatState::new();
    state.apply(0, &writes).expect("genesis");
    state
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let list = |i: usize| args[i].split(',').map(str::to_owned).collect::<Vec<_>>();
    for dir in list(1) {
        let raw = fs::read(format!("{dir}/txs.bin")).expect("txs");
        let mut txs = Vec::new();
        let mut at = 0;
        while at < raw.len() {
            let len = u32::from_be_bytes(raw[at..at + 4].try_into().expect("len")) as usize;
            txs.push(raw[at + 4..at + 4 + len].to_vec());
            at += 4 + len;
        }
        let text = fs::read_to_string(format!("{dir}/genesis.txt")).expect("genesis");
        for threads in list(3) {
            let threads: usize = threads.parse().expect("threads");
            let pool = rayon::ThreadPoolBuilder::new()
                .num_threads(threads)
                .build()
                .expect("pool");
            for road in list(2) {
                let road: usize = road.parse().expect("road");
                let state = genesis(&text);
                pool.install(|| run(&dir, &txs, road, threads, state));
            }
        }
    }
}

fn run(dir: &str, txs: &[Vec<u8>], road: usize, threads: usize, mut state: FlatState) {
    let mut block_stm = BlockStm::default();
    if let Some(g) = env::var("MIN_GAS").ok().and_then(|v| v.parse().ok()) {
        block_stm.min_gas = g;
    }
    if env::var_os("EVM2_BLOCK_STM").is_some() {
        block_stm.interpreter = Interpreter::Evm2;
    }
    let engine: &dyn Engine = if env::var_os("EVM2").is_some() {
        &axion_engine::Evm2Sequential
    } else if env::var_os("SEQUENTIAL").is_some() {
        &Sequential
    } else {
        &block_stm
    };
    #[cfg(feature = "exact-repair")]
    let repair = axion_blockstm::ExactRepair::new(block_stm);
    let engine: &dyn Engine = if env::var_os("EXACT_REPAIR").is_some() {
        assert!(
            env::var_os("SEQUENTIAL").is_none() && env::var_os("EVM2").is_none(),
            "choose only one execution engine"
        );
        #[cfg(not(feature = "exact-repair"))]
        panic!("rebuild with --features exact-repair");
        #[cfg(feature = "exact-repair")]
        &repair
    } else {
        engine
    };
    let sealer = env::var("PIPELINE").ok().map(|n| {
        rayon::ThreadPoolBuilder::new()
            .num_threads(n.parse().expect("PIPELINE"))
            .build()
            .expect("sealer")
    });
    let network = Network::giga_testnet_0(u64::MAX / 4);
    let mut tip = Tip::default();
    let (mut d, mut p, mut c) = (Duration::ZERO, Duration::ZERO, Duration::ZERO);
    let (mut s, mut w) = (Duration::ZERO, Duration::ZERO);
    let (mut n, mut failed, mut gas) = (0usize, 0usize, 0u64);
    let mut done = |out: Executed, tip: &mut Tip| {
        n += out.output.receipts.len();
        failed += out.output.receipts.iter().filter(|r| !r.status).count();
        gas += out.output.gas_used;
        *tip = out.tip;
    };
    let mut ahead = None;
    let all = Instant::now();
    for (i, chunk) in txs.chunks(road).enumerate() {
        let height = i as u64 + 1;
        let block = Block {
            height,
            timestamp: 1_700_000_000 + height,
            time_nanos: (1_700_000_000 + height) * 1_000_000_000,
            prevrandao: [0; 32],
            hash: keccak256(height.to_be_bytes()).0,
            txs: chunk.to_vec(),
        };
        let t0 = Instant::now();
        let decoded = decode(&network, block);
        let t1 = Instant::now();
        d += t1 - t0;
        match (&sealer, ahead.take()) {
            (Some(sealer), Some(last)) => {
                let (mut sealed, mut sealing) = (None, Duration::ZERO);
                let (next, planning) = sealer.in_place_scope(|scope| {
                    scope.spawn(|_| {
                        let t = Instant::now();
                        sealed = Some(seal(&state, &network, &tip, &last));
                        sealing = t.elapsed();
                    });
                    let next = plan_next(engine, &state, &network, &last, decoded);
                    (next, t1.elapsed())
                });
                let t2 = Instant::now();
                s += sealing;
                w += (t2 - t1).saturating_sub(planning);
                let sealed = sealed.expect("sealed").expect("seal");
                let out = apply(&mut state, last, sealed).expect("apply");
                p += t2 - t1;
                c += t2.elapsed();
                done(out, &mut tip);
                ahead = Some(next.expect("plan"));
            }
            (Some(_), None) => {
                ahead = Some(plan(engine, &state, &network, &tip, decoded).expect("plan"));
                p += t1.elapsed();
            }
            (None, _) => {
                let planned = plan(engine, &state, &network, &tip, decoded).expect("plan");
                let t2 = Instant::now();
                let out = commit(&mut state, &network, &tip, planned).expect("commit");
                p += t2 - t1;
                c += t2.elapsed();
                done(out, &mut tip);
            }
        }
    }
    if let Some(last) = ahead {
        let t2 = Instant::now();
        let out = commit(&mut state, &network, &tip, last).expect("commit");
        c += t2.elapsed();
        done(out, &mut tip);
    }
    let secs = all.elapsed().as_secs_f64();
    let per = |x: Duration| x.as_secs_f64() / n as f64 * 1e6;
    println!(
        "{dir} threads={threads} road={road} txs={n} failed={failed} gas/tx={} tx/s={:.0} us/tx: decode={:.2} plan={:.2} commit={:.2} seal={:.2} wait={:.2} app={}",
        gas / n as u64, n as f64 / secs, per(d), per(p), per(c), per(s), per(w), &hex::encode(tip.app_hash)[..16]
    );
}
