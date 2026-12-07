//! QUASI against ML-DSA-87 and SLH-DSA-SHAKE-192f committee QCs.
//!
//! cargo bench -p seth-quasi
//!
//! Every QUASI key has a 17-level tree, one one-time key per road of a
//! 108,000-road epoch, so shares carry full-length authentication paths.
//! Building a distinct 2^17-leaf tree for each of 40 simulated validators
//! would take minutes, so validators with the same word length share one
//! epoch key: a share's verification work is the same either way.

use std::collections::HashMap;
use std::hint::black_box;

use criterion::{criterion_group, criterion_main, BatchSize, Criterion, SamplingMode};
use rayon::prelude::*;
use rayon::ThreadPool;
use seth_pq::hot::{Key, Public, Scheme};
use seth_quasi::committee::{statement, Committee, EpochKey, Qc, Statement};
use seth_quasi::guard::OneTimeLog;
use seth_quasi::hash::Address;
use seth_quasi::layout::Layout;
use seth_quasi::{stake, wots, Kind};

const N: usize = 24;
const HEIGHT: u32 = 17;
const EPOCH: u64 = 1;
const TAG: &[u8] = b"seth/app-qc";
const STATEMENTS: u32 = 64;

struct Scenario {
    name: &'static str,
    committee: Committee<N>,
    keys: Vec<EpochKey<N>>,
}

impl Scenario {
    fn new(name: &'static str, layout: Layout) -> Self {
        let mut by_len = HashMap::new();
        let keys: Vec<EpochKey<N>> = (0..layout.validators() as u16)
            .map(|v| {
                let len = layout.word_len(usize::from(v));
                let key: &EpochKey<N> = by_len.entry(len).or_insert_with(|| {
                    EpochKey::generate(&[len as u8; 32], Kind::App, EPOCH, HEIGHT, v, &layout)
                });
                key.clone().impersonate(v)
            })
            .collect();
        let publics = keys.iter().map(EpochKey::public).collect();
        let committee = Committee::new(Kind::App, EPOCH, HEIGHT, layout, publics).unwrap();
        Self {
            name,
            committee,
            keys,
        }
    }

    fn key(&self, validator: usize) -> &EpochKey<N> {
        &self.keys[validator]
    }

    /// The validator signing the longest word.
    fn widest(&self) -> usize {
        let layout = self.committee.layout();
        (0..layout.validators())
            .max_by_key(|&v| layout.word_len(v))
            .unwrap()
    }

    fn qc(&self, leaf: u32, m: &Statement, signers: &[usize]) -> Qc<N> {
        let shares = signers
            .iter()
            .map(|&v| {
                let share = self.key(v).sign_unlogged(&self.committee, leaf, m).unwrap();
                (v as u16, share)
            })
            .collect();
        self.committee.aggregate(leaf, m, shares).unwrap()
    }
}

fn statements() -> Vec<Statement> {
    (0..STATEMENTS)
        .map(|leaf| statement(Kind::App, EPOCH, leaf, &leaf.to_be_bytes()))
        .collect()
}

fn pool(threads: usize) -> ThreadPool {
    rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .build()
        .unwrap()
}

fn worst_qc(layout: &Layout) -> usize {
    let bytes = |signers: Vec<usize>| -> usize {
        signers
            .iter()
            .map(|&v| 2 + (wots::chains(layout.word_len(v)) + HEIGHT as usize) * N)
            .sum()
    };
    bytes(layout.lightest_quorum()).max(bytes(layout.heaviest_quorum()))
}

fn scenarios() -> Vec<Scenario> {
    let mainnet = stake::mainnet();
    vec![
        Scenario::new("equal25", Layout::one_each(&stake::equal(25)).unwrap()),
        Scenario::new("equal40", Layout::one_each(&stake::equal(40)).unwrap()),
        Scenario::new(
            "mainnet40-cheapest",
            Layout::cheapest(&mainnet, worst_qc).unwrap(),
        ),
    ]
}

fn quasi(c: &mut Criterion) {
    let scenarios = scenarios();
    let ms = statements();
    let one = pool(1);
    let eight = pool(8);

    for s in &scenarios {
        let widest = s.widest();
        let key = s.key(widest);
        let mut g = c.benchmark_group(format!("quasi/{}", s.name));
        let mut leaf = 0;
        g.bench_function(
            format!("sign d={}", s.committee.layout().word_len(widest)),
            |b| {
                b.iter(|| {
                    leaf = (leaf + 1) % STATEMENTS;
                    black_box(
                        key.sign_unlogged(&s.committee, leaf, &ms[leaf as usize])
                            .unwrap(),
                    )
                })
            },
        );

        let shares: Vec<_> = (0..STATEMENTS)
            .map(|leaf| {
                key.sign_unlogged(&s.committee, leaf, &ms[leaf as usize])
                    .unwrap()
            })
            .collect();
        let mut leaf = 0;
        g.bench_function("verify share", |b| {
            b.iter(|| {
                leaf = (leaf + 1) % STATEMENTS;
                let i = leaf as usize;
                s.committee
                    .verify_share(widest as u16, leaf, &ms[i], &shares[i])
                    .unwrap()
            })
        });

        let layout = s.committee.layout();
        for (label, signers) in [
            ("lightest", layout.lightest_quorum()),
            ("heaviest", layout.heaviest_quorum()),
        ] {
            if label == "heaviest" && signers == layout.lightest_quorum() {
                continue;
            }
            let qc = s.qc(0, &ms[0], &signers);
            let name = format!("verify qc {label} q={} {}B", signers.len(), qc.wire_len());
            for (threads, pool) in [(1, &one), (8, &eight)] {
                g.bench_function(format!("{name} {threads}t"), |b| {
                    b.iter(|| pool.install(|| s.committee.verify(0, &ms[0], &qc).unwrap()))
                });
            }
        }
        g.finish();
    }

    let mut g = c.benchmark_group("quasi/keygen");
    for d in [3, 4, 5] {
        let address = Address::new(Kind::App, EPOCH).with_leaf(9);
        g.bench_function(format!("one-time key d={d} 1t"), |b| {
            b.iter(|| wots::leaf(&[1u8; N], &[2u8; N], address, d))
        });
    }
    g.sample_size(10).sampling_mode(SamplingMode::Flat);
    for (name, weights) in [("equal25", stake::equal(25)), ("equal40", stake::equal(40))] {
        let layout = Layout::one_each(&weights).unwrap();
        g.bench_function(
            format!("epoch {name} d={} 2^{HEIGHT} keys 8t", layout.word_len(0)),
            |b| {
                b.iter(|| {
                    eight.install(|| {
                        EpochKey::<N>::generate(&[3; 32], Kind::App, EPOCH, HEIGHT, 0, &layout)
                    })
                })
            },
        );
    }
    g.finish();

    let dir = std::env::var_os("CARGO_TARGET_TMPDIR").map_or_else(std::env::temp_dir, Into::into);
    let path = dir.join("seth-quasi-bench.log");
    let mut g = c.benchmark_group("quasi/guard");
    let mut next = 0u32;
    g.bench_function("reserve leaf, fsync", |b| {
        b.iter_batched(
            || {
                if next == 0 {
                    let _ = std::fs::remove_file(&path);
                }
                next = (next + 1) % 100_000;
                (OneTimeLog::open(&path).unwrap(), next)
            },
            |(mut log, leaf)| log.reserve(leaf, &ms[0]).unwrap(),
            BatchSize::PerIteration,
        )
    });
    g.finish();
    let _ = std::fs::remove_file(&path);
}

/// The committee baselines: `q` signers, each with its own key.
fn baselines(c: &mut Criterion) {
    let one = pool(1);
    let eight = pool(8);
    let msg = [7u8; 32];
    for (name, scheme, threads) in [
        ("ml-dsa-87", Scheme::MlDsa87, 0),
        ("slh-192f", Scheme::Slh192fShake, 0),
        ("slh-192f", Scheme::Slh192fShake, 4),
    ] {
        let keys: Vec<Key> = (0..27u8)
            .map(|i| Key::from_seed_on(scheme, &[i; 32], threads))
            .collect();
        let mut g = c.benchmark_group(format!("baseline/{name}"));
        if scheme == Scheme::Slh192fShake {
            g.sample_size(10);
        }
        g.bench_function(
            format!(
                "sign {}",
                if threads == 0 {
                    "library".into()
                } else {
                    format!("{threads}t")
                }
            ),
            |b| b.iter(|| black_box(keys[0].sign(TAG, &msg))),
        );
        if threads != 0 {
            g.finish();
            continue;
        }
        let publics: Vec<Public> = keys
            .iter()
            .map(|k| Public::new(scheme, &k.public()).unwrap())
            .collect();
        let sigs: Vec<Vec<u8>> = keys.iter().map(|k| k.sign(TAG, &msg)).collect();
        g.bench_function("verify", |b| {
            b.iter(|| assert!(publics[0].verify(TAG, &msg, &sigs[0])))
        });
        for q in [17, 27] {
            let verify_all = || {
                publics[..q]
                    .par_iter()
                    .zip(&sigs[..q])
                    .all(|(p, s)| p.verify(TAG, &msg, s))
            };
            for (threads, pool) in [(1, &one), (8, &eight)] {
                g.bench_function(
                    format!("verify qc q={q} {}B {threads}t", q * (2 + sigs[0].len())),
                    |b| b.iter(|| assert!(pool.install(verify_all))),
                );
            }
        }
        g.finish();
    }
}

criterion_group!(benches, quasi, baselines);
criterion_main!(benches);
