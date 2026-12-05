//! Measures what bounds post-quantum authorisation at scale: how fast each
//! ML-DSA and SLH-DSA implementation signs and verifies on this machine, on
//! one core and on many. Each command prints one JSON object.

mod batch;
mod schemes;
mod votes;

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::schemes::Scheme;

const USAGE: &str = "usage: seth-pqscale impls [SECONDS] [FILTER] | batch | votes";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let report = match args.first().map(String::as_str) {
        Some("impls") => impls(
            args.get(1).and_then(|s| s.parse().ok()).unwrap_or(2.0),
            args.get(2).map_or("", String::as_str),
        ),
        Some("batch") => json!({
            "measured": true,
            "arch": std::env::consts::ARCH,
            "cpu": cpu(),
            "rows": batch::rows(),
        }),
        Some("votes") => json!({
            "measured": true,
            "arch": std::env::consts::ARCH,
            "cpu": cpu(),
            "rows": votes::rows(),
        }),
        _ => {
            eprintln!("{USAGE}");
            std::process::exit(2);
        }
    };
    println!("{report:#}");
}

/// The message a transaction's signature covers: its 32-byte signing hash.
fn message(i: u64) -> [u8; 32] {
    let mut m = [0x5e; 32];
    m[..8].copy_from_slice(&i.to_be_bytes());
    m
}

fn micros(d: Duration) -> f64 {
    d.as_secs_f64() * 1e6
}

/// Signs and verifies with every scheme whose name contains `filter`, each
/// phase for `secs` seconds.
fn impls(secs: f64, filter: &str) -> Value {
    let budget = Duration::from_secs_f64(secs);
    let cores = std::thread::available_parallelism().map_or(1, usize::from);
    let mut threads: Vec<usize> = [1, 2, 4, 8, 16, 32, 48, 64, 96, 128, 192]
        .into_iter()
        .filter(|t| *t < cores)
        .collect();
    threads.push(cores);
    let rows: Vec<Value> = schemes::all()
        .into_iter()
        .filter(|s| s.name.contains(filter))
        .map(|s| measure(&s, budget, &threads))
        .collect();
    json!({
        "measured": true,
        "arch": std::env::consts::ARCH,
        "cpu": cpu(),
        "cores": cores,
        "seconds_per_phase": secs,
        "message_bytes": 32,
        "schemes": rows,
    })
}

fn measure(s: &Scheme, budget: Duration, threads: &[usize]) -> Value {
    eprintln!("{}", s.name);
    // Sign on one core for the budget, and at least four times.
    let (mut signed, mut took) = (Vec::new(), Vec::new());
    let start = Instant::now();
    while start.elapsed() < budget || signed.len() < 4 {
        let msg = message(signed.len() as u64);
        let at = Instant::now();
        let sig = (s.sign)(&msg);
        took.push(micros(at.elapsed()));
        signed.push((msg, sig));
    }
    let sign_mean = took.iter().sum::<f64>() / took.len() as f64;
    took.sort_by(f64::total_cmp);
    let sign_p50 = took[took.len() / 2];
    let (msg, sig) = &signed[0];
    assert!((s.verify)(msg, sig), "{} refuses its own signature", s.name);
    let mut bad = sig.clone();
    bad[sig.len() / 2] ^= 1;
    assert!(!(s.verify)(msg, &bad), "{} takes a wrong signature", s.name);

    let per_second: Vec<Value> = threads
        .iter()
        .map(|&t| {
            let done = AtomicU64::new(0);
            let start = Instant::now();
            std::thread::scope(|scope| {
                for worker in 0..t {
                    let (done, signed) = (&done, &signed);
                    scope.spawn(move || {
                        let mut i = worker;
                        while start.elapsed() < budget {
                            let (msg, sig) = &signed[i % signed.len()];
                            assert!((s.verify)(msg, sig));
                            done.fetch_add(1, Relaxed);
                            i += 1;
                        }
                    });
                }
            });
            let rate = done.load(Relaxed) as f64 / start.elapsed().as_secs_f64();
            json!({ "threads": t, "verify_per_s": rate.round() })
        })
        .collect();
    let one = per_second[0]["verify_per_s"].as_f64().unwrap_or(1.0);
    json!({
        "name": s.name,
        "library": s.library,
        "standard": s.standard,
        "public_bytes": s.public,
        "signature_bytes": signed[0].1.len(),
        "signatures": signed.len(),
        "sign_us_mean": sign_mean.round(),
        "sign_us_p50": sign_p50.round(),
        "verify_us": (1e6 / one * 10.0).round() / 10.0,
        "verify": per_second,
    })
}

fn cpu() -> Value {
    let info = std::fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    let field = |name: &str| {
        info.lines()
            .find(|l| l.starts_with(name))
            .and_then(|l| l.split_once(':'))
            .map(|(_, v)| v.trim().to_owned())
    };
    let flags = field("flags")
        .or_else(|| field("Features"))
        .unwrap_or_default();
    let has: Vec<&str> = ["avx2", "avx512f", "sha_ni", "vaes", "sha2", "sha3", "asimd"]
        .into_iter()
        .filter(|f| flags.split(' ').any(|g| g == *f))
        .collect();
    json!({ "model": field("model name"), "features": has })
}
