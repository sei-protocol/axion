//! Thin node binary crate for Axion: `main`, CLI, startup, and validator wiring.
//!
//! Owns runtime initialization ([`entrypoint`]), CLI parsing and node startup
//! ([`startup`]), and committee validator networking/lifecycle wiring
//! ([`validator`]). All road execution lives in [`axion_pipeline`], admission in
//! [`axion_admission`], and durable state/history in [`axion_storage`].
//!
//! Invariants: startup verifies genesis, committee fingerprint, and storage
//! cursors before accepting traffic or joining consensus; shutdown drains
//! active saves without holding the chain lock.

use std::env;
use std::io::IsTerminal;
use std::process::ExitCode;

use axion_pipeline::{cpus, metrics, pools, priority};
use tracing::Level;
use tracing_subscriber::filter::Targets;
use tracing_subscriber::fmt::format::FmtSpan;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::Layer as _;

pub mod config;
mod key;
mod startup;
mod validator;

/// Logs to stdout at the levels `RUST_LOG` names, by default Axion's own at
/// info and other crates' at warn.
fn init_logs() -> std::result::Result<(), String> {
    let filter = match env::var("RUST_LOG") {
        Ok(spec) if !spec.is_empty() => spec
            .parse::<Targets>()
            .map_err(|e| format!("RUST_LOG={spec}: {e}"))?,
        _ => Targets::new()
            .with_default(Level::WARN)
            .with_target("axion", Level::INFO),
    };
    // A span is logged as it closes, with its time, so a road's stages show
    // even where nothing inside them logs.
    let logs = tracing_subscriber::fmt::layer()
        .with_ansi(std::io::stdout().is_terminal())
        .with_span_events(FmtSpan::CLOSE);
    tracing_subscriber::registry()
        .with(logs.with_filter(filter))
        .init();
    Ok(())
}

pub fn entrypoint() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.get(1).map(String::as_str) == Some("key") {
        return match key::run(&args[2..]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("{e}");
                ExitCode::FAILURE
            }
        };
    }
    if let Err(e) = init_logs() {
        eprintln!("{e}");
        return ExitCode::FAILURE;
    }
    let mut runtime = tokio::runtime::Builder::new_multi_thread();
    if env::var_os("TOKIO_WORKER_THREADS").is_none() {
        runtime.worker_threads(cpus::budget());
    }
    let runtime = match runtime.enable_all().build() {
        Ok(runtime) => runtime,
        Err(e) => {
            eprintln!("starting the runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    let mut exec = rayon::ThreadPoolBuilder::new()
        .thread_name(|i| format!("exec-{i}"))
        .start_handler(|_| priority::bulk());
    if env::var_os("RAYON_NUM_THREADS").is_none() {
        exec = exec.num_threads(cpus::budget().min(pools::EXEC_THREADS));
    }
    let _ = exec.build_global();
    if let Some(path) = env::var_os("AXION_WIRE_STATS") {
        std::thread::spawn(move || metrics::write_wire_stats(path.as_ref()));
    }
    match runtime.block_on(startup::run()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
