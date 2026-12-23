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

pub mod cli;
pub mod config;
mod db_snap;
mod key;
mod ops;
mod startup;
mod validator;

/// Validates `RUST_LOG` (when set and non-empty) using the same `Targets` parser
/// as [`init_logs_with`].
pub(crate) fn validate_rust_log() -> std::result::Result<(), String> {
    match env::var("RUST_LOG") {
        Ok(spec) if !spec.is_empty() => {
            spec.parse::<Targets>()
                .map_err(|e| format!("RUST_LOG={spec}: {e}"))?;
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Logs to stdout at the levels `RUST_LOG` names, or `default_level` for
/// Axion's own crates and warn for other crates.
pub(crate) fn init_logs_with(
    default_level: config::LogLevel,
    format: config::LogFormat,
) -> std::result::Result<(), String> {
    let level = match default_level {
        config::LogLevel::Error => Level::ERROR,
        config::LogLevel::Warn => Level::WARN,
        config::LogLevel::Info => Level::INFO,
        config::LogLevel::Debug => Level::DEBUG,
        config::LogLevel::Trace => Level::TRACE,
    };
    let filter = match env::var("RUST_LOG") {
        Ok(spec) if !spec.is_empty() => spec
            .parse::<Targets>()
            .map_err(|e| format!("RUST_LOG={spec}: {e}"))?,
        _ => Targets::new()
            .with_default(Level::WARN)
            .with_target("axion", level),
    };
    // A span is logged as it closes, with its time, so a road's stages show
    // even where nothing inside them logs.
    match format {
        config::LogFormat::Text => {
            let logs = tracing_subscriber::fmt::layer()
                .with_ansi(std::io::stdout().is_terminal())
                .with_span_events(FmtSpan::CLOSE);
            tracing_subscriber::registry()
                .with(logs.with_filter(filter))
                .init();
        }
        config::LogFormat::Json => {
            let logs = tracing_subscriber::fmt::layer()
                .json()
                .with_span_events(FmtSpan::CLOSE);
            tracing_subscriber::registry()
                .with(logs.with_filter(filter))
                .init();
        }
    }
    Ok(())
}

/// Logs to stdout at the levels `RUST_LOG` names, by default Axion's own at
/// info and other crates' at warn.
fn init_logs() -> std::result::Result<(), String> {
    init_logs_with(config::LogLevel::Info, config::LogFormat::Text)
}

/// Builds the tokio and rayon runtimes and runs `fut` to completion.
pub(crate) fn run_runtime<F>(wire_stats: Option<&std::path::Path>, fut: F) -> ExitCode
where
    F: std::future::Future<Output = std::result::Result<(), String>>,
{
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
    if let Some(path) = wire_stats.map(std::path::Path::to_path_buf) {
        std::thread::spawn(move || metrics::write_wire_stats(&path));
    }
    match runtime.block_on(fut) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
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
