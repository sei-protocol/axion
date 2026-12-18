//! Follows giga-testnet-0 from genesis: syncs every road from a committee
//! validator, executes it in the compatibility mode and checks the app hashes
//! the committee signs in AppQCs.

use std::collections::HashMap;
use std::io::IsTerminal;
use std::{env, process::ExitCode};

use tracing::Level;
use tracing_subscriber::filter::Targets;
use tracing_subscriber::fmt::format::FmtSpan;
use tracing_subscriber::prelude::*;

mod admission;
mod app_hash;
#[cfg(test)]
mod bench;
mod chain;
mod changelog;
mod cpus;
mod decoding;
mod disk;
mod epochs;
mod failure;
mod following;
mod genesis;
mod history;
mod hosts;
mod import;
mod keys;
mod metrics;
mod pools;
mod priority;
#[cfg(target_os = "linux")]
mod profile;
mod recorder;
mod rpc_chain;
mod saves;
pub mod snapshot;
mod startup;
mod state_sync;
mod storage;
mod store;
mod threads;
mod validator;

pub use chain::Computed;
pub use storage::{Backend, Retention, Store};

/// The EVM RPC of each member, by validator key.
type Routes = HashMap<[u8; 32], String>;

/// Logs to stdout at the levels `RUST_LOG` names, by default Seth's own at
/// info and other crates' at warn.
fn init_logs() -> std::result::Result<(), String> {
    let filter = match env::var("RUST_LOG") {
        Ok(spec) if !spec.is_empty() => spec
            .parse::<Targets>()
            .map_err(|e| format!("RUST_LOG={spec}: {e}"))?,
        _ => Targets::new()
            .with_default(Level::WARN)
            .with_target("seth", Level::INFO),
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
    if let Some(path) = env::var_os("SETH_WIRE_STATS") {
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

#[cfg(test)]
mod tests;
