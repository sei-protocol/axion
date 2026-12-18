//! Follows giga-testnet-0 from genesis: syncs every road from a committee
//! validator, executes it in the compatibility mode and checks the app hashes
//! the committee signs in AppQCs.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs::File;
use std::io::{Error, ErrorKind, IsTerminal, Read, Result, Write};
use std::num::NonZero;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use std::{env, fs, process::ExitCode, thread};

use alloy_primitives::{Address, B256, U256};
use rayon::{ThreadPool, ThreadPoolBuilder};
use serde_json::Value;
use seth_blockstm::BlockStm;
use seth_engine::{Engine, EngineError, Natives, NoNatives, Sequential};
use seth_executor::{
    AccountInfo, BlockError, BlockOutput, ChainSpec, FlatState, Layer, Rejection, Rows,
    StateReadError,
};
use seth_giga::apphash::Hash;
use seth_giga::autobahn::Alloc;
use seth_giga::block::{
    admission_base_fee, apply, decode_with, plan, prevrandao, seal, seal_and_plan, unix_nanos,
    Block, Decoded, ExecuteError, Network, Plan, Seal, Tip,
};
use seth_giga::cursor::{CURSOR_STORE, GENESIS_ALLOC_KEY};
use seth_giga::epochs::{ConsensusParams, EpochParams};
use seth_giga::governance;
use seth_gov::upgrade;
use seth_lthash::LtHash;
use seth_p2p::autobahn::{AppQc, LaneBlockPos};
use seth_p2p::follow::{skipped_road, Epochs, Follower, Genesis, Held, RoadBlock};
#[cfg(feature = "pq")]
use seth_p2p::hot::{Cert, Schedule};
use seth_p2p::serve::Data;
#[cfg(feature = "pq")]
use seth_pq::hot::Scheme;

use crate::epochs::{Ahead, Registry};
use seth_p2p::giga::{client_config, stream_app_qcs, BULK_KINDS, SYNC_KINDS};
use seth_p2p::handshake::{handshake, handshake_over};
use seth_p2p::mux::Mux;
use seth_p2p::tcp;
use seth_p2p::tls::{self, Plane};
use seth_p2p::verify::{verify_app_qc, Committee, Member};
use seth_rpc::{Admission as _, BlockRef, Head, HistoryRead, HistoryReadError, Lookup, Rpc};
use seth_state_layout::flat;
use tokio::sync::mpsc::{self, error::TryRecvError};
use tokio::task::{JoinHandle, JoinSet};
use tracing::{error, info, warn, Level};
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
mod rpc_chain;
mod saves;
use app_hash::AppHashTracker;
use saves::SaveState;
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
pub mod snapshot;
mod startup;
mod state_sync;
mod storage;
mod store;
mod threads;
mod validator;
use admission::{Accounts, Gate, Published, SenderRecovery, Senders};
use genesis::Genesis as GenesisFile;
use history::Road;
use metrics::{Lap, Metrics, Step, METRICS};
use recorder::Recorder;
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
        exec = exec.num_threads(cpus::budget().min(EXEC_THREADS));
    }
    let _ = exec.build_global();
    if let Some(path) = env::var_os("SETH_WIRE_STATS") {
        std::thread::spawn(move || write_wire_stats(path.as_ref()));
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
