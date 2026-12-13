//! Follows giga-testnet-0 from genesis: syncs every road from a committee
//! validator, executes it in the compatibility mode and checks the app hashes
//! the committee signs in AppQCs.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs::File;
use std::io::{Error, ErrorKind, IsTerminal, Read, Result, Write};
use std::net::SocketAddr;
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
use seth_giga::autobahn::{evm_genesis, Alloc};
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
#[cfg(feature = "pq")]
use seth_p2p::giga::BULK_KINDS;
use seth_p2p::giga::{client_config, stream_app_qcs};
use seth_p2p::handshake::handshake;
#[cfg(feature = "pq")]
use seth_p2p::handshake::handshake_over;
use seth_p2p::mux::Mux;
use seth_p2p::tcp;
#[cfg(feature = "pq")]
use seth_p2p::tls::{self, Plane};
use seth_p2p::verify::{verify_app_qc, Committee, Member};
use seth_rpc::{Admission as _, BlockRef, Head, Lookup, Rpc};
use seth_state_layout::flat;
use tokio::net::TcpListener;
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::mpsc::{self, error::TryRecvError};
use tokio::task::{JoinHandle, JoinSet};
use tracing::{error, info, warn, Level};
use tracing_subscriber::filter::Targets;
use tracing_subscriber::fmt::format::FmtSpan;
use tracing_subscriber::prelude::*;

mod admission;
#[cfg(test)]
mod bench;
mod changelog;
mod cpus;
mod disk;
mod epochs;
mod genesis;
mod history;
mod hosts;
mod import;
mod metrics;
mod priority;
#[cfg(target_os = "linux")]
mod profile;
mod recorder;
pub mod snapshot;
mod state_sync;
mod storage;
mod store;
mod threads;
mod validator;
use admission::{Accounts, Gate, Published, Recovering, Senders};
use genesis::Genesis as GenesisFile;
use history::Road;
use metrics::{Lap, Metrics, Step, METRICS};
use recorder::Recorder;
pub use storage::{Backend, Retention, Store};

const USAGE: &str = "usage: seth-follow <autobahn.json> --genesis FILE [--peer host:port] [--first-road N] \
                     [--data DIR [--min-free-gib N]] [--metrics host:port [--cpu-profile]] \
                     [--store redb|changelog] [--role validator|rpc|archive] [--history ROADS|all|none] [--rpc host:port [--receipts-mib N]] [--forward URL] [--sequential] \
                     [--import DUMP --app-hash HEX | --restore SNAPSHOT|- [--app-hash HEX]] [--upgrades FILE] \
                     [--snapshots DIR] [--state-sync-snapshots DIR] [--snapshot-every ROADS] [--unsafe-skip-upgrades H[,H...]] \
                     [--giga-test-upgrades] [--node-key FILE] [--validator-key FILE --validator-listen host:port \
                     --validator-addr host:port --evm-rpc URL \
                     [--tick-ms MS] [--mempool-txs N] [--served-mib N] [--served-roads N] [--served-disk-gib N]]\n\n\
                     --upgrades FILE replaces the built-in upgrade names with those in FILE, one per line or \
                     comma-separated. Seth applies each as an upgrade that changes nothing it executes, so list only \
                     such upgrades. --cpu-profile answers CPU profiles to \
                     callers on a loopback address, so a proxy on the same host that forwards to 127.0.0.1 must \
                     not forward /debug/pprof/profile.";
/// Roads of history kept without `--history`: sei-chain's default
/// `LookbackWindow` in `sei-db/config/gc_config.go`, 12 hours at 100 blocks/s.
const HISTORY: u64 = 12 * 60 * 60 * 100;
const DIAL_TIMEOUT: Duration = Duration::from_secs(10);
const RECONNECT: Duration = Duration::from_secs(1);
/// How long a peer may go without finalising a road before trying another.
const STALL: Duration = Duration::from_secs(60);
/// Roads whose hashes are kept to check AppQCs that arrive after them.
const KEEP: u64 = 4096;
/// The most AppQCs queued ahead of execution. More than one lets a new
/// validator's AppQCs in ahead of a distant one an earlier validator sent.
const QUEUED_APP_QCS: usize = 64;
const LOG_INTERVAL: Duration = Duration::from_secs(10);
/// Checked roads between saves of the state to `--data`.
const SAVE_EVERY: u64 = 1000;
/// How often the follow loop looks whether a save it waits for finished.
const SAVE_POLL: Duration = Duration::from_millis(10);
/// How long after a graceful stop begins the save of the head may run,
/// under the 30 s Kubernetes gives a pod to stop by default.
const STOP_SAVE_WITHIN: Duration = Duration::from_secs(25);
/// Roads between two snapshots without `--snapshot-every`.
const SNAPSHOT_EVERY: u64 = 10 * SAVE_EVERY;
/// Roads decoded ahead of the one executing.
const DECODED_AHEAD: usize = 4;

/// Roads fetched and verified ahead of transaction decoding, so lane-block
/// fetches overlap sender recovery on high-latency links.
const FETCHED_AHEAD: usize = 4;
/// Why the follower refuses transactions sent to it without `--forward`.
const REFUSAL: &str =
    "this node takes no transactions; start it with --forward or --validator-key to take them";

/// A flag's value, which must be a number above 0.
fn positive<T: std::str::FromStr + PartialOrd + Default>(
    value: &str,
) -> std::result::Result<T, &'static str> {
    value
        .parse()
        .ok()
        .filter(|n| *n > T::default())
        .ok_or("takes a number above 0")
}

/// What is wrong with the command line, then how to use it.
fn usage(why: impl std::fmt::Display) -> String {
    format!("{why}\n{USAGE}")
}

fn invalid(e: impl ToString) -> Error {
    Error::new(ErrorKind::InvalidData, e.to_string())
}

#[derive(Clone)]
struct Peer {
    node_key: [u8; 32],
    address: String,
}

/// The hashes Seth computed for one road, to explain a divergence.
#[derive(Debug, Clone, PartialEq)]
pub struct Computed {
    app: Hash,
    state: Hash,
    bud: Hash,
    receipts: Hash,
}

/// How following each validator last ended, to tell when none of them
/// serves the follower's next road any more.
struct Skips(Vec<Ended>);

#[derive(Clone, Copy, PartialEq)]
enum Ended {
    Otherwise,
    Unreachable,
    Skipped(u64),
}

impl Skips {
    fn new(validators: usize) -> Self {
        Skips(vec![Ended::Otherwise; validators])
    }

    /// Notes how following validator `peer` ended, and returns the road it
    /// skipped once every validator either skipped that road on its latest
    /// stream or could not be reached since.
    fn note(&mut self, peer: usize, halt: &Halt) -> Option<u64> {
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

/// Why following stopped for good, as opposed to a peer failing.
#[derive(Debug)]
enum Halt {
    Fatal(String),
    Peer(Error),
    /// The peer could not be connected to.
    Unreachable(Error),
    /// Road `block` needs an upgrade this binary has no handler for.
    Upgrade {
        plan: upgrade::Plan,
        block: u64,
    },
}

impl From<Error> for Halt {
    fn from(e: Error) -> Self {
        Halt::Peer(e)
    }
}

struct Chain {
    engine: Box<dyn Engine + Send>,
    network: Network,
    epochs: Registry,
    state: FlatState,
    tip: Tip,
    /// Road `next - 1` as the RPC serves it, if it executed or was recorded.
    head: Option<Arc<Road>>,
    next: u64,
    /// The road this run started executing from.
    started: u64,
    computed: BTreeMap<u64, Computed>,
    checked: u64,
    /// AppQCs for roads not executed yet. They outlive the peer that sent
    /// them, and a stream is read only while fewer than [`QUEUED_APP_QCS`]
    /// are queued.
    signed: BTreeMap<u64, Hash>,
    store: Option<Arc<dyn Store>>,
    /// Records executed roads into the store's history.
    recorder: Option<Arc<Recorder>>,
    /// The recorded roads the RPC read last.
    recent_roads: Arc<RecentRoads>,
    saved: u64,
    /// The checked road of the last finished save.
    saved_checked: u64,
    saving: Option<Saving>,
    /// A save frozen at a snapshot's road while another ran, which starts
    /// as that one finishes.
    queued: Option<Frozen>,
    /// Set from when road `next` does not execute until the follow loop has
    /// saved the chain before it halts.
    save_before_halt: bool,
    /// Roads of history the store keeps for the RPC, `u64::MAX` for `all` and 0
    /// for `none`.
    history: u64,
    /// The committee member app-voting for each executed road.
    validator: Option<Arc<seth_validator::node::Node>>,
    /// The EVM RPC of each other member, which takes the transactions of the
    /// senders in its shard.
    routes: Arc<Routes>,
    /// The executed state as transaction admission reads it.
    published: Arc<Published>,
    /// The senders of transactions this node admitted, for decoding roads.
    senders: Arc<Senders>,
    /// Writes snapshots of the state, with `--snapshots`.
    snapshots: Option<snapshot::Producer>,
    /// Writes chapter 04 state-sync snapshots, with `--state-sync-snapshots`.
    state_sync: Option<state_sync::Producer>,
    /// Hashes a road while the next one executes.
    sealer: ThreadPool,
    /// Decodes roads ahead of execution and recovers their senders.
    recoverer: Arc<ThreadPool>,
    /// Submissions waiting for `recoverer` to recover their senders.
    recovering: Arc<Recovering>,
    /// The saved rows the state reads through, for decoding to read ahead.
    saved_rows: SavedRows,
}

/// The EVM RPC of each member, by validator key.
type Routes = HashMap<[u8; 32], String>;

impl Chain {
    /// The span of one stage of `road`, at debug so that it is off unless
    /// `RUST_LOG` turns it on; while off, its fields are not computed.
    fn span(&self, stage: &'static str, road: u64, next: Option<u64>) -> tracing::Span {
        tracing::debug_span!(
            "road",
            stage,
            road,
            epoch = self.epochs.epoch(road).map(|e| e.index),
            next
        )
    }

    /// Executes `road` on the chain without changing it, for
    /// [`Chain::seal`].
    fn plan(&self, road: Decoded) -> Planned {
        let _span = self.span("execute", road.block().height, None).entered();
        Planned::of(road, |road| {
            let started = Instant::now();
            let plan = plan(&*self.engine, &self.state, &self.network, &self.tip, road);
            Metrics::add_nanos(&METRICS.plan_nanos, started.elapsed());
            plan
        })
    }

    /// Hashes a road [`Chain::plan`] executed for [`Chain::extend`] to apply.
    /// Given `next`, it executes that road meanwhile on the state `planned`
    /// leaves.
    fn seal(&self, planned: Planned, next: Option<Decoded>) -> (Sealed, Option<Planned>) {
        let Planned {
            index,
            timestamp,
            time_nanos,
            prevrandao,
            hash,
            txs,
            plan,
            started,
        } = planned;
        let executing = next.as_ref().map(|next| next.block().height);
        let _span = self.span("seal", index, executing).entered();
        let sealing = Instant::now();
        // The admission view's rows build on the sealer, beside the seal.
        let (sealed, next) = match (plan, next) {
            (Ok(plan), Some(next)) => {
                let (mut sealed, mut accounts) = (None, None);
                let next = self.sealer.in_place_scope(|scope| {
                    scope.spawn(|_| accounts = Some(Accounts::of(plan.pending())));
                    Planned::of(next, |next| {
                        let ((seal, sealing, sealed_at), (next, planning, planned_at)) =
                            seal_and_plan(
                                &*self.engine,
                                &self.sealer,
                                &self.state,
                                &self.network,
                                &self.tip,
                                &plan,
                                next,
                            );
                        Metrics::add_nanos(&METRICS.seal_nanos, sealing);
                        Metrics::add_nanos(&METRICS.plan_nanos, planning);
                        let waited = sealed_at.abs_diff(planned_at);
                        let waiting = if sealed_at > planned_at {
                            &METRICS.plan_seal_wait_nanos
                        } else {
                            &METRICS.seal_plan_wait_nanos
                        };
                        Metrics::add_nanos(waiting, waited);
                        sealed = Some(seal);
                        next
                    })
                });
                let accounts = accounts.expect("accounts");
                let sealed = sealed.expect("sealed").map(|seal| (plan, seal, accounts));
                (sealed, Some(next))
            }
            (Ok(plan), None) => {
                let (seal, accounts) = self.sealer.join(
                    || seal(&self.state, &self.network, &self.tip, &plan),
                    || Accounts::of(plan.pending()),
                );
                Metrics::add_nanos(&METRICS.commit_nanos, sealing.elapsed());
                Metrics::add_nanos(&METRICS.seal_nanos, sealing.elapsed());
                (seal.map(|seal| (plan, seal, accounts)), None)
            }
            (Err(e), _) => (Err(e), None),
        };
        let sealed = Planned {
            index,
            timestamp,
            time_nanos,
            prevrandao,
            hash,
            txs,
            plan: sealed,
            started,
        };
        (sealed, next)
    }

    /// Resumes the chain from the state `store` saved, if any, and tells
    /// whether there was one.
    fn resume(&mut self, store: &dyn Store) -> storage::Result<bool> {
        let Some((next, checked, tip, computed, state)) = store.load()? else {
            return Ok(false);
        };
        let app_hash = hex::encode(tip.app_hash);
        info!(road = next, checked, %app_hash, "resuming");
        (self.next, self.checked, self.tip) = (next, checked, tip);
        (self.computed, self.state, self.saved) = (computed, state, next - 1);
        self.published.reset(&self.state, next);
        self.head = store.road(next - 1)?.map(Arc::new);
        Ok(true)
    }

    /// Extends the chain with a road [`Chain::seal`] hashed on it.
    fn extend(&mut self, sealed: Sealed) -> std::result::Result<(), Halt> {
        let Planned {
            index,
            timestamp,
            time_nanos,
            prevrandao,
            hash: block_hash,
            mut txs,
            plan,
            started,
        } = sealed;
        let _span = self.span("commit", index, None).entered();
        let parent_hash = self.tip.block_hash;
        let mut accounts = Accounts::default();
        let executed = match plan.and_then(|(plan, seal, of_plan)| {
            let started = Instant::now();
            accounts = of_plan;
            let applying = Instant::now();
            let executed = apply(&mut self.state, plan, seal);
            Metrics::add_nanos(&METRICS.apply_nanos, applying.elapsed());
            Metrics::add_nanos(&METRICS.commit_nanos, started.elapsed());
            executed
        }) {
            Ok(executed) => executed,
            Err(ExecuteError::Invalid(e)) => {
                // A halt such as an upgrade's is resumed by a restart from
                // here, on a binary that has its handler.
                self.save_before_halt = true;
                if let BlockError::Engine(EngineError::Hook(error)) = &e {
                    if let Some(upgrade::Halt::Needed { plan, block }) = error.downcast_ref() {
                        return Err(Halt::Upgrade {
                            plan: plan.clone(),
                            block: *block,
                        });
                    }
                }
                return Err(Halt::Fatal(format!("road {index} does not execute: {e:?}")));
            }
            Err(ExecuteError::Apply(e)) => {
                return Err(Halt::Fatal(format!("road {index} does not apply: {e:?}")));
            }
        };
        Metrics::add_nanos(&METRICS.execute_nanos, started.elapsed());
        METRICS.roads.fetch_add(1, Relaxed);
        METRICS.gas.fetch_add(executed.output.gas_used, Relaxed);
        METRICS.rejected(&executed.output.rejected);
        METRICS.removed(&executed.removed);
        log_rejected(index, txs.len(), &executed.output, self.network.gas_limit);
        let (rows, deleted) = self.state.held();
        METRICS.held_rows.store(rows as u64, Relaxed);
        METRICS.held_deleted.store(deleted as u64, Relaxed);
        let mut output = executed.output;
        // Only the executed transactions are in the block.
        METRICS.txs.fetch_add(output.receipts.len() as u64, Relaxed);
        let txs = output.take_executed(&mut txs);
        let receipts = std::mem::take(&mut output.receipts);
        let road = Road {
            number: index,
            hash: block_hash,
            parent_hash,
            timestamp,
            time_nanos,
            mix_hash: prevrandao,
            gas_limit: self.network.gas_limit,
            gas_used: output.gas_used,
            state_root: executed.state_hash,
            base_fees: executed.base_fees.to_vec(),
            txs,
            receipts,
        };
        if let Some(s) = &mut self.state_sync {
            s.executed(index, executed.app_data);
        }
        self.tip = executed.tip;
        drop_apart((output, self.head.replace(Arc::new(road))));
        self.computed.insert(
            index,
            Computed {
                app: executed.tip.app_hash,
                state: executed.state_hash,
                bud: executed.bud_hash,
                receipts: executed.receipt_hash,
            },
        );
        while self.computed.len() as u64 > KEEP {
            self.computed.pop_first();
        }
        self.next = index + 1;
        self.published.road(accounts, self.next);
        self.published
            .set_base_fee(admission_base_fee(&executed.base_fees));
        METRICS.next_road.store(self.next, Relaxed);
        METRICS.head_time.store(timestamp, Relaxed);
        Ok(())
    }

    /// The last executed road to record for the RPC's history, with its
    /// recorder and the first road to keep. It is queued once the chain is
    /// released, as the recorder may wait for room.
    fn head_record(&self) -> Option<(Arc<Recorder>, Arc<Road>, u64)> {
        let (Some(recorder), Some(road)) = (&self.recorder, &self.head) else {
            return None;
        };
        let keep_from = (road.number + 1).saturating_sub(self.history);
        Some((recorder.clone(), road.clone(), keep_from))
    }

    /// Checks an AppQC against the computed app hash, or queues it until its
    /// road executes.
    fn receive_qc(&mut self, road: u64, signed: Hash, qc: &AppQc) -> std::result::Result<(), Halt> {
        if let Some(s) = &mut self.snapshots {
            s.signed(road, qc);
        }
        if let Some(s) = &mut self.state_sync {
            s.signed(road, qc);
        }
        self.receive(road, signed)
    }

    fn receive(&mut self, road: u64, signed: Hash) -> std::result::Result<(), Halt> {
        if road < self.next {
            return self.check(road, signed);
        }
        let replaced = self.signed.insert(road, signed);
        METRICS
            .app_qcs_queued
            .store(self.signed.len() as u64, Relaxed);
        match replaced {
            Some(other) if other != signed => Err(Halt::Fatal(format!(
                "road {road}: the committee signed both app hash {} and {}",
                hex::encode(other),
                hex::encode(signed)
            ))),
            _ => Ok(()),
        }
    }

    /// How many executed roads no AppQC has confirmed yet.
    fn unchecked(&self) -> u64 {
        self.next - self.checked - 1
    }

    /// Whether to wait for an AppQC before executing more roads: half of
    /// [`KEEP`] roads are unchecked and none queued will check once they run.
    fn awaits_app_qc(&self) -> bool {
        self.unchecked() >= KEEP / 2 && self.signed.range(self.next..).next().is_none()
    }

    /// Registers the epochs the executed head reaches, then hands the head
    /// to this committee member, which votes for it and learns its senders'
    /// nonces. It takes only shared access, so reads go on while the member
    /// waits for its own lock.
    fn hand_off(&self) -> std::result::Result<(), Halt> {
        let Some(head) = &self.head else {
            return Ok(());
        };
        let wrote = self
            .network
            .epochs
            .as_ref()
            .is_some_and(|p| p.may_write(head.number));
        if wrote {
            self.record_epochs()
                .map_err(|e| Halt::Fatal(format!("registering epochs: {e}")))?;
        }
        self.epochs
            .reach(head.number, self.keep_from())
            .map_err(|e| Halt::Fatal(format!("registering epochs: {e}")))?;
        let Some(v) = &self.validator else {
            return Ok(());
        };
        v.app_vote(head.number, self.tip.app_hash);
        let pays = |sender: &[u8; 20], cost: &[u8; 32]| self.pays(sender, cost);
        v.try_executed(head.number, |sender| self.state.nonce(sender), pays)
            .map_err(|error| {
                Halt::Fatal(format!("reading state for road {}: {error}", head.number))
            })?;
        Ok(())
    }

    /// Votes again for the roads executed but not yet checked. A save can
    /// hold them before the member wrote their AppQCs, and nothing else
    /// votes for them after a restart, so their AppQCs would never form.
    fn vote_unchecked(&self) {
        let Some(v) = &self.validator else {
            return;
        };
        for (&road, computed) in self.computed.range(self.checked + 1..) {
            v.app_vote(road, computed.app);
        }
    }

    /// Checks the queued AppQCs whose roads have executed.
    fn settle(&mut self) -> std::result::Result<(), Halt> {
        while let Some((road, signed)) = self.signed.pop_first() {
            if road >= self.next {
                self.signed.insert(road, signed);
                break;
            }
            self.check(road, signed)?;
        }
        METRICS
            .app_qcs_queued
            .store(self.signed.len() as u64, Relaxed);
        Ok(())
    }

    /// Compares an AppQC with the road it certifies, already executed.
    /// Each app hash chains its predecessor, so a match also confirms every
    /// earlier road; an AppQC at or below the checked road adds nothing.
    fn check(&mut self, road: u64, signed: Hash) -> std::result::Result<(), Halt> {
        let Some(c) = self.computed.get(&road) else {
            if road <= self.checked {
                return Ok(());
            }
            return Err(Halt::Fatal(format!(
                "road {road}: AppQC for a road whose hashes are no longer kept"
            )));
        };
        if c.app != signed {
            return Err(Halt::Fatal(format!(
                "road {road}: committee signed app hash {}, Seth computed {} \
                 (state {}, BUD {}, receipts {})",
                hex::encode(signed),
                hex::encode(c.app),
                hex::encode(c.state),
                hex::encode(c.bud),
                hex::encode(c.receipts),
            )));
        }
        if road <= self.checked {
            return Ok(());
        }
        self.checked = road;
        METRICS.checked_road.store(road, Relaxed);
        if let Some(s) = &mut self.snapshots {
            s.poll(road);
        }
        if let Some(s) = &mut self.state_sync {
            s.poll(road);
        }
        Ok(())
    }

    /// Takes the committees of the state's epoch registry row into the
    /// registry. A state without the row keeps the registry as it is, as
    /// sei-chain starts from the genesis registry then.
    fn record_epochs(&self) -> storage::Result<()> {
        match seth_giga::epochs::read(self.state.view())? {
            Some(row) => self.epochs.record(&row),
            None => Ok(()),
        }
    }

    /// The oldest road a restart may resume checking at: the one after the
    /// checked road of the last finished save, or of now without a store.
    fn keep_from(&self) -> u64 {
        match self.store {
            Some(_) => self.saved_checked + 1,
            None => self.checked + 1,
        }
    }

    /// Whether enough roads have executed since the last save to save again.
    fn save_due(&self) -> bool {
        self.store.is_some() && self.next > self.saved + SAVE_EVERY
    }

    /// Whether the last road executed is to be snapshotted and not saved yet.
    fn snapshot_due(&self) -> bool {
        let road = self.next - 1;
        self.saved < road
            && (self.snapshots.as_ref().is_some_and(|s| s.wants(road))
                || self.state_sync.as_ref().is_some_and(|s| s.wants(road)))
    }

    /// Starts saving the state to `--data`, if set, with the roads not yet
    /// checked, unless a save is running. Execution goes on meanwhile.
    fn start_save(&mut self) {
        if self.saving.is_none() {
            if let Some(frozen) = self.freeze_save() {
                self.spawn_save(frozen);
            }
        }
    }

    /// Saves the state as it is now, at once or as soon as the running save
    /// finishes, so a snapshot of this road never waits for that save.
    fn start_snapshot_save(&mut self) {
        match self.saving {
            None => self.start_save(),
            Some(_) => self.queued = self.freeze_save(),
        }
    }

    /// Freezes the state for a save, if the chain has a store.
    fn freeze_save(&mut self) -> Option<Frozen> {
        self.store.as_ref()?;
        // A validator may save as checked only the roads whose AppQCs it has
        // on disk, as a restart re-votes only the roads after the checked one.
        // Roads before the hashes kept can't be voted again, so stay checked.
        let kept = self.computed.keys().next().map_or(self.checked, |r| r - 1);
        let floor = if self.validator.is_some() {
            kept.min(self.checked)
        } else {
            self.checked
        };
        let unchecked = self.computed.range(floor + 1..);
        let unchecked = unchecked
            .map(|(road, c)| (*road, c.clone()))
            .collect::<Vec<_>>();
        let lattice = self.state.lattice().clone();
        let layer = self.state.freeze();
        self.published.reset(&self.state, self.next);
        Some(Frozen {
            layer,
            at: (self.next, self.checked, self.tip),
            floor,
            unchecked,
            lattice,
        })
    }

    /// Starts writing `frozen` beside execution. A frozen layer reads
    /// through the one frozen before it, so it starts only once that one's
    /// save finished.
    fn spawn_save(&mut self, frozen: Frozen) {
        let Some(store) = self.store.clone() else {
            return;
        };
        let (recorder, validator) = (self.recorder.clone(), self.validator.clone());
        let Frozen {
            layer,
            at,
            floor,
            unchecked,
            lattice,
        } = frozen;
        let road = at.0 - 1;
        let frozen = layer.clone();
        let done = priority::spawn("save", move || {
            let (next, mut checked, tip) = at;
            if let Some(recorder) = recorder {
                recorder.flush()?;
            }
            if let Some(v) = validator {
                let synced = v.sync_app_qcs(floor + 1).inspect_err(|e| {
                    warn!(error = %e, "saving every road kept as unchecked");
                });
                checked = synced.map_or(floor, |gap| checked.min(gap.saturating_sub(1)));
                checked = checked.max(floor);
            }
            let unchecked = unchecked.iter().filter(|(road, _)| *road > checked);
            let mut unchecked = unchecked.map(|(road, c)| (road, c));
            let mut changes = frozen.changes();
            let base = store.save(
                (next, checked, &tip),
                &mut unchecked,
                &mut changes,
                &lattice,
            )?;
            Ok((base, checked))
        });
        self.saving = Some(Saving {
            layer,
            road,
            started: Instant::now(),
            done,
        });
    }

    /// Moves the state onto the rows a finished save wrote, first waiting
    /// for a running one if `wait`, then starts the save queued behind it.
    fn finish_save(&mut self, wait: bool) -> std::result::Result<(), Halt> {
        if !wait && !self.saving.as_ref().is_some_and(|s| s.done.is_finished()) {
            return Ok(());
        }
        let Some(saving) = self.saving.take() else {
            return Ok(());
        };
        let (base, checked) = saving
            .done
            .join()
            .map_err(|_| Halt::Fatal("saving the state panicked".into()))?
            .map_err(|e| Halt::Fatal(format!("saving the state: {e}")))?;
        if let Some(s) = &mut self.snapshots {
            s.saved(saving.road, &base);
            s.poll(self.checked);
        }
        if let Some(s) = &mut self.state_sync {
            s.saved(saving.road, &base);
            s.poll(self.checked);
        }
        *self
            .saved_rows
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(base.clone());
        self.published.unfreeze(&saving.layer, base.clone());
        self.state.unfreeze(&saving.layer, base);
        Metrics::add_nanos(&METRICS.save_nanos, saving.started.elapsed());
        METRICS.saves.fetch_add(1, Relaxed);
        self.saved = saving.road;
        self.saved_checked = checked;
        // The layer holds every row the save wrote; freeing them would hold
        // the chain for tens of milliseconds.
        priority::spawn("drop-layer", move || drop(saving.layer));
        if let Some(frozen) = self.queued.take() {
            self.spawn_save(frozen);
        }
        Ok(())
    }

    /// Saves the state and waits for the save.
    #[cfg(test)]
    fn save(&mut self) -> std::result::Result<(), Halt> {
        self.finish_save(true)?;
        self.start_save();
        self.finish_save(true)
    }
}

/// The state frozen for a save: the rows changed since the save before it,
/// the head as of the freeze, and the roads not yet checked then.
struct Frozen {
    layer: Arc<Layer>,
    at: (u64, u64, Tip),
    floor: u64,
    unchecked: Vec<(u64, Computed)>,
    lattice: LtHash,
}

/// A save of the state up to `road`, writing `layer` beside execution.
struct Saving {
    layer: Arc<Layer>,
    road: u64,
    started: Instant,
    /// The rows saved and the road saved as checked.
    done: thread::JoinHandle<storage::Result<(Arc<dyn Rows>, u64)>>,
}

/// Writes the upgrade-info.json of a halt at road `block` for `plan` into
/// `data`, if set, and returns the line sei-chain prints for the halt.
fn halt_for_upgrade(data: Option<&Path>, plan: &upgrade::Plan, block: u64) -> String {
    let needed = upgrade::Halt::Needed {
        plan: plan.clone(),
        block,
    }
    .to_string();
    match data.map(|dir| governance::write_upgrade_info(dir, plan, block)) {
        Some(Err(e)) => format!("{needed}\nwriting {}: {e}", governance::UPGRADE_INFO_FILE),
        _ => needed,
    }
}

/// The block a road orders, its lanes' transactions in order.
fn road_block(road: RoadBlock) -> Result<Block> {
    let index = road.road.index();
    let t = road.road.header.timestamp.as_ref();
    let (seconds, nanos) = t
        .and_then(|t| t.seconds.zip(t.nanos))
        .ok_or_else(|| invalid(format!("road {index} has no timestamp")))?;
    let (timestamp, nanos) = u64::try_from(seconds)
        .ok()
        .zip(u32::try_from(nanos).ok().filter(|&n| n < 1_000_000_000))
        .ok_or_else(|| {
            invalid(format!(
                "road {index} timestamp {seconds}s {nanos}ns out of range"
            ))
        })?;
    let txs = road
        .blocks
        .into_iter()
        .flat_map(|b| b.payload.map(|p| p.txs).unwrap_or_default())
        .collect();
    Ok(Block {
        height: index,
        timestamp,
        time_nanos: unix_nanos(timestamp, nanos),
        prevrandao: prevrandao(timestamp, nanos),
        hash: road.road.hash,
        txs,
    })
}

/// When each of a road's lane blocks was created, since the Unix epoch.
fn lane_created(road: &RoadBlock) -> Vec<Duration> {
    let created = |b: &seth_p2p::autobahn::Block| {
        let t = b.payload.as_ref()?.created_at.as_ref()?;
        Some(Duration::new(
            t.seconds?.try_into().ok()?,
            t.nanos?.try_into().ok()?,
        ))
    };
    road.blocks.iter().filter_map(created).collect()
}

/// The FullCommitQC and lane blocks of a road, to prove a snapshot with.
type Proving = (
    seth_p2p::autobahn::FullCommitQc,
    Vec<seth_p2p::autobahn::Block>,
);

/// A decoded road, what proves it, and when its lane blocks were created.
type Fetched = (Decoded, Option<Proving>, Vec<Duration>);

/// Hands the producer of snapshots what proves `road`, if it came with it,
/// and queues when its lane blocks were created for its execution.
fn keep_proving(
    rpc: &Rpc<Chain>,
    (road, proving, created): Fetched,
    executing: &mut VecDeque<Vec<Duration>>,
) -> Decoded {
    executing.push_back(created);
    if let Some((qc, blocks)) = proving {
        let mut guard = rpc.chain_mut();
        let chain = &mut *guard;
        let height = road.block().height;
        match (&mut chain.snapshots, &mut chain.state_sync) {
            (Some(s), Some(ss)) => {
                s.verified(height, qc.clone(), blocks.clone());
                ss.verified(height, qc, blocks);
            }
            (Some(s), None) => s.verified(height, qc, blocks),
            (None, Some(ss)) => ss.verified(height, qc, blocks),
            (None, None) => {}
        }
    }
    road
}

/// Fetches roads from `follower` and decodes their transactions ahead of
/// execution, until `roads` closes or a road fails to arrive. Those of every
/// `snapshot_every`th road come with what proves them.
async fn decode_roads<E: Epochs + Send + Sync + 'static>(
    mut follower: Follower<E>,
    network: Network,
    snapshot_every: Option<u64>,
    senders: Arc<Senders>,
    recoverer: Arc<ThreadPool>,
    saved_rows: SavedRows,
    roads: mpsc::Sender<Result<Fetched>>,
) {
    let (fetched_tx, mut fetched_rx) = mpsc::channel(FETCHED_AHEAD);
    let _fetching = Aborting(tokio::spawn(async move {
        loop {
            let started = Instant::now();
            let fetched = tokio::time::timeout(STALL, follower.next()).await;
            let arrived = follower.arrived().unwrap_or(started);
            Metrics::add_nanos(&METRICS.decode_road_wait_nanos, arrived - started);
            Metrics::add_nanos(&METRICS.decode_blocks_wait_nanos, arrived.elapsed());
            let block = match fetched {
                Ok(road) => road.and_then(|road| {
                    let index = road.road.index();
                    let span = tracing::debug_span!(
                        "road",
                        stage = "decode",
                        road = index,
                        epoch = road.road.header.epoch_index
                    );
                    let snapshotted = snapshot_every.is_some_and(|e| index.is_multiple_of(e));
                    let proving = snapshotted.then(|| (road.qc.clone(), road.blocks.clone()));
                    let created = lane_created(&road);
                    Ok((road_block(road)?, proving, created, span))
                }),
                Err(_) => Err(Error::new(ErrorKind::TimedOut, "no road for a minute")),
            };
            let failed = block.is_err();
            if fetched_tx.send(block).await.is_err() || failed {
                return;
            }
        }
    }));
    while let Some(block) = fetched_rx.recv().await {
        let decoded = match block {
            Ok((block, proving, created, span)) => {
                let (network, senders) = (network.clone(), senders.clone());
                let (recoverer, saved_rows) = (recoverer.clone(), saved_rows.clone());
                let queue = roads.clone();
                let decoded = tokio::task::spawn_blocking(move || {
                    let _span = span.entered();
                    let started = Instant::now();
                    let take = |hash: &[u8; 32]| senders.take(hash);
                    let decoded = decode_apart(&recoverer, &network, block, &take);
                    // With no decoded road queued, execution waits on decoding,
                    // so reading ahead would only take recovering threads from
                    // the next road.
                    let ahead = queue.capacity() < queue.max_capacity();
                    let saved = saved_rows
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .clone()
                        .filter(|_| ahead);
                    if let Some(rows) = saved {
                        read_ahead(&recoverer, &*rows, &decoded);
                    }
                    Metrics::add_nanos(&METRICS.decode_nanos, started.elapsed());
                    decoded
                });
                decoded
                    .await
                    .map(|d| (d, proving, created))
                    .map_err(invalid)
            }
            Err(e) => Err(e),
        };
        let failed = decoded.is_err();
        let started = Instant::now();
        let sent = roads.send(decoded).await;
        Metrics::add_nanos(&METRICS.decode_room_wait_nanos, started.elapsed());
        if sent.is_err() || failed {
            return;
        }
    }
}

/// A file opened on its first read, so that a restart that does not read it
/// does not need it.
struct OpenOnRead {
    path: PathBuf,
    file: Option<std::io::BufReader<fs::File>>,
}

impl Read for OpenOnRead {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        let file = match &mut self.file {
            Some(file) => file,
            None => {
                let file = fs::File::open(&self.path)
                    .map_err(|e| Error::new(e.kind(), format!("{}: {e}", self.path.display())))?;
                self.file.insert(std::io::BufReader::new(file))
            }
        };
        file.read(buf)
    }
}

/// Aborts a task when dropped.
struct Aborting<T>(JoinHandle<T>);

impl<T> Drop for Aborting<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// The fewest threads a bulk pool gets when the budget allows. On 16 CPUs, 16
/// execution threads with 8 sealing ones beat 16 inline and 12 with 4: with
/// fewer, execution waits on the seal.
const BULK_FLOOR: usize = 8;

/// Threads for a bulk pool that takes one in `per` CPUs of `budget`, and at
/// least `BULK_FLOOR` of them.
fn bulk_share(budget: usize, per: usize) -> usize {
    (budget / per).max(budget.min(BULK_FLOOR))
}

/// CPUs per thread in the pool that hashes a road while the next one
/// executes, unless `SETH_SEAL_THREADS` says otherwise.
const CPUS_PER_SEAL_THREAD: usize = 8;

fn seal_threads(budget: usize) -> usize {
    bulk_share(budget, CPUS_PER_SEAL_THREAD)
}

fn sealer() -> std::result::Result<ThreadPool, String> {
    let threads = match env::var("SETH_SEAL_THREADS") {
        Ok(threads) => threads
            .parse::<NonZero<usize>>()
            .map_err(|e| format!("SETH_SEAL_THREADS: {e}"))?
            .get(),
        Err(_) => seal_threads(cpus::budget()),
    };
    METRICS.seal_threads.store(threads as u64, Relaxed);
    ThreadPoolBuilder::new()
        .num_threads(threads)
        .thread_name(|i| format!("seal-{i}"))
        .start_handler(|_| priority::bulk())
        .build()
        .map_err(|e| format!("sealing threads: {e}"))
}

/// CPUs per thread in the pool that recovers the senders of roads ahead of
/// execution, unless `SETH_RECOVER_THREADS` says otherwise. A validator shares
/// the machine with consensus, lane sealing, and RPC admission; a follower
/// does not, so it takes twice as many bulk-priority threads to keep up with
/// high classical transaction rates.
const CPUS_PER_RECOVER_THREAD: usize = 4;
const CPUS_PER_FOLLOWER_RECOVER_THREAD: usize = 2;

fn recover_threads(budget: usize, validator: bool) -> usize {
    let per = if validator {
        CPUS_PER_RECOVER_THREAD
    } else {
        CPUS_PER_FOLLOWER_RECOVER_THREAD
    };
    bulk_share(budget, per)
}

fn recoverer(validator: bool) -> std::result::Result<Arc<ThreadPool>, String> {
    let threads = match env::var("SETH_RECOVER_THREADS") {
        Ok(threads) => threads
            .parse::<NonZero<usize>>()
            .map_err(|e| format!("SETH_RECOVER_THREADS: {e}"))?
            .get(),
        Err(_) => recover_threads(cpus::budget(), validator),
    };
    METRICS.recover_threads.store(threads as u64, Relaxed);
    ThreadPoolBuilder::new()
        .num_threads(threads)
        .thread_name(|i| format!("recover-{i}"))
        .start_handler(|_| priority::bulk())
        .build()
        .map(Arc::new)
        .map_err(|e| format!("recovering threads: {e}"))
}

/// The saved rows a state reads through, once a save or a restart has put
/// them under it.
type SavedRows = Arc<Mutex<Option<Arc<dyn Rows>>>>;

/// Reads the account and code rows of `road`'s senders and recipients from
/// `rows` on `recoverer`, so the saved rows keep them in memory before the
/// road executes and its execution does not wait on the disk for them.
fn read_ahead(recoverer: &ThreadPool, rows: &dyn Rows, road: &Decoded) {
    use rayon::prelude::*;
    use seth_state_layout::flat::{account_row_key, code_row_key};
    recoverer.install(|| {
        road.txs().par_iter().for_each(|tx| {
            for address in std::iter::once(tx.sender).chain(tx.to()) {
                // A row that fails to read here fails again when execution reads it.
                let _ = rows.get(&account_row_key(&address));
                let _ = rows.get(&code_row_key(&address));
            }
        })
    });
}

/// Roads' leftovers the drop thread may fall behind by.
const DROPS_AHEAD: usize = 4;

/// Drops `value` on a bulk thread, so freeing a road's outputs does not hold
/// up the next road. It drops in place while that thread is behind.
fn drop_apart<T: Send + 'static>(value: T) {
    static DROPS: std::sync::OnceLock<std::sync::mpsc::SyncSender<Box<dyn Send>>> =
        std::sync::OnceLock::new();
    let drops = DROPS.get_or_init(|| {
        let (drops, dropped) = std::sync::mpsc::sync_channel(DROPS_AHEAD);
        priority::spawn("drop", move || dropped.into_iter().for_each(drop));
        drops
    });
    let _ = drops.try_send(Box::new(value));
}

/// Decodes `block` on `recoverer`, so recovering the senders `known` lacks
/// leaves the pool that executes the road before it alone.
fn decode_apart(
    recoverer: &ThreadPool,
    network: &Network,
    block: Block,
    known: &(dyn Fn(&[u8; 32]) -> Option<[u8; 20]> + Sync),
) -> Decoded {
    recoverer.install(|| decode_with(network, block, known))
}

/// A road executed on the chain, not yet applied to it.
struct Planned<P = Plan> {
    index: u64,
    timestamp: u64,
    time_nanos: u64,
    prevrandao: Hash,
    hash: Hash,
    txs: Vec<Vec<u8>>,
    plan: std::result::Result<P, ExecuteError>,
    started: Instant,
}

/// A road executed and hashed on the chain, not yet applied to it.
type Sealed = Planned<(Plan, Seal, Accounts)>;

impl Planned {
    /// Times `plan` executing `road`.
    fn of(
        road: Decoded,
        plan: impl FnOnce(Decoded) -> std::result::Result<Plan, ExecuteError>,
    ) -> Self {
        let Block {
            height,
            timestamp,
            time_nanos,
            prevrandao,
            hash,
            ref txs,
        } = *road.block();
        let txs = txs.clone();
        let started = Instant::now();
        let plan = plan(road);
        Planned {
            index: height,
            timestamp,
            time_nanos,
            prevrandao,
            hash,
            txs,
            plan,
            started,
        }
    }
}

/// The follower serves what it executed. As a committee member it puts the
/// transactions sent to it on its own lane; otherwise it takes none.
impl seth_rpc::Chain for Chain {
    fn chain(&self) -> &ChainSpec {
        &self.network.evm
    }

    fn gas_limit(&self) -> u64 {
        self.network.gas_limit
    }

    fn max_tx_gas(&self) -> u64 {
        // Admission uses the declared gas as the estimate, so both limits apply.
        let gas = self.network.gas_limit;
        self.network.epochs.as_ref().map_or(gas, |e| {
            gas.min(e.params.max_gas_wanted).min(e.params.max_gas)
        })
    }

    fn head(&self) -> Head {
        Head {
            number: self.next - 1,
            hash: self.tip.block_hash,
            timestamp: self.head.as_ref().map_or(0, |road| road.timestamp),
            time_nanos: self.head.as_ref().map_or(0, |road| road.time_nanos),
        }
    }

    fn state(&self) -> &FlatState {
        &self.state
    }

    fn block(&self, number: u64) -> Option<BlockRef<'_>> {
        match &self.head {
            Some(head) if head.number == number => Some(BlockRef::Shared(head.clone())),
            _ => self
                .recent(|recorder| recorder.road(number))
                .or_else(|| self.history(Named::Number(number))),
        }
    }

    fn earliest(&self) -> u64 {
        // Before the store, as a road leaves the queue only once it is stored.
        let queued = self.recorder.as_ref().and_then(|r| r.first());
        let recorded = match self.store.as_ref().map(|store| store.first()) {
            // Claims nothing pruned, so a filter does not skip what it failed to read.
            Some(Err(e)) => return fail_read(e).unwrap_or(0),
            Some(Ok(first)) => first,
            None => None,
        };
        let head = self.next - 1;
        [recorded, queued]
            .into_iter()
            .flatten()
            .min()
            .map_or(head, |first| first.min(head))
    }

    fn lookup(&self, number: u64) -> Option<Lookup<'_>> {
        match &self.head {
            Some(head) if head.number == number => Some(BlockRef::Shared(head.clone()).into()),
            _ => self
                .recent(|recorder| recorder.road(number))
                .map(Lookup::from)
                .or_else(|| self.history_later(Named::Number(number))),
        }
    }

    fn lookup_by_hash(&self, hash: &[u8; 32]) -> Option<Lookup<'_>> {
        match &self.head {
            Some(head) if head.hash == *hash => Some(BlockRef::Shared(head.clone()).into()),
            _ => self
                .recent(|recorder| recorder.road_by_hash(hash))
                .map(Lookup::from)
                .or_else(|| self.history_later(Named::Hash(*hash))),
        }
    }

    fn block_by_hash(&self, hash: &[u8; 32]) -> Option<BlockRef<'_>> {
        match &self.head {
            Some(head) if head.hash == *hash => Some(BlockRef::Shared(head.clone())),
            _ => self
                .recent(|recorder| recorder.road_by_hash(hash))
                .or_else(|| self.history(Named::Hash(*hash))),
        }
    }

    fn transaction(&self, hash: &[u8; 32]) -> Option<(BlockRef<'_>, usize)> {
        if let Some(head) = &self.head {
            if let Some(index) = head.receipts.iter().position(|r| r.tx_hash == *hash) {
                return Some((BlockRef::Borrowed(head), index));
            }
        }
        let recent = self.recorder.as_ref().and_then(|r| r.tx(hash));
        if let Some((road, index)) = recent.filter(|(road, _)| road.number < self.next) {
            return Some((BlockRef::Shared(road), index));
        }
        let store = self.store.as_ref()?;
        let (number, index) = store.tx(hash, self.next).unwrap_or_else(fail_read)?;
        Some((self.history(Named::Number(number))?, index))
    }

    fn lookup_transaction(&self, hash: &[u8; 32]) -> Option<Lookup<'_, usize>> {
        if let Some(head) = &self.head {
            if let Some(index) = head.receipts.iter().position(|r| r.tx_hash == *hash) {
                return Some(Lookup::Held(BlockRef::Borrowed(head), index));
            }
        }
        let recent = self.recorder.as_ref().and_then(|r| r.tx(hash));
        if let Some((road, index)) = recent.filter(|(road, _)| road.number < self.next) {
            return Some(Lookup::Held(BlockRef::Shared(road), index));
        }
        let (stored, earliest) = (self.stored()?, seth_rpc::Chain::earliest(self));
        let hash = *hash;
        let read = move || {
            // A road past the head may hold the transaction again by now.
            let found = stored.store.tx(&hash, stored.next);
            let (number, index) = found.unwrap_or_else(fail_read)?;
            Some((stored.road(Named::Number(number), earliest)?, index))
        };
        Some(Lookup::Stored(Box::new(read)))
    }

    fn submit(&self, raw: Vec<u8>) -> std::result::Result<[u8; 32], String> {
        self.gate().submit(raw, Instant::now())
    }

    fn pending_nonce(&self, sender: &[u8; 20]) -> std::result::Result<u64, StateReadError> {
        self.gate().pending_nonce(sender)
    }

    fn refusal(&self) -> Option<&'static str> {
        self.gate().refusal()
    }

    /// Behind while `/readyz` would refuse, up to the last road an AppQC
    /// checks.
    fn syncing(&self) -> Option<seth_rpc::Syncing> {
        let now = metrics::unix_now()?;
        if METRICS.ready(now, KEEP / 2) {
            return None;
        }
        let current = self.next - 1;
        let highest = self
            .signed
            .last_key_value()
            .map_or(current, |(road, _)| *road);
        Some(seth_rpc::Syncing {
            starting: self.started.saturating_sub(1),
            current,
            highest: highest.max(current),
        })
    }

    fn owner(&self, sender: &[u8; 20]) -> Option<String> {
        self.gate().owner(sender)
    }

    /// The committee members a member is connected with, or the validators a
    /// follower connected with to read roads.
    fn peer_count(&self) -> u64 {
        let follower = || METRICS.peers.load(Relaxed);
        self.validator.as_ref().map_or_else(follower, |node| {
            let heard = node.heard().into_iter();
            heard.filter(|(_, heard)| heard.connections > 0).count() as u64
        })
    }

    fn admission(&self) -> Option<Arc<dyn seth_rpc::Admission>> {
        self.published.reset(&self.state, self.next);
        Some(Arc::new(self.gate()))
    }

    fn absent(&self) -> seth_rpc::Absent {
        let (alloc, next) = (self.network.alloc.clone(), self.next);
        Arc::new(move |address| absent(alloc.as_deref(), next, address))
    }

    fn natives(&self) -> Arc<dyn Natives + Send> {
        match &self.network.governance {
            Some(governance) => governance.clone(),
            None => Arc::new(NoNatives),
        }
    }
}

impl Chain {
    /// Whether `sender`'s balance after the executed roads covers `cost`,
    /// read as execution and admission read it.
    fn pays(
        &self,
        sender: &[u8; 20],
        cost: &[u8; 32],
    ) -> std::result::Result<bool, StateReadError> {
        use seth_engine::PreState as _;

        let address = Address::from(*sender);
        let account = self
            .state
            .account(address)?
            .or_else(|| absent(self.network.alloc.as_deref(), self.next, address));
        let balance = account.map_or(U256::ZERO, |account| account.balance);
        Ok(balance >= U256::from_be_bytes(*cost))
    }

    /// Admission, reading the state [`Chain::published`] last.
    fn gate(&self) -> Gate {
        Gate {
            evm: self.network.evm,
            gas_limit: self.network.gas_limit,
            alloc: self.network.alloc.clone(),
            validator: self.validator.clone(),
            routes: self.routes.clone(),
            published: self.published.clone(),
            senders: self.senders.clone(),
            recovering: self.recovering.clone(),
        }
    }

    /// A road up to the head still waiting to be recorded.
    fn recent(&self, find: impl FnOnce(&Recorder) -> Option<Arc<Road>>) -> Option<BlockRef<'_>> {
        let road = find(self.recorder.as_deref()?)?;
        (road.number < self.next).then_some(BlockRef::Shared(road))
    }

    /// The recorded road `named`, if it is up to the head. Roads past the
    /// head were recorded before a restart that resumed from an earlier save.
    fn history(&self, named: Named) -> Option<BlockRef<'_>> {
        let road = self
            .stored()?
            .road(named, seth_rpc::Chain::earliest(self))?;
        Some(BlockRef::Shared(road))
    }

    /// As [`Chain::history`], read once the chain is let go.
    fn history_later(&self, named: Named) -> Option<Lookup<'_>> {
        let (stored, earliest) = (self.stored()?, seth_rpc::Chain::earliest(self));
        let read = move || Some((stored.road(named, earliest)?, ()));
        Some(Lookup::Stored(Box::new(read)))
    }

    /// The store's history up to the head, read without the chain.
    fn stored(&self) -> Option<Stored> {
        Some(Stored {
            store: self.store.clone()?,
            recent: self.recent_roads.clone(),
            next: self.next,
        })
    }
}

/// What a read names a recorded road by.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Named {
    Number(u64),
    Hash([u8; 32]),
}

impl Named {
    fn names(&self, road: &Road) -> bool {
        match self {
            Self::Number(number) => road.number == *number,
            Self::Hash(hash) => road.hash == *hash,
        }
    }

    fn read(&self, store: &dyn Store) -> storage::Result<Option<Road>> {
        match self {
            Self::Number(number) => store.road(*number),
            Self::Hash(hash) => store.road_by_hash(hash),
        }
    }
}

/// The recorded roads below `next`, the chain's head when this was taken.
struct Stored {
    store: Arc<dyn Store>,
    recent: Arc<RecentRoads>,
    next: u64,
}

impl Stored {
    /// The recent road `named` or else the one in the store, which readers
    /// asking for it at once read and decode together.
    fn road(&self, named: Named, earliest: u64) -> Option<Arc<Road>> {
        // A kept road the store has pruned since is served no longer, nor
        // is one another reader kept from above this head.
        let held = |road: &Arc<Road>| (earliest..self.next).contains(&road.number);
        if let Some(road) = self.recent.find(|road| named.names(road)) {
            let road = Some(road).filter(held)?;
            METRICS.history_reads_kept.fetch_add(1, Relaxed);
            return Some(road);
        }
        let reading = self.recent.reading(named);
        let road = reading.get_or_init(|| {
            // Read by another since this one looked.
            if let Some(road) = self.recent.find(|road| named.names(road)) {
                return Some(road);
            }
            let road = Arc::new(named.read(&*self.store).unwrap_or_else(fail_read)?);
            METRICS.history_reads_stored.fetch_add(1, Relaxed);
            if road.number < self.next {
                self.recent.keep(road.clone());
            }
            Some(road)
        });
        self.recent.read(named, &reading);
        road.clone().filter(held)
    }
}

/// Recorded roads the RPC read last, so polling the same few roads decodes
/// each once. Only RPC reads take its locks, and only to clone an `Arc`: the
/// validator and execution never read the history through the chain.
#[derive(Default)]
struct RecentRoads {
    kept: Mutex<VecDeque<Arc<Road>>>,
    /// The roads being read from the store, each for all who wait for it.
    reading: Mutex<HashMap<Named, Reading>>,
}

type Reading = Arc<OnceLock<Option<Arc<Road>>>>;

/// The recorded roads [`RecentRoads`] keeps, the newest read.
const RECENT_ROADS: usize = 16;

impl RecentRoads {
    fn find(&self, find: impl Fn(&Road) -> bool) -> Option<Arc<Road>> {
        let roads = self.kept.lock().unwrap_or_else(PoisonError::into_inner);
        roads.iter().find(|road| find(road)).cloned()
    }

    fn keep(&self, road: Arc<Road>) {
        let mut roads = self.kept.lock().unwrap_or_else(PoisonError::into_inner);
        if roads.iter().any(|kept| kept.number == road.number) {
            return;
        }
        if roads.len() == RECENT_ROADS {
            roads.pop_front();
        }
        roads.push_back(road);
    }

    /// The read of `named` in progress, or else a new one.
    fn reading(&self, named: Named) -> Reading {
        let mut reading = self.reading.lock().unwrap_or_else(PoisonError::into_inner);
        reading.entry(named).or_default().clone()
    }

    /// Forgets `read`, the finished read of `named`, as the road is now
    /// kept. A read of `named` begun since is left for those waiting on it.
    fn read(&self, named: Named, read: &Reading) {
        let mut reading = self.reading.lock().unwrap_or_else(PoisonError::into_inner);
        if reading
            .get(&named)
            .is_some_and(|now| Arc::ptr_eq(now, read))
        {
            reading.remove(&named);
        }
    }
}

fn fail_read<T>(e: impl std::fmt::Display) -> Option<T> {
    error!(error = %e, "reading the road history");
    None
}

/// The most threads in the process's rayon pool unless `RAYON_NUM_THREADS`
/// says otherwise. The pool runs all rayon work, including transaction decoding
/// and state commits, not just road execution. Roads still execute faster up
/// to 16 threads, the CPUs a validator's pod requests.
const EXEC_THREADS: usize = 16;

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
    match runtime.block_on(run()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

/// Writes, every second, the messages and bytes this node has sent on each
/// stream kind to `path`: one `kind messages bytes` line per kind in use.
fn write_wire_stats(path: &Path) {
    loop {
        let rows: String = seth_p2p::mux::sent()
            .iter()
            .enumerate()
            .filter(|(_, (msgs, _))| *msgs > 0)
            .map(|(kind, (msgs, bytes))| format!("{kind} {msgs} {bytes}\n"))
            .collect();
        let tmp = path.with_extension("tmp");
        if std::fs::write(&tmp, rows).is_ok() {
            let _ = std::fs::rename(&tmp, path);
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// The responsibility `--role` gives a node, which sets and checks its flags.
#[derive(Clone, Copy)]
enum Role {
    Validator,
    Rpc,
    Archive,
}

/// The roads of history a validator keeps without `--history`.
const VALIDATOR_HISTORY: u64 = 1_024;

impl Role {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "validator" => Some(Self::Validator),
            "rpc" => Some(Self::Rpc),
            "archive" => Some(Self::Archive),
            _ => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Validator => "validator",
            Self::Rpc => "rpc",
            Self::Archive => "archive",
        }
    }

    /// The roads of history the role keeps given `--history`, or why the
    /// other flags do not fit it.
    fn history(
        self,
        history: Option<u64>,
        member: bool,
        forward: bool,
    ) -> std::result::Result<Option<u64>, String> {
        match self {
            Self::Validator if !member => Err("--role validator needs the validator flags".into()),
            Self::Validator if forward => Err("--role validator takes no --forward".into()),
            Self::Validator => match history.unwrap_or(VALIDATOR_HISTORY) {
                roads if roads <= store::UNMERGED_ROADS => Ok(Some(roads)),
                _ => Err(format!(
                    "--role validator keeps at most {} roads of --history",
                    store::UNMERGED_ROADS
                )),
            },
            _ if member => Err("--role rpc and archive take no validator flags".into()),
            Self::Rpc if history == Some(0) => Err("--role rpc keeps history".into()),
            Self::Rpc => Ok(history),
            Self::Archive => match history {
                None | Some(u64::MAX) => Ok(Some(u64::MAX)),
                Some(_) => Err("--role archive keeps --history all".into()),
            },
        }
    }
}

/// The roads `--history` keeps: a positive count, every road for `all`, or 0
/// for `none`, which starts no recorder.
fn history_roads(value: &str) -> Option<u64> {
    match value {
        "all" => Some(u64::MAX),
        "none" => Some(0),
        roads => roads.parse().ok().filter(|&n| n > 0),
    }
}

/// The follower's command line, checked, before reading any file it names.
struct Flags {
    config: String,
    peer: Option<String>,
    first_road: u64,
    data: Option<PathBuf>,
    metrics: Option<String>,
    cpu_profile: bool,
    sequential: bool,
    rpc_addr: Option<SocketAddr>,
    forward: Option<String>,
    backend: Backend,
    dump: Option<PathBuf>,
    app_hash: Option<[u8; 32]>,
    /// The history to keep. Only an explicit `--history` drops older roads
    /// found on opening; any default, including a role's, refuses them.
    retention: Retention,
    role: Option<Role>,
    /// Whether `--role` makes the node serve only the RPC, with no
    /// consensus for its recorder to keep below.
    serving: bool,
    restore: Option<PathBuf>,
    snapshots: Option<PathBuf>,
    state_sync_snapshots: Option<PathBuf>,
    snapshot_every: u64,
    min_free_gib: Option<u64>,
    skip_upgrades: Vec<u64>,
    test_upgrades: bool,
    release_names: Option<PathBuf>,
    validator: Option<ValidatorFlags>,
    genesis: PathBuf,
    tick: Duration,
    mempool: usize,
    served_mib: usize,
    served_roads: u64,
    served_disk_gib: u64,
    receipts_mib: usize,
    node_key: Option<PathBuf>,
}

/// The flags that make the follower a committee member.
struct ValidatorFlags {
    key: PathBuf,
    listen: String,
    addr: String,
    evm_rpc: String,
}

/// Parses the command line after the program name, refusing unknown flags,
/// bad values and flags that need or exclude others.
fn flags(args: impl IntoIterator<Item = String>) -> std::result::Result<Flags, String> {
    let mut args = args.into_iter();
    let config = args
        .next()
        .ok_or_else(|| usage("missing <autobahn.json>"))?;
    let (mut peer, mut first_road, mut data, mut metrics, mut sequential) =
        (None, 1, None, None, false);
    let (mut rpc_addr, mut forward): (Option<SocketAddr>, Option<String>) = (None, None);
    let mut backend = Backend::Redb;
    let (mut dump, mut app_hash, mut history, mut role) = (None, None, None, None);
    let mut restore: Option<PathBuf> = None;
    let mut snapshots: Option<PathBuf> = None;
    let mut state_sync_snapshots: Option<PathBuf> = None;
    let mut snapshot_every: Option<u64> = None;
    let mut min_free_gib = None;
    let (mut skip_upgrades, mut test_upgrades) = (Vec::new(), false);
    let mut release_names = None;
    let (mut v_key, mut v_listen, mut v_addr, mut evm_rpc, mut genesis) =
        (None, None, None, None, None);
    let (mut tick, mut mempool) = (validator::TICK, validator::MEMPOOL);
    let mut cpu_profile = false;
    let mut served_mib = validator::SERVED_MIB;
    let mut served_roads = validator::SERVED_ROADS;
    let mut served_disk_gib = validator::SERVED_DISK_GIB;
    let mut receipts_mib = seth_rpc::RECEIPTS_MIB;
    let mut node_key = None;
    while let Some(arg) = args.next() {
        let mut value = || {
            args.next()
                .ok_or_else(|| usage(format!("{arg} takes a value")))
        };
        let bad = |why: &str| usage(format!("{arg} {why}"));
        match arg.as_str() {
            "--peer" => peer = Some(value()?),
            "--first-road" => {
                first_road = positive(&value()?).map_err(bad)?;
            }
            "--data" => data = Some(PathBuf::from(value()?)),
            "--metrics" => metrics = Some(value()?),
            "--store" => {
                backend = Backend::parse(&value()?).ok_or_else(|| bad("takes redb or changelog"))?
            }
            "--history" => {
                history = Some(
                    history_roads(&value()?)
                        .ok_or_else(|| bad("takes a number above 0, all or none"))?,
                )
            }
            "--role" => {
                role = Some(
                    Role::parse(&value()?).ok_or_else(|| bad("takes validator, rpc or archive"))?,
                )
            }
            "--rpc" => rpc_addr = Some(value()?.parse().map_err(|_| bad("takes host:port"))?),
            "--forward" => forward = Some(value()?),
            "--sequential" => sequential = true,
            "--cpu-profile" => cpu_profile = true,
            "--upgrades" => release_names = Some(PathBuf::from(value()?)),
            "--unsafe-skip-upgrades" => {
                let heights: std::result::Result<Vec<u64>, _> =
                    value()?.split(',').map(str::parse).collect();
                skip_upgrades = heights.map_err(|_| bad("takes heights separated by commas"))?;
            }
            "--giga-test-upgrades" => test_upgrades = true,
            "--import" => dump = Some(PathBuf::from(value()?)),
            "--restore" => restore = Some(PathBuf::from(value()?)),
            "--snapshots" => snapshots = Some(PathBuf::from(value()?)),
            "--state-sync-snapshots" => state_sync_snapshots = Some(PathBuf::from(value()?)),
            "--snapshot-every" => snapshot_every = Some(positive(&value()?).map_err(bad)?),
            "--min-free-gib" => {
                let gib = value()?
                    .parse()
                    .map_err(|_| bad("takes a whole number of GiB"))?;
                min_free_gib = Some(gib)
            }
            "--app-hash" => {
                let hash = hex::decode(value()?).ok().and_then(|h| h.try_into().ok());
                app_hash = Some(hash.ok_or_else(|| bad("takes 32 bytes in hex"))?);
            }
            "--node-key" => node_key = Some(PathBuf::from(value()?)),
            "--validator-key" => v_key = Some(PathBuf::from(value()?)),
            "--validator-listen" => v_listen = Some(value()?),
            "--validator-addr" => v_addr = Some(value()?),
            "--evm-rpc" => evm_rpc = Some(value()?),
            "--genesis" => genesis = Some(PathBuf::from(value()?)),
            "--tick-ms" => tick = Duration::from_millis(positive(&value()?).map_err(bad)?),
            "--mempool-txs" => mempool = positive(&value()?).map_err(bad)?,
            "--served-mib" => served_mib = positive(&value()?).map_err(bad)?,
            "--served-roads" => served_roads = positive(&value()?).map_err(bad)?,
            "--served-disk-gib" => served_disk_gib = positive(&value()?).map_err(bad)?,
            "--receipts-mib" => receipts_mib = positive(&value()?).map_err(bad)?,
            _ => return Err(usage(format!("unknown flag {arg}"))),
        }
    }
    let genesis = genesis.ok_or_else(|| usage("--genesis is required"))?;
    let validator = match (v_key, v_listen, v_addr, evm_rpc) {
        (Some(key), Some(listen), Some(addr), Some(evm_rpc)) if data.is_some() => {
            Some(ValidatorFlags {
                key,
                listen,
                addr,
                evm_rpc,
            })
        }
        (None, None, None, None) => None,
        _ => {
            return Err(usage(
                "--validator-key, --validator-listen, --validator-addr and --evm-rpc \
                 go together, with --data",
            ))
        }
    };
    let explicit_history = history.is_some();
    if let Some(role) = role {
        if data.is_none() {
            return Err(usage("--role needs --data"));
        }
        history = role
            .history(history, validator.is_some(), forward.is_some())
            .map_err(usage)?;
    }
    let conflict = if dump.is_some() && app_hash.is_none()
        || app_hash.is_some() && dump.is_none() && restore.is_none()
    {
        Some("--import and --app-hash go together")
    } else if (dump.is_some() || restore.is_some()) && data.is_none() {
        Some("--import and --restore need --data")
    } else if dump.is_some() && restore.is_some() {
        Some("--import and --restore exclude each other")
    } else if snapshots.is_some() && data.is_none() {
        Some("--snapshots needs --data")
    } else if state_sync_snapshots.is_some() && data.is_none() {
        Some("--state-sync-snapshots needs --data")
    } else if min_free_gib.is_some() && data.is_none() {
        Some("--min-free-gib needs --data")
    } else if history.is_some() && data.is_none() {
        Some("--history needs --data")
    } else if cpu_profile && metrics.is_none() {
        Some("--cpu-profile needs --metrics")
    } else if snapshots.is_some() && matches!(backend, Backend::Changelog) {
        Some("--snapshots needs --store redb")
    } else if state_sync_snapshots.is_some() && matches!(backend, Backend::Changelog) {
        Some("--state-sync-snapshots needs --store redb")
    } else {
        None
    };
    let snapshot_every = snapshot_every.unwrap_or_else(|| {
        if state_sync_snapshots.is_some() && snapshots.is_none() {
            seth_state_sync::SNAPSHOT_INTERVAL
        } else {
            SNAPSHOT_EVERY
        }
    });
    if let Some(conflict) = conflict {
        return Err(usage(conflict));
    }
    Ok(Flags {
        config,
        peer,
        first_road,
        data,
        metrics,
        cpu_profile,
        sequential,
        rpc_addr,
        forward,
        backend,
        dump,
        app_hash,
        role,
        serving: matches!(role, Some(Role::Rpc | Role::Archive)),
        retention: Retention {
            roads: history.unwrap_or(HISTORY),
            prune: explicit_history,
        },
        restore,
        snapshots,
        state_sync_snapshots,
        snapshot_every,
        min_free_gib,
        skip_upgrades,
        test_upgrades,
        release_names,
        validator,
        genesis,
        tick,
        mempool,
        served_mib,
        served_roads,
        served_disk_gib,
        receipts_mib,
        node_key,
    })
}

/// Follows the network until it halts or the process is told to stop.
async fn run() -> std::result::Result<(), String> {
    // Refuses an unknown `SETH_TRANSPORT` before anything starts.
    #[cfg(feature = "pq")]
    tls::enabled();
    #[cfg(not(feature = "pq"))]
    if env::var_os("SETH_TRANSPORT").is_some_and(|v| !v.is_empty()) {
        return Err("SETH_TRANSPORT only supports tls and requires --features pq".into());
    }
    let Flags {
        config,
        peer,
        first_road,
        data,
        metrics,
        cpu_profile,
        sequential,
        rpc_addr,
        forward,
        backend,
        dump,
        app_hash,
        retention,
        role,
        serving,
        restore,
        snapshots,
        state_sync_snapshots,
        snapshot_every,
        min_free_gib,
        skip_upgrades,
        test_upgrades,
        release_names,
        validator,
        genesis,
        tick,
        mempool,
        served_mib,
        served_roads,
        served_disk_gib,
        receipts_mib,
        node_key,
    } = flags(env::args().skip(1))?;
    let _ = METRICS.duty.set(metrics::Duty {
        role: role.map_or("none", Role::name),
        history: if data.is_some() { retention.roads } else { 0 },
    });
    #[cfg(target_os = "linux")]
    if cpu_profile {
        profile::check_temp_dir(&std::env::temp_dir())?;
    }
    let GenesisFile {
        gas_limit,
        initial_height,
        autobahn,
    } = GenesisFile::read(&genesis).map_err(|e| format!("{}: {e}", genesis.display()))?;
    let params = autobahn.epoch;
    let epoch_length = params.epoch_length;
    let validator = validator.map(|v| validator::Options {
        key: v.key,
        listen: v.listen,
        addr: v.addr,
        evm_rpc: v.evm_rpc,
        genesis: genesis.clone(),
        params,
        lane_votes_to_owner: autobahn.lane_votes_to_owner,
        tick,
        mempool,
        served_mib,
        served_roads,
        served_disk_gib,
    });
    let autobahn = fs::read(&config).map_err(|e| format!("{config}: {e}"))?;
    let (committee, mut peers, routes) = load(&autobahn).map_err(|e| format!("{config}: {e}"))?;
    if let Some(address) = peer {
        peers.retain(|p| p.address == address);
        if peers.is_empty() {
            return Err(format!("{address} is not a validator in {config}"));
        }
    }
    let snapshot_chain_id = snapshots.as_ref().map(|_| genesis::chain_id(&genesis));
    let snapshot_chain_id = snapshot_chain_id
        .transpose()
        .map_err(|e| format!("{}: {e}", genesis.display()))?;
    check_restore_pin(restore.as_deref(), app_hash.is_some())?;
    let genesis_time_secs =
        if restore.as_deref().is_some_and(state_sync::is_snapshot_dir) && app_hash.is_none() {
            let t = validator::genesis_time(&genesis)
                .map_err(|e| format!("{}: {e}", genesis.display()))?;
            Some(t.seconds.and_then(|s| u64::try_from(s).ok()).unwrap_or(0))
        } else {
            None
        };
    let mut network = Network::giga_testnet_0(gas_limit);
    let (chain_id, alloc) =
        evm_genesis(&autobahn, initial_height).map_err(|e| format!("{config}: {e}"))?;
    let alloc = alloc.ok_or_else(|| format!("{config}: sets no evm_alloc"))?;
    #[cfg(not(feature = "pq"))]
    if alloc.accounts.iter().any(|(addr, account)| {
        *addr == seth_executor::REGISTRY
            && account
                .storage
                .iter()
                .any(|(slot, value)| slot.is_zero() && !value.is_zero())
    }) {
        return Err("SIP-5 genesis requires --features pq".into());
    }
    network.evm.chain_id = chain_id;
    network.evm.h_batch = h_batch(&autobahn).map_err(|e| format!("{config}: {e}"))?;
    network.initial_height = Some(initial_height);
    let alloc = Arc::new(alloc);
    network.alloc = Some(alloc.clone());
    network.missing_account_balance = None;
    network.governance = {
        let names = release_names
            .map(|file| fs::read_to_string(&file).map_err(|e| format!("{}: {e}", file.display())))
            .transpose()?;
        governance::from_autobahn(
            &autobahn,
            names.as_deref().unwrap_or(governance::RELEASE_NAMES),
            skip_upgrades,
            test_upgrades,
        )
        .map_err(|e| format!("{config}: {e}"))?
        .map(Arc::new)
    };
    network.epochs = Some(Arc::new(epoch_params(first_road, params, &committee)));
    let followed = fingerprint(&committee, first_road, &network);
    let genesis = Genesis {
        committee,
        first_road,
        length: epoch_length,
    };
    let recoverer = recoverer(validator.is_some())?;
    let mut chain = Chain {
        engine: if sequential {
            Box::new(Sequential)
        } else {
            Box::new(BlockStm::default())
        },
        network,
        epochs: Registry::with_params(genesis.clone(), params, None).map_err(|e| e.to_string())?,
        state: FlatState::new(),
        tip: Tip::default(),
        head: None,
        next: first_road,
        started: first_road,
        computed: BTreeMap::new(),
        checked: first_road - 1,
        signed: BTreeMap::new(),
        store: None,
        recorder: None,
        recent_roads: Arc::default(),
        saved: first_road - 1,
        saved_checked: first_road - 1,
        saving: None,
        queued: None,
        save_before_halt: false,
        history: retention.roads,
        validator: None,
        routes: Arc::new(routes),
        published: Published::new(),
        senders: Arc::default(),
        snapshots: None,
        state_sync: None,
        sealer: sealer()?,
        recovering: Recovering::new(recoverer.clone()),
        recoverer,
        saved_rows: SavedRows::default(),
    };
    let mut resumed = false;
    if let Some(dir) = &data {
        let at = |e: &dyn std::fmt::Display| format!("{}: {e}", dir.display());
        fs::create_dir_all(dir).map_err(|e| at(&e))?;
        disk::watch(
            dir.clone(),
            snapshots.clone(),
            min_free_gib
                .unwrap_or(disk::MIN_FREE_GIB)
                .saturating_mul(1 << 30),
        );
        let dump = dump.as_deref().zip(app_hash);
        let expected = import::ChainParams {
            gas_limit,
            first_road,
            params,
        };
        let (store, fresh) = match &restore {
            Some(path) if state_sync::is_snapshot_dir(path) => {
                let anchor = match app_hash {
                    Some(h) => seth_state_sync::TrustAnchor::AppHash(h),
                    None => seth_state_sync::TrustAnchor::EpochRegistry {
                        epochs: chain.epochs.snapshot_epochs(),
                        source: seth_state_sync::AnchorSource::Genesis {
                            genesis_time_secs: genesis_time_secs.unwrap_or(0),
                        },
                    },
                };
                let now_secs = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs());
                state_sync::open_dir(
                    backend,
                    dir,
                    retention,
                    path,
                    &anchor,
                    now_secs,
                    chain.network.evm.chain_id,
                    expected,
                    &followed,
                    &seth_state_sync::Params::PROTOCOL,
                )
            }
            Some(path) => {
                let source: Box<dyn Read> = if path.as_os_str() == "-" {
                    Box::new(std::io::stdin().lock())
                } else {
                    Box::new(OpenOnRead {
                        path: path.clone(),
                        file: None,
                    })
                };
                let epochs = Ahead(&chain.epochs);
                snapshot::open(
                    backend, dir, retention, source, &epochs, expected, &followed,
                )
            }
            None => import::open(backend, dir, retention, dump, expected, &followed),
        }
        .map_err(|e| at(&e))?;
        store
            .check_committee(&followed, fresh)
            .map_err(|e| at(&e))?;
        chain.epochs = Registry::with_params(genesis, params, Some(dir)).map_err(|e| at(&e))?;
        resumed = chain.resume(&*store).map_err(|e| at(&e))?;
        #[cfg(not(feature = "pq"))]
        seth_executor::require_classical_state(chain.state.view()).map_err(|e| e.to_string())?;
        chain.saved_rows = Arc::new(Mutex::new(chain.state.base().cloned()));
        chain.record_epochs().map_err(|e| at(&e))?;
        chain.saved_checked = chain.checked;
        chain.epochs.check(chain.checked + 1).map_err(|e| at(&e))?;
        chain
            .epochs
            .reach(chain.next - 1, chain.checked + 1)
            .map_err(|e| at(&e))?;
        if let Some((dir, chain_id)) = snapshots.zip(snapshot_chain_id) {
            let producer = snapshot::Producer::new(
                dir.clone(),
                chain_id,
                snapshot_every,
                (first_road, epoch_length),
            );
            chain.snapshots = Some(producer.map_err(|e| format!("{}: {e}", dir.display()))?);
        }
        if let Some(dir) = state_sync_snapshots {
            let producer =
                state_sync::Producer::new(dir.clone(), snapshot_every, (first_road, epoch_length));
            chain.state_sync = Some(producer.map_err(|e| format!("{}: {e}", dir.display()))?);
        }
        let store: Arc<dyn Store> = Arc::from(store);
        if chain.history > 0 {
            let recorder = Arc::new(Recorder::spawn(store.clone(), !serving));
            let _ = METRICS.recorder.set(Arc::downgrade(&recorder));
            chain.recorder = Some(recorder);
        }
        chain.store = Some(store);
    }
    if resumed {
        check_alloc_resume(&chain.state, &alloc, chain.next)?;
    } else {
        check_alloc_start(&alloc, chain.next)?;
    }
    let seed = match &node_key {
        Some(path) => seth_validator::key::load_node(path),
        None => seed(data.as_deref()),
    };
    let seed = seed.map_err(|e| format!("node key: {e}"))?;
    let mut member = None;
    if let (Some(opts), Some(dir)) = (&validator, &data) {
        let epochs = Arc::new(chain.epochs.clone());
        let dir = dir.join("validator");
        let (node, running) =
            validator::start(opts, &dir, seed, epochs, chain.next, &peers).await?;
        let _ = METRICS.validator.set(node.clone());
        chain.validator = Some(node);
        chain.vote_unchecked();
        member = Some(running);
    }
    METRICS.next_road.store(chain.next, Relaxed);
    METRICS.checked_road.store(chain.checked, Relaxed);
    // Tasks that run until the process stops; any of them ending stops it.
    let mut actors = JoinSet::new();
    if let Some(addr) = metrics {
        let listener = TcpListener::bind(&addr).await;
        let listener = listener.map_err(|e| format!("metrics on {addr}: {e}"))?;
        let serving = tokio::spawn(metrics::serve(listener, KEEP / 2, cpu_profile));
        actors.spawn(ended("the metrics server", serving));
    }
    let rpc = match forward {
        Some(url) => Rpc::forwarding(chain, &url)?,
        None => Rpc::new(chain),
    };
    rpc.hold_receipts(receipts_mib.saturating_mul(1 << 20));
    if let Some(addr) = rpc_addr {
        let (addr, server) = seth_rpc::serve(rpc.clone(), addr)
            .await
            .map_err(|e| format!("rpc on {addr}: {e}"))?;
        info!(%addr, "serving rpc over http and ws");
        actors.spawn(async move {
            server.stopped().await;
            "the rpc server stopped".to_string()
        });
    }
    let mut terminate = signal(SignalKind::terminate()).map_err(|e| format!("SIGTERM: {e}"))?;
    let following = async {
        let mut skips = Skips::new(peers.len());
        for (i, peer) in peers.iter().enumerate().cycle() {
            let halt = follow(&rpc, peer, &peers, &seed).await;
            METRICS.peers.store(0, Relaxed);
            if let Some(road) = skips.note(i, &halt) {
                if METRICS.unserved_road.swap(road, Relaxed) != road {
                    error!(road, "no validator serves the next road any more");
                }
            }
            match halt {
                Halt::Fatal(why) => return Err(why),
                Halt::Upgrade { plan, block } => {
                    return Err(halt_for_upgrade(data.as_deref(), &plan, block))
                }
                Halt::Peer(e) | Halt::Unreachable(e) => {
                    METRICS.peer_switches.fetch_add(1, Relaxed);
                    warn!(peer = %peer.address, error = %e, "trying the next validator");
                }
            }
            tokio::time::sleep(RECONNECT).await;
        }
        unreachable!("peers is not empty")
    };
    tokio::pin!(following);
    // Stopping between roads, once a running save is done, closes the
    // databases cleanly, so the next start need not check them.
    let member_stopped = async {
        match member {
            Some(running) => running.await.unwrap_or_else(|e| format!("validator: {e}")),
            None => std::future::pending().await,
        }
    };
    let stopped = tokio::select! {
        halted = &mut following => return after_saving(&rpc, halted).await,
        why = member_stopped => Err(why),
        Some(why) = actors.join_next() => Err(why.unwrap_or_else(|e| e.to_string())),
        _ = terminate.recv() => Ok(()),
        _ = tokio::signal::ctrl_c() => Ok(()),
    };
    // A stop during the save before a halt lets the halt end the run, so
    // that it is still reported.
    if rpc.chain().save_before_halt {
        info!("stopping once the save before the halt is done");
        return after_saving(&rpc, following.await).await;
    }
    info!(road = rpc.chain().next, "stopping");
    let deadline = Instant::now() + STOP_SAVE_WITHIN;
    let done = save_for_stop(&rpc, stopped.is_ok(), deadline).await;
    stop_outcome(stopped, done)
}

/// Saves the head if `head`, else waits for a running save, then records
/// the roads queued and syncs this member's AppQCs, giving up on what is
/// not done by `deadline`.
async fn save_for_stop(
    rpc: &Rpc<Chain>,
    head: bool,
    deadline: Instant,
) -> std::result::Result<(), String> {
    let saved = match head {
        true => save_head(rpc, Some(deadline)).await,
        false => finish_saving(rpc).await,
    };
    let recorder = rpc.chain().recorder.clone();
    let recorded = recorder.map_or(Ok(true), |r| r.flush_until(deadline));
    if recorded.as_ref().is_ok_and(|done| !done) {
        warn!("stopping before the roads queued were recorded, out of time");
    }
    let recorded = recorded.map(drop);
    // Otherwise the AppQCs formed since the last road reach disk only with
    // the next one, and the restart votes again for their roads.
    let validator = rpc.chain().validator.clone();
    if let Some(v) = validator {
        let synced = done_by(deadline, move || v.sync_app_qcs(0)).await;
        if !synced.is_some_and(|s| s.is_ok()) {
            warn!("stopping before the AppQCs kept were synced");
        }
    }
    saved
        .map_err(|h| format!("{h:?}"))
        .and(recorded.map_err(|e| format!("recording roads: {e}")))
}

/// Runs `f` on a thread of its own and returns its result, or `None` if it
/// is not done by `deadline`. Unlike a blocking task, which the runtime
/// waits for as it shuts down, the thread is left for the exit to end.
async fn done_by<T: Send + 'static>(
    deadline: Instant,
    f: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    thread::Builder::new()
        .name("stop-sync".into())
        .spawn(move || drop(tx.send(f())))
        .ok()?;
    tokio::time::timeout_at(deadline.into(), rx)
        .await
        .ok()?
        .ok()
}

/// Saves the head once a running save is done, so a restart resumes from
/// it. A save still running at `deadline`, if any, is left for the exit to
/// cut short, as a kill would, and none starts past it; the restart then
/// resumes from the last save that finished.
async fn save_head(rpc: &Rpc<Chain>, deadline: Option<Instant>) -> std::result::Result<(), Halt> {
    while rpc.chain().saving.is_some() {
        if !save_done(rpc, deadline).await {
            let road = rpc.chain().next - 1;
            warn!(road, "stopping before the running save finished");
            return Ok(());
        }
        rpc.chain_mut().finish_save(true)?;
    }
    {
        let mut chain = rpc.chain_mut();
        if chain.store.is_none() || chain.next <= chain.saved + 1 {
            return Ok(());
        }
        if deadline.is_some_and(|d| Instant::now() >= d) {
            let road = chain.next - 1;
            warn!(road, "stopping without saving the head, out of time");
            return Ok(());
        }
        chain.start_save();
    }
    if !save_done(rpc, deadline).await {
        let road = rpc.chain().next - 1;
        warn!(road, "stopping before the save of the head finished");
        return Ok(());
    }
    rpc.chain_mut().finish_save(true)
}

/// Saves the chain before a halt at a road that does not execute, so a
/// restart resumes from that road, without holding the chain from RPC
/// readers while the save runs.
async fn save_and_halt(rpc: &Rpc<Chain>, halt: Halt) -> Halt {
    if !rpc.chain().save_before_halt {
        return halt;
    }
    let saved = save_head(rpc, None).await;
    rpc.chain_mut().save_before_halt = false;
    saved.err().unwrap_or(halt)
}

/// Returns `halted` once a running save is done.
async fn after_saving<T>(rpc: &Rpc<Chain>, halted: T) -> T {
    if let Err(saving) = finish_saving(rpc).await {
        error!(error = ?saving, "saving");
    }
    halted
}

/// Waits for the running save and any queued behind it, then moves the
/// state onto the rows they wrote.
async fn finish_saving(rpc: &Rpc<Chain>) -> std::result::Result<(), Halt> {
    while rpc.chain().saving.is_some() {
        save_done(rpc, None).await;
        rpc.chain_mut().finish_save(true)?;
    }
    Ok(())
}

/// Waits for a running save to finish, or until `deadline`, without holding
/// the chain from RPC readers, so that joining it then takes no time.
async fn save_done(rpc: &Rpc<Chain>, deadline: Option<Instant>) -> bool {
    while rpc
        .chain()
        .saving
        .as_ref()
        .is_some_and(|s| !s.done.is_finished())
    {
        if deadline.is_some_and(|d| Instant::now() >= d) {
            return false;
        }
        tokio::time::sleep(SAVE_POLL).await;
    }
    true
}

/// Why `task`, named `name`, ended, when it should run until the process
/// stops.
async fn ended(name: &str, task: JoinHandle<()>) -> String {
    match task.await {
        Ok(()) => format!("{name} stopped"),
        Err(e) if e.is_panic() => format!("{name} panicked"),
        Err(e) => format!("{name}: {e}"),
    }
}

/// Why the follower stopped, given why it began to and how its stop went,
/// keeping both reasons when both failed.
fn stop_outcome(
    stopped: std::result::Result<(), String>,
    done: std::result::Result<(), String>,
) -> std::result::Result<(), String> {
    match (stopped, done) {
        (Err(why), Err(e)) => Err(format!("{why}; then {e}")),
        (stopped, done) => done.and(stopped),
    }
}

/// Refuses an `--app-hash` that a `--restore` would not check: only a state
/// sync snapshot directory is restored against it.
fn check_restore_pin(restore: Option<&Path>, pinned: bool) -> std::result::Result<(), String> {
    match restore {
        Some(path) if pinned && !state_sync::is_snapshot_dir(path) => Err(usage(
            "--restore with --app-hash needs a state sync snapshot directory",
        )),
        _ => Ok(()),
    }
}

/// What `address` reads as with no state when road `next` executes: its
/// `alloc` balance until the alloc's road has run, and empty after.
fn absent(alloc: Option<&Alloc>, next: u64, address: Address) -> Option<AccountInfo> {
    let alloc = alloc?;
    let balance = (next <= alloc.height).then(|| alloc.balance(address));
    balance.flatten().map(AccountInfo::from_balance)
}

/// Refuses to execute from an empty state at road `next` when `alloc` funds
/// an earlier road, which would then never be credited.
fn check_alloc_start(alloc: &Alloc, next: u64) -> std::result::Result<(), String> {
    if next <= alloc.height {
        return Ok(());
    }
    Err(format!(
        "evm_alloc funds road {}, but execution starts from an empty state at road {next}; \
         start at --first-road {} or --import a state",
        alloc.height, alloc.height
    ))
}

/// Refuses to resume a state that did not start with `alloc` at road `next`:
/// the genesis alloc row must hold `alloc`'s digest once the alloc's road has
/// executed, and must be missing before it.
fn check_alloc_resume(
    state: &FlatState,
    alloc: &Alloc,
    next: u64,
) -> std::result::Result<(), String> {
    let key = flat::physical_key(CURSOR_STORE, GENESIS_ALLOC_KEY).1;
    let row = state
        .row(&key)
        .map_err(|e| format!("read the genesis alloc row: {e}"))?;
    let stored = row
        .as_deref()
        .map(|(_, value)| value.get(flat::value_header(0).len()..));
    match (stored, next > alloc.height) {
        (Some(Some(digest)), true) if digest == alloc.digest().as_slice() => return Ok(()),
        (None, false) => return Ok(()),
        _ => {}
    }
    Err("the stored state did not start with this evm_alloc; \
         start a new chain from an empty --data directory"
        .into())
}

/// The epoch registry row the network writes from its genesis road on.
fn epoch_params(first_road: u64, params: ConsensusParams, committee: &Committee) -> EpochParams {
    let weights = committee
        .members()
        .iter()
        .map(|m| (m.key, m.weight))
        .collect();
    EpochParams {
        first_road,
        params,
        weights,
    }
}

/// The genesis committee, first road, EVM chain ID, gas limit, any alloc and
/// the epoch parameters a state follows, as its store keeps them.
fn fingerprint(committee: &Committee, first_road: u64, network: &Network) -> Vec<u8> {
    let mut out = first_road.to_be_bytes().to_vec();
    out.extend_from_slice(&network.evm.chain_id.to_be_bytes());
    out.extend_from_slice(&network.gas_limit.to_be_bytes());
    for member in committee.members() {
        out.extend_from_slice(&member.key);
        out.extend_from_slice(&member.weight.to_be_bytes());
    }
    if let Some(alloc) = &network.alloc {
        out.extend_from_slice(&alloc.digest());
    }
    if let Some(epochs) = &network.epochs {
        out.extend_from_slice(b"epoch-params");
        out.extend_from_slice(&epochs.params.encode());
    }
    // A state from before app hashes committed to the chain ID chains on
    // hashes no current seid signs.
    out.extend_from_slice(b"app-hash-chain-id");
    #[cfg(feature = "pq")]
    seth_p2p::hot::fingerprint(&mut out);
    out
}

/// The genesis committee, its addresses and EVM RPCs, from the network's
/// autobahn.json.
/// Every genesis validator has weight 1.
fn load(autobahn: &[u8]) -> Result<(Committee, Vec<Peer>, Routes)> {
    let doc = seth_giga::autobahn_json::read(autobahn).map_err(invalid)?;
    let config: Value = serde_json::from_str(&doc.text).map_err(invalid)?;
    #[cfg(not(feature = "pq"))]
    if !config["pq_consensus"].is_null() || !config["pq_consensus_schedule"].is_null() {
        return Err(invalid("pq_consensus requires --features pq"));
    }
    let validators = config["validators"]
        .as_array()
        .ok_or_else(|| invalid("no validators"))?;
    let mut members = Vec::new();
    let mut peers = Vec::new();
    let mut routes = HashMap::new();
    for v in validators {
        let member = key(&v["validator_key"], "validator:ed25519:public:")?;
        members.push(Member {
            key: member,
            joined: 0,
            weight: 1,
        });
        if let Some(url) = v["evmrpc"].as_str() {
            routes.insert(member, url.to_owned());
        }
        peers.push(Peer {
            node_key: key(&v["node_key"], "node:ed25519:public:")?,
            address: v["address"]
                .as_str()
                .ok_or_else(|| invalid("validator without address"))?
                .to_owned(),
        });
    }
    let committee = Committee::new(members).map_err(invalid)?;
    #[cfg(feature = "pq")]
    install_hot_keys(&config, validators)?;
    Ok((committee, peers, routes))
}

/// The height from which the network authorizes a batch, which its
/// `h_batch` sets: `None`, and so never, without one.
fn h_batch(autobahn: &[u8]) -> Result<Option<u64>> {
    let doc = seth_giga::autobahn_json::read(autobahn).map_err(invalid)?;
    let config: Value = serde_json::from_str(&doc.text).map_err(invalid)?;
    match &config["h_batch"] {
        Value::Null => Ok(None),
        #[cfg(not(feature = "pq"))]
        _ => Err(invalid("h_batch requires --features pq")),
        #[cfg(feature = "pq")]
        height => height
            .as_u64()
            .map(Some)
            .ok_or_else(|| invalid("h_batch is not a height")),
    }
}

/// `pq_consensus` supplies epoch zero. The schedule lists only changes.
#[cfg(feature = "pq")]
fn schedule(initial: &Value, changes: &Value) -> Result<Schedule> {
    let scheme = |v: &Value| {
        v.as_str()
            .and_then(Scheme::parse)
            .ok_or_else(|| invalid("unknown pq_consensus scheme"))
    };
    let mut entries = vec![(0, scheme(initial)?)];
    let rows = match changes {
        Value::Null => return Schedule::new(entries).map_err(invalid),
        Value::Array(rows) => rows,
        _ => return Err(invalid("expected an array in pq_consensus_schedule")),
    };
    for row in rows {
        let Some([from, name]) = row.as_array().map(Vec::as_slice) else {
            return Err(invalid("expected [epoch, scheme] in pq_consensus_schedule"));
        };
        let epoch = from
            .as_u64()
            .ok_or_else(|| invalid("invalid pq_consensus epoch"))?;
        entries.push((epoch, scheme(name)?));
    }
    Schedule::new(entries).map_err(invalid)
}

#[cfg(feature = "pq")]
fn install_hot_keys(config: &Value, validators: &[Value]) -> Result<()> {
    let changes = &config["pq_consensus_schedule"];
    if config["pq_consensus"].is_null() && changes.is_null() {
        return Ok(());
    }
    let schedule = schedule(&config["pq_consensus"], changes)?;
    let limit = seth_p2p::giga::SHAKE_MEMBERS;
    if schedule.uses_shake() && validators.len() > limit {
        return Err(invalid(format!(
            "SHAKE committee messages support at most {limit} validators"
        )));
    }
    let mut keys = Vec::new();
    for v in validators {
        let member = key(&v["validator_key"], "validator:ed25519:public:")?;
        let field = |name: &str| {
            let hex = v[name]
                .as_str()
                .ok_or_else(|| invalid(format!("validator without {name}")));
            hex::decode(hex?).map_err(invalid)
        };
        let root: [u8; seth_pq::root::PUBLIC_LEN] = field("pq_root_key")?
            .try_into()
            .map_err(|_| invalid("pq_root_key is not 48 bytes"))?;
        // One certificate, or the first and each rotation since.
        let certs: Vec<Cert> = match &v["pq_hot_cert"] {
            Value::Array(certs) => certs.iter().filter_map(Value::as_str).collect(),
            cert => cert.as_str().into_iter().collect::<Vec<_>>(),
        }
        .into_iter()
        .filter_map(|cert| Cert::decode(&hex::decode(cert).ok()?))
        .collect();
        for scheme in schedule.required() {
            let hot = Cert::newest(&certs, &root, &member, scheme).ok_or_else(|| {
                invalid(format!(
                    "no valid pq_hot_cert for {scheme:?} on {}",
                    hex::encode(member)
                ))
            })?;
            keys.push((member, hot));
        }
    }
    seth_p2p::hot::install(schedule, keys).map_err(invalid)
}

fn key(v: &Value, prefix: &str) -> Result<[u8; 32]> {
    let hex = v
        .as_str()
        .and_then(|s| s.strip_prefix(prefix))
        .ok_or_else(|| invalid(format!("want a {prefix}<hex> key, got {v}")))?;
    let mut key = [0; 32];
    hex::decode_to_slice(hex, &mut key).map_err(invalid)?;
    Ok(key)
}

/// The node key seed, kept in `dir/node_key` so the follower keeps its
/// identity across restarts; without a data directory each run gets a new one.
fn seed(dir: Option<&Path>) -> Result<[u8; 32]> {
    let Some(dir) = dir else {
        return random();
    };
    let file = dir.join("node_key");
    match fs::read(&file) {
        Ok(seed) => seed
            .try_into()
            .map_err(|_| invalid(format!("{} is not 32 bytes", file.display()))),
        Err(e) if e.kind() == ErrorKind::NotFound => {
            let seed = random()?;
            let tmp = dir.join("node_key.tmp");
            let mut w = File::options()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp)?;
            w.write_all(&seed)?;
            w.sync_all()?;
            fs::rename(&tmp, &file)?;
            File::open(dir)?.sync_all()?;
            Ok(seed)
        }
        Err(e) => Err(e),
    }
}

fn random() -> Result<[u8; 32]> {
    let mut seed = [0; 32];
    File::open("/dev/urandom")?.read_exact(&mut seed)?;
    Ok(seed)
}

/// Connects to a peer, returning its mux and the task that drives it.
async fn connect(peer: &Peer, seed: &[u8; 32]) -> Result<(Mux, JoinHandle<()>)> {
    let timed_out = |_| Error::new(ErrorKind::TimedOut, "handshake timed out");
    let mux = Mux::new(client_config());
    let run = mux.clone();
    #[cfg(feature = "pq")]
    if tls::enabled() {
        let open = |plane| async move {
            let conn = tls::connect(tcp::dial(&peer.address).await?, plane).await?;
            handshake_over(conn, seed, None).await
        };
        // The bulk connection names its control connection by challenge.
        let (conn, bulk) = tokio::time::timeout(DIAL_TIMEOUT, async {
            let (mut conn, remote) = open(Plane::Control).await?;
            if remote.node_key != peer.node_key {
                return Err(invalid("peer has a different node key"));
            }
            // The peer says when it waits for the bulk connection.
            conn.reader.read_sized(1).await?;
            let (mut bulk, same) = open(Plane::Bulk).await?;
            if same.node_key != peer.node_key {
                return Err(invalid("peer has a different node key"));
            }
            bulk.writer.write_sized(&conn.challenge).await?;
            bulk.writer.flush().await?;
            Ok::<_, Error>((conn, bulk))
        })
        .await
        .map_err(timed_out)??;
        let run = tokio::spawn(async move {
            let planes = ((conn.reader, conn.writer), (bulk.reader, bulk.writer));
            let _ = run.run_planes(planes.0, planes.1, &BULK_KINDS).await;
        });
        return Ok((mux, run));
    }
    let (conn, remote) = tokio::time::timeout(DIAL_TIMEOUT, async {
        handshake(tcp::dial(&peer.address).await?, seed, None).await
    })
    .await
    .map_err(timed_out)??;
    if remote.node_key != peer.node_key {
        return Err(invalid("peer has a different node key"));
    }
    let run = tokio::spawn(async move {
        let _ = run.run(conn.reader, conn.writer).await;
    });
    Ok((mux, run))
}

/// Waits for the next AppQC and checks it, so execution stays within
/// [`KEEP`] roads of the last checked one.
async fn await_app_qc(
    rpc: &Rpc<Chain>,
    rx: &mut mpsc::Receiver<Result<(u64, Hash, AppQc)>>,
) -> std::result::Result<(), Halt> {
    let checked = rpc.chain().checked;
    let started = Instant::now();
    let qc = tokio::time::timeout(STALL, rx.recv()).await;
    Metrics::add_nanos(&METRICS.app_qc_wait_nanos, started.elapsed());
    let qc = qc.map_err(|_| invalid(format!("no AppQC since road {checked}")))?;
    let (road, hash, qc) = qc.ok_or_else(|| invalid("AppQC stream ended"))??;
    let mut chain = rpc.chain_mut();
    chain.receive_qc(road, hash, &qc)?;
    chain.settle()
}

/// Follows one peer, fetching lane blocks it lacks from the other `peers`,
/// until it fails or the chain diverges. The chain is locked only while a
/// road executes, so the RPC reads it between roads.
async fn follow(rpc: &Rpc<Chain>, peer: &Peer, peers: &[Peer], seed: &[u8; 32]) -> Halt {
    let (mux, run) = match connect(peer, seed).await {
        Ok(c) => c,
        Err(e) => return Halt::Unreachable(e),
    };
    let mut dials = JoinSet::new();
    for other in peers.iter().filter(|p| p.address != peer.address) {
        let (other, seed) = (other.clone(), *seed);
        dials.spawn(async move { connect(&other, &seed).await });
    }
    let (others, other_runs): (Vec<_>, Vec<_>) =
        dials.join_all().await.into_iter().flatten().unzip();
    METRICS.peers.store(1 + others.len() as u64, Relaxed);
    let (tx, mut rx) = mpsc::channel::<Result<(u64, Hash, AppQc)>>(QUEUED_APP_QCS);
    let (epochs, from, next) = {
        let chain = rpc.chain();
        (chain.epochs.clone(), chain.checked + 1, chain.next)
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
    let follower = Follower::new(mux.clone(), epochs.clone(), next);
    let app_qcs = tokio::spawn({
        let mux = mux.clone();
        async move {
            let item = async {
                let qcs = stream_app_qcs(&mux, from).await?;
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
                    if tx.send(Ok((road, hash, qc))).await.is_err() {
                        return Ok::<_, Error>(());
                    }
                }
            };
            if let Err(e) = item.await {
                let _ = tx.send(Err(e)).await;
            }
        }
    });
    let halt: std::result::Result<std::convert::Infallible, Halt> = async {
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
                chain
                    .snapshots
                    .as_ref()
                    .map(|s| s.every())
                    .or_else(|| chain.state_sync.as_ref().map(|s| s.every())),
                chain.senders.clone(),
                chain.recoverer.clone(),
                chain.saved_rows.clone(),
            )
        };
        let decoding = decode_roads(
            follower, network, every, senders, recoverer, saved_rows, roads_tx,
        );
        let _decoding = Aborting(tokio::spawn(decoding));
        let (mut logged, mut logged_road) = (Instant::now(), next);
        // The road executed ahead on the state the last one left, and the
        // error that the stream ended with after it.
        let (mut ahead, mut failed) = (None, None);
        let mut lap = Lap::start();
        // When the lane blocks of each road fetched and not yet executed were
        // created, in road order.
        let mut executing = VecDeque::new();
        loop {
            let awaits = {
                let chain = rpc.chain();
                if chain.unchecked() >= KEEP {
                    let why = format!("no AppQC within {KEEP} roads of road {}", chain.checked);
                    return Err(invalid(why).into());
                }
                chain.awaits_app_qc()
            };
            if awaits {
                await_app_qc(rpc, &mut rx).await?;
                lap.step(Step::AppQc);
                continue;
            }
            let planned = match ahead.take() {
                Some(planned) => planned,
                None => {
                    if let Some(e) = failed.take() {
                        return Err(e);
                    }
                    let road = match roads.try_recv() {
                        Ok(road) => Some(road),
                        Err(_) => {
                            METRICS
                                .idle_since
                                .store(metrics::unix_now().unwrap_or(0), Relaxed);
                            roads.recv().await
                        }
                    };
                    // A stall ends the stream with an error; the idle mark
                    // stays, so a stopped chain keeps the follower ready
                    // while it moves to the next peer.
                    if matches!(road, Some(Ok(_))) {
                        METRICS.idle_since.store(0, Relaxed);
                        METRICS.unserved_road.store(0, Relaxed);
                    }
                    let road = road.ok_or_else(|| invalid("road stream ended"))??;
                    lap.step(Step::Input);
                    let road = keep_proving(rpc, road, &mut executing);
                    let planned = rpc.chain().plan(road);
                    lap.step(Step::Plan);
                    planned
                }
            };
            // A road already decoded executes while this one is hashed; one
            // still to come does not hold this one back.
            let next = match roads.try_recv() {
                Ok(Ok(road)) => Some(keep_proving(rpc, road, &mut executing)),
                Ok(Err(e)) => {
                    failed = Some(e.into());
                    None
                }
                Err(_) => None,
            };
            let (sealed, next) = rpc.chain().seal(planned, next);
            lap.step(Step::Seal);
            ahead = next;
            let halted = 'extend: {
                let mut chain = rpc.chain_mut();
                if let Err(halt) = chain.extend(sealed) {
                    break 'extend Some(halt);
                }
                let now = SystemTime::now().duration_since(UNIX_EPOCH);
                let created = executing.pop_front().unwrap_or_default();
                METRICS
                    .execute_latency
                    .observe(&created, now.unwrap_or_default());
                chain.settle()?;
                while chain.signed.len() < QUEUED_APP_QCS {
                    match rx.try_recv() {
                        Ok(qc) => {
                            let (road, hash, qc) = qc?;
                            chain.receive_qc(road, hash, &qc)?;
                        }
                        Err(TryRecvError::Empty) => break,
                        Err(TryRecvError::Disconnected) => {
                            return Err(invalid("AppQC stream ended").into())
                        }
                    }
                }
                if logged.elapsed() >= LOG_INTERVAL {
                    let rate = (chain.next - logged_road) as f64 / logged.elapsed().as_secs_f64();
                    info!(
                        road = chain.next - 1,
                        checked = chain.checked,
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
            lap.step(Step::Record);
            // The save covers the head, so it starts once the head is recorded.
            // A snapshot needs a save of its own road, which queues behind a
            // running save. Only a second snapshot due before that one
            // finishes waits, without holding RPC readers up.
            while {
                let chain = rpc.chain();
                chain.snapshot_due() && chain.queued.is_some()
            } {
                tokio::time::sleep(SAVE_POLL).await;
                rpc.chain_mut().finish_save(false)?;
            }
            {
                let mut chain = rpc.chain_mut();
                if chain.snapshot_due() {
                    chain.start_snapshot_save();
                } else if chain.save_due() {
                    chain.start_save();
                }
            }
            rpc.announce();
            lap.step(Step::Save);
        }
    }
    .await;
    app_qcs.abort();
    run.abort();
    other_runs.iter().for_each(JoinHandle::abort);
    match halt {
        Ok(never) => match never {},
        Err(h) => h,
    }
}

/// Logs a road of `txs` transactions that rejected some without running them,
/// and each of those at debug level.
fn log_rejected(road: u64, txs: usize, output: &BlockOutput, gas_limit: u64) {
    if output.rejected.is_empty() {
        return;
    }
    for tx in &output.rejected {
        tracing::debug!(
            target: "seth::rejected",
            road,
            hash = %B256::from(tx.hash),
            sender = %Address::from(tx.sender),
            nonce = tx.nonce,
            gas_limit = tx.gas_limit,
            reason = tx.refusal.reason().label(),
            error = %tx.refusal,
            "road rejected transaction"
        );
    }
    let count = |reason| {
        output
            .rejected
            .iter()
            .filter(|tx| tx.refusal.reason() == reason)
            .count()
    };
    info!(
        target: "seth::rejected",
        road,
        txs,
        rejected = output.rejected.len(),
        gas_used = output.gas_used,
        gas_limit,
        gas_limit_reached = count(Rejection::GasLimitReached),
        nonce_too_high = count(Rejection::NonceTooHigh),
        nonce_too_low = count(Rejection::NonceTooLow),
        insufficient_funds = count(Rejection::InsufficientFunds),
        other = count(Rejection::Other),
        "road rejected transactions"
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::history::tests::{road, shared};
    use crate::storage::{History, Retention, State};
    use crate::store::RedbStore;
    use seth_giga::block::decode;
    use seth_giga::epochs::DEFAULT_EPOCH_LENGTH;
    use seth_state_layout::flat::{self, Write};
    use seth_state_layout::{balance_key, nonce_key, storage_key};
    use seth_validator::mempool::Refused;

    #[test]
    fn batch_activation_requires_explicit_support() {
        assert_eq!(h_batch(b"{}").unwrap(), None);
        let height = h_batch(br#"{"h_batch":0}"#);
        #[cfg(feature = "pq")]
        assert_eq!(height.unwrap(), Some(0));
        #[cfg(not(feature = "pq"))]
        assert!(height.unwrap_err().to_string().contains("--features pq"));
    }

    #[cfg(not(feature = "pq"))]
    #[test]
    fn refuses_pq_consensus_before_loading_validators() {
        for config in [
            r#"{"pq_consensus":"mldsa65"}"#,
            r#"{"pq_consensus_schedule":[[1,"shake192f"]]}"#,
        ] {
            let err = load(config.as_bytes()).err().unwrap();
            assert!(err.to_string().contains("--features pq"));
        }
    }

    #[cfg(feature = "pq")]
    #[test]
    fn pq_consensus_only_moves_forward() {
        use serde_json::json;
        use Scheme::{MlDsa65, MlDsa87, Shake192f};
        let initial = json!("mldsa65");
        let fixed = schedule(&initial, &Value::Null).unwrap();
        assert_eq!(fixed.required().collect::<Vec<_>>(), [MlDsa65, Shake192f]);
        assert!(!fixed.uses_shake());
        let steps = schedule(&initial, &json!([[3, "mldsa87"], [5, "shake192f"]])).unwrap();
        assert_eq!(
            [0, 2, 3, 4, 5, u64::MAX].map(|e| steps.at(e)),
            [MlDsa65, MlDsa65, MlDsa87, MlDsa87, Shake192f, Shake192f]
        );
        assert!(schedule(&Value::Null, &json!([[1, "shake192f"]])).is_err());
        for bad in [
            json!("mldsa87"),
            json!([[0, "shake192f"]]),
            json!([[3, "mldsa87"], [2, "shake192f"]]),
            json!([[1, "shake192f"], [2, "mldsa65"]]),
            json!([[2, "mldsa65"]]),
            json!([[1, "unknown"]]),
            json!([["1", "mldsa87"]]),
            json!([[1, "shake192f", 1]]),
        ] {
            assert!(schedule(&initial, &bad).is_err(), "{bad}");
        }
    }

    fn parse(args: &[&str]) -> std::result::Result<Flags, String> {
        flags(args.iter().map(|a| a.to_string()))
    }

    #[test]
    fn app_hash_is_refused_for_a_restore_that_does_not_check_it() {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("snapshot.tar");
        fs::write(&archive, b"").unwrap();
        assert!(check_restore_pin(Some(&archive), true).is_err());
        assert!(check_restore_pin(Some(Path::new("-")), true).is_err());
        assert!(check_restore_pin(Some(&archive), false).is_ok());
        fs::write(dir.path().join("manifest.id"), b"").unwrap();
        assert!(check_restore_pin(Some(dir.path()), true).is_ok());
        assert!(check_restore_pin(None, true).is_ok());
    }

    #[test]
    fn names_an_out_of_range_road_timestamp() {
        let road = |seconds, nanos| RoadBlock {
            road: seth_p2p::verify::Road {
                header: seth_p2p::autobahn::RoadBlockHeader {
                    timestamp: Some(seth_p2p::autobahn::Timestamp {
                        seconds: Some(seconds),
                        nanos: Some(nanos),
                    }),
                    index: Some(7),
                    ..Default::default()
                },
                hash: [0; 32],
                header_hashes: Vec::new(),
            },
            qc: Default::default(),
            blocks: Vec::new(),
        };
        let block = road_block(road(1, 999_999_999)).unwrap();
        assert_eq!((block.timestamp, block.time_nanos), (1, 1_999_999_999));
        for (seconds, nanos) in [(1, 1_000_000_000), (1, -1), (-1, 0)] {
            assert_eq!(
                road_block(road(seconds, nanos)).unwrap_err().to_string(),
                format!("road 7 timestamp {seconds}s {nanos}ns out of range")
            );
        }
    }

    #[test]
    fn times_each_lane_block_from_its_creation_not_the_road() {
        use seth_p2p::autobahn::{Payload, Timestamp};
        let at = |seconds, nanos| Timestamp {
            seconds: Some(seconds),
            nanos: Some(nanos),
        };
        let block = |created_at| seth_p2p::autobahn::Block {
            header: None,
            payload: Some(Payload {
                created_at,
                ..Default::default()
            }),
        };
        let road = RoadBlock {
            road: seth_p2p::verify::Road {
                header: seth_p2p::autobahn::RoadBlockHeader {
                    timestamp: Some(at(9, 0)),
                    ..Default::default()
                },
                hash: [0; 32],
                header_hashes: Vec::new(),
            },
            qc: Default::default(),
            blocks: vec![block(Some(at(1, 5))), block(Some(at(2, 0)))],
        };
        assert_eq!(
            lane_created(&road),
            [Duration::new(1, 5), Duration::new(2, 0)]
        );
    }

    #[test]
    fn marks_a_road_unserved_once_every_validator_skips_it() {
        let mut skips = Skips::new(3);
        let skip = |road| Halt::Peer(seth_p2p::follow::skipped(road, road + 2_000));
        let dropped = || Halt::Peer(invalid("no road for a minute"));
        let down = || Halt::Unreachable(invalid("connection refused"));
        assert_eq!(skips.note(0, &skip(7)), None);
        assert_eq!(skips.note(0, &skip(7)), None, "the same validator again");
        assert_eq!(skips.note(1, &skip(7)), None);
        assert_eq!(skips.note(2, &dropped()), None);
        assert_eq!(skips.note(2, &skip(7)), Some(7));
        assert_eq!(skips.note(0, &skip(8)), None, "a new road starts over");
        assert_eq!(skips.note(1, &down()), None);
        assert_eq!(skips.note(2, &skip(8)), Some(8), "one validator is down");
        assert_eq!(skips.note(0, &skip(8)), Some(8));
        assert_eq!(skips.note(1, &dropped()), None);
    }

    #[test]
    fn refuses_bad_flags_with_what_is_wrong() {
        let hash = "00".repeat(32);
        let member = [
            "--validator-key",
            "k",
            "--validator-listen",
            "l:1",
            "--validator-addr",
            "a:1",
            "--evm-rpc",
            "e",
        ];
        let cases: [(&[&str], &str); 34] = [
            (&[], "missing <autobahn.json>"),
            (&[], "--genesis is required"),
            (&["--peer"], "--peer takes a value"),
            (&["--bogus"], "unknown flag --bogus"),
            (
                &["--first-road", "0"],
                "--first-road takes a number above 0",
            ),
            (&["--tick-ms", "0"], "--tick-ms takes a number above 0"),
            (
                &["--first-road", "one"],
                "--first-road takes a number above 0",
            ),
            (
                &["--history", "0"],
                "--history takes a number above 0, all or none",
            ),
            (&["--history", "none"], "--history needs --data"),
            (
                &["--role", "seed"],
                "--role takes validator, rpc or archive",
            ),
            (&["--role", "rpc"], "--role needs --data"),
            (
                &["--role", "validator", "--data", "d"],
                "--role validator needs the validator flags",
            ),
            (
                &[
                    &member[..],
                    &["--data", "d", "--role", "validator", "--history", "all"],
                ]
                .concat(),
                "--role validator keeps at most 8184 roads of --history",
            ),
            (
                &[
                    &member[..],
                    &["--data", "d", "--role", "validator", "--forward", "f"],
                ]
                .concat(),
                "--role validator takes no --forward",
            ),
            (
                &[&member[..], &["--data", "d", "--role", "archive"]].concat(),
                "--role rpc and archive take no validator flags",
            ),
            (
                &["--role", "rpc", "--data", "d", "--history", "none"],
                "--role rpc keeps history",
            ),
            (
                &["--role", "archive", "--data", "d", "--history", "5"],
                "--role archive keeps --history all",
            ),
            (
                &["--unsafe-skip-upgrades", "5,x"],
                "--unsafe-skip-upgrades takes heights separated by commas",
            ),
            (
                &["--snapshot-every", "0"],
                "--snapshot-every takes a number above 0",
            ),
            (
                &["--served-mib", "0"],
                "--served-mib takes a number above 0",
            ),
            (
                &["--served-roads", "0"],
                "--served-roads takes a number above 0",
            ),
            (
                &["--served-disk-gib", "0"],
                "--served-disk-gib takes a number above 0",
            ),
            (
                &["--mempool-txs", "0"],
                "--mempool-txs takes a number above 0",
            ),
            (&["--store", "lmdb"], "--store takes redb or changelog"),
            (&["--rpc", "nowhere"], "--rpc takes host:port"),
            (&["--app-hash", "00"], "--app-hash takes 32 bytes in hex"),
            (
                &["--min-free-gib", "-1"],
                "--min-free-gib takes a whole number of GiB",
            ),
            (&["--min-free-gib", "1"], "--min-free-gib needs --data"),
            (&["--snapshots", "s"], "--snapshots needs --data"),
            (
                &["--snapshots", "s", "--data", "d", "--store", "changelog"],
                "--snapshots needs --store redb",
            ),
            (&["--import", "i"], "--import and --app-hash go together"),
            (&["--restore", "r"], "--import and --restore need --data"),
            (
                &[
                    "--import",
                    "i",
                    "--app-hash",
                    &hash,
                    "--restore",
                    "r",
                    "--data",
                    "d",
                ],
                "--import and --restore exclude each other",
            ),
            (
                &member,
                "--validator-key, --validator-listen, --validator-addr and --evm-rpc \
                 go together, with --data",
            ),
        ];
        for (i, (extra, why)) in cases.into_iter().enumerate() {
            let mut args = match i {
                0 => vec![],
                1 => vec!["autobahn.json"],
                _ => vec!["autobahn.json", "--genesis", "genesis.json"],
            };
            args.extend_from_slice(extra);
            match parse(&args) {
                Ok(_) => panic!("{args:?} parsed"),
                Err(e) => assert_eq!(e.lines().next(), Some(why), "{args:?}"),
            }
        }
    }

    #[test]
    fn takes_flags_that_go_together() {
        let base = ["autobahn.json", "--genesis", "genesis.json"];
        let Ok(plain) = parse(&base) else {
            panic!("the bare command line")
        };
        assert!(plain.validator.is_none() && plain.min_free_gib.is_none());
        let off = [&base[..], &["--data", "d", "--min-free-gib", "0"]].concat();
        let Ok(off) = parse(&off) else {
            panic!("--min-free-gib 0")
        };
        assert_eq!(off.min_free_gib, Some(0));
        assert_eq!(plain.retention.roads, HISTORY);
        assert!(!plain.retention.prune);
        let none = [&base[..], &["--data", "d", "--history", "none"]].concat();
        let Ok(none) = parse(&none) else {
            panic!("--history none")
        };
        assert_eq!((none.retention.roads, none.retention.prune), (0, true));
        for (role, roads) in [("rpc", HISTORY), ("archive", u64::MAX)] {
            let args = [&base[..], &["--data", "d", "--role", role]].concat();
            let keep = parse(&args).map(|f| (f.retention.roads, f.retention.prune, f.serving));
            assert_eq!(keep, Ok((roads, false, true)), "{role}");
        }
        let member_args = [
            &base[..],
            &[
                "--data",
                "d",
                "--validator-key",
                "k",
                "--validator-listen",
                "l:1",
            ],
            &["--validator-addr", "a:1", "--evm-rpc", "e"],
        ]
        .concat();
        let Ok(member) = parse(&member_args) else {
            panic!("a member's flags")
        };
        assert!(member.validator.is_some_and(|v| v.listen == "l:1"));
        assert_eq!(member.retention.roads, HISTORY);
        // A role's default history never drops roads already on disk.
        let validator = [&member_args[..], &["--role", "validator"]].concat();
        assert!(!member.serving && !parse(&validator).unwrap().serving);
        let keep = parse(&validator).map(|f| (f.retention.roads, f.retention.prune));
        assert_eq!(keep, Ok((VALIDATOR_HISTORY, false)));
        let short = [&validator[..], &["--history", "100"]].concat();
        let keep = parse(&short).map(|f| (f.retention.roads, f.retention.prune));
        assert_eq!(keep, Ok((100, true)));
    }

    #[test]
    fn counts_reads_of_kept_and_stored_roads() {
        use seth_rpc::Chain as _;

        let dir = env::temp_dir().join(format!("seth-follow-reads-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let store = RedbStore::open(&dir, Retention::ALL).unwrap();
        store.record(&shared(&[road(7)]), 0).unwrap();
        let mut chain = chain();
        chain.store = Some(Arc::new(store));
        let reads = || {
            let (kept, stored) = (&METRICS.history_reads_kept, &METRICS.history_reads_stored);
            (kept.load(Relaxed), stored.load(Relaxed))
        };
        let before = reads();
        assert_eq!(chain.block(7).map(|r| r.number), Some(7));
        let read = reads();
        assert!(read.1 > before.1, "{before:?} {read:?}");
        assert_eq!(chain.block(7).map(|r| r.number), Some(7));
        let kept = reads();
        assert!(kept.0 > read.0, "{read:?} {kept:?}");
        drop(chain);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn keeps_the_recent_roads_read_last() {
        let recent = RecentRoads::default();
        for number in 1..=RECENT_ROADS as u64 + 1 {
            recent.keep(Arc::new(road(number)));
        }
        recent.keep(Arc::new(road(5)));
        assert!(recent.find(|r| r.number == 1).is_none());
        assert_eq!(recent.find(|r| r.number == 2).map(|r| r.number), Some(2));
        assert_eq!(recent.kept.lock().unwrap().len(), RECENT_ROADS);
    }

    #[test]
    fn reads_a_stored_road_once_the_chain_is_let_go() {
        use seth_rpc::Chain as _;

        let dir = env::temp_dir().join(format!("seth-follow-later-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let store = RedbStore::open(&dir, Retention::ALL).unwrap();
        // Road 12 was recorded before a restart that resumed at road 9.
        let roads = [road(7), road(8), road(12)];
        store.record(&shared(&roads), 0).unwrap();
        let mut chain = chain();
        chain.store = Some(Arc::new(store));
        let reads = [
            chain.lookup(8),
            chain.lookup_by_hash(&roads[1].hash),
            chain.lookup(12),
        ];
        let reads = reads.map(|read| match read {
            Some(Lookup::Stored(read)) => read,
            _ => panic!("not left for later"),
        });
        let recent = chain.recent_roads.clone();
        drop(chain);
        assert!(recent.find(|_| true).is_none());
        let [by_number, by_hash, past_head] = reads.map(|read| read().map(|(road, ())| road));
        let by_number = by_number.unwrap();
        assert_eq!(*by_number, roads[1]);
        assert!(Arc::ptr_eq(&by_number, &by_hash.unwrap()));
        assert!(past_head.is_none());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn reads_a_stored_transaction_once_the_chain_is_let_go() {
        use seth_rpc::Chain as _;

        let dir = env::temp_dir().join(format!("seth-follow-later-tx-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let store = RedbStore::open(&dir, Retention::ALL).unwrap();
        let roads = [road(7), road(8)];
        store.record(&shared(&roads), 0).unwrap();
        store.index(&shared(&roads)).unwrap();
        let mut chain = chain();
        chain.store = Some(Arc::new(store));
        let hash = roads[1].receipts[0].tx_hash;
        let (held, index) = chain.transaction(&hash).unwrap();
        assert_eq!((held.number, index), (8, 0));
        let reads = (chain.lookup_transaction(&hash), chain.lookup(8));
        let Some(Lookup::Stored(unknown)) = chain.lookup_transaction(&[0xee; 32]) else {
            panic!("not left for later");
        };
        assert!(unknown().is_none());
        drop(held);
        let (Some(Lookup::Stored(transaction)), Some(Lookup::Stored(block))) = reads else {
            panic!("not left for later");
        };
        drop(chain);
        let (road, index) = transaction().unwrap();
        assert_eq!((&*road, index), (&roads[1], 0));
        assert!(Arc::ptr_eq(&road, &block().unwrap().0));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn readers_of_a_stored_road_share_one_read() {
        let dir = env::temp_dir().join(format!("seth-follow-shared-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let store = RedbStore::open(&dir, Retention::ALL).unwrap();
        store.record(&shared(&[road(8)]), 0).unwrap();
        let mut chain = chain();
        chain.store = Some(Arc::new(store));
        let stored = chain.stored().unwrap();
        let start = std::sync::Barrier::new(8);
        let read = || {
            start.wait();
            stored.road(Named::Number(8), 0).unwrap()
        };
        let roads: Vec<_> = thread::scope(|scope| {
            let readers: Vec<_> = (0..8).map(|_| scope.spawn(read)).collect();
            readers.into_iter().map(|r| r.join().unwrap()).collect()
        });
        assert!(roads.iter().all(|road| Arc::ptr_eq(road, &roads[0])));
        assert!(stored.recent.reading.lock().unwrap().is_empty());
        // Kept, yet pruned since or above the head of whoever asks.
        assert!(stored.road(Named::Number(8), 9).is_none());
        let behind = Stored { next: 8, ..stored };
        assert!(behind.road(Named::Number(8), 0).is_none());
        assert!(behind.road(Named::Hash(road(8).hash), 0).is_none());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn forgets_only_its_own_finished_read() {
        let recent = RecentRoads::default();
        let first = recent.reading(Named::Number(8));
        recent.read(Named::Number(8), &first);
        let second = recent.reading(Named::Number(8));
        assert!(!Arc::ptr_eq(&first, &second));
        recent.read(Named::Number(8), &first);
        assert!(Arc::ptr_eq(&second, &recent.reading(Named::Number(8))));
        recent.read(Named::Number(8), &second);
        assert!(recent.reading.lock().unwrap().is_empty());
    }

    #[test]
    fn sizes_bulk_pools_apart_from_execution() {
        let execution = ThreadPoolBuilder::new().num_threads(1).build().unwrap();
        let sealer = execution.install(sealer).unwrap();
        assert_eq!(sealer.current_num_threads(), seal_threads(cpus::budget()));
        let recoverer = execution.install(|| recoverer(true)).unwrap();
        assert_eq!(
            recoverer.current_num_threads(),
            recover_threads(cpus::budget(), true)
        );
    }

    #[test]
    fn shares_bulk_threads_by_budget() {
        for (budget, per, threads) in [
            (1, 4, 1),
            (4, 8, 4),
            (16, 4, 8),
            (16, 8, 8),
            (64, 4, 16),
            (64, 8, 8),
            (128, 8, 16),
        ] {
            assert_eq!(
                bulk_share(budget, per),
                threads,
                "{budget} CPUs, {per} per thread"
            );
        }
        assert_eq!(seal_threads(64), 8);
        assert_eq!(recover_threads(32, true), 8);
        assert_eq!(recover_threads(32, false), 16);
        assert_eq!(recover_threads(64, true), 16);
        assert_eq!(recover_threads(64, false), 32);
    }

    #[test]
    fn recovers_senders_apart_from_execution() {
        let key = k256::ecdsa::SigningKey::from_slice(&[7; 32]).unwrap();
        let txs = (0..64).map(|nonce| transfer(&key, nonce)).collect();
        let block = Block {
            height: 1,
            timestamp: 1,
            time_nanos: 1_000_000_000,
            prevrandao: [0; 32],
            hash: [1; 32],
            txs,
        };
        let threads = Mutex::new(std::collections::HashSet::new());
        let known = |_: &[u8; 32]| {
            let name = std::thread::current().name().map(str::to_owned);
            threads.lock().unwrap().insert(name);
            None
        };
        let network = Network::giga_testnet_0(1);
        decode_apart(&recoverer(false).unwrap(), &network, block, &known);
        let threads = threads.into_inner().unwrap();
        let apart =
            |name: &Option<String>| name.as_deref().is_some_and(|n| n.starts_with("recover-"));
        assert!(
            !threads.is_empty() && threads.iter().all(apart),
            "{threads:?}"
        );
    }

    #[tokio::test]
    async fn decodes_roads_while_fetching_ahead() {
        use seth_p2p::secret::SecretConnection;
        let mut v = Validators::new(1);
        v.start(0).await;
        let key = seth_p2p::ed25519::public(&v.seeds[0]);
        let (x, y) = tokio::io::duplex(1 << 20);
        let (x, y) = tokio::join!(SecretConnection::new(x), SecretConnection::new(y));
        let (x, y) = (x.unwrap(), y.unwrap());
        let client = Mux::new(client_config());
        let server = Mux::new(seth_p2p::giga::server_config());
        let (c, s) = (client.clone(), server.clone());
        v.tasks.push(tokio::spawn(async move {
            drop(c.run(x.reader, x.writer).await)
        }));
        v.tasks.push(tokio::spawn(async move {
            drop(s.run(y.reader, y.writer).await)
        }));
        let node = v.nodes[0].clone();
        v.tasks.push(tokio::spawn(async move {
            drop(seth_validator::node::serve(&server, key, node).await)
        }));
        let follower = Follower::new(client, v.epochs.clone(), 1).await.unwrap();
        let (roads_tx, mut roads_rx) = mpsc::channel(1);
        let saved_rows: SavedRows = Arc::new(Mutex::new(None));
        let decoder = tokio::spawn(decode_roads(
            follower,
            Network::giga_testnet_0(1),
            None,
            Arc::new(Senders::default()),
            recoverer(false).unwrap(),
            saved_rows,
            roads_tx,
        ));
        for want in 1..=4 {
            let (decoded, _, _) = tokio::time::timeout(Duration::from_secs(10), roads_rx.recv())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            assert_eq!(decoded.block().height, want);
        }
        drop(roads_rx);
        tokio::time::timeout(Duration::from_secs(5), decoder)
            .await
            .unwrap()
            .unwrap();
        for t in v.tasks.drain(..) {
            t.abort();
        }
    }

    #[test]
    fn keeps_every_road_for_history_all() {
        assert_eq!(history_roads("all"), Some(u64::MAX));
        assert_eq!(history_roads("5"), Some(5));
        assert_eq!(history_roads("0"), None);
    }

    #[test]
    fn resumes_only_a_state_that_started_with_the_alloc() {
        let alloc = Alloc::from_balances(1, vec![(Address::ZERO, U256::from(1))]);
        let other = Alloc::from_balances(1, vec![(Address::ZERO, U256::from(2))]);
        let mut state = FlatState::new();
        let write = |value: &[u8]| Write {
            key: GENESIS_ALLOC_KEY.to_vec(),
            value: Some(value.to_vec()),
        };
        assert!(check_alloc_resume(&state, &alloc, 1).is_ok());
        assert!(check_alloc_resume(&state, &alloc, 2).is_err());
        state
            .apply_store(CURSOR_STORE, 1, &[write(&alloc.digest())])
            .unwrap();
        assert!(check_alloc_resume(&state, &other, 2).is_err());
        assert!(check_alloc_resume(&state, &alloc, 1).is_err());
        let mut short = FlatState::new();
        short.apply_store(CURSOR_STORE, 1, &[write(&[])]).unwrap();
        assert!(check_alloc_resume(&short, &alloc, 1).is_err());

        let temp = tempfile::tempdir().unwrap();
        let store = RedbStore::open(temp.path(), Retention::ALL).unwrap();
        let store: Arc<dyn Store> = Arc::new(store);
        let mut saved = chain();
        saved.state = state;
        saved.store = Some(store.clone());
        saved.save().unwrap();
        let mut resumed = chain();
        assert!(resumed.resume(&*store).unwrap());
        assert!(resumed.state.is_empty());
        assert!(check_alloc_resume(&resumed.state, &alloc, resumed.next).is_ok());
        assert!(check_alloc_resume(&resumed.state, &other, resumed.next).is_err());
    }

    #[test]
    fn refuses_an_empty_start_past_the_alloc() {
        let alloc = Alloc::from_balances(3, vec![(Address::ZERO, alloy_primitives::U256::from(1))]);
        assert!(check_alloc_start(&alloc, 2).is_ok());
        assert!(check_alloc_start(&alloc, 3).is_ok());
        assert!(check_alloc_start(&alloc, 4).is_err());
    }

    #[test]
    fn a_restart_keeps_the_head_time_in_nanoseconds() {
        let temp = tempfile::tempdir().unwrap();
        let mut chain = chain();
        chain.store = Some(Arc::new(
            RedbStore::open(temp.path(), Retention::ALL).unwrap(),
        ));
        let time_nanos = unix_nanos(1_700_000_009, 999_999_999);
        let block = Block {
            height: 9,
            timestamp: 1_700_000_009,
            time_nanos,
            prevrandao: [0; 32],
            hash: [9; 32],
            txs: vec![],
        };
        let planned = chain.plan(decode(&chain.network, block));
        let (sealed, _) = chain.seal(planned, None);
        chain.extend(sealed).unwrap();
        let store = chain.store.clone().unwrap();
        store.record(&[chain.head.clone().unwrap()], 0).unwrap();
        chain.save().unwrap();
        let mut resumed = super::tests::chain();
        resumed.resume(&*store).unwrap();
        assert_eq!(seth_rpc::Chain::head(&resumed).time_nanos, time_nanos);
    }

    #[test]
    fn roads_executed_ahead_extend_as_sequential_ones() {
        let road = |chain: &Chain, height: u64| {
            let block = Block {
                height,
                timestamp: 1_700_000_000 + height,
                time_nanos: (1_700_000_000 + height) * 1_000_000_000,
                prevrandao: [0; 32],
                hash: [height as u8; 32],
                txs: vec![],
            };
            decode(&chain.network, block)
        };
        let mut sequential = chain();
        for height in 9..12 {
            let planned = sequential.plan(road(&sequential, height));
            let (sealed, ahead) = sequential.seal(planned, None);
            assert!(ahead.is_none());
            sequential.extend(sealed).unwrap();
        }
        let stages = || {
            let n = |c: &std::sync::atomic::AtomicU64| c.load(Relaxed);
            [
                &METRICS.plan_nanos,
                &METRICS.seal_nanos,
                &METRICS.apply_nanos,
            ]
            .map(n)
        };
        let before = stages();
        let mut pipelined = chain();
        let mut planned = pipelined.plan(road(&pipelined, 9));
        for height in 10..12 {
            let (sealed, ahead) = pipelined.seal(planned, Some(road(&pipelined, height)));
            pipelined.extend(sealed).unwrap();
            planned = ahead.unwrap();
        }
        let (sealed, _) = pipelined.seal(planned, None);
        pipelined.extend(sealed).unwrap();
        let after = stages();
        assert!(
            before.iter().zip(&after).all(|(b, a)| a > b),
            "{before:?} {after:?}"
        );
        assert_eq!(pipelined.tip, sequential.tip);
        assert_eq!(pipelined.next, 12);
        assert_eq!(pipelined.state.checksum(), sequential.state.checksum());
        assert_eq!(pipelined.computed, sequential.computed);
    }

    /// A single member stopped with its head executed but not checked makes
    /// AppQCs past that head once it is back.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_stopped_member_makes_app_qcs_again() {
        use seth_validator::mempool::{Limits, Tx};
        use seth_validator::node::{Config, Node};

        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().to_path_buf();
        let seed = [1; 32];
        let mut chain = chain();
        chain.epochs = Registry::open(
            Genesis {
                committee: Committee::new(vec![Member {
                    key: seth_p2p::ed25519::public(&seed),
                    joined: 0,
                    weight: 1,
                }])
                .unwrap(),
                first_road: 1,
                length: DEFAULT_EPOCH_LENGTH,
            },
            None,
        )
        .unwrap();
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
        let now = now.unwrap().as_secs() as i64;
        let epochs = Arc::new(chain.epochs.clone());
        let config = |start| Config {
            seed,
            dir: dir.clone(),
            epochs: epochs.clone(),
            start,
            genesis: seth_p2p::autobahn::Timestamp {
                seconds: Some(now),
                nanos: Some(0),
            },
            view_timeout: Duration::from_secs(2),
            lane_votes_to_owner: false,
            limits: Limits {
                txs: 100,
                gas_wanted: u64::MAX,
                gas_estimated: u64::MAX,
            },
            mempool: 1_000,
            tick: Duration::from_millis(5),
            road_interval: Duration::ZERO,
            served_bytes: usize::MAX,
            served_disk_roads: u64::MAX,
            served_disk_bytes: u64::MAX,
        };
        // Runs `node`, feeding it a transaction a millisecond and voting for
        // each road it finalises once it finalises the next.
        let run = |node: Arc<Node>, mut voted: u64| {
            let tasks = [
                tokio::spawn({
                    let node = node.clone();
                    async move { drop(node.run().await) }
                }),
                tokio::spawn({
                    let node = node.clone();
                    async move {
                        for i in 0u64..=u64::MAX {
                            let mut sender = [0; 20];
                            sender[..8].copy_from_slice(&i.to_be_bytes());
                            let tx = Tx {
                                raw: i.to_be_bytes().to_vec(),
                                sender,
                                nonce: 0,
                                gas_wanted: 21_000,
                                gas_estimated: 21_000,
                                cost: [0; 32],
                                ..Default::default()
                            };
                            let _ = node.submit(tx, 0, U256::ZERO, 0, false);
                            tokio::time::sleep(Duration::from_millis(1)).await;
                        }
                    }
                }),
            ];
            let voter = tokio::spawn(async move {
                loop {
                    while voted + 2 < node.index() {
                        voted += 1;
                        node.app_vote(voted, [5; 32]);
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            });
            (tasks, voter)
        };
        async fn until(done: impl Fn() -> bool) -> bool {
            let reached = tokio::time::timeout(Duration::from_secs(30), async {
                while !done() {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            });
            reached.await.is_ok()
        }

        let node = Node::open(config(1)).unwrap();
        let ([consensus, feed], voter) = run(node.clone(), 0);
        assert!(until(|| node.app_progress().0 > 20).await);
        feed.abort();
        consensus.abort();
        let _ = (consensus.await, feed.await);
        let head = node.index() - 1;
        assert!(until(|| node.app_progress().0 == head).await);
        voter.abort();
        let _ = voter.await;
        drop(node);

        let node = Node::open(config(head + 1)).unwrap();
        assert_eq!(node.app_progress().0, head);
        (chain.next, chain.checked) = (head + 1, head - 1);
        let app = [5; 32];
        chain.computed = BTreeMap::from([(
            head,
            Computed {
                app,
                ..computed(head)
            },
        )]);
        chain.validator = Some(node.clone());
        chain.vote_unchecked();
        let (tasks, voter) = run(node.clone(), head);
        assert!(
            until(|| node.app_progress().0 > head + 200).await,
            "AppQCs stopped at road {}",
            node.app_progress().0
        );
        for t in tasks.into_iter().chain([voter]) {
            t.abort();
            let _ = t.await;
        }
        drop((chain, node));
        let served = seth_validator::served::Served::open(
            &dir.join("served"),
            seth_validator::served::Limits {
                memory_bytes: usize::MAX,
                disk_roads: u64::MAX,
                disk_bytes: u64::MAX,
            },
        )
        .unwrap();
        let qc = served.app_qc(head).expect("no AppQC for the old head");
        let voted = qc.vote.as_ref().and_then(|v| v.app_hash.as_deref());
        assert_eq!(
            voted,
            Some(&app[..]),
            "the old head's AppQC is for another hash"
        );
    }

    /// The app hash the test validators vote for every road.
    const APP: Hash = [5; 32];

    /// The validators with `seeds`, from road 1 on.
    fn committee_of(seeds: &[[u8; 32]]) -> Registry {
        let members = seeds.iter().map(|s| Member {
            key: seth_p2p::ed25519::public(s),
            joined: 0,
            weight: 1,
        });
        let genesis = Genesis {
            committee: Committee::new(members.collect()).unwrap(),
            first_road: 1,
            length: DEFAULT_EPOCH_LENGTH,
        };
        Registry::open(genesis, None).unwrap()
    }

    fn member_config(
        seed: [u8; 32],
        dir: PathBuf,
        epochs: &Registry,
        genesis: i64,
    ) -> seth_validator::node::Config {
        seth_validator::node::Config {
            seed,
            dir,
            epochs: Arc::new(epochs.clone()),
            start: 1,
            genesis: seth_p2p::autobahn::Timestamp {
                seconds: Some(genesis),
                nanos: Some(0),
            },
            view_timeout: Duration::from_secs(2),
            lane_votes_to_owner: false,
            limits: seth_validator::mempool::Limits {
                txs: 100,
                gas_wanted: u64::MAX,
                gas_estimated: u64::MAX,
            },
            mempool: 1_000,
            tick: Duration::from_millis(5),
            road_interval: Duration::ZERO,
            served_bytes: usize::MAX,
            served_disk_roads: u64::MAX,
            served_disk_bytes: u64::MAX,
        }
    }

    /// Copies `from` into `to`, as a kill leaves it on disk. The served-road
    /// writer still prunes and renames files during the copy, so a file that
    /// vanishes is skipped, and the copy is topped up until a pass finds no
    /// new file, which fills in a road renamed into place behind the listing.
    fn copy_dir(from: &Path, to: &Path) {
        while copy_new(from, to) {}
    }

    /// Copies the files in `from` that `to` lacks, returning whether it copied
    /// any.
    fn copy_new(from: &Path, to: &Path) -> bool {
        fs::create_dir_all(to).unwrap();
        let mut copied = false;
        for entry in fs::read_dir(from).unwrap() {
            let entry = entry.unwrap();
            let to = to.join(entry.file_name());
            let copy = match entry.file_type() {
                Ok(kind) if kind.is_dir() => {
                    copied |= copy_new(&entry.path(), &to);
                    continue;
                }
                Ok(_) if to.exists() => continue,
                Ok(_) => fs::copy(entry.path(), &to).map(drop),
                Err(e) => Err(e),
            };
            match copy {
                Ok(()) => copied = true,
                Err(e) => {
                    assert_eq!(e.kind(), std::io::ErrorKind::NotFound, "{e}");
                    let _ = fs::remove_file(&to);
                }
            }
        }
        copied
    }

    /// Connects validator `a` to `b`, returning the tasks serving the link.
    async fn link(
        a: Arc<seth_validator::node::Node>,
        b: Arc<seth_validator::node::Node>,
        ka: [u8; 32],
        kb: [u8; 32],
    ) -> Vec<JoinHandle<()>> {
        use seth_p2p::secret::SecretConnection;
        let (x, y) = tokio::io::duplex(1 << 20);
        let (x, y) = tokio::join!(SecretConnection::new(x), SecretConnection::new(y));
        let (x, y) = (x.unwrap(), y.unwrap());
        let client = Mux::new(client_config());
        let server = Mux::new(seth_p2p::giga::server_config());
        let (c, s) = (client.clone(), server.clone());
        vec![
            tokio::spawn(async move { drop(c.run(x.reader, x.writer).await) }),
            tokio::spawn(async move { drop(s.run(y.reader, y.writer).await) }),
            tokio::spawn(async move { drop(seth_validator::node::serve(&server, ka, b).await) }),
            tokio::spawn(async move { drop(a.run_peer(client, kb).await) }),
        ]
    }

    /// Validators each executing what they finalise on a chain saved in
    /// their directory, as a validating follower does.
    struct Validators {
        seeds: Vec<[u8; 32]>,
        epochs: Registry,
        genesis: i64,
        temp: tempfile::TempDir,
        nodes: Vec<Arc<seth_validator::node::Node>>,
        chains: Vec<Arc<Rpc<Chain>>>,
        tasks: Vec<JoinHandle<()>>,
    }

    impl Validators {
        fn new(n: u8) -> Self {
            let seeds: Vec<[u8; 32]> = (1..=n).map(|i| [i; 32]).collect();
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
            Self {
                epochs: committee_of(&seeds),
                seeds,
                genesis: now.unwrap().as_secs() as i64,
                temp: tempfile::tempdir().unwrap(),
                nodes: Vec::new(),
                chains: Vec::new(),
                tasks: Vec::new(),
            }
        }

        fn dir(&self, i: usize) -> PathBuf {
            self.temp.path().join(i.to_string())
        }

        /// Opens each validator from its `run`th directory and its chain
        /// from what it saved, votes again for the roads that needs, and
        /// runs them under load.
        async fn start(&mut self, run: usize) {
            for (i, seed) in self.seeds.iter().enumerate() {
                let dir = self.dir(i).join(format!("validator-{run}"));
                let config = member_config(*seed, dir, &self.epochs, self.genesis);
                let node = seth_validator::node::Node::open(config).unwrap();
                let store = RedbStore::open(&self.dir(i), Retention::ALL).unwrap();
                let mut chain = chain();
                chain.epochs = self.epochs.clone();
                (chain.next, chain.checked, chain.computed) = (1, 0, BTreeMap::new());
                chain.resume(&store).unwrap();
                chain.saved_checked = chain.checked;
                chain.store = Some(Arc::new(store));
                chain.validator = Some(node.clone());
                chain.vote_unchecked();
                self.nodes.push(node);
                self.chains.push(Rpc::new(chain));
            }
            let keys: Vec<_> = self.seeds.iter().map(seth_p2p::ed25519::public).collect();
            for (a, ka) in self.nodes.iter().zip(&keys) {
                for (b, kb) in self.nodes.iter().zip(&keys).filter(|(_, k)| *k != ka) {
                    self.tasks
                        .extend(link(a.clone(), b.clone(), *ka, *kb).await);
                }
            }
            for (node, chain) in self.nodes.iter().zip(&self.chains) {
                let n = node.clone();
                self.tasks
                    .push(tokio::spawn(async move { drop(n.run().await) }));
                self.tasks.push(execute(node.clone(), chain.clone()));
            }
            self.tasks.push(feed(self.nodes[0].clone()));
        }

        /// Kills every validator, leaving on disk what its log thread wrote,
        /// with its chain as last saved, and copies its directory for run
        /// `run + 1`.
        async fn kill(&mut self, run: usize) {
            for t in self.tasks.drain(..) {
                t.abort();
                let _ = t.await;
            }
            for i in 0..self.seeds.len() {
                let dir = self.dir(i);
                copy_dir(
                    &dir.join(format!("validator-{run}")),
                    &dir.join(format!("validator-{}", run + 1)),
                );
            }
            // A stopped follower never drops its member, so neither does this.
            self.nodes.drain(..).for_each(std::mem::forget);
            self.chains.clear();
        }

        /// The road the first validator is deciding.
        fn index(&self) -> u64 {
            self.nodes[0].index()
        }

        /// Whether every validator has an AppQC for every road before `road`
        /// and its chain has checked them.
        fn checked(&self, road: u64) -> bool {
            let formed = self.nodes.iter().all(|n| n.app_progress().0 >= road);
            formed && self.chains.iter().all(|c| c.chain().checked + 1 >= road)
        }
    }

    /// Executes each road `node` finalises on `chain`, voting for it, and
    /// checks the roads `node` has AppQCs for, as a validating follower does.
    fn execute(node: Arc<seth_validator::node::Node>, rpc: Arc<Rpc<Chain>>) -> JoinHandle<()> {
        tokio::spawn(async move {
            loop {
                let index = node.index();
                {
                    let mut chain = rpc.chain_mut();
                    while chain.next < index {
                        let road = chain.next;
                        let c = Computed {
                            app: APP,
                            ..computed(road)
                        };
                        chain.computed.insert(road, c);
                        chain.next += 1;
                        node.app_vote(road, APP);
                    }
                    let formed = node.app_progress().0.min(chain.next) - 1;
                    chain.checked = chain.checked.max(formed);
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
    }

    /// Submits a transaction a millisecond to `node`.
    fn feed(node: Arc<seth_validator::node::Node>) -> JoinHandle<()> {
        tokio::spawn(async move {
            for i in 0u64..=u64::MAX {
                let mut sender = [0; 20];
                sender[..8].copy_from_slice(&i.to_be_bytes());
                let tx = seth_validator::mempool::Tx {
                    raw: i.to_be_bytes().to_vec(),
                    sender,
                    nonce: 0,
                    gas_wanted: 21_000,
                    gas_estimated: 21_000,
                    cost: [0; 32],
                    ..Default::default()
                };
                let _ = node.submit(tx, 0, U256::ZERO, 0, false);
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
    }

    async fn until(done: impl Fn() -> bool) -> bool {
        let reached = tokio::time::timeout(Duration::from_secs(30), async {
            while !done() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });
        reached.await.is_ok()
    }

    /// How a test stops its validators once their load ends.
    enum Stop {
        /// The follower's stop: saving the head, then syncing.
        Clean,
        /// A kill after a save, before another road comes.
        Kill,
    }

    /// Runs `n` validators until their load ends and every road has its
    /// AppQC, stops them all with `stop`, restarts them and checks that
    /// AppQCs form well past the room roads have without one.
    async fn resume_after(n: u8, stop: Stop) {
        let mut v = Validators::new(n);
        v.start(0).await;
        assert!(until(|| v.index() > 20).await);
        v.tasks.pop().unwrap().abort();
        let head = v.index() - 1;
        assert!(
            until(|| v.checked(head + 1)).await,
            "no AppQC for road {head}"
        );
        for rpc in &v.chains {
            match stop {
                Stop::Clean => save_for_stop(rpc, true, Instant::now() + STOP_SAVE_WITHIN)
                    .await
                    .unwrap(),
                Stop::Kill => rpc.chain_mut().save().unwrap(),
            }
        }
        v.kill(0).await;
        v.start(1).await;
        // Twice the roads a validator finalises before more AppQCs form.
        let past = head + 200;
        assert!(
            until(|| v.nodes[0].app_progress().0 > past).await,
            "AppQCs stopped at road {}",
            v.nodes[0].app_progress().0
        );
        v.kill(1).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_validator_stopped_as_its_load_ends_makes_app_qcs_again() {
        resume_after(1, Stop::Clean).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_validator_killed_before_the_road_after_its_app_qcs_makes_them_again() {
        resume_after(1, Stop::Kill).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_committee_restarted_together_makes_app_qcs_again() {
        resume_after(4, Stop::Clean).await;
    }

    /// A validator whose chain checked roads by AppQCs from its peers saves
    /// as checked no road past the AppQCs it has on disk, nor before the
    /// hashes it keeps.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_validator_saves_as_checked_only_roads_with_app_qcs_on_disk() {
        let temp = tempfile::tempdir().unwrap();
        let mut chain = chain();
        chain.epochs = committee_of(&[[1; 32]]);
        let config = member_config([1; 32], temp.path().join("validator"), &chain.epochs, 0);
        let store = RedbStore::open(temp.path(), Retention::ALL).unwrap();
        chain.store = Some(Arc::new(store));
        chain.validator = Some(seth_validator::node::Node::open(config).unwrap());
        chain.checked = 8;
        chain.save().unwrap();
        assert_eq!(chain.saved_checked, 5);
        let store = chain.store.take().unwrap();
        let mut resumed = super::tests::chain();
        resumed.resume(&*store).unwrap();
        assert_eq!(resumed.checked, 5);
        assert_eq!(
            resumed.computed.keys().copied().collect::<Vec<_>>(),
            [6, 7, 8]
        );
    }

    #[test]
    fn simulates_with_the_most_gas_a_lane_block_takes() {
        let mut chain = chain();
        chain.network.gas_limit = 100_000_000;
        for (max_gas, max_gas_wanted, expected) in [
            (100_000_000, 50_000_000, 50_000_000),
            (40_000_000, 50_000_000, 40_000_000),
            (u64::MAX, u64::MAX, 100_000_000),
        ] {
            let params = ConsensusParams {
                max_gas,
                max_gas_wanted,
                ..Default::default()
            };
            let committee = chain.epochs.epoch(1).unwrap().committee;
            chain.network.epochs = Some(Arc::new(epoch_params(1, params, &committee)));
            assert_eq!(seth_rpc::Chain::max_tx_gas(&chain), expected);
        }
    }

    /// A chain at road 9 that executed roads 6 to 8 and checked up to road 6.
    fn chain() -> Chain {
        let recoverer = recoverer(false).unwrap();
        Chain {
            engine: Box::new(Sequential),
            network: Network {
                missing_account_balance: None,
                ..Network::giga_testnet_0(1)
            },
            epochs: Registry::open(
                Genesis {
                    committee: Committee::new(vec![Member {
                        key: [1; 32],
                        joined: 0,
                        weight: 1,
                    }])
                    .unwrap(),
                    first_road: 1,
                    length: DEFAULT_EPOCH_LENGTH,
                },
                None,
            )
            .unwrap(),
            state: FlatState::new(),
            tip: Tip {
                app_hash: [5; 32],
                legacy_hash: [6; 32],
                block_hash: [7; 32],
            },
            head: None,
            next: 9,
            started: 9,
            computed: (6..9).map(|road| (road, computed(road))).collect(),
            checked: 6,
            signed: BTreeMap::new(),
            store: None,
            recorder: None,
            recent_roads: Arc::default(),
            validator: None,
            routes: Arc::default(),
            published: Published::new(),
            senders: Arc::default(),
            snapshots: None,
            state_sync: None,
            sealer: sealer().unwrap(),
            recovering: Recovering::new(recoverer.clone()),
            recoverer,
            saved_rows: SavedRows::default(),
            saved: 0,
            saved_checked: 0,
            saving: None,
            queued: None,
            save_before_halt: false,
            history: HISTORY,
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn rejects_oversized_log_filter_criteria() {
        use jsonrpsee::core::client::{ClientT, Error as ClientError};
        use jsonrpsee::http_client::HttpClientBuilder;
        use jsonrpsee::rpc_params;
        use serde_json::{json, Value};

        let (addr, _server) = seth_rpc::serve(Rpc::new(chain()), ([127, 0, 0, 1], 0).into())
            .await
            .unwrap();
        let client = HttpClientBuilder::default()
            .build(format!("http://{addr}"))
            .unwrap();
        let criteria = |size: usize| {
            let mut value = json!({"fromBlock": "earliest", "extra": ""});
            let overhead = serde_json::to_vec(&value).unwrap().len();
            value["extra"] = json!("x".repeat(size - overhead));
            value
        };
        client
            .request::<String, _>("eth_newFilter", rpc_params![criteria(1_048_576)])
            .await
            .unwrap();
        let result = client
            .request::<Value, _>("eth_newFilter", rpc_params![criteria(1_048_577)])
            .await;
        let Err(ClientError::Call(error)) = result else {
            panic!("expected a JSON-RPC error, got {result:?}");
        };
        assert_eq!(error.code(), -32000);
        assert_eq!(
            error.message(),
            "filter is too large: maximum is 1048576 bytes"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn serves_executed_roads_over_rpc() {
        use jsonrpsee::core::client::ClientT;
        use jsonrpsee::http_client::HttpClientBuilder;
        use jsonrpsee::rpc_params;
        use serde_json::json;

        let dir = env::temp_dir().join(format!("seth-follow-rpc-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let store = RedbStore::open(&dir, Retention::ALL).unwrap();
        // Road 12 was recorded before a restart that resumed at road 9.
        let (eight, twelve) = (road(8), road(12));
        let roads = [road(7), eight.clone(), twelve.clone()];
        store.record(&shared(&roads), 0).unwrap();
        let store: Arc<dyn Store> = Arc::new(store);
        let mut chain = chain();
        (chain.store, chain.network.gas_limit) = (Some(store.clone()), 30_000_000_000);
        let (addr, _server) = seth_rpc::serve(Rpc::new(chain), ([127, 0, 0, 1], 0).into())
            .await
            .unwrap();
        let client = HttpClientBuilder::default()
            .build(format!("http://{addr}"))
            .unwrap();
        let hex = |bytes: &[u8]| json!(format!("0x{}", hex::encode(bytes)));
        let get = |method: &'static str, params| client.request::<Value, _>(method, params);

        assert_eq!(
            get("eth_blockNumber", rpc_params![]).await.unwrap(),
            json!("0x8")
        );
        let block = get("eth_getBlockByNumber", rpc_params!["0x8", false]);
        assert_eq!(block.await.unwrap()["hash"], hex(&eight.hash));
        let block = get("eth_getBlockByHash", rpc_params![hex(&eight.hash), false]);
        assert_eq!(block.await.unwrap()["number"], json!("0x8"));
        let receipt = || {
            get(
                "eth_getTransactionReceipt",
                rpc_params![hex(&eight.receipts[1].tx_hash)],
            )
        };
        // A transaction whose road is not indexed yet is not found yet.
        assert_eq!(receipt().await.unwrap(), Value::Null);
        store.index(&shared(&roads)).unwrap();
        let receipt = receipt().await.unwrap();
        assert_eq!(
            (&receipt["blockNumber"], &receipt["transactionIndex"]),
            (&json!("0x8"), &json!("0x1"))
        );
        for (method, past_head) in [
            ("eth_getBlockByHash", hex(&twelve.hash)),
            (
                "eth_getTransactionReceipt",
                hex(&twelve.receipts[0].tx_hash),
            ),
        ] {
            let params = if method == "eth_getBlockByHash" {
                rpc_params![past_head, false]
            } else {
                rpc_params![past_head]
            };
            assert_eq!(get(method, params).await.unwrap(), Value::Null, "{method}");
        }

        // Accounts with no state hold nothing, as the chain executes them.
        let fresh = hex(&[0xf1; 20]);
        let balance = get("eth_getBalance", rpc_params![fresh.clone(), "latest"]);
        assert_eq!(balance.await.unwrap(), json!("0x0"));
        let transfer = json!({"from": fresh, "to": hex(&[2; 20])});
        let gas = get("eth_estimateGas", rpc_params![transfer]);
        assert_eq!(gas.await.unwrap(), json!("0x5208"));
        assert!(get("eth_sendRawTransaction", rpc_params!["0x02"])
            .await
            .is_err());
        // Roads 5 and 6 predate the history, so the fees start at road 7.
        let fees = get("eth_feeHistory", rpc_params!["0x4", "latest", [50]]);
        let fees = fees.await.unwrap();
        assert_eq!(fees["oldestBlock"], json!("0x7"));
        assert_eq!(fees["baseFeePerGas"].as_array().unwrap().len(), 3);
        assert_eq!(fees["reward"].as_array().unwrap().len(), 2);
        // Their logs are refused rather than read as none.
        let logs = |from: &str| get("eth_getLogs", rpc_params![json!({"fromBlock": from})]);
        let refused = logs("0x6").await.unwrap_err().to_string();
        assert!(refused.contains("starts at block 7"), "{refused}");
        // So are their blocks, while block 0 and earliest name road 7.
        let block = |tag: &str| get("eth_getBlockByNumber", rpc_params![tag, false]);
        let refused = block("0x6").await.unwrap_err().to_string();
        assert!(refused.contains("starts at block 7"), "{refused}");
        for tag in ["0x0", "earliest"] {
            assert_eq!(block(tag).await.unwrap()["number"], json!("0x7"), "{tag}");
        }
        let held = logs("0x7").await.unwrap();
        assert_eq!(held.as_array().map(Vec::len), Some(2));
        // A filter below them fails once, then reads from road 7 on.
        let filter = get(
            "eth_newFilter",
            rpc_params![json!({"fromBlock": "earliest"})],
        );
        let filter = filter.await.unwrap();
        let changes = || get("eth_getFilterChanges", rpc_params![filter.clone()]);
        assert!(changes().await.is_err());
        assert_eq!(changes().await.unwrap(), held);
        fs::remove_dir_all(&dir).unwrap();
    }

    use seth_executor::Row;

    /// Rows that record the keys read from them and hold none.
    #[derive(Default)]
    struct ReadKeys(Mutex<Vec<Vec<u8>>>);

    impl Rows for ReadKeys {
        fn get(&self, key: &[u8]) -> std::result::Result<Option<Row>, StateReadError> {
            self.0.lock().unwrap().push(key.to_vec());
            Ok(None)
        }

        fn prefixed(&self, _: &[u8]) -> std::result::Result<Vec<(Vec<u8>, Row)>, StateReadError> {
            Ok(Vec::new())
        }
    }

    #[test]
    fn reads_ahead_the_rows_of_senders_and_recipients() {
        let key = k256::ecdsa::SigningKey::from_slice(&[7; 32]).unwrap();
        let block = Block {
            height: 1,
            timestamp: 1_700_000_000,
            time_nanos: 1_700_000_000_000_000_000,
            prevrandao: [0; 32],
            hash: [9; 32],
            txs: vec![transfer(&key, 0)],
        };
        let road = decode(&Network::giga_testnet_0(1), block);
        let rows = ReadKeys::default();
        read_ahead(&recoverer(false).unwrap(), &rows, &road);

        let mut read = rows.0.into_inner().unwrap();
        read.sort();
        let sender = road.txs()[0].sender;
        let mut want = [sender, [0; 20]]
            .iter()
            .flat_map(|a| {
                [
                    flat::account_row_key(a).to_vec(),
                    flat::code_row_key(a).to_vec(),
                ]
            })
            .collect::<Vec<_>>();
        want.sort();
        assert_eq!(read, want);
    }

    /// A transfer of nothing to address zero that `key` signs.
    fn transfer(key: &k256::ecdsa::SigningKey, nonce: u64) -> Vec<u8> {
        transfer_with_gas(key, nonce, 21_000)
    }

    /// [`transfer`] with a gas limit of `gas_limit`.
    fn transfer_with_gas(key: &k256::ecdsa::SigningKey, nonce: u64, gas_limit: u64) -> Vec<u8> {
        let tx = alloy_consensus::TxEip1559 {
            chain_id: Network::giga_testnet_0(1).evm.chain_id,
            nonce,
            gas_limit,
            max_fee_per_gas: u128::from(seth_rpc::GAS_PRICE),
            max_priority_fee_per_gas: u128::from(seth_rpc::GAS_PRICE),
            to: alloy_primitives::TxKind::Call(Address::ZERO),
            ..Default::default()
        };
        sign_eip1559(key, tx)
    }

    fn sign_eip1559(key: &k256::ecdsa::SigningKey, tx: alloy_consensus::TxEip1559) -> Vec<u8> {
        use alloy_consensus::{SignableTransaction, TxEnvelope};
        use alloy_eips::eip2718::Encodable2718;

        let hash = tx.signature_hash();
        let (sig, recid) = key.sign_prehash_recoverable(hash.as_slice()).unwrap();
        let signature =
            alloy_primitives::Signature::from_signature_and_parity(sig, recid.is_y_odd());
        let mut raw = Vec::new();
        TxEnvelope::Eip1559(tx.into_signed(signature)).encode_2718(&mut raw);
        raw
    }

    /// [`transfer`] as a legacy transaction without EIP-155 replay protection.
    fn unprotected_transfer(key: &k256::ecdsa::SigningKey, nonce: u64) -> Vec<u8> {
        use alloy_consensus::{SignableTransaction, TxEnvelope, TxLegacy};
        use alloy_eips::eip2718::Encodable2718;

        let tx = TxLegacy {
            nonce,
            gas_limit: 21_000,
            gas_price: u128::from(seth_rpc::GAS_PRICE),
            to: alloy_primitives::TxKind::Call(Address::ZERO),
            ..Default::default()
        };
        let hash = tx.signature_hash();
        let (sig, recid) = key.sign_prehash_recoverable(hash.as_slice()).unwrap();
        let signature =
            alloy_primitives::Signature::from_signature_and_parity(sig, recid.is_y_odd());
        let mut raw = Vec::new();
        TxEnvelope::Legacy(tx.into_signed(signature)).encode_2718(&mut raw);
        raw
    }

    #[test]
    fn admission_reads_balances_as_the_chain_does() {
        use seth_engine::PreState as _;
        use seth_rpc::Chain as _;
        use seth_state_layout::code_key;

        let mut chain = chain();
        chain.network.alloc = Some(Arc::new(Alloc::from_balances(
            9,
            vec![([3; 20].into(), U256::from(5))],
        )));
        let write = |key: &[u8], value: &[u8]| Write {
            key: key.to_vec(),
            value: Some(value.to_vec()),
        };
        let check = |chain: &Chain| {
            let gate = chain.admission().unwrap();
            for address in [[1; 20], [2; 20], [3; 20], [4; 20]] {
                let address = Address::from(address);
                let want = chain
                    .state
                    .account(address)
                    .unwrap()
                    .or_else(|| absent(chain.network.alloc.as_deref(), chain.next, address));
                let want = want.map_or(U256::ZERO, |info| info.balance);
                assert_eq!(gate.balance(address).unwrap(), want, "{address}");
            }
        };
        let rows = [
            write(&balance_key(&[1; 20]), &[9; 32]),
            write(&code_key(&[2; 20]), &[0x60, 0]),
            write(&balance_key(&[4; 20]), &[9; 32]),
            write(&code_key(&[4; 20]), &[0x60, 0]),
        ];
        chain.state.apply(8, &rows).unwrap();
        check(&chain);
        chain.state.freeze();
        check(&chain);
        // An account row deleted over saved code.
        let zero = [write(&balance_key(&[4; 20]), &[0; 32])];
        chain.state.apply(9, &zero).unwrap();
        check(&chain);
    }

    #[test]
    fn a_fresh_sender_pays_only_from_the_alloc() {
        let mut chain = chain();
        let cost = U256::from(1).to_be_bytes();
        assert!(!chain.pays(&[7; 20], &cost).unwrap());
        chain.network.alloc = Some(Arc::new(Alloc::from_balances(
            chain.next,
            vec![([7; 20].into(), U256::from(1))],
        )));
        assert!(chain.pays(&[7; 20], &cost).unwrap());
        chain.next += 1;
        assert!(!chain.pays(&[7; 20], &cost).unwrap());
    }

    #[test]
    fn reports_syncing_up_to_the_last_road_an_app_qc_checks() {
        use seth_rpc::{Chain as _, Syncing};
        let mut chain = chain();
        // Nothing has executed, so the follower is not ready.
        let behind = |highest| {
            Some(Syncing {
                starting: 8,
                current: 8,
                highest,
            })
        };
        assert_eq!(chain.syncing(), behind(8));
        chain.signed.insert(20, [0; 32]);
        assert_eq!(chain.syncing(), behind(20));
    }

    #[test]
    fn a_follower_counts_the_validators_it_is_connected_with() {
        use seth_rpc::Chain as _;
        let chain = chain();
        assert_eq!(chain.peer_count(), 0);
        METRICS.peers.store(3, Relaxed);
        assert_eq!(chain.peer_count(), 3);
        METRICS.peers.store(0, Relaxed);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn admits_transactions_while_a_road_holds_the_chain() {
        use alloy_primitives::U256;
        use jsonrpsee::core::client::ClientT;
        use jsonrpsee::http_client::HttpClientBuilder;
        use jsonrpsee::rpc_params;
        use serde_json::json;
        use seth_validator::mempool::Limits;
        use seth_validator::node::{Config, Node};
        use std::sync::mpsc;

        let key = k256::ecdsa::SigningKey::from_slice(&[7; 32]).unwrap();
        let raw = |nonce| alloy_primitives::hex::encode_prefixed(transfer(&key, nonce));
        let mut chain = chain();
        chain.network.gas_limit = 21_000;
        let sender = seth_executor::admit(&transfer(&key, 0), &chain.network.evm, U256::ZERO)
            .unwrap()
            .sender;
        let write = |key: &[u8], value: &[u8]| Write {
            key: key.to_vec(),
            value: Some(value.to_vec()),
        };
        // `poor` pays for one transfer, not two.
        let poor = k256::ecdsa::SigningKey::from_slice(&[8; 32]).unwrap();
        let cost = U256::from(21_000 * u128::from(seth_rpc::GAS_PRICE));
        let little = cost * U256::from(3) / U256::from(2);
        let poor_sender = seth_executor::admit(&transfer(&poor, 0), &chain.network.evm, U256::ZERO)
            .unwrap()
            .sender;
        let account = [
            write(&nonce_key(&sender), &3u64.to_be_bytes()),
            write(&balance_key(&sender), &[9; 32]),
            write(&balance_key(&poor_sender), &little.to_be_bytes::<32>()),
        ];
        chain.state.apply(8, &account).unwrap();
        let dir = env::temp_dir().join(format!("seth-follow-admits-{}", std::process::id()));
        chain.validator = Some(
            Node::open(Config {
                seed: [1; 32],
                dir: dir.clone(),
                epochs: Arc::new(chain.epochs.clone()),
                start: chain.next,
                genesis: seth_p2p::autobahn::Timestamp {
                    seconds: Some(0),
                    nanos: Some(0),
                },
                view_timeout: Duration::from_secs(2),
                lane_votes_to_owner: false,
                limits: Limits {
                    txs: 100,
                    gas_wanted: u64::MAX,
                    gas_estimated: u64::MAX,
                },
                mempool: 100,
                tick: Duration::from_millis(20),
                road_interval: Duration::ZERO,
                served_bytes: 1,
                served_disk_roads: 1,
                served_disk_bytes: 1,
            })
            .unwrap(),
        );
        let (next, node) = (chain.next, chain.validator.clone().unwrap());
        let rpc = Rpc::new(chain);
        let (addr, _server) = seth_rpc::serve(rpc.clone(), ([127, 0, 0, 1], 0).into())
            .await
            .unwrap();
        let client = HttpClientBuilder::default()
            .build(format!("http://{addr}"))
            .unwrap();
        let call = |method: &'static str, params| {
            let answer = client.request::<Value, _>(method, params);
            async move {
                tokio::time::timeout(Duration::from_secs(5), answer)
                    .await
                    .expect("answered while the chain is held")
            }
        };

        let (held, release) = (mpsc::channel(), mpsc::channel::<()>());
        let holder = {
            let rpc = rpc.clone();
            std::thread::spawn(move || {
                let _chain = rpc.chain_mut();
                held.0.send(()).unwrap();
                release.1.recv().unwrap();
            })
        };
        held.1.recv().unwrap();
        let from = alloy_primitives::hex::encode_prefixed(sender);
        let count = |tag| call("eth_getTransactionCount", rpc_params![from.clone(), tag]);
        assert_eq!(count("latest").await.unwrap(), json!("0x3"));
        let balance = call("eth_getBalance", rpc_params![from.clone(), "latest"]);
        let nines = U256::from_be_bytes([9; 32]);
        assert_eq!(balance.await.unwrap(), json!(format!("{nines:#x}")));
        // Other tests refuse transactions too, so this one sees its own as a floor.
        let refused = METRICS.refused.load(Relaxed);
        let refuse_nanos = METRICS.refuse_nanos.load(Relaxed);
        let sent = call("eth_sendRawTransaction", rpc_params![raw(3)]).await;
        assert!(sent.is_ok(), "{sent:?}");
        let again = call("eth_sendRawTransaction", rpc_params![raw(3)]).await;
        let again = again.unwrap_err().to_string();
        assert!(again.contains("already known"), "{again}");
        let poor = |nonce| alloy_primitives::hex::encode_prefixed(transfer(&poor, nonce));
        let paid = call("eth_sendRawTransaction", rpc_params![poor(0)]).await;
        assert!(paid.is_ok(), "{paid:?}");
        let unpaid = call("eth_sendRawTransaction", rpc_params![poor(1)]).await;
        let unpaid = unpaid.unwrap_err().to_string();
        let want = format!("have {little} want {}", cost * U256::from(2));
        assert!(unpaid.contains(&want), "{unpaid}");
        let bare = alloy_primitives::hex::encode_prefixed(unprotected_transfer(&key, 4));
        let bare = call("eth_sendRawTransaction", rpc_params![bare]).await;
        let bare = bare.unwrap_err().to_string();
        assert!(bare.contains("unprotected Ethereum transaction"), "{bare}");
        let short = alloy_primitives::hex::encode_prefixed(transfer_with_gas(&key, 4, 20_999));
        let short = call("eth_sendRawTransaction", rpc_params![short]).await;
        let short = short.unwrap_err().to_string();
        assert!(
            short.contains("intrinsic gas too low: have 20999, want 21000"),
            "{short}"
        );
        assert_eq!(count("pending").await.unwrap(), json!("0x4"));
        assert!(METRICS.refused.load(Relaxed) >= refused + 4);
        assert!(METRICS.refuse_nanos.load(Relaxed) > refuse_nanos);
        release.0.send(()).unwrap();
        holder.join().unwrap();
        let hash = alloy_primitives::keccak256(transfer(&key, 3)).0;
        assert_eq!(rpc.chain().senders.take(&hash), Some(sender));
        // A transaction the RPC did not decode has its sender recovered here.
        let submitted = seth_rpc::Chain::submit(&*rpc.chain(), transfer(&key, 4));
        assert!(submitted.is_ok(), "{submitted:?}");
        assert_eq!(count("pending").await.unwrap(), json!("0x5"));

        // Once the pool has seen a road execute, a view from before it
        // admits nothing.
        node.executed(next, |_| 0);
        let tx = |nonce| seth_validator::mempool::Tx {
            raw: transfer(&key, nonce),
            sender: [2; 20],
            nonce,
            gas_wanted: 21_000,
            gas_estimated: 21_000,
            cost: [0; 32],
            ..Default::default()
        };
        assert_eq!(
            node.submit(tx(0), 0, U256::ZERO, next, false),
            Err(Refused::Stale)
        );
        assert_eq!(node.pending_nonce(&[2; 20], 0, next), None);
        let (waiting, admitted) = node.mempool_counts();
        assert_eq!(node.submit(tx(0), 0, U256::ZERO, next + 1, false), Ok(()));
        assert_eq!(node.mempool_counts(), (waiting + 1, admitted + 1));
        let rows = metrics::validator_rows(&node);
        let row = format!("seth_validator_admitted_total {}\n", admitted + 1);
        assert!(rows.contains(&row), "{rows}");
        let (epoch, road, view) = node.view();
        let (app_road, room) = node.app_progress();
        for row in [
            format!("seth_validator_epoch {epoch}\n"),
            format!("seth_validator_view_road {road}\n"),
            format!("seth_validator_view {view}\n"),
            format!("seth_validator_app_road {app_road}\n"),
            format!("seth_validator_room {}\n", u8::from(room)),
        ] {
            assert!(rows.contains(&row), "{row} in {rows}");
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn serves_the_head_road_without_a_store() {
        use seth_rpc::Chain as _;

        let mut chain = chain();
        let head = road(8);
        chain.head = Some(Arc::new(head.clone()));
        assert_eq!(chain.head().timestamp, head.timestamp);
        assert_eq!(chain.block(8).as_deref(), Some(&head));
        assert_eq!(chain.block_by_hash(&head.hash).as_deref(), Some(&head));
        assert!(chain.block(7).is_none());
    }

    fn computed(road: u64) -> Computed {
        let h = [road as u8; 32];
        Computed {
            app: h,
            state: h,
            bud: h,
            receipts: h,
        }
    }

    #[test]
    fn a_hung_stop_sync_does_not_hold_the_exit_past_its_deadline() {
        let (release, hung) = std::sync::mpsc::channel::<()>();
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let deadline = Instant::now() + Duration::from_millis(50);
        let synced = runtime.block_on(done_by(deadline, move || hung.recv()));
        assert!(synced.is_none());
        let start = Instant::now();
        drop(runtime);
        assert!(start.elapsed() < Duration::from_secs(5));
        drop(release);
    }

    #[test]
    fn a_stop_reports_why_it_began_and_how_it_went() {
        let (ok, err) = (Ok(()), |e: &str| Err(e.to_string()));
        for (stopped, done, want) in [
            (ok.clone(), ok.clone(), ok.clone()),
            (
                err("validator stopped"),
                ok.clone(),
                err("validator stopped"),
            ),
            (ok.clone(), err("saving"), err("saving")),
            (
                err("validator stopped"),
                err("saving"),
                err("validator stopped; then saving"),
            ),
        ] {
            assert_eq!(stop_outcome(stopped, done), want);
        }
    }

    #[test]
    fn app_qcs_are_checked_in_road_order_whatever_order_they_arrive_in() {
        let mut c = chain();
        c.receive(10, [10; 32]).unwrap();
        c.receive(10, [10; 32]).unwrap();
        c.receive(8, [8; 32]).unwrap();
        c.receive(7, [7; 32]).unwrap();
        c.receive(5, [0; 32]).unwrap();
        assert_eq!((c.checked, c.signed.len()), (8, 1));
        c.settle().unwrap();
        assert_eq!(c.checked, 8);
        c.computed.extend([(9, computed(9)), (10, computed(10))]);
        c.next = 11;
        c.settle().unwrap();
        assert_eq!((c.checked, c.signed.len()), (10, 0));
    }

    #[test]
    fn awaits_an_app_qc_only_when_none_queued_will_check() {
        let mut c = chain();
        assert!(!c.awaits_app_qc());
        c.next = c.checked + 1 + KEEP / 2;
        assert!(c.awaits_app_qc());
        c.receive(c.next + 10, [0; 32]).unwrap();
        assert!(!c.awaits_app_qc());
    }

    #[test]
    fn halts_on_app_qcs_it_cannot_agree_with() {
        let fatal = |r: std::result::Result<(), Halt>| matches!(r, Err(Halt::Fatal(_)));
        assert!(fatal(chain().receive(7, [0; 32])));
        let mut c = chain();
        c.receive(8, [8; 32]).unwrap();
        assert!(
            fatal(c.receive(7, [0; 32])),
            "conflicts with a checked road"
        );
        let mut c = chain();
        c.receive(10, [10; 32]).unwrap();
        assert!(fatal(c.receive(10, [0; 32])), "two hashes for one road");
        let mut c = chain();
        c.computed.remove(&7);
        assert!(fatal(c.receive(7, [7; 32])), "hashes no longer kept");
    }

    #[test]
    fn follows_on_from_the_snapshot_it_wrote() {
        use seth_state_layout::{balance_key, flat::Write};

        let (epochs, proof, app_hash) = snapshot::tests::golden();
        let block = |height| Block {
            height,
            timestamp: 1_700_000_000 + height,
            time_nanos: (1_700_000_000 + height) * 1_000_000_000,
            prevrandao: [0; 32],
            hash: match height {
                150 => snapshot::tests::golden_road_hash(),
                _ => [height as u8; 32],
            },
            txs: Vec::new(),
        };
        let run = |c: &mut Chain, road| {
            let (sealed, _) = c.seal(c.plan(decode(&c.network, block(road))), None);
            c.extend(sealed).unwrap();
        };
        let mut source = chain();
        source.computed.clear();
        (source.next, source.checked) = (150, 149);
        import::tests::add_registry(&mut source.state);
        let write = Write {
            key: balance_key(&[1; 20]).to_vec(),
            value: Some([1; 32].to_vec()),
        };
        source.state.apply(149, &[write]).unwrap();
        run(&mut source, 150);
        // The app hash the committee signed for road 150.
        source.tip.app_hash = app_hash;
        source.computed.get_mut(&150).unwrap().app = app_hash;

        let dir = env::temp_dir().join(format!("seth-follow-restored-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let (data, snapshots) = (dir.join("source"), dir.join("snapshots"));
        fs::create_dir_all(&data).unwrap();
        fs::create_dir_all(&snapshots).unwrap();
        for stale in [
            "00000000000000000001.tar.zst",
            "00000000000000000002.tar.zst",
            "x.tmp",
        ] {
            fs::write(snapshots.join(stale), b"").unwrap();
        }
        let store = Backend::Redb.open(&data, Retention::ALL).unwrap();
        source.store = Some(Arc::from(store));
        let producer = snapshot::Producer::new(
            snapshots.clone(),
            "test".into(),
            50,
            (1, DEFAULT_EPOCH_LENGTH),
        )
        .unwrap();
        source.snapshots = Some(producer);
        let (qc, blocks) = (proof.commit_qc.clone().unwrap(), proof.lane_blocks.clone());
        source.snapshots.as_mut().unwrap().verified(150, qc, blocks);
        assert!(source.snapshot_due());
        source.save().unwrap();
        source
            .receive_qc(150, app_hash, proof.app_qc.as_ref().unwrap())
            .unwrap();
        source.snapshots.as_mut().unwrap().wait();
        let mut held: Vec<_> = fs::read_dir(&snapshots)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        held.sort();
        assert_eq!(
            held,
            ["00000000000000000002.tar.zst", &snapshot::file_name(150)]
        );
        let archive = fs::read(snapshots.join(snapshot::file_name(150))).unwrap();
        let dir = dir.join("restored");
        fs::create_dir_all(&dir).unwrap();
        let gas_limit = source.network.gas_limit;
        let (store, _) = snapshot::open(
            Backend::Redb,
            &dir,
            Retention::ALL,
            &archive[..],
            &epochs,
            import::tests::chain(gas_limit),
            b"committee",
        )
        .unwrap();
        let mut restored = chain();
        restored.resume(&*store).unwrap();
        assert_eq!((restored.next, restored.checked), (151, 150));
        for chain in [&mut source, &mut restored] {
            for road in [151, 152] {
                run(chain, road);
            }
        }
        assert_eq!(restored.computed[&152], source.computed[&152]);
        for road in [151, 152] {
            restored.receive(road, source.computed[&road].app).unwrap();
        }
        restored.settle().unwrap();
        assert_eq!(restored.checked, 152);
        fs::remove_dir_all(dir.parent().unwrap()).unwrap();
    }

    #[test]
    fn takes_only_positive_numbers() {
        assert_eq!(positive::<u64>("50"), Ok(50));
        assert_eq!(positive::<usize>("10000"), Ok(10_000));
        for bad in ["0", "-1", "", "5ms", "18446744073709551616"] {
            assert_eq!(positive::<u64>(bad), Err("takes a number above 0"), "{bad}");
        }
    }

    /// Schedules an upgrade at road `chain.next` and seals that road.
    fn upgrade_due(chain: &mut Chain) -> (upgrade::Plan, Sealed) {
        use seth_engine::{Env, HookError, NativeCall, NativeOutcome, NativeState};
        use seth_gov::{gov::Electorate, Governance};

        struct Schedule<'a>(&'a upgrade::Plan);

        impl Natives for Schedule<'_> {
            fn addresses(&self) -> &[Address] {
                NoNatives.addresses()
            }
            fn required_gas(&self, address: Address, input: &[u8]) -> u64 {
                NoNatives.required_gas(address, input)
            }
            fn run(&self, call: &NativeCall<'_>, state: &mut dyn NativeState) -> NativeOutcome {
                NoNatives.run(call, state)
            }
            fn begin_block(
                &self,
                env: &Env,
                state: &mut dyn NativeState,
            ) -> std::result::Result<(), HookError> {
                upgrade::schedule(state, env.number, self.0)?;
                Ok(())
            }
        }

        let due = upgrade::Plan {
            name: "v9.9".into(),
            height: chain.next,
            info: b"binaries".to_vec(),
        };
        let env = Env {
            chain_id: chain.network.evm.chain_id,
            spec: chain.network.evm.spec,
            number: due.height - 1,
            timestamp: 1_700_000_000,
            time_nanos: 1_700_000_000_000_000_000,
            gas_limit: chain.network.gas_limit,
            coinbase: Address::ZERO,
            base_fee: U256::ZERO,
            prevrandao: Default::default(),
            parent_hash: Default::default(),
            epoch: None,
            closing_epoch: None,
        };
        let seeded = seth_engine::begin_block(&env, &chain.state.view(), &Schedule(&due)).unwrap();
        let nonce = Write {
            key: nonce_key(&upgrade::ADDRESS.into_array()).to_vec(),
            value: Some(1u64.to_be_bytes().to_vec()),
        };
        let writes: Vec<_> = seeded[&upgrade::ADDRESS]
            .storage
            .iter()
            .map(|(key, value)| Write {
                key: storage_key(&upgrade::ADDRESS.into_array(), &key.to_be_bytes()).to_vec(),
                value: Some(value.to_be_bytes::<32>().to_vec()),
            })
            .chain([nonce])
            .collect();
        chain.state.apply(env.number, &writes).unwrap();
        chain.network.governance = Some(Arc::new(Governance::new(
            Default::default(),
            Electorate::new([]),
            Default::default(),
        )));

        let decoded = decode(
            &chain.network,
            Block {
                height: due.height,
                timestamp: env.timestamp + 1,
                time_nanos: (env.timestamp + 1) * 1_000_000_000,
                prevrandao: [0; 32],
                hash: [9; 32],
                txs: vec![],
            },
        );
        let (sealed, _) = chain.seal(chain.plan(decoded), None);
        (due, sealed)
    }

    #[test]
    fn a_due_upgrade_halts_before_extending_the_chain() {
        let mut chain = chain();
        let (due, sealed) = upgrade_due(&mut chain);
        let before = (chain.tip, chain.state.checksum());
        assert!(matches!(
            chain.extend(sealed),
            Err(Halt::Upgrade { plan, block }) if plan == due && block == due.height
        ));
        assert_eq!(chain.next, due.height);
        assert_eq!((chain.tip, chain.state.checksum()), before);
    }

    #[test]
    fn follows_a_road_calling_the_inactive_staking_address() {
        use alloy_primitives::{hex, TxKind, U256};
        use seth_gov::{abi, staking};

        let autobahn = br#"{
            "validators":[{"evm_voter":"0x1a642f0E3c3aF545E7AcBD38b07251B3990914F1"}],
            "evm_governance":{"params":{"voting_period":"48h","expedited_voting_period":"24h",
                "min_deposit":10000000000000000000,"max_deposit_period":"48h",
                "min_expedited_deposit":20000000000000000000,"quorum":334000000000000000,
                "threshold":500000000000000000,"veto_threshold":334000000000000000,
                "expedited_quorum":667000000000000000,"expedited_threshold":667000000000000000}}
        }"#;
        let mut chain = chain();
        chain.network.gas_limit = 30_000_000;
        chain.network.governance = Some(Arc::new(
            governance::from_autobahn(autobahn, governance::RELEASE_NAMES, vec![], false)
                .unwrap()
                .expect("governance enabled"),
        ));
        let gas_price = u128::from(seth_rpc::GAS_PRICE);
        let mut input = abi::selector("delegate(address)").to_vec();
        input.extend(abi::encode(&[abi::Token::Uint(U256::from(1))]));
        let key = k256::ecdsa::SigningKey::from_slice(&[1; 32]).unwrap();
        let tx = sign_eip1559(
            &key,
            alloy_consensus::TxEip1559 {
                chain_id: chain.network.evm.chain_id,
                gas_limit: 100_000,
                max_fee_per_gas: gas_price,
                max_priority_fee_per_gas: gas_price,
                to: TxKind::Call(staking::ADDRESS),
                input: input.into(),
                ..Default::default()
            },
        );

        let sender = seth_executor::admit(&tx, &chain.network.evm, U256::ZERO)
            .unwrap()
            .sender;
        let funded = Write {
            key: balance_key(&sender).to_vec(),
            value: Some([9; 32].to_vec()),
        };
        chain.state.apply(chain.next - 1, &[funded]).unwrap();
        let number = chain.next;
        let block = Block {
            height: number,
            timestamp: 1_700_000_000,
            time_nanos: 1_700_000_000_000_000_000,
            prevrandao: [0; 32],
            hash: [9; 32],
            txs: vec![tx],
        };
        let planned = chain.plan(decode(&chain.network, block));
        let (sealed, _) = chain.seal(planned, None);
        chain.extend(sealed).unwrap();
        chain.hand_off().unwrap();

        let [receipt] = chain.head.as_ref().unwrap().receipts.as_slice() else {
            panic!("expected one receipt");
        };
        assert!(receipt.status);
        assert!(receipt.logs.is_empty());
        assert_eq!(chain.next, number + 1);
        let app_hash = hex!("50f47dcce22d44a36020abaabd84d7427d22064948dc08183af886f06a6bdb76");
        chain.receive(number, app_hash).unwrap();
        assert_eq!(chain.checked, number);
    }

    #[test]
    fn halts_for_an_upgrade_as_sei_chain() {
        let dir = std::env::temp_dir().join(format!("seth-follow-upgrade-{}", std::process::id()));
        let plan = upgrade::Plan {
            name: "v9.9".into(),
            height: 5,
            info: b"binaries".to_vec(),
        };
        let needed = "UPGRADE \"v9.9\" NEEDED at height: 5: binaries";
        assert_eq!(halt_for_upgrade(None, &plan, 5), needed);
        assert_eq!(halt_for_upgrade(Some(&dir), &plan, 5), needed);
        assert_eq!(
            fs::read_to_string(dir.join(governance::UPGRADE_INFO_FILE)).unwrap(),
            r#"{"name":"v9.9","height":5,"info":"binaries"}"#
        );
        fs::write(dir.join("blocked"), "").unwrap();
        let blocked = halt_for_upgrade(Some(&dir.join("blocked")), &plan, 5);
        assert!(blocked.starts_with(&format!("{needed}\nwriting upgrade-info.json: ")));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn opens_a_snapshot_file_only_once_read() {
        let path = env::temp_dir().join(format!("seth-follow-lazy-{}", std::process::id()));
        let _ = fs::remove_file(&path);
        let mut lazy = OpenOnRead {
            path: path.clone(),
            file: None,
        };
        assert!(lazy.read(&mut [0]).is_err());
        fs::write(&path, b"x").unwrap();
        let mut byte = [0];
        assert_eq!((lazy.read(&mut byte).unwrap(), byte), (1, *b"x"));
        fs::remove_file(&path).unwrap();
    }

    #[test]
    fn rejects_bad_configs() {
        let v = |key: &str, node: &str| {
            format!(
                r#"{{"validator_key":"validator:ed25519:public:{key}","node_key":"node:ed25519:public:{node}","address":"a:1"}}"#
            )
        };
        let (k1, k2) = ("11".repeat(32), "22".repeat(32));
        let load = |json: &str| load(json.as_bytes());
        let ok = load(&format!(
            r#"{{"validators":[{},{}]}}"#,
            v(&k1, &k1),
            v(&k2, &k2)
        ));
        assert_eq!(ok.unwrap().1.len(), 2);
        for bad in [
            format!(r#"{{"validators":[{},{}]}}"#, v(&k1, &k1), v(&k1, &k2)),
            format!(r#"{{"validators":[{}]}}"#, v(&k1[2..], &k1)),
            format!(r#"{{"validators":[{}]}}"#, v(&k1, &"zz".repeat(32))),
            format!(r#"{{"validators":[{}]}}"#, v(&k1, &k1).replace("node:", "")),
            format!(
                r#"{{"validators":[{}]}}"#,
                v(&k1, &k1).replace(r#","address":"a:1""#, "")
            ),
            r#"{"validators":[]}"#.into(),
            "{}".into(),
            "not json".into(),
        ] {
            assert!(load(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn node_key_survives_restarts() {
        let dir = env::temp_dir().join(format!("seth-follow-key-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let seed = super::seed(Some(&dir)).unwrap();
        assert_eq!(super::seed(Some(&dir)).unwrap(), seed);
        fs::write(dir.join("node_key"), [1; 31]).unwrap();
        assert!(super::seed(Some(&dir)).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn reads_saved_rows_from_disk_and_saves_only_changed_ones() {
        for backend in [Backend::Redb, Backend::Changelog] {
            reads_saved_rows_from(backend);
        }
    }

    #[test]
    fn refuses_the_state_of_another_backend() {
        let dir = env::temp_dir().join(format!("seth-follow-backends-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        drop(Backend::Changelog.open(&dir, Retention::ALL).unwrap());
        assert!(Backend::Redb.open(&dir, Retention::ALL).is_err());
        assert!(Backend::Redb.build(&dir, |_| Ok(())).is_err());
        Backend::Changelog.open(&dir, Retention::ALL).unwrap();
        fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn saves_the_head_on_a_graceful_stop() {
        let dir = env::temp_dir().join(format!("seth-follow-stop-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let store: Arc<dyn Store> = Arc::new(RedbStore::open(&dir, Retention::ALL).unwrap());
        let mut chain = chain();
        chain.store = Some(store.clone());
        let head = 1234;
        for road in chain.next..=head {
            let write = Write {
                key: balance_key(&[(road % 7) as u8; 20]).to_vec(),
                value: Some(road.to_be_bytes().repeat(4)),
            };
            chain.state.apply(road, &[write]).unwrap();
            chain.tip.app_hash = [(road % 251) as u8; 32];
            chain.next = road + 1;
            if chain.save_due() {
                chain.start_save();
            }
        }
        let (tip, checksum) = (chain.tip, chain.state.checksum());
        let rpc = Rpc::new(chain);
        save_head(&rpc, Some(Instant::now() + STOP_SAVE_WITHIN))
            .await
            .unwrap();
        drop(rpc);
        let (next, _, saved, _, state) = store.load().unwrap().unwrap();
        assert_eq!(next, head + 1);
        assert_eq!(saved.app_hash, tip.app_hash);
        assert_eq!(state.checksum(), checksum);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Records nothing until its sender drops, so a save waits.
    struct Held(Mutex<std::sync::mpsc::Receiver<()>>);

    impl History for Held {
        fn record(&self, _: &[Arc<Road>], _: u64) -> storage::Result<()> {
            let _ = self.0.lock().unwrap().recv();
            Ok(())
        }
        fn merge(&self, _: u64) -> storage::Result<bool> {
            Ok(false)
        }
        fn road(&self, _: u64) -> storage::Result<Option<Road>> {
            Ok(None)
        }
        fn road_by_hash(&self, _: &[u8; 32]) -> storage::Result<Option<Road>> {
            Ok(None)
        }
        fn first(&self) -> storage::Result<Option<u64>> {
            Ok(None)
        }
        fn tx(&self, _: &[u8; 32], _: u64) -> storage::Result<Option<(u64, usize)>> {
            Ok(None)
        }
        fn sync(&self) -> storage::Result<()> {
            Ok(())
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn leaves_late_saves_and_records_to_the_exit() {
        let dir = env::temp_dir().join(format!("seth-follow-late-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let store: Arc<dyn Store> = Arc::new(RedbStore::open(&dir, Retention::ALL).unwrap());
        let (release, held) = std::sync::mpsc::channel();
        let held = Arc::new(Held(Mutex::new(held)));
        let recorder = Arc::new(Recorder::spawn(held.clone(), true));
        let mut chain = chain();
        chain.store = Some(store.clone());
        chain.recorder = Some(recorder.clone());
        let saved = chain.saved;
        recorder.push(Arc::new(road(chain.next - 1)), 0).unwrap();
        let rpc = Rpc::new(chain);
        save_head(&rpc, Some(Instant::now())).await.unwrap();
        assert!(
            rpc.chain().saving.is_none(),
            "a save started past the deadline"
        );
        save_head(&rpc, Some(Instant::now() + Duration::from_secs(1)))
            .await
            .unwrap();
        let late = tokio::spawn({
            let rpc = rpc.clone();
            async move { save_head(&rpc, Some(Instant::now() + Duration::from_millis(50))).await }
        });
        let late = tokio::time::timeout(Duration::from_secs(5), late).await;
        late.expect("waited past the deadline for the running save")
            .unwrap()
            .unwrap();
        assert!(!recorder
            .flush_until(Instant::now() + Duration::from_millis(50))
            .unwrap());
        let chain = rpc.chain();
        assert!(chain.saving.as_ref().is_some_and(|s| !s.done.is_finished()));
        assert_eq!(chain.saved, saved);
        let head = chain.next;
        drop((chain, release));
        rpc.chain_mut().finish_save(true).unwrap();
        assert_eq!(store.load().unwrap().unwrap().0, head);
        drop(rpc);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn serves_readers_while_a_stop_waits_for_a_save() {
        let dir = env::temp_dir().join(format!("seth-follow-wait-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let store: Arc<dyn Store> = Arc::new(RedbStore::open(&dir, Retention::ALL).unwrap());
        let (release, held) = std::sync::mpsc::channel();
        let recorder = Arc::new(Recorder::spawn(Arc::new(Held(Mutex::new(held))), true));
        let mut chain = chain();
        chain.store = Some(store.clone());
        chain.recorder = Some(recorder.clone());
        recorder.push(Arc::new(road(chain.next - 1)), 0).unwrap();
        chain.start_save();
        let head = chain.next;
        let rpc = Rpc::new(chain);
        let stop = tokio::spawn({
            let rpc = rpc.clone();
            async move { save_head(&rpc, Some(Instant::now() + STOP_SAVE_WITHIN)).await }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        let read = tokio::task::spawn_blocking({
            let rpc = rpc.clone();
            move || rpc.chain().next
        });
        let read = tokio::time::timeout(Duration::from_secs(5), read).await;
        drop(release);
        assert_eq!(read.expect("a reader waited for the save").unwrap(), head);
        stop.await.unwrap().unwrap();
        assert_eq!(store.load().unwrap().unwrap().0, head);
        drop(rpc);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn queues_a_snapshot_save_behind_a_running_one() {
        let dir = env::temp_dir().join(format!("seth-follow-queued-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let store: Arc<dyn Store> = Arc::new(RedbStore::open(&dir, Retention::ALL).unwrap());
        let (release, held) = std::sync::mpsc::channel();
        let recorder = Arc::new(Recorder::spawn(Arc::new(Held(Mutex::new(held))), true));
        let mut chain = chain();
        chain.store = Some(store.clone());
        chain.recorder = Some(recorder.clone());
        let snapshots = dir.join("snapshots");
        let every = 10;
        let producer =
            snapshot::Producer::new(snapshots, "test".into(), every, (1, DEFAULT_EPOCH_LENGTH));
        chain.snapshots = Some(producer.unwrap());
        recorder.push(Arc::new(road(chain.next - 1)), 0).unwrap();
        chain.start_save();
        let writes = [Write {
            key: balance_key(&[1; 20]).to_vec(),
            value: Some([1; 32].to_vec()),
        }];
        let mut want = FlatState::new();
        want.apply(chain.next, &writes).unwrap();
        chain.state.apply(chain.next, &writes).unwrap();
        chain.next = every + 1;
        assert!(chain.snapshot_due());
        chain.start_snapshot_save();
        assert!(
            chain.queued.is_some(),
            "the snapshot waited for the running save"
        );
        drop(release);
        chain.finish_save(true).unwrap();
        assert!(chain.saving.is_some(), "the snapshot's save did not start");
        chain.finish_save(true).unwrap();
        assert_eq!(chain.saved, every);
        assert!(!chain.snapshot_due());
        assert_eq!(store.load().unwrap().unwrap().0, every + 1);
        assert!(chain.state.is_empty());
        let key = flat::physical_key("evm", &writes[0].key).1;
        assert_eq!(chain.state.row(&key).unwrap(), want.row(&key).unwrap());
        drop((chain, recorder));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn serves_readers_while_a_halt_saves_the_chain() {
        let dir = env::temp_dir().join(format!("seth-follow-halt-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let store: Arc<dyn Store> = Arc::new(RedbStore::open(&dir, Retention::ALL).unwrap());
        let (release, held) = std::sync::mpsc::channel();
        let recorder = Arc::new(Recorder::spawn(Arc::new(Held(Mutex::new(held))), true));
        let mut chain = chain();
        let (due, sealed) = upgrade_due(&mut chain);
        chain.store = Some(store.clone());
        chain.recorder = Some(recorder.clone());
        recorder.push(Arc::new(road(chain.next - 1)), 0).unwrap();
        let (head, tip) = (chain.next, chain.tip);
        let rpc = Rpc::new(chain);
        let halted = tokio::spawn({
            let rpc = rpc.clone();
            async move {
                let halt = rpc.chain_mut().extend(sealed).unwrap_err();
                save_and_halt(&rpc, halt).await
            }
        });
        let read = tokio::task::spawn_blocking({
            let rpc = rpc.clone();
            move || {
                let until = Instant::now() + Duration::from_secs(5);
                loop {
                    let chain = rpc.chain();
                    if chain.saving.is_some() || Instant::now() >= until {
                        return chain.saving.is_some().then_some(chain.next);
                    }
                    drop(chain);
                    thread::sleep(Duration::from_millis(1));
                }
            }
        });
        let read = tokio::time::timeout(Duration::from_secs(5), read).await;
        drop(release);
        let read = read.expect("a reader waited for the save").unwrap();
        assert_eq!(read, Some(head), "no save ran before the halt");
        let halt = halted.await.unwrap();
        assert!(matches!(halt, Halt::Upgrade { plan, .. } if plan == due));
        let (next, _, saved, ..) = store.load().unwrap().unwrap();
        assert_eq!((next, saved), (head, tip));
        drop(rpc);
        fs::remove_dir_all(&dir).unwrap();
    }

    fn reads_saved_rows_from(backend: Backend) {
        let dir = env::temp_dir().join(format!("seth-follow-{backend:?}-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let store: Arc<dyn Store> = Arc::from(backend.open(&dir, Retention::ALL).unwrap());
        assert!(store.load().unwrap().is_none());
        let account = [1; 20];
        let write = |key: &[u8], value: Option<&[u8]>| Write {
            key: key.to_vec(),
            value: value.map(<[u8]>::to_vec),
        };
        let blocks = [
            vec![
                write(&balance_key(&account), Some(&[1; 32])),
                write(&nonce_key(&account), Some(&[0, 0, 0, 0, 0, 0, 0, 1])),
                write(&storage_key(&account, &[1; 32]), Some(&[2; 32])),
                write(&storage_key(&account, &[2; 32]), Some(&[3; 32])),
            ],
            vec![
                write(&balance_key(&account), Some(&[4; 32])),
                write(&storage_key(&account, &[1; 32]), None),
            ],
        ];
        let mut want = FlatState::new();
        let mut chain = chain();
        assert_eq!(chain.keep_from(), 7);
        chain.store = Some(store.clone());
        assert_eq!(chain.keep_from(), 1);
        for (height, writes) in (1..).zip(&blocks) {
            want.apply(height, writes).unwrap();
            chain.state.apply(height, writes).unwrap();
            assert_eq!(chain.state.checksum(), want.checksum());
            for write in blocks.iter().flatten() {
                let key = flat::physical_key("evm", &write.key).1;
                assert_eq!(chain.state.row(&key).unwrap(), want.row(&key).unwrap());
            }
            let changed = chain.state.changes().count();
            assert_eq!(
                changed,
                [3, 2][height as usize - 1],
                "rows changed in block {height}"
            );
            chain.save().unwrap();
            assert!(chain.state.is_empty());
        }
        chain.checked = 8;
        assert_eq!(chain.keep_from(), 7);
        let (next, checked, tip, computed, state) = store.load().unwrap().unwrap();
        assert_eq!((next, checked), (9, 6));
        assert_eq!(
            computed.iter().collect::<Vec<_>>(),
            chain.computed.range(7..).collect::<Vec<_>>()
        );
        assert_eq!(
            (tip.app_hash, tip.legacy_hash, tip.block_hash),
            ([5; 32], [6; 32], [7; 32])
        );
        assert!(state.entries().is_empty());
        assert_eq!(state.checksum(), want.checksum());
        assert_eq!(state.changes().count(), 0);
        for (key, row) in &want.entries() {
            assert_eq!(state.row(key).unwrap().as_deref(), Some(row));
        }
        assert_eq!(state.storage(&account, &[1; 32]).unwrap(), [0; 32]);
        assert_eq!(state.storage(&account, &[2; 32]).unwrap(), [3; 32]);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn prunes_the_history_below_a_road_as_it_records() {
        let dir = env::temp_dir().join(format!("seth-follow-prune-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let store = RedbStore::open(&dir, Retention::ALL).unwrap();
        // Road 4's first transaction hash is road 5's second one.
        let roads: Vec<_> = (2..=5).map(road).collect();
        for road in &roads {
            store
                .record(&shared(std::slice::from_ref(road)), road.number)
                .unwrap();
        }
        for road in &roads {
            let kept = road.number == 5;
            assert_eq!(store.road(road.number).unwrap().is_some(), kept);
            assert_eq!(store.road_by_hash(&road.hash).unwrap().is_some(), kept);
        }
        // Until its road is indexed, a transaction is not found yet, and
        // its hash finds no other road: road 4's first is road 5's second.
        for road in &roads[..3] {
            assert!(store
                .tx(&road.receipts[0].tx_hash, u64::MAX)
                .unwrap()
                .is_none());
        }
        store.index(&shared(&roads)).unwrap();
        let indexed = |store: &RedbStore| {
            assert!(store
                .tx(&roads[1].receipts[0].tx_hash, u64::MAX)
                .unwrap()
                .is_none());
            let (road, index) = store
                .tx(&roads[2].receipts[0].tx_hash, u64::MAX)
                .unwrap()
                .unwrap();
            assert_eq!((road, index), (5, 1));
        };
        indexed(&store);
        drop(store);
        indexed(&RedbStore::open(&dir, Retention::ALL).unwrap());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn keeps_sei_chains_lookback_window_by_default() {
        let dir = env::temp_dir().join(format!("seth-follow-default-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let keep = Retention {
            roads: HISTORY,
            prune: false,
        };
        let record = |seed, number| {
            let road = Road {
                number,
                ..road(seed)
            };
            let store = RedbStore::open(&dir, Retention::ALL).unwrap();
            store.record(&shared(&[road]), 0).unwrap();
        };
        record(1, 1);
        record(2, 4_320_000);
        assert!(RedbStore::open(&dir, keep).is_ok());
        record(3, 4_320_001);
        assert!(RedbStore::open(&dir, keep).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn records_queued_roads_in_one_write_and_serves_them_meanwhile() {
        let dir = env::temp_dir().join(format!("seth-follow-recorder-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let store: Arc<dyn Store> = Arc::new(RedbStore::open(&dir, Retention::ALL).unwrap());
        let recorder = Recorder::spawn(store.clone(), true);
        let recorded = || {
            let m = &METRICS;
            (m.record_roads.load(Relaxed), m.record_bytes.load(Relaxed))
        };
        let before = recorded();
        let roads: Vec<_> = (2..=5).map(road).collect();
        for road in &roads {
            recorder.push(Arc::new(road.clone()), 4).unwrap();
            // Roads below 4 may be pruned as soon as they are written.
            if road.number >= 4 {
                assert!(
                    recorder.road(road.number).is_some()
                        || store.road(road.number).unwrap().is_some()
                );
            }
        }
        recorder.flush_indexed().unwrap();
        assert_eq!(recorder.status(), (0, false));
        let after = recorded();
        assert!(after.0 >= before.0 + 4 && after.1 > before.1);
        assert!(recorder.road(5).is_none());
        for road in &roads {
            let kept = road.number >= 4;
            assert_eq!(store.road(road.number).unwrap().is_some(), kept);
            assert_eq!(store.road_by_hash(&road.hash).unwrap().is_some(), kept);
        }
        let (road, index) = store
            .tx(&roads[2].receipts[0].tx_hash, u64::MAX)
            .unwrap()
            .unwrap();
        assert_eq!((road, index), (5, 1));
        drop(recorder);
        fs::remove_dir_all(&dir).unwrap();
    }

    // Run alone in CI: a child forked mid-spawn holds other tests' file
    // locks until it execs, so their reopen fails.
    #[test]
    #[ignore = "forks; CI runs it alone"]
    fn keeps_recorded_roads_through_a_crash() {
        const DIR: &str = "SETH_FOLLOW_CRASH_DIR";
        const SAVE: &str = "SETH_FOLLOW_CRASH_SAVE";
        if let Some(dir) = env::var_os(DIR) {
            let store: Arc<dyn Store> =
                Arc::new(RedbStore::open(Path::new(&dir), Retention::ALL).unwrap());
            let recorder = Arc::new(Recorder::spawn(store.clone(), true));
            let mut chain = chain();
            chain.store = Some(store);
            chain.recorder = Some(recorder.clone());
            // Sixteen roads, which the recorder makes durable itself.
            for number in 2..=17 {
                recorder.push(Arc::new(road(number)), 0).unwrap();
            }
            recorder.flush().unwrap();
            if env::var_os(SAVE).is_some() {
                // Roads only the save makes durable.
                for number in 18..=20 {
                    recorder.push(Arc::new(road(number)), 0).unwrap();
                }
                chain.save().unwrap();
            }
            recorder.push(Arc::new(road(21)), 0).unwrap();
            recorder.flush().unwrap();
            std::process::abort();
        }
        for (save, durable) in [(false, 2..=17), (true, 2..=20)] {
            let dir =
                env::temp_dir().join(format!("seth-follow-crash-{save}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            let mut child = std::process::Command::new(env::current_exe().unwrap());
            child
                .args([
                    "--ignored",
                    "--exact",
                    "tests::keeps_recorded_roads_through_a_crash",
                ])
                .env(DIR, &dir)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null());
            if save {
                child.env(SAVE, "1");
            }
            assert!(!child.status().unwrap().success());
            let store = RedbStore::open(&dir, Retention::ALL).unwrap();
            assert_eq!(store.load().unwrap().is_some(), save);
            for number in durable {
                assert!(
                    store.road(number).unwrap().is_some(),
                    "road {number}, save {save}"
                );
            }
            // Recorded after the last sync, so never durable.
            assert!(store.road(21).unwrap().is_none());
            fs::remove_dir_all(&dir).unwrap();
        }
    }

    // Run alone in CI, as the test above.
    #[test]
    #[ignore = "forks; CI runs it alone"]
    fn reopens_without_a_repair_after_a_kill_mid_save() {
        use std::io::{BufRead, BufReader};
        use std::process::{Command, Stdio};

        const DIR: &str = "SETH_FOLLOW_KILL_DIR";
        const SLOTS: u32 = 50_000;
        const ADDRESS: [u8; 20] = [7; 20];
        let slot = |i: u32| {
            let mut slot = [0; 32];
            slot[28..].copy_from_slice(&i.to_be_bytes());
            slot
        };
        let word = |n: u64| {
            let mut word = [0; 32];
            word[24..].copy_from_slice(&n.to_be_bytes());
            word
        };
        if let Some(dir) = env::var_os(DIR) {
            let store = RedbStore::open(Path::new(&dir), Retention::ALL).unwrap();
            let mut chain = chain();
            if let Some((next, checked, tip, computed, state)) = store.load().unwrap() {
                (chain.next, chain.checked, chain.tip) = (next, checked, tip);
                (chain.computed, chain.state) = (computed, state);
            }
            chain.store = Some(Arc::new(store));
            // Saves until killed, each rewriting every slot with its road.
            loop {
                let writes: Vec<_> = (0..SLOTS)
                    .map(|i| Write {
                        key: storage_key(&ADDRESS, &slot(i)).to_vec(),
                        value: Some(word(chain.next).to_vec()),
                    })
                    .collect();
                chain.state.apply(chain.next, &writes).unwrap();
                chain.next += 1;
                println!(
                    "saving {} {}",
                    chain.next,
                    hex::encode(chain.state.checksum())
                );
                chain.save().unwrap();
                println!("saved {}", chain.next);
            }
        }
        let dir = env::temp_dir().join(format!("seth-follow-kill-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let stderr = dir.with_extension("stderr");
        let mut checksums = HashMap::new();
        let mut saved = 0;
        for round in 0..4u32 {
            let mut child = Command::new(env::current_exe().unwrap())
                .args([
                    "--ignored",
                    "--exact",
                    "--nocapture",
                    "tests::reopens_without_a_repair_after_a_kill_mid_save",
                ])
                .env(DIR, &dir)
                .stdout(Stdio::piped())
                .stderr(fs::File::create(&stderr).unwrap())
                .spawn()
                .unwrap();
            let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
            let mut read = |line: &str| {
                let words: Vec<_> = line.split(' ').collect();
                match words[..] {
                    ["saving", next, checksum] => {
                        checksums.insert(next.parse::<u64>().unwrap(), checksum.to_owned());
                    }
                    ["saved", next] => saved = next.parse().unwrap(),
                    _ => {}
                }
            };
            // Kills it a few saves in, at a point that varies by round
            // within the next save, timed by how long the last one took.
            let (mut started, mut at, mut save) = (0, Instant::now(), Duration::ZERO);
            while started < 3 {
                let Some(line) = lines.next() else {
                    let status = child.wait().unwrap();
                    let stderr = fs::read_to_string(&stderr).unwrap_or_default();
                    panic!("round {round}: the child ended with {status} after {started} saves\n{stderr}");
                };
                let line = line.unwrap();
                if line.starts_with("saving") {
                    (started, at) = (started + 1, Instant::now());
                } else if line.starts_with("saved") {
                    save = at.elapsed();
                }
                read(&line);
            }
            thread::sleep(save * round / 4);
            child.kill().unwrap();
            child.wait().unwrap();
            lines.map_while(Result::ok).for_each(|line| read(&line));

            let repairs = METRICS.repairs.load(Relaxed);
            let store = RedbStore::open(&dir, Retention::ALL).unwrap();
            assert_eq!(METRICS.repairs.load(Relaxed), repairs, "round {round}");
            let (next, _, _, _, state) = store.load().unwrap().unwrap();
            assert!(next >= saved, "round {round} lost saved road {saved}");
            let checksum = hex::encode(state.checksum());
            assert_eq!(Some(&checksum), checksums.get(&next), "round {round}");
            for i in [0, SLOTS / 2, SLOTS - 1] {
                assert_eq!(state.storage(&ADDRESS, &slot(i)).unwrap(), word(next - 1));
            }
        }
        fs::remove_dir_all(&dir).unwrap();
        fs::remove_file(&stderr).unwrap();
    }

    #[test]
    fn keeps_the_committee_its_state_followed() {
        let dir = env::temp_dir().join(format!("seth-follow-committee-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let committee = |key| {
            let member = Member {
                key,
                joined: 0,
                weight: 1,
            };
            Committee::new(vec![member]).unwrap()
        };
        let network = |chain_id, gas_limit| {
            let mut network = Network::giga_testnet_0(gas_limit);
            network.evm.chain_id = chain_id;
            network
        };
        let check = |store: &RedbStore, key, first_road, (chain_id, gas_limit), fresh| {
            let followed = fingerprint(&committee(key), first_road, &network(chain_id, gas_limit));
            store.check_committee(&followed, fresh)
        };
        let testnet = (713_715, 30_000_000);
        let store = RedbStore::open(&dir, Retention::ALL).unwrap();
        assert!(check(&store, [1; 32], 1, testnet, false).is_err());
        check(&store, [1; 32], 1, testnet, true).unwrap();
        assert!(!store.has_tip().unwrap());
        assert!(store.load().unwrap().is_none());
        drop(store);
        let store = RedbStore::open(&dir, Retention::ALL).unwrap();
        check(&store, [1; 32], 1, testnet, false).unwrap();
        assert!(check(&store, [2; 32], 1, testnet, false).is_err());
        assert!(check(&store, [1; 32], 2, testnet, false).is_err());
        assert!(check(&store, [1; 32], 1, (1, 30_000_000), false).is_err());
        assert!(check(&store, [1; 32], 1, (713_715, 1), false).is_err());
        let mut funded = network(713_715, 30_000_000);
        funded.alloc = Some(Arc::new(Alloc::from_balances(
            1,
            vec![(
                alloy_primitives::Address::ZERO,
                alloy_primitives::U256::from(1),
            )],
        )));
        let followed = fingerprint(&committee([1; 32]), 1, &funded);
        assert!(store.check_committee(&followed, false).is_err());
        let registry = |length| {
            let mut n = network(713_715, 30_000_000);
            n.epochs = Some(Arc::new(epoch_params(
                1,
                ConsensusParams {
                    epoch_length: length,
                    ..Default::default()
                },
                &committee([1; 32]),
            )));
            fingerprint(&committee([1; 32]), 1, &n)
        };
        let refused = store.check_committee(&registry(20), false).unwrap_err();
        assert!(refused.to_string().contains("reset the network"));
        assert_ne!(registry(20), registry(21));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn keys_need_their_prefix() {
        let k = Value::from(format!("node:ed25519:public:{}", "ab".repeat(32)));
        assert_eq!(key(&k, "node:ed25519:public:").unwrap(), [0xab; 32]);
        assert!(key(&k, "validator:ed25519:public:").is_err());
        assert!(key(
            &Value::from("node:ed25519:public:ab"),
            "node:ed25519:public:"
        )
        .is_err());
    }

    /// Planning a road while the next road's senders are recovered beside it,
    /// on the pool that plans or on one apart from it.
    #[test]
    #[ignore = "measures; run with --release --ignored --nocapture"]
    fn measures_planning_beside_recovery() {
        use seth_giga::block::commit;
        const ROAD: usize = 3_700;
        const ROADS: usize = 24;
        const ROUNDS: usize = 7;
        let network = Network::giga_testnet_0(u64::MAX / 4);
        let key = |i: usize| {
            let mut bytes = [0; 32];
            bytes[24..].copy_from_slice(&(i as u64 + 1).to_be_bytes());
            k256::ecdsa::SigningKey::from_slice(&bytes).unwrap()
        };
        let roads: Vec<Vec<Vec<u8>>> = (0..ROADS)
            .map(|r| (0..ROAD).map(|i| transfer(&key(r * ROAD + i), 0)).collect())
            .collect();
        let block = |r: usize| Block {
            height: r as u64 + 1,
            timestamp: 1_700_000_000 + r as u64,
            time_nanos: (1_700_000_000 + r as u64) * 1_000_000_000,
            prevrandao: [0; 32],
            hash: [r as u8 + 1; 32],
            txs: roads[r].clone(),
        };
        let pool = |n| ThreadPoolBuilder::new().num_threads(n).build().unwrap();
        let (exec, apart) = (pool(6), pool(2));
        let engine = BlockStm::default();
        let modes = [
            ("alone", None),
            ("shared", Some(&exec)),
            ("apart", Some(&apart)),
        ];
        let mut took = [(); 3].map(|_| (Vec::new(), Vec::new()));
        for _ in 0..ROUNDS {
            for ((_, beside), (plans, recoveries)) in modes.iter().zip(&mut took) {
                let (mut state, mut tip) = (FlatState::new(), Tip::default());
                let (mut planning, mut recovering) = (Duration::ZERO, Duration::ZERO);
                let mut decoded = Some(decode(&network, block(0)));
                for r in 0..ROADS {
                    let road = decoded.take().unwrap();
                    let following = r + 1 < ROADS;
                    let (planned, next) = std::thread::scope(|s| {
                        let next = beside.filter(|_| following).map(|pool| {
                            s.spawn(|| {
                                let started = Instant::now();
                                let next = pool.install(|| decode(&network, block(r + 1)));
                                (next, started.elapsed())
                            })
                        });
                        let started = Instant::now();
                        let planned = exec.install(|| plan(&engine, &state, &network, &tip, road));
                        planning += started.elapsed();
                        (planned.unwrap(), next.map(|n| n.join().unwrap()))
                    });
                    decoded = match next {
                        Some((next, took)) => {
                            recovering += took;
                            Some(next)
                        }
                        None => following.then(|| decode(&network, block(r + 1))),
                    };
                    tip = commit(&mut state, &network, &tip, planned).unwrap().tip;
                }
                let per = |d: Duration| d.as_secs_f64() * 1e3 / ROADS as f64;
                plans.push(per(planning));
                recoveries.push(per(recovering));
            }
        }
        let median = |mut v: Vec<f64>| {
            v.sort_by(f64::total_cmp);
            v[v.len() / 2]
        };
        for ((name, _), (plans, recoveries)) in modes.iter().zip(took) {
            println!(
                "{name}: plan {:.1} ms/road, recovery beside it {:.1} ms/road",
                median(plans),
                median(recoveries)
            );
        }
    }
}

#[cfg(test)]
mod ended_tests {
    use super::*;

    #[tokio::test]
    async fn an_ended_task_says_why() {
        assert_eq!(ended("x", tokio::spawn(async {})).await, "x stopped");
        let panicked = tokio::spawn(async { panic!("p") });
        assert_eq!(ended("x", panicked).await, "x panicked");
    }
}
