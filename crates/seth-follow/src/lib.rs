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
mod changelog;
mod cpus;
mod disk;
mod epochs;
mod following;
mod saves;
use app_hash::AppHashTracker;
use saves::SaveState;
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

/// Roads of history kept without `--history`: sei-chain's default
/// `LookbackWindow` in `sei-db/config/gc_config.go`, 12 hours at 100 blocks/s.
const HISTORY: u64 = 12 * 60 * 60 * 100;
/// The roads of history a validator keeps without `--history`.
const VALIDATOR_HISTORY: u64 = 1_024;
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

fn invalid(e: impl ToString) -> Error {
    Error::new(ErrorKind::InvalidData, e.to_string())
}

#[derive(Clone)]
struct Peer {
    node_key: [u8; 32],
    address: String,
    /// Optional hex-decoded RFC 7250 SPKI DER to pin during TLS handshakes.
    tls_rpk: Option<Vec<u8>>,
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
    /// Execution has applied through `next - 1`. Confirmation and saves can lag.
    next: u64,
    /// The road this run started executing from.
    started: u64,
    hashes: AppHashTracker,
    store: Option<Arc<dyn Store>>,
    /// Records executed roads into the store's history.
    recorder: Option<Arc<Recorder>>,
    /// The recorded roads the RPC read last.
    recent_roads: Arc<RecentRoads>,
    saves: SaveState,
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
    recovering: Arc<SenderRecovery>,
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
    /// [`Chain::hash_and_execute_next`].
    fn execute_road(&self, road: Decoded) -> ExecutedRoad {
        let _span = self.span("execute", road.block().height, None).entered();
        ExecutedRoad::of(road, |road| {
            let started = Instant::now();
            let plan = plan(&*self.engine, &self.state, &self.network, &self.tip, road);
            Metrics::add_nanos(&METRICS.plan_nanos, started.elapsed());
            plan
        })
    }

    /// Hash the pending changes while executing `next` against those same
    /// changes. Neither road mutates the live state until [`Chain::apply_road`].
    fn hash_and_execute_next(
        &self,
        planned: ExecutedRoad,
        next: Option<Decoded>,
    ) -> (HashedRoad, Option<ExecutedRoad>) {
        let ExecutedRoad {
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
                    ExecutedRoad::of(next, |next| {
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
        let sealed = ExecutedRoad {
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
        (self.next, self.hashes.checked, self.tip) = (next, checked, tip);
        (self.hashes.computed, self.state, self.saves.saved) = (computed, state, next - 1);
        self.published.reset(&self.state, next);
        self.head = store.road(next - 1)?.map(Arc::new);
        Ok(true)
    }

    /// Apply the hashed changes and publish the new execution head to RPC.
    fn apply_road(&mut self, sealed: HashedRoad) -> std::result::Result<(), Halt> {
        let ExecutedRoad {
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
                // Only invalid execution requests a final save of the previous
                // head, so a restart can retry this road (e.g. after an upgrade).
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
        self.hashes.record(
            index,
            Computed {
                app: executed.tip.app_hash,
                state: executed.state_hash,
                bud: executed.bud_hash,
                receipts: executed.receipt_hash,
            },
        );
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

    /// Registers the epochs the executed head reaches, then hands the head
    /// to this committee member, which votes for it and learns its senders'
    /// nonces. It takes only shared access, so reads go on while the member
    /// waits for its own lock.
    fn hand_off(&self) -> std::result::Result<(), Halt> {
        let Some(head) = &self.head else {
            return Ok(());
        };
        self.publish_epochs_through(head.number)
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
        for (&road, computed) in self.hashes.computed.range(self.hashes.checked + 1..) {
            v.app_vote(road, computed.app);
        }
    }

    fn publish_epochs_through(&self, road: u64) -> storage::Result<()> {
        if self
            .network
            .epochs
            .as_ref()
            .is_some_and(|p| p.may_write(road))
        {
            self.record_epochs()?;
        }
        self.epochs.reach(road, self.keep_from())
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
            Some(_) => self.saves.checked + 1,
            None => self.hashes.checked + 1,
        }
    }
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
struct ExecutedRoad<P = Plan> {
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
type HashedRoad = ExecutedRoad<(Plan, Seal, Accounts)>;

impl ExecutedRoad {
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
        ExecutedRoad {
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
            Some(Err(e)) => {
                log_history_error(e);
                return 0;
            }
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

    fn transaction(&self, hash: &[u8; 32]) -> seth_rpc::Transaction<'_> {
        match seth_rpc::Chain::lookup_transaction(self, hash)? {
            Some(Lookup::Held(block, index)) => Ok(Some((block, index))),
            Some(Lookup::Stored(read)) => {
                read().map(|found| found.map(|(road, index)| (BlockRef::Shared(road), index)))
            }
            None => Ok(None),
        }
    }

    fn lookup_transaction(&self, hash: &[u8; 32]) -> HistoryRead<Lookup<'_, usize>> {
        // The head and recorder precede retained history. Visibility does not
        // require an AppQC or a state save.
        if let Some((road, index)) = self.held_transaction(hash) {
            return Ok(Some(Lookup::Held(road, index)));
        }
        let Some(stored) = self.stored() else {
            return Ok(None);
        };
        let earliest = seth_rpc::Chain::earliest(self);
        let hash = *hash;
        let read = move || stored.transaction(&hash, earliest);
        Ok(Some(Lookup::Stored(Box::new(read))))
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
            .hashes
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

    /// The executed head takes precedence over the recorder's in-memory roads.
    fn held_transaction(&self, hash: &[u8; 32]) -> Option<(BlockRef<'_>, usize)> {
        if let Some(head) = &self.head {
            if let Some(index) = head.receipts.iter().position(|r| r.tx_hash == *hash) {
                return Some((BlockRef::Borrowed(head), index));
            }
        }
        let (road, index) = self.recorder.as_ref()?.tx(hash)?;
        (road.number < self.next).then_some((BlockRef::Shared(road), index))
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
        let read = move || Ok(stored.road(named, earliest).map(|road| (road, ())));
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
    fn transaction(&self, hash: &[u8; 32], earliest: u64) -> HistoryRead<(Arc<Road>, usize)> {
        // A road past the head may hold the transaction again by now.
        let Some((number, index)) = self
            .store
            .tx(hash, self.next)
            .map_err(history_read_failed)?
        else {
            return Ok(None);
        };
        Ok(self
            .read_road(Named::Number(number), earliest)?
            .map(|road| (road, index)))
    }

    fn road(&self, named: Named, earliest: u64) -> Option<Arc<Road>> {
        self.read_road(named, earliest).ok().flatten()
    }

    /// The recent road `named` or else the one in the store, which readers
    /// asking for it at once read and decode together.
    fn read_road(&self, named: Named, earliest: u64) -> HistoryRead<Arc<Road>> {
        // A kept road the store has pruned since is served no longer, nor
        // is one another reader kept from above this head.
        let held = |road: &Arc<Road>| (earliest..self.next).contains(&road.number);
        if let Some(road) = self.recent.find(|road| named.names(road)) {
            let road = Some(road).filter(held);
            if road.is_some() {
                METRICS.history_reads_kept.fetch_add(1, Relaxed);
            }
            return Ok(road);
        }
        let reading = self.recent.reading(named);
        let road = reading.get_or_init(|| {
            // Read by another since this one looked.
            if let Some(road) = self.recent.find(|road| named.names(road)) {
                return Ok(Some(road));
            }
            let Some(road) = named.read(&*self.store).map_err(history_read_failed)? else {
                return Ok(None);
            };
            let road = Arc::new(road);
            METRICS.history_reads_stored.fetch_add(1, Relaxed);
            if road.number < self.next {
                self.recent.keep(road.clone());
            }
            Ok(Some(road))
        });
        self.recent.read(named, &reading);
        road.clone().map(|road| road.filter(held))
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

type Reading = Arc<OnceLock<HistoryRead<Arc<Road>>>>;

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

fn log_history_error(e: impl std::fmt::Display) {
    error!(error = %e, "reading the road history");
}

fn history_read_failed(e: impl std::fmt::Display) -> HistoryReadError {
    log_history_error(e);
    HistoryReadError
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
    match runtime.block_on(startup::run()) {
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
    let recorded = recorder.map_or(Ok(true), |r| r.wait_recorded_until(deadline));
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
    while rpc.chain().saves.running.is_some() {
        if !save_done(rpc, deadline).await {
            let road = rpc.chain().next - 1;
            warn!(road, "stopping before the running save finished");
            return Ok(());
        }
        rpc.chain_mut().finish_save(true)?;
    }
    {
        let mut chain = rpc.chain_mut();
        if chain.store.is_none() || chain.next <= chain.saves.saved + 1 {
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
    while rpc.chain().saves.running.is_some() {
        save_done(rpc, None).await;
        rpc.chain_mut().finish_save(true)?;
    }
    Ok(())
}

/// Waits for a running save to finish, or until `deadline`, without holding
/// the chain from RPC readers, so that joining it then takes no time.
async fn save_done(rpc: &Rpc<Chain>, deadline: Option<Instant>) -> bool {
    while rpc.chain().saves.writing() {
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
        let tls_rpk = match &v["tls_rpk"] {
            Value::Null => None,
            Value::String(s) if !s.is_empty() => {
                Some(hex::decode(s).map_err(|_| invalid("bad tls_rpk hex"))?)
            }
            _ => return Err(invalid("tls_rpk must be a non-empty hex string")),
        };
        peers.push(Peer {
            node_key: key(&v["node_key"], "node:ed25519:public:")?,
            address: v["address"]
                .as_str()
                .ok_or_else(|| invalid("validator without address"))?
                .to_owned(),
            tls_rpk,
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
        // Select the highest valid serial per scheme from startup config.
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
    if tls::enabled() {
        let local = tls::Identity::from_seed(seed, tls::sig_alg())?;
        async fn open_plane(
            address: &str,
            plane: Plane,
            local: &tls::Identity,
            pin: Option<&[u8]>,
            seed: &[u8; 32],
        ) -> Result<(
            seth_p2p::secret::SecretConnection<tls::Io>,
            seth_p2p::handshake::Peer,
            Vec<u8>,
        )> {
            let (conn, rpk) = tls::connect(tcp::dial(address).await?, plane, local, pin).await?;
            let (conn, remote) = handshake_over(conn, seed, None).await?;
            Ok((conn, remote, rpk))
        }
        // The bulk and sync connections name their control connection by challenge
        // and pin the exact ML-DSA raw public key authenticated on control.
        let (conn, bulk, sync) = tokio::time::timeout(DIAL_TIMEOUT, async {
            let (mut conn, remote, peer_rpk) = open_plane(
                &peer.address,
                Plane::Control,
                &local,
                peer.tls_rpk.as_deref(),
                seed,
            )
            .await?;
            if remote.node_key != peer.node_key {
                return Err(invalid("peer has a different node key"));
            }
            // The peer says when it waits for the bulk and sync connections.
            conn.reader.read_sized(1).await?;
            let (mut bulk, same_bulk, _) =
                open_plane(&peer.address, Plane::Bulk, &local, Some(&peer_rpk), seed).await?;
            if same_bulk.node_key != peer.node_key {
                return Err(invalid("peer has a different node key"));
            }
            bulk.writer.write_sized(&conn.challenge).await?;
            bulk.writer.flush().await?;
            let (mut sync, same_sync, _) =
                open_plane(&peer.address, Plane::Sync, &local, Some(&peer_rpk), seed).await?;
            if same_sync.node_key != peer.node_key {
                return Err(invalid("peer has a different node key"));
            }
            sync.writer.write_sized(&conn.challenge).await?;
            sync.writer.flush().await?;
            Ok::<_, Error>((conn, bulk, sync))
        })
        .await
        .map_err(timed_out)??;
        let run = tokio::spawn(async move {
            let _ = run
                .run_three_planes(
                    (conn.reader, conn.writer),
                    (bulk.reader, bulk.writer),
                    (sync.reader, sync.writer),
                    &BULK_KINDS,
                    &SYNC_KINDS,
                )
                .await;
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
mod tests;
