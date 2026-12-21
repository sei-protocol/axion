//! Prometheus metrics in the text format, served on `--metrics ADDR` at
//! `/metrics`, beside `/healthz` and `/readyz` probes.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use seth_executor::{Path, Rejected, Rejection, RECOVERED};
use seth_ordering::{Removal, Removed};
use seth_validator::node::{Heard, Node};
use seth_validator::stats::{Actor, LockTimes, Signed, Stats};

use crate::hosts::Hosts;
use crate::recorder::Recorder;
use crate::threads::{ThreadCpu, POOLS};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::runtime::Handle;
use tokio::sync::Semaphore;

/// How far behind wall-clock time the last executed road may be for
/// `/readyz` to answer that the follower is in sync.
const READY_LAG: Duration = Duration::from_secs(60);

/// How long the follower must have waited for a road its peer has not sent
/// for `/readyz` to take it to be at the tip of a chain that has stopped.
const IDLE_AT_TIP: Duration = Duration::from_secs(10);

/// The commit this binary was built from, which image builds pass in
/// `GIT_SHA`.
const COMMIT: &str = match option_env!("GIT_SHA") {
    Some(sha) => sha,
    None => "unknown",
};

pub struct Metrics {
    pub next_road: AtomicU64,
    pub checked_road: AtomicU64,
    /// The timestamp, in Unix seconds, of the last road executed.
    pub head_time: AtomicU64,
    /// When, in Unix seconds, the follower began waiting for a road its
    /// peer has not sent, or 0 while it has one.
    pub idle_since: AtomicU64,
    /// The next road, once every validator has skipped over it, or 0.
    pub unserved_road: AtomicU64,
    /// The validators a follower has a connection open with, or 0 while it
    /// has none.
    pub peers: AtomicU64,
    pub roads: AtomicU64,
    pub execute_nanos: AtomicU64,
    pub saves: AtomicU64,
    pub save_nanos: AtomicU64,
    pub repairs: AtomicU64,
    pub record_nanos: AtomicU64,
    pub record_roads: AtomicU64,
    pub record_bytes: AtomicU64,
    pub record_syncs: AtomicU64,
    pub record_sync_nanos: AtomicU64,
    /// Time merging the history's index tables, beside recording.
    pub record_merge_nanos: AtomicU64,
    /// Time pushing roads waited for room in the recorder's queue.
    pub record_wait_nanos: AtomicU64,
    /// Time indexing recorded roads' transactions, apart from recording.
    pub record_index_nanos: AtomicU64,
    pub history_unindexed_roads: AtomicU64,
    pub history_index_tables: AtomicU64,
    pub history_merge_keys: AtomicU64,
    pub history_merge_late_roads: AtomicU64,
    pub history_merges_late: AtomicU64,
    pub history_prune_roads: AtomicU64,
    /// RPC reads of recorded roads served from the recent ones kept decoded,
    /// and those read from the history instead.
    pub history_reads_kept: AtomicU64,
    pub history_reads_stored: AtomicU64,
    pub commit_nanos: AtomicU64,
    /// Time decoding roads' transactions, and waiting for an AppQC before
    /// executing further.
    pub decode_nanos: AtomicU64,
    pub app_qc_wait_nanos: AtomicU64,
    /// Time executing, sealing and applying roads, each stage on its own.
    pub plan_nanos: AtomicU64,
    pub seal_nanos: AtomicU64,
    pub apply_nanos: AtomicU64,
    /// Time decoding waited for its next road: for consensus to finalise it,
    /// or for its lane blocks once it had.
    pub decode_road_wait_nanos: AtomicU64,
    pub decode_blocks_wait_nanos: AtomicU64,
    /// Time decoding waited for room for a decoded road.
    pub decode_room_wait_nanos: AtomicU64,
    /// Time the next road's plan waited for the seal beside it, and the
    /// seal for that plan.
    pub plan_seal_wait_nanos: AtomicU64,
    pub seal_plan_wait_nanos: AtomicU64,
    /// Time the recorder waited for roads to record.
    pub record_input_wait_nanos: AtomicU64,
    /// Time each [`Step`] of the road loop took.
    pub step_nanos: [AtomicU64; STEPS.len()],
    pub peer_switches: AtomicU64,
    /// AppQCs received for roads not executed yet.
    pub app_qcs_queued: AtomicU64,
    /// The threads in the pool that seals roads.
    pub seal_threads: AtomicU64,
    /// The threads in the pool that recovers the senders of roads ahead.
    pub recover_threads: AtomicU64,
    /// Submitted transactions refused, and the time spent checking them.
    pub refused: AtomicU64,
    pub refuse_nanos: AtomicU64,
    /// Transactions executed and the gas they used.
    pub txs: AtomicU64,
    pub gas: AtomicU64,
    /// State rows written, and base rows deleted, since the last save started.
    pub held_rows: AtomicU64,
    pub held_deleted: AtomicU64,
    /// Senders of admitted transactions a road's decode took, and those
    /// dropped before any did.
    pub senders_taken: AtomicU64,
    pub senders_dropped: AtomicU64,
    /// Transactions roads rejected without running them, by reason, in the
    /// order of [`Rejection::ALL`].
    pub rejected: [AtomicU64; Rejection::ALL.len()],
    /// Transactions the canonical order left out of roads, by reason, in the
    /// order of [`Removal::ALL`].
    pub removed: [AtomicU64; Removal::ALL.len()],
    /// Bytes on disk by store, and free and in all on the `--data` volume,
    /// as last sampled.
    pub disk: Mutex<Vec<(&'static str, u64)>>,
    pub disk_free: AtomicU64,
    pub disk_size: AtomicU64,
    /// CPU time of the process's threads by pool, as last sampled.
    pub thread_cpu: ThreadCpu,
    /// Seconds from creating each lane block to executing its road.
    pub execute_latency: Latency,
    /// The committee member, when the follower runs as one.
    pub validator: OnceLock<Arc<Node>>,
    /// The history recorder, when the follower keeps one.
    pub recorder: OnceLock<Weak<Recorder>>,
    /// What the node's flags give it to do, once they are read.
    pub duty: OnceLock<Duty>,
}

/// A node's `--role`, or `none`, and the latest roads of history it keeps.
pub struct Duty {
    pub role: &'static str,
    pub history: u64,
}

pub static METRICS: Metrics = Metrics::new();

/// The steps of the loop that executes roads one at a time.
#[derive(Clone, Copy)]
pub enum Step {
    /// Waiting for an AppQC to check roads against.
    AppQc,
    /// Waiting for a decoded road.
    Input,
    /// Executing a road no seal overlapped.
    Plan,
    /// Hashing a road, beside the next road's execution.
    Seal,
    /// Applying a sealed road to the chain.
    Extend,
    /// Handing a road to RPC and the recorder.
    Record,
    /// Starting saves and snapshots.
    Save,
}

const STEPS: [(Step, &str); 7] = [
    (Step::AppQc, "app_qc"),
    (Step::Input, "input"),
    (Step::Plan, "plan"),
    (Step::Seal, "seal"),
    (Step::Extend, "extend"),
    (Step::Record, "record"),
    (Step::Save, "save"),
];

/// Times the road loop's steps, each from where the last one ended.
pub struct Lap(Instant);

impl Lap {
    pub fn start() -> Self {
        Self(Instant::now())
    }

    /// Counts the time since the last step ended as `step`'s.
    pub fn step(&mut self, step: Step) {
        let now = Instant::now();
        Metrics::add_nanos(&METRICS.step_nanos[step as usize], now - self.0);
        self.0 = now;
    }
}

/// Upper bounds, in seconds, of the [`Latency`] buckets: sei-chain's
/// `exp(0.001, 1.5, 30)`, computed as Prometheus's `ExponentialBuckets` does.
const LATENCY_BOUNDS: [f64; 30] = {
    let (mut bounds, mut bound, mut i) = ([0.0; 30], 0.001, 0);
    while i < bounds.len() {
        bounds[i] = bound;
        bound *= 1.5;
        i += 1;
    }
    bounds
};

/// Seconds from the creation of each lane block to the execution of the road
/// that orders it, as seid's `tendermint_internal_autobahn_data_latency`
/// with `resource="blocks"` and `stage="execute"`.
pub struct Latency {
    /// Observations by the first bound at or above them, then those above all.
    buckets: [AtomicU64; LATENCY_BOUNDS.len() + 1],
    /// The sum of the observations, as `f64` bits.
    sum: AtomicU64,
}

impl Latency {
    const fn new() -> Self {
        Self {
            buckets: [const { AtomicU64::new(0) }; LATENCY_BOUNDS.len() + 1],
            sum: AtomicU64::new(0),
        }
    }

    /// Observes lane blocks created at `created` and executed at `now`, both
    /// since the Unix epoch.
    pub fn observe(&self, created: &[Duration], now: Duration) {
        for &created in created {
            let seconds = go_seconds(now.as_nanos() as i128 - created.as_nanos() as i128);
            let bucket = LATENCY_BOUNDS.partition_point(|&bound| bound < seconds);
            self.buckets[bucket].fetch_add(1, Relaxed);
            let add = |sum| Some((f64::from_bits(sum) + seconds).to_bits());
            let _ = self.sum.try_update(Relaxed, Relaxed, add);
        }
    }

    fn rows(&self) -> String {
        let name = "seth_follow_latency_seconds";
        let labels = r#"resource="blocks",stage="execute""#;
        let mut out = format!(
            "# HELP {name} Seconds from creating each lane block to executing the road that orders it.\n\
             # TYPE {name} histogram\n"
        );
        let mut count = 0;
        for (bucket, n) in self.buckets.iter().enumerate() {
            count += n.load(Relaxed);
            let le = LATENCY_BOUNDS
                .get(bucket)
                .map_or("+Inf".into(), f64::to_string);
            out += &format!("{name}_bucket{{{labels},le=\"{le}\"}} {count}\n");
        }
        let sum = f64::from_bits(self.sum.load(Relaxed));
        out += &format!("{name}_sum{{{labels}}} {sum}\n{name}_count{{{labels}}} {count}\n");
        out
    }
}

/// `nanos` in seconds as Go's `time.Duration.Seconds` gives them, after
/// `time.Time.Sub` saturates them.
fn go_seconds(nanos: i128) -> f64 {
    let nanos = nanos.clamp(i64::MIN.into(), i64::MAX.into()) as i64;
    (nanos / 1_000_000_000) as f64 + (nanos % 1_000_000_000) as f64 / 1e9
}

impl Metrics {
    const fn new() -> Self {
        Self {
            next_road: AtomicU64::new(0),
            checked_road: AtomicU64::new(0),
            head_time: AtomicU64::new(0),
            idle_since: AtomicU64::new(0),
            unserved_road: AtomicU64::new(0),
            peers: AtomicU64::new(0),
            roads: AtomicU64::new(0),
            execute_nanos: AtomicU64::new(0),
            saves: AtomicU64::new(0),
            save_nanos: AtomicU64::new(0),
            repairs: AtomicU64::new(0),
            record_nanos: AtomicU64::new(0),
            record_roads: AtomicU64::new(0),
            record_bytes: AtomicU64::new(0),
            record_syncs: AtomicU64::new(0),
            record_sync_nanos: AtomicU64::new(0),
            record_merge_nanos: AtomicU64::new(0),
            record_wait_nanos: AtomicU64::new(0),
            record_index_nanos: AtomicU64::new(0),
            history_unindexed_roads: AtomicU64::new(0),
            history_index_tables: AtomicU64::new(0),
            history_merge_keys: AtomicU64::new(0),
            history_merge_late_roads: AtomicU64::new(0),
            history_merges_late: AtomicU64::new(0),
            history_prune_roads: AtomicU64::new(0),
            history_reads_kept: AtomicU64::new(0),
            history_reads_stored: AtomicU64::new(0),
            commit_nanos: AtomicU64::new(0),
            decode_nanos: AtomicU64::new(0),
            app_qc_wait_nanos: AtomicU64::new(0),
            plan_nanos: AtomicU64::new(0),
            seal_nanos: AtomicU64::new(0),
            apply_nanos: AtomicU64::new(0),
            decode_road_wait_nanos: AtomicU64::new(0),
            decode_blocks_wait_nanos: AtomicU64::new(0),
            decode_room_wait_nanos: AtomicU64::new(0),
            plan_seal_wait_nanos: AtomicU64::new(0),
            seal_plan_wait_nanos: AtomicU64::new(0),
            record_input_wait_nanos: AtomicU64::new(0),
            step_nanos: [const { AtomicU64::new(0) }; STEPS.len()],
            peer_switches: AtomicU64::new(0),
            app_qcs_queued: AtomicU64::new(0),
            refused: AtomicU64::new(0),
            refuse_nanos: AtomicU64::new(0),
            txs: AtomicU64::new(0),
            gas: AtomicU64::new(0),
            held_rows: AtomicU64::new(0),
            held_deleted: AtomicU64::new(0),
            senders_taken: AtomicU64::new(0),
            senders_dropped: AtomicU64::new(0),
            rejected: [const { AtomicU64::new(0) }; Rejection::ALL.len()],
            removed: [const { AtomicU64::new(0) }; Removal::ALL.len()],
            seal_threads: AtomicU64::new(0),
            recover_threads: AtomicU64::new(0),
            disk: Mutex::new(Vec::new()),
            disk_free: AtomicU64::new(0),
            disk_size: AtomicU64::new(0),
            thread_cpu: ThreadCpu::new(),
            execute_latency: Latency::new(),
            validator: OnceLock::new(),
            recorder: OnceLock::new(),
            duty: OnceLock::new(),
        }
    }

    pub fn add_nanos(counter: &AtomicU64, d: Duration) {
        counter.fetch_add(d.as_nanos().try_into().unwrap_or(u64::MAX), Relaxed);
    }

    /// Whether the follower is in sync at `now`, in Unix seconds: it
    /// executed a road within [`READY_LAG`], or has waited [`IDLE_AT_TIP`]
    /// for one its peer has not sent, some validator still serves its next
    /// road, and AppQCs check its roads within `keep` of the next one.
    pub fn ready(&self, now: u64, keep: u64) -> bool {
        let (head, idle) = (self.head_time.load(Relaxed), self.idle_since.load(Relaxed));
        let (next, checked) = (
            self.next_road.load(Relaxed),
            self.checked_road.load(Relaxed),
        );
        let fresh = now.saturating_sub(head) <= READY_LAG.as_secs();
        let at_tip = idle != 0 && now.saturating_sub(idle) >= IDLE_AT_TIP.as_secs();
        let served = self.unserved_road.load(Relaxed) == 0;
        head != 0 && (fresh || at_tip) && served && next.saturating_sub(checked + 1) < keep
    }

    /// Counts an admitted sender a road's decode took.
    pub fn sender_taken(&self) {
        self.senders_taken.fetch_add(1, Relaxed);
    }

    /// Counts the transactions a road rejected without running them.
    pub fn rejected(&self, rejected: &[Rejected]) {
        for tx in rejected {
            self.rejected[tx.refusal.reason() as usize].fetch_add(1, Relaxed);
        }
    }

    /// Counts the transactions the canonical order left out of a road.
    pub fn removed(&self, removed: &Removed) {
        for (counter, &count) in self.removed.iter().zip(removed) {
            if count != 0 {
                counter.fetch_add(count, Relaxed);
            }
        }
    }

    /// Counts an admitted sender dropped before a road's decode took it.
    pub fn sender_dropped(&self) {
        self.senders_dropped.fetch_add(1, Relaxed);
    }

    /// Counts a transaction submitted at `started` and refused.
    pub fn refused(&self, started: Instant) {
        self.refused.fetch_add(1, Relaxed);
        Self::add_nanos(&self.refuse_nanos, started.elapsed());
    }

    fn render(&self) -> String {
        let seconds = |c: &AtomicU64| c.load(Relaxed) as f64 / 1e9;
        let rows: [(&str, &str, &str, f64); 38] = [
            (
                "next_road",
                "gauge",
                "The next road to execute.",
                self.next_road.load(Relaxed) as f64,
            ),
            (
                "checked_road",
                "gauge",
                "The last road whose app hash an AppQC confirmed.",
                self.checked_road.load(Relaxed) as f64,
            ),
            (
                "unserved_road",
                "gauge",
                "The next road, once every validator has skipped over it; 0 otherwise.",
                self.unserved_road.load(Relaxed) as f64,
            ),
            (
                "roads_total",
                "counter",
                "Roads executed.",
                self.roads.load(Relaxed) as f64,
            ),
            (
                "execute_seconds_total",
                "counter",
                "Time spent executing roads.",
                seconds(&self.execute_nanos),
            ),
            (
                "txs_total",
                "counter",
                "Transactions executed.",
                self.txs.load(Relaxed) as f64,
            ),
            (
                "gas_total",
                "counter",
                "Gas used by the transactions executed.",
                self.gas.load(Relaxed) as f64,
            ),
            (
                "held_rows",
                "gauge",
                "State rows written since the last save started.",
                self.held_rows.load(Relaxed) as f64,
            ),
            (
                "held_deleted_rows",
                "gauge",
                "Saved state rows deleted since the last save started.",
                self.held_deleted.load(Relaxed) as f64,
            ),
            (
                "saves_total",
                "counter",
                "Saves of the state to --data.",
                self.saves.load(Relaxed) as f64,
            ),
            (
                "save_seconds_total",
                "counter",
                "Time spent saving the state, beside execution.",
                seconds(&self.save_nanos),
            ),
            (
                "repairs_total",
                "counter",
                "Full repairs of a database on opening, after a crash without its saved allocator state.",
                self.repairs.load(Relaxed) as f64,
            ),
            (
                "record_seconds_total",
                "counter",
                "Time spent recording executed roads for the RPC.",
                seconds(&self.record_nanos),
            ),
            (
                "record_roads_total",
                "counter",
                "Roads recorded into the history.",
                self.record_roads.load(Relaxed) as f64,
            ),
            (
                "record_bytes_total",
                "counter",
                "Encoded bytes of the roads recorded into the history.",
                self.record_bytes.load(Relaxed) as f64,
            ),
            (
                "record_syncs_total",
                "counter",
                "Times the recorder made the history durable.",
                self.record_syncs.load(Relaxed) as f64,
            ),
            (
                "record_sync_seconds_total",
                "counter",
                "Time spent making recorded roads durable.",
                seconds(&self.record_sync_nanos),
            ),
            (
                "record_merge_seconds_total",
                "counter",
                "Time spent merging the history's index tables.",
                seconds(&self.record_merge_nanos),
            ),
            (
                "record_wait_seconds_total",
                "counter",
                "Time execution waited for room in the recorder's queue.",
                seconds(&self.record_wait_nanos),
            ),
            (
                "record_index_seconds_total",
                "counter",
                "Time spent indexing recorded roads' transactions.",
                seconds(&self.record_index_nanos),
            ),
            (
                "history_unindexed_roads",
                "gauge",
                "Recorded roads whose transactions are not indexed yet.",
                self.history_unindexed_roads.load(Relaxed) as f64,
            ),
            (
                "history_index_tables",
                "gauge",
                "Index tables a lookup of a transaction reads.",
                self.history_index_tables.load(Relaxed) as f64,
            ),
            (
                "history_merge_keys",
                "gauge",
                "Index keys the merges of index tables in progress have left to copy.",
                self.history_merge_keys.load(Relaxed) as f64,
            ),
            (
                "history_merge_late_roads",
                "gauge",
                "Roads the latest merge in progress is past the next of its tier being due.",
                self.history_merge_late_roads.load(Relaxed) as f64,
            ),
            (
                "history_merges_late_total",
                "counter",
                "Merges of index tables that finished after the next of their tier was due.",
                self.history_merges_late.load(Relaxed) as f64,
            ),
            (
                "history_prune_roads",
                "gauge",
                "Roads before the kept ones the history still holds, dropped a few per road recorded.",
                self.history_prune_roads.load(Relaxed) as f64,
            ),
            (
                "history_reads_kept_total",
                "counter",
                "RPC reads of recorded roads served from the recent roads kept decoded.",
                self.history_reads_kept.load(Relaxed) as f64,
            ),
            (
                "history_reads_stored_total",
                "counter",
                "RPC reads of recorded roads that read the history.",
                self.history_reads_stored.load(Relaxed) as f64,
            ),
            (
                "commit_seconds_total",
                "counter",
                "Time spent applying executed roads to the state and hashing it.",
                seconds(&self.commit_nanos),
            ),
            (
                "decode_seconds_total",
                "counter",
                "Time decoding roads' transactions and recovering their senders.",
                seconds(&self.decode_nanos),
            ),
            (
                "app_qc_wait_seconds_total",
                "counter",
                "Time execution waited for an AppQC to check roads against.",
                seconds(&self.app_qc_wait_nanos),
            ),
            (
                "plan_seconds_total",
                "counter",
                "Time executing roads' transactions, before sealing.",
                seconds(&self.plan_nanos),
            ),
            (
                "seal_seconds_total",
                "counter",
                "Time hashing executed roads, which overlaps the next road's execution.",
                seconds(&self.seal_nanos),
            ),
            (
                "apply_seconds_total",
                "counter",
                "Time applying sealed roads to the state.",
                seconds(&self.apply_nanos),
            ),
            (
                "app_qcs_queued",
                "gauge",
                "AppQCs received for roads not executed yet.",
                self.app_qcs_queued.load(Relaxed) as f64,
            ),
            (
                "peer_switches_total",
                "counter",
                "Times the follower left a validator for the next one.",
                self.peer_switches.load(Relaxed) as f64,
            ),
            (
                "refused_total",
                "counter",
                "Submitted transactions refused.",
                self.refused.load(Relaxed) as f64,
            ),
            (
                "refuse_seconds_total",
                "counter",
                "Time from taking a submitted transaction, decoding included, to refusing it.",
                seconds(&self.refuse_nanos),
            ),
        ];
        let mut out = String::new();
        for (name, kind, help, value) in rows {
            out += &format!(
                "# HELP seth_follow_{name} {help}\n# TYPE seth_follow_{name} {kind}\nseth_follow_{name} {value}\n"
            );
        }
        out += &self.execute_latency.rows();
        out += &build_rows(self.duty.get());
        out += &self.thread_rows();
        out += &actor_rows();
        out += &recovery_rows();
        out += &self.wait_rows();
        if let Some(calls) = seth_rpc::CALLS.get() {
            out += &rpc_rows(calls);
            out += &log_rows(&seth_rpc::LOGS);
        }
        out += &self.sender_rows();
        out += &self.rejected_rows();
        out += &self.disk_rows();
        if let Some(recorder) = self.recorder.get().and_then(Weak::upgrade) {
            out += &recorder_rows(&recorder);
        }
        if let Some(node) = self.validator.get() {
            out += &validator_rows(node);
        }
        out
    }

    /// The admitted senders a road's decode took, and those dropped first.
    fn sender_rows(&self) -> String {
        format!(
            "# HELP seth_follow_admitted_senders_total Senders of admitted transactions, \
             by whether a road's decode took them or they were dropped first.\n\
             # TYPE seth_follow_admitted_senders_total counter\n\
             seth_follow_admitted_senders_total{{outcome=\"taken\"}} {}\n\
             seth_follow_admitted_senders_total{{outcome=\"dropped\"}} {}\n",
            self.senders_taken.load(Relaxed),
            self.senders_dropped.load(Relaxed),
        )
    }

    /// The time each pipeline stage waited for its input and for room
    /// downstream, then the time each step of the road loop took.
    fn wait_rows(&self) -> String {
        let seconds = |c: &AtomicU64| c.load(Relaxed) as f64 / 1e9;
        let waits = [
            ("decode", "road", &self.decode_road_wait_nanos),
            ("decode", "blocks", &self.decode_blocks_wait_nanos),
            ("decode", "room", &self.decode_room_wait_nanos),
            ("execute", "input", &self.step_nanos[Step::Input as usize]),
            ("execute", "app_qc", &self.step_nanos[Step::AppQc as usize]),
            ("execute", "room", &self.record_wait_nanos),
            ("plan", "room", &self.plan_seal_wait_nanos),
            ("seal", "input", &self.seal_plan_wait_nanos),
            ("record", "input", &self.record_input_wait_nanos),
        ];
        let mut out = String::from(
            "# HELP seth_follow_stage_wait_seconds_total Time a pipeline stage waited, \
             for its input (a road from consensus, its lane blocks, an AppQC) or for room \
             downstream.\n# TYPE seth_follow_stage_wait_seconds_total counter\n",
        );
        for (stage, on, nanos) in waits {
            out += &format!(
                "seth_follow_stage_wait_seconds_total{{stage=\"{stage}\",on=\"{on}\"}} {}\n",
                seconds(nanos)
            );
        }
        out += "# HELP seth_follow_road_loop_seconds_total Time the loop that executes roads \
                one at a time spent in each step; the steps add up to its running time.\n\
                # TYPE seth_follow_road_loop_seconds_total counter\n";
        for (step, label) in STEPS {
            out += &format!(
                "seth_follow_road_loop_seconds_total{{step=\"{label}\"}} {}\n",
                seconds(&self.step_nanos[step as usize])
            );
        }
        out
    }

    /// The transactions roads rejected or the canonical order left out, by
    /// reason. A reason both give is one row.
    fn rejected_rows(&self) -> String {
        let rejected = Rejection::ALL.iter().map(|r| r.label()).zip(&self.rejected);
        let removed = Removal::ALL.iter().map(|r| r.label()).zip(&self.removed);
        let mut rows: Vec<(&str, u64)> = Vec::new();
        for (label, count) in rejected.chain(removed) {
            let count = count.load(Relaxed);
            match rows.iter_mut().find(|(l, _)| *l == label) {
                Some(row) => row.1 += count,
                None => rows.push((label, count)),
            }
        }
        let mut out = "# HELP seth_follow_txs_rejected_total Transactions roads rejected \
                       without running them or left out by the canonical order, by reason.\n\
                       # TYPE seth_follow_txs_rejected_total counter\n"
            .to_owned();
        for (label, count) in rows {
            out += &format!("seth_follow_txs_rejected_total{{reason=\"{label}\"}} {count}\n");
        }
        out
    }

    /// The stores' bytes on disk and the `--data` volume's space, once sampled.
    fn disk_rows(&self) -> String {
        let disk = self.disk.lock().unwrap_or_else(|e| e.into_inner());
        if disk.is_empty() {
            return String::new();
        }
        let mut out = String::from(
            "# HELP seth_follow_disk_bytes Bytes a store holds on disk.\n\
             # TYPE seth_follow_disk_bytes gauge\n",
        );
        for (store, bytes) in disk.iter() {
            out += &format!("seth_follow_disk_bytes{{store=\"{store}\"}} {bytes}\n");
        }
        let size = self.disk_size.load(Relaxed);
        if size > 0 {
            out += &format!(
                "# HELP seth_follow_disk_free_bytes Bytes free to the follower on the --data volume.\n\
                 # TYPE seth_follow_disk_free_bytes gauge\n\
                 seth_follow_disk_free_bytes {}\n\
                 # HELP seth_follow_disk_size_bytes Bytes in all on the --data volume.\n\
                 # TYPE seth_follow_disk_size_bytes gauge\n\
                 seth_follow_disk_size_bytes {size}\n",
                self.disk_free.load(Relaxed),
            );
        }
        out
    }

    /// The CPUs the process may use against the threads that compete for them.
    fn thread_rows(&self) -> String {
        let cpus = crate::cpus::budget();
        let tokio = Handle::try_current().map_or(0, |h| h.metrics().num_workers());
        let mut out = format!(
            "# HELP seth_follow_cpus CPUs the process sizes its pools from: \
             SETH_CPUS, else the fewer of its affinity and its cgroup's CPU quota.\n\
             # TYPE seth_follow_cpus gauge\nseth_follow_cpus {cpus}\n\
             # HELP seth_follow_threads Threads in each pool.\n\
             # TYPE seth_follow_threads gauge\n"
        );
        for (pool, threads) in [
            ("exec", rayon::current_num_threads()),
            ("seal", self.seal_threads.load(Relaxed) as usize),
            ("recover", self.recover_threads.load(Relaxed) as usize),
            ("tokio", tokio),
        ] {
            out += &format!("seth_follow_threads{{pool=\"{pool}\"}} {threads}\n");
        }
        out += "# HELP seth_follow_thread_cpu_seconds_total CPU time the process's threads \
                 have run, by pool.\n\
                 # TYPE seth_follow_thread_cpu_seconds_total counter\n";
        let seconds = self
            .thread_cpu
            .sample(std::path::Path::new("/proc/self/task"));
        for (pool, seconds) in POOLS.iter().zip(seconds) {
            out += &format!("seth_follow_thread_cpu_seconds_total{{pool=\"{pool}\"}} {seconds}\n");
        }
        for (name, help, value) in process() {
            out += &format!(
                "# HELP seth_follow_process_{name} {help}\n\
                 # TYPE seth_follow_process_{name} gauge\nseth_follow_process_{name} {value}\n"
            );
        }
        out
    }
}

/// The process's threads, resident memory and open files, as far as `/proc`
/// says, read at scrape time.
fn process() -> Vec<(&'static str, &'static str, u64)> {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let field = |name: &str| {
        let line = status.lines().find_map(|l| l.strip_prefix(name))?;
        line.split_whitespace().next()?.parse::<u64>().ok()
    };
    let limits = std::fs::read_to_string("/proc/self/limits").unwrap_or_default();
    let max_fds = limits
        .lines()
        .find_map(|l| l.strip_prefix("Max open files"))
        .and_then(|l| l.split_whitespace().next()?.parse().ok());
    // Reading the directory holds one more open, which isn't counted.
    let fds = std::fs::read_dir("/proc/self/fd").map(|d| d.count().saturating_sub(1) as u64);
    [
        ("threads", "Threads in the process.", field("Threads:")),
        (
            "resident_bytes",
            "Memory the process holds resident.",
            field("VmRSS:").map(|kib| kib << 10),
        ),
        ("open_fds", "Files the process holds open.", fds.ok()),
        (
            "max_fds",
            "The most files the process may hold open.",
            max_fds,
        ),
    ]
    .into_iter()
    .filter_map(|(name, help, value)| Some((name, help, value?)))
    .collect()
}

/// Transaction senders recovered on each path, and the time recovering them took.
fn recovery_rows() -> String {
    const PATHS: [(Path, &str); 4] = [
        (Path::Admission, "admission"),
        (Path::Follow, "follow"),
        (Path::Block, "block"),
        (Path::Rpc, "rpc"),
    ];
    let mut out = String::from(
        "# HELP seth_follow_recoveries_total Transaction senders recovered, by path.\n\
         # TYPE seth_follow_recoveries_total counter\n",
    );
    for (path, label) in PATHS {
        let count = RECOVERED[path as usize].count.load(Relaxed);
        out += &format!("seth_follow_recoveries_total{{path=\"{label}\"}} {count}\n");
    }
    out +=
        "# HELP seth_follow_recover_seconds_total Time recovering transaction senders, by path.\n\
            # TYPE seth_follow_recover_seconds_total counter\n";
    for (path, label) in PATHS {
        let seconds = RECOVERED[path as usize].nanos.load(Relaxed) as f64 / 1e9;
        out += &format!("seth_follow_recover_seconds_total{{path=\"{label}\"}} {seconds}\n");
    }
    #[cfg(feature = "pq")]
    {
        let (verifies, nanos) = seth_sip5::auth::verified_so_far();
        out += &format!(
            "# HELP seth_follow_pq_verifies_total SIP-5 account signatures verified.\n\
         # TYPE seth_follow_pq_verifies_total counter\n\
         seth_follow_pq_verifies_total {verifies}\n\
         # HELP seth_follow_pq_verify_seconds_total Time verifying SIP-5 account signatures.\n\
         # TYPE seth_follow_pq_verify_seconds_total counter\n\
         seth_follow_pq_verify_seconds_total {}\n",
            nanos as f64 / 1e9
        );
    }
    out
}

/// The load on the RPC server, then the calls answered on each method
/// called so far, the errors among them and the time they took.
fn rpc_rows(calls: &seth_rpc::Calls) -> String {
    let called: Vec<_> = calls
        .iter()
        .filter(|(_, c)| c.calls.load(Relaxed) > 0)
        .collect();
    let mut out = format!(
        "# HELP seth_follow_rpc_in_flight RPC calls started and not yet answered.\n\
         # TYPE seth_follow_rpc_in_flight gauge\n\
         seth_follow_rpc_in_flight {}\n\
         # HELP seth_follow_rpc_subscriptions RPC subscriptions open.\n\
         # TYPE seth_follow_rpc_subscriptions gauge\n\
         seth_follow_rpc_subscriptions {}\n\
         # HELP seth_follow_rpc_connections_limit HTTP requests and WebSocket connections the RPC serves at once.\n\
         # TYPE seth_follow_rpc_connections_limit gauge\n\
         seth_follow_rpc_connections_limit {}\n\
         # HELP seth_follow_rpc_connections HTTP requests and WebSocket connections the RPC is serving, against its limit.\n\
         # TYPE seth_follow_rpc_connections gauge\n",
        calls.in_flight(),
        calls.subscriptions(),
        seth_rpc::MAX_CONNECTIONS,
    );
    // Unknown until the first call, rather than read as none.
    if let Some(connections) = calls.connections() {
        out += &format!("seth_follow_rpc_connections {connections}\n");
    }
    let mut series = |name: &str, help: &str, value: &dyn Fn(&seth_rpc::Count) -> f64| {
        out += &format!("# HELP seth_follow_{name} {help}\n# TYPE seth_follow_{name} counter\n");
        for (method, count) in &called {
            out += &format!(
                "seth_follow_{name}{{method=\"{method}\"}} {}\n",
                value(count)
            );
        }
    };
    series("rpc_calls_total", "RPC calls answered, by method.", &|c| {
        c.calls.load(Relaxed) as f64
    });
    series(
        "rpc_errors_total",
        "RPC calls answered with an error, by method.",
        &|c| c.errors.load(Relaxed) as f64,
    );
    series(
        "rpc_seconds_total",
        "Time answering RPC calls, by method.",
        &|c| c.nanos.load(Relaxed) as f64 / 1e9,
    );
    out
}

/// The build and, once the flags are read, the node's role and history.
fn build_rows(duty: Option<&Duty>) -> String {
    let mut out = format!(
        "# HELP seth_follow_build_info The build of this binary and the node's role, in its labels.\n\
         # TYPE seth_follow_build_info gauge\n\
         seth_follow_build_info{{version=\"{}\",commit=\"{COMMIT}\",role=\"{}\"}} 1\n",
        env!("CARGO_PKG_VERSION"),
        duty.map_or("none", |duty| duty.role),
    );
    if let Some(duty) = duty {
        let roads = match duty.history {
            u64::MAX => "+Inf".to_string(),
            roads => roads.to_string(),
        };
        out += &format!(
            "# HELP seth_follow_history_roads The latest roads the history keeps, +Inf for all.\n\
             # TYPE seth_follow_history_roads gauge\n\
             seth_follow_history_roads {roads}\n"
        );
    }
    out
}

/// What the RPC's log queries have scanned, and those it refused.
fn log_rows(logs: &seth_rpc::Logs) -> String {
    format!(
        "# HELP seth_follow_rpc_log_blocks_total Blocks the RPC scanned for logs.\n\
         # TYPE seth_follow_rpc_log_blocks_total counter\n\
         seth_follow_rpc_log_blocks_total {}\n\
         # HELP seth_follow_rpc_logs_examined_total Logs the RPC checked against a filter.\n\
         # TYPE seth_follow_rpc_logs_examined_total counter\n\
         seth_follow_rpc_logs_examined_total {}\n\
         # HELP seth_follow_rpc_logs_matched_total Logs that matched a filter.\n\
         # TYPE seth_follow_rpc_logs_matched_total counter\n\
         seth_follow_rpc_logs_matched_total {}\n\
         # HELP seth_follow_rpc_log_refusals_total Log queries refused, by the limit they passed.\n\
         # TYPE seth_follow_rpc_log_refusals_total counter\n\
         seth_follow_rpc_log_refusals_total{{limit=\"blocks\"}} {}\n\
         seth_follow_rpc_log_refusals_total{{limit=\"logs\"}} {}\n",
        logs.blocks.load(Relaxed),
        logs.examined.load(Relaxed),
        logs.matched.load(Relaxed),
        logs.over_blocks.load(Relaxed),
        logs.over_logs.load(Relaxed),
    )
}

fn recorder_rows(recorder: &Recorder) -> String {
    let (waiting, failed) = recorder.status();
    format!(
        "# HELP seth_follow_record_queue Roads waiting for the recorder to write them.\n\
         # TYPE seth_follow_record_queue gauge\n\
         seth_follow_record_queue {waiting}\n\
         # HELP seth_follow_record_failed Whether recording into the history failed.\n\
         # TYPE seth_follow_record_failed gauge\n\
         seth_follow_record_failed {}\n",
        u8::from(failed)
    )
}

/// The committee member's own work, as `seth_validator_*` series.
pub(crate) fn validator_rows(node: &Node) -> String {
    let s = node.stats();
    let n = |c: &AtomicU64| c.load(Relaxed) as f64;
    let (waiting, admitted) = node.mempool_counts();
    let (senders, sealed, finalised) = node.mempool_depths();
    let (unserved, unserved_bytes) = node.unserved();
    let (epoch, view_road, view) = node.view();
    let (app_road, room) = node.app_progress();
    let rows: [(&str, &str, &str, f64); 28] = [
        ("road", "gauge", "The last road finalised.", n(&s.road)),
        ("epoch", "gauge", "The epoch consensus is in.", epoch as f64),
        (
            "view_road",
            "gauge",
            "The road consensus is deciding.",
            view_road as f64,
        ),
        (
            "view",
            "gauge",
            "The view number consensus is in for its road, 0 until a timeout.",
            view as f64,
        ),
        (
            "mempool_txs",
            "gauge",
            "Transactions waiting in this member's mempool.",
            waiting as f64,
        ),
        (
            "admitted_total",
            "counter",
            "Transactions this member's mempool has taken.",
            admitted as f64,
        ),
        (
            "mempool_senders",
            "gauge",
            "Senders with transactions in this member's mempool.",
            senders as f64,
        ),
        (
            "mempool_sealed_blocks",
            "gauge",
            "This member's lane blocks sealed and not finalised.",
            sealed as f64,
        ),
        (
            "mempool_finalised_txs",
            "gauge",
            "Finalised transactions this member's mempool waits to see executed.",
            finalised as f64,
        ),
        ("roads_total", "counter", "Roads finalised.", n(&s.roads)),
        (
            "app_road",
            "gauge",
            "The first road without an AppQC.",
            app_road as f64,
        ),
        (
            "room",
            "gauge",
            "1 while there is room to finalise another road, 0 while finalising waits for AppQCs.",
            f64::from(u8::from(room)),
        ),
        (
            "app_votes_total",
            "counter",
            "App votes signed for roads this member executed.",
            n(&s.app_votes),
        ),
        (
            "proposals_total",
            "counter",
            "Proposals made as a view's leader.",
            n(&s.proposals),
        ),
        (
            "prepare_votes_total",
            "counter",
            "Prepare votes sent.",
            n(&s.prepare_votes),
        ),
        (
            "commit_votes_total",
            "counter",
            "Commit votes sent.",
            n(&s.commit_votes),
        ),
        (
            "timeout_votes_total",
            "counter",
            "Timeout votes sent.",
            n(&s.timeout_votes),
        ),
        (
            "views_timed_out_total",
            "counter",
            "Views that ran out their timeout; each finalised road ended one view too.",
            n(&s.views_timed_out),
        ),
        (
            "lane_blocks_total",
            "counter",
            "Blocks produced on this member's lane.",
            n(&s.lane_blocks),
        ),
        (
            "lane_blocks_final_total",
            "counter",
            "Blocks of this member's lane that a CommitQC finalised.",
            n(&s.lane_blocks_final),
        ),
        (
            "unserved_roads",
            "gauge",
            "Finalised roads waiting for their lane blocks to be served.",
            unserved as f64,
        ),
        (
            "unserved_bytes",
            "gauge",
            "Encoded size of the lane blocks unserved roads hold.",
            unserved_bytes as f64,
        ),
        (
            "served_unreadable_total",
            "counter",
            "Served road reads that failed, and torn roads dropped at reopen.",
            seth_validator::served::unreadable_roads() as f64,
        ),
        (
            "block_fetches_total",
            "counter",
            "Lane blocks asked of peers.",
            n(&s.fetches),
        ),
        (
            "block_fetch_seconds_total",
            "counter",
            "Time waiting for peers to answer for lane blocks.",
            n(&s.fetch_nanos) / 1e9,
        ),
        (
            "block_fetch_misses_total",
            "counter",
            "Asked lane blocks a peer did not have, or sent unlike their headers.",
            n(&s.fetch_misses),
        ),
        (
            "block_fetch_failures_total",
            "counter",
            "Asked lane blocks that timed out or failed on the connection.",
            n(&s.fetch_failures),
        ),
        (
            "lane_final_seconds_total",
            "counter",
            "Time from producing each finalised lane block to its CommitQC.",
            n(&s.lane_final_nanos) / 1e9,
        ),
    ];
    let mut out = String::new();
    for (name, kind, help, value) in rows {
        out += &format!(
            "# HELP seth_validator_{name} {help}\n# TYPE seth_validator_{name} {kind}\nseth_validator_{name} {value}\n"
        );
    }
    out += &lock_rows("state_lock", "the consensus state lock", &s.state_lock);
    out += &bad_signature_rows(s);
    out + &peer_rows(node.heard())
}

/// Histograms of a lock's sampled wait and hold times.
fn lock_rows(lock: &str, what: &str, times: &LockTimes) -> String {
    let mut out = String::new();
    for (stage, buckets, nanos) in [
        ("wait", &times.wait, &times.wait_nanos),
        ("hold", &times.hold, &times.hold_nanos),
    ] {
        let name = format!("seth_validator_{lock}_{stage}_seconds");
        out += &format!(
            "# HELP {name} Time to {stage} {what}, for one acquisition in 64.\n# TYPE {name} histogram\n"
        );
        let mut count = 0;
        for (bucket, n) in buckets.iter().enumerate() {
            count += n.load(Relaxed);
            let le = LockTimes::bound(bucket);
            let le = if le.is_finite() {
                le.to_string()
            } else {
                "+Inf".into()
            };
            out += &format!("{name}_bucket{{le=\"{le}\"}} {count}\n");
        }
        let sum = nanos.load(Relaxed) as f64 / 1e9;
        out += &format!("{name}_sum {sum}\n{name}_count {count}\n");
    }
    out
}

/// Whether the thread of each actor started in this process still runs.
fn actor_rows() -> String {
    let mut out = String::from(
        "# HELP seth_actor_up Whether the thread of each actor started in this process still runs.\n\
         # TYPE seth_actor_up gauge\n",
    );
    for (actor, up) in Actor::all_up() {
        out += &format!("seth_actor_up{{actor=\"{actor}\"}} {}\n", u8::from(up));
    }
    out
}

/// Peers' failed signatures by class, and the connections closed for them.
fn bad_signature_rows(s: &Stats) -> String {
    let mut out = String::from(
        "# HELP seth_validator_bad_signatures_total Signatures by committee members that failed, in messages peers sent, by class.\n\
         # TYPE seth_validator_bad_signatures_total counter\n",
    );
    for (class, n) in Signed::NAMES.iter().zip(&s.bad_signatures) {
        out += &format!(
            "seth_validator_bad_signatures_total{{class=\"{class}\"}} {}\n",
            n.load(Relaxed)
        );
    }
    out + &format!(
        "# HELP seth_validator_peer_closed_total Peer connections this member closed, by reason.\n\
         # TYPE seth_validator_peer_closed_total counter\n\
         seth_validator_peer_closed_total{{reason=\"bad_signatures\"}} {}\n",
        s.closed_bad_signatures.load(Relaxed)
    )
}

/// What the member has heard from each peer, as `seth_validator_peer_*`
/// series labelled by the peer's key.
fn peer_rows(heard: Vec<([u8; 32], Heard)>) -> String {
    const KINDS: [&str; 5] = [
        "proposal",
        "prepare_vote",
        "commit_vote",
        "timeout_vote",
        "timeout_qc",
    ];
    let mut messages = String::from(
        "# HELP seth_validator_peer_messages_total Consensus messages received from a peer, by kind.\n\
         # TYPE seth_validator_peer_messages_total counter\n",
    );
    let mut connected = String::from(
        "# HELP seth_validator_peer_connected Whether a connection is open with a peer, dialled by either side.\n\
         # TYPE seth_validator_peer_connected gauge\n",
    );
    let mut quiet = String::from(
        "# HELP seth_validator_peer_quiet_seconds Time since a peer's last consensus message.\n\
         # TYPE seth_validator_peer_quiet_seconds gauge\n",
    );
    for (key, h) in heard {
        let peer: String = key.iter().map(|b| format!("{b:02x}")).collect();
        for (kind, n) in KINDS.iter().zip(h.messages) {
            messages += &format!(
                "seth_validator_peer_messages_total{{peer=\"{peer}\",kind=\"{kind}\"}} {n}\n"
            );
        }
        connected += &format!(
            "seth_validator_peer_connected{{peer=\"{peer}\"}} {}\n",
            u8::from(h.connections > 0)
        );
        if let Some(last) = h.last {
            quiet += &format!(
                "seth_validator_peer_quiet_seconds{{peer=\"{peer}\"}} {}\n",
                last.elapsed().as_secs_f64()
            );
        }
    }
    messages + &connected + &quiet
}

/// Connections [`serve`] answers at once.
const CONNECTIONS: usize = 64;
/// Connections [`serve`] answers at once from one host.
const CONNECTIONS_PER_HOST: usize = 8;
/// How long a connection to [`serve`] has to send its request, and then to
/// take the answer.
const EXCHANGE: Duration = Duration::from_secs(5);

/// Answers HTTP requests on `listener`: `/metrics` with the metrics,
/// `/healthz` while the process runs and `/readyz` while it is in sync,
/// with AppQCs checking roads within `keep` of the next. `/apphash/ROAD`
/// answers a retained local AppHash to callers on loopback. If `profiling`,
/// `/debug/pprof/profile?seconds=N` also answers a CPU profile to a caller
/// on a loopback address that connected to one. A local proxy that forwards
/// to the pod address does not pass, but one that forwards to 127.0.0.1 does.
/// It answers at most [`CONNECTIONS`] at once, [`CONNECTIONS_PER_HOST`] of
/// them from one host, and closes any more on accept.
pub async fn serve(
    listener: TcpListener,
    keep: u64,
    profiling: bool,
    app_hash: impl Fn(u64) -> Option<[u8; 32]> + Send + Sync + 'static,
) {
    let open = Arc::new(Semaphore::new(CONNECTIONS));
    let app_hash = Arc::new(app_hash);
    let hosts = Hosts::new(CONNECTIONS_PER_HOST);
    loop {
        let Ok((mut conn, peer)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let Some(place) = hosts.admit(peer) else {
            continue;
        };
        let Ok(permit) = open.clone().try_acquire_owned() else {
            continue;
        };
        let app_hash = app_hash.clone();
        tokio::spawn(async move {
            let _held = (place, permit);
            let mut request = [0; 1024];
            let read = read_request(&mut conn, &mut request);
            let n = match tokio::time::timeout(EXCHANGE, read).await {
                Ok(n) if n > 0 => n,
                _ => return,
            };
            let local = conn.local_addr().ok();
            let (status, body) = match (profiling && is_loopback(peer, local))
                .then(|| profile_seconds(&request[..n]))
                .flatten()
            {
                Some(seconds) => profile(seconds).await,
                None => {
                    let ready = || unix_now().is_some_and(|now| METRICS.ready(now, keep));
                    respond(&request[..n], ready, peer, local, |road| app_hash(road))
                }
            };
            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Type: text/plain; version=0.0.4\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let answer = async {
                let _ = conn.write_all(response.as_bytes()).await;
                let _ = conn.shutdown().await;
            };
            let _ = tokio::time::timeout(EXCHANGE, answer).await;
        });
    }
}

/// The seconds a `GET /debug/pprof/profile` request asks to profile for,
/// 30 unless its `seconds` says otherwise.
fn profile_seconds(request: &[u8]) -> Option<u64> {
    let line = request.split(|&b| b == b'\n').next()?;
    let target = line.strip_prefix(b"GET /debug/pprof/profile")?;
    let target = target.split(|&b| b == b' ').next()?;
    let query = match target {
        [] => return Some(30),
        [b'?', query @ ..] => query,
        _ => return None,
    };
    let seconds = query
        .split(|&b| b == b'&')
        .find_map(|p| p.strip_prefix(b"seconds="));
    std::str::from_utf8(seconds.unwrap_or(b"30"))
        .ok()?
        .parse()
        .ok()
}

#[cfg(target_os = "linux")]
async fn profile(seconds: u64) -> (&'static str, String) {
    use crate::profile::{cpu, Refused};
    match cpu(seconds).await {
        Ok(stacks) => ("200 OK", stacks),
        Err(Refused::Busy) => ("409 Conflict", "a profile is being taken\n".into()),
        Err(Refused::Failed(e)) => ("500 Internal Server Error", format!("{e}\n")),
    }
}

#[cfg(not(target_os = "linux"))]
async fn profile(_: u64) -> (&'static str, String) {
    ("404 Not Found", String::new())
}

/// The current time in Unix seconds, unless the clock is before 1970.
pub fn unix_now() -> Option<u64> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    now.ok().map(|d| d.as_secs())
}

/// Reads `conn` into `buf` until the request line ends, `buf` is full or
/// `conn` stops sending, and returns the bytes read.
async fn read_request(conn: &mut (impl AsyncRead + Unpin), buf: &mut [u8]) -> usize {
    let mut n = 0;
    while n < buf.len() && !buf[..n].contains(&b'\n') {
        match conn.read(&mut buf[n..]).await {
            Ok(0) | Err(_) => break,
            Ok(read) => n += read,
        }
    }
    n
}

fn is_loopback(peer: SocketAddr, local: Option<SocketAddr>) -> bool {
    peer.ip().to_canonical().is_loopback()
        && local.is_some_and(|addr| addr.ip().to_canonical().is_loopback())
}

/// The status line and body answering `request`, which is in sync if
/// `ready` says so.
fn respond(
    request: &[u8],
    ready: impl FnOnce() -> bool,
    peer: SocketAddr,
    local: Option<SocketAddr>,
    app_hash: impl FnOnce(u64) -> Option<[u8; 32]>,
) -> (&'static str, String) {
    let line = request.split(|&b| b == b'\n').next().unwrap_or_default();
    let mut words = line.split(|&b| b == b' ');
    let (method, path) = (words.next(), words.next().unwrap_or_default());
    let path = path.split(|&b| b == b'?').next().unwrap_or_default();
    if method != Some(b"GET") {
        return ("405 Method Not Allowed", String::new());
    }
    match path {
        b"/" | b"/metrics" => ("200 OK", METRICS.render()),
        b"/healthz" => ("200 OK", "ok\n".into()),
        b"/readyz" if ready() => ("200 OK", "ready\n".into()),
        b"/readyz" => ("503 Service Unavailable", "syncing\n".into()),
        path if path.starts_with(b"/apphash/") && is_loopback(peer, local) => {
            let road = std::str::from_utf8(&path[b"/apphash/".len()..])
                .ok()
                .and_then(|road| road.parse::<u64>().ok());
            match road.and_then(app_hash) {
                Some(hash) => ("200 OK", format!("{}\n", hex::encode(hash))),
                None => ("404 Not Found", String::new()),
            }
        }
        _ => ("404 Not Found", String::new()),
    }
}

/// Writes, every second, the messages and bytes this node has sent on each
/// stream kind to `path`: one `kind messages bytes` line per kind in use.
pub(super) fn write_wire_stats(path: &std::path::Path) {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn observes_lane_blocks_in_seid_buckets() {
        // `prometheus.ExponentialBuckets(0.001, 1.5, 30)` as Go formats them.
        const SEID: &str = "0.001 0.0015 0.0022500000000000003 0.0033750000000000004 \
            0.005062500000000001 0.0075937500000000015 0.011390625000000001 0.017085937500000002 \
            0.025628906250000003 0.03844335937500001 0.057665039062500006 0.08649755859375001 \
            0.129746337890625 0.1946195068359375 0.29192926025390625 0.43789389038085935 \
            0.656840835571289 0.9852612533569336 1.4778918800354004 2.2168378200531005 \
            3.3252567300796505 4.987885095119475 7.481827642679213 11.222741464018819 \
            16.83411219602823 25.251168294042344 37.876752441063516 56.815128661595274 \
            85.22269299239291 127.83403948858935 +Inf";
        let latency = Latency::new();
        let now = Duration::from_secs(1_000);
        let ms = Duration::from_millis;
        // One at a bound, one from a clock ahead, one within 250 ms, one past all.
        let created = [
            now - ms(1),
            now + ms(1_000),
            now - ms(250),
            now - ms(200_000),
        ];
        latency.observe(&created, now);
        let rows = latency.rows();
        let bucket = |line: &str| {
            let (le, count) = line.split_once("le=\"")?.1.split_once("\"} ")?;
            Some((le.to_string(), count.parse::<u64>().ok()?))
        };
        let (bounds, counts): (Vec<_>, Vec<_>) = rows.lines().filter_map(bucket).unzip();
        assert_eq!(
            bounds.join(" "),
            SEID.split_whitespace().collect::<Vec<_>>().join(" ")
        );
        assert_eq!(
            (counts[0], counts[13], counts[14], counts[29], counts[30]),
            (2, 2, 3, 3, 4)
        );
        let labels = r#"{resource="blocks",stage="execute"}"#;
        assert!(rows.contains(&format!("seth_follow_latency_seconds_count{labels} 4\n")));
        assert!(rows.contains(&format!(
            "seth_follow_latency_seconds_sum{labels} 199.251\n"
        )));
    }

    #[test]
    fn reads_the_seconds_to_profile_for() {
        let seconds = |r: &str| profile_seconds(r.as_bytes());
        assert_eq!(seconds("GET /debug/pprof/profile HTTP/1.1\r\n"), Some(30));
        assert_eq!(
            seconds("GET /debug/pprof/profile?seconds=5 HTTP/1.1\r\n"),
            Some(5)
        );
        assert_eq!(
            seconds("GET /debug/pprof/profile?x=1&seconds=7 HTTP/1.1\r\n"),
            Some(7)
        );
        assert_eq!(
            seconds("GET /debug/pprof/profile?seconds=-1 HTTP/1.1\r\n"),
            None
        );
        assert_eq!(seconds("GET /debug/pprof/profiles HTTP/1.1\r\n"), None);
        assert_eq!(seconds("POST /debug/pprof/profile HTTP/1.1\r\n"), None);
        assert_eq!(seconds("GET /metrics HTTP/1.1\r\n"), None);
    }

    #[test]
    fn exports_lock_times_as_cumulative_histograms() {
        let times = LockTimes::default();
        times.waited(Duration::from_micros(3));
        times.held(Duration::from_micros(1));
        times.held(Duration::from_micros(3));
        let rows = lock_rows("state_lock", "the state lock", &times);
        for row in [
            "seth_validator_state_lock_wait_seconds_bucket{le=\"0.000002\"} 0\n",
            "seth_validator_state_lock_wait_seconds_bucket{le=\"0.000004\"} 1\n",
            "seth_validator_state_lock_hold_seconds_bucket{le=\"0.000001\"} 1\n",
            "seth_validator_state_lock_hold_seconds_bucket{le=\"0.000004\"} 2\n",
            "seth_validator_state_lock_hold_seconds_bucket{le=\"+Inf\"} 2\n",
            "seth_validator_state_lock_hold_seconds_sum 0.000004\n",
            "seth_validator_state_lock_hold_seconds_count 2\n",
        ] {
            assert!(rows.contains(row), "{row} in {rows}");
        }
    }

    #[test]
    fn routes_requests_by_path() {
        let addr = "127.0.0.1:9464".parse().unwrap();
        let status = |request: &str, ready| {
            respond(request.as_bytes(), || ready, addr, Some(addr), |_| None).0
        };
        assert_eq!(status("GET /metrics HTTP/1.1\r\n\r\n", false), "200 OK");
        assert_eq!(status("GET / HTTP/1.1\r\n", false), "200 OK");
        assert_eq!(status("GET /healthz HTTP/1.1\r\n", false), "200 OK");
        assert_eq!(status("GET /readyz?verbose HTTP/1.1\r\n", true), "200 OK");
        let syncing = "503 Service Unavailable";
        assert_eq!(status("GET /readyz HTTP/1.1\r\n", false), syncing);
        assert_eq!(status("GET /other HTTP/1.1\r\n", true), "404 Not Found");
        assert_eq!(
            status("POST /metrics HTTP/1.1\r\n", true),
            "405 Method Not Allowed"
        );
        assert_eq!(status("garbage", true), "405 Method Not Allowed");
    }

    #[test]
    fn serves_the_local_app_hash_for_a_retained_road_only() {
        let addr = "127.0.0.1:9464".parse().unwrap();
        let answer = |request: &str| {
            respond(
                request.as_bytes(),
                || false,
                addr,
                Some(addr),
                |road| (road == 7).then_some([42; 32]),
            )
        };
        assert_eq!(
            answer("GET /apphash/7 HTTP/1.1"),
            ("200 OK", "2a".repeat(32) + "\n")
        );
        for road in ["6", "latest", "18446744073709551616"] {
            assert_eq!(
                answer(&format!("GET /apphash/{road} HTTP/1.1")).0,
                "404 Not Found"
            );
        }
        assert_eq!(
            answer("POST /apphash/7 HTTP/1.1").0,
            "405 Method Not Allowed"
        );
    }

    #[test]
    fn refuses_app_hash_without_a_loopback_connection() {
        let loopback = "127.0.0.1:9464".parse().unwrap();
        let remote = "192.0.2.1:9464".parse().unwrap();
        for (peer, local) in [
            (remote, Some(loopback)),
            (loopback, Some(remote)),
            (loopback, None),
        ] {
            let answer = respond(
                b"GET /apphash/7 HTTP/1.1",
                || false,
                peer,
                local,
                |_| panic!("AppHash lookup outside loopback"),
            );
            assert_eq!(answer, ("404 Not Found", String::new()));
        }
    }

    #[tokio::test]
    async fn serves_app_hash_on_loopback_without_profiling() {
        let listener = TcpListener::bind("0.0.0.0:0").await.unwrap();
        let addr = (
            std::net::Ipv4Addr::LOCALHOST,
            listener.local_addr().unwrap().port(),
        );
        tokio::spawn(serve(listener, 10, false, |road| {
            (road == 7).then_some([42; 32])
        }));
        let mut conn = tokio::net::TcpStream::connect(addr).await.unwrap();
        conn.write_all(b"GET /apphash/7 HTTP/1.1\r\n")
            .await
            .unwrap();
        let mut answer = String::new();
        conn.read_to_string(&mut answer).await.unwrap();
        assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(answer.ends_with(&format!("\r\n\r\n{}\n", "2a".repeat(32))));
    }

    #[tokio::test]
    async fn answers_at_most_its_connections_at_once() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(serve(listener, 10, false, |_| None));
        let connect = |host: u8| async move {
            let socket = tokio::net::TcpSocket::new_v4().unwrap();
            socket.bind(([127, 0, 0, host], 0).into()).unwrap();
            socket.connect(addr).await.unwrap()
        };
        let healthz = |host| async move {
            let mut conn = connect(host).await;
            conn.write_all(b"GET /healthz HTTP/1.1\r\n").await.unwrap();
            let mut answer = Vec::new();
            let _ = conn.read_to_end(&mut answer).await;
            answer.starts_with(b"HTTP/1.1 200 OK")
        };
        let mut idle = Vec::new();
        for _ in 0..CONNECTIONS_PER_HOST {
            idle.push(connect(1).await);
        }
        assert!(!healthz(1).await);
        for host in 2..=CONNECTIONS / CONNECTIONS_PER_HOST {
            for _ in 0..CONNECTIONS_PER_HOST {
                idle.push(connect(host as u8).await);
            }
        }
        assert!(!healthz(100).await);
        drop(idle.pop());
        let answered = async {
            while !healthz(100).await {
                tokio::task::yield_now().await;
            }
        };
        tokio::time::timeout(Duration::from_secs(5), answered)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn reads_a_request_line_sent_in_pieces() {
        let (mut client, mut server) = tokio::io::duplex(64);
        let sending = tokio::spawn(async move {
            for piece in ["GE", "T /hea", "lthz HTTP/1.1\r\n"] {
                client.write_all(piece.as_bytes()).await.unwrap();
                tokio::task::yield_now().await;
            }
            client
        });
        let mut request = [0; 1024];
        let n = read_request(&mut server, &mut request).await;
        let addr = "127.0.0.1:9464".parse().unwrap();
        assert_eq!(
            respond(&request[..n], || false, addr, Some(addr), |_| None).0,
            "200 OK"
        );
        drop(sending.await.unwrap());
        assert_eq!(read_request(&mut server, &mut request).await, 0);
    }

    #[test]
    fn is_ready_only_near_the_tip_and_checked() {
        let at = |head_time, idle_since, next, checked| {
            let m = Metrics {
                next_road: AtomicU64::new(next),
                checked_road: AtomicU64::new(checked),
                head_time: AtomicU64::new(head_time),
                idle_since: AtomicU64::new(idle_since),
                ..Metrics::new()
            };
            m.ready(1_000, 10)
        };
        assert!(at(1_000, 0, 101, 99));
        assert!(at(940, 0, 101, 91));
        assert!(
            at(500, 990, 101, 99),
            "waiting at the tip of a stopped chain"
        );
        assert!(!at(0, 0, 1, 0), "nothing executed yet");
        assert!(!at(0, 900, 1, 0), "nothing executed yet");
        assert!(!at(939, 0, 101, 99), "the last road is too old");
        assert!(!at(500, 991, 101, 99), "the last road is too old");
        assert!(!at(1_000, 0, 101, 90), "AppQCs lag too far");
        let unserved = Metrics {
            head_time: AtomicU64::new(500),
            idle_since: AtomicU64::new(990),
            unserved_road: AtomicU64::new(101),
            ..Metrics::new()
        };
        assert!(
            !unserved.ready(1_000, 10),
            "waiting for a road no validator serves"
        );
    }

    #[test]
    fn exports_the_build() {
        let row = |role: &str| {
            format!(
                "seth_follow_build_info{{version=\"{}\",commit=\"{}\",role=\"{role}\"}} 1\n",
                env!("CARGO_PKG_VERSION"),
                option_env!("GIT_SHA").unwrap_or("unknown"),
            )
        };
        let rendered = METRICS.render();
        assert!(rendered.contains(&row("none")), "{rendered}");
        assert!(
            !rendered.contains("seth_follow_history_roads"),
            "{rendered}"
        );
        for (role, history, roads) in [("rpc", 1_024, "1024"), ("archive", u64::MAX, "+Inf")] {
            let rows = build_rows(Some(&Duty { role, history }));
            assert!(rows.contains(&row(role)), "{rows}");
            assert!(
                rows.ends_with(&format!("seth_follow_history_roads {roads}\n")),
                "{rows}"
            );
        }
    }

    #[test]
    fn exports_the_time_each_road_loop_step_took() {
        let saving = || METRICS.step_nanos[Step::Save as usize].load(Relaxed);
        let before = saving();
        let mut lap = Lap::start();
        std::thread::sleep(Duration::from_millis(2));
        lap.step(Step::Save);
        assert!(saving() - before >= 2_000_000);
        let rendered = METRICS.render();
        for row in [
            "seth_follow_road_loop_seconds_total{step=\"save\"} ",
            "seth_follow_stage_wait_seconds_total{stage=\"decode\",on=\"blocks\"} ",
        ] {
            assert!(rendered.contains(row), "{rendered}");
        }
    }

    #[test]
    fn exports_rejections_and_removals_by_reason() {
        let m = Metrics::new();
        m.removed(&[1, 2, 3, 4, 5]);
        m.rejected[Rejection::NonceTooLow as usize].fetch_add(10, Relaxed);
        let rows = m.rejected_rows();
        for row in [
            "{reason=\"nonce_too_high\"} 0\n",
            "{reason=\"nonce_too_low\"} 14\n",
            "{reason=\"invalid_fee\"} 1\n",
            "{reason=\"duplicate\"} 2\n",
            "{reason=\"nonce_conflict\"} 3\n",
            "{reason=\"nonce_gap\"} 5\n",
        ] {
            assert!(rows.contains(row), "{row}");
        }
        assert_eq!(rows.matches("nonce_too_low").count(), 1);
    }

    #[test]
    fn exports_recoveries_by_path() {
        let rendered = METRICS.render();
        for row in [
            "seth_follow_recoveries_total{path=\"admission\"} ",
            "seth_follow_recoveries_total{path=\"follow\"} ",
            "seth_follow_recoveries_total{path=\"block\"} ",
            "seth_follow_recoveries_total{path=\"rpc\"} ",
            "seth_follow_recover_seconds_total{path=\"follow\"} ",
        ] {
            assert!(rendered.contains(row), "{row}");
        }
    }

    #[test]
    fn exports_called_methods_only() {
        let calls = seth_rpc::Calls::new(["eth_call", "eth_chainId"].into_iter());
        for method in ["eth_call", "other"] {
            let (_, count) = calls.iter().find(|(m, _)| *m == method).unwrap();
            count.calls.fetch_add(2, Relaxed);
            count.errors.fetch_add(1, Relaxed);
            count.nanos.fetch_add(1_500_000_000, Relaxed);
        }
        let rows = rpc_rows(&calls);
        for row in [
            "seth_follow_rpc_calls_total{method=\"eth_call\"} 2\n",
            "seth_follow_rpc_errors_total{method=\"eth_call\"} 1\n",
            "seth_follow_rpc_seconds_total{method=\"eth_call\"} 1.5\n",
            "seth_follow_rpc_calls_total{method=\"other\"} 2\n",
        ] {
            assert!(rows.contains(row), "{row} in {rows}");
        }
        assert!(!rows.contains("eth_chainId"), "{rows}");
        assert!(!rows.contains("\nseth_follow_rpc_connections "), "{rows}");
        for row in [
            "seth_follow_rpc_in_flight 0\n",
            "seth_follow_rpc_subscriptions 0\n",
            &format!(
                "seth_follow_rpc_connections_limit {}\n",
                seth_rpc::MAX_CONNECTIONS
            ),
        ] {
            assert!(rows.contains(row), "{row} in {rows}");
        }
    }

    #[test]
    fn exports_log_scans_and_refusals() {
        let rows = log_rows(&seth_rpc::LOGS);
        for row in [
            "seth_follow_rpc_log_blocks_total ",
            "seth_follow_rpc_logs_examined_total ",
            "seth_follow_rpc_logs_matched_total ",
            "seth_follow_rpc_log_refusals_total{limit=\"blocks\"} ",
            "seth_follow_rpc_log_refusals_total{limit=\"logs\"} ",
        ] {
            assert!(rows.contains(row), "{row} in {rows}");
        }
    }

    #[test]
    fn exports_admitted_senders_by_outcome() {
        let rendered = METRICS.render();
        for row in [
            "seth_follow_admitted_senders_total{outcome=\"taken\"} ",
            "seth_follow_admitted_senders_total{outcome=\"dropped\"} ",
        ] {
            assert!(rendered.contains(row), "{row}");
        }
    }

    #[test]
    fn exports_threads_against_cpus() {
        let rows = METRICS.thread_rows();
        let cpus = crate::cpus::budget();
        let exec = rayon::current_num_threads();
        for row in [
            format!("seth_follow_cpus {cpus}\n"),
            format!("seth_follow_threads{{pool=\"exec\"}} {exec}\n"),
            // Outside a runtime there are no tokio workers.
            "seth_follow_threads{pool=\"tokio\"} 0\n".into(),
        ] {
            assert!(rows.contains(&row), "{row} in {rows}");
        }
        for (name, _, _) in process() {
            assert!(
                rows.contains(&format!("seth_follow_process_{name} ")),
                "{rows}"
            );
        }
        #[cfg(target_os = "linux")]
        assert_eq!(process().len(), 4);
    }
}
