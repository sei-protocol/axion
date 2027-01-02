//! Prometheus metrics in the text format, served on `--metrics ADDR` at
//! `/metrics`, beside `/healthz` and `/readyz` probes.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, OnceLock, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axion_blockstm::metrics::{ConflictKind, RoadOutcome, METRICS as BLOCKSTM, RERUN_DEPTH_BOUNDS};
use axion_executor::{Path, Rejected, Rejection, RECOVERED};
use axion_ordering::{Removal, Removed};
use axion_validator::node::{ConsensusKind, Heard, Node};
use axion_validator::stats::{
    Actor, DurationHistogram, LockTimes, ProposalStage, Signed, Stats, IN_FLIGHT_STAGES,
    LATENCY_BOUNDS,
};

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

/// Bounded outcome labels for `axion_sedna_rpc_bundles_total`.
#[cfg(feature = "sedna")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SednaRpcOutcome {
    Accepted,
    Known,
    InvalidWire,
    Inactive,
    NotMember,
    Expired,
    TooLarge,
    BadAccounting,
    BadSignature,
    MempoolFull,
    Stale,
}

#[cfg(feature = "sedna")]
impl SednaRpcOutcome {
    pub const ALL: [Self; 11] = [
        Self::Accepted,
        Self::Known,
        Self::InvalidWire,
        Self::Inactive,
        Self::NotMember,
        Self::Expired,
        Self::TooLarge,
        Self::BadAccounting,
        Self::BadSignature,
        Self::MempoolFull,
        Self::Stale,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Known => "known",
            Self::InvalidWire => "invalid_wire",
            Self::Inactive => "inactive",
            Self::NotMember => "not_member",
            Self::Expired => "expired",
            Self::TooLarge => "too_large",
            Self::BadAccounting => "bad_accounting",
            Self::BadSignature => "bad_signature",
            Self::MempoolFull => "mempool_full",
            Self::Stale => "stale",
        }
    }
}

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
    pub record_nanos: AtomicU64,
    pub record_roads: AtomicU64,
    pub record_syncs: AtomicU64,
    pub record_sync_nanos: AtomicU64,
    /// Time merging the history's index tables, beside recording.
    pub record_merge_nanos: AtomicU64,
    /// Time pushing roads waited for room in the recorder's queue.
    pub record_wait_nanos: AtomicU64,
    /// Time indexing recorded roads' transactions, apart from recording.
    pub record_index_nanos: AtomicU64,
    pub history_unindexed_roads: AtomicU64,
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
    /// Time spent waiting for the applied parent before Sedna can read balances.
    #[cfg(feature = "sedna")]
    pub sedna_parent_wait_nanos: AtomicU64,
    #[cfg(feature = "sedna")]
    pub sedna_verified_bundles: AtomicU64,
    #[cfg(feature = "sedna")]
    pub sedna_reused_checks: AtomicU64,
    #[cfg(feature = "sedna")]
    pub sedna_dropped_invalid: AtomicU64,
    #[cfg(feature = "sedna")]
    pub sedna_dropped_capacity: AtomicU64,
    #[cfg(feature = "sedna")]
    pub sedna_decoded_payloads: AtomicU64,
    #[cfg(feature = "sedna")]
    pub sedna_new_payloads: AtomicU64,
    #[cfg(feature = "sedna")]
    pub sedna_incomplete_first_road: AtomicU64,
    #[cfg(feature = "sedna")]
    pub sedna_deferred_payload_roads: AtomicU64,
    #[cfg(feature = "sedna")]
    pub sedna_checkpoint_symbol_bytes: AtomicU64,
    #[cfg(feature = "sedna")]
    pub sedna_verified_bytes: AtomicU64,
    #[cfg(feature = "sedna")]
    pub sedna_expired_payloads: AtomicU64,
    #[cfg(feature = "sedna")]
    pub sedna_decode_failed: AtomicU64,
    #[cfg(feature = "sedna")]
    pub sedna_decode_underdetermined: AtomicU64,
    #[cfg(feature = "sedna")]
    pub sedna_retained_ids: AtomicU64,
    #[cfg(feature = "sedna")]
    pub sedna_retained_symbol_bytes: AtomicU64,
    #[cfg(feature = "sedna")]
    pub sedna_deferred_payloads: AtomicU64,
    #[cfg(feature = "sedna")]
    pub sedna_decode_latency: DurationHistogram,
    #[cfg(feature = "sedna")]
    pub sedna_rpc_bundles: [AtomicU64; SednaRpcOutcome::ALL.len()],
    #[cfg(feature = "sedna")]
    pub sedna_rpc_verify_latency: DurationHistogram,
    #[cfg(feature = "sedna")]
    pub sedna_executed_txs: AtomicU64,
    #[cfg(feature = "sedna")]
    pub sedna_executed_gas: AtomicU64,
    #[cfg(feature = "sedna")]
    pub sedna_gas_turn_roads: [AtomicU64; axion_giga::block::sedna::GasTurn::ALL.len()],
    #[cfg(feature = "sedna")]
    pub sedna_retry_queue_txs: AtomicU64,
    #[cfg(feature = "sedna")]
    pub sedna_retry_queue_bytes: AtomicU64,
    #[cfg(feature = "sedna")]
    pub sedna_retry_enqueued: AtomicU64,
    #[cfg(feature = "sedna")]
    pub sedna_retry_released: AtomicU64,
    #[cfg(feature = "sedna")]
    pub sedna_retry_expired: AtomicU64,
    #[cfg(feature = "sedna")]
    pub sedna_retry_dropped: [AtomicU64; axion_giga::block::sedna::RetryDropReason::ALL.len()],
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
    /// Transactions executed and the gas they used.
    pub txs: AtomicU64,
    /// Executed transactions by EVM status: `[success, reverted]`.
    pub txs_by_status: [AtomicU64; 2],
    /// Raw encoded bytes of executed transactions.
    pub tx_bytes: AtomicU64,
    /// Receipts recorded into the history store by EVM status: `[success, reverted]`.
    pub receipts_written: [AtomicU64; 2],
    /// State saves in flight or queued (0, 1, or 2).
    pub save_queue: AtomicU64,
    pub gas: AtomicU64,
    /// State rows written, and base rows deleted, since the last save started.
    pub held_rows: AtomicU64,
    pub held_deleted: AtomicU64,
    /// Transactions roads rejected without running them, by reason, in the
    /// order of [`Rejection::ALL`].
    pub rejected: [AtomicU64; Rejection::ALL.len()],
    /// Transactions the canonical order left out of roads, by reason, in the
    /// order of [`Removal::ALL`].
    pub removed: [AtomicU64; Removal::ALL.len()],
    /// Transactions roads dropped because they do not decode.
    pub dropped: AtomicU64,
    /// CPU time of the process's threads by pool, as last sampled.
    pub thread_cpu: ThreadCpu,
    /// Seconds from creating each lane block to receiving its road.
    pub receive_latency: Latency,
    /// Seconds from creating each lane block to executing its road.
    pub execute_latency: Latency,
    /// Seconds from creating each lane block to confirming its road with an AppQC.
    pub certify_latency: Latency,
    /// Seconds from receiving a road's lane blocks to executing it.
    pub receive_to_execute_latency: DurationHistogram,
    /// Per-road duration of each pipeline stage.
    pub stage_latency: [DurationHistogram; STAGES.len()],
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

/// Pipeline stages observed into `axion_stage_latency_seconds`.
#[derive(Clone, Copy)]
#[repr(usize)]
pub enum Stage {
    Decode = 0,
    Plan = 1,
    Seal = 2,
    Apply = 3,
    Commit = 4,
    Execute = 5,
    Save = 6,
    Record = 7,
}

const STAGES: [(Stage, &str); 8] = [
    (Stage::Decode, "decode"),
    (Stage::Plan, "plan"),
    (Stage::Seal, "seal"),
    (Stage::Apply, "apply"),
    (Stage::Commit, "commit"),
    (Stage::Execute, "execute"),
    (Stage::Save, "save"),
    (Stage::Record, "record"),
];

/// Seconds from the creation of each lane block to a pipeline stage of the road
/// that orders it, matching seid's `tendermint_internal_autobahn_data_latency`
/// with `resource="blocks"` and `stage="receive|execute|certify"`.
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

    /// Observes lane blocks created at `created` and reaching a stage at `now`,
    /// both since the Unix epoch.
    pub fn observe(&self, created: &[Duration], now: Duration) {
        for &created in created {
            let seconds = go_seconds(now.as_nanos() as i128 - created.as_nanos() as i128);
            let bucket = LATENCY_BOUNDS.partition_point(|&bound| bound < seconds);
            self.buckets[bucket].fetch_add(1, Relaxed);
            let add = |sum| Some((f64::from_bits(sum) + seconds).to_bits());
            let _ = self.sum.try_update(Relaxed, Relaxed, add);
        }
    }

    fn append_series(&self, out: &mut String, name: &str, stage: &str) {
        let labels = format!(r#"resource="blocks",stage="{stage}""#);
        let mut count = 0;
        for (bucket, n) in self.buckets.iter().enumerate() {
            count += n.load(Relaxed);
            let le = LATENCY_BOUNDS
                .get(bucket)
                .map_or("+Inf".into(), f64::to_string);
            *out += &format!("{name}_bucket{{{labels},le=\"{le}\"}} {count}\n");
        }
        let sum = f64::from_bits(self.sum.load(Relaxed));
        *out += &format!("{name}_sum{{{labels}}} {sum}\n{name}_count{{{labels}}} {count}\n");
    }

    #[cfg(test)]
    fn rows(&self) -> String {
        let name = "axion_latency_seconds";
        let mut out = format!(
            "# HELP {name} Seconds from creating each lane block to reaching each pipeline stage of its road.\n\
             # TYPE {name} histogram\n"
        );
        self.append_series(&mut out, name, "execute");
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
            record_nanos: AtomicU64::new(0),
            record_roads: AtomicU64::new(0),
            record_syncs: AtomicU64::new(0),
            record_sync_nanos: AtomicU64::new(0),
            record_merge_nanos: AtomicU64::new(0),
            record_wait_nanos: AtomicU64::new(0),
            record_index_nanos: AtomicU64::new(0),
            history_unindexed_roads: AtomicU64::new(0),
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
            #[cfg(feature = "sedna")]
            sedna_parent_wait_nanos: AtomicU64::new(0),
            #[cfg(feature = "sedna")]
            sedna_verified_bundles: AtomicU64::new(0),
            #[cfg(feature = "sedna")]
            sedna_reused_checks: AtomicU64::new(0),
            #[cfg(feature = "sedna")]
            sedna_dropped_invalid: AtomicU64::new(0),
            #[cfg(feature = "sedna")]
            sedna_dropped_capacity: AtomicU64::new(0),
            #[cfg(feature = "sedna")]
            sedna_decoded_payloads: AtomicU64::new(0),
            #[cfg(feature = "sedna")]
            sedna_new_payloads: AtomicU64::new(0),
            #[cfg(feature = "sedna")]
            sedna_incomplete_first_road: AtomicU64::new(0),
            #[cfg(feature = "sedna")]
            sedna_deferred_payload_roads: AtomicU64::new(0),
            #[cfg(feature = "sedna")]
            sedna_checkpoint_symbol_bytes: AtomicU64::new(0),
            #[cfg(feature = "sedna")]
            sedna_verified_bytes: AtomicU64::new(0),
            #[cfg(feature = "sedna")]
            sedna_expired_payloads: AtomicU64::new(0),
            #[cfg(feature = "sedna")]
            sedna_decode_failed: AtomicU64::new(0),
            #[cfg(feature = "sedna")]
            sedna_decode_underdetermined: AtomicU64::new(0),
            #[cfg(feature = "sedna")]
            sedna_retained_ids: AtomicU64::new(0),
            #[cfg(feature = "sedna")]
            sedna_retained_symbol_bytes: AtomicU64::new(0),
            #[cfg(feature = "sedna")]
            sedna_deferred_payloads: AtomicU64::new(0),
            #[cfg(feature = "sedna")]
            sedna_decode_latency: DurationHistogram::new(),
            #[cfg(feature = "sedna")]
            sedna_rpc_bundles: [const { AtomicU64::new(0) }; SednaRpcOutcome::ALL.len()],
            #[cfg(feature = "sedna")]
            sedna_rpc_verify_latency: DurationHistogram::new(),
            #[cfg(feature = "sedna")]
            sedna_executed_txs: AtomicU64::new(0),
            #[cfg(feature = "sedna")]
            sedna_executed_gas: AtomicU64::new(0),
            #[cfg(feature = "sedna")]
            sedna_gas_turn_roads: [const { AtomicU64::new(0) };
                axion_giga::block::sedna::GasTurn::ALL.len()],
            #[cfg(feature = "sedna")]
            sedna_retry_queue_txs: AtomicU64::new(0),
            #[cfg(feature = "sedna")]
            sedna_retry_queue_bytes: AtomicU64::new(0),
            #[cfg(feature = "sedna")]
            sedna_retry_enqueued: AtomicU64::new(0),
            #[cfg(feature = "sedna")]
            sedna_retry_released: AtomicU64::new(0),
            #[cfg(feature = "sedna")]
            sedna_retry_expired: AtomicU64::new(0),
            #[cfg(feature = "sedna")]
            sedna_retry_dropped: [const { AtomicU64::new(0) };
                axion_giga::block::sedna::RetryDropReason::ALL.len()],
            plan_seal_wait_nanos: AtomicU64::new(0),
            seal_plan_wait_nanos: AtomicU64::new(0),
            record_input_wait_nanos: AtomicU64::new(0),
            step_nanos: [const { AtomicU64::new(0) }; STEPS.len()],
            peer_switches: AtomicU64::new(0),
            app_qcs_queued: AtomicU64::new(0),
            txs: AtomicU64::new(0),
            txs_by_status: [const { AtomicU64::new(0) }; 2],
            tx_bytes: AtomicU64::new(0),
            receipts_written: [const { AtomicU64::new(0) }; 2],
            save_queue: AtomicU64::new(0),
            gas: AtomicU64::new(0),
            held_rows: AtomicU64::new(0),
            held_deleted: AtomicU64::new(0),
            rejected: [const { AtomicU64::new(0) }; Rejection::ALL.len()],
            removed: [const { AtomicU64::new(0) }; Removal::ALL.len()],
            dropped: AtomicU64::new(0),
            seal_threads: AtomicU64::new(0),
            recover_threads: AtomicU64::new(0),
            thread_cpu: ThreadCpu::new(),
            receive_latency: Latency::new(),
            execute_latency: Latency::new(),
            certify_latency: Latency::new(),
            receive_to_execute_latency: DurationHistogram::new(),
            stage_latency: [const { DurationHistogram::new() }; STAGES.len()],
            validator: OnceLock::new(),
            recorder: OnceLock::new(),
            duty: OnceLock::new(),
        }
    }

    pub fn add_nanos(counter: &AtomicU64, d: Duration) {
        counter.fetch_add(d.as_nanos().try_into().unwrap_or(u64::MAX), Relaxed);
    }

    pub fn observe_stage(&self, stage: Stage, d: Duration) {
        self.stage_latency[stage as usize].observe(d);
    }

    /// Observe the live decoder before ordering and EVM authorization. Capacity
    /// drops are a subset of verified bundles, even if a payload still decodes.
    #[cfg(feature = "sedna")]
    pub(crate) fn record_sedna(&self, outcome: &axion_sedna::RoadOutcome) {
        for (counter, count) in [
            (&self.sedna_verified_bundles, outcome.verified_bundles),
            (&self.sedna_reused_checks, outcome.reused_checks),
            (&self.sedna_dropped_invalid, outcome.dropped_invalid),
            (&self.sedna_dropped_capacity, outcome.dropped_capacity),
            (&self.sedna_decoded_payloads, outcome.decoded.len()),
            (&self.sedna_new_payloads, outcome.new_payloads),
            (
                &self.sedna_incomplete_first_road,
                outcome.incomplete_first_road,
            ),
            (
                &self.sedna_deferred_payload_roads,
                outcome.deferred_payload_roads,
            ),
            (
                &self.sedna_checkpoint_symbol_bytes,
                outcome.checkpoint_symbol_bytes,
            ),
            (&self.sedna_verified_bytes, outcome.verified_bytes),
            (&self.sedna_expired_payloads, outcome.expired),
            (&self.sedna_decode_failed, outcome.decode_failed),
            (
                &self.sedna_decode_underdetermined,
                outcome.decode_underdetermined,
            ),
        ] {
            if count != 0 {
                counter.fetch_add(count as u64, Relaxed);
            }
        }
        self.sedna_retained_ids
            .store(outcome.retained_ids as u64, Relaxed);
        self.sedna_retained_symbol_bytes
            .store(outcome.retained_symbol_bytes as u64, Relaxed);
        self.sedna_deferred_payloads
            .store(outcome.deferred_payload_roads as u64, Relaxed);
    }

    #[cfg(feature = "sedna")]
    pub(crate) fn record_sedna_road(&self, stats: &axion_giga::block::sedna::RoadStats) {
        if stats.executed_txs != 0 {
            self.sedna_executed_txs
                .fetch_add(stats.executed_txs, Relaxed);
        }
        if stats.executed_gas != 0 {
            self.sedna_executed_gas
                .fetch_add(stats.executed_gas, Relaxed);
        }
        self.sedna_gas_turn_roads[stats.gas_turn.index()].fetch_add(1, Relaxed);
        let retry = &stats.retry;
        self.sedna_retry_queue_txs
            .store(retry.queue_txs as u64, Relaxed);
        self.sedna_retry_queue_bytes
            .store(retry.queue_bytes as u64, Relaxed);
        if retry.enqueued != 0 {
            self.sedna_retry_enqueued.fetch_add(retry.enqueued, Relaxed);
        }
        if retry.released != 0 {
            self.sedna_retry_released.fetch_add(retry.released, Relaxed);
        }
        if retry.expired != 0 {
            self.sedna_retry_expired.fetch_add(retry.expired, Relaxed);
        }
        for (counter, &count) in self.sedna_retry_dropped.iter().zip(&retry.dropped) {
            if count != 0 {
                counter.fetch_add(count, Relaxed);
            }
        }
    }

    #[cfg(feature = "sedna")]
    pub(crate) fn record_sedna_rpc(&self, outcome: SednaRpcOutcome) {
        self.sedna_rpc_bundles[outcome as usize].fetch_add(1, Relaxed);
    }

    #[cfg(feature = "sedna")]
    pub(crate) fn observe_sedna_rpc_verify(&self, d: Duration) {
        self.sedna_rpc_verify_latency.observe(d);
    }

    #[cfg(feature = "sedna")]
    pub(crate) fn observe_sedna_decode(&self, d: Duration) {
        self.sedna_decode_latency.observe(d);
    }

    pub fn record_tx_status(&self, succeeded: u64, reverted: u64) {
        if succeeded > 0 {
            self.txs_by_status[0].fetch_add(succeeded, Relaxed);
        }
        if reverted > 0 {
            self.txs_by_status[1].fetch_add(reverted, Relaxed);
        }
    }

    pub fn record_receipts_written(&self, succeeded: u64, reverted: u64) {
        if succeeded > 0 {
            self.receipts_written[0].fetch_add(succeeded, Relaxed);
        }
        if reverted > 0 {
            self.receipts_written[1].fetch_add(reverted, Relaxed);
        }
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

    fn render(&self) -> String {
        let seconds = |c: &AtomicU64| c.load(Relaxed) as f64 / 1e9;
        let rows = [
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
                "tx_bytes_total",
                "counter",
                "Raw encoded bytes of executed transactions.",
                self.tx_bytes.load(Relaxed) as f64,
            ),
            (
                "save_queue",
                "gauge",
                "State saves currently running or queued behind a running save.",
                self.save_queue.load(Relaxed) as f64,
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
                axion_storage::METRICS.repairs.load(Relaxed) as f64,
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
                axion_storage::METRICS.record_bytes.load(Relaxed) as f64,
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
                axion_storage::METRICS.history_index_tables.load(Relaxed) as f64,
            ),
            (
                "history_merge_keys",
                "gauge",
                "Index keys the merges of index tables in progress have left to copy.",
                axion_storage::METRICS.history_merge_keys.load(Relaxed) as f64,
            ),
            (
                "history_merge_late_roads",
                "gauge",
                "Roads the latest merge in progress is past the next of its tier being due.",
                axion_storage::METRICS.history_merge_late_roads.load(Relaxed) as f64,
            ),
            (
                "history_merges_late_total",
                "counter",
                "Merges of index tables that finished after the next of their tier was due.",
                axion_storage::METRICS.history_merges_late.load(Relaxed) as f64,
            ),
            (
                "history_prune_roads",
                "gauge",
                "Roads before the kept ones the history still holds, dropped a few per road recorded.",
                axion_storage::METRICS.history_prune_roads.load(Relaxed) as f64,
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
            #[cfg(feature = "sedna")]
            (
                "sedna_verified_bundles_total",
                "counter",
                "Verified Sedna bundles, including those later dropped for capacity.",
                self.sedna_verified_bundles.load(Relaxed) as f64,
            ),
            #[cfg(feature = "sedna")]
            (
                "sedna_reused_checks_total",
                "counter",
                "Distinct bundles reusing both checks from local RPC admission.",
                self.sedna_reused_checks.load(Relaxed) as f64,
            ),
            #[cfg(feature = "sedna")]
            (
                "sedna_dropped_invalid_total",
                "counter",
                "Invalid Sedna bundles or microbatch frames dropped during road decoding.",
                self.sedna_dropped_invalid.load(Relaxed) as f64,
            ),
            #[cfg(feature = "sedna")]
            (
                "sedna_dropped_capacity_total",
                "counter",
                "Verified Sedna bundles dropped at accumulator capacity limits.",
                self.sedna_dropped_capacity.load(Relaxed) as f64,
            ),
            #[cfg(feature = "sedna")]
            (
                "sedna_decoded_payloads_total",
                "counter",
                "Reconstructed Sedna payloads before EVM authorization, one per coded group.",
                self.sedna_decoded_payloads.load(Relaxed) as f64,
            ),
            #[cfg(feature = "sedna")]
            (
                "sedna_new_payloads_total",
                "counter",
                "Distinct payload IDs admitted to the accumulator for the first time.",
                self.sedna_new_payloads.load(Relaxed) as f64,
            ),
            #[cfg(feature = "sedna")]
            (
                "sedna_incomplete_first_road_total",
                "counter",
                "New payloads retained below the symbol threshold after their first road.",
                self.sedna_incomplete_first_road.load(Relaxed) as f64,
            ),
            #[cfg(feature = "sedna")]
            (
                "sedna_deferred_payload_roads_total",
                "counter",
                "Ready payloads still queued at road end, counted once per road waited.",
                self.sedna_deferred_payload_roads.load(Relaxed) as f64,
            ),
            #[cfg(feature = "sedna")]
            (
                "sedna_checkpoint_symbol_bytes_total",
                "counter",
                "New symbol value bytes emitted for checkpoints, including indices and lane keys.",
                self.sedna_checkpoint_symbol_bytes.load(Relaxed) as f64,
            ),
            #[cfg(feature = "sedna")]
            (
                "sedna_verified_bytes_total",
                "counter",
                "Wire bytes of verified Sedna bundles.",
                self.sedna_verified_bytes.load(Relaxed) as f64,
            ),
            #[cfg(feature = "sedna")]
            (
                "sedna_expired_payloads_total",
                "counter",
                "Pending and closed Sedna payload IDs pruned at expiry.",
                self.sedna_expired_payloads.load(Relaxed) as f64,
            ),
            #[cfg(feature = "sedna")]
            (
                "sedna_decode_failed_total",
                "counter",
                "Sedna payloads whose reconstruction failed commitment check or codec invariants.",
                self.sedna_decode_failed.load(Relaxed) as f64,
            ),
            #[cfg(feature = "sedna")]
            (
                "sedna_decode_underdetermined_total",
                "counter",
                "Ready Sedna payloads whose reconstruction was rank-deficient.",
                self.sedna_decode_underdetermined.load(Relaxed) as f64,
            ),
            #[cfg(feature = "sedna")]
            (
                "sedna_retained_ids",
                "gauge",
                "Sedna payload IDs retained in the accumulator.",
                self.sedna_retained_ids.load(Relaxed) as f64,
            ),
            #[cfg(feature = "sedna")]
            (
                "sedna_retained_ids_limit",
                "gauge",
                "Maximum Sedna payload IDs retained in the accumulator.",
                axion_sedna::MAX_RETAINED_IDS as f64,
            ),
            #[cfg(feature = "sedna")]
            (
                "sedna_retained_symbol_bytes",
                "gauge",
                "Sedna symbol bytes retained in the accumulator.",
                self.sedna_retained_symbol_bytes.load(Relaxed) as f64,
            ),
            #[cfg(feature = "sedna")]
            (
                "sedna_retained_symbol_bytes_limit",
                "gauge",
                "Maximum Sedna symbol bytes retained in the accumulator.",
                axion_sedna::MAX_RETAINED_SYMBOL_BYTES as f64,
            ),
            #[cfg(feature = "sedna")]
            (
                "sedna_deferred_payloads",
                "gauge",
                "Ready Sedna payloads waiting in the deferred queue at road end.",
                self.sedna_deferred_payloads.load(Relaxed) as f64,
            ),
            #[cfg(feature = "sedna")]
            (
                "sedna_executed_txs_total",
                "counter",
                "Sedna reconstructed and retried transactions executed.",
                self.sedna_executed_txs.load(Relaxed) as f64,
            ),
            #[cfg(feature = "sedna")]
            (
                "sedna_executed_gas_total",
                "counter",
                "Gas used by Sedna reconstructed and retried transactions.",
                self.sedna_executed_gas.load(Relaxed) as f64,
            ),
            #[cfg(feature = "sedna")]
            (
                "sedna_retry_queue_txs",
                "gauge",
                "Sedna nonce-gap transactions currently held in the retry queue.",
                self.sedna_retry_queue_txs.load(Relaxed) as f64,
            ),
            #[cfg(feature = "sedna")]
            (
                "sedna_retry_queue_txs_limit",
                "gauge",
                "Maximum Sedna nonce-gap transactions allowed in the retry queue.",
                axion_giga::block::sedna::MAX_RETRY_WAITING as f64,
            ),
            #[cfg(feature = "sedna")]
            (
                "sedna_retry_queue_bytes",
                "gauge",
                "Wire bytes of Sedna nonce-gap transactions held in the retry queue.",
                self.sedna_retry_queue_bytes.load(Relaxed) as f64,
            ),
            #[cfg(feature = "sedna")]
            (
                "sedna_retry_queue_bytes_limit",
                "gauge",
                "Maximum wire bytes allowed in the Sedna retry queue.",
                axion_giga::block::sedna::MAX_RETRY_BYTES as f64,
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
                axion_admission::METRICS.refused.load(Relaxed) as f64,
            ),
            (
                "refuse_seconds_total",
                "counter",
                "Time from taking a submitted transaction, decoding included, to refusing it.",
                seconds(&axion_admission::METRICS.refuse_nanos),
            ),
        ];
        let mut out = String::new();
        for (name, kind, help, value) in rows {
            out += &format!(
                "# HELP axion_{name} {help}\n# TYPE axion_{name} {kind}\naxion_{name} {value}\n"
            );
        }
        out += &self.latency_rows();
        out += &self.stage_latency_rows();
        #[cfg(feature = "sedna")]
        {
            out += &self.sedna_rows();
        }
        out += &self.tx_status_rows();
        out += &blockstm_rows();
        out += &build_rows(self.duty.get());
        out += &self.thread_rows();
        out += &actor_rows();
        out += &wire_rows();
        out += &recovery_rows();
        out += &self.wait_rows();
        if let Some(calls) = axion_rpc::CALLS.get() {
            out += &rpc_rows(calls);
            out += &log_rows(&axion_rpc::LOGS);
        }
        out += &self.sender_rows();
        out += &self.rejected_rows();
        out += &self.dropped_rows();
        out += &self.disk_rows();
        if let Some(recorder) = self.recorder.get().and_then(Weak::upgrade) {
            out += &recorder_rows(&recorder);
        }
        if let Some(node) = self.validator.get() {
            out += &validator_rows(node);
        }
        out
    }

    /// Block latency by stage (`receive`, `execute`, `certify`) and monotonic
    /// receive-to-execute latency.
    fn latency_rows(&self) -> String {
        let name = "axion_latency_seconds";
        let mut out = format!(
            "# HELP {name} Seconds from creating each lane block to reaching each pipeline stage of its road.\n\
             # TYPE {name} histogram\n"
        );
        self.receive_latency
            .append_series(&mut out, name, "receive");
        self.execute_latency
            .append_series(&mut out, name, "execute");
        self.certify_latency
            .append_series(&mut out, name, "certify");
        let r2e = "axion_receive_to_execute_seconds";
        out += &format!(
            "# HELP {r2e} Seconds from receiving a road's lane blocks to executing it.\n\
             # TYPE {r2e} histogram\n"
        );
        render_duration_histogram(&mut out, r2e, None, &self.receive_to_execute_latency);
        out
    }

    /// Per-road duration histograms for each pipeline stage.
    fn stage_latency_rows(&self) -> String {
        let name = "axion_stage_latency_seconds";
        let mut out = format!(
            "# HELP {name} Duration of each pipeline stage (per road; per batch for record; per save for save).\n\
             # TYPE {name} histogram\n"
        );
        for (stage, label) in STAGES {
            let labels = format!(r#"stage="{label}""#);
            render_duration_histogram(
                &mut out,
                name,
                Some(&labels),
                &self.stage_latency[stage as usize],
            );
        }
        out
    }

    #[cfg(feature = "sedna")]
    fn sedna_rows(&self) -> String {
        let mut out = String::from(
            "# HELP axion_sedna_rpc_bundles_total Sedna bundles processed by RPC admission, by outcome.\n\
             # TYPE axion_sedna_rpc_bundles_total counter\n",
        );
        for outcome in SednaRpcOutcome::ALL {
            let count = self.sedna_rpc_bundles[outcome as usize].load(Relaxed);
            out += &format!(
                "axion_sedna_rpc_bundles_total{{outcome=\"{}\"}} {count}\n",
                outcome.label()
            );
        }
        let rpc_verify = "axion_sedna_rpc_verify_seconds";
        out += &format!(
            "# HELP {rpc_verify} Seconds spent verifying Sedna bundle signatures per RPC batch.\n\
             # TYPE {rpc_verify} histogram\n"
        );
        render_duration_histogram(&mut out, rpc_verify, None, &self.sedna_rpc_verify_latency);
        let decode_name = "axion_sedna_decode_seconds";
        out += &format!(
            "# HELP {decode_name} Seconds spent reconstructing and attaching Sedna payloads per road.\n\
             # TYPE {decode_name} histogram\n"
        );
        render_duration_histogram(&mut out, decode_name, None, &self.sedna_decode_latency);
        out += "# HELP axion_sedna_gas_turn_roads_total Roads executed with Sedna active, by gas-turn priority.\n\
                # TYPE axion_sedna_gas_turn_roads_total counter\n";
        for turn in axion_giga::block::sedna::GasTurn::ALL {
            let count = self.sedna_gas_turn_roads[turn.index()].load(Relaxed);
            out += &format!(
                "axion_sedna_gas_turn_roads_total{{turn=\"{}\"}} {count}\n",
                turn.label()
            );
        }
        out += &format!(
            "# HELP axion_sedna_retry_events_total Sedna nonce-gap retry queue transitions.\n\
             # TYPE axion_sedna_retry_events_total counter\n\
             axion_sedna_retry_events_total{{event=\"enqueued\"}} {}\n\
             axion_sedna_retry_events_total{{event=\"released\"}} {}\n\
             axion_sedna_retry_events_total{{event=\"expired\"}} {}\n\
             # HELP axion_sedna_retry_dropped_total Fresh Sedna nonce-gap transactions dropped before retry retention, by reason.\n\
             # TYPE axion_sedna_retry_dropped_total counter\n",
            self.sedna_retry_enqueued.load(Relaxed),
            self.sedna_retry_released.load(Relaxed),
            self.sedna_retry_expired.load(Relaxed),
        );
        for reason in axion_giga::block::sedna::RetryDropReason::ALL {
            let count = self.sedna_retry_dropped[reason.index()].load(Relaxed);
            out += &format!(
                "axion_sedna_retry_dropped_total{{reason=\"{}\"}} {count}\n",
                reason.label()
            );
        }
        out
    }

    /// Executed transactions and recorded receipts broken down by EVM status.
    fn tx_status_rows(&self) -> String {
        format!(
            "# HELP axion_txs_by_status_total Executed transactions by EVM receipt status.\n\
             # TYPE axion_txs_by_status_total counter\n\
             axion_txs_by_status_total{{status=\"success\"}} {}\n\
             axion_txs_by_status_total{{status=\"reverted\"}} {}\n\
             # HELP axion_receipts_written_total Receipts written to the history store by EVM status.\n\
             # TYPE axion_receipts_written_total counter\n\
             axion_receipts_written_total{{status=\"success\"}} {}\n\
             axion_receipts_written_total{{status=\"reverted\"}} {}\n",
            self.txs_by_status[0].load(Relaxed),
            self.txs_by_status[1].load(Relaxed),
            self.receipts_written[0].load(Relaxed),
            self.receipts_written[1].load(Relaxed),
        )
    }

    /// The admitted senders a road's decode took, and those dropped first.
    fn sender_rows(&self) -> String {
        format!(
            "# HELP axion_admitted_senders_total Senders of admitted transactions, \
             by whether a road's decode took them or they were dropped first.\n\
             # TYPE axion_admitted_senders_total counter\n\
             axion_admitted_senders_total{{outcome=\"taken\"}} {}\n\
             axion_admitted_senders_total{{outcome=\"dropped\"}} {}\n",
            axion_admission::METRICS.senders_taken.load(Relaxed),
            axion_admission::METRICS.senders_dropped.load(Relaxed),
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
            #[cfg(feature = "sedna")]
            ("decode", "sedna_parent", &self.sedna_parent_wait_nanos),
            ("execute", "input", &self.step_nanos[Step::Input as usize]),
            ("execute", "app_qc", &self.step_nanos[Step::AppQc as usize]),
            ("execute", "room", &self.record_wait_nanos),
            ("plan", "room", &self.plan_seal_wait_nanos),
            ("seal", "input", &self.seal_plan_wait_nanos),
            ("record", "input", &self.record_input_wait_nanos),
        ];
        let mut out = String::from(
            "# HELP axion_stage_wait_seconds_total Time a pipeline stage waited, \
             for its input (a road from consensus, its lane blocks, an AppQC) or for room \
             downstream.\n# TYPE axion_stage_wait_seconds_total counter\n",
        );
        for (stage, on, nanos) in waits {
            out += &format!(
                "axion_stage_wait_seconds_total{{stage=\"{stage}\",on=\"{on}\"}} {}\n",
                seconds(nanos)
            );
        }
        out += "# HELP axion_road_loop_seconds_total Time the loop that executes roads \
                one at a time spent in each step; the steps add up to its running time.\n\
                # TYPE axion_road_loop_seconds_total counter\n";
        for (step, label) in STEPS {
            out += &format!(
                "axion_road_loop_seconds_total{{step=\"{label}\"}} {}\n",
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
        let mut out = "# HELP axion_txs_rejected_total Transactions roads rejected \
                       without running them or left out by the canonical order, by reason.\n\
                       # TYPE axion_txs_rejected_total counter\n"
            .to_owned();
        for (label, count) in rows {
            out += &format!("axion_txs_rejected_total{{reason=\"{label}\"}} {count}\n");
        }
        out
    }

    /// The transactions roads dropped, by the stage that dropped them. A chain
    /// runs one fork from genesis, so no transaction that parses is refused by
    /// the rules of its road's fork.
    fn dropped_rows(&self) -> String {
        format!(
            "# HELP axion_txs_dropped_total Transactions roads dropped before ordering \
             the rest, by the stage that dropped them.\n\
             # TYPE axion_txs_dropped_total counter\n\
             axion_txs_dropped_total{{stage=\"parse\"}} {}\n",
            self.dropped.load(Relaxed)
        )
    }

    /// The stores' bytes on disk and the `--data` volume's space, once sampled.
    fn disk_rows(&self) -> String {
        let disk = axion_storage::METRICS
            .disk
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if disk.is_empty() {
            return String::new();
        }
        let mut out = String::from(
            "# HELP axion_disk_bytes Bytes a store holds on disk.\n\
             # TYPE axion_disk_bytes gauge\n",
        );
        for (store, bytes) in disk.iter() {
            out += &format!("axion_disk_bytes{{store=\"{store}\"}} {bytes}\n");
        }
        let size = axion_storage::METRICS.disk_size.load(Relaxed);
        if size > 0 {
            out += &format!(
                "# HELP axion_disk_free_bytes Bytes free to the follower on the --data volume.\n\
                 # TYPE axion_disk_free_bytes gauge\n\
                 axion_disk_free_bytes {}\n\
                 # HELP axion_disk_size_bytes Bytes in all on the --data volume.\n\
                 # TYPE axion_disk_size_bytes gauge\n\
                 axion_disk_size_bytes {size}\n",
                axion_storage::METRICS.disk_free.load(Relaxed),
            );
        }
        out
    }

    /// The CPUs the process may use against the threads that compete for them.
    fn thread_rows(&self) -> String {
        let cpus = crate::cpus::budget();
        let tokio = Handle::try_current().map_or(0, |h| h.metrics().num_workers());
        let mut out = format!(
            "# HELP axion_cpus CPUs the process sizes its pools from: \
             AXION_CPUS, else the fewer of its affinity and its cgroup's CPU quota.\n\
             # TYPE axion_cpus gauge\naxion_cpus {cpus}\n\
             # HELP axion_threads Threads in each pool.\n\
             # TYPE axion_threads gauge\n"
        );
        for (pool, threads) in [
            ("exec", rayon::current_num_threads()),
            ("seal", self.seal_threads.load(Relaxed) as usize),
            ("recover", self.recover_threads.load(Relaxed) as usize),
            ("tokio", tokio),
        ] {
            out += &format!("axion_threads{{pool=\"{pool}\"}} {threads}\n");
        }
        out += "# HELP axion_thread_cpu_seconds_total CPU time the process's threads \
                 have run, by pool.\n\
                 # TYPE axion_thread_cpu_seconds_total counter\n";
        let seconds = self
            .thread_cpu
            .sample(std::path::Path::new("/proc/self/task"));
        for (pool, seconds) in POOLS.iter().zip(seconds) {
            out += &format!("axion_thread_cpu_seconds_total{{pool=\"{pool}\"}} {seconds}\n");
        }
        for (name, help, value) in process() {
            out += &format!(
                "# HELP axion_process_{name} {help}\n\
                 # TYPE axion_process_{name} gauge\naxion_process_{name} {value}\n"
            );
        }
        out
    }
}

/// The process name can end in a partial UTF-8 character. Decode only the
/// numeric field we need from /proc/self/status.
fn status_field(status: &[u8], name: &[u8]) -> Option<u64> {
    let value = status
        .split(|&b| b == b'\n')
        .find_map(|line| line.strip_prefix(name))?;
    let text = std::str::from_utf8(value).ok()?;
    text.split_whitespace().next()?.parse().ok()
}

/// The process's threads, resident memory and open files, as far as `/proc`
/// says, read at scrape time.
fn process() -> Vec<(&'static str, &'static str, u64)> {
    let status = std::fs::read("/proc/self/status").unwrap_or_default();
    let limits = std::fs::read_to_string("/proc/self/limits").unwrap_or_default();
    let max_fds = limits
        .lines()
        .find_map(|l| l.strip_prefix("Max open files"))
        .and_then(|l| l.split_whitespace().next()?.parse().ok());
    // Reading the directory holds one more open, which isn't counted.
    let fds = std::fs::read_dir("/proc/self/fd").map(|d| d.count().saturating_sub(1) as u64);
    [
        (
            "threads",
            "Threads in the process.",
            status_field(&status, b"Threads:"),
        ),
        (
            "resident_bytes",
            "Memory the process holds resident.",
            status_field(&status, b"VmRSS:").map(|kib| kib << 10),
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
        "# HELP axion_recoveries_total Transaction senders recovered, by path.\n\
         # TYPE axion_recoveries_total counter\n",
    );
    for (path, label) in PATHS {
        let count = RECOVERED[path as usize].count.load(Relaxed);
        out += &format!("axion_recoveries_total{{path=\"{label}\"}} {count}\n");
    }
    out += "# HELP axion_recover_seconds_total Time recovering transaction senders, by path.\n\
            # TYPE axion_recover_seconds_total counter\n";
    for (path, label) in PATHS {
        let seconds = RECOVERED[path as usize].nanos.load(Relaxed) as f64 / 1e9;
        out += &format!("axion_recover_seconds_total{{path=\"{label}\"}} {seconds}\n");
    }
    #[cfg(feature = "pq")]
    {
        let (verifies, nanos) = axion_pq_auth::auth::verified_so_far();
        let (sig_hits, sig_misses, sig_clears) = axion_pq_auth::auth::sig_cache_stats();
        let (key_hits, key_misses, key_evictions, key_entries, key_limit) =
            axion_pq_auth::state::key_cache_stats();
        out += &format!(
            "# HELP axion_pq_verifies_total SIP-5 account signatures verified.\n\
         # TYPE axion_pq_verifies_total counter\n\
         axion_pq_verifies_total {verifies}\n\
         # HELP axion_pq_verify_seconds_total Time verifying SIP-5 account signatures.\n\
         # TYPE axion_pq_verify_seconds_total counter\n\
         axion_pq_verify_seconds_total {}\n\
         # HELP axion_pq_sig_cache_total SIP-5 verified-signature cache lookups and shard clears.\n\
         # TYPE axion_pq_sig_cache_total counter\n\
         axion_pq_sig_cache_total{{outcome=\"hit\"}} {sig_hits}\n\
         axion_pq_sig_cache_total{{outcome=\"miss\"}} {sig_misses}\n\
         axion_pq_sig_cache_total{{outcome=\"clear\"}} {sig_clears}\n\
         # HELP axion_pq_key_cache_total SIP-5 public-key cache lookups and FIFO evictions.\n\
         # TYPE axion_pq_key_cache_total counter\n\
         axion_pq_key_cache_total{{outcome=\"hit\"}} {key_hits}\n\
         axion_pq_key_cache_total{{outcome=\"miss\"}} {key_misses}\n\
         axion_pq_key_cache_total{{outcome=\"eviction\"}} {key_evictions}\n\
         # HELP axion_pq_key_cache_entries SIP-5 public keys currently cached.\n\
         # TYPE axion_pq_key_cache_entries gauge\n\
         axion_pq_key_cache_entries {key_entries}\n\
         # HELP axion_pq_key_cache_limit Maximum SIP-5 public keys cached before FIFO eviction.\n\
         # TYPE axion_pq_key_cache_limit gauge\n\
         axion_pq_key_cache_limit {key_limit}\n",
            nanos as f64 / 1e9
        );
    }
    out
}

/// The load on the RPC server, then the calls answered on each method
/// called so far, the errors among them and the time they took.
fn rpc_rows(calls: &axion_rpc::Calls) -> String {
    let called: Vec<_> = calls
        .iter()
        .filter(|(_, c)| c.calls.load(Relaxed) > 0)
        .collect();
    let mut out = format!(
        "# HELP axion_rpc_in_flight RPC calls started and not yet answered.\n\
         # TYPE axion_rpc_in_flight gauge\n\
         axion_rpc_in_flight {}\n\
         # HELP axion_rpc_subscriptions RPC subscriptions open.\n\
         # TYPE axion_rpc_subscriptions gauge\n\
         axion_rpc_subscriptions {}\n\
         # HELP axion_rpc_connections_limit HTTP requests and WebSocket connections the RPC serves at once.\n\
         # TYPE axion_rpc_connections_limit gauge\n\
         axion_rpc_connections_limit {}\n\
         # HELP axion_rpc_connections HTTP requests and WebSocket connections the RPC is serving, against its limit.\n\
         # TYPE axion_rpc_connections gauge\n",
        calls.in_flight(),
        calls.subscriptions(),
        axion_rpc::MAX_CONNECTIONS,
    );
    // Unknown until the first call, rather than read as none.
    if let Some(connections) = calls.connections() {
        out += &format!("axion_rpc_connections {connections}\n");
    }
    #[cfg(feature = "sedna")]
    {
        out += &format!(
            "# HELP axion_sedna_rpc_busy_total Sedna RPC calls rejected because all verification slots were busy.\n\
             # TYPE axion_sedna_rpc_busy_total counter\n\
             axion_sedna_rpc_busy_total {}\n",
            axion_rpc::sedna_busy(),
        );
    }
    let mut series = |name: &str, help: &str, value: &dyn Fn(&axion_rpc::Count) -> f64| {
        out += &format!("# HELP axion_{name} {help}\n# TYPE axion_{name} counter\n");
        for (method, count) in &called {
            out += &format!("axion_{name}{{method=\"{method}\"}} {}\n", value(count));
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
        "# HELP axion_build_info The build of this binary and the node's role, in its labels.\n\
         # TYPE axion_build_info gauge\n\
         axion_build_info{{version=\"{}\",commit=\"{COMMIT}\",role=\"{}\"}} 1\n",
        env!("CARGO_PKG_VERSION"),
        duty.map_or("none", |duty| duty.role),
    );
    if let Some(duty) = duty {
        let roads = match duty.history {
            u64::MAX => "+Inf".to_string(),
            roads => roads.to_string(),
        };
        out += &format!(
            "# HELP axion_history_roads The latest roads the history keeps, +Inf for all.\n\
             # TYPE axion_history_roads gauge\n\
             axion_history_roads {roads}\n"
        );
    }
    out
}

/// What the RPC's log queries have scanned, and those it refused.
fn log_rows(logs: &axion_rpc::Logs) -> String {
    format!(
        "# HELP axion_rpc_log_blocks_total Blocks the RPC scanned for logs.\n\
         # TYPE axion_rpc_log_blocks_total counter\n\
         axion_rpc_log_blocks_total {}\n\
         # HELP axion_rpc_logs_examined_total Logs the RPC checked against a filter.\n\
         # TYPE axion_rpc_logs_examined_total counter\n\
         axion_rpc_logs_examined_total {}\n\
         # HELP axion_rpc_logs_matched_total Logs that matched a filter.\n\
         # TYPE axion_rpc_logs_matched_total counter\n\
         axion_rpc_logs_matched_total {}\n\
         # HELP axion_rpc_log_refusals_total Log queries refused, by the limit they passed.\n\
         # TYPE axion_rpc_log_refusals_total counter\n\
         axion_rpc_log_refusals_total{{limit=\"blocks\"}} {}\n\
         axion_rpc_log_refusals_total{{limit=\"logs\"}} {}\n",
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
        "# HELP axion_record_queue Roads waiting for the recorder to write them.\n\
         # TYPE axion_record_queue gauge\n\
         axion_record_queue {waiting}\n\
         # HELP axion_record_failed Whether recording into the history failed.\n\
         # TYPE axion_record_failed gauge\n\
         axion_record_failed {}\n",
        u8::from(failed)
    )
}

/// The committee member's own work, as `axion_validator_*` series.
pub(crate) fn validator_rows(node: &Node) -> String {
    let s = node.stats();
    let n = |c: &AtomicU64| c.load(Relaxed) as f64;
    let (waiting, admitted) = node.mempool_counts();
    let (senders, sealed, finalised) = node.mempool_depths();
    let (unserved, unserved_bytes) = node.unserved();
    let (epoch, view_road, view) = node.view();
    let (app_road, room) = node.app_progress();
    let rows: [(&str, &str, &str, f64); 33] = [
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
            "views_timed_out_without_room_total",
            "counter",
            "Views that timed out while this member waited for AppQCs to make room for another road.",
            n(&s.views_timed_out_without_room),
        ),
        (
            "lane_blocks_total",
            "counter",
            "Blocks produced on this member's lane.",
            n(&s.lane_blocks),
        ),
        (
            "produced_txs_total",
            "counter",
            "Transactions sealed into this member's own lane blocks.",
            n(&s.produced_txs),
        ),
        (
            "lane_votes_total",
            "counter",
            "Verified lane votes or PQ tip votes ingested.",
            n(&s.lane_votes),
        ),
        (
            "lane_qcs_total",
            "counter",
            "Lane QCs formed or accepted.",
            n(&s.lane_qcs),
        ),
        (
            "lane_capacity_waiting",
            "gauge",
            "1 while lane block production is waiting for lane capacity or room, 0 otherwise.",
            n(&s.lane_capacity_waiting),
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
            axion_validator::served::unreadable_roads() as f64,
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
            "# HELP axion_validator_{name} {help}\n# TYPE axion_validator_{name} {kind}\naxion_validator_{name} {value}\n"
        );
    }
    out += &in_flight_rows(node.lane_blocks_in_flight());
    out += &validator_latency_rows(s);
    out += &leader_rows(node.leader_stats());
    out += &lock_rows("state_lock", "the consensus state lock", &s.state_lock);
    out += &bad_signature_rows(s);
    #[cfg(feature = "sedna")]
    {
        out += &validator_sedna_rows(node);
    }
    out + &peer_rows(node.heard())
}

#[cfg(feature = "sedna")]
fn validator_sedna_rows(node: &Node) -> String {
    let s = node.stats();
    let pool = node.sedna_mempool_stats();
    format!(
        "# HELP axion_validator_sedna_queue_bundles Verified Sedna bundles queued for this member's lane.\n\
         # TYPE axion_validator_sedna_queue_bundles gauge\n\
         axion_validator_sedna_queue_bundles {}\n\
         # HELP axion_validator_sedna_pending_bundles Distinct Sedna bundles reserved in SednaPending.\n\
         # TYPE axion_validator_sedna_pending_bundles gauge\n\
         axion_validator_sedna_pending_bundles {}\n\
         # HELP axion_validator_sedna_pending_bundles_limit Maximum distinct Sedna bundles allowed in SednaPending.\n\
         # TYPE axion_validator_sedna_pending_bundles_limit gauge\n\
         axion_validator_sedna_pending_bundles_limit {}\n\
         # HELP axion_validator_sedna_pending_bytes Wire bytes reserved in SednaPending.\n\
         # TYPE axion_validator_sedna_pending_bytes gauge\n\
         axion_validator_sedna_pending_bytes {}\n\
         # HELP axion_validator_sedna_pending_bytes_limit Maximum wire bytes allowed in SednaPending.\n\
         # TYPE axion_validator_sedna_pending_bytes_limit gauge\n\
         axion_validator_sedna_pending_bytes_limit {}\n\
         # HELP axion_validator_sedna_finalised_bundles Finalised Sedna bundles waiting for execution.\n\
         # TYPE axion_validator_sedna_finalised_bundles gauge\n\
         axion_validator_sedna_finalised_bundles {}\n\
         # HELP axion_validator_sedna_sealed_bundles_total Sedna bundles sealed into this member's lane blocks.\n\
         # TYPE axion_validator_sedna_sealed_bundles_total counter\n\
         axion_validator_sedna_sealed_bundles_total {}\n\
         # HELP axion_validator_sedna_sealed_bytes_total Sedna bundle bytes sealed into this member's lane blocks.\n\
         # TYPE axion_validator_sedna_sealed_bytes_total counter\n\
         axion_validator_sedna_sealed_bytes_total {}\n",
        pool.queued_bundles,
        pool.pending_bundles,
        pool.pending_bundles_limit,
        pool.pending_bytes,
        pool.pending_bytes_limit,
        pool.finalised_bundles,
        s.sedna_sealed_bundles.load(Relaxed),
        s.sedna_sealed_bytes.load(Relaxed),
    )
}

/// Appends Prometheus bucket, sum, and count lines for a [`DurationHistogram`].
fn render_duration_histogram(
    out: &mut String,
    name: &str,
    labels: Option<&str>,
    h: &DurationHistogram,
) {
    let mut count = 0;
    for (bucket, n) in h.buckets.iter().enumerate() {
        count += n.load(Relaxed);
        let le = LATENCY_BOUNDS
            .get(bucket)
            .map_or("+Inf".into(), f64::to_string);
        match labels {
            Some(l) => *out += &format!("{name}_bucket{{{l},le=\"{le}\"}} {count}\n"),
            None => *out += &format!("{name}_bucket{{le=\"{le}\"}} {count}\n"),
        }
    }
    let sum = h.sum_nanos.load(Relaxed) as f64 / 1e9;
    match labels {
        Some(l) => *out += &format!("{name}_sum{{{l}}} {sum}\n{name}_count{{{l}}} {count}\n"),
        None => *out += &format!("{name}_sum {sum}\n{name}_count {count}\n"),
    }
}

/// Block-STM parallel execution counters and per-road rerun depth histogram.
fn blockstm_rows() -> String {
    let mut out = String::from(
        "# HELP axion_blockstm_roads_total Roads executed by Block-STM outcome.\n\
         # TYPE axion_blockstm_roads_total counter\n",
    );
    for (outcome, label) in RoadOutcome::ALL {
        let count = BLOCKSTM.roads[outcome as usize].load(Relaxed);
        out += &format!("axion_blockstm_roads_total{{outcome=\"{label}\"}} {count}\n");
    }
    out += &format!(
        "# HELP axion_blockstm_reruns_total Speculative transaction validation aborts in Block-STM.\n\
         # TYPE axion_blockstm_reruns_total counter\n\
         axion_blockstm_reruns_total {}\n",
        BLOCKSTM.reruns.load(Relaxed),
    );
    out += "# HELP axion_blockstm_conflicts_total Block-STM validation conflicts by state kind.\n\
            # TYPE axion_blockstm_conflicts_total counter\n";
    for (kind, label) in ConflictKind::ALL {
        let count = BLOCKSTM.conflicts[kind as usize].load(Relaxed);
        out += &format!("axion_blockstm_conflicts_total{{kind=\"{label}\"}} {count}\n");
    }
    for (suffix, help, counter) in [
        (
            "prefix_discarded",
            "Calls discarded after probing the prefix.",
            &BLOCKSTM.discarded_prefix,
        ),
        (
            "private_verified",
            "Calls committed from verified private queues.",
            &BLOCKSTM.verified_private,
        ),
        (
            "private_discarded",
            "Private queue attempts dropped before a restart.",
            &BLOCKSTM.discarded_private,
        ),
        (
            "speculative_executions",
            "Completed STM runs including invalidated ones.",
            &BLOCKSTM.stm_executions,
        ),
        (
            "speculative_blocked",
            "STM runs interrupted for an earlier write.",
            &BLOCKSTM.stm_blocked,
        ),
    ] {
        let name = format!("axion_blockstm_{suffix}_total");
        let value = counter.load(Relaxed);
        out += &format!("# HELP {name} {help}\n# TYPE {name} counter\n{name} {value}\n");
    }
    let name = "axion_blockstm_rerun_depth";
    out += &format!(
        "# HELP {name} Validation aborts (reruns) per Block-STM attempted road.\n\
         # TYPE {name} histogram\n"
    );
    let mut count = 0;
    for (bucket, n) in BLOCKSTM.rerun_depth_buckets.iter().enumerate() {
        count += n.load(Relaxed);
        let le = RERUN_DEPTH_BOUNDS
            .get(bucket)
            .map_or("+Inf".into(), u64::to_string);
        out += &format!("{name}_bucket{{le=\"{le}\"}} {count}\n");
    }
    let sum = BLOCKSTM.rerun_depth_sum.load(Relaxed);
    out += &format!("{name}_sum {sum}\n{name}_count {count}\n");
    out
}

/// Own lane blocks currently in flight, broken down by consensus stage.
fn in_flight_rows(counts: [usize; 4]) -> String {
    let mut out = String::from(
        "# HELP axion_validator_lane_blocks_in_flight Own lane blocks awaiting finalisation, by stage.\n\
         # TYPE axion_validator_lane_blocks_in_flight gauge\n",
    );
    for (stage, count) in IN_FLIGHT_STAGES.iter().zip(counts) {
        out += &format!("axion_validator_lane_blocks_in_flight{{stage=\"{stage}\"}} {count}\n");
    }
    out
}

/// Lane pipeline and consensus latency histograms for the validator.
fn validator_latency_rows(s: &Stats) -> String {
    let mut out = String::new();
    for (name, help, h) in [
        (
            "axion_validator_lane_qc_wait_seconds",
            "Seconds from producing an own lane block to forming its LaneQC.",
            &s.lane_qc_wait,
        ),
        (
            "axion_validator_lane_capacity_wait_seconds",
            "Seconds lane block production waited for lane capacity or room.",
            &s.lane_capacity_wait,
        ),
        (
            "axion_validator_lane_final_latency_seconds",
            "Seconds from producing an own lane block to its CommitQC.",
            &s.lane_final,
        ),
        (
            "axion_validator_lane_block_receive_seconds",
            "Seconds from peer lane block creation to receiving it.",
            &s.lane_block_receive,
        ),
    ] {
        out += &format!("# HELP {name} {help}\n# TYPE {name} histogram\n");
        render_duration_histogram(&mut out, name, None, h);
    }
    let prop = "axion_validator_proposal_latency_seconds";
    out += &format!(
        "# HELP {prop} Seconds from view start to each consensus step.\n\
         # TYPE {prop} histogram\n"
    );
    for (i, stage) in ProposalStage::NAMES.iter().enumerate() {
        let labels = format!(r#"stage="{stage}""#);
        render_duration_histogram(&mut out, prop, Some(&labels), &s.proposal_latency[i]);
    }
    let ci = "axion_validator_commit_interval_seconds";
    out += &format!(
        "# HELP {ci} Seconds between consecutive road commits, by whether the view timed out.\n\
         # TYPE {ci} histogram\n"
    );
    for (i, timed_out) in ["false", "true"].iter().enumerate() {
        let labels = format!(r#"timed_out="{timed_out}""#);
        render_duration_histogram(&mut out, ci, Some(&labels), &s.commit_interval[i]);
    }
    out
}

/// Roads committed and local view timeouts counted by leader key.
fn leader_rows(stats: Vec<([u8; 32], u64, u64)>) -> String {
    if stats.is_empty() {
        return String::new();
    }
    let mut commits = String::from(
        "# HELP axion_validator_leader_commits_total Roads committed, by the view's leader.\n\
         # TYPE axion_validator_leader_commits_total counter\n",
    );
    let mut timeouts = String::from(
        "# HELP axion_validator_leader_timeouts_total Views timed out locally, by the view's leader.\n\
         # TYPE axion_validator_leader_timeouts_total counter\n",
    );
    for (leader, c, t) in stats {
        let key = hex::encode(leader);
        commits += &format!("axion_validator_leader_commits_total{{leader=\"{key}\"}} {c}\n");
        timeouts += &format!("axion_validator_leader_timeouts_total{{leader=\"{key}\"}} {t}\n");
    }
    commits + &timeouts
}

/// Histograms of a lock's sampled wait and hold times.
fn lock_rows(lock: &str, what: &str, times: &LockTimes) -> String {
    let mut out = String::new();
    for (stage, buckets, nanos) in [
        ("wait", &times.wait, &times.wait_nanos),
        ("hold", &times.hold, &times.hold_nanos),
    ] {
        let name = format!("axion_validator_{lock}_{stage}_seconds");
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
        "# HELP axion_actor_up Whether the thread of each actor started in this process still runs.\n\
         # TYPE axion_actor_up gauge\n",
    );
    for (actor, up) in Actor::all_up() {
        out += &format!("axion_actor_up{{actor=\"{actor}\"}} {}\n", u8::from(up));
    }
    out
}

/// The messages and message bytes this process sent and read on peer
/// streams, by RPC.
fn wire_rows() -> String {
    let mut messages = String::from(
        "# HELP axion_p2p_messages_total Messages sent and read on peer streams, by RPC.\n\
         # TYPE axion_p2p_messages_total counter\n",
    );
    let mut bytes = String::from(
        "# HELP axion_p2p_message_bytes_total Message bytes sent and read on peer streams, by RPC, before framing and encryption.\n\
         # TYPE axion_p2p_message_bytes_total counter\n",
    );
    let directions = [
        ("sent", axion_p2p::mux::sent()),
        ("received", axion_p2p::mux::received()),
    ];
    for (direction, counts) in directions {
        for (kind, (n, b)) in counts.into_iter().enumerate() {
            let rpc = axion_p2p::giga::kind_name(kind as u64);
            if n == 0 && rpc == "other" {
                continue;
            }
            let labels = format!("direction=\"{direction}\",rpc=\"{rpc}\"");
            messages += &format!("axion_p2p_messages_total{{{labels}}} {n}\n");
            bytes += &format!("axion_p2p_message_bytes_total{{{labels}}} {b}\n");
        }
    }
    messages + &bytes
}

/// Peers' failed signatures by class, and the connections closed for them.
fn bad_signature_rows(s: &Stats) -> String {
    let mut out = String::from(
        "# HELP axion_validator_bad_signatures_total Signatures by committee members that failed, in messages peers sent, by class.\n\
         # TYPE axion_validator_bad_signatures_total counter\n",
    );
    for (class, n) in Signed::NAMES.iter().zip(&s.bad_signatures) {
        out += &format!(
            "axion_validator_bad_signatures_total{{class=\"{class}\"}} {}\n",
            n.load(Relaxed)
        );
    }
    out + &format!(
        "# HELP axion_validator_peer_closed_total Peer connections this member closed, by reason.\n\
         # TYPE axion_validator_peer_closed_total counter\n\
         axion_validator_peer_closed_total{{reason=\"bad_signatures\"}} {}\n",
        s.closed_bad_signatures.load(Relaxed)
    )
}

/// What the member has heard from each peer, as `axion_validator_peer_*`
/// series labelled by the peer's key.
fn peer_rows(heard: Vec<([u8; 32], Heard)>) -> String {
    let mut messages = String::from(
        "# HELP axion_validator_peer_messages_total Consensus messages received from a peer, by kind.\n\
         # TYPE axion_validator_peer_messages_total counter\n",
    );
    let mut connected = String::from(
        "# HELP axion_validator_peer_connected Whether a connection is open with a peer, dialled by either side.\n\
         # TYPE axion_validator_peer_connected gauge\n",
    );
    let mut quiet = String::from(
        "# HELP axion_validator_peer_quiet_seconds Time since a peer's last consensus message.\n\
         # TYPE axion_validator_peer_quiet_seconds gauge\n",
    );
    for (key, h) in heard {
        let peer = hex::encode(key);
        for (kind, n) in ConsensusKind::NAMES.iter().zip(h.messages) {
            messages += &format!(
                "axion_validator_peer_messages_total{{peer=\"{peer}\",kind=\"{kind}\"}} {n}\n"
            );
        }
        connected += &format!(
            "axion_validator_peer_connected{{peer=\"{peer}\"}} {}\n",
            u8::from(h.connections > 0)
        );
        if let Some(last) = h.last {
            quiet += &format!(
                "axion_validator_peer_quiet_seconds{{peer=\"{peer}\"}} {}\n",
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
pub fn write_wire_stats(path: &std::path::Path) {
    loop {
        let rows: String = axion_p2p::mux::sent()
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
        assert!(rows.contains(&format!("axion_latency_seconds_count{labels} 4\n")));
        assert!(rows.contains(&format!("axion_latency_seconds_sum{labels} 199.251\n")));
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
            "axion_validator_state_lock_wait_seconds_bucket{le=\"0.000002\"} 0\n",
            "axion_validator_state_lock_wait_seconds_bucket{le=\"0.000004\"} 1\n",
            "axion_validator_state_lock_hold_seconds_bucket{le=\"0.000001\"} 1\n",
            "axion_validator_state_lock_hold_seconds_bucket{le=\"0.000004\"} 2\n",
            "axion_validator_state_lock_hold_seconds_bucket{le=\"+Inf\"} 2\n",
            "axion_validator_state_lock_hold_seconds_sum 0.000004\n",
            "axion_validator_state_lock_hold_seconds_count 2\n",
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
                "axion_build_info{{version=\"{}\",commit=\"{}\",role=\"{role}\"}} 1\n",
                env!("CARGO_PKG_VERSION"),
                option_env!("GIT_SHA").unwrap_or("unknown"),
            )
        };
        let rendered = METRICS.render();
        assert!(rendered.contains(&row("none")), "{rendered}");
        assert!(!rendered.contains("axion_history_roads"), "{rendered}");
        for (role, history, roads) in [("rpc", 1_024, "1024"), ("archive", u64::MAX, "+Inf")] {
            let rows = build_rows(Some(&Duty { role, history }));
            assert!(rows.contains(&row(role)), "{rows}");
            assert!(
                rows.ends_with(&format!("axion_history_roads {roads}\n")),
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
            "axion_road_loop_seconds_total{step=\"save\"} ",
            "axion_stage_wait_seconds_total{stage=\"decode\",on=\"blocks\"} ",
        ] {
            assert!(rendered.contains(row), "{rendered}");
        }
    }

    #[cfg(feature = "sedna")]
    #[test]
    fn exports_sedna_bundle_counts_separately_from_reconstructed_payloads() {
        let m = Metrics::new();
        let outcome = axion_sedna::RoadOutcome {
            verified_bundles: 7,
            reused_checks: 2,
            new_payloads: 8,
            incomplete_first_road: 3,
            deferred_payload_roads: 2,
            checkpoint_symbol_bytes: 512,
            dropped_capacity: 2,
            dropped_invalid: 3,
            decoded: vec![axion_sedna::DecodedPayload {
                tx_id: [0; 32],
                height: 1,
                expiry: 5,
                payload: vec![1],
                gas_limit: 21_000,
                pivotal_shares: vec![],
                pivotal_payouts: vec![],
            }],
            ..Default::default()
        };
        m.record_sedna(&outcome);
        m.record_sedna(&outcome);
        Metrics::add_nanos(&m.sedna_parent_wait_nanos, Duration::from_millis(125));
        let rendered = m.render();
        for row in [
            "axion_sedna_verified_bundles_total 14\n",
            "axion_sedna_reused_checks_total 4\n",
            "axion_sedna_dropped_capacity_total 4\n",
            "axion_sedna_dropped_invalid_total 6\n",
            "axion_sedna_decoded_payloads_total 2\n",
            "axion_sedna_new_payloads_total 16\n",
            "axion_sedna_incomplete_first_road_total 6\n",
            "axion_sedna_deferred_payload_roads_total 4\n",
            "axion_sedna_checkpoint_symbol_bytes_total 1024\n",
            "axion_stage_wait_seconds_total{stage=\"decode\",on=\"sedna_parent\"} 0.125\n",
            "axion_decode_seconds_total 0\n",
        ] {
            assert!(rendered.contains(row), "{row}");
        }
    }

    #[cfg(feature = "sedna")]
    #[test]
    fn exports_sedna_rpc_decode_retry_and_execution_metrics() {
        use axion_giga::block::sedna::{GasTurn, RetryDropReason, RetryStats, RoadStats};

        let m = Metrics::new();
        m.record_sedna(&axion_sedna::RoadOutcome {
            verified_bytes: 4096,
            expired: 5,
            decode_failed: 2,
            decode_underdetermined: 3,
            retained_ids: 11,
            retained_symbol_bytes: 8192,
            deferred_payload_roads: 4,
            ..Default::default()
        });
        m.observe_sedna_decode(Duration::from_millis(12));
        m.record_sedna_rpc(SednaRpcOutcome::Accepted);
        m.record_sedna_rpc(SednaRpcOutcome::MempoolFull);
        m.record_sedna_rpc(SednaRpcOutcome::BadSignature);
        m.observe_sedna_rpc_verify(Duration::from_millis(3));
        let mut dropped = [0u64; RetryDropReason::ALL.len()];
        dropped[RetryDropReason::QueueFull.index()] = 2;
        dropped[RetryDropReason::NonceAhead.index()] = 1;
        m.record_sedna_road(&RoadStats {
            executed_txs: 17,
            executed_gas: 357_000,
            gas_turn: GasTurn::Payloads,
            retry: RetryStats {
                queue_txs: 9,
                queue_bytes: 12_345,
                enqueued: 4,
                released: 2,
                expired: 1,
                dropped,
            },
        });
        let rendered = m.render();
        for row in [
            "axion_sedna_verified_bytes_total 4096\n",
            "axion_sedna_expired_payloads_total 5\n",
            "axion_sedna_decode_failed_total 2\n",
            "axion_sedna_decode_underdetermined_total 3\n",
            "axion_sedna_retained_ids 11\n",
            &format!(
                "axion_sedna_retained_ids_limit {}\n",
                axion_sedna::MAX_RETAINED_IDS
            ),
            "axion_sedna_retained_symbol_bytes 8192\n",
            &format!(
                "axion_sedna_retained_symbol_bytes_limit {}\n",
                axion_sedna::MAX_RETAINED_SYMBOL_BYTES
            ),
            "axion_sedna_deferred_payloads 4\n",
            "axion_sedna_decode_seconds_count 1\n",
            "axion_sedna_rpc_bundles_total{outcome=\"accepted\"} 1\n",
            "axion_sedna_rpc_bundles_total{outcome=\"mempool_full\"} 1\n",
            "axion_sedna_rpc_bundles_total{outcome=\"bad_signature\"} 1\n",
            "axion_sedna_rpc_verify_seconds_count 1\n",
            "axion_sedna_executed_txs_total 17\n",
            "axion_sedna_executed_gas_total 357000\n",
            "axion_sedna_gas_turn_roads_total{turn=\"payloads\"} 1\n",
            "axion_sedna_gas_turn_roads_total{turn=\"ordinary\"} 0\n",
            "axion_sedna_retry_queue_txs 9\n",
            &format!(
                "axion_sedna_retry_queue_txs_limit {}\n",
                axion_giga::block::sedna::MAX_RETRY_WAITING
            ),
            "axion_sedna_retry_queue_bytes 12345\n",
            &format!(
                "axion_sedna_retry_queue_bytes_limit {}\n",
                axion_giga::block::sedna::MAX_RETRY_BYTES
            ),
            "axion_sedna_retry_events_total{event=\"enqueued\"} 4\n",
            "axion_sedna_retry_events_total{event=\"released\"} 2\n",
            "axion_sedna_retry_events_total{event=\"expired\"} 1\n",
            "axion_sedna_retry_dropped_total{reason=\"queue_full\"} 2\n",
            "axion_sedna_retry_dropped_total{reason=\"nonce_ahead\"} 1\n",
        ] {
            assert!(rendered.contains(row), "missing {row}");
        }
    }

    #[cfg(feature = "pq")]
    #[test]
    fn exports_pq_sig_and_key_cache_metrics() {
        let rendered = recovery_rows();
        for needle in [
            "axion_pq_sig_cache_total{outcome=\"hit\"} ",
            "axion_pq_sig_cache_total{outcome=\"miss\"} ",
            "axion_pq_sig_cache_total{outcome=\"clear\"} ",
            "axion_pq_key_cache_total{outcome=\"hit\"} ",
            "axion_pq_key_cache_total{outcome=\"miss\"} ",
            "axion_pq_key_cache_total{outcome=\"eviction\"} ",
            "axion_pq_key_cache_entries ",
            &format!(
                "axion_pq_key_cache_limit {}\n",
                axion_pq_auth::state::MAX_CACHED_KEYS
            ),
        ] {
            assert!(rendered.contains(needle), "missing {needle}");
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
        m.dropped.fetch_add(3, Relaxed);
        let rows = m.dropped_rows();
        assert!(rows.contains("axion_txs_dropped_total{stage=\"parse\"} 3\n"));
    }

    #[test]
    fn exports_recoveries_by_path() {
        let rendered = METRICS.render();
        for row in [
            "axion_recoveries_total{path=\"admission\"} ",
            "axion_recoveries_total{path=\"follow\"} ",
            "axion_recoveries_total{path=\"block\"} ",
            "axion_recoveries_total{path=\"rpc\"} ",
            "axion_recover_seconds_total{path=\"follow\"} ",
        ] {
            assert!(rendered.contains(row), "{row}");
        }
    }

    #[test]
    fn exports_called_methods_only() {
        let calls = axion_rpc::Calls::new(["eth_call", "eth_chainId"].into_iter());
        for method in ["eth_call", "other"] {
            let (_, count) = calls.iter().find(|(m, _)| *m == method).unwrap();
            count.calls.fetch_add(2, Relaxed);
            count.errors.fetch_add(1, Relaxed);
            count.nanos.fetch_add(1_500_000_000, Relaxed);
        }
        let rows = rpc_rows(&calls);
        for row in [
            "axion_rpc_calls_total{method=\"eth_call\"} 2\n",
            "axion_rpc_errors_total{method=\"eth_call\"} 1\n",
            "axion_rpc_seconds_total{method=\"eth_call\"} 1.5\n",
            "axion_rpc_calls_total{method=\"other\"} 2\n",
        ] {
            assert!(rows.contains(row), "{row} in {rows}");
        }
        assert!(!rows.contains("eth_chainId"), "{rows}");
        assert!(!rows.contains("\naxion_rpc_connections "), "{rows}");
        for row in [
            "axion_rpc_in_flight 0\n",
            "axion_rpc_subscriptions 0\n",
            &format!(
                "axion_rpc_connections_limit {}\n",
                axion_rpc::MAX_CONNECTIONS
            ),
        ] {
            assert!(rows.contains(row), "{row} in {rows}");
        }
    }

    #[test]
    fn exports_log_scans_and_refusals() {
        let rows = log_rows(&axion_rpc::LOGS);
        for row in [
            "axion_rpc_log_blocks_total ",
            "axion_rpc_logs_examined_total ",
            "axion_rpc_logs_matched_total ",
            "axion_rpc_log_refusals_total{limit=\"blocks\"} ",
            "axion_rpc_log_refusals_total{limit=\"logs\"} ",
        ] {
            assert!(rows.contains(row), "{row} in {rows}");
        }
    }

    #[test]
    fn exports_admitted_senders_by_outcome() {
        let rendered = METRICS.render();
        for row in [
            "axion_admitted_senders_total{outcome=\"taken\"} ",
            "axion_admitted_senders_total{outcome=\"dropped\"} ",
        ] {
            assert!(rendered.contains(row), "{row}");
        }
    }

    #[test]
    fn reads_process_fields_with_a_truncated_name() {
        let status = b"Name:\taxion-12345678\xc3\nVmRSS:\t  4096 kB\nThreads:\t12\n";
        assert_eq!(status_field(status, b"Threads:"), Some(12));
        assert_eq!(status_field(status, b"VmRSS:"), Some(4096));
        assert_eq!(status_field(b"Threads:\tbad\n", b"Threads:"), None);
    }

    #[test]
    fn exports_threads_against_cpus() {
        let rows = METRICS.thread_rows();
        let cpus = crate::cpus::budget();
        let exec = rayon::current_num_threads();
        for row in [
            format!("axion_cpus {cpus}\n"),
            format!("axion_threads{{pool=\"exec\"}} {exec}\n"),
            // Outside a runtime there are no tokio workers.
            "axion_threads{pool=\"tokio\"} 0\n".into(),
        ] {
            assert!(rows.contains(&row), "{row} in {rows}");
        }
        for (name, _, _) in process() {
            assert!(rows.contains(&format!("axion_process_{name} ")), "{rows}");
        }
        #[cfg(target_os = "linux")]
        assert_eq!(process().len(), 4);
    }

    #[test]
    fn exports_e2e_observability_metrics() {
        let m = Metrics::new();
        m.receive_latency
            .observe(&[Duration::from_secs(10)], Duration::from_millis(10_005));
        m.execute_latency
            .observe(&[Duration::from_secs(10)], Duration::from_millis(10_020));
        m.certify_latency
            .observe(&[Duration::from_secs(10)], Duration::from_millis(10_050));
        m.receive_to_execute_latency
            .observe(Duration::from_millis(15));
        m.observe_stage(Stage::Decode, Duration::from_millis(2));
        m.observe_stage(Stage::Plan, Duration::from_millis(4));
        m.observe_stage(Stage::Seal, Duration::from_millis(3));
        m.observe_stage(Stage::Apply, Duration::from_millis(1));
        m.observe_stage(Stage::Commit, Duration::from_millis(5));
        m.observe_stage(Stage::Execute, Duration::from_millis(10));
        m.observe_stage(Stage::Save, Duration::from_millis(50));
        m.observe_stage(Stage::Record, Duration::from_millis(6));
        m.record_tx_status(7, 2);
        m.record_receipts_written(7, 2);
        m.tx_bytes.store(1024, Relaxed);
        m.save_queue.store(1, Relaxed);

        let rendered = m.render();
        for expected in [
            "axion_latency_seconds_count{resource=\"blocks\",stage=\"receive\"} 1\n",
            "axion_latency_seconds_count{resource=\"blocks\",stage=\"execute\"} 1\n",
            "axion_latency_seconds_count{resource=\"blocks\",stage=\"certify\"} 1\n",
            "axion_receive_to_execute_seconds_count 1\n",
            "axion_stage_latency_seconds_count{stage=\"decode\"} 1\n",
            "axion_stage_latency_seconds_count{stage=\"plan\"} 1\n",
            "axion_stage_latency_seconds_count{stage=\"seal\"} 1\n",
            "axion_stage_latency_seconds_count{stage=\"apply\"} 1\n",
            "axion_stage_latency_seconds_count{stage=\"commit\"} 1\n",
            "axion_stage_latency_seconds_count{stage=\"execute\"} 1\n",
            "axion_stage_latency_seconds_count{stage=\"save\"} 1\n",
            "axion_stage_latency_seconds_count{stage=\"record\"} 1\n",
            "axion_txs_by_status_total{status=\"success\"} 7\n",
            "axion_txs_by_status_total{status=\"reverted\"} 2\n",
            "axion_receipts_written_total{status=\"success\"} 7\n",
            "axion_receipts_written_total{status=\"reverted\"} 2\n",
            "axion_tx_bytes_total 1024\n",
            "axion_save_queue 1\n",
            "axion_blockstm_roads_total{outcome=\"parallel\"} ",
            "axion_blockstm_roads_total{outcome=\"fallback\"} ",
            "axion_blockstm_roads_total{outcome=\"sequential\"} ",
            "axion_blockstm_reruns_total ",
            "axion_blockstm_prefix_discarded_total ",
            "axion_blockstm_private_verified_total ",
            "axion_blockstm_private_discarded_total ",
            "axion_blockstm_speculative_executions_total ",
            "axion_blockstm_speculative_blocked_total ",
            "axion_blockstm_conflicts_total{kind=\"account\"} ",
            "axion_blockstm_conflicts_total{kind=\"slot\"} ",
            "axion_blockstm_rerun_depth_bucket{le=\"0\"} ",
            "axion_blockstm_rerun_depth_count ",
        ] {
            assert!(rendered.contains(expected), "missing {expected}");
        }

        let in_flight = in_flight_rows([1, 2, 3, 4]);
        for expected in [
            "axion_validator_lane_blocks_in_flight{stage=\"lane_qc\"} 1\n",
            "axion_validator_lane_blocks_in_flight{stage=\"proposal\"} 2\n",
            "axion_validator_lane_blocks_in_flight{stage=\"prepare_qc\"} 3\n",
            "axion_validator_lane_blocks_in_flight{stage=\"commit_qc\"} 4\n",
        ] {
            assert!(in_flight.contains(expected), "missing {expected}");
        }

        let s = Stats::default();
        s.lane_qc_wait.observe(Duration::from_millis(5));
        s.lane_capacity_wait.observe(Duration::from_millis(10));
        s.lane_final.observe(Duration::from_millis(20));
        s.lane_block_receive.observe(Duration::from_millis(3));
        s.proposal_latency[ProposalStage::PrepareVote as usize].observe(Duration::from_millis(4));
        s.proposal_latency[ProposalStage::PrepareQc as usize].observe(Duration::from_millis(8));
        s.proposal_latency[ProposalStage::CommitQc as usize].observe(Duration::from_millis(12));
        s.commit_interval[0].observe(Duration::from_millis(100));
        s.commit_interval[1].observe(Duration::from_millis(500));
        let vlat = validator_latency_rows(&s);
        for expected in [
            "axion_validator_lane_qc_wait_seconds_count 1\n",
            "axion_validator_lane_capacity_wait_seconds_count 1\n",
            "axion_validator_lane_final_latency_seconds_count 1\n",
            "axion_validator_lane_block_receive_seconds_count 1\n",
            "axion_validator_proposal_latency_seconds_count{stage=\"prepare_vote\"} 1\n",
            "axion_validator_proposal_latency_seconds_count{stage=\"prepare_qc\"} 1\n",
            "axion_validator_proposal_latency_seconds_count{stage=\"commit_qc\"} 1\n",
            "axion_validator_commit_interval_seconds_count{timed_out=\"false\"} 1\n",
            "axion_validator_commit_interval_seconds_count{timed_out=\"true\"} 1\n",
        ] {
            assert!(vlat.contains(expected), "missing {expected}");
        }

        let leaders = leader_rows(vec![([0xab; 32], 5, 1)]);
        let hex_key = hex::encode([0xab; 32]);
        assert!(leaders.contains(&format!(
            "axion_validator_leader_commits_total{{leader=\"{hex_key}\"}} 5\n"
        )));
        assert!(leaders.contains(&format!(
            "axion_validator_leader_timeouts_total{{leader=\"{hex_key}\"}} 1\n"
        )));
    }
}
