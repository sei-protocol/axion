//! Counters a committee member keeps about its own work.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::time::Duration;

/// A long-lived thread whose running is exported as `axion_actor_up`.
#[derive(Clone, Copy)]
pub enum Actor {
    Consensus,
    Persister,
    ServedLog,
    Recorder,
    AdmissionMerge,
}

static STARTED: [AtomicBool; Actor::NAMES.len()] =
    [const { AtomicBool::new(false) }; Actor::NAMES.len()];
static RUNNING: [AtomicU64; Actor::NAMES.len()] = [const { AtomicU64::new(0) }; Actor::NAMES.len()];

impl Actor {
    /// Each one's name, in order.
    pub const NAMES: [&str; 5] = [
        "consensus",
        "persister",
        "served_log",
        "recorder",
        "admission_merge",
    ];

    /// Marks this actor's thread as running until the guard drops, which it
    /// also does as the thread unwinds.
    #[must_use]
    pub fn up(self) -> Up {
        STARTED[self as usize].store(true, Relaxed);
        RUNNING[self as usize].fetch_add(1, Relaxed);
        Up(self)
    }

    /// Each actor started in this process, and whether its thread still runs.
    pub fn all_up() -> impl Iterator<Item = (&'static str, bool)> {
        Self::NAMES
            .into_iter()
            .enumerate()
            .filter(|&(i, _)| STARTED[i].load(Relaxed))
            .map(|(i, name)| (name, RUNNING[i].load(Relaxed) > 0))
    }
}

/// Holds an actor up; see [`Actor::up`].
pub struct Up(Actor);

impl Drop for Up {
    fn drop(&mut self) {
        RUNNING[self.0 as usize].fetch_sub(1, Relaxed);
    }
}

/// Exponential latency bucket upper bounds in seconds: 1 ms * 1.5^i up to ~128 s.
pub const LATENCY_BOUNDS: [f64; 30] = {
    let (mut bounds, mut bound, mut i) = ([0.0; 30], 0.001, 0);
    while i < bounds.len() {
        bounds[i] = bound;
        bound *= 1.5;
        i += 1;
    }
    bounds
};

/// Fixed-bucket latency histogram backed by relaxed atomics.
pub struct DurationHistogram {
    pub buckets: [AtomicU64; LATENCY_BOUNDS.len() + 1],
    pub sum_nanos: AtomicU64,
}

impl Default for DurationHistogram {
    fn default() -> Self {
        Self::new()
    }
}

impl DurationHistogram {
    pub const fn new() -> Self {
        Self {
            buckets: [const { AtomicU64::new(0) }; LATENCY_BOUNDS.len() + 1],
            sum_nanos: AtomicU64::new(0),
        }
    }

    pub fn observe(&self, d: Duration) {
        let secs = d.as_secs_f64();
        let bucket = LATENCY_BOUNDS.partition_point(|&bound| bound < secs);
        self.buckets[bucket].fetch_add(1, Relaxed);
        Stats::add(&self.sum_nanos, d);
    }
}

/// Consensus proposal progress stages tracked by [`Stats::proposal_latency`].
#[derive(Clone, Copy, Debug)]
#[repr(usize)]
pub enum ProposalStage {
    PrepareVote = 0,
    PrepareQc = 1,
    CommitQc = 2,
}

impl ProposalStage {
    pub const NAMES: [&str; 3] = ["prepare_vote", "prepare_qc", "commit_qc"];
}

/// In-flight stages for own lane blocks awaiting finalisation.
pub const IN_FLIGHT_STAGES: [&str; 4] = ["lane_qc", "proposal", "prepare_qc", "commit_qc"];

#[derive(Default)]
pub struct Stats {
    /// Blocks produced on this member's own lane.
    pub lane_blocks: AtomicU64,
    /// Transactions sealed into this member's own lane blocks.
    pub produced_txs: AtomicU64,
    /// Sedna bundles sealed into this member's own lane blocks.
    #[cfg(feature = "sedna")]
    pub sedna_sealed_bundles: AtomicU64,
    /// Sedna bundle bytes sealed into this member's own lane blocks.
    #[cfg(feature = "sedna")]
    pub sedna_sealed_bytes: AtomicU64,
    /// Verified lane votes (or PQ tip votes) ingested.
    pub lane_votes: AtomicU64,
    /// Lane QCs formed or accepted.
    pub lane_qcs: AtomicU64,
    /// Own lane blocks that a CommitQC has finalised.
    pub lane_blocks_final: AtomicU64,
    /// Time from producing each finalised own lane block to its CommitQC.
    pub lane_final_nanos: AtomicU64,
    /// Histogram of time from producing each finalised own lane block to its CommitQC.
    pub lane_final: DurationHistogram,
    /// Histogram of time from producing an own lane block to forming its LaneQC.
    pub lane_qc_wait: DurationHistogram,
    /// Histogram of time lane production waited for lane capacity or room.
    pub lane_capacity_wait: DurationHistogram,
    /// Whether lane production is currently waiting for capacity or room (0 or 1).
    pub lane_capacity_waiting: AtomicU64,
    /// Histogram of receive latency (wall-clock now - created_at) for peer lane blocks.
    pub lane_block_receive: DurationHistogram,
    /// Consensus latency per stage from view start.
    pub proposal_latency: [DurationHistogram; ProposalStage::NAMES.len()],
    /// Commit-to-commit interval: index 0 = view 0 (no timeout), index 1 = view > 0 (timed out).
    pub commit_interval: [DurationHistogram; 2],
    pub proposals: AtomicU64,
    pub prepare_votes: AtomicU64,
    pub commit_votes: AtomicU64,
    pub timeout_votes: AtomicU64,
    /// Views that ran out their timeout here.
    pub views_timed_out: AtomicU64,
    /// Of those, views that timed out with no local room for another road.
    pub views_timed_out_without_room: AtomicU64,
    /// Lane blocks asked of peers, and the time their answers took.
    pub fetches: AtomicU64,
    pub fetch_nanos: AtomicU64,
    /// Asked lane blocks a peer did not have, or sent unlike their headers.
    pub fetch_misses: AtomicU64,
    /// Asked lane blocks that timed out or failed on the connection.
    pub fetch_failures: AtomicU64,
    /// Roads finalised.
    pub roads: AtomicU64,
    /// The last road finalised.
    pub road: AtomicU64,
    /// App votes this member signed for roads it executed.
    pub app_votes: AtomicU64,
    /// Time waiting for and holding the consensus state lock, sampled.
    pub state_lock: LockTimes,
    /// Signatures by committee members that failed, in messages peers sent,
    /// by `Signed`.
    pub bad_signatures: [AtomicU64; Signed::NAMES.len()],
    /// Peer connections closed for too many of those.
    pub closed_bad_signatures: AtomicU64,
}

/// The messages peers sign whose signatures are checked as they come.
#[derive(Clone, Copy, Debug)]
pub enum Signed {
    LaneVote,
    AppVote,
    Consensus,
    LaneBlock,
    CommitQc,
}

impl Signed {
    /// Each one's name, in order.
    pub const NAMES: [&str; 5] = [
        "lane_vote",
        "app_vote",
        "consensus",
        "lane_block",
        "commit_qc",
    ];
}

/// Buckets of a lock's sampled wait and hold times: 1 µs doubling to about
/// 0.5 s, then the rest.
pub const LOCK_BUCKETS: usize = 21;

/// One in this many acquisitions of a lock is timed, so the clock reads cost
/// nothing measurable on the hot path.
const LOCK_SAMPLE: u64 = 64;

#[derive(Default)]
pub struct LockTimes {
    acquired: AtomicU64,
    pub wait: [AtomicU64; LOCK_BUCKETS],
    pub hold: [AtomicU64; LOCK_BUCKETS],
    pub wait_nanos: AtomicU64,
    pub hold_nanos: AtomicU64,
}

impl LockTimes {
    /// Whether to time this acquisition.
    pub(crate) fn sample(&self) -> bool {
        self.acquired
            .fetch_add(1, Relaxed)
            .is_multiple_of(LOCK_SAMPLE)
    }

    pub fn waited(&self, d: Duration) {
        Self::observe(&self.wait, &self.wait_nanos, d);
    }

    pub fn held(&self, d: Duration) {
        Self::observe(&self.hold, &self.hold_nanos, d);
    }

    fn observe(buckets: &[AtomicU64; LOCK_BUCKETS], nanos: &AtomicU64, d: Duration) {
        // The first bucket whose bound is at least `d`, in whole µs up.
        let micros = u64::try_from(d.as_nanos().div_ceil(1000)).unwrap_or(u64::MAX);
        let bucket = (u64::BITS - micros.saturating_sub(1).leading_zeros()) as usize;
        buckets[bucket.min(LOCK_BUCKETS - 1)].fetch_add(1, Relaxed);
        Stats::add(nanos, d);
    }

    /// The upper bound of `bucket` in seconds, infinite for the last.
    pub fn bound(bucket: usize) -> f64 {
        if bucket + 1 == LOCK_BUCKETS {
            f64::INFINITY
        } else {
            (1u64 << bucket) as f64 / 1e6
        }
    }
}

impl Stats {
    pub(crate) fn bump(counter: &AtomicU64) {
        counter.fetch_add(1, Relaxed);
    }

    pub(crate) fn add(counter: &AtomicU64, d: Duration) {
        counter.fetch_add(d.as_nanos().try_into().unwrap_or(u64::MAX), Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_actor_is_down_once_its_thread_unwinds() {
        use std::sync::mpsc::channel;
        let up = || {
            Actor::all_up()
                .find(|&(a, _)| a == "recorder")
                .map(|(_, up)| up)
        };
        assert_eq!(up(), None);
        let ((started, on_start), (go, on_go)) = (channel(), channel::<()>());
        let thread = std::thread::spawn(move || {
            let _up = Actor::Recorder.up();
            started.send(()).unwrap();
            on_go.recv().unwrap();
            panic!("the recorder stopped");
        });
        on_start.recv().unwrap();
        assert_eq!(up(), Some(true));
        go.send(()).unwrap();
        assert!(thread.join().is_err());
        assert_eq!(up(), Some(false));
    }

    #[test]
    fn counts_each_time_in_the_first_bucket_bounding_it() {
        for (nanos, bucket) in [
            (0, 0),
            (1_000, 0),
            (1_001, 1),
            (2_000, 1),
            (2_001, 2),
            (1_000_000, 10),
            (u64::MAX, LOCK_BUCKETS - 1),
        ] {
            let times = LockTimes::default();
            times.held(Duration::from_nanos(nanos));
            let counts: Vec<u64> = times.hold.iter().map(|n| n.load(Relaxed)).collect();
            assert_eq!(
                counts.iter().position(|&n| n == 1),
                Some(bucket),
                "{nanos} ns"
            );
            let bound = LockTimes::bound(bucket);
            assert!(nanos as f64 / 1e9 <= bound, "{nanos} ns over {bound} s");
        }
    }

    #[test]
    fn duration_histogram_buckets_observations() {
        let h = DurationHistogram::new();
        h.observe(Duration::from_micros(500));
        h.observe(Duration::from_millis(1));
        h.observe(Duration::from_secs(1000));
        assert_eq!(h.buckets[0].load(Relaxed), 2);
        assert_eq!(h.buckets[LATENCY_BOUNDS.len()].load(Relaxed), 1);
        assert_eq!(
            h.sum_nanos.load(Relaxed),
            500_000 + 1_000_000 + 1_000_000_000_000
        );
    }
}
