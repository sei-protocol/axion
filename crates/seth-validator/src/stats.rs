//! Counters a committee member keeps about its own work.

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::Duration;

#[derive(Default)]
pub struct Stats {
    /// Blocks produced on this member's own lane.
    pub lane_blocks: AtomicU64,
    /// Own lane blocks that a CommitQC has finalised.
    pub lane_blocks_final: AtomicU64,
    /// Time from producing each finalised own lane block to its CommitQC.
    pub lane_final_nanos: AtomicU64,
    pub proposals: AtomicU64,
    pub prepare_votes: AtomicU64,
    pub commit_votes: AtomicU64,
    pub timeout_votes: AtomicU64,
    /// Views that ran out their timeout here.
    pub views_timed_out: AtomicU64,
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

    pub(crate) fn waited(&self, d: Duration) {
        Self::observe(&self.wait, &self.wait_nanos, d);
    }

    pub(crate) fn held(&self, d: Duration) {
        Self::observe(&self.hold, &self.hold_nanos, d);
    }

    fn observe(buckets: &[AtomicU64; LOCK_BUCKETS], nanos: &AtomicU64, d: Duration) {
        let micros = u64::try_from(d.as_micros()).unwrap_or(u64::MAX);
        let bucket = (u64::BITS - micros.leading_zeros()) as usize;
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
