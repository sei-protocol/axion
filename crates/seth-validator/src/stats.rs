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
    /// Of those, views with nothing to decide: no proposal came, and neither
    /// this member's mempool nor any LaneQC held work for a road.
    pub views_idle: AtomicU64,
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
}

impl Stats {
    pub(crate) fn bump(counter: &AtomicU64) {
        counter.fetch_add(1, Relaxed);
    }

    pub(crate) fn add(counter: &AtomicU64, d: Duration) {
        counter.fetch_add(d.as_nanos().try_into().unwrap_or(u64::MAX), Relaxed);
    }
}
