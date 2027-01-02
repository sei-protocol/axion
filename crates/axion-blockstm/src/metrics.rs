//! Process-wide counters and histograms for Block-STM execution.

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

/// Upper bounds for the per-road rerun depth histogram.
///
/// The `0` bucket counts clean parallel roads with zero validation aborts.
pub const RERUN_DEPTH_BOUNDS: [u64; 12] = [0, 1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024];

/// How a road was executed by [`crate::BlockStm`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum RoadOutcome {
    /// Speculative execution produced the road's output.
    Parallel = 0,
    /// Speculative execution fell back to sequential execution.
    Fallback = 1,
    /// Road skipped speculation (worker, size, gas or shared-write policy).
    Sequential = 2,
}

impl RoadOutcome {
    /// Every outcome in index order, paired with its Prometheus label value.
    pub const ALL: [(Self, &'static str); 3] = [
        (Self::Parallel, "parallel"),
        (Self::Fallback, "fallback"),
        (Self::Sequential, "sequential"),
    ];
}

/// Kind of state read whose mismatch triggered a validation abort.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum ConflictKind {
    /// Account balance, nonce, or code hash changed.
    Account = 0,
    /// Contract storage slot changed (or account was reset).
    Slot = 1,
}

impl ConflictKind {
    /// Every conflict kind in index order, paired with its Prometheus label value.
    pub const ALL: [(Self, &'static str); 2] = [(Self::Account, "account"), (Self::Slot, "slot")];
}

/// Process-wide Block-STM counters and histograms.
pub struct Metrics {
    /// Roads executed, indexed by [`RoadOutcome`].
    pub roads: [AtomicU64; RoadOutcome::ALL.len()],
    /// Executed transactions discarded when a sequential prefix declines.
    pub discarded_prefix: AtomicU64,
    /// Suffix calls verified by storage exclusivity and any shared boundaries.
    pub verified_private: AtomicU64,
    /// Suffix attempts discarded before STM or a sequential restart.
    pub discarded_private: AtomicU64,
    /// Completed speculative STM runs, including later invalidations.
    pub stm_executions: AtomicU64,
    /// STM attempts interrupted while waiting for an earlier write.
    pub stm_blocked: AtomicU64,
    /// Total validation aborts (speculative transaction reruns).
    pub reruns: AtomicU64,
    /// Validation conflicts, indexed by [`ConflictKind`].
    pub conflicts: [AtomicU64; ConflictKind::ALL.len()],
    /// Per-road rerun counts, bucketed by [`RERUN_DEPTH_BOUNDS`] plus `+Inf`.
    pub rerun_depth_buckets: [AtomicU64; RERUN_DEPTH_BOUNDS.len() + 1],
    /// Sum of per-road rerun counts observed into `rerun_depth_buckets`.
    pub rerun_depth_sum: AtomicU64,
}

impl Metrics {
    const fn new() -> Self {
        Self {
            roads: [const { AtomicU64::new(0) }; RoadOutcome::ALL.len()],
            discarded_prefix: AtomicU64::new(0),
            verified_private: AtomicU64::new(0),
            discarded_private: AtomicU64::new(0),
            stm_executions: AtomicU64::new(0),
            stm_blocked: AtomicU64::new(0),
            reruns: AtomicU64::new(0),
            conflicts: [const { AtomicU64::new(0) }; ConflictKind::ALL.len()],
            rerun_depth_buckets: [const { AtomicU64::new(0) }; RERUN_DEPTH_BOUNDS.len() + 1],
            rerun_depth_sum: AtomicU64::new(0),
        }
    }

    pub(crate) fn record_sequential(&self) {
        self.roads[RoadOutcome::Sequential as usize].fetch_add(1, Relaxed);
    }

    pub(crate) fn record_attempted(
        &self,
        outcome: RoadOutcome,
        aborts: usize,
        conflicts: [usize; ConflictKind::ALL.len()],
    ) {
        self.roads[outcome as usize].fetch_add(1, Relaxed);
        let aborts = aborts as u64;
        if aborts > 0 {
            self.reruns.fetch_add(aborts, Relaxed);
        }
        for (slot, count) in self.conflicts.iter().zip(conflicts) {
            if count > 0 {
                slot.fetch_add(count as u64, Relaxed);
            }
        }
        let bucket = RERUN_DEPTH_BOUNDS.partition_point(|&bound| bound < aborts);
        self.rerun_depth_buckets[bucket].fetch_add(1, Relaxed);
        if aborts > 0 {
            self.rerun_depth_sum.fetch_add(aborts, Relaxed);
        }
    }
}

/// Process-wide Block-STM metrics read by the Prometheus exporter.
pub static METRICS: Metrics = Metrics::new();

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_outcomes_conflicts_and_rerun_depth_buckets() {
        let m = Metrics::new();
        m.record_sequential();
        m.record_attempted(RoadOutcome::Parallel, 0, [0, 0]);
        m.record_attempted(RoadOutcome::Parallel, 3, [2, 1]);
        m.record_attempted(RoadOutcome::Fallback, 2000, [1500, 500]);

        assert_eq!(m.roads[RoadOutcome::Parallel as usize].load(Relaxed), 2);
        assert_eq!(m.roads[RoadOutcome::Fallback as usize].load(Relaxed), 1);
        assert_eq!(m.roads[RoadOutcome::Sequential as usize].load(Relaxed), 1);
        assert_eq!(m.reruns.load(Relaxed), 2003);
        assert_eq!(
            m.conflicts[ConflictKind::Account as usize].load(Relaxed),
            1502
        );
        assert_eq!(m.conflicts[ConflictKind::Slot as usize].load(Relaxed), 501);
        assert_eq!(m.rerun_depth_sum.load(Relaxed), 2003);
        // 0 -> bucket 0 (le=0), 3 -> bucket 3 (le=4), 2000 -> +Inf bucket (index 12)
        assert_eq!(m.rerun_depth_buckets[0].load(Relaxed), 1);
        assert_eq!(m.rerun_depth_buckets[3].load(Relaxed), 1);
        assert_eq!(
            m.rerun_depth_buckets[RERUN_DEPTH_BOUNDS.len()].load(Relaxed),
            1
        );
    }
}
