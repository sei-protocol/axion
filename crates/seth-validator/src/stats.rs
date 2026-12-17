//! Counters a committee member keeps about its own work.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::time::Duration;

/// A long-lived thread whose running is exported as `seth_actor_up`.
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

#[derive(Default)]
pub struct Stats {
    /// Blocks produced on this member's own lane.
    pub lane_blocks: AtomicU64,
    /// Signatures produced over this member's lane blocks.
    pub lane_signatures: AtomicU64,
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

    pub(crate) fn bump_by(counter: &AtomicU64, amount: u64) {
        counter.fetch_add(amount, Relaxed);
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
}
