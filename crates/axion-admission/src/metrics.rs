//! Atomic admission counters exported by `axion-pipeline`'s Prometheus listener
//! under the `axion_*` metric names.

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::Instant;

pub struct Metrics {
    pub senders_taken: AtomicU64,
    pub senders_dropped: AtomicU64,
    pub forwarded_senders_taken: AtomicU64,
    pub forwarded_senders_dropped: AtomicU64,
    pub refused: AtomicU64,
    pub refuse_nanos: AtomicU64,
}

impl Metrics {
    const fn new() -> Self {
        Self {
            senders_taken: AtomicU64::new(0),
            senders_dropped: AtomicU64::new(0),
            forwarded_senders_taken: AtomicU64::new(0),
            forwarded_senders_dropped: AtomicU64::new(0),
            refused: AtomicU64::new(0),
            refuse_nanos: AtomicU64::new(0),
        }
    }

    /// Counts an admitted sender a road's decode took.
    pub fn sender_taken(&self) {
        self.senders_taken.fetch_add(1, Relaxed);
    }

    /// Counts an admitted sender dropped before a road's decode took it.
    pub fn sender_dropped(&self) {
        self.senders_dropped.fetch_add(1, Relaxed);
    }

    /// Counts a forwarded sender a road's decode took.
    pub fn forwarded_sender_taken(&self) {
        self.forwarded_senders_taken.fetch_add(1, Relaxed);
    }

    /// Counts a forwarded sender evicted by age or size.
    pub fn forwarded_sender_dropped(&self) {
        self.forwarded_senders_dropped.fetch_add(1, Relaxed);
    }

    /// Counts a transaction submitted at `started` and refused.
    pub fn refused(&self, started: Instant) {
        self.refused.fetch_add(1, Relaxed);
        let nanos = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
        self.refuse_nanos.fetch_add(nanos, Relaxed);
    }
}

pub static METRICS: Metrics = Metrics::new();
