//! Atomic storage and disk-usage counters exported by `axion-pipeline`'s
//! Prometheus listener under the `axion_follow_*` metric names.

use std::sync::atomic::AtomicU64;
use std::sync::Mutex;

pub struct Metrics {
    pub repairs: AtomicU64,
    pub record_bytes: AtomicU64,
    pub history_index_tables: AtomicU64,
    pub history_merge_keys: AtomicU64,
    pub history_merge_late_roads: AtomicU64,
    pub history_merges_late: AtomicU64,
    pub history_prune_roads: AtomicU64,
    /// Bytes on disk by store, and free and in all on the `--data` volume,
    /// as last sampled.
    pub disk: Mutex<Vec<(&'static str, u64)>>,
    pub disk_free: AtomicU64,
    pub disk_size: AtomicU64,
}

impl Metrics {
    const fn new() -> Self {
        Self {
            repairs: AtomicU64::new(0),
            record_bytes: AtomicU64::new(0),
            history_index_tables: AtomicU64::new(0),
            history_merge_keys: AtomicU64::new(0),
            history_merge_late_roads: AtomicU64::new(0),
            history_merges_late: AtomicU64::new(0),
            history_prune_roads: AtomicU64::new(0),
            disk: Mutex::new(Vec::new()),
            disk_free: AtomicU64::new(0),
            disk_size: AtomicU64::new(0),
        }
    }
}

pub static METRICS: Metrics = Metrics::new();
