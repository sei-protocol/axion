//! Sizes road worker pools and keeps sender recovery, sealing, and bounded
//! deferred drops off the execution pool. No chain locks or disk writes here.

use std::env;
use std::num::NonZero;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, OnceLock};

use axion_giga::block::{decode_with, Block, Decoded, Network};
use rayon::{ThreadPool, ThreadPoolBuilder};

use crate::metrics::METRICS;
use crate::{cpus, priority};

/// The fewest threads a bulk pool gets when the budget allows. On 16 CPUs, 16
/// execution threads with 8 sealing ones beat 16 inline and 12 with 4: with
/// fewer, execution waits on the seal.
const BULK_FLOOR: usize = 8;

/// Threads for a bulk pool that takes one in `per` CPUs of `budget`, and at
/// least `BULK_FLOOR` of them.
pub(super) fn bulk_share(budget: usize, per: usize) -> usize {
    (budget / per).max(budget.min(BULK_FLOOR))
}

/// CPUs per thread in the pool that hashes a road while the next one
/// executes, unless `AXION_SEAL_THREADS` says otherwise.
const CPUS_PER_SEAL_THREAD: usize = 8;

pub(super) fn seal_threads(budget: usize) -> usize {
    bulk_share(budget, CPUS_PER_SEAL_THREAD)
}

static SEAL_OVERRIDE: OnceLock<usize> = OnceLock::new();
static RECOVER_OVERRIDE: OnceLock<usize> = OnceLock::new();

/// Overrides sealing thread count from resolved configuration before `sealer()` runs.
pub fn set_seal_threads(threads: usize) {
    if threads > 0 {
        let _ = SEAL_OVERRIDE.set(threads);
    }
}

/// Overrides sender-recovery thread count from resolved configuration before `recoverer()` runs.
pub fn set_recover_threads(threads: usize) {
    if threads > 0 {
        let _ = RECOVER_OVERRIDE.set(threads);
    }
}

pub fn sealer() -> std::result::Result<ThreadPool, String> {
    let threads = if let Some(&n) = SEAL_OVERRIDE.get() {
        n
    } else {
        match env::var("AXION_SEAL_THREADS") {
            Ok(threads) => threads
                .parse::<NonZero<usize>>()
                .map_err(|e| format!("AXION_SEAL_THREADS: {e}"))?
                .get(),
            Err(_) => seal_threads(cpus::budget()),
        }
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
/// execution, unless `AXION_RECOVER_THREADS` says otherwise. A validator shares
/// the machine with consensus, lane sealing, and RPC admission; a follower
/// does not, so it takes twice as many bulk-priority threads to keep up with
/// high classical transaction rates.
const CPUS_PER_RECOVER_THREAD: usize = 4;
const CPUS_PER_FOLLOWER_RECOVER_THREAD: usize = 2;

pub(super) fn recover_threads(budget: usize, validator: bool) -> usize {
    let per = if validator {
        CPUS_PER_RECOVER_THREAD
    } else {
        CPUS_PER_FOLLOWER_RECOVER_THREAD
    };
    bulk_share(budget, per)
}

pub fn recoverer(validator: bool) -> std::result::Result<Arc<ThreadPool>, String> {
    let threads = if let Some(&n) = RECOVER_OVERRIDE.get() {
        n
    } else {
        match env::var("AXION_RECOVER_THREADS") {
            Ok(threads) => threads
                .parse::<NonZero<usize>>()
                .map_err(|e| format!("AXION_RECOVER_THREADS: {e}"))?
                .get(),
            Err(_) => recover_threads(cpus::budget(), validator),
        }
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

/// Roads' leftovers the drop thread may fall behind by.
const DROPS_AHEAD: usize = 4;

/// Drops `value` on a bulk thread, so freeing a road's outputs does not hold
/// up the next road. It drops in place while that thread is behind.
pub(super) fn drop_apart<T: Send + 'static>(value: T) {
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
pub(super) fn decode_apart(
    recoverer: &ThreadPool,
    network: &Network,
    block: Block,
    known: &(dyn Fn(&[u8; 32]) -> Option<[u8; 20]> + Sync),
) -> Decoded {
    recoverer.install(|| decode_with(network, block, known))
}

/// The most threads in the process's rayon pool unless `RAYON_NUM_THREADS`
/// says otherwise. The pool runs all rayon work, including transaction decoding
/// and state commits, not just road execution. Roads still execute faster up
/// to 16 threads, the CPUs a validator's pod requests.
pub const EXEC_THREADS: usize = 16;
