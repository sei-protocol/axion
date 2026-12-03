//! Records executed roads into the history on a thread of its own, every
//! waiting road in one write, and serves the roads not written yet.

use std::collections::HashSet;
use std::mem;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::Instant;

use seth_validator::stats::Actor;

use crate::history::Road;
use crate::metrics::{Metrics, METRICS};
use crate::storage::{History, Result};

/// Roads waiting beyond which recording another waits for the writer.
const MAX_WAITING: usize = 1024;

/// Bytes of roads waiting and being written beyond which recording another
/// waits for the writer, so a writer behind holds the chain to its pace
/// rather than gigabytes of large roads.
const MAX_QUEUED_BYTES: usize = 512 << 20;

/// Roads the writer records between making the history durable. A save
/// makes every recorded road durable first, so it waits on these only.
const SYNC_EVERY: u64 = 16;

pub struct Recorder {
    shared: Arc<Shared>,
    writer: Option<thread::JoinHandle<()>>,
}

struct Shared {
    queue: Mutex<Queue>,
    changed: Condvar,
}

#[derive(Default)]
struct Queue {
    waiting: Vec<Arc<Road>>,
    writing: Arc<[Arc<Road>]>,
    /// The [`bytes`] of the waiting and the writing roads.
    waiting_bytes: usize,
    writing_bytes: usize,
    max_bytes: usize,
    keep_from: u64,
    /// Roads queued and roads recorded since the recorder started.
    queued: u64,
    recorded: u64,
    failed: Option<String>,
    stopped: bool,
}

impl Recorder {
    /// Starts recording into `history` on a thread at bulk priority if
    /// `bulk`; a node with no consensus to keep ahead of it records at the
    /// RPC's priority.
    pub fn spawn(history: Arc<dyn History>, bulk: bool) -> Self {
        Self::spawn_with(history, bulk, MAX_QUEUED_BYTES)
    }

    fn spawn_with(history: Arc<dyn History>, bulk: bool, max_bytes: usize) -> Self {
        let shared = Arc::new(Shared {
            queue: Mutex::new(Queue {
                max_bytes,
                ..Queue::default()
            }),
            changed: Condvar::new(),
        });
        let writer = {
            let shared = shared.clone();
            crate::priority::spawn_at("recorder", bulk, move || {
                let _up = Actor::Recorder.up();
                shared.write(&*history)
            })
        };
        Self {
            shared,
            writer: Some(writer),
        }
    }

    /// Queues `road` to be recorded, keeping the roads from `keep_from` on.
    pub fn push(&self, road: Arc<Road>, keep_from: u64) -> Result<()> {
        let bytes = bytes(&road);
        let mut queue = self.shared.lock();
        if queue.full() {
            let started = Instant::now();
            while queue.full() && queue.failed.is_none() {
                queue = self.shared.wait(queue);
            }
            Metrics::add_nanos(&METRICS.record_wait_nanos, started.elapsed());
        }
        if let Some(e) = &queue.failed {
            return Err(e.clone().into());
        }
        queue.waiting.push(road);
        queue.waiting_bytes += bytes;
        queue.keep_from = keep_from;
        queue.queued += 1;
        self.shared.changed.notify_all();
        Ok(())
    }

    /// Waits until every road queued so far is recorded.
    pub fn flush(&self) -> Result<()> {
        let mut queue = self.shared.lock();
        let queued = queue.queued;
        while queue.failed.is_none() && queue.recorded < queued {
            queue = self.shared.wait(queue);
        }
        queue.failed.clone().map_or(Ok(()), |e| Err(e.into()))
    }

    /// Waits as `flush` does, but only until `deadline`, and says whether
    /// every road queued so far was recorded by then.
    pub fn flush_until(&self, deadline: Instant) -> Result<bool> {
        let mut queue = self.shared.lock();
        let queued = queue.queued;
        while queue.failed.is_none() && queue.recorded < queued {
            let Some(left) = deadline.checked_duration_since(Instant::now()) else {
                return Ok(false);
            };
            queue = self
                .shared
                .changed
                .wait_timeout(queue, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        queue.failed.clone().map_or(Ok(true), |e| Err(e.into()))
    }

    /// The roads waiting to be written, and whether recording failed.
    pub fn status(&self) -> (usize, bool) {
        let queue = self.shared.lock();
        (queue.waiting.len(), queue.failed.is_some())
    }

    /// The newest queued road numbered `number`.
    pub fn road(&self, number: u64) -> Option<Road> {
        self.find(|road| (road.number == number).then_some(()))
            .map(|(road, ())| road)
    }

    /// The newest queued road hashed `hash`.
    pub fn road_by_hash(&self, hash: &[u8; 32]) -> Option<Road> {
        self.find(|road| (road.hash == *hash).then_some(()))
            .map(|(road, ())| road)
    }

    /// The number of the oldest queued road.
    pub fn first(&self) -> Option<u64> {
        let queue = self.shared.lock();
        queue
            .writing
            .iter()
            .chain(&queue.waiting)
            .map(|road| road.number)
            .min()
    }

    /// The newest queued road with transaction `hash`, and its index.
    pub fn tx(&self, hash: &[u8; 32]) -> Option<(Road, usize)> {
        self.find(|road| road.receipts.iter().position(|r| r.tx_hash == *hash))
    }

    /// Adds the transaction hashes of the queued roads below `below`.
    pub fn tx_hashes(&self, below: u64, hashes: &mut HashSet<[u8; 32]>) {
        let queue = self.shared.lock();
        let queued = queue.writing.iter().chain(&queue.waiting);
        let receipts = queued
            .filter(|road| road.number < below)
            .flat_map(|road| &road.receipts);
        hashes.extend(receipts.map(|r| r.tx_hash));
    }

    fn find<T>(&self, matches: impl Fn(&Road) -> Option<T>) -> Option<(Road, T)> {
        let queue = self.shared.lock();
        let queued = queue.writing.iter().chain(&queue.waiting);
        queued
            .rev()
            .find_map(|road| matches(road).map(|found| (Road::clone(road), found)))
    }
}

impl Drop for Recorder {
    fn drop(&mut self) {
        self.shared.lock().stopped = true;
        self.shared.changed.notify_all();
        if let Some(writer) = self.writer.take() {
            let _ = writer.join();
        }
    }
}

/// Fails recording when the writer ends without being stopped, as on a
/// panic, so `push` and `flush` return an error instead of waiting on it.
struct Ended<'a>(&'a Shared);

impl Drop for Ended<'_> {
    fn drop(&mut self) {
        let mut queue = self.0.lock();
        if !queue.stopped && queue.failed.is_none() {
            queue.failed = Some("the recorder stopped".into());
        }
        self.0.changed.notify_all();
    }
}

impl Queue {
    /// Whether another road waits for the writer first. One road always
    /// fits while none waits, however large.
    fn full(&self) -> bool {
        self.waiting.len() >= MAX_WAITING
            || !self.waiting.is_empty() && self.waiting_bytes + self.writing_bytes >= self.max_bytes
    }
}

/// Roughly the heap bytes of `road`: its transactions, receipts and logs.
fn bytes(road: &Road) -> usize {
    let txs = mem::size_of_val(&road.txs[..]) + road.txs.iter().map(Vec::len).sum::<usize>();
    let logs = road.receipts.iter().flat_map(|r| &r.logs);
    let logs: usize = logs
        .map(|log| mem::size_of_val(log) + mem::size_of_val(&log.topics[..]) + log.data.len())
        .sum();
    txs + mem::size_of_val(&road.receipts[..]) + logs
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn wait<'a>(&self, queue: MutexGuard<'a, Queue>) -> MutexGuard<'a, Queue> {
        self.changed
            .wait(queue)
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Records the waiting roads into `history` until stopped, once none
    /// are left, merging its index tables while none are waiting.
    fn write(&self, history: &dyn History) {
        let _ended = Ended(self);
        let mut queue = self.lock();
        let mut unsynced = 0;
        // A merge may be left from before a restart.
        let mut merging = true;
        loop {
            while queue.waiting.is_empty() && !queue.stopped && !merging {
                queue = self.wait(queue);
            }
            if queue.waiting.is_empty() && queue.stopped {
                return;
            }
            let roads: Arc<[Arc<Road>]> = mem::take(&mut queue.waiting).into();
            queue.writing = roads.clone();
            queue.writing_bytes = mem::take(&mut queue.waiting_bytes);
            let keep_from = queue.keep_from;
            drop(queue);
            let _span = tracing::debug_span!(
                "roads",
                stage = "record",
                first = roads.first().map(|r| r.number),
                last = roads.last().map(|r| r.number)
            )
            .entered();
            let written = Self::step(history, &roads, keep_from, &mut merging, &mut unsynced);
            queue = self.lock();
            queue.writing = Arc::default();
            queue.writing_bytes = 0;
            queue.recorded += roads.len() as u64;
            if let Err(e) = written {
                queue.failed = Some(e.to_string());
                queue.waiting.clear();
                queue.waiting_bytes = 0;
                self.changed.notify_all();
                return;
            }
            self.changed.notify_all();
        }
    }

    /// Records `roads`, then merges for a step while merges are in progress:
    /// after each write of roads, and on and on while none are waiting.
    fn step(
        history: &dyn History,
        roads: &[Arc<Road>],
        keep_from: u64,
        merging: &mut bool,
        unsynced: &mut u64,
    ) -> Result<()> {
        if !roads.is_empty() {
            let started = Instant::now();
            history.record(roads, keep_from)?;
            Metrics::add_nanos(&METRICS.record_nanos, started.elapsed());
            METRICS.record_roads.fetch_add(roads.len() as u64, Relaxed);
            *unsynced += roads.len() as u64;
            // The roads may make a merge due.
            *merging = true;
        }
        if *merging {
            let started = Instant::now();
            *merging = history.merge(roads.len() as u64)?;
            Metrics::add_nanos(&METRICS.record_merge_nanos, started.elapsed());
            // A step alone counts as a road toward a sync, so its writes
            // don't pile up unsynced.
            *unsynced += u64::from(roads.is_empty());
        }
        if *unsynced >= SYNC_EVERY {
            let started = Instant::now();
            history.sync()?;
            Metrics::add_nanos(&METRICS.record_sync_nanos, started.elapsed());
            METRICS.record_syncs.fetch_add(1, Relaxed);
            *unsynced = 0;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A history that records nothing: it panics if told to, and otherwise
    /// waits until opened.
    #[derive(Default)]
    struct Stub {
        panics: bool,
        open: Mutex<bool>,
        opened: Condvar,
    }

    impl Stub {
        fn open(&self) {
            *self.open.lock().unwrap() = true;
            self.opened.notify_all();
        }
    }

    impl History for Stub {
        fn record(&self, _: &[Arc<Road>], _: u64) -> Result<()> {
            assert!(!self.panics, "recording");
            let mut open = self.open.lock().unwrap();
            while !*open {
                open = self.opened.wait(open).unwrap();
            }
            Ok(())
        }
        fn merge(&self, _: u64) -> Result<bool> {
            Ok(false)
        }
        fn road(&self, _: u64) -> Result<Option<Road>> {
            Ok(None)
        }
        fn road_by_hash(&self, _: &[u8; 32]) -> Result<Option<Road>> {
            Ok(None)
        }
        fn first(&self) -> Result<Option<u64>> {
            Ok(None)
        }
        fn tx(&self, _: &[u8; 32]) -> Result<Option<(Road, usize)>> {
            Ok(None)
        }
        fn sync(&self) -> Result<()> {
            Ok(())
        }
    }

    /// A writer that panics fails recording, so nothing waits on it.
    #[test]
    fn a_panicked_writer_fails_recording() {
        let panicking = Stub {
            panics: true,
            ..Stub::default()
        };
        let recorder = Recorder::spawn(Arc::new(panicking), true);
        recorder
            .push(Arc::new(crate::history::tests::road(1)), 0)
            .unwrap();
        let flushed = recorder.flush().unwrap_err();
        assert_eq!(flushed.to_string(), "the recorder stopped");
        assert!(recorder
            .push(Arc::new(crate::history::tests::road(1)), 0)
            .is_err());
    }

    /// A road waits while the roads waiting and being written hold the
    /// byte bound, so recording holds a writer's backlog to it.
    #[test]
    fn queued_bytes_hold_back_recording() {
        use crate::history::tests::road;
        let history = Arc::new(Stub::default());
        let max_bytes = bytes(&road(1)) + 1;
        let recorder = Arc::new(Recorder::spawn_with(history.clone(), true, max_bytes));
        recorder.push(Arc::new(road(1)), 0).unwrap();
        while recorder.status().0 > 0 {
            thread::yield_now();
        }
        recorder.push(Arc::new(road(2)), 0).unwrap();
        let pushing = thread::spawn({
            let recorder = recorder.clone();
            move || recorder.push(Arc::new(road(3)), 0).unwrap()
        });
        thread::sleep(std::time::Duration::from_millis(100));
        let held = !pushing.is_finished();
        history.open();
        assert!(held);
        pushing.join().unwrap();
        recorder.flush().unwrap();
    }
}
