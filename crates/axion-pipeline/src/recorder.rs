//! Records executed roads into the history on a thread of its own, every
//! waiting road in one write, indexes their transactions on another, and
//! serves the roads not indexed yet.

use std::collections::VecDeque;
use std::mem;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::Instant;

use axion_validator::stats::Actor;

use axion_storage::history::Road;
use axion_storage::{History, Result};

use crate::metrics::{Metrics, Stage, METRICS};

/// Roads waiting beyond which recording another waits for the writer.
const MAX_WAITING: usize = 1024;

/// Roads recorded but not indexed beyond which recording another waits for
/// the indexer. The writer never waits on it, so the lag can pass this by
/// at most one write of roads.
const MAX_UNINDEXED: usize = 256;

/// Bytes of roads waiting, being written and not indexed yet beyond which
/// recording another waits, so a writer or indexer behind holds the chain
/// to its pace rather than gigabytes of large roads.
const MAX_QUEUED_BYTES: usize = 512 << 20;

/// Roads the writer records between making the history durable. A save
/// makes every recorded road durable first, so it waits on these only.
/// The indexer makes its index durable as often.
const SYNC_EVERY: u64 = 16;

pub struct Recorder {
    shared: Arc<Shared>,
    writer: Option<thread::JoinHandle<()>>,
    indexer: Option<thread::JoinHandle<()>>,
}

struct Shared {
    queue: Mutex<Queue>,
    changed: Condvar,
}

#[derive(Default)]
struct Queue {
    waiting: Vec<Arc<Road>>,
    writing: Arc<[Arc<Road>]>,
    /// The writes of roads recorded and not indexed yet, oldest first.
    unindexed: VecDeque<Arc<[Arc<Road>]>>,
    unindexed_roads: usize,
    /// The [`bytes`] of the waiting, the writing and the unindexed roads.
    waiting_bytes: usize,
    writing_bytes: usize,
    unindexed_bytes: usize,
    max_bytes: usize,
    keep_from: u64,
    /// Roads queued, recorded, recorded durably and indexed since the
    /// recorder started, each in the order queued.
    queued: u64,
    recorded: u64,
    synced: u64,
    indexed: u64,
    failed: Option<String>,
    stopped: bool,
    written: bool,
}

impl Queue {
    /// Whether another road waits for the writer or the indexer first. One
    /// road always fits while none waits for either, however large.
    fn full(&self) -> bool {
        let held = self.waiting_bytes + self.writing_bytes + self.unindexed_bytes;
        let waits = !self.waiting.is_empty() || !self.unindexed.is_empty();
        self.waiting.len() >= MAX_WAITING
            || self.unindexed_roads >= MAX_UNINDEXED
            || waits && held >= self.max_bytes
    }

    /// The roads queued and not indexed yet, oldest first.
    fn roads(&self) -> impl DoubleEndedIterator<Item = &Arc<Road>> {
        let unindexed = self.unindexed.iter().flat_map(|roads| roads.iter());
        unindexed.chain(self.writing.iter()).chain(&self.waiting)
    }
}

impl Recorder {
    /// Starts recording into `history` on a thread at bulk priority if
    /// `bulk`; a node with no consensus to keep ahead of it records at the
    /// RPC's priority. Indexing always runs at bulk priority.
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
            let (shared, history) = (shared.clone(), history.clone());
            crate::priority::spawn_at("recorder", bulk, move || {
                let _up = Actor::Recorder.up();
                shared.write(&*history)
            })
        };
        let indexer = {
            let shared = shared.clone();
            crate::priority::spawn_at("indexer", true, move || shared.index(&*history))
        };
        Self {
            shared,
            writer: Some(writer),
            indexer: Some(indexer),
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

    /// Waits until every road queued so far is recorded. A save makes the
    /// recorded roads durable, and needs nothing of their index.
    pub fn wait_recorded(&self) -> Result<()> {
        let mut queue = self.shared.lock();
        let queued = queue.queued;
        while queue.failed.is_none() && queue.recorded < queued {
            queue = self.shared.wait(queue);
        }
        queue.failed.clone().map_or(Ok(()), |e| Err(e.into()))
    }

    /// Waits until every road queued so far is indexed too, so the queue no
    /// longer serves it.
    #[cfg(test)]
    pub fn wait_indexed(&self) -> Result<()> {
        let mut queue = self.shared.lock();
        let queued = queue.queued;
        while queue.failed.is_none() && queue.indexed < queued {
            queue = self.shared.wait(queue);
        }
        queue.failed.clone().map_or(Ok(()), |e| Err(e.into()))
    }

    /// Waits as `wait_recorded` does, but only until `deadline`, and says whether
    /// every road queued so far was recorded by then.
    pub fn wait_recorded_until(&self, deadline: Instant) -> Result<bool> {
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
    pub fn road(&self, number: u64) -> Option<Arc<Road>> {
        self.find(|road| (road.number == number).then_some(()))
            .map(|(road, ())| road)
    }

    /// The newest queued road hashed `hash`.
    pub fn road_by_hash(&self, hash: &[u8; 32]) -> Option<Arc<Road>> {
        self.find(|road| (road.hash == *hash).then_some(()))
            .map(|(road, ())| road)
    }

    /// The number of the oldest queued road.
    pub fn first(&self) -> Option<u64> {
        self.shared.lock().roads().map(|road| road.number).min()
    }

    /// The newest queued road with transaction `hash`, and its index. A
    /// road stays queued until its transactions are indexed, so the history
    /// finds every transaction this does not.
    pub fn tx(&self, hash: &[u8; 32]) -> Option<(Arc<Road>, usize)> {
        self.tx_except(hash, None)
    }

    /// Skip the exact road the caller already scanned, even if it is still queued.
    pub(super) fn tx_except(
        &self,
        hash: &[u8; 32],
        scanned: Option<&Road>,
    ) -> Option<(Arc<Road>, usize)> {
        self.find(|road| {
            if scanned.is_some_and(|head| std::ptr::eq(head, road)) {
                return None;
            }
            road.receipts.iter().position(|r| r.tx_hash == *hash)
        })
    }

    fn find<T>(&self, matches: impl Fn(&Road) -> Option<T>) -> Option<(Arc<Road>, T)> {
        let queue = self.shared.lock();
        let found = queue
            .roads()
            .rev()
            .find_map(|road| matches(road).map(|found| (road.clone(), found)));
        found
    }
}

impl Drop for Recorder {
    fn drop(&mut self) {
        self.shared.lock().stopped = true;
        self.shared.changed.notify_all();
        for thread in [self.writer.take(), self.indexer.take()]
            .into_iter()
            .flatten()
        {
            let _ = thread.join();
        }
    }
}

/// Fails recording when a thread ends without being stopped, as on a
/// panic, so `push` and `wait_recorded` return an error instead of waiting on it.
/// The writer's also tells the indexer that no more roads come.
struct Ended<'a> {
    shared: &'a Shared,
    writer: bool,
}

impl Drop for Ended<'_> {
    fn drop(&mut self) {
        let mut queue = self.shared.lock();
        if !queue.stopped && queue.failed.is_none() {
            queue.failed = Some("the recorder stopped".into());
        }
        queue.written |= self.writer;
        self.shared.changed.notify_all();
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
    /// are left, and hands each write to the indexer.
    fn write(&self, history: &dyn History) {
        let _ended = Ended {
            shared: self,
            writer: true,
        };
        let mut queue = self.lock();
        let mut unsynced = 0;
        loop {
            let started = Instant::now();
            while queue.waiting.is_empty() && !queue.stopped && queue.failed.is_none() {
                queue = self.wait(queue);
            }
            Metrics::add_nanos(&METRICS.record_input_wait_nanos, started.elapsed());
            if queue.failed.is_some() || queue.waiting.is_empty() && queue.stopped {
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
            let written = Self::record(history, &roads, keep_from, &mut unsynced);
            queue = self.lock();
            queue.writing = Arc::default();
            let written_bytes = mem::take(&mut queue.writing_bytes);
            match written {
                Ok(synced) => {
                    queue.recorded += roads.len() as u64;
                    if synced {
                        queue.synced = queue.recorded;
                    }
                    queue.unindexed_roads += roads.len();
                    queue.unindexed_bytes += written_bytes;
                    queue.unindexed.push_back(roads);
                    METRICS
                        .history_unindexed_roads
                        .store(queue.unindexed_roads as u64, Relaxed);
                }
                Err(e) => {
                    queue.failed = Some(e.to_string());
                    queue.waiting.clear();
                    queue.waiting_bytes = 0;
                    self.changed.notify_all();
                    return;
                }
            }
            self.changed.notify_all();
        }
    }

    /// Records `roads`, and tells whether it then made every road recorded
    /// so far durable.
    fn record(
        history: &dyn History,
        roads: &[Arc<Road>],
        keep_from: u64,
        unsynced: &mut u64,
    ) -> Result<bool> {
        let started = Instant::now();
        history.record(roads, keep_from)?;
        let elapsed = started.elapsed();
        Metrics::add_nanos(&METRICS.record_nanos, elapsed);
        METRICS.observe_stage(Stage::Record, elapsed);
        METRICS.record_roads.fetch_add(roads.len() as u64, Relaxed);
        let (mut ok, mut reverted) = (0u64, 0u64);
        for road in roads {
            let n = road.receipts.len() as u64;
            let s = road.receipts.iter().filter(|r| r.status).count() as u64;
            ok += s;
            reverted += n - s;
        }
        METRICS.record_receipts_written(ok, reverted);
        *unsynced += roads.len() as u64;
        if *unsynced < SYNC_EVERY {
            return Ok(false);
        }
        let started = Instant::now();
        history.sync()?;
        Metrics::add_nanos(&METRICS.record_sync_nanos, started.elapsed());
        METRICS.record_syncs.fetch_add(1, Relaxed);
        *unsynced = 0;
        Ok(true)
    }

    /// Indexes the recorded roads in `history` until stopped, once all are
    /// indexed, merging its index tables while none are left to index. A
    /// road stays queued until indexed, so a lookup finds it meanwhile.
    fn index(&self, history: &dyn History) {
        let _ended = Ended {
            shared: self,
            writer: false,
        };
        let mut queue = self.lock();
        let mut unsynced = 0;
        // A merge may be left from before a restart.
        let mut merging = true;
        loop {
            // With nothing to index or merge, it waits for roads, or for a
            // durable history to sync its index against, rather than spin.
            while queue.unindexed.is_empty()
                && !queue.written
                && !merging
                && (unsynced == 0 || queue.indexed > queue.synced)
                && queue.failed.is_none()
            {
                queue = self.wait(queue);
            }
            if queue.failed.is_some() || queue.unindexed.is_empty() && queue.written {
                return;
            }
            let batches: Vec<Arc<[Arc<Road>]>> = queue.unindexed.iter().cloned().collect();
            // The index is made durable only up to roads the history holds
            // durably, so it never indexes a road a crash loses: the roads
            // past the last indexed that are durable, unless it is past them.
            let durable = queue.synced.checked_sub(queue.indexed);
            drop(queue);
            let stepped = Self::index_step(history, &batches, &mut merging, &mut unsynced, durable);
            let indexed_bytes: usize = batches
                .iter()
                .flat_map(|roads| roads.iter())
                .map(|road| bytes(road))
                .sum();
            queue = self.lock();
            let roads: usize = batches.iter().map(|roads| roads.len()).sum();
            queue.unindexed.drain(..batches.len());
            queue.unindexed_roads -= roads;
            queue.unindexed_bytes -= indexed_bytes;
            queue.indexed += roads as u64;
            METRICS
                .history_unindexed_roads
                .store(queue.unindexed_roads as u64, Relaxed);
            if let Err(e) = stepped {
                queue.failed = Some(e.to_string());
                queue.waiting.clear();
                queue.waiting_bytes = 0;
                self.changed.notify_all();
                return;
            }
            self.changed.notify_all();
        }
    }

    /// Indexes `batches` of roads, then merges for a step while merges are
    /// in progress: after each index of roads, and on and on while none are
    /// left to index. Makes the index durable every [`SYNC_EVERY`] roads while
    /// it holds only roads the history holds durably, the `durable` first
    /// roads of `batches`, which it indexes first so a backlog still syncs.
    fn index_step(
        history: &dyn History,
        batches: &[Arc<[Arc<Road>]>],
        merging: &mut bool,
        unsynced: &mut u64,
        durable: Option<u64>,
    ) -> Result<()> {
        let count = |batches: &[Arc<[Arc<Road>]>]| -> u64 {
            batches.iter().map(|roads| roads.len() as u64).sum()
        };
        let roads = count(batches);
        let split = durable.map_or(0, |durable| {
            let mut held = 0;
            batches
                .iter()
                .take_while(|batch| {
                    held += batch.len() as u64;
                    held <= durable
                })
                .count()
        });
        let (synced, rest) = batches.split_at(split);
        for (part, last) in [(synced, false), (rest, true)] {
            if part.is_empty() {
                continue;
            }
            let started = Instant::now();
            for batch in part {
                history.index(batch)?;
            }
            Metrics::add_nanos(&METRICS.record_index_nanos, started.elapsed());
            *unsynced += count(part);
            if !last && *unsynced >= SYNC_EVERY {
                history.sync_index()?;
                *unsynced = 0;
            }
        }
        if roads > 0 {
            // The roads may make a merge due.
            *merging = true;
        }
        if *merging {
            let started = Instant::now();
            *merging = history.merge(roads)?;
            Metrics::add_nanos(&METRICS.record_merge_nanos, started.elapsed());
            // A step alone counts as a road toward a sync, so its writes
            // don't pile up unsynced.
            *unsynced += u64::from(roads == 0);
        }
        let durable = durable.is_some() && rest.is_empty();
        if durable && (*unsynced >= SYNC_EVERY || roads == 0 && !*merging && *unsynced > 0) {
            history.sync_index()?;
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
        fn tx(&self, _: &[u8; 32], _: u64) -> Result<Option<(u64, usize)>> {
            Ok(None)
        }
        fn sync(&self) -> Result<()> {
            Ok(())
        }
    }

    /// Records roads, and indexes them only once let.
    #[derive(Default)]
    struct HeldIndex {
        recorded: Mutex<u64>,
        index_syncs: Mutex<u64>,
        let_index: Mutex<bool>,
        changed: Condvar,
        let_go: Condvar,
    }

    impl History for HeldIndex {
        fn record(&self, roads: &[Arc<Road>], _: u64) -> Result<()> {
            *self.recorded.lock().unwrap() += roads.len() as u64;
            self.changed.notify_all();
            Ok(())
        }
        fn index(&self, _: &[Arc<Road>]) -> Result<()> {
            let mut let_index = self.let_index.lock().unwrap();
            while !*let_index {
                let_index = self.let_go.wait(let_index).unwrap();
            }
            Ok(())
        }
        fn sync_index(&self) -> Result<()> {
            *self.index_syncs.lock().unwrap() += 1;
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
        fn tx(&self, _: &[u8; 32], _: u64) -> Result<Option<(u64, usize)>> {
            Ok(None)
        }
        fn sync(&self) -> Result<()> {
            Ok(())
        }
    }

    /// Lets [`HeldIndex`] index once dropped, so a failed test can't leave
    /// the recorder waiting on it.
    struct LetGo(Arc<HeldIndex>);

    impl Drop for LetGo {
        fn drop(&mut self) {
            *self
                .0
                .let_index
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = true;
            self.0.let_go.notify_all();
        }
    }

    /// A lagging index holds back queueing roads, never writing them, and
    /// the recorder serves the roads it has not indexed.
    #[test]
    fn a_lagging_index_holds_back_queueing_not_recording() {
        let history = Arc::new(HeldIndex::default());
        let recorder = Arc::new(Recorder::spawn(history.clone(), true));
        let let_go = LetGo(history.clone());
        let pushing = {
            let recorder = recorder.clone();
            thread::spawn(move || {
                // The writer can hold as many roads as wait.
                for number in 1..=(2 * MAX_WAITING + MAX_UNINDEXED) as u64 + 8 {
                    // That builds roads only below 256.
                    let road = Road {
                        number,
                        ..axion_storage::history::tests::road(1 + number % 255)
                    };
                    recorder.push(Arc::new(road), 0).unwrap();
                }
            })
        };
        let mut queue = recorder.shared.lock();
        while !(queue.full() && queue.waiting.is_empty() && queue.writing.is_empty()) {
            let wait = std::time::Duration::from_millis(10);
            queue = recorder.shared.changed.wait_timeout(queue, wait).unwrap().0;
        }
        drop(queue);
        thread::sleep(std::time::Duration::from_millis(50));
        assert!(!pushing.is_finished());
        let first = axion_storage::history::tests::road(1).receipts[0].tx_hash;
        assert!(recorder.tx(&first).is_some_and(|(_, at)| at == 0));
        drop(let_go);
        pushing.join().unwrap();
        recorder.wait_indexed().unwrap();
        assert!(recorder.tx(&first).is_none());
    }

    /// A queued road is served as the allocation that was queued, not a
    /// copy of its transactions and receipts made for each reader.
    #[test]
    fn serves_a_queued_road_without_copying_it() {
        let history = Arc::new(HeldIndex::default());
        let recorder = Recorder::spawn(history.clone(), true);
        let _let_go = LetGo(history);
        let road = Arc::new(axion_storage::history::tests::road(1));
        recorder.push(road.clone(), 0).unwrap();
        let by_number = recorder.road(1).unwrap();
        let by_hash = recorder.road_by_hash(&road.hash).unwrap();
        let hash = &road.receipts[0].tx_hash;
        let (by_tx, _) = recorder.tx(hash).unwrap();
        assert!(recorder.tx_except(hash, Some(&road)).is_none());
        let copy = (*road).clone();
        assert!(recorder.tx_except(hash, Some(&copy)).is_some());
        for served in [by_number, by_hash, by_tx] {
            assert!(Arc::ptr_eq(&served, &road));
        }
    }

    #[test]
    fn finds_an_older_transaction_after_skipping_the_head() {
        use axion_storage::history::tests::road;

        let history = Arc::new(HeldIndex::default());
        let recorder = Recorder::spawn(history.clone(), true);
        let _let_go = LetGo(history);
        let older = Arc::new(road(1));
        let head = Arc::new(road(2));
        recorder.push(older.clone(), 0).unwrap();
        recorder.push(head.clone(), 0).unwrap();

        let hash = older.receipts[1].tx_hash;
        assert!(head.receipts.iter().all(|r| r.tx_hash != hash));
        let (found, index) = recorder.tx_except(&hash, Some(&head)).unwrap();
        assert!(Arc::ptr_eq(&found, &older));
        assert_eq!(index, 1);
    }

    /// A writer that ends while a road is being indexed still lets the
    /// indexer end, so stopping the recorder returns.
    #[test]
    fn stops_once_the_writer_ends_during_an_index() {
        let history = Arc::new(HeldIndex::default());
        let recorder = Recorder::spawn(history.clone(), true);
        let let_go = LetGo(history.clone());
        recorder
            .push(Arc::new(axion_storage::history::tests::road(1)), 0)
            .unwrap();
        let mut recorded = history.recorded.lock().unwrap();
        while *recorded == 0 {
            recorded = history.changed.wait(recorded).unwrap();
        }
        drop(recorded);
        let shared = recorder.shared.clone();
        let (stopped, stop) = std::sync::mpsc::channel();
        thread::spawn(move || {
            drop(recorder);
            let _ = stopped.send(());
        });
        let mut queue = shared.lock();
        while !queue.written {
            queue = shared.wait(queue);
        }
        drop((queue, let_go));
        stop.recv_timeout(std::time::Duration::from_secs(10))
            .expect("the recorder stopped");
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
            .push(Arc::new(axion_storage::history::tests::road(1)), 0)
            .unwrap();
        let flushed = recorder.wait_recorded().unwrap_err();
        assert_eq!(flushed.to_string(), "the recorder stopped");
        assert!(recorder
            .push(Arc::new(axion_storage::history::tests::road(1)), 0)
            .is_err());
    }

    /// A road waits while the roads waiting and being written hold the
    /// byte bound, so recording holds a writer's backlog to it.
    #[test]
    fn queued_bytes_hold_back_recording() {
        use axion_storage::history::tests::road;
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
        recorder.wait_recorded().unwrap();
    }

    /// Roads recorded and not indexed yet count toward the byte bound, so a
    /// lagging indexer holds recording to it too.
    #[test]
    fn unindexed_bytes_hold_back_recording() {
        use axion_storage::history::tests::road;
        let history = Arc::new(HeldIndex::default());
        let max_bytes = bytes(&road(1)) + 1;
        let recorder = Arc::new(Recorder::spawn_with(history.clone(), true, max_bytes));
        let let_go = LetGo(history.clone());
        let recorded = |n| {
            let mut recorded = history.recorded.lock().unwrap();
            while *recorded < n {
                recorded = history.changed.wait(recorded).unwrap();
            }
        };
        recorder.push(Arc::new(road(1)), 0).unwrap();
        recorded(1);
        recorder.push(Arc::new(road(2)), 0).unwrap();
        recorded(2);
        let pushing = thread::spawn({
            let recorder = recorder.clone();
            move || recorder.push(Arc::new(road(3)), 0).unwrap()
        });
        thread::sleep(std::time::Duration::from_millis(100));
        let held = !pushing.is_finished();
        drop(let_go);
        assert!(held);
        pushing.join().unwrap();
        recorder.wait_indexed().unwrap();
    }

    /// An indexer behind the writer still makes its index durable at the
    /// roads the history holds durably, rather than only once it catches up.
    #[test]
    fn a_lagging_index_syncs_at_the_durable_roads() {
        use axion_storage::history::tests::road;
        let history = Arc::new(HeldIndex::default());
        let recorder = Recorder::spawn(history.clone(), true);
        let let_go = LetGo(history.clone());
        // A road a write, so the writer makes the first SYNC_EVERY durable.
        for number in 1..=SYNC_EVERY + SYNC_EVERY / 2 {
            recorder.push(Arc::new(road(number)), 0).unwrap();
            recorder.wait_recorded().unwrap();
        }
        assert_eq!(recorder.shared.lock().synced, SYNC_EVERY);
        // Its first step, with no roads yet, may have synced already.
        let synced = *history.index_syncs.lock().unwrap();
        drop(let_go);
        recorder.wait_indexed().unwrap();
        assert!(*history.index_syncs.lock().unwrap() > synced);
    }

    /// `wait_recorded` waits for roads to be recorded, not indexed; a save
    /// needs only the roads.
    #[test]
    fn flushes_without_waiting_for_the_index() {
        let history = Arc::new(HeldIndex::default());
        let recorder = Recorder::spawn(history.clone(), true);
        let let_go = LetGo(history.clone());
        recorder
            .push(Arc::new(axion_storage::history::tests::road(1)), 0)
            .unwrap();
        let deadline = Instant::now() + std::time::Duration::from_secs(10);
        assert!(recorder.wait_recorded_until(deadline).unwrap());
        drop(let_go);
    }

    /// Left alone with no new roads, the recorder keeps stepping `merge` until
    /// `history.merge` reports no merges left.
    #[test]
    fn finishes_merges_while_idle() {
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        struct PendingMerges {
            remaining: AtomicUsize,
            calls: AtomicUsize,
        }
        impl History for PendingMerges {
            fn record(&self, _: &[Arc<Road>], _: u64) -> Result<()> {
                Ok(())
            }
            fn merge(&self, _: u64) -> Result<bool> {
                self.calls.fetch_add(1, SeqCst);
                Ok(self
                    .remaining
                    .try_update(SeqCst, SeqCst, |n| n.checked_sub(1))
                    .is_ok())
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
            fn tx(&self, _: &[u8; 32], _: u64) -> Result<Option<(u64, usize)>> {
                Ok(None)
            }
            fn sync(&self) -> Result<()> {
                Ok(())
            }
        }
        let history = Arc::new(PendingMerges {
            remaining: AtomicUsize::new(3),
            calls: AtomicUsize::new(0),
        });
        let recorder = Recorder::spawn(history.clone(), true);
        let deadline = Instant::now() + std::time::Duration::from_secs(10);
        while history.calls.load(SeqCst) < 4 {
            assert!(Instant::now() < deadline, "merges left");
            thread::sleep(std::time::Duration::from_millis(1));
        }
        drop(recorder);
        assert_eq!(history.remaining.load(SeqCst), 0);
        assert_eq!(history.calls.load(SeqCst), 4);
    }
}
