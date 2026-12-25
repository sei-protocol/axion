//! Records per-road [`BudBlock`]s into `bud.redb` on a background thread so
//! zstd compression and redb writes stay off the execution critical path.

use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;

use axion_giga::block::BudBlock;
use axion_storage::bud::BudStore;
use axion_storage::Result;

/// Blocks waiting beyond which pushing another waits for the writer thread.
const MAX_WAITING: usize = 256;

/// Heap bytes of queued/writing BUD blocks beyond which pushing waits.
const MAX_QUEUED_BYTES: usize = 256 << 20;

/// Blocks recorded between durable `BudStore::sync` calls.
const SYNC_EVERY: u64 = 16;

/// Asynchronous writer for `bud.redb`.
pub struct BudRecorder {
    shared: Arc<Shared>,
    writer: Option<thread::JoinHandle<()>>,
}

struct Shared {
    queue: Mutex<Queue>,
    changed: Condvar,
}

#[derive(Default)]
struct Queue {
    waiting: Vec<Arc<BudBlock>>,
    writing: Vec<Arc<BudBlock>>,
    waiting_bytes: usize,
    writing_bytes: usize,
    max_bytes: usize,
    keep_from: u64,
    queued: u64,
    recorded: u64,
    failed: Option<String>,
    stopped: bool,
}

impl Queue {
    fn full(&self, incoming_bytes: usize) -> bool {
        if self.waiting.len() >= MAX_WAITING {
            return true;
        }
        if self.waiting.is_empty() && self.writing.is_empty() {
            return false;
        }
        let held = self.waiting_bytes.saturating_add(self.writing_bytes);
        held.saturating_add(incoming_bytes) > self.max_bytes
    }
}

impl BudRecorder {
    /// Starts a background writer thread for `store`.
    pub fn spawn(store: Arc<BudStore>) -> Self {
        Self::spawn_with(store, MAX_QUEUED_BYTES)
    }

    fn spawn_with(store: Arc<BudStore>, max_bytes: usize) -> Self {
        let shared = Arc::new(Shared {
            queue: Mutex::new(Queue {
                max_bytes,
                ..Queue::default()
            }),
            changed: Condvar::new(),
        });
        let writer = {
            let shared = shared.clone();
            crate::priority::spawn_at("bud-recorder", true, move || shared.write(&store))
        };
        Self {
            shared,
            writer: Some(writer),
        }
    }

    /// Queues `block` to be written to `bud.redb`, pruning roads `< keep_from`.
    pub fn push(&self, block: Arc<BudBlock>, keep_from: u64) -> Result<()> {
        let bytes = block.heap_bytes();
        let mut queue = self.shared.lock();
        while queue.full(bytes) && queue.failed.is_none() {
            queue = self.shared.wait(queue);
        }
        if let Some(e) = &queue.failed {
            return Err(e.clone().into());
        }
        queue.waiting.push(block);
        queue.waiting_bytes = queue.waiting_bytes.saturating_add(bytes);
        queue.keep_from = keep_from;
        queue.queued += 1;
        self.shared.changed.notify_all();
        Ok(())
    }

    /// Returns a block that is still queued or being written to `bud.redb`.
    pub fn get_in_flight(&self, road: u64) -> Option<Arc<BudBlock>> {
        let queue = self.shared.lock();
        queue
            .waiting
            .iter()
            .rev()
            .chain(queue.writing.iter().rev())
            .find(|b| b.app_data.height == road)
            .cloned()
    }

    /// Waits until every block queued so far has been written to `bud.redb`.
    pub fn wait_recorded(&self) -> Result<()> {
        let mut queue = self.shared.lock();
        let queued = queue.queued;
        while queue.failed.is_none() && queue.recorded < queued {
            queue = self.shared.wait(queue);
        }
        queue.failed.clone().map_or(Ok(()), |e| Err(e.into()))
    }
}

impl Drop for BudRecorder {
    fn drop(&mut self) {
        {
            let mut queue = self.shared.lock();
            queue.stopped = true;
            self.shared.changed.notify_all();
        }
        if let Some(writer) = self.writer.take() {
            let _ = writer.join();
        }
    }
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

    fn write(&self, store: &BudStore) {
        let mut since_sync = 0u64;
        loop {
            let (batch, keep_from) = {
                let mut queue = self.lock();
                while queue.waiting.is_empty() && !queue.stopped {
                    queue = self.wait(queue);
                }
                if queue.waiting.is_empty() && queue.stopped {
                    break;
                }
                let batch = std::mem::take(&mut queue.waiting);
                let bytes = std::mem::take(&mut queue.waiting_bytes);
                queue.writing = batch.clone();
                queue.writing_bytes = bytes;
                (batch, queue.keep_from)
            };
            let count = batch.len() as u64;
            let mut result = store.record(&batch, keep_from);
            since_sync += count;
            if result.is_ok() && since_sync >= SYNC_EVERY {
                result = store.sync();
                since_sync = 0;
            }
            let mut queue = self.lock();
            queue.writing.clear();
            queue.writing_bytes = 0;
            match result {
                Ok(()) => queue.recorded += count,
                Err(e) => {
                    queue.failed = Some(e.to_string());
                    self.changed.notify_all();
                    return;
                }
            }
            self.changed.notify_all();
        }
        if since_sync > 0 {
            let _ = store.sync();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axion_giga::apphash::{AppHashData, BudTree, OwnedBudlet};

    fn block(height: u64) -> Arc<BudBlock> {
        let budlets = vec![OwnedBudlet {
            key: format!("k{height}").into_bytes(),
            value: vec![0, height as u8],
            previous: Vec::new(),
            not_modified_since: 0,
        }];
        let tree = BudTree::from_owned(&budlets).unwrap();
        let app_data = AppHashData {
            chain_id: 713715,
            height,
            block_hash: [height as u8; 32],
            state_hash: [0x22; 32],
            bud_hash: tree.bud_hash(),
            receipt_hash: [0x44; 32],
            previous: [0x55; 32],
        };
        Arc::new(BudBlock {
            app_data,
            budlets,
            tree,
        })
    }

    #[test]
    fn records_and_prunes_asynchronously() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(BudStore::open(dir.path()).unwrap());
        let recorder = BudRecorder::spawn(store.clone());

        for h in 1..=6 {
            recorder.push(block(h), h.saturating_sub(2).max(1)).unwrap();
        }
        recorder.wait_recorded().unwrap();
        drop(recorder);

        assert_eq!(store.last(), Some(6));
        assert!(store.load(6).unwrap().is_some());
    }
}
