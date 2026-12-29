//! Byte-bounded LRU cache for reconstructed [`BudBlock`]s with single-flight
//! cold-load coalescing.
//!
//! Cache locks never cover `bud.redb` disk reads: when multiple concurrent RPC
//! readers miss on the same road, one reader loads and rebuilds the tree while
//! the others wait on that road's slot and share the resulting `Arc<BudBlock>`.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};

use axion_giga::block::BudBlock;
use axion_storage::bud::BudStore;

/// Default BUD tree cache budget in MiB.
pub const DEFAULT_BUD_CACHE_MIB: usize = 256;

type LoadOutcome = Result<Option<Arc<BudBlock>>, String>;

struct Flight {
    result: Mutex<Option<LoadOutcome>>,
    done: Condvar,
}

impl Flight {
    fn new() -> Self {
        Self {
            result: Mutex::new(None),
            done: Condvar::new(),
        }
    }

    fn finish(&self, outcome: LoadOutcome) {
        let mut guard = self.result.lock().unwrap_or_else(PoisonError::into_inner);
        *guard = Some(outcome);
        self.done.notify_all();
    }

    fn wait(&self) -> LoadOutcome {
        let mut guard = self.result.lock().unwrap_or_else(PoisonError::into_inner);
        while guard.is_none() {
            guard = self
                .done
                .wait(guard)
                .unwrap_or_else(PoisonError::into_inner);
        }
        guard
            .clone()
            .unwrap_or_else(|| Err("BUD load aborted".into()))
    }
}

struct Entry {
    block: Arc<BudBlock>,
    bytes: usize,
    tick: u64,
}

struct State {
    entries: HashMap<u64, Entry>,
    order: BTreeMap<u64, u64>,
    in_flight: HashMap<u64, Arc<Flight>>,
    bytes: usize,
    max_bytes: usize,
    clock: u64,
}

impl State {
    fn get(&mut self, road: u64) -> Option<Arc<BudBlock>> {
        let entry = self.entries.get_mut(&road)?;
        self.order.remove(&entry.tick);
        self.clock = self.clock.wrapping_add(1);
        entry.tick = self.clock;
        self.order.insert(entry.tick, road);
        Some(entry.block.clone())
    }

    fn remove(&mut self, road: u64) {
        if let Some(old) = self.entries.remove(&road) {
            self.order.remove(&old.tick);
            self.bytes = self.bytes.saturating_sub(old.bytes);
        }
    }

    fn insert(&mut self, road: u64, block: Arc<BudBlock>) {
        if self.max_bytes == 0 {
            return;
        }
        let block_bytes = block.heap_bytes();
        if block_bytes > self.max_bytes {
            return;
        }
        self.remove(road);
        while self.bytes.saturating_add(block_bytes) > self.max_bytes {
            let Some((_, oldest_road)) = self.order.pop_first() else {
                break;
            };
            if let Some(removed) = self.entries.remove(&oldest_road) {
                self.bytes = self.bytes.saturating_sub(removed.bytes);
            }
        }
        self.clock = self.clock.wrapping_add(1);
        self.order.insert(self.clock, road);
        self.entries.insert(
            road,
            Entry {
                block,
                bytes: block_bytes,
                tick: self.clock,
            },
        );
        self.bytes = self.bytes.saturating_add(block_bytes);
    }
}

/// Removes `road` from `in_flight` and wakes waiters even if the loader panics.
struct FlightGuard<'a> {
    cache: &'a BudCache,
    road: u64,
    flight: Arc<Flight>,
    finished: bool,
}

impl<'a> FlightGuard<'a> {
    fn complete(mut self, outcome: LoadOutcome) -> LoadOutcome {
        let mut state = self.cache.lock();
        state.in_flight.remove(&self.road);
        if let Ok(Some(ref block)) = outcome {
            state.insert(self.road, block.clone());
        }
        drop(state);
        self.flight.finish(outcome.clone());
        self.finished = true;
        outcome
    }
}

impl Drop for FlightGuard<'_> {
    fn drop(&mut self) {
        if !self.finished {
            let mut state = self.cache.lock();
            state.in_flight.remove(&self.road);
            drop(state);
            self.flight
                .finish(Err("BUD block load panicked".to_string()));
        }
    }
}

/// Byte-bounded LRU cache for reconstructed [`BudBlock`]s.
pub struct BudCache {
    state: Mutex<State>,
}

impl BudCache {
    /// Creates a cache bounded by `max_bytes` of estimated [`BudBlock::heap_bytes`].
    pub fn new(max_bytes: usize) -> Self {
        Self {
            state: Mutex::new(State {
                entries: HashMap::new(),
                order: BTreeMap::new(),
                in_flight: HashMap::new(),
                bytes: 0,
                max_bytes,
                clock: 0,
            }),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Evicts `road` from the cache if present (e.g. after pruning from `bud.redb`).
    pub fn evict(&self, road: u64) {
        self.lock().remove(road);
    }

    /// Returns the cached block for `road`, or loads it from `store` with
    /// single-flight coalescing across concurrent callers.
    pub fn get_or_load(&self, road: u64, store: &BudStore) -> LoadOutcome {
        self.get_or_load_with(road, || store.load(road).map_err(|e| e.to_string()))
    }

    fn get_or_load_with<F>(&self, road: u64, load: F) -> LoadOutcome
    where
        F: FnOnce() -> LoadOutcome,
    {
        let flight = {
            let mut state = self.lock();
            if let Some(block) = state.get(road) {
                return Ok(Some(block));
            }
            if let Some(existing) = state.in_flight.get(&road).cloned() {
                drop(state);
                return existing.wait();
            }
            let flight = Arc::new(Flight::new());
            state.in_flight.insert(road, flight.clone());
            flight
        };

        let guard = FlightGuard {
            cache: self,
            road,
            flight,
            finished: false,
        };
        let outcome = load();
        guard.complete(outcome)
    }

    /// Current estimated cached heap bytes.
    #[cfg(test)]
    fn bytes(&self) -> usize {
        self.lock().bytes
    }

    /// Number of cached blocks.
    #[cfg(test)]
    fn len(&self) -> usize {
        self.lock().entries.len()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Barrier;
    use std::thread;

    use axion_giga::apphash::{AppHashData, BudTree, OwnedBudlet};

    use super::*;

    fn block(height: u64) -> Arc<BudBlock> {
        let budlets = vec![OwnedBudlet {
            key: format!("key-{height}").into_bytes(),
            value: vec![0x00, height as u8, 0xaa],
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
    fn lru_evicts_least_recently_used_within_byte_budget() {
        let b1 = block(1);
        let b2 = block(2);
        let b3 = block(3);
        let size = b1.heap_bytes();
        // Budget fits two blocks, not three.
        let cache = BudCache::new(size * 2 + 16);

        let loads = AtomicUsize::new(0);
        let load = |b: &Arc<BudBlock>| {
            loads.fetch_add(1, Ordering::SeqCst);
            Ok(Some(b.clone()))
        };

        assert!(cache.get_or_load_with(1, || load(&b1)).unwrap().is_some());
        assert!(cache.get_or_load_with(2, || load(&b2)).unwrap().is_some());
        assert_eq!(cache.len(), 2);
        assert_eq!(loads.load(Ordering::SeqCst), 2);

        // Touch block 1 so block 2 becomes LRU.
        assert!(cache.get_or_load_with(1, || load(&b1)).unwrap().is_some());
        assert_eq!(loads.load(Ordering::SeqCst), 2);

        // Inserting block 3 must evict block 2 and keep blocks 1 and 3.
        assert!(cache.get_or_load_with(3, || load(&b3)).unwrap().is_some());
        assert_eq!(cache.len(), 2);
        assert!(cache.bytes() <= size * 2 + 16);

        // Block 1 is still cached; block 2 requires a reload.
        assert!(cache.get_or_load_with(1, || load(&b1)).unwrap().is_some());
        assert_eq!(loads.load(Ordering::SeqCst), 3);
        assert!(cache.get_or_load_with(2, || load(&b2)).unwrap().is_some());
        assert_eq!(loads.load(Ordering::SeqCst), 4);
    }

    #[test]
    fn oversized_block_bypasses_cache_without_evicting_warm_entries() {
        let small = block(1);
        let cache = BudCache::new(small.heap_bytes() + 8);
        cache
            .get_or_load_with(1, || Ok(Some(small.clone())))
            .unwrap();
        assert_eq!(cache.len(), 1);

        let huge_budlets = vec![OwnedBudlet {
            key: b"huge".to_vec(),
            value: vec![0xab; small.heap_bytes() * 2],
            previous: Vec::new(),
            not_modified_since: 0,
        }];
        let huge_tree = BudTree::from_owned(&huge_budlets).unwrap();
        let huge = Arc::new(BudBlock {
            app_data: AppHashData {
                chain_id: 713715,
                height: 2,
                block_hash: [2; 32],
                state_hash: [0x22; 32],
                bud_hash: huge_tree.bud_hash(),
                receipt_hash: [0x44; 32],
                previous: [0x55; 32],
            },
            budlets: huge_budlets,
            tree: huge_tree,
        });

        let loaded = cache
            .get_or_load_with(2, || Ok(Some(huge.clone())))
            .unwrap()
            .unwrap();
        assert_eq!(loaded.app_data.height, 2);
        // Block 1 is still cached; block 2 was not inserted.
        assert_eq!(cache.len(), 1);
        let reloaded = AtomicUsize::new(0);
        cache
            .get_or_load_with(1, || {
                reloaded.fetch_add(1, Ordering::SeqCst);
                Ok(Some(small.clone()))
            })
            .unwrap();
        assert_eq!(reloaded.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn single_flight_coalesces_concurrent_cold_loads() {
        let cache = Arc::new(BudCache::new(1 << 20));
        let loads = Arc::new(AtomicUsize::new(0));
        let start = Arc::new(Barrier::new(4));
        let b = block(7);

        let handles: Vec<_> = (0..4)
            .map(|_| {
                let cache = cache.clone();
                let loads = loads.clone();
                let start = start.clone();
                let b = b.clone();
                thread::spawn(move || {
                    start.wait();
                    cache
                        .get_or_load_with(7, || {
                            loads.fetch_add(1, Ordering::SeqCst);
                            thread::sleep(std::time::Duration::from_millis(25));
                            Ok(Some(b))
                        })
                        .unwrap()
                        .unwrap()
                })
            })
            .collect();

        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert_eq!(loads.load(Ordering::SeqCst), 1);
        for res in &results {
            assert!(Arc::ptr_eq(res, &results[0]));
        }
    }
}
