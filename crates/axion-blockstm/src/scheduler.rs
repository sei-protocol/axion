//! The collaborative scheduler of Block-STM (Gelashvili et al., 2022,
//! algorithms 4 and 5): workers pull the lowest pending execution or
//! validation task, so re-executions start at once on any free worker.

use std::num::NonZeroUsize;
use std::ops::Deref;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::SeqCst};
use std::sync::Mutex;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Task {
    Execute(usize, usize),
    Validate(usize, usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Status {
    /// Waiting for the preceding sender transaction before incarnation zero.
    Parked,
    Ready,
    Executing,
    Executed,
    Aborting,
}

/// Keeps a counter every worker writes off the lines of the others, as
/// crossbeam's `CachePadded` does on aarch64 and x86_64.
#[repr(align(128))]
struct Padded<T>(T);

impl<T> Deref for Padded<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.0
    }
}

/// The next transaction of the same sender is known before execution.
/// Keep that edge inline so seeding a long chain allocates no wait lists.
#[derive(Default)]
struct Dependents {
    sender_next: Option<NonZeroUsize>,
    blocked: Vec<usize>,
}

impl Dependents {
    fn iter(&self) -> impl Iterator<Item = usize> + '_ {
        self.sender_next
            .into_iter()
            .map(NonZeroUsize::get)
            .chain(self.blocked.iter().copied())
    }
}

pub(crate) struct Scheduler {
    len: usize,
    /// Bit `tx` is set while `tx` is in `Status::Ready` and unclaimed.
    ready_exec: Vec<AtomicU64>,
    /// Lower bound on the first non-zero word in `ready_exec`.
    min_exec_word: Padded<AtomicUsize>,
    /// Bit `tx` is set once `tx` has finished its first execution.
    exec_done: Vec<AtomicU64>,
    /// Lowest transaction that has not yet finished its first execution.
    /// Validation stays below this watermark so it does not validate past
    /// unexecuted transactions whose first writes would reset it.
    first_unexecuted: Padded<AtomicUsize>,
    validation_idx: Padded<AtomicUsize>,
    decrease_cnt: Padded<AtomicUsize>,
    num_active: Padded<AtomicUsize>,
    done: AtomicBool,
    status: Vec<Mutex<(usize, Status)>>,
    dependents: Vec<Mutex<Dependents>>,
    /// First-execution successors on paths longer than the fair share.
    #[cfg(feature = "exact-repair")]
    priority: Vec<bool>,
}

impl Scheduler {
    pub(crate) fn new(len: usize) -> Self {
        let words = len.div_ceil(64);
        let ready_exec = (0..words)
            .map(|w| {
                let rem = len - w * 64;
                let mask = if rem >= 64 {
                    u64::MAX
                } else {
                    (1u64 << rem) - 1
                };
                AtomicU64::new(mask)
            })
            .collect();
        let exec_done = (0..words).map(|_| AtomicU64::new(0)).collect();
        Self {
            len,
            ready_exec,
            min_exec_word: Padded(AtomicUsize::new(0)),
            exec_done,
            first_unexecuted: Padded(AtomicUsize::new(0)),
            validation_idx: Padded(AtomicUsize::new(0)),
            decrease_cnt: Padded(AtomicUsize::new(0)),
            num_active: Padded(AtomicUsize::new(0)),
            done: AtomicBool::new(len == 0),
            status: (0..len).map(|_| Mutex::new((0, Status::Ready))).collect(),
            dependents: (0..len).map(|_| Mutex::default()).collect(),
            #[cfg(feature = "exact-repair")]
            priority: Vec::new(),
        }
    }

    /// Link consecutive transactions before handing the scheduler to workers.
    /// No worker has claimed `tx`, so parking it costs no active task. The
    /// predecessor drains the edge exactly once, even if it writes nothing.
    pub(crate) fn park_sender(&mut self, previous: usize, tx: usize) {
        debug_assert!(previous < tx);
        let deps = self.dependents[previous].get_mut().unwrap();
        debug_assert!(deps.sender_next.is_none());
        deps.sender_next = NonZeroUsize::new(tx);
        let status = self.status[tx].get_mut().unwrap();
        debug_assert_eq!(status.1, Status::Ready);
        status.1 = Status::Parked;
        *self.ready_exec[tx / 64].get_mut() &= !(1u64 << (tx % 64));
    }

    /// Claim an ordinary first execution before starting any workers.
    /// The caller supplies an unlinked, ready job with no sender edges.
    pub(crate) fn claim_sample(&mut self, tx: usize) {
        let status = self.status[tx].get_mut().unwrap();
        debug_assert_eq!(*status, (0, Status::Ready));
        debug_assert!(self.dependents[tx].get_mut().unwrap().sender_next.is_none());
        *self.ready_exec[tx / 64].get_mut() &= !(1u64 << (tx % 64));
        status.1 = Status::Executing;
        self.num_active.fetch_add(1, SeqCst);
    }

    /// Optional queue ordering only. An edge always points forward,
    /// consumes an empty handoff slot and parks a previously ready call.
    /// No sender edge is overwritten and no memory estimate is created.
    #[cfg(feature = "exact-repair")]
    pub(crate) fn try_park_hint(&mut self, previous: usize, tx: usize) -> bool {
        if previous >= tx
            || tx >= self.len
            || self.status[tx].get_mut().unwrap().1 != Status::Ready
            || self.dependents[previous]
                .get_mut()
                .unwrap()
                .sender_next
                .is_some()
        {
            return false;
        }
        self.park_sender(previous, tx);
        true
    }

    /// Only run before starting workers. Sender chains and accepted
    /// hints form disjoint forward paths. Walk from each ready head so
    /// that rejected hints cannot inflate the priority of a short path.
    #[cfg(feature = "exact-repair")]
    pub(crate) fn prioritize_paths(&mut self, workers: usize) -> usize {
        if workers < 2 {
            return 0;
        }
        let limit = self.len.div_ceil(workers);
        let mut count = 0;
        for head in 0..self.len {
            if self.status[head].get_mut().unwrap().1 != Status::Ready {
                continue;
            }
            let mut last = head;
            let mut len = 1;
            while let Some(next) = self.dependents[last].get_mut().unwrap().sender_next {
                last = next.get();
                len += 1;
            }
            if len > limit {
                self.priority.resize(self.len, false);
                let mut i = head;
                while i != last {
                    i = self.dependents[i]
                        .get_mut()
                        .unwrap()
                        .sender_next
                        .unwrap()
                        .get();
                    self.priority[i] = true;
                    count += 1;
                }
            }
        }
        count
    }

    pub(crate) fn done(&self) -> bool {
        self.done.load(SeqCst)
    }

    pub(crate) fn halt(&self) {
        self.done.store(true, SeqCst);
    }

    fn status(&self, tx: usize) -> std::sync::MutexGuard<'_, (usize, Status)> {
        self.status[tx].lock().unwrap_or_else(|e| e.into_inner())
    }

    fn decrease_validation_idx(&self, tx: usize) {
        lower(&self.validation_idx, tx);
        self.decrease_cnt.fetch_add(1, SeqCst);
    }

    /// Lowers `index` to `to` and, when it moved, tells `check_done` so it
    /// cannot finish on the value it read before. The caller must still be
    /// counted in `num_active`.
    fn roll_back(&self, index: &AtomicUsize, to: usize) {
        if lower(index, to) {
            self.decrease_cnt.fetch_add(1, SeqCst);
        }
    }

    fn mark_executed_once(&self, tx: usize) {
        let word = tx / 64;
        let bit = 1u64 << (tx % 64);
        if (self.exec_done[word].fetch_or(bit, SeqCst) & bit) != 0 {
            return;
        }
        loop {
            let cur = self.first_unexecuted.load(SeqCst);
            if cur >= self.len {
                break;
            }
            let w = cur / 64;
            let off = cur % 64;
            let run = (self.exec_done[w].load(SeqCst) >> off).trailing_ones() as usize;
            if run == 0 {
                break;
            }
            let next = (cur + run).min(self.len);
            if self
                .first_unexecuted
                .compare_exchange(cur, next, SeqCst, SeqCst)
                .is_ok()
                && (next == self.len || !next.is_multiple_of(64))
            {
                break;
            }
        }
    }

    fn check_done(&self) {
        let observed = self.decrease_cnt.load(SeqCst);
        if self.first_unexecuted.load(SeqCst) >= self.len
            && self.validation_idx.load(SeqCst) >= self.len
            && self.min_exec_word.load(SeqCst) >= self.ready_exec.len()
            && self.num_active.load(SeqCst) == 0
            && observed == self.decrease_cnt.load(SeqCst)
        {
            self.done.store(true, SeqCst);
        }
    }

    fn next_execution(&self) -> Option<Task> {
        let words = self.ready_exec.len();
        if self.min_exec_word.load(SeqCst) >= words {
            self.check_done();
            return None;
        }
        self.num_active.fetch_add(1, SeqCst);
        let mut w = self.min_exec_word.load(SeqCst);
        while w < words {
            loop {
                let bits = self.ready_exec[w].load(SeqCst);
                if bits == 0 {
                    break;
                }
                let bit = bits.trailing_zeros() as usize;
                let mask = 1u64 << bit;
                if (self.ready_exec[w].fetch_and(!mask, SeqCst) & mask) != 0 {
                    let tx = w * 64 + bit;
                    let mut status = self.status(tx);
                    debug_assert_eq!(status.1, Status::Ready);
                    status.1 = Status::Executing;
                    return Some(Task::Execute(tx, status.0));
                }
            }
            if self
                .min_exec_word
                .compare_exchange(w, w + 1, SeqCst, SeqCst)
                .is_ok()
                && self.ready_exec[w].load(SeqCst) != 0
            {
                self.roll_back(&self.min_exec_word, w);
            }
            w += 1;
        }
        self.num_active.fetch_sub(1, SeqCst);
        self.check_done();
        None
    }

    fn next_validation(&self, watermark: usize) -> Option<Task> {
        self.num_active.fetch_add(1, SeqCst);
        loop {
            let tx = self.validation_idx.fetch_add(1, SeqCst);
            if tx >= watermark {
                self.roll_back(&self.validation_idx, watermark);
                self.num_active.fetch_sub(1, SeqCst);
                return None;
            }
            let (incarnation, status) = *self.status(tx);
            if status == Status::Executed {
                return Some(Task::Validate(tx, incarnation));
            }
        }
    }

    pub(crate) fn next_task(&self) -> Option<Task> {
        let watermark = self.first_unexecuted.load(SeqCst);
        if self.validation_idx.load(SeqCst) < watermark {
            if let Some(task) = self.next_validation(watermark) {
                return Some(task);
            }
        }
        self.next_execution()
    }

    /// Parks `tx` until `blocking` finishes executing. Returns false when
    /// `blocking` already finished, so `tx` should run again now.
    pub(crate) fn add_dependency(&self, tx: usize, blocking: usize) -> bool {
        let mut dependents = self.dependents[blocking]
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if self.status(blocking).1 == Status::Executed {
            return false;
        }
        self.status(tx).1 = Status::Aborting;
        dependents.blocked.push(tx);
        self.num_active.fetch_sub(1, SeqCst);
        true
    }

    fn wake(&self, tx: usize, next: Status) -> usize {
        let mut status = self.status(tx);
        // Pre-parked successors have never run. Dynamic dependents and
        // validation retries need a fresh incarnation as before.
        if status.1 != Status::Parked {
            status.0 += 1;
        }
        status.1 = next;
        status.0
    }

    fn set_ready(&self, tx: usize) {
        self.wake(tx, Status::Ready);
        let word = tx / 64;
        let bit = 1u64 << (tx % 64);
        self.ready_exec[word].fetch_or(bit, SeqCst);
        lower(&self.min_exec_word, word);
        self.decrease_cnt.fetch_add(1, SeqCst);
    }

    fn incarnate_directly(&self, tx: usize) -> Task {
        Task::Execute(tx, self.wake(tx, Status::Executing))
    }

    /// Keep the usual handoff for workers blocked in the VM. A sender
    /// successor can be far ahead of work that no worker has claimed yet.
    /// Check the hint and at most one bitmap word before jumping to it.
    fn handoff(&self, dependents: &Dependents) -> Option<usize> {
        let blocked = dependents.blocked.iter().copied().min();
        let Some(next) = dependents.sender_next else {
            return blocked;
        };
        let tx = next.get();
        if blocked.is_some_and(|earlier| earlier < tx) {
            return blocked;
        }
        // An overfull path can set the makespan. Let this worker
        // continue it across lower ready indices. A dynamic waiter
        // conserves the original priority, as does immediate validation.
        #[cfg(feature = "exact-repair")]
        if blocked.is_none() && self.priority.get(tx) == Some(&true) {
            return Some(tx);
        }
        let word = tx / 64;
        let first = self.min_exec_word.load(SeqCst);
        let mask = (1u64 << (tx % 64)) - 1;
        if first < word || (first == word && self.ready_exec[word].load(SeqCst) & mask != 0) {
            // A stale low hint only puts the successor on the normal queue.
            return blocked;
        }
        Some(tx)
    }

    pub(crate) fn finish_execution(
        &self,
        tx: usize,
        incarnation: usize,
        wrote_new_location: bool,
    ) -> Option<Task> {
        self.status(tx).1 = Status::Executed;
        let dependents = std::mem::take(
            &mut *self.dependents[tx]
                .lock()
                .unwrap_or_else(|e| e.into_inner()),
        );
        let mut next = None;
        if self.validation_idx.load(SeqCst) > tx {
            if wrote_new_location {
                self.decrease_validation_idx(tx);
            } else {
                next = Some(Task::Validate(tx, incarnation));
            }
        }
        self.mark_executed_once(tx);
        let direct = if next.is_none() {
            self.handoff(&dependents)
        } else {
            None
        };
        for dependent in dependents.iter() {
            if Some(dependent) != direct {
                self.set_ready(dependent);
            }
        }
        if let Some(tx) = direct {
            return Some(self.incarnate_directly(tx));
        }
        if next.is_none() {
            self.num_active.fetch_sub(1, SeqCst);
        }
        next
    }

    pub(crate) fn try_validation_abort(&self, tx: usize, incarnation: usize) -> bool {
        let mut status = self.status(tx);
        if *status == (incarnation, Status::Executed) {
            status.1 = Status::Aborting;
            true
        } else {
            false
        }
    }

    pub(crate) fn finish_validation(&self, tx: usize, aborted: bool) -> Option<Task> {
        if aborted {
            self.decrease_validation_idx(tx + 1);
            return Some(self.incarnate_directly(tx));
        }
        self.num_active.fetch_sub(1, SeqCst);
        None
    }
}

/// `fetch_min` that skips the read-modify-write when `index` is already at
/// most `to`, so finished tasks stop pulling the index's cache line away from
/// workers claiming tasks with `fetch_add`. Returns whether `index` moved.
fn lower(index: &AtomicUsize, to: usize) -> bool {
    let mut current = index.load(SeqCst);
    while current > to {
        match index.compare_exchange_weak(current, to, SeqCst, SeqCst) {
            Ok(_) => return true,
            Err(actual) => current = actual,
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lower_only_decreases() {
        let index = AtomicUsize::new(5);
        assert!(!lower(&index, 7));
        assert_eq!(index.load(SeqCst), 5);
        assert!(lower(&index, 2));
        assert_eq!(index.load(SeqCst), 2);
    }

    fn mix(a: usize, b: usize) -> usize {
        let mut x = (a as u64) << 32 ^ b as u64 ^ 0x9e37_79b9_7f4a_7c15;
        x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        (x ^ (x >> 31)) as usize
    }

    /// Drives `scheduler` as a worker would, with dependencies, new writes
    /// and validation aborts drawn from `seed`, and records the highest
    /// incarnation of each transaction that passed validation.
    fn work(scheduler: &Scheduler, validated: &[AtomicUsize], seed: usize) {
        let mut task = None;
        while !scheduler.done() {
            task = match task {
                None => {
                    let next = scheduler.next_task();
                    if next.is_none() {
                        std::thread::yield_now();
                    }
                    next
                }
                Some(Task::Execute(tx, incarnation)) => {
                    let draw = mix(seed, tx << 8 | incarnation);
                    if incarnation == 0
                        && tx > 0
                        && draw.is_multiple_of(3)
                        && scheduler.add_dependency(tx, draw % tx)
                    {
                        None
                    } else {
                        scheduler.finish_execution(tx, incarnation, draw.is_multiple_of(2))
                    }
                }
                Some(Task::Validate(tx, incarnation)) => {
                    let draw = mix(seed ^ 1, tx << 8 | incarnation);
                    let aborted = incarnation < 2
                        && draw.is_multiple_of(4)
                        && scheduler.try_validation_abort(tx, incarnation);
                    if !aborted {
                        validated[tx].fetch_max(incarnation + 1, SeqCst);
                    }
                    scheduler.finish_validation(tx, aborted)
                }
            };
        }
    }

    #[test]
    fn concurrent_workers_validate_every_final_incarnation() {
        for seed in 0..400 {
            let len = 1 + seed % 200;
            let mut scheduler = Scheduler::new(len);
            // Also exercise interleaved sender chains with dependencies
            // discovered by workers and validation retries.
            if seed >= 300 {
                let senders = 1 + seed % 16;
                for tx in senders..len {
                    scheduler.park_sender(tx - senders, tx);
                }
            }
            let validated: Vec<_> = (0..len).map(|_| AtomicUsize::new(0)).collect();
            std::thread::scope(|scope| {
                for worker in 0..8 {
                    let (scheduler, validated) = (&scheduler, &validated);
                    scope.spawn(move || work(scheduler, validated, seed << 4 | worker));
                }
            });
            for (tx, validated) in validated.iter().enumerate() {
                let (incarnation, status) = *scheduler.status(tx);
                assert_eq!(status, Status::Executed, "seed {seed} tx {tx}");
                assert_eq!(
                    validated.load(SeqCst),
                    incarnation + 1,
                    "seed {seed} tx {tx}"
                );
            }
        }
    }

    #[cfg(feature = "exact-repair")]
    #[test]
    fn hints_never_replace_sender_edges_or_park_twice() {
        let mut scheduler = Scheduler::new(6);
        scheduler.park_sender(1, 3);
        assert!(!scheduler.try_park_hint(1, 2));
        assert!(!scheduler.try_park_hint(0, 3));
        assert!(!scheduler.try_park_hint(5, 1));
        assert!(!scheduler.try_park_hint(1, 1));
        assert!(scheduler.try_park_hint(0, 1));
        assert!(scheduler.try_park_hint(3, 5));
        assert!(!scheduler.try_park_hint(2, 5));
        assert!(scheduler.try_park_hint(2, 4));
        for (i, j) in [(0, 1), (1, 3), (3, 5), (2, 4)] {
            assert_eq!(
                scheduler.dependents[i]
                    .get_mut()
                    .unwrap()
                    .sender_next
                    .unwrap()
                    .get(),
                j
            );
        }
    }

    #[test]
    fn validation_waits_for_first_execution_across_words() {
        let scheduler = Scheduler::new(70);
        // Claim tx 0 and leave it running while tx 1..70 finish.
        assert_eq!(scheduler.next_task(), Some(Task::Execute(0, 0)));
        for tx in 1..70 {
            assert_eq!(scheduler.next_task(), Some(Task::Execute(tx, 0)));
            assert_eq!(scheduler.finish_execution(tx, 0, true), None);
        }
        // Validation must not run while tx 0 has not executed once.
        assert_eq!(scheduler.next_task(), None);
        assert!(!scheduler.done());
        // Finishing tx 0 advances the watermark across all 70 transactions.
        assert_eq!(scheduler.finish_execution(0, 0, true), None);
        for tx in 0..70 {
            assert_eq!(scheduler.next_task(), Some(Task::Validate(tx, 0)));
            assert_eq!(scheduler.finish_validation(tx, false), None);
        }
        assert_eq!(scheduler.next_task(), None);
        assert!(scheduler.done());
    }

    #[test]
    fn only_the_sender_head_is_ready_across_words() {
        let mut scheduler = Scheduler::new(130);
        for tx in 1..130 {
            scheduler.park_sender(tx - 1, tx);
        }
        assert_eq!(scheduler.next_task(), Some(Task::Execute(0, 0)));
        assert_eq!(scheduler.next_task(), None);
        assert!(!scheduler.done());
        // A rejection with no writes must still release its successor.
        for tx in 0..129 {
            assert_eq!(
                scheduler.finish_execution(tx, 0, false),
                Some(Task::Execute(tx + 1, 0))
            );
        }
        assert_eq!(scheduler.finish_execution(129, 0, true), None);
        for tx in 0..130 {
            assert_eq!(scheduler.next_task(), Some(Task::Validate(tx, 0)));
            assert_eq!(scheduler.finish_validation(tx, false), None);
        }
        assert_eq!(scheduler.next_task(), None);
        assert!(scheduler.done());
    }

    #[cfg(feature = "exact-repair")]
    #[test]
    fn only_long_accepted_paths_skip_ready_indices() {
        let mut s = Scheduler::new(9);
        s.park_sender(0, 4);
        assert!(s.try_park_hint(4, 8));
        assert!(s.try_park_hint(1, 7));
        assert!(!s.try_park_hint(7, 8));
        assert_eq!(s.prioritize_paths(5), 2);
        assert_eq!(s.next_task(), Some(Task::Execute(0, 0)));
        assert_eq!(s.finish_execution(0, 0, true), Some(Task::Execute(4, 0)));
        assert_eq!(s.finish_execution(4, 0, true), Some(Task::Execute(8, 0)));
        assert_eq!(s.finish_execution(8, 0, true), None);
        let mut validated = Vec::new();
        for _ in 0..32 {
            if s.done() {
                break;
            }
            match s.next_task() {
                Some(Task::Execute(i, 0)) => assert_eq!(s.finish_execution(i, 0, true), None),
                Some(Task::Validate(i, 0)) => {
                    validated.push(i);
                    assert_eq!(s.finish_validation(i, false), None);
                }
                None => (),
                _ => panic!("unexpected retry"),
            }
        }
        assert!(s.done());
        assert_eq!(validated, (0..9).collect::<Vec<_>>());
    }

    #[test]
    fn sender_handoff_respects_lower_ready_work() {
        for successor in [2, 100] {
            let mut scheduler = Scheduler::new(successor + 1);
            scheduler.park_sender(0, successor);
            assert_eq!(scheduler.next_task(), Some(Task::Execute(0, 0)));
            // Tx 1 is still ready, in either the same word or an earlier one.
            assert_eq!(scheduler.finish_execution(0, 0, true), None);
            for tx in 0..=successor {
                if tx > 0 {
                    assert_eq!(scheduler.next_task(), Some(Task::Execute(tx, 0)));
                    assert_eq!(scheduler.finish_execution(tx, 0, true), None);
                }
                assert_eq!(scheduler.next_task(), Some(Task::Validate(tx, 0)));
                assert_eq!(scheduler.finish_validation(tx, false), None);
            }
            assert_eq!(scheduler.next_task(), None);
            assert!(scheduler.done());
        }
    }

    #[test]
    fn sender_wakes_once_alongside_a_lower_dynamic_dependent() {
        let mut scheduler = Scheduler::new(3);
        scheduler.park_sender(0, 2);
        assert_eq!(scheduler.next_task(), Some(Task::Execute(0, 0)));
        assert_eq!(scheduler.next_task(), Some(Task::Execute(1, 0)));
        assert!(scheduler.add_dependency(1, 0));
        assert_eq!(scheduler.next_task(), None);
        assert_eq!(
            scheduler.finish_execution(0, 0, true),
            Some(Task::Execute(1, 1))
        );
        assert_eq!(scheduler.finish_execution(1, 1, true), None);
        assert_eq!(scheduler.next_task(), Some(Task::Validate(0, 0)));
        assert!(scheduler.try_validation_abort(0, 0));
        assert_eq!(
            scheduler.finish_validation(0, true),
            Some(Task::Execute(0, 1))
        );
        // A retry must not hand off tx 2 again or advance its incarnation.
        assert_eq!(scheduler.finish_execution(0, 1, true), None);
        for tx in 0..2 {
            assert_eq!(scheduler.next_task(), Some(Task::Validate(tx, 1)));
            assert_eq!(scheduler.finish_validation(tx, false), None);
        }
        assert_eq!(scheduler.next_task(), Some(Task::Execute(2, 0)));
        assert_eq!(scheduler.finish_execution(2, 0, false), None);
        assert_eq!(scheduler.next_task(), Some(Task::Validate(2, 0)));
        assert_eq!(scheduler.finish_validation(2, false), None);
        assert_eq!(scheduler.next_task(), None);
        assert!(scheduler.done());
    }

    #[test]
    fn dependent_chains_hand_off_and_finish() {
        let scheduler = Scheduler::new(3);
        assert_eq!(scheduler.next_task(), Some(Task::Execute(0, 0)));
        assert_eq!(scheduler.next_task(), Some(Task::Execute(1, 0)));
        assert_eq!(scheduler.next_task(), Some(Task::Execute(2, 0)));
        assert!(scheduler.add_dependency(1, 0));
        assert!(scheduler.add_dependency(2, 0));
        // Finishing tx 0 hands tx 1 directly to the worker and queues tx 2.
        assert_eq!(
            scheduler.finish_execution(0, 0, true),
            Some(Task::Execute(1, 1))
        );
        assert_eq!(scheduler.finish_execution(1, 1, true), None);
        assert_eq!(scheduler.next_task(), Some(Task::Validate(0, 0)));
        assert_eq!(scheduler.finish_validation(0, false), None);
        assert_eq!(scheduler.next_task(), Some(Task::Validate(1, 1)));
        assert_eq!(scheduler.finish_validation(1, false), None);
        assert_eq!(scheduler.next_task(), Some(Task::Execute(2, 1)));
        assert_eq!(scheduler.finish_execution(2, 1, true), None);
        assert_eq!(scheduler.next_task(), Some(Task::Validate(2, 1)));
        assert_eq!(scheduler.finish_validation(2, false), None);
        assert_eq!(scheduler.next_task(), None);
        assert!(scheduler.done());
    }
}
