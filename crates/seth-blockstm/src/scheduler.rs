//! The collaborative scheduler of Block-STM (Gelashvili et al., 2022,
//! algorithms 4 and 5): workers pull the lowest pending execution or
//! validation task, so re-executions start at once on any free worker.

use std::ops::Deref;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::sync::Mutex;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Task {
    Execute(usize, usize),
    Validate(usize, usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Status {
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

pub(crate) struct Scheduler {
    len: usize,
    execution_idx: Padded<AtomicUsize>,
    validation_idx: Padded<AtomicUsize>,
    decrease_cnt: Padded<AtomicUsize>,
    num_active: Padded<AtomicUsize>,
    done: AtomicBool,
    status: Vec<Mutex<(usize, Status)>>,
    dependents: Vec<Mutex<Vec<usize>>>,
}

impl Scheduler {
    pub(crate) fn new(len: usize) -> Self {
        Self {
            len,
            execution_idx: Padded(AtomicUsize::new(0)),
            validation_idx: Padded(AtomicUsize::new(0)),
            decrease_cnt: Padded(AtomicUsize::new(0)),
            num_active: Padded(AtomicUsize::new(0)),
            done: AtomicBool::new(len == 0),
            status: (0..len).map(|_| Mutex::new((0, Status::Ready))).collect(),
            dependents: (0..len).map(|_| Mutex::new(Vec::new())).collect(),
        }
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

    fn decrease_execution_idx(&self, tx: usize) {
        lower(&self.execution_idx, tx);
        self.decrease_cnt.fetch_add(1, SeqCst);
    }

    fn decrease_validation_idx(&self, tx: usize) {
        lower(&self.validation_idx, tx);
        self.decrease_cnt.fetch_add(1, SeqCst);
    }

    fn check_done(&self) {
        let observed = self.decrease_cnt.load(SeqCst);
        if self
            .execution_idx
            .load(SeqCst)
            .min(self.validation_idx.load(SeqCst))
            >= self.len
            && self.num_active.load(SeqCst) == 0
            && observed == self.decrease_cnt.load(SeqCst)
        {
            self.done.store(true, SeqCst);
        }
    }

    /// Moves `tx` from ready to executing. The caller owns the active count.
    fn try_incarnate(&self, tx: usize) -> Option<usize> {
        if tx >= self.len {
            return None;
        }
        let mut status = self.status(tx);
        (status.1 == Status::Ready).then(|| {
            status.1 = Status::Executing;
            status.0
        })
    }

    fn next_execution(&self) -> Option<Task> {
        if self.execution_idx.load(SeqCst) >= self.len {
            self.check_done();
            return None;
        }
        self.num_active.fetch_add(1, SeqCst);
        let tx = self.execution_idx.fetch_add(1, SeqCst);
        match self.try_incarnate(tx) {
            Some(incarnation) => Some(Task::Execute(tx, incarnation)),
            None => {
                self.num_active.fetch_sub(1, SeqCst);
                None
            }
        }
    }

    fn next_validation(&self) -> Option<Task> {
        if self.validation_idx.load(SeqCst) >= self.len {
            self.check_done();
            return None;
        }
        self.num_active.fetch_add(1, SeqCst);
        let tx = self.validation_idx.fetch_add(1, SeqCst);
        if tx < self.len {
            let (incarnation, status) = *self.status(tx);
            if status == Status::Executed {
                return Some(Task::Validate(tx, incarnation));
            }
        }
        self.num_active.fetch_sub(1, SeqCst);
        None
    }

    pub(crate) fn next_task(&self) -> Option<Task> {
        if self.validation_idx.load(SeqCst) < self.execution_idx.load(SeqCst) {
            self.next_validation()
        } else {
            self.next_execution()
        }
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
        dependents.push(tx);
        self.num_active.fetch_sub(1, SeqCst);
        true
    }

    fn set_ready(&self, tx: usize) {
        let mut status = self.status(tx);
        *status = (status.0 + 1, Status::Ready);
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
        for &dependent in &dependents {
            self.set_ready(dependent);
        }
        if let Some(&min) = dependents.iter().min() {
            self.decrease_execution_idx(min);
        }
        if self.validation_idx.load(SeqCst) > tx {
            if wrote_new_location {
                self.decrease_validation_idx(tx);
            } else {
                return Some(Task::Validate(tx, incarnation));
            }
        }
        self.num_active.fetch_sub(1, SeqCst);
        None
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
            self.set_ready(tx);
            self.decrease_validation_idx(tx + 1);
            if self.execution_idx.load(SeqCst) > tx {
                if let Some(incarnation) = self.try_incarnate(tx) {
                    return Some(Task::Execute(tx, incarnation));
                }
            }
        }
        self.num_active.fetch_sub(1, SeqCst);
        None
    }
}

/// `fetch_min` that skips the read-modify-write when `index` is already at
/// most `to`, so finished tasks stop pulling the index's cache line away from
/// workers claiming tasks with `fetch_add`.
fn lower(index: &AtomicUsize, to: usize) {
    let mut current = index.load(SeqCst);
    while current > to {
        match index.compare_exchange_weak(current, to, SeqCst, SeqCst) {
            Ok(_) => return,
            Err(actual) => current = actual,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lower_only_decreases() {
        let index = AtomicUsize::new(5);
        lower(&index, 7);
        assert_eq!(index.load(SeqCst), 5);
        lower(&index, 2);
        assert_eq!(index.load(SeqCst), 2);
    }
}
