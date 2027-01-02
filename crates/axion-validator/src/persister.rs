//! Makes the consensus record and the CommitQC log durable on a thread of
//! their own, and sends each consensus message only once everything queued
//! before it is durable. Records queued while the thread syncs share its next
//! sync, and only the newest one is written.

use std::collections::VecDeque;
use std::io::{Error, ErrorKind, Result};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};

use axion_p2p::autobahn::ConsensusMsg;
use axion_wal::Syncer;
use tokio::sync::{broadcast, watch};

use crate::node::ConsensusKind;
use crate::persisted::{Inner, Persisted};
use crate::stats::Actor;

/// The most messages waiting for a sync; past that the oldest is dropped, as
/// a lagging peer's stream drops it, and the peer later gets the newest of
/// each kind.
const MAX_QUEUED: usize = 1024;

/// Test hooks run just before each operation, on the thread doing the work.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Point {
    Sync,
    Store,
    Send,
    LaneAppend,
    LaneSync,
    LaneRoll,
    CommitAppend,
    Proposal,
}

#[cfg(test)]
type Hook = Arc<dyn Fn(Point) -> Result<()> + Send + Sync>;

/// Once closed, parks every thread that reaches a hook point, in tests.
#[cfg(test)]
#[derive(Clone, Default)]
pub(crate) struct Gate(Arc<std::sync::atomic::AtomicBool>);

#[cfg(test)]
impl Gate {
    pub(crate) fn close(&self) {
        self.0.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Parks the calling thread for good if the gate is closed.
    fn pass(&self) {
        if self.0.load(std::sync::atomic::Ordering::SeqCst) {
            park_forever();
        }
    }
}

/// Parks the calling thread for good, in tests.
#[cfg(test)]
pub(crate) fn park_forever() -> ! {
    loop {
        thread::park();
    }
}

/// Sees each message just before it is sent, in tests.
#[cfg(test)]
pub(crate) type OnSend = Box<dyn FnMut(&ConsensusMsg) + Send>;

pub struct Persister {
    shared: Arc<Shared>,
    synced: watch::Receiver<u64>,
    thread: Option<JoinHandle<()>>,
}

struct Shared {
    queue: Mutex<Queue>,
    queued: Condvar,
    /// The newest message of each kind sent.
    last: Mutex<[Option<Arc<ConsensusMsg>>; ConsensusKind::NAMES.len()]>,
    #[cfg(test)]
    hook: Mutex<Option<Hook>>,
    #[cfg(test)]
    gate: Gate,
    #[cfg(test)]
    on_send: Mutex<Option<OnSend>>,
}

#[derive(Default)]
struct Queue {
    /// The road after the newest CommitQC appended, and its log's syncer.
    commits: Option<(u64, Syncer)>,
    record: Option<Inner>,
    send: VecDeque<ConsensusMsg>,
    closed: bool,
    failed: Option<(ErrorKind, String)>,
}

impl Queue {
    fn is_empty(&self) -> bool {
        self.commits.is_none() && self.record.is_none() && self.send.is_empty()
    }
}

impl Shared {
    fn fail(&self, error: &Error) {
        let mut q = lock(&self.queue);
        if q.failed.is_none() {
            *q = Queue {
                failed: Some((error.kind(), error.to_string())),
                closed: true,
                ..Queue::default()
            };
            self.queued.notify_one();
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Persister {
    /// Starts the thread that writes `persisted` and sends on `out`, with
    /// every CommitQC before road `synced` already on disk.
    pub fn start(
        persisted: Persisted,
        synced: u64,
        out: broadcast::Sender<Arc<ConsensusMsg>>,
    ) -> Result<Self> {
        let shared = Arc::new(Shared {
            queue: Mutex::default(),
            queued: Condvar::new(),
            last: Mutex::default(),
            #[cfg(test)]
            hook: Mutex::new(None),
            #[cfg(test)]
            gate: Gate::default(),
            #[cfg(test)]
            on_send: Mutex::new(None),
        });
        let (tx, rx) = watch::channel(synced);
        let s = shared.clone();
        let thread = thread::Builder::new()
            .name("axion-persist".into())
            .spawn(move || {
                let _up = Actor::Persister.up();
                run(&s, persisted, &out, &tx)
            })?;
        Ok(Self {
            shared,
            synced: rx,
            thread: Some(thread),
        })
    }

    fn push(&self, f: impl FnOnce(&mut Queue)) -> Result<()> {
        let mut q = lock(&self.shared.queue);
        if let Some((kind, e)) = &q.failed {
            return Err(Error::new(*kind, e.clone()));
        }
        f(&mut q);
        drop(q);
        self.shared.queued.notify_one();
        Ok(())
    }

    /// Syncs the CommitQC log through road `next - 1`, then reports `next`.
    pub fn sync_commits(&self, next: u64, syncer: Syncer) -> Result<()> {
        self.push(|q| q.commits = Some((next, syncer)))
    }

    /// Replaces the record, durably before any message queued after it is
    /// sent.
    pub fn store(&self, inner: Inner) -> Result<()> {
        self.push(|q| q.record = Some(inner))
    }

    /// Sends `m` once everything queued before it is durable.
    pub fn send(&self, m: ConsensusMsg) -> Result<()> {
        self.push(|q| {
            if q.send.len() == MAX_QUEUED {
                q.send.pop_front();
            }
            q.send.push_back(m);
        })
    }

    /// The newest message of each kind sent.
    pub fn last(&self) -> Vec<Arc<ConsensusMsg>> {
        lock(&self.shared.last).iter().flatten().cloned().collect()
    }

    /// The road before which every CommitQC is on disk. It closes once a
    /// write fails.
    pub fn synced(&self) -> watch::Receiver<u64> {
        self.synced.clone()
    }

    /// A local write failed outside the persister thread. Refuse further
    /// work and wake the thread so closing `synced` stops consensus too.
    pub(crate) fn fail(&self, error: &Error) {
        self.shared.fail(error);
    }

    /// Why the thread stopped.
    pub fn error(&self) -> Error {
        match &lock(&self.shared.queue).failed {
            Some((kind, e)) => Error::new(*kind, e.clone()),
            None => Error::other("the persister stopped"),
        }
    }

    /// Writes and sends what is queued, then stops the thread.
    pub fn close(&mut self) {
        lock(&self.shared.queue).closed = true;
        self.shared.queued.notify_one();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }

    /// Runs the test hook at `point`, on the caller's thread.
    pub(crate) fn at(&self, point: Point) -> Result<()> {
        at(&self.shared, point)
    }

    #[cfg(test)]
    pub(crate) fn set_hook(&self, hook: impl Fn(Point) -> Result<()> + Send + Sync + 'static) {
        *lock(&self.shared.hook) = Some(Arc::new(hook));
    }

    #[cfg(test)]
    pub(crate) fn gate(&self) -> Gate {
        self.shared.gate.clone()
    }

    #[cfg(test)]
    pub(crate) fn on_send(&self, f: OnSend) {
        *lock(&self.shared.on_send) = Some(f);
    }
}

impl Drop for Persister {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
fn at(shared: &Shared, point: Point) -> Result<()> {
    shared.gate.pass();
    // Called unlocked, so a hook that blocks holds up only its own thread.
    let hook = lock(&shared.hook).clone();
    let done = hook.map_or(Ok(()), |h| h(point));
    // Checked again, as the gate may have closed while the hook ran.
    shared.gate.pass();
    done
}

#[cfg(not(test))]
fn at(_: &Shared, _: Point) -> Result<()> {
    Ok(())
}

fn run(
    shared: &Shared,
    mut persisted: Persisted,
    out: &broadcast::Sender<Arc<ConsensusMsg>>,
    synced: &watch::Sender<u64>,
) {
    let mut send = VecDeque::new();
    loop {
        let (commits, record) = {
            let mut q = lock(&shared.queue);
            while q.is_empty() && !q.closed {
                q = shared
                    .queued
                    .wait(q)
                    .unwrap_or_else(PoisonError::into_inner);
            }
            if q.is_empty() {
                return;
            }
            std::mem::swap(&mut send, &mut q.send);
            (q.commits.take(), q.record.take())
        };
        let written = (|| {
            if let Some((next, syncer)) = commits {
                at(shared, Point::Sync)?;
                syncer.sync()?;
                synced.send_modify(|n| *n = next.max(*n));
            }
            if let Some(inner) = record {
                at(shared, Point::Store)?;
                persisted.store(&inner)?;
            }
            at(shared, Point::Send)
        })();
        if let Err(e) = written {
            eprintln!("error: consensus state is not written, so nothing more is sent: {e}");
            shared.fail(&e);
            return;
        }
        for m in send.drain(..) {
            #[cfg(test)]
            if let Some(f) = lock(&shared.on_send).as_mut() {
                f(&m);
            }
            let m = Arc::new(m);
            lock(&shared.last)[ConsensusKind::of(&m) as usize] = Some(m.clone());
            let _ = out.send(m);
        }
    }
}
