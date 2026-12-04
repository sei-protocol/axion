//! The MAC fast path of a committee member: as the proposer of its lane it
//! has the other members check the tags of the MAC transactions it admitted,
//! and bundles those enough of them accept with their signed reports; as a
//! member it checks the tags proposers send it.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use alloy_primitives::{Address, B256};
use seth_p2p::giga;
use seth_p2p::mux::Mux;
use seth_pq::mac::{self, Bundle, Column, MacTx, Profile, Report};
use tokio::sync::Notify;
use tokio::task::JoinSet;

/// How long a queued nonce stands in for the executed one. A transaction
/// that is certified executes well within it, unless its lane block is lost.
const PENDING: Duration = Duration::from_secs(10);
/// The most transactions checked, and bundled, together.
const BATCH: usize = 1024;
/// How long a batch waits for more transactions when it has few.
const LINGER: Duration = Duration::from_millis(5);
/// How long a member has to report on a batch.
const REPORT: Duration = Duration::from_millis(500);
/// The most transactions waiting to be checked.
const QUEUED: usize = 200_000;
/// The most transcripts remembered as rejected. Past it all are forgotten,
/// which a wrong tag's sender gains nothing by before then.
const BURNED: usize = 1 << 20;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Why a MAC transaction was not queued.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    Full,
    /// This member's own tag is wrong, or it holds no key for the sender.
    Tag,
    Nonce {
        want: u64,
    },
}

#[derive(Default)]
struct Queue {
    txs: VecDeque<MacTx>,
    /// The nonce after the last one queued for each sender, and when it was
    /// queued: execution passes it, or it lapses after [`PENDING`].
    next: HashMap<Address, (u64, Instant)>,
}

/// A bundle ready for a lane block.
struct Ready {
    raw: Vec<u8>,
    gas: u64,
}

/// Counters of the fast path.
#[derive(Default)]
pub struct Counters {
    /// Transactions this member bundled as accepted.
    pub certified: AtomicU64,
    /// Transactions this member proposed that too few members accepted.
    pub uncertified: AtomicU64,
    /// Bytes of columns sent to members and of reports received.
    pub check_bytes: AtomicU64,
    /// Tags this member checked for other proposers, and those it rejected.
    pub checked: AtomicU64,
    pub rejected: AtomicU64,
}

pub struct Certifier {
    seed: [u8; 32],
    key: [u8; 32],
    index: u16,
    profile: Profile,
    /// The committee's keys, in the order reports number them.
    committee: Vec<[u8; 32]>,
    queue: Mutex<Queue>,
    queued: Notify,
    peers: Mutex<HashMap<[u8; 32], Mux>>,
    ready: Mutex<VecDeque<Ready>>,
    burned: Mutex<HashSet<B256>>,
    pub counters: Counters,
}

impl Certifier {
    /// The certifier of the member with `seed`, or `None` if it is not in
    /// `committee`.
    pub fn new(
        seed: [u8; 32],
        key: [u8; 32],
        profile: Profile,
        committee: Vec<[u8; 32]>,
    ) -> Option<Self> {
        let index = committee.iter().position(|member| *member == key)?;
        Some(Self {
            seed,
            key,
            index: index as u16,
            profile,
            committee,
            queue: Mutex::default(),
            queued: Notify::new(),
            peers: Mutex::default(),
            ready: Mutex::default(),
            burned: Mutex::default(),
            counters: Counters::default(),
        })
    }

    /// Whether this member's own tag on `tx` is right.
    fn own_tag(&self, tx: &MacTx) -> bool {
        let tr = tx.transcript();
        let claimed = mac::unpack(&tx.tags, usize::from(self.index), self.profile.tag_bits);
        let key = mac::tag_key(&tx.sender, &self.profile.committee_id, tx.epoch);
        claimed.zip(key).is_some_and(|(claimed, key)| {
            mac::tags_equal(&mac::tag(&key, &tr, self.profile.tag_bits), &claimed)
        })
    }

    /// Queues `tx`, whose sender's nonce in the executed state is
    /// `executed`, to be checked by the committee.
    pub fn submit(&self, tx: MacTx, executed: u64) -> Result<(), Refused> {
        if !self.own_tag(&tx) {
            return Err(Refused::Tag);
        }
        let mut queue = lock(&self.queue);
        if queue.txs.len() >= QUEUED {
            return Err(Refused::Full);
        }
        let want = queue
            .next
            .get(&tx.sender)
            .filter(|(_, at)| at.elapsed() < PENDING)
            .map_or(executed, |(next, _)| executed.max(*next));
        if tx.fees.nonce != want {
            return Err(Refused::Nonce { want });
        }
        if queue.next.len() >= QUEUED {
            queue.next.retain(|_, (_, at)| at.elapsed() < PENDING);
        }
        queue.next.insert(tx.sender, (want + 1, Instant::now()));
        queue.txs.push_back(tx);
        drop(queue);
        self.queued.notify_one();
        Ok(())
    }

    /// The next nonce of `sender` counting what is queued, if any is.
    pub fn pending_nonce(&self, sender: &Address) -> Option<u64> {
        let queue = lock(&self.queue);
        let (next, at) = queue.next.get(sender)?;
        (at.elapsed() < PENDING).then_some(*next)
    }

    /// Keeps `mux` to ask `peer` with until [`disconnected`](Self::disconnected).
    pub fn connected(&self, peer: [u8; 32], mux: Mux) {
        lock(&self.peers).insert(peer, mux);
    }

    pub fn disconnected(&self, peer: &[u8; 32]) {
        lock(&self.peers).remove(peer);
    }

    /// Whether a bundle waits for a lane block.
    pub fn has_ready(&self) -> bool {
        !lock(&self.ready).is_empty()
    }

    /// Takes the bundles, oldest first, that fit in `bytes` and `gas`, with
    /// the gas their transactions declare. The first is taken whatever its
    /// size, which [`BATCH`] bounds.
    pub fn take_ready(&self, bytes: usize, gas: u64) -> (Vec<Vec<u8>>, u64) {
        let mut ready = lock(&self.ready);
        let (mut out, mut used_bytes, mut used_gas) = (Vec::new(), 0usize, 0u64);
        while let Some(next) = ready.front() {
            let (b, g) = (
                used_bytes + next.raw.len(),
                used_gas.saturating_add(next.gas),
            );
            if !out.is_empty() && (b > bytes || g > gas) {
                break;
            }
            (used_bytes, used_gas) = (b, g);
            out.push(ready.pop_front().expect("the front").raw);
        }
        (out, used_gas)
    }

    /// Has the committee check each batch of queued transactions, in order,
    /// and readies a bundle of each.
    pub async fn run(&self) {
        loop {
            let waiting = lock(&self.queue).txs.len();
            if waiting == 0 {
                self.queued.notified().await;
                continue;
            }
            if waiting < BATCH {
                tokio::time::sleep(LINGER).await;
            }
            let batch: Vec<MacTx> = {
                let mut queue = lock(&self.queue);
                let epoch = queue.txs.front().map(|tx| tx.epoch);
                let same = queue
                    .txs
                    .iter()
                    .take(BATCH)
                    .take_while(|tx| Some(tx.epoch) == epoch);
                let count = same.count();
                queue.txs.drain(..count).collect()
            };
            self.certify(batch).await;
        }
    }

    async fn certify(&self, mut batch: Vec<MacTx>) {
        let epoch = batch[0].epoch;
        let root = mac::batch_root(batch.iter().map(MacTx::transcript));
        let inner: Vec<B256> = batch.iter().map(MacTx::inner).collect();
        let peers: Vec<([u8; 32], Mux)> = lock(&self.peers)
            .iter()
            .map(|(k, m)| (*k, m.clone()))
            .collect();
        let mut asked = JoinSet::new();
        for (peer, mux) in peers {
            let Some(position) = self.committee.iter().position(|member| *member == peer) else {
                continue;
            };
            let entries = batch.iter().zip(&inner).filter_map(|(tx, inner)| {
                let tag = mac::unpack(&tx.tags, position, self.profile.tag_bits)?;
                Some((tx.sender, *inner, tag))
            });
            let column = Column {
                epoch,
                entries: entries.collect(),
            };
            if column.entries.len() != batch.len() {
                continue;
            }
            let column = column.encode(&self.profile);
            self.counters
                .check_bytes
                .fetch_add(column.len() as u64, Relaxed);
            asked.spawn(async move {
                let report = tokio::time::timeout(REPORT, giga::mac_check(&mux, column)).await;
                (position, report.ok().and_then(Result::ok))
            });
        }
        // This member accepted every transaction when it queued it.
        let own = Report::sign(
            &self.seed,
            self.index,
            &self.profile,
            epoch,
            &self.key,
            &root,
            Vec::new(),
        );
        let mut reports = vec![own];
        let mut yes = vec![1u16; batch.len()];
        let accept = self.profile.accept;
        while yes.iter().any(|yes| *yes < accept) {
            let Some(joined) = asked.join_next().await else {
                break;
            };
            let Ok((position, Some(raw))) = joined else {
                continue;
            };
            self.counters
                .check_bytes
                .fetch_add(raw.len() as u64, Relaxed);
            let Some(report) = Report::decode(&raw) else {
                continue;
            };
            let signed = usize::from(report.validator) == position
                && report.verify(
                    &self.committee[position],
                    &self.profile,
                    epoch,
                    &self.key,
                    &root,
                );
            if !signed {
                continue;
            }
            let rejected: HashSet<u16> = report.rejected.iter().copied().collect();
            for (position, yes) in yes.iter_mut().enumerate() {
                *yes += u16::from(!rejected.contains(&(position as u16)));
            }
            reports.push(report);
        }
        asked.abort_all();
        let certified = yes.iter().filter(|yes| **yes >= accept).count();
        self.counters.certified.fetch_add(certified as u64, Relaxed);
        self.counters
            .uncertified
            .fetch_add((batch.len() - certified) as u64, Relaxed);
        if certified < batch.len() {
            // A sender whose transaction will not execute starts again from
            // its executed nonce.
            let mut queue = lock(&self.queue);
            for (tx, yes) in batch.iter().zip(&yes) {
                if *yes < accept {
                    queue.next.remove(&tx.sender);
                }
            }
        }
        if certified == 0 {
            return;
        }
        let gas = batch
            .iter()
            .map(|tx| tx.fees.gas_limit)
            .fold(0u64, u64::saturating_add);
        for tx in &mut batch {
            tx.tags = Default::default();
        }
        let bundle = Bundle {
            epoch,
            proposer: self.key,
            txs: batch,
            reports,
        };
        let raw = bundle.encode();
        lock(&self.ready).push_back(Ready { raw, gas });
    }

    /// This member's report on the column `raw` that the member `from`
    /// sent it. It accepts a transaction only from the proposer `designated`
    /// names for its sender, and never one whose transcript it rejected
    /// before, so no member learns a tag by trying values.
    pub fn check(
        &self,
        from: &[u8; 32],
        raw: &[u8],
        designated: impl Fn(&Address) -> [u8; 32],
    ) -> Option<Vec<u8>> {
        if !self.committee.contains(from) {
            return None;
        }
        let column = Column::decode(raw, &self.profile)?;
        let report = {
            let burned = lock(&self.burned);
            column.report(&self.seed, self.index, &self.profile, from, |sender, tr| {
                designated(sender) != *from || burned.contains(tr)
            })
        };
        self.counters
            .checked
            .fetch_add(column.entries.len() as u64, Relaxed);
        if !report.rejected.is_empty() {
            self.counters
                .rejected
                .fetch_add(report.rejected.len() as u64, Relaxed);
            let mut burned = lock(&self.burned);
            if burned.len() + report.rejected.len() > BURNED {
                burned.clear();
            }
            for position in &report.rejected {
                let (sender, inner, _) = &column.entries[usize::from(*position)];
                burned.insert(mac::transcript(sender, inner));
            }
        }
        Some(report.encode())
    }
}
