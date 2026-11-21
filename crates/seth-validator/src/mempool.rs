//! Transactions waiting for this member's lane. Lane votes attest only that a
//! block is available, so what a member admits and in what order is its own
//! policy; its blocks need only stay within the limits every member enforces.

use std::collections::{HashMap, HashSet, VecDeque};
use std::time::SystemTime;

use seth_p2p::autobahn::{Payload, Timestamp};
use seth_p2p::verify::{MAX_TXS, MAX_TXS_BYTES};

pub struct Tx {
    pub raw: Vec<u8>,
    pub sender: [u8; 20],
    pub nonce: u64,
    /// The gas limit the transaction declares.
    pub gas_wanted: u64,
    pub gas_estimated: u64,
}

/// The most a block may hold, below the limits every member enforces.
#[derive(Clone, Copy)]
pub struct Limits {
    pub txs: usize,
    pub gas_wanted: u64,
    pub gas_estimated: u64,
}

impl Limits {
    fn fits(&self, txs: usize, bytes: usize, wanted: u64, estimated: u64) -> bool {
        txs <= self.txs.min(MAX_TXS)
            && bytes <= MAX_TXS_BYTES
            && wanted <= self.gas_wanted
            && estimated <= self.gas_estimated
    }
}

/// Why the pool refused a transaction.
#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    /// The pool is full.
    Full,
    /// No block could hold the transaction.
    TooLarge,
    /// The sender's next transaction must take nonce `want`.
    Nonce { want: u64 },
    /// The executed state given is older than the one the pool last saw.
    Stale,
}

/// The nonces a sender has in the pool or in lane blocks not yet executed.
struct Pending {
    /// The lowest nonce not yet in a finalised lane block.
    first: u64,
    next: u64,
    /// The road that finalised the lane block holding nonce `first - 1`.
    road: u64,
    /// Tells this record apart from the sender's earlier ones.
    id: u64,
}

/// A sender's transaction that a road finalised.
struct Finalised {
    road: u64,
    sender: [u8; 20],
    /// The sender's pending record when it was finalised.
    id: u64,
    /// The sender's nonce once the transaction executes.
    after: u64,
}

pub struct Mempool {
    limits: Limits,
    capacity: usize,
    queue: VecDeque<Tx>,
    pending: HashMap<[u8; 20], Pending>,
    /// The sender, nonce and pending record of each transaction in each
    /// sealed lane block not yet finalised, oldest first.
    sealed: VecDeque<Vec<([u8; 20], u64, u64)>>,
    /// Finalised transactions not yet executed, oldest first.
    finalised: VecDeque<Finalised>,
    ids: u64,
    /// The roads below this one have executed.
    executed_below: u64,
}

impl Mempool {
    /// A pool holding at most `capacity` transactions.
    pub fn new(limits: Limits, capacity: usize) -> Self {
        Self {
            limits,
            capacity,
            queue: VecDeque::new(),
            pending: HashMap::new(),
            sealed: VecDeque::new(),
            finalised: VecDeque::new(),
            ids: 0,
            executed_below: 0,
        }
    }

    /// Whether a state that executed only the roads below `next` is older
    /// than the one the pool last saw.
    pub fn stale(&self, next: u64) -> bool {
        next < self.executed_below
    }

    pub fn len(&self) -> usize {
        self.queue.len()
    }

    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    /// The senders with pending transactions, the sealed lane blocks not yet
    /// finalised, and the finalised transactions not yet executed.
    pub fn depths(&self) -> (usize, usize, usize) {
        (self.pending.len(), self.sealed.len(), self.finalised.len())
    }

    /// The transactions the pool has taken since it opened.
    pub fn admitted(&self) -> u64 {
        self.ids
    }

    /// The next nonce of `sender`, whose executed state has nonce `executed`.
    /// As in sei-tendermint, pending nonces that executed state has passed, or
    /// left a gap below, are forgotten.
    pub fn next_nonce(&mut self, sender: &[u8; 20], executed: u64) -> u64 {
        match self.pending.get(sender) {
            Some(p) if p.next > executed => p.next,
            Some(_) => {
                self.pending.remove(sender);
                executed
            }
            None => executed,
        }
    }

    /// Queues `tx`, whose sender's executed state has nonce `executed`. A
    /// sender's transactions are taken one nonce at a time, so a duplicate or
    /// a nonce past a gap is refused.
    pub fn insert(&mut self, tx: Tx, executed: u64) -> Result<(), Refused> {
        let want = self.next_nonce(&tx.sender, executed);
        if tx.nonce != want {
            return Err(Refused::Nonce { want });
        }
        if !self
            .limits
            .fits(1, tx.raw.len(), tx.gas_wanted, tx.gas_estimated)
        {
            return Err(Refused::TooLarge);
        }
        if self.queue.len() >= self.capacity {
            return Err(Refused::Full);
        }
        let id = self.ids;
        let p = self.pending.entry(tx.sender).or_insert(Pending {
            first: tx.nonce,
            next: tx.nonce,
            road: 0,
            id,
        });
        self.ids += 1;
        p.next += 1;
        self.queue.push_back(tx);
        Ok(())
    }

    /// Records that `road` finalised the oldest sealed lane block.
    pub fn finalise(&mut self, road: u64) {
        for (sender, nonce, id) in self.sealed.pop_front().unwrap_or_default() {
            let p = self.pending.get_mut(&sender);
            let Some(p) = p.filter(|p| p.id == id && p.first == nonce) else {
                continue;
            };
            p.first += 1;
            p.road = road;
            self.finalised.push_back(Finalised {
                road,
                sender,
                id: p.id,
                after: p.first,
            });
        }
    }

    /// Records that `road` executed, where `nonce` gives a sender's nonce in
    /// executed state. Senders whose transactions all executed are forgotten.
    /// A sender whose finalised transaction did not execute starts again from
    /// its executed nonce, and its queued transactions, which can no longer
    /// execute, are dropped.
    pub fn executed(&mut self, road: u64, nonce: impl Fn(&[u8; 20]) -> u64) {
        let Ok(()) = self.try_executed(road, |sender| {
            Ok::<_, std::convert::Infallible>(nonce(sender))
        });
    }

    /// Reconciles a road with fallible nonce reads. A failed read leaves that
    /// sender queued for reconciliation on retry.
    pub fn try_executed<E>(
        &mut self,
        road: u64,
        nonce: impl Fn(&[u8; 20]) -> Result<u64, E>,
    ) -> Result<(), E> {
        let mut restarted = HashSet::new();
        let mut result = Ok(());
        while let Some(f) = self.finalised.front().filter(|f| f.road <= road) {
            let (sender, id, after) = (f.sender, f.id, f.after);
            let Some(p) = self.pending.get(&sender).filter(|p| p.id == id) else {
                self.finalised.pop_front();
                continue;
            };
            let executed = match nonce(&sender) {
                Ok(executed) => executed,
                Err(error) => {
                    result = Err(error);
                    break;
                }
            };
            self.finalised.pop_front();
            if executed < after {
                self.pending.remove(&sender);
                restarted.insert(sender);
            } else if p.first == p.next && p.road <= road {
                self.pending.remove(&sender);
            }
        }
        if !restarted.is_empty() {
            self.queue.retain(|tx| !restarted.contains(&tx.sender));
        }
        result?;
        self.executed_below = self.executed_below.max(road + 1);
        Ok(())
    }

    /// Whether the queued transactions already fill a block.
    pub fn is_full(&self) -> bool {
        self.count() < self.queue.len() || self.count() == self.limits.txs.min(MAX_TXS)
    }

    /// How many queued transactions, in order, fit in one block.
    fn count(&self) -> usize {
        let (mut bytes, mut wanted, mut estimated) = (0, 0u64, 0u64);
        for (i, tx) in self.queue.iter().enumerate() {
            bytes += tx.raw.len();
            let (Some(w), Some(e)) = (
                wanted.checked_add(tx.gas_wanted),
                estimated.checked_add(tx.gas_estimated),
            ) else {
                return i;
            };
            (wanted, estimated) = (w, e);
            if !self.limits.fits(i + 1, bytes, wanted, estimated) {
                return i;
            }
        }
        self.queue.len()
    }

    /// Takes the next block's worth of transactions, in arrival order.
    pub fn seal(&mut self, now: SystemTime) -> Payload {
        let txs: Vec<Tx> = self.queue.drain(..self.count()).collect();
        let ids = txs.iter().map(|t| {
            let id = self.pending.get(&t.sender).map_or(u64::MAX, |p| p.id);
            (t.sender, t.nonce, id)
        });
        self.sealed.push_back(ids.collect());
        let since = now
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default();
        Payload {
            created_at: Some(Timestamp {
                seconds: Some(since.as_secs() as i64),
                nanos: Some(since.subsec_nanos() as i32),
            }),
            total_gas_wanted: Some(txs.iter().map(|t| t.gas_wanted).sum()),
            total_gas_estimated: Some(txs.iter().map(|t| t.gas_estimated).sum()),
            txs: txs.into_iter().map(|t| t.raw).collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

    use super::*;

    /// A transaction from a sender of its own.
    fn tx(len: usize, gas: u64) -> Tx {
        static SENDERS: AtomicU64 = AtomicU64::new(0);
        let mut sender = [0; 20];
        sender[..8].copy_from_slice(&SENDERS.fetch_add(1, Relaxed).to_be_bytes());
        Tx {
            raw: vec![0; len],
            sender,
            nonce: 0,
            gas_wanted: gas,
            gas_estimated: gas,
        }
    }

    fn from(sender: u8, nonce: u64) -> Tx {
        Tx {
            sender: [sender; 20],
            nonce,
            ..tx(1, 21_000)
        }
    }

    #[test]
    fn blocks_stop_at_the_first_limit_reached() {
        let limits = Limits {
            txs: 3,
            gas_wanted: 100_000,
            gas_estimated: 100_000,
        };
        let mut pool = Mempool::new(limits, 5);
        let too_large = Err(Refused::TooLarge);
        assert_eq!(pool.insert(tx(MAX_TXS_BYTES + 1, 1), 0), too_large);
        assert_eq!(pool.insert(tx(1, 100_001), 0), too_large);
        for gas in [21_000, 21_000, 60_000, 21_000, 21_000] {
            assert!(pool.insert(tx(1, gas), 0).is_ok());
        }
        assert_eq!(pool.insert(tx(1, 1), 0), Err(Refused::Full));
        assert!(pool.is_full());
        assert_eq!(pool.admitted(), 5);

        let first = pool.seal(SystemTime::UNIX_EPOCH);
        assert_eq!(first.txs.len(), 2);
        assert_eq!(first.total_gas_wanted, Some(42_000));
        assert_eq!(pool.seal(SystemTime::UNIX_EPOCH).txs.len(), 2);
        assert_eq!(pool.seal(SystemTime::UNIX_EPOCH).txs.len(), 1);
        assert!(pool.is_empty() && !pool.is_full());
        assert!(pool.seal(SystemTime::UNIX_EPOCH).txs.is_empty());
    }

    #[test]
    fn gas_that_would_overflow_ends_the_block() {
        let limits = Limits {
            txs: 3,
            gas_wanted: u64::MAX,
            gas_estimated: u64::MAX,
        };
        let mut pool = Mempool::new(limits, 5);
        assert!(pool.insert(tx(1, u64::MAX), 0).is_ok());
        assert!(pool.insert(tx(1, 1), 0).is_ok());
        assert!(pool.is_full());
        assert_eq!(
            pool.seal(SystemTime::UNIX_EPOCH).total_gas_wanted,
            Some(u64::MAX)
        );
        assert_eq!(pool.seal(SystemTime::UNIX_EPOCH).total_gas_wanted, Some(1));
    }

    #[test]
    fn senders_take_one_nonce_at_a_time() {
        let limits = Limits {
            txs: 10,
            gas_wanted: u64::MAX,
            gas_estimated: u64::MAX,
        };
        let mut pool = Mempool::new(limits, 10);
        let want = |want| Err(Refused::Nonce { want });
        assert_eq!(pool.insert(from(1, 4), 5), want(5));
        assert_eq!(pool.insert(from(1, 6), 5), want(5));
        assert!(pool.insert(from(1, 5), 5).is_ok());
        assert_eq!(pool.insert(from(1, 5), 5), want(6));
        assert!(pool.insert(from(1, 6), 5).is_ok());
        assert!(pool.insert(from(2, 0), 0).is_ok());
        assert_eq!(pool.next_nonce(&[1; 20], 5), 7);
        assert_eq!(pool.next_nonce(&[3; 20], 9), 9);

        // Executed state passing the pool's nonces makes them stale.
        assert_eq!(pool.next_nonce(&[2; 20], 1), 1);
        assert!(pool.insert(from(2, 1), 1).is_ok());

        // Sender 1's transactions are finalised at road 8, but road 8 skips
        // nonce 6, so the sender's next nonce is 6 again once it executes.
        assert_eq!(pool.seal(SystemTime::UNIX_EPOCH).txs.len(), 4);
        pool.finalise(8);
        let executed = |sender: &[u8; 20]| [0, 6, 2][usize::from(sender[0])];
        pool.executed(7, executed);
        assert_eq!(pool.next_nonce(&[1; 20], 6), 7);
        pool.executed(8, executed);
        assert!(pool.stale(8) && !pool.stale(9));
        assert_eq!(pool.next_nonce(&[1; 20], 6), 6);
        assert!(pool.insert(from(1, 6), 6).is_ok());
    }

    #[test]
    fn a_failed_nonce_read_leaves_the_sender_for_retry() {
        let limits = Limits {
            txs: 10,
            gas_wanted: u64::MAX,
            gas_estimated: u64::MAX,
        };
        let mut pool = Mempool::new(limits, 10);
        for sender in [1, 2] {
            pool.insert(from(sender, 0), 0).unwrap();
        }
        pool.seal(SystemTime::UNIX_EPOCH);
        pool.finalise(8);
        for sender in [1, 2] {
            pool.insert(from(sender, 1), 0).unwrap();
        }

        let result = pool.try_executed(8, |sender| match sender[0] {
            1 => Ok(0),
            _ => Err("nonce unavailable"),
        });
        assert_eq!(result, Err("nonce unavailable"));
        assert_eq!(pool.len(), 1);
        assert_eq!(pool.next_nonce(&[1; 20], 0), 0);
        assert_eq!(pool.next_nonce(&[2; 20], 0), 2);
        assert!(!pool.stale(8));

        pool.try_executed(8, |sender| {
            assert_eq!(*sender, [2; 20]);
            Ok::<_, std::convert::Infallible>(0)
        })
        .unwrap();
        assert!(pool.is_empty());
        assert_eq!(pool.next_nonce(&[2; 20], 0), 0);
        assert!(pool.stale(8));
    }

    #[test]
    fn a_skipped_nonce_restarts_a_sender_with_later_ones_pending() {
        let limits = Limits {
            txs: 10,
            gas_wanted: u64::MAX,
            gas_estimated: u64::MAX,
        };
        let mut pool = Mempool::new(limits, 10);
        let sender = [1; 20];
        assert!(pool.insert(from(1, 0), 0).is_ok());
        pool.seal(SystemTime::UNIX_EPOCH);
        assert!(pool.insert(from(1, 1), 0).is_ok());
        pool.seal(SystemTime::UNIX_EPOCH);
        assert!(pool.insert(from(1, 2), 0).is_ok());
        pool.finalise(5);
        pool.finalise(6);

        // Road 5 skips nonce 0, so nonces 1 and 2 can never execute.
        pool.executed(5, |_| 0);
        assert_eq!(pool.next_nonce(&sender, 0), 0);
        assert!(pool.is_empty());
        assert!(pool.insert(from(1, 0), 0).is_ok());

        // Road 6's record of nonce 1 belongs to the sender's earlier run.
        pool.executed(6, |_| 0);
        assert_eq!(pool.next_nonce(&sender, 0), 1);
    }

    #[test]
    fn a_nonce_sealed_in_an_earlier_run_is_not_credited_to_a_later_one() {
        let limits = Limits {
            txs: 10,
            gas_wanted: u64::MAX,
            gas_estimated: u64::MAX,
        };
        let mut pool = Mempool::new(limits, 10);
        let sender = [1; 20];
        assert!(pool.insert(from(1, 0), 0).is_ok());
        pool.seal(SystemTime::UNIX_EPOCH);
        assert!(pool.insert(from(1, 1), 0).is_ok());
        pool.seal(SystemTime::UNIX_EPOCH);
        pool.finalise(5);
        pool.executed(5, |_| 0);

        // Another lane executed nonce 0, and the sender sends nonces 1 and 2
        // again here.
        assert!(pool.insert(from(1, 1), 1).is_ok());
        assert!(pool.insert(from(1, 2), 1).is_ok());
        // The earlier run's nonce 1 is finalised, and does not execute.
        pool.finalise(6);
        pool.executed(6, |_| 1);
        assert_eq!(pool.next_nonce(&sender, 1), 3);
        assert_eq!(pool.len(), 2);
    }
}
