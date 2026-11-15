//! Transactions waiting for this member's lane. Lane votes attest only that a
//! block is available, so what a member admits and in what order is its own
//! policy; its blocks need only stay within the limits every member enforces.

use std::collections::VecDeque;
use std::time::SystemTime;

use seth_p2p::autobahn::{Payload, Timestamp};
use seth_p2p::verify::{MAX_TXS, MAX_TXS_BYTES};

pub struct Tx {
    pub raw: Vec<u8>,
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

pub struct Mempool {
    limits: Limits,
    capacity: usize,
    queue: VecDeque<Tx>,
}

impl Mempool {
    /// A pool holding at most `capacity` transactions.
    pub fn new(limits: Limits, capacity: usize) -> Self {
        Self {
            limits,
            capacity,
            queue: VecDeque::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.queue.len()
    }

    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    /// Queues `tx`, or hands it back if the pool is full or no block could hold it.
    pub fn insert(&mut self, tx: Tx) -> Result<(), Tx> {
        let fits = self
            .limits
            .fits(1, tx.raw.len(), tx.gas_wanted, tx.gas_estimated);
        if !fits || self.queue.len() >= self.capacity {
            return Err(tx);
        }
        self.queue.push_back(tx);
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
    use super::*;

    fn tx(len: usize, gas: u64) -> Tx {
        Tx {
            raw: vec![0; len],
            gas_wanted: gas,
            gas_estimated: gas,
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
        assert!(pool.insert(tx(MAX_TXS_BYTES + 1, 1)).is_err());
        assert!(pool.insert(tx(1, 100_001)).is_err());
        for gas in [21_000, 21_000, 60_000, 21_000, 21_000] {
            assert!(pool.insert(tx(1, gas)).is_ok());
        }
        assert!(pool.insert(tx(1, 1)).is_err());
        assert!(pool.is_full());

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
        assert!(pool.insert(tx(1, u64::MAX)).is_ok());
        assert!(pool.insert(tx(1, 1)).is_ok());
        assert!(pool.is_full());
        assert_eq!(
            pool.seal(SystemTime::UNIX_EPOCH).total_gas_wanted,
            Some(u64::MAX)
        );
        assert_eq!(pool.seal(SystemTime::UNIX_EPOCH).total_gas_wanted, Some(1));
    }
}
