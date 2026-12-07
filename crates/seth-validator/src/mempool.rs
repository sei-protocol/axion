//! Transactions waiting for this member's lane. Lane votes attest only that a
//! block is available, so what a member admits and in what order is its own
//! policy; its blocks need only stay within the limits every member enforces.

use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::hash::{BuildHasher, RandomState};
use std::time::SystemTime;

use alloy_primitives::U256;
use seth_p2p::autobahn::{Payload, Timestamp};
use seth_p2p::verify::{MAX_TXS, MAX_TXS_BYTES};

/// The most transactions one sender may have not yet executed, a tenth of
/// the default pool, so that no sender fills a lane alone.
pub const MAX_SENDER_TXS: u64 = 1_000;
/// How far past a sender's next nonce the pool holds a transaction until the
/// nonces below it arrive.
pub const MAX_HELD_AHEAD: u64 = 64;
/// The roads a held transaction waits for the nonces below it.
pub const HELD_ROADS: u64 = 1_000;

#[derive(Clone)]
pub struct Tx {
    pub raw: Vec<u8>,
    pub sender: [u8; 20],
    pub nonce: u64,
    /// The gas limit the transaction declares.
    pub gas_wanted: u64,
    pub gas_estimated: u64,
    /// The most the transaction can take from its sender's balance, as a
    /// big-endian 256-bit integer.
    pub cost: [u8; 32],
    /// Its place in the batch one signature authorizes, see [`Batch`].
    pub batch: Batch,
    /// What a replacement must outbid, see [`Fees`].
    pub fees: Fees,
}

/// The fee caps of a transaction: `max_priority_fee_per_gas` and
/// `max_fee_per_gas`, both the gas price of a legacy transaction.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct Fees {
    pub tip: u128,
    pub cap: u128,
}

/// The percent by which a replacement outbids each fee cap it replaces, as
/// in geth.
pub const PRICE_BUMP: u128 = 10;

impl Fees {
    /// The least fees that replace these: [`PRICE_BUMP`] percent more,
    /// rounded up, and at least one more. A strictly greater tip wins the
    /// SIP-6 nonce conflict whichever hash is lower, should both reach a
    /// road.
    pub fn bumped(self) -> Self {
        let bump = |fee: u128| {
            let more = fee.saturating_mul(PRICE_BUMP).div_ceil(100).max(1);
            fee.saturating_add(more)
        };
        Self {
            tip: bump(self.tip),
            cap: bump(self.cap),
        }
    }

    fn max(self, other: Self) -> Self {
        Self {
            tip: self.tip.max(other.tip),
            cap: self.cap.max(other.cap),
        }
    }

    fn covers(self, least: Self) -> bool {
        self.tip >= least.tip && self.cap >= least.cap
    }
}

/// The place of a transaction among those one signature authorizes together:
/// how many of them come before it and after it. A lane block takes all of
/// them or none, since a part of them is not authorized. Both are zero for
/// a transaction with its own signature.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct Batch {
    pub before: u16,
    pub after: u16,
    /// The relayer that signed the batch for its many senders, if one did.
    pub relayer: Option<[u8; 20]>,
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
    /// The sender's balance must cover `want`: the cost of this transaction
    /// and of its transactions not yet executed.
    Funds { want: U256 },
    /// The sender has [`MAX_SENDER_TXS`] transactions not yet executed.
    Sender,
    /// The executed state given is older than the one the pool last saw.
    Stale,
    /// A replacement, or a transaction taking a nonce one vacated, must
    /// offer at least `want` in every transaction.
    Underpriced { want: Fees },
    /// The transaction to replace is in a lane block already.
    Sealed,
    /// A replacement must start where a transaction signed alone, or a
    /// whole batch, starts.
    MidBatch,
    /// The nonce is in a relayed batch, which only its relayer replaces, or
    /// the relayed batch to replace is not the last of each of its senders.
    Relayed,
}

/// The nonces a sender has in the pool or in lane blocks not yet executed.
struct Pending {
    /// The lowest nonce not yet in a finalised lane block.
    first: u64,
    next: u64,
    /// Tells this record apart from the sender's earlier ones.
    id: u64,
    /// The cost of the transactions from `first`, and of those finalised
    /// but not yet seen executed.
    owed: U256,
    /// The sender's transactions in the queue, by ascending nonce, so that
    /// sending one again or replacing them does not read the whole queue.
    queued: VecDeque<Queued>,
}

/// What a replacement needs of a queued transaction.
struct Queued {
    nonce: u64,
    /// Whether it starts a batch or is in none.
    starts: bool,
    fees: Fees,
    cost: U256,
    /// Its bytes, hashed with the pool's key.
    print: u64,
    /// Whether a relayer signed it in a batch.
    relayed: bool,
}

/// What a sender's transaction taking a nonce below `below` must offer: a
/// replacement vacated the nonces up to it. It is kept apart from the
/// sender's pending record, which it outlives.
struct Floor {
    below: u64,
    fees: Fees,
    /// The road whose execution forgets it.
    until: u64,
}

/// The floor `sender`, whose executed nonce is `executed`, still has: one
/// that prices no nonce left to execute is forgotten.
#[inline(always)]
fn live(
    floors: &mut HashMap<[u8; 20], Floor>,
    sender: &[u8; 20],
    executed: u64,
) -> Option<(u64, Fees)> {
    if floors.is_empty() {
        return None;
    }
    let floor = floors.get(sender)?;
    if floor.below <= executed {
        floors.remove(sender);
        return None;
    }
    Some((floor.below, floor.fees))
}

impl Queued {
    fn of(tx: &Tx, prints: &RandomState) -> Self {
        Self {
            nonce: tx.nonce,
            starts: tx.batch.before == 0,
            fees: tx.fees,
            cost: U256::from_be_bytes(tx.cost),
            print: prints.hash_one(&tx.raw),
            relayed: tx.batch.relayer.is_some(),
        }
    }
}

/// A transaction held until its sender's nonces below it arrive.
struct Held {
    tx: Tx,
    /// The road whose execution drops it.
    until: u64,
}

/// A sender that starts again from its executed nonce, with the transactions
/// of its pending record `id` not yet executed.
struct Restart {
    id: u64,
    executed: u64,
    txs: Vec<Tx>,
}

/// A sender's transaction that a road finalised.
struct Finalised {
    road: u64,
    tx: Tx,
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
    /// Each transaction, with its sender's pending record, in each sealed
    /// lane block not yet finalised, oldest first.
    sealed: VecDeque<Vec<(Tx, u64)>>,
    /// Finalised transactions not yet executed, oldest first.
    finalised: VecDeque<Finalised>,
    /// Transactions past a gap in their sender's nonces, by sender and nonce.
    held: HashMap<[u8; 20], BTreeMap<u64, Held>>,
    /// The transactions in `held`, at most a tenth of the capacity.
    held_len: usize,
    /// At most `capacity` senders, each for [`HELD_ROADS`] roads.
    floors: HashMap<[u8; 20], Floor>,
    /// The `executed_below` when `held` last dropped what had waited long
    /// enough.
    expired_below: u64,
    ids: u64,
    /// The pending records created since the pool opened.
    runs: u64,
    /// The roads below this one have executed.
    executed_below: u64,
    /// The queued transactions replacements have taken out.
    replaced: u64,
    /// Whether a transaction may replace queued ones.
    replaces: bool,
    /// Keys the hash of a queued transaction's bytes, so that no sender can
    /// make two transactions that hash alike.
    prints: RandomState,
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
            held: HashMap::new(),
            held_len: 0,
            floors: HashMap::new(),
            expired_below: 0,
            ids: 0,
            runs: 0,
            executed_below: 0,
            replaced: 0,
            replaces: false,
            prints: RandomState::new(),
        }
    }

    /// The queued transactions replacements have taken out since the pool
    /// opened.
    pub fn replaced(&self) -> u64 {
        self.replaced
    }

    /// Sets whether a transaction may replace queued ones, which only a chain
    /// SIP-5 is active on lets it. Until set, none may.
    pub fn set_replaces(&mut self, replaces: bool) {
        self.replaces = replaces;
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

    /// Queues `tx`, whose sender's executed state has nonce `executed` and
    /// `balance`. A sender's transactions are queued one nonce at a time, and
    /// only while the balance covers them all. Until the pool sees a road
    /// execute, the balance pays for that road's transactions twice.
    ///
    /// A nonce up to [`MAX_HELD_AHEAD`] past a gap is held, and queued once
    /// the gap fills, for [`HELD_ROADS`] roads. A held transaction that the
    /// pool no longer takes when the gap fills is dropped, as in geth.
    pub fn insert(&mut self, tx: Tx, executed: u64, balance: U256) -> Result<(), Refused> {
        let sender = tx.sender;
        self.queue_tx(tx, executed, balance)?;
        if !self.held.is_empty() {
            self.release(sender, executed, balance);
        }
        Ok(())
    }

    /// Queues `txs`, one sender's whole batch in nonce order, or none of
    /// them. A batch is never held for an earlier nonce.
    pub fn insert_batch(
        &mut self,
        txs: Vec<Tx>,
        executed: u64,
        balance: U256,
    ) -> Result<(), Refused> {
        let Some(first) = txs.first() else {
            return Ok(());
        };
        let (sender, count) = (first.sender, txs.len() as u64);
        let want = self.next_nonce(&sender, executed);
        if first.nonce < want {
            return self.replace(txs, executed, balance);
        }
        if first.nonce != want {
            return Err(Refused::Nonce { want });
        }
        if want - executed + count > MAX_SENDER_TXS {
            return Err(Refused::Sender);
        }
        let (mut bytes, mut wanted, mut estimated) = (0usize, 0u64, 0u64);
        let mut owed = self.pending.get(&sender).map_or(U256::ZERO, |p| p.owed);
        for tx in &txs {
            bytes += tx.raw.len();
            wanted = wanted.saturating_add(tx.gas_wanted);
            estimated = estimated.saturating_add(tx.gas_estimated);
            owed = owed
                .checked_add(U256::from_be_bytes(tx.cost))
                .ok_or(Refused::Funds { want: U256::MAX })?;
        }
        if !self.limits.fits(txs.len(), bytes, wanted, estimated) {
            return Err(Refused::TooLarge);
        }
        if owed > balance {
            return Err(Refused::Funds { want: owed });
        }
        if self.queue.len() + txs.len() > self.capacity {
            return Err(Refused::Full);
        }
        let floor = live(&mut self.floors, &sender, executed);
        if let Some((_, want)) = floor.filter(|(below, _)| first.nonce < *below) {
            if !txs.iter().all(|tx| tx.fees.covers(want)) {
                return Err(Refused::Underpriced { want });
            }
        }
        for tx in txs {
            self.queue_tx(tx, executed, balance)?;
        }
        Ok(())
    }

    /// Queues `txs`, a relayed batch of many senders in index order, each
    /// with its sender's executed nonce and balance, or none of them. Each
    /// is its sender's next.
    ///
    /// A batch whose first transaction takes a nonce the pool has replaces
    /// the queued batch of the same relayer holding that nonce, whole: a
    /// part of a batch is not authorized. The relayer cancels a transaction
    /// by leaving it out of the replacement. Each transaction of the old
    /// batch must be the last its sender has in the pool, since the ones
    /// after would follow a gap. Each of `txs` outbids the highest fee caps
    /// of the old batch by [`Fees::bumped`], and so does whatever later
    /// takes a nonce the old batch leaves empty. The queued batch sent
    /// again is no replacement.
    pub fn insert_relay(&mut self, txs: Vec<(Tx, u64, U256)>) -> Result<(), Refused> {
        let Some((first, executed, _)) = txs.first() else {
            return Ok(());
        };
        let next = self.pending.get(&first.sender).map_or(0, |p| p.next);
        let old = match first.nonce < next && first.nonce >= *executed {
            true => self.relay_at(first)?,
            false => 0..0,
        };
        // Sending the queued batch again is the nonce it was.
        let queued = self.queue.range(old.clone());
        if old.len() == txs.len() && queued.zip(&txs).all(|(was, tx)| was.raw == tx.0.raw) {
            return Err(Refused::Nonce { want: next });
        }
        // Each sender's next nonce and what it owes without the old batch.
        let mut ahead: HashMap<[u8; 20], (u64, U256)> = HashMap::new();
        let mut least = Fees::default();
        for tx in self.queue.range(old.clone()) {
            let p = &self.pending[&tx.sender];
            let (next, owed) = ahead.entry(tx.sender).or_insert((p.next, p.owed));
            *next -= 1;
            *owed = owed.saturating_sub(U256::from_be_bytes(tx.cost));
            least = least.max(tx.fees);
        }
        for tx in self.queue.range(old.clone()) {
            // The sender's transactions from this one on are all in the batch.
            if tx.nonce < ahead[&tx.sender].0 {
                return Err(Refused::Relayed);
            }
        }
        let vacated: Vec<([u8; 20], u64, U256)> = ahead
            .iter()
            .map(|(sender, (next, owed))| (*sender, *next, *owed))
            .collect();
        if !old.is_empty() {
            least = least.bumped();
        }
        let (mut bytes, mut wanted, mut estimated) = (0usize, 0u64, 0u64);
        for (tx, executed, balance) in &txs {
            bytes += tx.raw.len();
            wanted = wanted.saturating_add(tx.gas_wanted);
            estimated = estimated.saturating_add(tx.gas_estimated);
            // A record the executed nonce has passed holds nothing.
            let p = self.pending.get(&tx.sender);
            let held = p.filter(|p| p.next > *executed);
            let known = held.map_or((*executed, U256::ZERO), |p| (p.next, p.owed));
            let (want, owed) = ahead.entry(tx.sender).or_insert(known);
            // Nor does the old batch leave a nonce below it to take.
            *want = (*want).max(*executed);
            if tx.nonce != *want {
                return Err(Refused::Nonce { want: *want });
            }
            if *want - *executed >= MAX_SENDER_TXS {
                return Err(Refused::Sender);
            }
            let floor = live(&mut self.floors, &tx.sender, *executed).filter(|f| tx.nonce < f.0);
            let want_fees = floor.map_or(least, |f| least.max(f.1));
            if !tx.fees.covers(want_fees) {
                return Err(Refused::Underpriced { want: want_fees });
            }
            *want += 1;
            *owed = owed.saturating_add(U256::from_be_bytes(tx.cost));
            if *owed > *balance {
                return Err(Refused::Funds { want: *owed });
            }
        }
        if !self.limits.fits(txs.len(), bytes, wanted, estimated) {
            return Err(Refused::TooLarge);
        }
        let floors = vacated
            .iter()
            .filter(|(sender, ..)| !self.floors.contains_key(sender))
            .count();
        if self.queue.len() - old.len() + txs.len() > self.capacity
            || self.floors.len() + floors > self.capacity
        {
            return Err(Refused::Full);
        }
        self.replaced += old.len() as u64;
        self.queue.drain(old);
        for (sender, next, owed) in vacated {
            let p = self.pending.get_mut(&sender).expect("has queued ones");
            let (mut below, mut fees) = (p.next, least);
            if let Some(floor) = self.floors.get(&sender) {
                (below, fees) = (below.max(floor.below), fees.max(floor.fees));
            }
            (p.next, p.owed) = (next, owed);
            p.queued
                .truncate(p.queued.partition_point(|q| q.nonce < next));
            let until = self.executed_below + HELD_ROADS;
            self.floors.insert(sender, Floor { below, fees, until });
        }
        for (tx, executed, balance) in txs {
            self.queue_tx(tx, executed, balance)?;
        }
        Ok(())
    }

    /// Where in the queue the whole relayed batch is that `tx`'s relayer
    /// signed and that holds its sender and nonce.
    #[cold]
    #[inline(never)]
    fn relay_at(&self, tx: &Tx) -> Result<std::ops::Range<usize>, Refused> {
        let same = |q: &Tx| q.sender == tx.sender && q.nonce == tx.nonce;
        let Some(at) = self.queue.iter().position(same) else {
            return Err(Refused::Sealed);
        };
        let batch = self.queue[at].batch;
        if batch.relayer.is_none() || batch.relayer != tx.batch.relayer {
            return Err(Refused::Relayed);
        }
        Ok(at - usize::from(batch.before)..at + usize::from(batch.after) + 1)
    }

    /// Queues `tx` as [`Mempool::insert`] does, holding it past a gap, but
    /// queues none of the held transactions it lets follow.
    #[inline(always)]
    fn queue_tx(&mut self, tx: Tx, executed: u64, balance: U256) -> Result<(), Refused> {
        let floor = live(&mut self.floors, &tx.sender, executed);
        // The sender is looked up once, with the rule of `next_nonce`.
        let entry = match self.pending.entry(tx.sender) {
            Entry::Occupied(p) if p.get().next <= executed => {
                p.remove();
                self.pending.entry(tx.sender)
            }
            entry => entry,
        };
        let (want, owed) = match &entry {
            Entry::Occupied(p) => (p.get().next, p.get().owed),
            Entry::Vacant(_) => (executed, U256::ZERO),
        };
        // One branch for both refusals keeps the accepted path as fast as
        // with the nonce check alone.
        if tx.nonce != want || want - executed >= MAX_SENDER_TXS {
            return if tx.nonce == want {
                Err(Refused::Sender)
            } else if tx.nonce > want {
                match floor.filter(|(below, least)| tx.nonce < *below && !tx.fees.covers(*least)) {
                    Some((_, want)) => Err(Refused::Underpriced { want }),
                    None => self.hold(tx, executed, want, balance),
                }
            } else {
                self.replace(vec![tx], executed, balance)
            };
        }
        if let Some((_, want)) = floor.filter(|(below, _)| tx.nonce < *below) {
            if !tx.fees.covers(want) {
                return Err(Refused::Underpriced { want });
            }
        }
        if !self
            .limits
            .fits(1, tx.raw.len(), tx.gas_wanted, tx.gas_estimated)
        {
            return Err(Refused::TooLarge);
        }
        let want = owed.checked_add(U256::from_be_bytes(tx.cost));
        let want = match want {
            Some(want) if want <= balance => want,
            want => {
                return Err(Refused::Funds {
                    want: want.unwrap_or(U256::MAX),
                })
            }
        };
        if self.queue.len() >= self.capacity {
            return Err(Refused::Full);
        }
        let p = entry.or_insert_with(|| {
            self.runs += 1;
            Pending {
                first: tx.nonce,
                next: tx.nonce,
                id: self.runs,
                owed: U256::ZERO,
                queued: VecDeque::new(),
            }
        });
        self.ids += 1;
        p.next += 1;
        p.owed = want;
        p.queued.push_back(Queued::of(&tx, &self.prints));
        self.queue.push_back(tx);
        Ok(())
    }

    /// Replaces the sender's queued transactions from the first nonce of
    /// `txs` on with `txs`: one transaction signed alone or one whole batch,
    /// in nonce order, whose first nonce the pool already has.
    ///
    /// The transaction at that nonce must still be queued, not in a lane
    /// block, and start a batch if it is in one, since the part of a batch
    /// before it would be left unauthorized. Every queued transaction from
    /// that nonce on goes, the rest of a batch because a part is not
    /// authorized and the ones after because they would follow a gap, and
    /// the sender sends again those it still wants. Each of `txs` outbids
    /// the highest fee caps among all that go by [`Fees::bumped`], and so
    /// does whatever later takes a nonce they leave empty: a replacement
    /// costs its sender as much per nonce whether or not it fills it.
    ///
    /// Finding the sender's transactions reads the whole queue.
    #[cold]
    #[inline(never)]
    fn replace(&mut self, txs: Vec<Tx>, executed: u64, balance: U256) -> Result<(), Refused> {
        let (sender, first) = (txs[0].sender, txs[0].nonce);
        if !self.replaces {
            let want = self.next_nonce(&sender, executed);
            return Err(Refused::Nonce { want });
        }
        let Some(p) = self.pending.get(&sender) else {
            return Err(Refused::Nonce { want: executed });
        };
        let (next, owed) = (p.next, p.owed);
        if first < executed {
            return Err(Refused::Nonce { want: next });
        }
        let (mut goes, mut cost, mut least) = (0, U256::ZERO, Fees::default());
        let (mut starts, mut same) = (None, 0);
        for queued in p.queued.iter().rev().take_while(|q| q.nonce >= first) {
            if queued.relayed {
                return Err(Refused::Relayed);
            }
            if queued.nonce == first {
                starts = Some(queued.starts);
            }
            let again = txs.get((queued.nonce - first) as usize);
            let again = again.map(|again| self.prints.hash_one(&again.raw));
            same += usize::from(again == Some(queued.print));
            goes += 1;
            cost = cost.saturating_add(queued.cost);
            least = least.max(queued.fees);
        }
        let floor = live(&mut self.floors, &sender, executed);
        match starts {
            // The rest of the sender's transactions are in lane blocks too.
            None => return Err(Refused::Sealed),
            // Sending what is queued again, one transaction or a whole
            // batch, is the nonce it was.
            Some(_) if same == txs.len() => return Err(Refused::Nonce { want: next }),
            Some(false) => return Err(Refused::MidBatch),
            Some(true) => {}
        }
        let mut least = least.bumped();
        if let Some((_, floor)) = floor.filter(|(below, _)| first < *below) {
            least = least.max(floor);
        }
        if !txs.iter().all(|tx| tx.fees.covers(least)) {
            return Err(Refused::Underpriced { want: least });
        }
        if first - executed + txs.len() as u64 > MAX_SENDER_TXS {
            return Err(Refused::Sender);
        }
        let (mut bytes, mut wanted, mut estimated) = (0usize, 0u64, 0u64);
        let mut owed = owed.saturating_sub(cost);
        for tx in &txs {
            bytes += tx.raw.len();
            wanted = wanted.saturating_add(tx.gas_wanted);
            estimated = estimated.saturating_add(tx.gas_estimated);
            owed = owed.saturating_add(U256::from_be_bytes(tx.cost));
        }
        if !self.limits.fits(txs.len(), bytes, wanted, estimated) {
            return Err(Refused::TooLarge);
        }
        if owed > balance {
            return Err(Refused::Funds { want: owed });
        }
        let floors = self.floors.len() - usize::from(floor.is_some());
        if self.queue.len() - goes + txs.len() > self.capacity || floors >= self.capacity {
            return Err(Refused::Full);
        }
        self.queue
            .retain(|tx| tx.sender != sender || tx.nonce < first);
        let p = self.pending.get_mut(&sender).expect("looked up above");
        p.owed = p.owed.saturating_sub(cost);
        p.next = first;
        p.queued.truncate(p.queued.len() - goes);
        let floor = Floor {
            below: next.max(floor.map_or(0, |f| f.0)),
            fees: least,
            until: self.executed_below + HELD_ROADS,
        };
        self.floors.insert(sender, floor);
        self.replaced += goes as u64;
        for tx in txs {
            self.queue_tx(tx, executed, balance)?;
        }
        Ok(())
    }

    /// Holds `tx`, whose sender's next nonce is `want`, until the nonces below
    /// it arrive. Until the pool sees a road execute, it holds none.
    #[cold]
    #[inline(never)]
    fn hold(&mut self, tx: Tx, executed: u64, want: u64, balance: U256) -> Result<(), Refused> {
        let held = self.held.get(&tx.sender);
        if let Some(same) = held.and_then(|held| held.get(&tx.nonce)) {
            // Sending a held transaction again is not an error.
            return if same.tx.raw == tx.raw {
                Ok(())
            } else {
                Err(Refused::Nonce { want })
            };
        }
        if self.held_len >= self.capacity / 10 && self.expired_below < self.executed_below {
            self.expire();
        }
        if tx.nonce - want > MAX_HELD_AHEAD
            || tx.nonce - executed >= MAX_SENDER_TXS
            || self.held_len >= self.capacity / 10
            || self.executed_below == 0
        {
            return Err(Refused::Nonce { want });
        }
        if !self
            .limits
            .fits(1, tx.raw.len(), tx.gas_wanted, tx.gas_estimated)
        {
            return Err(Refused::TooLarge);
        }
        // The balance pays for the sender's queued and held transactions too.
        let owed = self.pending.get(&tx.sender).map_or(U256::ZERO, |p| p.owed);
        let funds = self
            .held
            .get(&tx.sender)
            .into_iter()
            .flat_map(|held| held.values());
        let want = funds
            .map(|held| U256::from_be_bytes(held.tx.cost))
            .chain([U256::from_be_bytes(tx.cost)])
            .try_fold(owed, U256::checked_add);
        match want {
            Some(want) if want <= balance => {}
            want => {
                return Err(Refused::Funds {
                    want: want.unwrap_or(U256::MAX),
                })
            }
        }
        let until = self.executed_below + HELD_ROADS;
        self.held
            .entry(tx.sender)
            .or_default()
            .insert(tx.nonce, Held { tx, until });
        self.held_len += 1;
        Ok(())
    }

    /// Queues the transactions held for `sender` that now follow its queued
    /// ones, dropping those its nonces have passed and the first one the pool
    /// refuses.
    #[cold]
    #[inline(never)]
    fn release(&mut self, sender: [u8; 20], executed: u64, balance: U256) {
        let Some(mut held) = self.held.remove(&sender) else {
            return;
        };
        self.held_len -= held.len();
        let below = self.executed_below;
        held.retain(|_, h| h.until >= below);
        loop {
            let next = self.pending.get(&sender).map_or(executed, |p| p.next);
            held = held.split_off(&next);
            let Some(entry) = held.first_entry().filter(|e| *e.key() == next) else {
                break;
            };
            if self.queue_tx(entry.remove().tx, executed, balance).is_err() {
                break;
            }
        }
        if !held.is_empty() {
            self.held_len += held.len();
            self.held.insert(sender, held);
        }
    }

    /// Drops the held transactions whose road has executed.
    fn expire(&mut self) {
        let (below, mut len) = (self.executed_below, 0);
        self.expired_below = below;
        self.held.retain(|_, held| {
            held.retain(|_, h| h.until >= below);
            len += held.len();
            !held.is_empty()
        });
        self.held_len = len;
    }

    /// Records that `road` finalised the oldest sealed lane block.
    pub fn finalise(&mut self, road: u64) {
        for (tx, id) in self.sealed.pop_front().unwrap_or_default() {
            let p = self.pending.get_mut(&tx.sender);
            let Some(p) = p.filter(|p| p.id == id && p.first == tx.nonce) else {
                continue;
            };
            p.first += 1;
            self.finalised.push_back(Finalised {
                road,
                tx,
                id,
                after: p.first,
            });
        }
    }

    /// Records that `road` executed, where `nonce` gives a sender's nonce in
    /// executed state. Senders whose transactions all executed are forgotten.
    /// A sender whose finalised transaction did not execute starts again from
    /// its executed nonce, with its transactions not yet executed queued again.
    pub fn executed(&mut self, road: u64, nonce: impl Fn(&[u8; 20]) -> u64) {
        let Ok(()) = self.try_executed(
            road,
            |sender| Ok::<_, std::convert::Infallible>(nonce(sender)),
            |_, _| Ok(true),
        );
    }

    /// Reconciles a road with fallible reads of executed state, where `pays`
    /// tells whether a sender's balance covers a cost. A failed nonce read
    /// leaves that sender queued for reconciliation on retry; a failed balance
    /// read keeps every restarted sender's transactions queued.
    pub fn try_executed<E>(
        &mut self,
        road: u64,
        nonce: impl Fn(&[u8; 20]) -> Result<u64, E>,
        pays: impl Fn(&[u8; 20], &[u8; 32]) -> Result<bool, E>,
    ) -> Result<(), E> {
        let mut restarted: BTreeMap<_, Restart> = BTreeMap::new();
        let mut result = Ok(());
        while let Some(f) = self.finalised.front().filter(|f| f.road <= road) {
            let (sender, id, after) = (f.tx.sender, f.id, f.after);
            if let Some(r) = restarted.get_mut(&sender) {
                let tx = self.finalised.pop_front().unwrap().tx;
                if r.id == id {
                    r.txs.push(tx);
                }
                continue;
            }
            let Some(p) = self.pending.get_mut(&sender).filter(|p| p.id == id) else {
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
            let f = self.finalised.pop_front().unwrap();
            if executed < after {
                let id = self.pending.remove(&sender).unwrap().id;
                let txs = vec![f.tx];
                restarted.insert(sender, Restart { id, executed, txs });
            } else if executed >= p.next {
                self.pending.remove(&sender);
            } else {
                p.owed = p.owed.saturating_sub(U256::from_be_bytes(f.tx.cost));
            }
        }
        if !restarted.is_empty() {
            if let Err(error) = self.requeue(restarted, pays) {
                result = result.and(Err(error));
            }
        }
        result?;
        self.executed_below = self.executed_below.max(road + 1);
        if !self.floors.is_empty() {
            let below = self.executed_below;
            self.floors.retain(|_, floor| floor.until >= below);
        }
        Ok(())
    }

    /// Queues again, ahead of every other sender, each restarted sender's
    /// transactions that can still execute: the run of nonces from its
    /// executed one that its balance pays for together.
    /// Copies left in lane blocks not yet executed can no longer execute, as
    /// each follows the transaction that did not. Once `pays` fails, the
    /// remaining runs are kept unchecked rather than lost, and execution
    /// rejects any that their balance cannot pay for.
    ///
    /// The queue can grow past its capacity by the transactions in flight:
    /// they were accepted, and dropping them would strand their senders
    /// silently. Admission refuses new transactions as full until it drains.
    fn requeue<E>(
        &mut self,
        mut restarted: BTreeMap<[u8; 20], Restart>,
        pays: impl Fn(&[u8; 20], &[u8; 32]) -> Result<bool, E>,
    ) -> Result<(), E> {
        let blocks = self.sealed.iter_mut().flatten();
        let finalised = self.finalised.iter_mut().map(|f| (&mut f.tx, f.id));
        for (tx, id) in finalised.chain(blocks.map(|(tx, id)| (tx, *id))) {
            if let Some(r) = restarted.get_mut(&tx.sender).filter(|r| r.id == id) {
                let raw = std::mem::take(&mut tx.raw);
                r.txs.push(Tx { raw, ..tx.clone() });
            }
        }
        for tx in self.queue.iter_mut() {
            if let Some(r) = restarted.get_mut(&tx.sender) {
                let raw = std::mem::take(&mut tx.raw);
                r.txs.push(Tx { raw, ..tx.clone() });
            }
        }
        self.queue.retain(|tx| !restarted.contains_key(&tx.sender));
        let mut result = Ok(());
        let mut front = Vec::new();
        for (sender, restart) in restarted {
            let Restart {
                executed, mut txs, ..
            } = restart;
            txs.sort_unstable_by_key(|tx| tx.nonce);
            let (mut next, mut owed) = (executed, U256::ZERO);
            let mut queued = VecDeque::new();
            // The cost of the batch being requeued, which is dropped whole
            // if not all of it follows.
            let mut part = U256::ZERO;
            for tx in txs.into_iter().skip_while(|tx| tx.nonce < executed) {
                // A relayed batch has other senders' transactions, which
                // are no longer next to this one.
                let inside = tx.nonce == executed && tx.batch.before > 0;
                if tx.nonce != next || inside || tx.batch.relayer.is_some() {
                    break;
                }
                let Some(with) = owed.checked_add(U256::from_be_bytes(tx.cost)) else {
                    break;
                };
                if result.is_ok() {
                    match pays(&sender, &with.to_be_bytes()) {
                        Ok(true) => {}
                        Ok(false) => break,
                        Err(error) => result = Err(error),
                    }
                }
                (next, owed) = (next + 1, with);
                part = match tx.batch.after {
                    0 => U256::ZERO,
                    _ => part + U256::from_be_bytes(tx.cost),
                };
                queued.push_back(Queued::of(&tx, &self.prints));
                front.push(tx);
            }
            while front
                .last()
                .is_some_and(|tx| tx.sender == sender && tx.batch.after > 0)
            {
                front.pop();
                queued.pop_back();
                next -= 1;
            }
            owed -= part;
            if next > executed {
                self.runs += 1;
                let p = Pending {
                    first: executed,
                    next,
                    id: self.runs,
                    owed,
                    queued,
                };
                self.pending.insert(sender, p);
            }
        }
        self.drop_parts();
        for tx in front.into_iter().rev() {
            self.queue.push_front(tx);
        }
        result
    }

    /// Takes out of the queue each relayed batch that is there in part, and
    /// each transaction that would then follow a gap in its sender's nonces.
    /// A sender's nonces are queued in order, so one pass finds them all.
    fn drop_parts(&mut self) {
        // The senders that lost a transaction, and so every later one.
        let mut cut: HashSet<[u8; 20]> = HashSet::new();
        let mut gone = vec![false; self.queue.len()];
        let mut i = 0;
        while i < self.queue.len() {
            let Batch { after, relayer, .. } = self.queue[i].batch;
            let len = relayer.map_or(1, |_| usize::from(after) + 1);
            let whole = i + len <= self.queue.len()
                && self.queue.range(i..i + len).enumerate().all(|(k, tx)| {
                    let (before, after) = (k as u16, (len - 1 - k) as u16);
                    let place = Batch {
                        before,
                        after,
                        relayer,
                    };
                    !cut.contains(&tx.sender) && (relayer.is_none() || tx.batch == place)
                });
            if whole {
                i += len;
                continue;
            }
            cut.insert(self.queue[i].sender);
            gone[i] = true;
            i += 1;
        }
        if cut.is_empty() {
            return;
        }
        let (pending, mut at) = (&mut self.pending, 0);
        self.queue.retain(|tx| {
            at += 1;
            if !gone[at - 1] {
                return true;
            }
            if let Some(p) = pending.get_mut(&tx.sender) {
                p.next = p.next.min(tx.nonce);
                p.owed = p.owed.saturating_sub(U256::from_be_bytes(tx.cost));
                p.queued
                    .truncate(p.queued.partition_point(|q| q.nonce < tx.nonce));
            }
            false
        });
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
            let sums = (
                wanted.checked_add(tx.gas_wanted),
                estimated.checked_add(tx.gas_estimated),
            );
            let fits = match sums {
                (Some(w), Some(e)) => {
                    (wanted, estimated) = (w, e);
                    self.limits.fits(i + 1, bytes, wanted, estimated)
                }
                _ => false,
            };
            if !fits {
                // A batch that does not fit whole waits for the next block.
                return i - usize::from(tx.batch.before).min(i);
            }
        }
        self.queue.len()
    }

    /// Puts the transactions of every sealed lane block back at the head of
    /// the queue, in order, for a lane that will not finalise them.
    pub fn unseal(&mut self) {
        for block in self.sealed.drain(..).rev() {
            for (tx, id) in block.into_iter().rev() {
                if let Some(p) = self.pending.get_mut(&tx.sender).filter(|p| p.id == id) {
                    // Only what the queued ones follow is theirs to index.
                    let follows = p.queued.front().map_or(p.next, |q| q.nonce) == tx.nonce + 1;
                    if follows && tx.nonce >= p.first {
                        p.queued.push_front(Queued::of(&tx, &self.prints));
                    }
                    self.queue.push_front(tx);
                }
            }
        }
    }

    /// Takes the next block's worth of transactions, in arrival order.
    pub fn seal(&mut self, now: SystemTime) -> Payload {
        let txs: Vec<Tx> = self.queue.drain(..self.count()).collect();
        let pending = &mut self.pending;
        let held = txs.iter().map(|t| {
            let Some(p) = pending.get_mut(&t.sender) else {
                return (t.clone(), 0);
            };
            if p.queued.front().is_some_and(|q| q.nonce == t.nonce) {
                p.queued.pop_front();
            }
            (t.clone(), p.id)
        });
        self.sealed.push_back(held.collect());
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
    use std::convert::Infallible;
    use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

    use super::*;

    /// Every pool a test leaves indexes each sender's queued transactions.
    impl Drop for Mempool {
        fn drop(&mut self) {
            if std::thread::panicking() {
                return;
            }
            for (sender, p) in &self.pending {
                let queued = self.queue.iter().filter(|tx| tx.sender == *sender);
                let queued: Vec<_> = queued
                    .filter(|tx| tx.nonce >= p.first)
                    .map(|tx| (tx.nonce, self.prints.hash_one(&tx.raw)))
                    .collect();
                let indexed: Vec<_> = p.queued.iter().map(|q| (q.nonce, q.print)).collect();
                assert_eq!(indexed, queued, "of {sender:?}");
            }
        }
    }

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
            cost: [0; 32],
            batch: Default::default(),
            fees: Default::default(),
        }
    }

    fn from(sender: u8, nonce: u64) -> Tx {
        Tx {
            sender: [sender; 20],
            nonce,
            ..tx(1, 21_000)
        }
    }

    /// `sender`'s batch of `count` from nonce `first`, each offering `fee`
    /// for both caps and costing 1.
    fn priced(sender: u8, first: u64, count: u16, fee: u128) -> Vec<Tx> {
        (0..count)
            .map(|i| Tx {
                raw: vec![fee as u8, i as u8],
                cost: U256::from(1).to_be_bytes(),
                batch: Batch {
                    before: i,
                    after: count - 1 - i,
                    relayer: None,
                },
                fees: Fees { tip: fee, cap: fee },
                ..from(sender, first + u64::from(i))
            })
            .collect()
    }

    fn single(sender: u8, nonce: u64, fee: u128) -> Tx {
        priced(sender, nonce, 1, fee).remove(0)
    }

    fn roomy() -> Mempool {
        let limits = Limits {
            txs: 100,
            gas_wanted: 100_000_000,
            gas_estimated: 100_000_000,
        };
        let mut pool = Mempool::new(limits, 100);
        pool.set_replaces(true);
        pool
    }

    fn nonces(pool: &Mempool) -> Vec<(u64, u128)> {
        pool.queue
            .iter()
            .map(|tx| (tx.nonce, tx.fees.tip))
            .collect()
    }

    #[test]
    fn a_batch_outbidding_every_member_replaces_a_queued_batch() {
        let mut pool = roomy();
        let rich = U256::from(100);
        assert!(pool.insert_batch(priced(1, 0, 4, 100), 0, rich).is_ok());
        let want = Fees { tip: 110, cap: 110 };
        // One member short of the bump refuses the whole replacement.
        let mut short = priced(1, 0, 4, 110);
        short[2].fees.tip = 109;
        assert_eq!(
            pool.insert_batch(short, 0, rich),
            Err(Refused::Underpriced { want })
        );
        assert_eq!(nonces(&pool), [(0, 100), (1, 100), (2, 100), (3, 100)]);
        assert!(pool.insert_batch(priced(1, 0, 4, 110), 0, rich).is_ok());
        assert_eq!(nonces(&pool), [(0, 110), (1, 110), (2, 110), (3, 110)]);
        assert_eq!(pool.replaced(), 4);
        assert_eq!(pool.next_nonce(&[1; 20], 0), 4);
        // The balance is owed for the replacement alone.
        assert_eq!(pool.pending[&[1; 20]].owed, U256::from(4));
        // A fee of zero is outbid by one.
        assert!(pool.insert_batch(priced(2, 0, 2, 0), 0, rich).is_ok());
        assert!(pool.insert_batch(priced(2, 0, 2, 1), 0, rich).is_ok());
    }

    #[test]
    fn a_replacement_takes_the_tail_and_prices_the_nonces_it_empties() {
        let mut pool = roomy();
        let rich = U256::from(100);
        assert!(pool.insert(single(1, 0, 50), 0, rich).is_ok());
        assert!(pool.insert_batch(priced(1, 1, 4, 100), 0, rich).is_ok());
        assert!(pool.insert(single(1, 5, 200), 0, rich).is_ok());
        // Not inside the batch, where its first members would be left alone.
        assert_eq!(
            pool.insert(single(1, 3, 999), 0, rich),
            Err(Refused::MidBatch)
        );
        assert_eq!(
            pool.insert_batch(priced(1, 2, 2, 999), 0, rich),
            Err(Refused::MidBatch)
        );
        // A shorter batch cancels the batch's tail and what follows it, and
        // outbids the highest of all that goes.
        let want = Fees { tip: 220, cap: 220 };
        assert_eq!(
            pool.insert_batch(priced(1, 1, 2, 219), 0, rich),
            Err(Refused::Underpriced { want })
        );
        assert!(pool.insert_batch(priced(1, 1, 2, 220), 0, rich).is_ok());
        assert_eq!(nonces(&pool), [(0, 50), (1, 220), (2, 220)]);
        assert_eq!(pool.next_nonce(&[1; 20], 0), 3);
        // The emptied nonces take no less, the ones past them anything.
        assert_eq!(
            pool.insert(single(1, 3, 219), 0, rich),
            Err(Refused::Underpriced { want })
        );
        assert!(pool.insert_batch(priced(1, 3, 3, 220), 0, rich).is_ok());
        assert!(pool.insert(single(1, 6, 1), 0, rich).is_ok());
        assert!(pool.insert(single(1, 6, 2), 0, rich).is_ok());
        // One transaction signed alone cancels a whole batch.
        assert!(pool.insert_batch(priced(3, 0, 16, 10), 0, rich).is_ok());
        assert!(pool.insert(single(3, 0, 11), 0, rich).is_ok());
        assert_eq!(pool.next_nonce(&[3; 20], 0), 1);
        assert_eq!(pool.pending[&[3; 20]].owed, U256::from(1));
    }

    #[test]
    fn a_replacement_of_all_a_sender_queued_prices_the_nonces_it_empties() {
        let mut pool = roomy();
        pool.executed_below = 1;
        let rich = U256::from(100);
        assert!(pool.insert_batch(priced(1, 0, 4, 100), 0, rich).is_ok());
        assert!(pool.insert(single(1, 0, 110), 0, rich).is_ok());
        let want = Fees { tip: 110, cap: 110 };
        let underpriced = Err(Refused::Underpriced { want });
        assert_eq!(pool.insert(single(1, 1, 109), 0, rich), underpriced);
        // Nor is one held past a gap for less.
        assert_eq!(pool.insert(single(1, 2, 109), 0, rich), underpriced);
        assert_eq!(pool.held_len, 0);
        assert_eq!(pool.insert(single(1, 4, 1), 0, rich), Ok(()));
        assert_eq!(pool.held_len, 1);
        assert!(pool.insert(single(1, 1, 110), 0, rich).is_ok());
    }

    #[test]
    fn the_price_of_an_emptied_nonce_outlives_the_record_it_was_set_on() {
        let rich = U256::from(100);
        let want = Fees { tip: 110, cap: 110 };
        let underpriced = Err(Refused::Underpriced { want });
        // Nonces 1 to 3 are emptied, and nonce 0 executes.
        let emptied = || {
            let mut pool = roomy();
            assert!(pool.insert_batch(priced(1, 0, 4, 100), 0, rich).is_ok());
            assert!(pool.insert(single(1, 0, 110), 0, rich).is_ok());
            assert_eq!(pool.seal(SystemTime::UNIX_EPOCH).txs.len(), 1);
            pool.finalise(0);
            pool.executed(0, |_| 1);
            assert!(!pool.pending.contains_key(&[1; 20]));
            pool
        };
        // One transaction pays it, however often it is tried for less.
        let mut pool = emptied();
        assert_eq!(pool.insert(single(1, 1, 0), 1, rich), underpriced);
        assert_eq!(pool.insert(single(1, 1, 0), 1, rich), underpriced);
        assert!(pool.insert(single(1, 1, 110), 1, rich).is_ok());
        // So does a batch, and one held past a gap.
        let mut pool = emptied();
        assert_eq!(pool.insert_batch(priced(1, 1, 2, 0), 1, rich), underpriced);
        assert_eq!(pool.insert(single(1, 2, 0), 1, rich), underpriced);
        assert!(pool.insert_batch(priced(1, 1, 2, 110), 1, rich).is_ok());
        // It is forgotten once every nonce it priced has executed, or the
        // sender has left them empty for HELD_ROADS roads.
        let mut pool = emptied();
        assert!(pool.insert(single(1, 4, 0), 4, rich).is_ok());
        assert!(pool.floors.is_empty());
        let mut pool = emptied();
        pool.executed(HELD_ROADS - 1, |_| 1);
        assert_eq!(pool.floors.len(), 1);
        pool.executed(HELD_ROADS, |_| 1);
        assert!(pool.insert(single(1, 1, 0), 1, rich).is_ok());
    }

    #[test]
    fn what_is_queued_sent_again_is_no_replacement() {
        let mut pool = roomy();
        let rich = U256::from(100);
        assert!(pool.insert_batch(priced(1, 0, 4, 100), 0, rich).is_ok());
        assert!(pool.insert(single(1, 4, 100), 0, rich).is_ok());
        let known = Err(Refused::Nonce { want: 5 });
        assert_eq!(pool.insert_batch(priced(1, 0, 4, 100), 0, rich), known);
        assert_eq!(pool.insert(single(1, 4, 100), 0, rich), known);
        assert_eq!(pool.replaced(), 0);
    }

    #[test]
    fn only_a_chain_sip5_is_active_on_replaces_a_queued_transaction() {
        let mut pool = roomy();
        let rich = U256::from(100);
        assert!(pool.insert(single(1, 0, 100), 0, rich).is_ok());
        assert!(pool.insert(single(1, 1, 100), 0, rich).is_ok());
        // Off, a queued nonce is refused whatever it offers, alone or batched.
        pool.set_replaces(false);
        let want = || Err(Refused::Nonce { want: 2 });
        assert_eq!(pool.insert(single(1, 1, 200), 0, rich), want());
        assert_eq!(pool.insert_batch(priced(1, 0, 2, 200), 0, rich), want());
        assert_eq!(
            (nonces(&pool), pool.replaced()),
            (vec![(0, 100), (1, 100)], 0)
        );
        pool.set_replaces(true);
        assert!(pool.insert(single(1, 1, 110), 0, rich).is_ok());
        assert_eq!(
            (nonces(&pool), pool.replaced()),
            (vec![(0, 100), (1, 110)], 1)
        );
        // A pool is off until it is told.
        let mut pool = Mempool::new(pool.limits, 100);
        assert!(pool.insert(single(1, 0, 100), 0, rich).is_ok());
        let want = Refused::Nonce { want: 1 };
        assert_eq!(pool.insert(single(1, 0, 200), 0, rich), Err(want));
    }

    #[test]
    fn a_sealed_transaction_is_not_replaced() {
        let mut pool = roomy();
        let rich = U256::from(100);
        assert!(pool.insert_batch(priced(1, 0, 4, 100), 0, rich).is_ok());
        let sealed = pool.seal(SystemTime::UNIX_EPOCH);
        assert_eq!(sealed.txs.len(), 4);
        assert_eq!(
            pool.insert_batch(priced(1, 0, 4, 500), 0, rich),
            Err(Refused::Sealed)
        );
        assert_eq!(
            pool.insert(single(1, 0, 500), 0, rich),
            Err(Refused::Sealed)
        );
        // What follows the sealed batch is still replaced.
        assert!(pool.insert(single(1, 4, 100), 0, rich).is_ok());
        assert!(pool.insert(single(1, 4, 110), 0, rich).is_ok());
        // A lane that will not finalise the block queues it again.
        pool.unseal();
        assert!(pool.insert_batch(priced(1, 0, 4, 500), 0, rich).is_ok());
        assert_eq!(nonces(&pool).len(), 4);
    }

    #[test]
    fn a_replacement_keeps_within_the_balance_and_the_pool() {
        let mut pool = roomy();
        assert!(pool
            .insert_batch(priced(1, 0, 4, 100), 0, U256::from(4))
            .is_ok());
        assert_eq!(
            pool.insert_batch(priced(1, 0, 5, 110), 0, U256::from(4)),
            Err(Refused::Funds {
                want: U256::from(5)
            })
        );
        assert_eq!(nonces(&pool).len(), 4);
        // Sending a queued transaction again is no replacement.
        assert!(pool.insert(single(2, 0, 7), 0, U256::from(1)).is_ok());
        assert_eq!(
            pool.insert(single(2, 0, 7), 0, U256::from(1)),
            Err(Refused::Nonce { want: 1 })
        );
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
        assert_eq!(
            pool.insert(tx(MAX_TXS_BYTES + 1, 1), 0, U256::ZERO),
            too_large
        );
        assert_eq!(pool.insert(tx(1, 100_001), 0, U256::ZERO), too_large);
        for gas in [21_000, 21_000, 60_000, 21_000, 21_000] {
            assert!(pool.insert(tx(1, gas), 0, U256::ZERO).is_ok());
        }
        assert_eq!(pool.insert(tx(1, 1), 0, U256::ZERO), Err(Refused::Full));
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
        assert!(pool.insert(tx(1, u64::MAX), 0, U256::ZERO).is_ok());
        assert!(pool.insert(tx(1, 1), 0, U256::ZERO).is_ok());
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
        assert_eq!(pool.insert(from(1, 4), 5, U256::ZERO), want(5));
        assert_eq!(pool.insert(from(1, 6), 5, U256::ZERO), want(5));
        assert!(pool.insert(from(1, 5), 5, U256::ZERO).is_ok());
        assert_eq!(pool.insert(from(1, 5), 5, U256::ZERO), want(6));
        assert!(pool.insert(from(1, 6), 5, U256::ZERO).is_ok());
        assert!(pool.insert(from(2, 0), 0, U256::ZERO).is_ok());
        assert_eq!(pool.next_nonce(&[1; 20], 5), 7);
        assert_eq!(pool.next_nonce(&[3; 20], 9), 9);

        // Executed state passing the pool's nonces makes them stale.
        assert_eq!(pool.next_nonce(&[2; 20], 1), 1);
        assert!(pool.insert(from(2, 1), 1, U256::ZERO).is_ok());

        // Sender 1's transactions are finalised at road 8, but road 8 skips
        // nonce 6, so it is queued again once the road executes.
        assert_eq!(pool.seal(SystemTime::UNIX_EPOCH).txs.len(), 4);
        pool.finalise(8);
        let executed = |sender: &[u8; 20]| [0, 6, 2][usize::from(sender[0])];
        pool.executed(7, executed);
        assert_eq!(pool.next_nonce(&[1; 20], 6), 7);
        pool.executed(8, executed);
        assert!(pool.stale(8) && !pool.stale(9));
        assert_eq!(pool.next_nonce(&[1; 20], 6), 7);
        assert_eq!(pool.insert(from(1, 6), 6, U256::ZERO), want(7));
        assert_eq!(pool.len(), 1);
    }

    #[test]
    fn a_nonce_past_a_gap_is_held_until_the_gap_fills() {
        let limits = Limits {
            txs: 100,
            gas_wanted: u64::MAX,
            gas_estimated: u64::MAX,
        };
        let mut pool = Mempool::new(limits, 100);
        let want = |want| Err(Refused::Nonce { want });
        let (rich, ahead) = (U256::MAX, MAX_HELD_AHEAD);
        assert_eq!(pool.insert(from(1, 1), 0, rich), want(0));
        pool.executed(0, |_| 0);
        assert!(pool.insert(from(1, 2), 0, rich).is_ok());
        assert!(pool.insert(from(1, 2), 0, rich).is_ok());
        assert!(pool.insert(from(1, 1), 0, rich).is_ok());
        assert_eq!(pool.insert(from(1, 1 + ahead), 0, rich), want(0));
        assert!(pool.insert(from(1, ahead), 0, rich).is_ok());
        assert_eq!((pool.len(), pool.next_nonce(&[1; 20], 0)), (0, 0));
        assert!(pool.insert(from(1, 0), 0, rich).is_ok());
        let nonces: Vec<u64> = pool.queue.iter().map(|tx| tx.nonce).collect();
        assert_eq!((nonces, pool.held_len), (vec![0, 1, 2], 1));

        // A held transaction waits HELD_ROADS roads, and is dropped once the
        // pool needs its room.
        pool.executed(HELD_ROADS + 1, |_| 0);
        assert_eq!(pool.held_len, 1);

        // The pool holds at most a tenth of its capacity.
        let costing = |nonce| Tx {
            cost: U256::from(60).to_be_bytes(),
            batch: Default::default(),
            fees: Default::default(),
            ..from(10, nonce)
        };
        assert!(pool.insert(costing(1), 0, U256::from(100)).is_ok());
        let funds = Err(Refused::Funds {
            want: U256::from(120),
        });
        assert_eq!(pool.insert(costing(2), 0, U256::from(100)), funds);
        for sender in 11..20 {
            assert!(pool.insert(from(sender, 1), 0, rich).is_ok());
        }
        assert_eq!(pool.insert(from(20, 1), 0, rich), want(0));
        assert!(pool.insert(from(11, 1), 0, rich).is_ok());

        // Once the gap fills, the balance must still pay for all of them, and
        // a nonce executed state has passed is dropped.
        assert!(pool.insert(costing(0), 0, U256::from(100)).is_ok());
        assert_eq!((pool.next_nonce(&[10; 20], 0), pool.held_len), (1, 9));
        assert!(pool.insert(from(11, 1), 1, rich).is_ok());
        assert_eq!((pool.next_nonce(&[11; 20], 1), pool.held_len), (2, 8));
    }

    #[test]
    fn a_sender_pays_for_every_transaction_not_yet_executed() {
        let limits = Limits {
            txs: 10,
            gas_wanted: u64::MAX,
            gas_estimated: u64::MAX,
        };
        let mut pool = Mempool::new(limits, 10);
        let costing = |nonce, cost: u64| Tx {
            cost: U256::from(cost).to_be_bytes(),
            batch: Default::default(),
            fees: Default::default(),
            ..from(1, nonce)
        };
        let funds = |want: u64| {
            Err(Refused::Funds {
                want: U256::from(want),
            })
        };
        let balance = U256::from(100);
        assert!(pool.insert(costing(0, 60), 0, balance).is_ok());
        assert_eq!(pool.insert(costing(1, 60), 0, balance), funds(120));
        assert!(pool.insert(costing(1, 40), 0, balance).is_ok());
        pool.seal(SystemTime::UNIX_EPOCH);
        assert_eq!(pool.insert(costing(2, 1), 0, balance), funds(101));

        // Once the pool sees nonce 0 execute, its cost is in the balance.
        pool.finalise(5);
        pool.executed(5, |_| 1);
        assert!(pool.insert(costing(2, 1), 1, U256::from(41)).is_ok());
        assert_eq!(pool.insert(costing(3, 1), 1, U256::from(41)), funds(42));

        // A sender queued again pays for its run together.
        pool.seal(SystemTime::UNIX_EPOCH);
        pool.finalise(6);
        let pays = |_: &[u8; 20], owed: &[u8; 32]| {
            Ok::<_, Infallible>(U256::from_be_bytes(*owed) <= U256::from(40))
        };
        pool.try_executed(6, |_| Ok(1), pays).unwrap();
        assert_eq!(pool.next_nonce(&[1; 20], 1), 2);
        assert_eq!(pool.insert(costing(2, 1), 1, U256::from(40)), funds(41));

        // A total past U256::MAX is refused even at the largest balance.
        let rich = |nonce, cost: U256| Tx {
            cost: cost.to_be_bytes(),
            batch: Default::default(),
            fees: Default::default(),
            ..from(2, nonce)
        };
        assert!(pool.insert(rich(0, U256::MAX), 0, U256::MAX).is_ok());
        let over = Err(Refused::Funds { want: U256::MAX });
        assert_eq!(pool.insert(rich(1, U256::from(1)), 0, U256::MAX), over);
    }

    #[test]
    fn a_sender_has_at_most_its_share_not_yet_executed() {
        let limits = Limits {
            txs: MAX_TXS,
            gas_wanted: u64::MAX,
            gas_estimated: u64::MAX,
        };
        let mut pool = Mempool::new(limits, 2 * MAX_SENDER_TXS as usize);
        for nonce in 0..MAX_SENDER_TXS {
            assert!(pool.insert(from(1, nonce), 0, U256::ZERO).is_ok());
        }
        let next = from(1, MAX_SENDER_TXS);
        assert_eq!(
            pool.insert(next.clone(), 0, U256::ZERO),
            Err(Refused::Sender)
        );
        assert!(pool.insert(from(2, 0), 0, U256::ZERO).is_ok());
        assert!(pool.insert(next, 1, U256::ZERO).is_ok());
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
            pool.insert(from(sender, 0), 0, U256::ZERO).unwrap();
        }
        pool.seal(SystemTime::UNIX_EPOCH);
        pool.finalise(8);
        for sender in [1, 2] {
            pool.insert(from(sender, 1), 0, U256::ZERO).unwrap();
        }

        let nonce = |sender: &[u8; 20]| match sender[0] {
            1 => Ok(0),
            _ => Err("nonce unavailable"),
        };
        let result = pool.try_executed(8, nonce, |_, _| Ok(true));
        assert_eq!(result, Err("nonce unavailable"));
        assert_eq!(pool.len(), 3);
        assert_eq!(pool.next_nonce(&[1; 20], 0), 2);
        assert_eq!(pool.next_nonce(&[2; 20], 0), 2);
        assert!(!pool.stale(8));

        let nonce = |sender: &[u8; 20]| {
            assert_eq!(*sender, [2; 20]);
            Ok::<_, Infallible>(0)
        };
        pool.try_executed(8, nonce, |_, _| Ok(true)).unwrap();
        assert_eq!(pool.len(), 4);
        assert_eq!(pool.next_nonce(&[2; 20], 0), 2);
        assert!(pool.stale(8));
    }

    #[test]
    fn a_skipped_nonce_queues_the_sender_again_ahead_of_others() {
        let limits = Limits {
            txs: 10,
            gas_wanted: u64::MAX,
            gas_estimated: u64::MAX,
        };
        let mut pool = Mempool::new(limits, 10);
        let sender = [1; 20];
        let tx = |nonce: u64| Tx {
            raw: vec![nonce as u8; 3],
            ..from(1, nonce)
        };
        assert!(pool.insert(tx(0), 0, U256::ZERO).is_ok());
        pool.seal(SystemTime::UNIX_EPOCH);
        assert!(pool.insert(tx(1), 0, U256::ZERO).is_ok());
        pool.seal(SystemTime::UNIX_EPOCH);
        assert!(pool.insert(from(2, 0), 0, U256::ZERO).is_ok());
        assert!(pool.insert(tx(2), 0, U256::ZERO).is_ok());
        pool.finalise(5);
        pool.finalise(6);

        // Road 5 skips nonce 0, so nonces 1 and 2 cannot execute either; all
        // three are queued again, in nonce order and ahead of sender 2.
        pool.executed(5, |_| 0);
        assert_eq!(pool.next_nonce(&sender, 0), 3);
        assert_eq!(
            pool.insert(tx(0), 0, U256::ZERO),
            Err(Refused::Nonce { want: 3 })
        );
        let queued: Vec<_> = pool.queue.iter().map(|t| (t.sender[0], t.nonce)).collect();
        assert_eq!(queued, [(1, 0), (1, 1), (1, 2), (2, 0)]);

        // Road 6's copy of nonce 1 belongs to the sender's earlier run.
        pool.executed(6, |_| 0);
        assert_eq!(pool.next_nonce(&sender, 0), 3);
        let block = pool.seal(SystemTime::UNIX_EPOCH);
        assert_eq!(block.txs[..3], [vec![0; 3], vec![1; 3], vec![2; 3]]);
        pool.finalise(7);
        pool.executed(7, |s| if *s == sender { 3 } else { 1 });
        assert_eq!(pool.depths(), (0, 0, 0));
    }

    #[test]
    fn a_sender_that_cannot_pay_starts_again_from_its_executed_nonce() {
        let limits = Limits {
            txs: 10,
            gas_wanted: u64::MAX,
            gas_estimated: u64::MAX,
        };
        let mut pool = Mempool::new(limits, 10);
        let sender = [1; 20];
        assert!(pool.insert(from(1, 0), 0, U256::ZERO).is_ok());
        pool.seal(SystemTime::UNIX_EPOCH);
        assert!(pool.insert(from(1, 1), 0, U256::ZERO).is_ok());
        pool.finalise(5);

        let nonce = |_: &[u8; 20]| Ok::<_, Infallible>(0);
        pool.try_executed(5, nonce, |_, _| Ok(false)).unwrap();
        assert_eq!(pool.next_nonce(&sender, 0), 0);
        assert!(pool.is_empty());
        assert!(pool.insert(from(1, 0), 0, U256::ZERO).is_ok());
    }

    #[test]
    fn a_failed_balance_read_keeps_every_restarted_sender() {
        let limits = Limits {
            txs: 10,
            gas_wanted: u64::MAX,
            gas_estimated: u64::MAX,
        };
        let mut pool = Mempool::new(limits, 10);
        for sender in [1, 2] {
            assert!(pool.insert(from(sender, 0), 0, U256::ZERO).is_ok());
        }
        pool.seal(SystemTime::UNIX_EPOCH);
        for sender in [1, 2] {
            assert!(pool.insert(from(sender, 1), 0, U256::ZERO).is_ok());
        }
        pool.finalise(5);

        let nonce = |_: &[u8; 20]| Ok(0);
        assert!(pool.try_executed(5, nonce, |_, _| Err(())).is_err());
        assert_eq!(pool.next_nonce(&[1; 20], 0), 2);
        assert_eq!(pool.next_nonce(&[2; 20], 0), 2);
        let block = pool.seal(SystemTime::UNIX_EPOCH);
        assert_eq!(block.txs.len(), 4);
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
        assert!(pool.insert(from(1, 0), 0, U256::ZERO).is_ok());
        pool.seal(SystemTime::UNIX_EPOCH);
        assert!(pool.insert(from(1, 1), 0, U256::ZERO).is_ok());
        pool.seal(SystemTime::UNIX_EPOCH);
        pool.finalise(5);
        // Nonce 0 does not execute, and the sender cannot pay for it again.
        let nonce = |_: &[u8; 20]| Ok::<_, Infallible>(0);
        pool.try_executed(5, nonce, |_, _| Ok(false)).unwrap();

        // Another lane executed nonce 0, and the sender sends nonces 1 and 2
        // again here.
        assert!(pool.insert(from(1, 1), 1, U256::ZERO).is_ok());
        assert!(pool.insert(from(1, 2), 1, U256::ZERO).is_ok());
        // The earlier run's nonce 1 is finalised, and does not execute.
        pool.finalise(6);
        pool.executed(6, |_| 1);
        assert_eq!(pool.next_nonce(&sender, 1), 3);
        assert_eq!(pool.len(), 2);
    }

    /// The whole batch of `count` transactions `sender` sends from `nonce`.
    fn batch(sender: u8, nonce: u64, count: u16) -> Vec<Tx> {
        (0..count)
            .map(|i| Tx {
                batch: Batch {
                    before: i,
                    after: count - 1 - i,
                    relayer: None,
                },
                ..from(sender, nonce + u64::from(i))
            })
            .collect()
    }

    #[test]
    fn a_batch_is_queued_sealed_and_requeued_whole() {
        let limits = Limits {
            txs: 4,
            gas_wanted: u64::MAX,
            gas_estimated: u64::MAX,
        };
        let mut pool = Mempool::new(limits, 8);
        let queued = |pool: &Mempool| -> Vec<_> {
            pool.queue.iter().map(|t| (t.sender[0], t.nonce)).collect()
        };
        // A batch is refused whole: at a nonce that is not the next, larger
        // than a block, or past the pool's capacity.
        let gap = Err(Refused::Nonce { want: 0 });
        assert_eq!(pool.insert_batch(batch(1, 1, 3), 0, U256::ZERO), gap);
        let large = Err(Refused::TooLarge);
        assert_eq!(pool.insert_batch(batch(1, 0, 5), 0, U256::ZERO), large);
        assert!(pool.is_empty());
        let mut poor = batch(1, 0, 3);
        poor[2].cost = U256::from(9).to_be_bytes();
        let funds = Err(Refused::Funds {
            want: U256::from(9),
        });
        assert_eq!(pool.insert_batch(poor, 0, U256::from(8)), funds);
        assert_eq!(pool.next_nonce(&[1; 20], 0), 0);

        assert!(pool.insert(from(1, 0), 0, U256::ZERO).is_ok());
        assert!(pool.insert(from(2, 0), 0, U256::ZERO).is_ok());
        assert!(pool.insert_batch(batch(1, 1, 3), 0, U256::ZERO).is_ok());
        assert!(pool.insert_batch(batch(2, 1, 3), 0, U256::ZERO).is_ok());
        let full = Err(Refused::Full);
        assert_eq!(pool.insert_batch(batch(3, 0, 2), 0, U256::ZERO), full);

        // A block of four ends before the batch it has no room for.
        assert_eq!(pool.seal(SystemTime::UNIX_EPOCH).txs.len(), 2);
        assert_eq!(pool.seal(SystemTime::UNIX_EPOCH).txs.len(), 3);
        assert_eq!(queued(&pool), [(2, 1), (2, 2), (2, 3)]);
        pool.finalise(5);
        pool.finalise(6);

        // Sender 1's nonce 0 ran and its batch's first did not, sender 2's
        // nonce 0 did not run: sender 1 starts again inside its batch, which
        // cannot be authorized in part and is dropped; sender 2's is whole.
        pool.executed(5, |s| u64::from(*s == [1; 20]));
        pool.executed(6, |s| if *s == [1; 20] { 2 } else { 0 });
        assert_eq!(queued(&pool), [(2, 0), (2, 1), (2, 2), (2, 3)]);
        assert_eq!(pool.next_nonce(&[1; 20], 2), 2);
        assert_eq!(pool.next_nonce(&[2; 20], 0), 4);
    }

    /// The batch `relayer` signs for `senders`, each sending `nonce` and
    /// offering `fee`.
    fn relayed(relayer: u8, senders: &[u8], nonce: u64, fee: u128) -> Vec<(Tx, u64, U256)> {
        let count = senders.len() as u16;
        let member = |(i, sender): (usize, &u8)| Tx {
            sender: [*sender; 20],
            batch: Batch {
                before: i as u16,
                after: count - 1 - i as u16,
                relayer: Some([relayer; 20]),
            },
            ..single(0, nonce, fee)
        };
        let txs = senders.iter().enumerate().map(member);
        txs.map(|tx| (tx, 0, U256::from(100))).collect()
    }

    fn senders(pool: &Mempool) -> Vec<(u8, u64, u128)> {
        let queued = pool.queue.iter();
        queued.map(|t| (t.sender[0], t.nonce, t.fees.tip)).collect()
    }

    #[test]
    fn a_relayer_replaces_its_queued_batch_whole() {
        let mut pool = roomy();
        let rich = U256::from(100);
        assert!(pool.insert_relay(relayed(9, &[1, 2, 3], 0, 100)).is_ok());
        // A sender does not replace its part of the batch, alone or first.
        let relayed_one = Err(Refused::Relayed);
        assert_eq!(pool.insert(single(1, 0, 200), 0, rich), relayed_one);
        assert_eq!(
            pool.insert_batch(priced(2, 0, 2, 200), 0, rich),
            relayed_one
        );
        // Nor does another relayer, or the relayer for less than the bump.
        assert_eq!(pool.insert_relay(relayed(8, &[1, 2], 0, 200)), relayed_one);
        let want = Fees { tip: 110, cap: 110 };
        let short = Err(Refused::Underpriced { want });
        assert_eq!(pool.insert_relay(relayed(9, &[1, 2, 3], 0, 109)), short);
        // Nor is the batch sent again a replacement, as one sender's is not.
        let known = Err(Refused::Nonce { want: 1 });
        assert_eq!(pool.insert_relay(relayed(9, &[1, 2, 3], 0, 100)), known);
        // A replacement that is refused leaves the batch as it was.
        let mut poor = relayed(9, &[1, 2], 0, 110);
        poor[1].2 = U256::ZERO;
        let want = U256::from(1);
        assert_eq!(pool.insert_relay(poor), Err(Refused::Funds { want }));
        assert_eq!(senders(&pool), [(1, 0, 100), (2, 0, 100), (3, 0, 100)]);

        // The replacement leaves sender 2 out and brings sender 4 in.
        assert!(pool.insert_relay(relayed(9, &[1, 4, 3], 0, 110)).is_ok());
        assert_eq!(senders(&pool), [(1, 0, 110), (4, 0, 110), (3, 0, 110)]);
        assert_eq!(pool.replaced(), 3);
        assert_eq!(pool.pending[&[2; 20]].owed, U256::ZERO);
        assert_eq!(pool.pending[&[1; 20]].owed, U256::from(1));
        // The nonce sender 2 lost costs it what the replacement paid.
        let want = Fees { tip: 110, cap: 110 };
        let short = Err(Refused::Underpriced { want });
        assert_eq!(pool.insert(single(2, 0, 109), 0, rich), short);
        assert!(pool.insert(single(2, 0, 110), 0, rich).is_ok());

        // Sender 4 has used its nonce elsewhere, and goes on from the next.
        let mut later = relayed(9, &[1, 4], 0, 121);
        (later[1].0.nonce, later[1].1) = (1, 1);
        assert_eq!(pool.insert_relay(later), Ok(()));
        assert_eq!(senders(&pool), [(2, 0, 110), (1, 0, 121), (4, 1, 121)]);
        assert!(pool.insert_relay(relayed(9, &[1, 4, 3], 0, 140)).is_err());
        let mut whole = relayed(9, &[1, 4, 3], 0, 140);
        (whole[1].0.nonce, whole[1].1) = (1, 1);
        assert_eq!(pool.insert_relay(whole), Ok(()));

        // A batch with a transaction after it from one of its senders stays.
        assert!(pool.insert(single(3, 1, 110), 0, rich).is_ok());
        assert_eq!(pool.insert_relay(relayed(9, &[1, 4], 0, 200)), relayed_one);
        // So does one in a lane block.
        pool.seal(SystemTime::UNIX_EPOCH);
        let sealed = Err(Refused::Sealed);
        assert_eq!(pool.insert_relay(relayed(9, &[1, 4, 3], 0, 200)), sealed);
    }

    #[test]
    fn the_price_of_a_cancelled_relayed_nonce_outlives_its_record() {
        let mut pool = roomy();
        let rich = U256::from(100);
        assert!(pool.insert(single(2, 0, 100), 0, rich).is_ok());
        let mut batch = relayed(9, &[1, 2], 0, 100);
        batch[1].0.nonce = 1;
        assert!(pool.insert_relay(batch).is_ok());
        // The relayer leaves sender 2 out, whose nonce 0 then executes.
        assert!(pool.insert_relay(relayed(9, &[1], 0, 110)).is_ok());
        assert_eq!(pool.seal(SystemTime::UNIX_EPOCH).txs.len(), 2);
        pool.finalise(0);
        pool.executed(0, |_| 1);
        assert!(!pool.pending.contains_key(&[2; 20]));
        let want = Fees { tip: 110, cap: 110 };
        let short = Err(Refused::Underpriced { want });
        assert_eq!(pool.insert(single(2, 1, 109), 1, rich), short);
        let mut cheap = relayed(9, &[3, 2], 0, 109);
        (cheap[1].0.nonce, cheap[1].1) = (1, 1);
        assert_eq!(pool.insert_relay(cheap), short);
        assert!(pool.insert(single(2, 1, 110), 1, rich).is_ok());
    }

    #[test]
    fn a_relayed_batch_missing_a_sender_is_not_requeued() {
        let mut pool = roomy();
        let rich = U256::from(100);
        assert!(pool.insert(single(1, 0, 1), 0, rich).is_ok());
        pool.seal(SystemTime::UNIX_EPOCH);
        pool.finalise(5);
        let mut batch = relayed(9, &[1, 2], 1, 1);
        batch[1].1 = 1;
        assert!(pool.insert_relay(batch).is_ok());
        assert!(pool.insert(single(2, 2, 1), 1, rich).is_ok());
        assert!(pool.insert_relay(relayed(9, &[3, 4], 0, 1)).is_ok());
        // Sender 1's nonce 0 did not run, so it starts again without the
        // batch, which goes whole with what follows it from sender 2.
        pool.executed(5, |_| 0);
        assert_eq!(senders(&pool), [(1, 0, 1), (3, 0, 1), (4, 0, 1)]);
        assert_eq!(pool.next_nonce(&[1; 20], 0), 1);
        assert_eq!(pool.pending[&[2; 20]].owed, U256::ZERO);
        assert_eq!(pool.next_nonce(&[2; 20], 1), 1);
    }
}
