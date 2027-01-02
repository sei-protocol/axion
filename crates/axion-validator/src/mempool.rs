//! Transactions waiting for this member's lane. Lane votes attest only that a
//! block is available, so what a member admits and in what order is its own
//! policy; its blocks need only stay within the limits every member enforces.

use std::collections::hash_map::Entry;
#[cfg(feature = "sedna")]
use std::collections::HashSet;
use std::collections::{BTreeMap, HashMap, VecDeque};
#[cfg(any(feature = "pq", feature = "sedna"))]
use std::hash::{BuildHasher, RandomState};
#[cfg(feature = "sedna")]
use std::hash::{Hash, Hasher};
#[cfg(feature = "sedna")]
use std::sync::{Arc, LazyLock};
use std::time::SystemTime;

use alloy_primitives::U256;
use axion_p2p::autobahn::{Payload, Timestamp};
use axion_p2p::verify::{MAX_TXS, MAX_TXS_BYTES};

/// The most transactions one sender may have not yet executed, a tenth of
/// the default pool, so that no sender fills a lane alone.
pub const MAX_SENDER_TXS: u64 = 1_000;
/// How far past a sender's next nonce the pool holds a transaction until the
/// nonces below it arrive.
pub const MAX_HELD_AHEAD: u64 = 64;
/// The roads a held transaction waits for the nonces below it.
pub const HELD_ROADS: u64 = 1_000;
/// The most times a sender's finalised transactions are requeued at the same
/// executed nonce without hitting the road gas limit before being evicted, so
/// permanently unexecutable runs cannot livelock the pool while honest gas
/// congestion keeps retrying.
pub const MAX_REQUEUES: u8 = 3;

#[derive(Clone, Default)]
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
    #[cfg(feature = "pq")]
    pub fees: Fees,
}

/// The fee caps of a transaction: `max_priority_fee_per_gas` and
/// `max_fee_per_gas`, both the gas price of a legacy transaction.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct Fees {
    pub tip: U256,
    pub cap: U256,
}

#[cfg(feature = "pq")]
impl Fees {
    /// Ten percent more, rounded up, and at least one more per cap.
    fn bumped(self) -> Option<Self> {
        let ten = U256::from(10);
        let bump = |fee: U256| fee.checked_add(fee.div_ceil(ten).max(U256::ONE));
        Some(Self {
            tip: bump(self.tip)?,
            cap: bump(self.cap)?,
        })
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
}

/// The most a block may hold, below the limits every member enforces.
#[derive(Clone, Copy)]
pub struct Limits {
    pub txs: usize,
    pub gas_wanted: u64,
    pub gas_estimated: u64,
}

impl Limits {
    // Even the first bundle must fit the contested-block allowance so
    // ordinary traffic arriving later cannot wedge the bundle queue.
    #[cfg(feature = "sedna")]
    fn sedna_gas(&self) -> u64 {
        self.gas_wanted.min(self.gas_estimated) / 4
    }

    fn fits(&self, txs: usize, bytes: usize, wanted: u64, estimated: u64) -> bool {
        txs <= self.txs.min(MAX_TXS)
            && bytes <= MAX_TXS_BYTES
            && wanted <= self.gas_wanted
            && estimated <= self.gas_estimated
    }
}

/// A prefix of each queue that fits in one lane block. Count a bundle as
/// one transaction, charging its gas against both limits.
#[derive(Clone, Copy, Default)]
struct BlockPlan {
    txs: usize,
    bundles: usize,
    bytes: usize,
    wanted: u64,
    estimated: u64,
}

impl BlockPlan {
    fn add(&mut self, limits: Limits, bytes: usize, wanted: u64, estimated: u64) -> bool {
        let (Some(bytes), Some(wanted), Some(estimated)) = (
            self.bytes.checked_add(bytes),
            self.wanted.checked_add(wanted),
            self.estimated.checked_add(estimated),
        ) else {
            return false;
        };
        if !limits.fits(self.txs + 1, bytes, wanted, estimated) {
            return false;
        }
        self.txs += 1;
        self.bytes = bytes;
        self.wanted = wanted;
        self.estimated = estimated;
        true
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
    /// No representable fee can outbid a queued fee by ten percent.
    FeeLimit,
    /// The transaction to replace is in a lane block already.
    Sealed,
    /// A replacement must start where a transaction signed alone, or a
    /// whole batch, starts.
    MidBatch,
    /// The same bytes are still pending in this lane.
    Known,
    /// This node has no lane in the current committee.
    #[cfg(feature = "sedna")]
    NotMember,
    /// No road left to execute can include the bundle.
    #[cfg(feature = "sedna")]
    Expired,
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
    /// The sender's pending transactions, by ascending nonce, so that
    /// sending one again or replacing them does not read the whole queue.
    #[cfg(feature = "pq")]
    queued: VecDeque<Queued>,
}

#[cfg(feature = "pq")]
impl Pending {
    fn mark_sealed(&mut self, nonce: u64, sealed: bool) {
        let offset = self.next - self.queued.len() as u64;
        if let Some(tx) = nonce
            .checked_sub(offset)
            .and_then(|i| self.queued.get_mut(i as usize))
        {
            tx.sealed = sealed;
        }
    }
}

/// What a replacement needs of a queued transaction.
#[cfg(feature = "pq")]
struct Queued {
    nonce: u64,
    sealed: bool,
    /// Whether it starts a batch or is in none.
    starts: bool,
    fees: Fees,
    cost: U256,
    /// Its bytes, hashed with the pool's key.
    print: u64,
}

/// Minimum bid for a vacated range. The map key holds its last nonce.
#[cfg(feature = "pq")]
struct Floor {
    first: u64,
    fees: Fees,
    /// The road whose execution forgets it.
    until: u64,
}

#[cfg(feature = "pq")]
type Floors = BTreeMap<([u8; 20], u64), Floor>;

#[cfg(feature = "pq")]
fn prune(floors: &mut Floors, sender: [u8; 20], executed: u64) {
    while let Some((&key, _)) = floors.range((sender, 0)..(sender, executed)).next() {
        floors.remove(&key);
    }
}

#[cfg(feature = "pq")]
fn bid(floors: &Floors, tx: &Tx) -> Option<Fees> {
    let (_, floor) = floors
        .range((tx.sender, tx.nonce)..=(tx.sender, u64::MAX))
        .next()?;
    (tx.nonce >= floor.first).then_some(floor.fees)
}

#[cfg(feature = "pq")]
impl Queued {
    fn of(tx: &Tx, prints: &RandomState) -> Self {
        Self {
            nonce: tx.nonce,
            sealed: false,
            starts: tx.batch.before == 0,
            fees: tx.fees,
            cost: U256::from_be_bytes(tx.cost),
            print: prints.hash_one(&tx.raw),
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

/// Immutable wire shared by the queue and the retry index. Compute the
/// fingerprint once before locking the lane. Equality still compares the
/// bytes, since different repairs can have the same transaction ID and
/// a fingerprint collision must never let a wire skip verification.
#[cfg(feature = "sedna")]
#[derive(Clone, PartialEq, Eq)]
pub struct SednaWire {
    print: u64,
    bytes: Arc<Vec<u8>>,
}

#[cfg(feature = "sedna")]
impl From<Vec<u8>> for SednaWire {
    fn from(bytes: Vec<u8>) -> Self {
        static PRINTS: LazyLock<RandomState> = LazyLock::new(RandomState::new);
        Self {
            print: PRINTS.hash_one(&bytes),
            bytes: Arc::new(bytes),
        }
    }
}

#[cfg(feature = "sedna")]
impl Hash for SednaWire {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.print.hash(state);
    }
}

#[cfg(feature = "sedna")]
struct Bundle {
    wire: SednaWire,
    expiry: u64,
    gas: u64,
}

/// Count exact retries only once, including while a finalised bundle
/// waits for execution. The ordinary transaction pays gas after decoding.
/// Snapshot of Sedna bundle mempool usage and limits.
#[cfg(feature = "sedna")]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SednaMempoolStats {
    pub queued_bundles: usize,
    pub pending_bundles: usize,
    pub pending_bundles_limit: usize,
    pub pending_bytes: usize,
    pub pending_bytes_limit: usize,
    pub finalised_bundles: usize,
}

#[cfg(feature = "sedna")]
struct SednaPending {
    capacity: usize,
    bytes: usize,
    raws: HashSet<SednaWire>,
    finalised: VecDeque<(u64, Bundle)>,
}

#[cfg(feature = "sedna")]
impl SednaPending {
    // Include sealed and finalised bundles while execution trails admission.
    // Small single-row bundles can fill several cuts under the byte limit.
    const MAX_BUNDLES: usize = 8_192;
    const MAX_BYTES: usize = 8 << 20;

    fn reserve(&mut self, wire: &SednaWire) {
        self.raws.insert(wire.clone());
        self.bytes += wire.bytes.capacity();
    }

    fn remove(&mut self, bundle: &Bundle) {
        self.raws.remove(&bundle.wire);
        self.bytes -= bundle.wire.bytes.capacity();
    }

    fn live(&mut self, bundle: &Bundle, next: u64) -> bool {
        if bundle.expiry < next {
            self.remove(bundle);
            return false;
        }
        true
    }
}

/// Keep both queues' entries together until this lane block is finalised
/// or returned to the pool. Only ordinary transactions have pending nonces.
struct Sealed {
    txs: Vec<(Tx, u64)>,
    #[cfg(feature = "sedna")]
    bundles: Vec<Bundle>,
    #[cfg(feature = "sedna")]
    sedna_first: bool,
}

pub struct Mempool {
    limits: Limits,
    capacity: usize,
    queue: VecDeque<Tx>,
    pending: HashMap<[u8; 20], Pending>,
    /// Each transaction, with its sender's pending record, in each sealed
    /// lane block not yet finalised, oldest first.
    sealed: VecDeque<Sealed>,
    /// One road per local lane block between finality and execution.
    awaiting_execution: VecDeque<u64>,
    /// Finalised transactions not yet executed, oldest first.
    finalised: VecDeque<Finalised>,
    /// Transactions past a gap in their sender's nonces, by sender and nonce.
    held: HashMap<[u8; 20], BTreeMap<u64, Held>>,
    /// The transactions in `held`, at most a tenth of the capacity.
    held_len: usize,
    /// At most `capacity` disjoint ranges, each for [`HELD_ROADS`] roads.
    #[cfg(feature = "pq")]
    floors: Floors,
    /// The `executed_below` when `held` last dropped what had waited long
    /// enough.
    expired_below: u64,
    ids: u64,
    /// The pending records created since the pool opened.
    runs: u64,
    /// Consecutive requeues per sender at the same executed nonce: `(nonce, count)`.
    requeues: HashMap<[u8; 20], (u64, u8)>,
    /// The roads below this one have executed.
    executed_below: u64,
    /// The queued transactions replacements have taken out.
    #[cfg(feature = "pq")]
    replaced: u64,
    /// Whether a transaction may replace queued ones.
    #[cfg(feature = "pq")]
    replaces: bool,
    /// A per-pool fingerprint for recognizing resubmissions.
    #[cfg(feature = "pq")]
    prints: RandomState,
    /// Verified Sedna coded bundles queued for this validator's lane (FIFO).
    #[cfg(feature = "sedna")]
    sedna_queue: VecDeque<Bundle>,
    #[cfg(feature = "sedna")]
    sedna_pending: SednaPending,
    /// First road still eligible, including the latest admission view.
    #[cfg(feature = "sedna")]
    sedna_next: u64,
    /// Which queue has first claim when both have work.
    #[cfg(feature = "sedna")]
    sedna_first: bool,
}

impl Mempool {
    /// Reserve `capacity` ordinary slots. Sedna gets a separate allowance
    /// bounded by the configured size and the lane's hard limits.
    pub fn new(limits: Limits, capacity: usize) -> Self {
        Self {
            limits,
            capacity,
            queue: VecDeque::new(),
            pending: HashMap::new(),
            sealed: VecDeque::new(),
            awaiting_execution: VecDeque::new(),
            finalised: VecDeque::new(),
            held: HashMap::new(),
            held_len: 0,
            #[cfg(feature = "pq")]
            floors: Floors::new(),
            expired_below: 0,
            ids: 0,
            runs: 0,
            requeues: HashMap::new(),
            executed_below: 0,
            #[cfg(feature = "pq")]
            replaced: 0,
            #[cfg(feature = "pq")]
            replaces: false,
            #[cfg(feature = "pq")]
            prints: RandomState::new(),
            #[cfg(feature = "sedna")]
            sedna_queue: VecDeque::new(),
            #[cfg(feature = "sedna")]
            sedna_pending: SednaPending {
                capacity: capacity.min(SednaPending::MAX_BUNDLES),
                bytes: 0,
                raws: HashSet::new(),
                finalised: VecDeque::new(),
            },
            #[cfg(feature = "sedna")]
            sedna_next: 0,
            #[cfg(feature = "sedna")]
            sedna_first: false,
        }
    }

    #[cfg(feature = "sedna")]
    pub(crate) fn has_sedna(&self) -> bool {
        !self.sedna_queue.is_empty()
    }

    /// Preflight never reserves space. Only an exact pending retry can
    /// skip verification, even when the queue is full.
    #[cfg(feature = "sedna")]
    pub(crate) fn check_sedna(
        &mut self,
        wire: &SednaWire,
        next: u64,
        expiry: u64,
        gas: u64,
    ) -> Result<bool, Refused> {
        if next < self.sedna_next {
            return Err(Refused::Stale);
        }
        self.expire_sedna(next);
        if expiry < next {
            return Err(Refused::Expired);
        }
        if gas == 0
            || gas > self.limits.sedna_gas()
            || wire.bytes.len() > MAX_TXS_BYTES / 4
            || self.limits.txs == 0
        {
            return Err(Refused::TooLarge);
        }
        let pending = &self.sedna_pending;
        if pending.raws.contains(wire) {
            return Ok(true);
        }
        // Charge the retained buffer, including any spare allocation.
        if pending.raws.len() >= pending.capacity
            || wire.bytes.capacity() > SednaPending::MAX_BYTES - pending.bytes
        {
            return Err(Refused::Full);
        }
        Ok(false)
    }

    /// Queues a verified Sedna bundle once while it is pending on this lane.
    #[cfg(feature = "sedna")]
    pub fn insert_sedna(
        &mut self,
        wire: impl Into<SednaWire>,
        next: u64,
        expiry: u64,
        gas: u64,
    ) -> Result<(), Refused> {
        self.enqueue_sedna(wire.into(), next, expiry, gas)
            .map(|_| ())
    }

    /// Return true only when this insertion starts a new queue. The check
    /// can expire the last queued shard, so inspect the queue afterwards.
    #[cfg(feature = "sedna")]
    pub(crate) fn enqueue_sedna(
        &mut self,
        wire: SednaWire,
        next: u64,
        expiry: u64,
        gas: u64,
    ) -> Result<bool, Refused> {
        if self.check_sedna(&wire, next, expiry, gas)? {
            return Ok(false);
        }
        let first = self.sedna_queue.is_empty();
        self.sedna_pending.reserve(&wire);
        self.sedna_queue.push_back(Bundle { wire, expiry, gas });
        self.ids += 1;
        Ok(first)
    }

    #[cfg(feature = "sedna")]
    fn expire_sedna(&mut self, next: u64) {
        if next > self.sedna_next {
            self.sedna_next = next;
            let pending = &mut self.sedna_pending;
            while pending
                .finalised
                .front()
                .is_some_and(|(road, _)| *road < next)
            {
                let (_, bundle) = pending.finalised.pop_front().unwrap();
                pending.remove(&bundle);
            }
            if pending.raws.is_empty() {
                return;
            }
            // Expiries need not follow arrival order.
            self.sedna_queue.retain(|bundle| pending.live(bundle, next));
            for block in &mut self.sealed {
                block.bundles.retain(|bundle| pending.live(bundle, next));
            }
        }
    }

    /// The queued transactions replacements have taken out since the pool
    /// opened.
    #[cfg(feature = "pq")]
    pub fn replaced(&self) -> u64 {
        self.replaced
    }

    /// Only an active SIP-5 registry permits replacement.
    pub(crate) fn set_replaces(&mut self, replaces: bool) {
        #[cfg(feature = "pq")]
        {
            self.replaces = replaces;
        }
        #[cfg(not(feature = "pq"))]
        let _ = replaces;
    }

    /// Whether a state that executed only the roads below `next` is older
    /// than the one the pool last saw.
    pub fn stale(&self, next: u64) -> bool {
        next < self.executed_below
    }

    /// The road after the last executed one the pool saw, or 0.
    pub fn executed_below(&self) -> u64 {
        self.executed_below
    }

    pub fn len(&self) -> usize {
        let len = self.queue.len();
        #[cfg(feature = "sedna")]
        let len = len + self.sedna_queue.len();
        len
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The senders with pending transactions, the sealed lane blocks not yet
    /// finalised, and the finalised transactions not yet executed.
    pub fn depths(&self) -> (usize, usize, usize) {
        (self.pending.len(), self.sealed.len(), self.finalised.len())
    }

    /// Sedna bundle queue, pending usage/limits, and finalised depth.
    #[cfg(feature = "sedna")]
    pub fn sedna_stats(&self) -> SednaMempoolStats {
        SednaMempoolStats {
            queued_bundles: self.sedna_queue.len(),
            pending_bundles: self.sedna_pending.raws.len(),
            pending_bundles_limit: self.sedna_pending.capacity,
            pending_bytes: self.sedna_pending.bytes,
            pending_bytes_limit: SednaPending::MAX_BYTES,
            finalised_bundles: self.sedna_pending.finalised.len(),
        }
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
                self.requeues.remove(sender);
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
        if first.nonce.checked_add(count).is_none()
            || txs
                .iter()
                .enumerate()
                .any(|(i, tx)| tx.sender != sender || tx.nonce != first.nonce + i as u64)
        {
            return Err(Refused::Nonce { want });
        }
        #[cfg(feature = "pq")]
        if self.replaces && first.nonce < want {
            self.replace(txs, executed, balance)?;
            self.release(sender, executed, balance);
            return Ok(());
        }
        if first.nonce != want {
            return Err(Refused::Nonce { want });
        }
        if want - executed + count > MAX_SENDER_TXS {
            return Err(Refused::Sender);
        }
        let owed = self.pending.get(&sender).map_or(U256::ZERO, |p| p.owed);
        self.check_batch(&txs, owed, balance)?;
        if self.queue.len() + txs.len() > self.capacity {
            return Err(Refused::Full);
        }
        #[cfg(feature = "pq")]
        for tx in &txs {
            if let Some(want) = bid(&self.floors, tx).filter(|want| !tx.fees.covers(*want)) {
                return Err(Refused::Underpriced { want });
            }
        }
        for tx in txs {
            self.queue_tx(tx, executed, balance)?;
        }
        self.release(sender, executed, balance);
        Ok(())
    }

    fn check_batch(&self, txs: &[Tx], mut owed: U256, balance: U256) -> Result<(), Refused> {
        let (mut bytes, mut wanted, mut estimated) = (0usize, 0u64, 0u64);
        for tx in txs {
            bytes += tx.raw.len();
            wanted = wanted.checked_add(tx.gas_wanted).ok_or(Refused::TooLarge)?;
            estimated = estimated
                .checked_add(tx.gas_estimated)
                .ok_or(Refused::TooLarge)?;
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
        Ok(())
    }

    /// Queues `tx` as [`Mempool::insert`] does, holding it past a gap, but
    /// queues none of the held transactions it lets follow.
    #[inline(always)]
    fn queue_tx(&mut self, tx: Tx, executed: u64, balance: U256) -> Result<(), Refused> {
        #[cfg(feature = "pq")]
        if !self.floors.is_empty() {
            prune(&mut self.floors, tx.sender, executed);
            if let Some(want) = bid(&self.floors, &tx).filter(|want| !tx.fees.covers(*want)) {
                return Err(Refused::Underpriced { want });
            }
        }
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
        if tx.nonce != want || want - executed >= MAX_SENDER_TXS || want == u64::MAX {
            return if tx.nonce == want {
                Err(Refused::Sender)
            } else if tx.nonce > want {
                self.hold(tx, executed, want, balance)
            } else {
                #[cfg(feature = "pq")]
                if self.replaces {
                    return self.replace(vec![tx], executed, balance);
                }
                Err(Refused::Nonce { want })
            };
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
                #[cfg(feature = "pq")]
                queued: VecDeque::new(),
            }
        });
        self.ids += 1;
        p.next += 1;
        p.owed = want;
        #[cfg(feature = "pq")]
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
    /// before it would be left unauthorized. Replacement cancels the entire
    /// suffix, even independent transactions after the replaced batch.
    /// The sender resubmits those it still wants. Each of `txs` outbids
    /// the highest fee caps among all that go by [`Fees::bumped`], and so
    /// does whatever later takes a nonce they leave empty: a replacement
    /// costs its sender as much per nonce whether or not it fills it.
    ///
    /// Finding the sender's transactions reads the whole queue.
    #[cold]
    #[inline(never)]
    #[cfg(feature = "pq")]
    fn replace(&mut self, txs: Vec<Tx>, executed: u64, balance: U256) -> Result<(), Refused> {
        let (sender, first) = (txs[0].sender, txs[0].nonce);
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
            if queued.nonce == first {
                starts = Some((queued.starts, queued.sealed));
            }
            let again = txs.get((queued.nonce - first) as usize);
            let again = again.map(|again| self.prints.hash_one(&again.raw));
            same += usize::from(again == Some(queued.print));
            goes += 1;
            cost = cost.saturating_add(queued.cost);
            least = least.max(queued.fees);
        }
        match starts {
            Some(_) if same == txs.len() => return Err(Refused::Known),
            None | Some((_, true)) => return Err(Refused::Sealed),
            Some((false, false)) => return Err(Refused::MidBatch),
            Some((true, false)) => {}
        }
        let least = txs
            .iter()
            .filter_map(|tx| bid(&self.floors, tx))
            .fold(least.bumped().ok_or(Refused::FeeLimit)?, Fees::max);
        if !txs.iter().all(|tx| tx.fees.covers(least)) {
            return Err(Refused::Underpriced { want: least });
        }
        if first - executed + txs.len() as u64 > MAX_SENDER_TXS {
            return Err(Refused::Sender);
        }
        let remaining = owed.saturating_sub(cost);
        self.check_batch(&txs, remaining, balance)?;
        let end = first.checked_add(txs.len() as u64).ok_or(Refused::Sender)?;
        if self.queue.len() - goes + txs.len() > self.capacity {
            return Err(Refused::Full);
        }
        // Leave the price and expiry of any older gap beyond `next` alone.
        if end < next {
            let gap = (sender, end)..(sender, next);
            if self.floors.len() >= self.capacity && self.floors.range(gap.clone()).next().is_none()
            {
                return Err(Refused::Full);
            }
            while let Some((&key, _)) = self.floors.range(gap.clone()).next() {
                self.floors.remove(&key);
            }
            if let Some((_, older)) = self
                .floors
                .range_mut((sender, next)..=(sender, u64::MAX))
                .next()
            {
                older.first = older.first.max(next);
            }
            let floor = Floor {
                first: end,
                fees: least,
                until: self.executed_below.saturating_add(HELD_ROADS),
            };
            self.floors.insert((sender, next - 1), floor);
        }
        self.queue
            .retain(|tx| tx.sender != sender || tx.nonce < first);
        let p = self.pending.get_mut(&sender).expect("looked up above");
        p.owed = remaining;
        p.next = first;
        p.queued.truncate(p.queued.len() - goes);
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
        let Some(block) = self.sealed.pop_front() else {
            return;
        };
        if road >= self.executed_below {
            self.awaiting_execution.push_back(road);
        }
        #[cfg(feature = "sedna")]
        for bundle in block.bundles {
            if road < self.sedna_next || road > bundle.expiry {
                self.sedna_pending.remove(&bundle);
            } else {
                self.sedna_pending.finalised.push_back((road, bundle));
            }
        }
        for (tx, id) in block.txs {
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
            |_, _| false,
        );
    }

    /// A predecessor can execute through Sedna or another lane without ever
    /// entering this lane's ordinary queue. Only receipt senders with held
    /// transactions need a fresh account read, including senders of reverts.
    pub(crate) fn try_executed_with_senders<E>(
        &mut self,
        road: u64,
        senders: impl IntoIterator<Item = [u8; 20]>,
        account: impl Fn(&[u8; 20]) -> Result<(u64, U256), E>,
        nonce: impl Fn(&[u8; 20]) -> Result<u64, E>,
        pays: impl Fn(&[u8; 20], &[u8; 32]) -> Result<bool, E>,
        gas_limited: impl Fn(&[u8; 20], u64) -> bool,
    ) -> Result<(), E> {
        // Read once per affected sender before advancing the cursor. A read
        // error leaves both held entries and the road eligible for retry.
        let mut affected = BTreeMap::new();
        if !self.held.is_empty() && road >= self.executed_below {
            for sender in senders {
                if !self.held.contains_key(&sender) {
                    continue;
                }
                if let std::collections::btree_map::Entry::Vacant(slot) = affected.entry(sender) {
                    slot.insert(account(&sender)?);
                }
            }
        }
        self.try_executed(road, nonce, pays, gas_limited)?;
        for (sender, (executed, balance)) in affected {
            // Forget a superseded run and its cost before testing the
            // successor against the new balance and replacement floors.
            self.next_nonce(&sender, executed);
            self.release(sender, executed, balance);
        }
        Ok(())
    }

    /// Reconciles a road with fallible reads of executed state, where `pays`
    /// tells whether a sender's balance covers a cost and `gas_limited` tells
    /// whether `(sender, nonce)` was refused for hitting the road gas limit. A
    /// failed nonce read leaves that sender queued for reconciliation on retry;
    /// a failed balance read keeps every restarted sender's transactions queued.
    pub fn try_executed<E>(
        &mut self,
        road: u64,
        nonce: impl Fn(&[u8; 20]) -> Result<u64, E>,
        pays: impl Fn(&[u8; 20], &[u8; 32]) -> Result<bool, E>,
        gas_limited: impl Fn(&[u8; 20], u64) -> bool,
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
            #[cfg(feature = "pq")]
            prune(&mut self.floors, sender, executed);
            let f = self.finalised.pop_front().unwrap();
            if executed < after {
                let id = self.pending.remove(&sender).unwrap().id;
                let txs = vec![f.tx];
                restarted.insert(sender, Restart { id, executed, txs });
            } else if executed >= p.next {
                self.pending.remove(&sender);
                self.requeues.remove(&sender);
            } else {
                self.requeues.remove(&sender);
                #[cfg(feature = "pq")]
                if p.queued.front().is_some_and(|q| q.nonce == f.tx.nonce) {
                    p.queued.pop_front();
                }
                p.owed = p.owed.saturating_sub(U256::from_be_bytes(f.tx.cost));
            }
        }
        if !restarted.is_empty() {
            if let Err(error) = self.requeue(restarted, pays, gas_limited) {
                result = result.and(Err(error));
            }
        }
        result?;
        self.executed_below = self.executed_below.max(road + 1);
        #[cfg(feature = "sedna")]
        self.expire_sedna(self.executed_below);
        while self.awaiting_execution.front().is_some_and(|&r| r <= road) {
            self.awaiting_execution.pop_front();
        }
        #[cfg(feature = "pq")]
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
        gas_limited: impl Fn(&[u8; 20], u64) -> bool,
    ) -> Result<(), E> {
        let blocks = self.sealed.iter_mut().flat_map(|block| &mut block.txs);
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
            if !gas_limited(&sender, restart.executed) {
                let count = match self.requeues.get_mut(&sender) {
                    Some((nonce, count)) if *nonce == restart.executed => {
                        *count = count.saturating_add(1);
                        *count
                    }
                    _ => {
                        self.requeues.insert(sender, (restart.executed, 1));
                        1
                    }
                };
                if count > MAX_REQUEUES {
                    self.requeues.remove(&sender);
                    continue;
                }
            }
            let Restart {
                executed, mut txs, ..
            } = restart;
            txs.sort_unstable_by_key(|tx| tx.nonce);
            let (mut next, mut owed) = (executed, U256::ZERO);
            #[cfg(feature = "pq")]
            let mut queued = VecDeque::new();
            // The cost of the batch being requeued, which is dropped whole
            // if not all of it follows.
            let mut part = U256::ZERO;
            for tx in txs.into_iter().skip_while(|tx| tx.nonce < executed) {
                if tx.nonce != next || (tx.nonce == executed && tx.batch.before > 0) {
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
                #[cfg(feature = "pq")]
                queued.push_back(Queued::of(&tx, &self.prints));
                front.push(tx);
            }
            while front
                .last()
                .is_some_and(|tx| tx.sender == sender && tx.batch.after > 0)
            {
                front.pop();
                #[cfg(feature = "pq")]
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
                    #[cfg(feature = "pq")]
                    queued,
                };
                self.pending.insert(sender, p);
            } else {
                self.requeues.remove(&sender);
            }
        }
        for tx in front.into_iter().rev() {
            self.queue.push_front(tx);
        }
        result
    }

    /// Whether the queued transactions already fill a block.
    pub fn is_full(&self) -> bool {
        let count = self.plan().txs;
        count < self.len() || count == self.limits.txs.min(MAX_TXS)
    }

    /// Alternate priority for indivisible batches. While both queues compete,
    /// Sedna has a quarter of both gas limits, bytes and slots (at least one
    /// slot). Keep this first pass for the early seal decision.
    fn plan(&self) -> BlockPlan {
        let mut plan = BlockPlan::default();
        #[cfg(feature = "sedna")]
        if self.sedna_first {
            self.plan_bundles(&mut plan, !self.queue.is_empty());
        }

        // Commit a batch's bytes and gas only if every transaction fits.
        let mut candidate = plan;
        for tx in &self.queue {
            if !candidate.add(self.limits, tx.raw.len(), tx.gas_wanted, tx.gas_estimated) {
                break;
            }
            if tx.batch.after == 0 {
                plan = candidate;
            }
        }

        #[cfg(feature = "sedna")]
        if !self.sedna_first {
            self.plan_bundles(&mut plan, !self.queue.is_empty());
        }
        plan
    }

    #[cfg(feature = "sedna")]
    fn plan_bundles(&self, plan: &mut BlockPlan, contested: bool) {
        debug_assert!(!contested || plan.bundles == 0);
        let mut quota = BlockPlan::default();
        let gas = self.limits.sedna_gas();
        let slots = (self.limits.txs.min(MAX_TXS) / 4).max(1);
        for bundle in self.sedna_queue.iter().skip(plan.bundles) {
            if contested {
                if quota.txs == slots
                    || bundle.wire.bytes.len() > MAX_TXS_BYTES / 4 - quota.bytes
                    || bundle.gas > gas - quota.wanted
                {
                    break;
                }
                quota.txs += 1;
                quota.bytes += bundle.wire.bytes.len();
                quota.wanted += bundle.gas;
            }
            if !plan.add(self.limits, bundle.wire.bytes.len(), bundle.gas, bundle.gas) {
                break;
            }
            plan.bundles += 1;
        }
    }

    /// Puts the transactions of every sealed lane block back at the head of
    /// the queue, in order, for a lane that will not finalise them.
    pub fn unseal(&mut self) {
        for block in self.sealed.drain(..).rev() {
            #[cfg(feature = "sedna")]
            {
                self.sedna_first = block.sedna_first;
                for bundle in block.bundles.into_iter().rev() {
                    if bundle.expiry >= self.sedna_next {
                        self.sedna_queue.push_front(bundle);
                    } else {
                        self.sedna_pending.remove(&bundle);
                    }
                }
            }
            for (tx, id) in block.txs.into_iter().rev() {
                if let Some(_pending) = self.pending.get_mut(&tx.sender).filter(|p| p.id == id) {
                    #[cfg(feature = "pq")]
                    _pending.mark_sealed(tx.nonce, false);
                    self.queue.push_front(tx);
                }
            }
        }
    }

    /// Takes the next block's worth of transactions, in order within each queue.
    pub fn seal(&mut self, now: SystemTime) -> Payload {
        self.seal_plan(now, self.plan())
    }

    fn has_seal_capacity(&self, buffer: u64) -> bool {
        ((self.sealed.len() + self.awaiting_execution.len()) as u64) < buffer
    }

    /// Idle blocks occupy the same buffer slots as blocks with transactions.
    pub(crate) fn seal_idle(&mut self, buffer: u64) -> Option<Payload> {
        (self.is_empty() && self.has_seal_capacity(buffer)).then(|| self.seal(SystemTime::now()))
    }

    /// Seal early only when the next transaction would exceed a limit.
    pub(crate) fn seal_ready(&mut self, elapsed: bool, buffer: u64) -> Option<Payload> {
        if !self.has_seal_capacity(buffer) {
            return None;
        }
        let plan = self.plan();
        (plan.txs > 0 && (elapsed || plan.txs < self.len()))
            .then(|| self.seal_plan(SystemTime::now(), plan))
    }

    fn seal_plan(&mut self, now: SystemTime, plan: BlockPlan) -> Payload {
        // Once every queued ordinary transaction fits, the remaining space
        // cannot displace a batch. Extend the same FIFO prefix only at seal
        // time so reaching the contested limit still triggers an early seal.
        #[cfg(feature = "sedna")]
        let plan = {
            let mut plan = plan;
            if !self.queue.is_empty() && plan.txs - plan.bundles == self.queue.len() {
                self.plan_bundles(&mut plan, false);
            }
            plan
        };
        #[cfg(feature = "sedna")]
        let sedna_first = self.sedna_first;
        #[cfg(feature = "sedna")]
        if !self.queue.is_empty() && !self.sedna_queue.is_empty() {
            self.sedna_first = !self.sedna_first;
        }
        let mut raw_txs = Vec::with_capacity(plan.txs);
        let mut txs = Vec::with_capacity(plan.txs - plan.bundles);
        for tx in self.queue.drain(..plan.txs - plan.bundles) {
            let id = self.pending.get_mut(&tx.sender).map_or(0, |p| {
                #[cfg(feature = "pq")]
                p.mark_sealed(tx.nonce, true);
                p.id
            });
            raw_txs.push(tx.raw.clone());
            txs.push((tx, id));
        }
        #[cfg(feature = "sedna")]
        let bundles = self
            .sedna_queue
            .drain(..plan.bundles)
            .inspect(|bundle| {
                raw_txs.push(bundle.wire.bytes.as_ref().clone());
            })
            .collect();
        self.sealed.push_back(Sealed {
            txs,
            #[cfg(feature = "sedna")]
            bundles,
            #[cfg(feature = "sedna")]
            sedna_first,
        });
        let since = now
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default();

        Payload {
            created_at: Some(Timestamp {
                seconds: Some(since.as_secs() as i64),
                nanos: Some(since.subsec_nanos() as i32),
            }),
            total_gas_wanted: Some(plan.wanted),
            total_gas_estimated: Some(plan.estimated),
            txs: raw_txs,
            reward_evidence: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;
    use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

    use super::*;

    /// Every pool a test leaves indexes each sender's queued transactions.
    #[cfg(feature = "pq")]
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
                let indexed: Vec<_> = p
                    .queued
                    .iter()
                    .filter(|q| !q.sealed)
                    .map(|q| (q.nonce, q.print))
                    .collect();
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
            ..Default::default()
        }
    }

    fn from(sender: u8, nonce: u64) -> Tx {
        Tx {
            sender: [sender; 20],
            nonce,
            ..tx(1, 21_000)
        }
    }

    #[cfg(feature = "sedna")]
    mod sedna {
        use super::*;

        fn limits(txs: usize) -> Limits {
            Limits {
                txs,
                gas_wanted: u64::MAX,
                gas_estimated: u64::MAX,
            }
        }

        fn apply_senders(
            pool: &mut Mempool,
            road: u64,
            senders: &[[u8; 20]],
            account: impl Fn(&[u8; 20]) -> Result<(u64, U256), &'static str>,
        ) -> Result<(), &'static str> {
            pool.try_executed_with_senders(
                road,
                senders.iter().copied(),
                account,
                |_| unreachable!("no ordinary transaction finalised"),
                |_, _| unreachable!(),
                |_, _| false,
            )
        }

        #[test]
        fn sedna_execution_releases_held_ordinary_successors_without_another_submission() {
            let mut pool = Mempool::new(limits(10), 100);
            pool.executed(0, |_| 0);
            pool.insert_sedna(vec![0x7e], 1, 5, 21_000).unwrap();
            for (sender, nonce) in [(1, 2), (1, 1), (1, 4), (2, 1)] {
                pool.insert(from(sender, nonce), 0, U256::MAX).unwrap();
            }
            assert_eq!(pool.seal(SystemTime::UNIX_EPOCH).txs, [vec![0x7e]]);
            pool.finalise(1);
            let reads = std::cell::Cell::new(0);
            apply_senders(&mut pool, 1, &[[1; 20], [3; 20], [1; 20]], |sender| {
                assert_eq!(*sender, [1; 20]);
                reads.set(reads.get() + 1);
                Ok((1, U256::MAX))
            })
            .unwrap();
            assert_eq!(reads.get(), 1);
            assert_eq!(pool.next_nonce(&[1; 20], 1), 3);
            assert_eq!(pool.held_len, 2);
            assert_eq!(
                pool.queue.iter().map(|t| t.nonce).collect::<Vec<_>>(),
                [1, 2]
            );
            // Replaying the same handoff cannot promote the held nonce 4.
            apply_senders(&mut pool, 1, &[[1; 20]], |_| unreachable!()).unwrap();
        }

        #[test]
        fn held_successors_retry_failed_reads_and_pay_from_the_applied_balance() {
            let mut pool = Mempool::new(limits(10), 100);
            pool.executed(0, |_| 0);
            for nonce in 1..=3 {
                let tx = Tx {
                    cost: U256::from(10).to_be_bytes(),
                    ..from(1, nonce)
                };
                pool.insert(tx, 0, U256::MAX).unwrap();
            }
            let senders = [[1; 20]];
            let err = apply_senders(&mut pool, 1, &senders, |_| Err("read failed"));
            assert_eq!(err, Err("read failed"));
            assert_eq!(
                (pool.executed_below(), pool.held_len, pool.len()),
                (1, 3, 0)
            );
            // Sedna already spent nonce 1. Only nonce 2 is still affordable.
            apply_senders(&mut pool, 1, &senders, |_| Ok((2, U256::from(15)))).unwrap();
            assert_eq!((pool.held_len, pool.len()), (0, 1));
            assert_eq!(pool.queue[0].nonce, 2);
            assert_eq!(pool.pending[&[1; 20]].owed, U256::from(10));

            pool.insert(from(2, 1), 0, U256::MAX).unwrap();
            apply_senders(&mut pool, 2 + HELD_ROADS, &[[2; 20]], |_| {
                Ok((1, U256::MAX))
            })
            .unwrap();
            assert_eq!((pool.held_len, pool.len()), (0, 1));
        }

        #[test]
        fn preflight_never_reserves_and_insertion_rechecks_capacity() {
            let mut pool = Mempool::new(limits(1), 1);
            let first = SednaWire::from(vec![1]);
            let second = SednaWire::from(vec![2]);
            assert_eq!(pool.check_sedna(&first, 1, 5, 1), Ok(false));
            pool.insert_sedna(second.clone(), 1, 5, 1).unwrap();
            assert_eq!(pool.check_sedna(&second, 1, 5, 1), Ok(true));
            assert_eq!(pool.check_sedna(&first, 1, 5, 1), Err(Refused::Full));
            assert_eq!(pool.insert_sedna(first, 1, 5, 1), Err(Refused::Full));
        }

        #[test]
        fn colliding_fingerprints_do_not_alias_retries_or_retire_other_wires() {
            let mut pool = Mempool::new(limits(1), 2);
            let first = SednaWire::from(vec![1]);
            let mut second = SednaWire::from(vec![2]);
            second.print = first.print;
            let index = pool.sedna_pending.raws.hasher();
            assert_eq!(index.hash_one(&first), index.hash_one(&second));

            pool.insert_sedna(first.clone(), 1, 5, 1).unwrap();
            assert_eq!(pool.check_sedna(&second, 1, 5, 1), Ok(false));
            pool.insert_sedna(second.clone(), 1, 5, 1).unwrap();
            assert_eq!(
                pool.check_sedna(&SednaWire::from(vec![1]), 1, 5, 1),
                Ok(true)
            );
            assert_eq!(pool.seal(SystemTime::UNIX_EPOCH).txs, [vec![1]]);
            pool.finalise(1);
            pool.executed(1, |_| unreachable!());
            assert_eq!(pool.check_sedna(&first, 2, 5, 1), Ok(false));
            assert_eq!(pool.check_sedna(&second, 2, 5, 1), Ok(true));
            assert_eq!(pool.sedna_pending.bytes, 1);
            assert_eq!(pool.seal(SystemTime::UNIX_EPOCH).txs, [vec![2]]);
        }

        #[test]
        fn finalised_bundles_release_quota_once_after_skipped_heights() {
            let mut pool = Mempool::new(limits(1), 2);
            pool.insert_sedna(vec![1], 1, 9, 1).unwrap();
            pool.insert_sedna(vec![2], 1, 9, 1).unwrap();
            pool.seal(SystemTime::UNIX_EPOCH);
            pool.finalise(2);
            pool.executed(1, |_| unreachable!());
            assert_eq!(pool.insert_sedna(vec![3], 2, 9, 1), Err(Refused::Full));
            pool.executed(3, |_| unreachable!());
            pool.executed(3, |_| unreachable!());
            assert_eq!(pool.sedna_pending.bytes, 1);
            pool.insert_sedna(vec![3], 4, 9, 1).unwrap();
            pool.executed(9, |_| unreachable!());
            assert!(pool.sedna_pending.raws.is_empty());
            assert_eq!(pool.sedna_pending.bytes, 0);
        }

        #[test]
        fn expired_sealed_entries_release_quota() {
            let mut pool = Mempool::new(limits(1), 4);
            pool.insert_sedna(vec![1], 1, 2, 1).unwrap();
            pool.insert_sedna(vec![2], 1, 5, 1).unwrap();
            pool.seal(SystemTime::UNIX_EPOCH);
            pool.executed(2, |_| unreachable!());
            assert_eq!(pool.sedna_pending.bytes, 1);
            pool.unseal();
            assert_eq!(pool.len(), 1);
            pool.seal(SystemTime::UNIX_EPOCH);
            pool.finalise(6);
            assert!(pool.sedna_pending.raws.is_empty());
            assert_eq!(pool.sedna_pending.bytes, 0);
        }

        #[test]
        fn one_transfer_leaves_spare_gas_for_bundles_without_delaying_the_seal() {
            for sedna_first in [false, true] {
                let mut pool = Mempool::new(
                    Limits {
                        txs: 2_000,
                        gas_wanted: 50_000_000,
                        gas_estimated: 60_000_000,
                    },
                    1_024,
                );
                pool.sedna_first = sedna_first;
                pool.insert(tx(3_390, 156_460), 0, U256::ZERO).unwrap();
                for id in 0..800u16 {
                    let mut raw = vec![0; 1_478];
                    raw[..2].copy_from_slice(&id.to_be_bytes());
                    pool.insert_sedna(raw, 1, 5, 62_500).unwrap();
                }
                assert_eq!(pool.plan().bundles, 200);
                let block = pool.seal_ready(false, 1).unwrap();
                assert_eq!(block.txs[0].len(), 3_390);
                assert_eq!(block.txs.len(), 1 + 797);
                assert_eq!(block.total_gas_wanted, Some(156_460 + 797 * 62_500));
                assert_eq!(block.total_gas_estimated, block.total_gas_wanted);
                assert_eq!(pool.len(), 3);
                pool.unseal();
                assert_eq!(pool.sedna_first, sedna_first);
                assert_eq!(pool.seal_ready(false, 1).unwrap().txs, block.txs);
            }
        }

        #[test]
        fn spare_fill_preserves_the_early_seal_when_both_queues_fit() {
            let mut pool = Mempool::new(limits(8), 8);
            pool.insert(from(1, 0), 0, U256::ZERO).unwrap();
            for id in 1..=3 {
                pool.insert_sedna(vec![id], 1, 5, 1).unwrap();
            }
            assert!(pool.is_full());
            let block = pool.seal_ready(false, 1).unwrap();
            assert_eq!(block.txs, [vec![0], vec![1], vec![2], vec![3]]);
            assert!(pool.is_empty());
        }

        #[test]
        fn spare_space_never_bypasses_a_waiting_ordinary_batch() {
            for sedna_first in [false, true] {
                let mut pool = Mempool::new(limits(8), 16);
                pool.sedna_first = sedna_first;
                pool.insert(from(1, 0), 0, U256::ZERO).unwrap();
                pool.insert_batch(batch(2, 0, 8), 0, U256::ZERO).unwrap();
                for id in 1..=8 {
                    pool.insert_sedna(vec![id], 1, 5, 1).unwrap();
                }
                let block = pool.seal_ready(false, 1).unwrap();
                assert_eq!(block.txs, [vec![0], vec![1], vec![2]]);
                assert_eq!(pool.queue.len(), 8);
                assert_eq!(pool.sedna_queue.len(), 6);
            }
        }

        #[test]
        fn spare_fill_obeys_the_lane_byte_limit_and_keeps_fifo_order() {
            let mut pool = Mempool::new(limits(32), 32);
            pool.insert(tx(1, 1), 0, U256::ZERO).unwrap();
            for id in 1..=16 {
                pool.insert_sedna(vec![id; MAX_TXS_BYTES / 16], 1, 5, 1)
                    .unwrap();
            }
            let block = pool.seal_ready(false, 1).unwrap();
            assert_eq!(
                block.txs.iter().map(|t| t[0]).collect::<Vec<_>>(),
                (0u8..16).collect::<Vec<_>>()
            );
            assert_eq!(pool.sedna_queue.front().unwrap().wire.bytes[0], 16);
        }

        #[test]
        fn contested_blocks_bound_total_bundle_gas_even_with_first_claim() {
            for (gas_wanted, gas_estimated) in [(50_000_000, 60_000_000), (60_000_000, 50_000_000)]
            {
                let mut pool = Mempool::new(
                    Limits {
                        txs: 16,
                        gas_wanted,
                        gas_estimated,
                    },
                    32,
                );
                assert_eq!(
                    pool.insert_sedna(vec![255], 1, 2, 12_500_001),
                    Err(Refused::TooLarge)
                );
                for id in 1..=8 {
                    pool.insert_sedna(vec![id], 1, 2, 6_250_000).unwrap();
                }
                for _ in 0..4 {
                    pool.insert(tx(1, 37_500_000), 0, U256::ZERO).unwrap();
                    let block = pool.seal_ready(true, 4).unwrap();
                    assert_eq!(block.txs.len(), 3);
                    assert_eq!(block.txs[0], vec![0]);
                    assert_eq!(block.total_gas_wanted, Some(50_000_000));
                    assert_eq!(block.total_gas_estimated, Some(50_000_000));
                }
                assert!(pool.is_empty());
            }
        }

        #[test]
        fn exact_retries_take_one_slot_until_execution() {
            let mut pool = Mempool::new(limits(1), 1);
            let submit = |pool: &mut Mempool| pool.insert_sedna(vec![1], 1, 5, 10).unwrap();
            submit(&mut pool);
            submit(&mut pool); // Already full.
            assert_eq!((pool.len(), pool.admitted()), (1, 1));
            assert_eq!(pool.seal(SystemTime::UNIX_EPOCH).txs, [vec![1]]);
            submit(&mut pool);
            assert_eq!(pool.insert_sedna(vec![2], 1, 5, 10), Err(Refused::Full));
            assert!(pool.is_empty());
            pool.unseal();
            submit(&mut pool);
            assert_eq!((pool.len(), pool.admitted()), (1, 1));
            pool.seal(SystemTime::UNIX_EPOCH);
            pool.finalise(1);
            submit(&mut pool);
            assert_eq!((pool.len(), pool.admitted()), (0, 1));
            pool.executed(1, |_| unreachable!());
            pool.insert_sedna(vec![1], 2, 5, 10).unwrap();
            assert_eq!((pool.len(), pool.admitted()), (1, 2));
        }

        #[test]
        fn different_repairs_and_other_lanes_are_independent() {
            let mut pool = Mempool::new(limits(2), 2);
            let mut other = Mempool::new(limits(2), 2);
            let mut repair = vec![7; 32];
            repair.push(1);
            pool.insert_sedna(repair.clone(), 1, 5, 10).unwrap();
            other.insert_sedna(repair.clone(), 1, 5, 10).unwrap();
            repair[32] = 2;
            pool.insert_sedna(repair, 1, 5, 10).unwrap();
            assert_eq!((pool.len(), other.len()), (2, 1));
        }

        #[test]
        fn a_full_bundle_queue_leaves_every_ordinary_slot_available() {
            let mut pool = Mempool::new(limits(3), 3);
            for id in 1..=3 {
                pool.insert_sedna(vec![id], 0, 5, 1).unwrap();
            }
            assert_eq!(pool.insert_sedna(vec![4], 0, 5, 1), Err(Refused::Full));
            pool.insert(from(1, 0), 0, U256::ZERO).unwrap();
            pool.insert_batch(batch(1, 1, 2), 0, U256::ZERO).unwrap();
            assert_eq!(pool.insert(from(1, 3), 0, U256::ZERO), Err(Refused::Full));
            assert_eq!((pool.len(), pool.admitted()), (6, 6));
            assert!(pool.is_full());
            assert_eq!(pool.seal_ready(false, 2).unwrap().txs, vec![vec![0]; 3]);
            assert!(pool.seal_ready(false, 2).is_none());
            assert_eq!(
                pool.seal_ready(true, 2).unwrap().txs,
                [vec![1], vec![2], vec![3]]
            );
            assert!(pool.is_empty());
            pool.unseal();
            assert_eq!((pool.len(), pool.admitted()), (6, 6));
        }

        #[test]
        fn ordinary_requeues_and_bundles_do_not_take_each_others_slots() {
            let mut pool = Mempool::new(limits(2), 2);
            pool.insert(from(1, 0), 0, U256::ZERO).unwrap();
            pool.seal(SystemTime::UNIX_EPOCH);
            pool.insert(from(1, 1), 0, U256::ZERO).unwrap();
            pool.insert_sedna(vec![1], 0, 5, 1).unwrap();
            pool.finalise(1);
            pool.executed(1, |_| 0);
            assert_eq!(pool.queue.len(), 2);
            pool.insert_sedna(vec![2], 2, 5, 1).unwrap();
            assert_eq!(pool.len(), 4);
            assert_eq!(pool.seal_ready(false, 1).unwrap().txs, [vec![0], vec![0]]);
        }

        #[test]
        fn singleton_rounds_can_wait_for_execution_across_multiple_cuts() {
            // 1,800 payloads per cut addressed to 21 of 40 lanes.
            const PER_CUT: usize = 945;
            const WIRE: usize = 792;
            let mut pool = Mempool::new(
                Limits {
                    txs: 2_000,
                    gas_wanted: 50_000_000,
                    gas_estimated: 100_000_000,
                },
                10_000,
            );
            for cut in 1..=3u64 {
                for id in 0..PER_CUT {
                    let mut raw = vec![0; WIRE];
                    raw[..8].copy_from_slice(&cut.to_be_bytes());
                    raw[8..16].copy_from_slice(&(id as u64).to_be_bytes());
                    pool.insert_sedna(raw, 1, 32, 17_778).unwrap();
                }
                assert_eq!(pool.seal(SystemTime::UNIX_EPOCH).txs.len(), PER_CUT);
                pool.finalise(cut);
            }
            assert_eq!(pool.sedna_pending.bytes, 3 * PER_CUT * WIRE);
            for cut in 1..=3u64 {
                pool.executed(cut, |_| unreachable!());
                assert_eq!(pool.sedna_pending.raws.len(), (3 - cut as usize) * PER_CUT);
            }
            assert_eq!(pool.sedna_pending.bytes, 0);
        }

        #[test]
        fn bundle_count_and_buffer_limits_cover_sealed_entries() {
            let mut pool = Mempool::new(limits(1), SednaPending::MAX_BUNDLES + 1);
            for id in 0..SednaPending::MAX_BUNDLES {
                pool.insert_sedna(id.to_be_bytes().to_vec(), 0, 5, 1)
                    .unwrap();
            }
            pool.seal(SystemTime::UNIX_EPOCH);
            assert_eq!(pool.insert_sedna(vec![1], 0, 5, 1), Err(Refused::Full));
            pool.unseal();
            assert_eq!(pool.len(), SednaPending::MAX_BUNDLES);

            let mut pool = Mempool::new(limits(1), 2);
            let mut raw = Vec::with_capacity(SednaPending::MAX_BYTES);
            raw.push(1);
            pool.insert_sedna(raw, 0, 5, 1).unwrap();
            pool.seal(SystemTime::UNIX_EPOCH);
            pool.insert_sedna(vec![1], 0, 5, 1).unwrap();
            assert_eq!(pool.insert_sedna(vec![2], 0, 5, 1), Err(Refused::Full));
            pool.finalise(1);
            assert_eq!(pool.sedna_pending.bytes, SednaPending::MAX_BYTES);
            pool.executed(1, |_| unreachable!());
            assert_eq!(pool.sedna_pending.bytes, 0);
            pool.insert_sedna(vec![2], 2, 5, 1).unwrap();
        }

        #[test]
        fn contested_blocks_advance_both_queues_without_splitting_batches() {
            let mut pool = Mempool::new(limits(2), 12);
            for i in 0..3 {
                let mut txs = batch(1, 2 * i, 2);
                for tx in &mut txs {
                    tx.raw = vec![tx.nonce as u8];
                }
                pool.insert_batch(txs, 0, U256::ZERO).unwrap();
                for id in [10 + 2 * i, 11 + 2 * i] {
                    pool.insert_sedna(vec![id as u8], 0, 5, 1).unwrap();
                }
            }
            for ids in [
                vec![0, 1],
                vec![10],
                vec![2, 3],
                vec![11],
                vec![4, 5],
                vec![12, 13],
                vec![14, 15],
            ] {
                let block = pool.seal_ready(pool.len() == 2, 7).unwrap();
                assert_eq!(
                    block.txs,
                    ids.into_iter().map(|id| vec![id]).collect::<Vec<_>>()
                );
            }
            assert!(pool.is_empty());
        }

        #[test]
        fn expiry_is_inclusive_and_unseal_restores_only_live_unfinalised_bundles() {
            let mut pool = Mempool::new(limits(1), 4);
            assert_eq!(pool.insert_sedna(vec![0], 5, 4, 1), Err(Refused::Expired));
            for (id, expiry) in [(1, 5), (2, 7), (3, 5), (4, 5)] {
                pool.insert_sedna(vec![id], 5, expiry, 1).unwrap();
            }
            for id in 1..=3 {
                assert_eq!(pool.seal_ready(false, 3).unwrap().txs, [vec![id]]);
            }
            pool.finalise(5);
            pool.executed(5, |_| unreachable!());
            assert!(pool.is_empty());
            assert_eq!(pool.insert_sedna(vec![5], 5, 8, 1), Err(Refused::Stale));
            pool.insert_sedna(vec![5], 6, 6, 1).unwrap();
            pool.unseal();
            assert_eq!((pool.len(), pool.admitted()), (2, 5));
            assert_eq!(pool.sedna_pending.raws.len(), 2);
            assert_eq!(pool.sedna_pending.bytes, 2);
            assert_eq!(pool.seal_ready(false, 1).unwrap().txs, [vec![2]]);
            assert_eq!(pool.seal(SystemTime::UNIX_EPOCH).txs, [vec![5]]);
        }

        #[test]
        fn admission_prunes_expired_bundles_behind_a_live_head() {
            let mut pool = Mempool::new(limits(2), 2);
            pool.insert_sedna(vec![1], 1, 4, 1).unwrap();
            pool.insert_sedna(vec![2], 1, 1, 1).unwrap();
            pool.insert_sedna(vec![3], 2, 2, 1).unwrap();
            assert_eq!(pool.sedna_pending.raws.len(), 2);
            assert_eq!(pool.sedna_pending.bytes, 2);
            assert_eq!(pool.seal(SystemTime::UNIX_EPOCH).txs, [vec![1], vec![3]]);
        }

        #[test]
        fn mixed_gas_charges_only_complete_batches_and_checks_both_limits() {
            for (wanted, estimated) in [(60_000, 70_000), (70_000, 60_000)] {
                let mut pool = Mempool::new(
                    Limits {
                        txs: 4,
                        gas_wanted: wanted,
                        gas_estimated: estimated,
                    },
                    5,
                );
                assert_eq!(
                    pool.insert_sedna(vec![1], 0, 9, 60_001),
                    Err(Refused::TooLarge)
                );
                let ordinary = Tx {
                    gas_estimated: 20_000,
                    ..tx(1, 21_000)
                };
                pool.insert(ordinary, 0, U256::ZERO).unwrap();
                pool.insert_batch(batch(1, 0, 2), 0, U256::ZERO).unwrap();
                pool.insert_sedna(vec![1], 0, 9, 15_000).unwrap();
                pool.insert_sedna(vec![2], 0, 9, 2_000).unwrap();
                let first = pool.seal_ready(false, 2).unwrap();
                assert_eq!(first.txs, [vec![0], vec![1]]);
                assert_eq!(first.total_gas_wanted, Some(36_000));
                assert_eq!(first.total_gas_estimated, Some(35_000));
                let second = pool.seal_ready(true, 2).unwrap();
                assert_eq!(second.txs, [vec![0], vec![0], vec![2]]);
                assert_eq!(second.total_gas_wanted, Some(44_000));
                assert_eq!(second.total_gas_estimated, Some(44_000));
            }
        }

        #[test]
        fn bundles_obey_byte_count_and_overflow_limits() {
            let mut pool = Mempool::new(limits(0), 2);
            assert_eq!(pool.insert_sedna(vec![1], 0, 1, 1), Err(Refused::TooLarge));
            let mut pool = Mempool::new(limits(3), 3);
            assert_eq!(
                pool.insert_sedna(vec![0; MAX_TXS_BYTES + 1], 0, 1, 1),
                Err(Refused::TooLarge)
            );
            pool.insert(tx(MAX_TXS_BYTES, 1), 0, U256::ZERO).unwrap();
            pool.insert_sedna(vec![1], 0, 1, 1).unwrap();
            assert_eq!(pool.plan().txs, 1);
            assert_eq!(pool.plan().bundles, 0);

            let mut pool = Mempool::new(limits(3), 5);
            pool.insert(tx(1, 1), 0, U256::ZERO).unwrap();
            assert_eq!(
                pool.insert_sedna(vec![1], 0, 1, u64::MAX),
                Err(Refused::TooLarge)
            );
            for i in 0..5 {
                pool.insert_sedna(vec![i], 0, 1, u64::MAX / 4).unwrap();
            }
            for (elapsed, gas) in [(false, 1 + 2 * (u64::MAX / 4)), (true, 3 * (u64::MAX / 4))] {
                let block = pool.seal_ready(elapsed, 2).unwrap();
                assert_eq!(block.total_gas_wanted, Some(gas));
                assert_eq!(block.total_gas_estimated, Some(gas));
            }
            assert!(pool.is_empty());
        }
    }

    #[cfg(feature = "pq")]
    mod replacement {
        use super::*;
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
                    },
                    fees: Fees {
                        tip: U256::from(fee),
                        cap: U256::from(fee),
                    },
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
                .map(|tx| (tx.nonce, tx.fees.tip.to::<u128>()))
                .collect()
        }

        fn fees(fee: u128) -> Fees {
            Fees {
                tip: U256::from(fee),
                cap: U256::from(fee),
            }
        }

        #[test]
        fn a_held_successor_released_by_execution_keeps_its_replacement_price() {
            let mut pool = roomy();
            pool.executed(0, |_| 0);
            pool.insert(single(1, 1, 100), 0, U256::MAX).unwrap();
            pool.try_executed_with_senders(
                1,
                [[1; 20]],
                |_| Ok::<_, Infallible>((1, U256::MAX)),
                |_| unreachable!(),
                |_, _| unreachable!(),
                |_, _| false,
            )
            .unwrap();
            assert_eq!(nonces(&pool), [(1, 100)]);
            assert_eq!(
                pool.insert(single(1, 1, 109), 1, U256::MAX),
                Err(Refused::Underpriced { want: fees(110) })
            );
            pool.insert(single(1, 1, 110), 1, U256::MAX).unwrap();
            assert_eq!(nonces(&pool), [(1, 110)]);
        }

        #[cfg(feature = "sedna")]
        #[test]
        fn a_longer_replacement_can_fill_all_ordinary_slots() {
            let mut pool = roomy();
            pool.capacity = 2;
            pool.insert(single(1, 0, 10), 0, U256::MAX).unwrap();
            pool.insert_sedna(vec![1], 0, 5, 1).unwrap();
            assert_eq!(
                pool.insert_batch(priced(1, 0, 3, 11), 0, U256::MAX),
                Err(Refused::Full)
            );
            assert_eq!(nonces(&pool), [(0, 10)]);
            assert_eq!(pool.replaced(), 0);
            pool.insert_batch(priced(1, 0, 2, 11), 0, U256::MAX)
                .unwrap();
            assert_eq!(pool.len(), 3);
        }

        #[test]
        fn a_batch_outbidding_every_member_replaces_a_queued_batch() {
            let mut pool = roomy();
            let rich = U256::from(100);
            assert!(pool.insert_batch(priced(1, 0, 4, 100), 0, rich).is_ok());
            let want = fees(110);
            // One member short of the bump refuses the whole replacement.
            let mut short = priced(1, 0, 4, 110);
            short[2].fees.tip = U256::from(109);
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
            let want = fees(220);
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
            let want = fees(110);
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
            let want = fees(110);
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
        fn replacement_checks_the_full_nonce_sequence_before_evicting() {
            let mut pool = roomy();
            pool.insert(single(1, 0, 10), 0, U256::MAX).unwrap();
            let mut batch = priced(1, 0, 2, 11);
            batch[1].nonce = 2;
            assert_eq!(
                pool.insert_batch(batch, 0, U256::MAX),
                Err(Refused::Nonce { want: 1 })
            );
            assert_eq!(nonces(&pool), [(0, 10)]);
        }

        #[test]
        fn old_gaps_keep_their_bid_and_expiry() {
            let mut pool = roomy();
            let rich = U256::MAX;
            pool.insert_batch(priced(1, 0, 4, 100), 0, rich).unwrap();
            pool.insert(single(1, 0, 110), 0, rich).unwrap();
            pool.executed(5, |_| 0);
            pool.insert(single(1, 0, 121), 0, rich).unwrap();
            pool.insert(single(1, 1, 110), 0, rich).unwrap();
            pool.insert(single(1, 0, 134), 0, rich).unwrap();
            assert_eq!(
                pool.insert(single(1, 1, 110), 0, rich),
                Err(Refused::Underpriced { want: fees(134) })
            );
            pool.insert(single(1, 1, 134), 0, rich).unwrap();
            pool.insert(single(1, 2, 110), 0, rich).unwrap();
            pool.executed(HELD_ROADS, |_| 0);
            pool.insert(single(1, 3, 1), 0, rich).unwrap();
        }

        #[test]
        fn only_the_sealed_bid_is_known_after_replacement() {
            for n in [1, 4] {
                let mut pool = roomy();
                let submit = |pool: &mut Mempool, fee| {
                    if n == 1 {
                        pool.insert(single(1, 0, fee), 0, U256::MAX)
                    } else {
                        pool.insert_batch(priced(1, 0, n, fee), 0, U256::MAX)
                    }
                };
                submit(&mut pool, 10).unwrap();
                submit(&mut pool, 11).unwrap();
                pool.seal(SystemTime::UNIX_EPOCH);
                assert_eq!(submit(&mut pool, 10), Err(Refused::Sealed));
                assert_eq!(submit(&mut pool, 11), Err(Refused::Known));
            }
        }

        #[test]
        fn what_is_queued_sent_again_is_no_replacement() {
            let mut pool = roomy();
            let rich = U256::from(100);
            assert!(pool.insert_batch(priced(1, 0, 4, 100), 0, rich).is_ok());
            assert!(pool.insert(single(1, 4, 100), 0, rich).is_ok());
            let known = Err(Refused::Known);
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
        fn both_replacement_caps_must_allow_the_full_bump() {
            let cap = U256::from(u128::MAX);
            assert_eq!(
                Fees {
                    tip: U256::ONE,
                    cap
                }
                .bumped(),
                Some(Fees {
                    tip: U256::from(2),
                    cap: cap + cap.div_ceil(U256::from(10))
                })
            );
            let mut pool = roomy();
            let mut tx = single(1, 0, 1);
            tx.fees.cap = U256::MAX;
            pool.insert(tx, 0, U256::MAX).unwrap();
            let mut repl = single(1, 0, 2);
            repl.fees = Fees {
                tip: U256::MAX,
                cap: U256::MAX,
            };
            assert_eq!(pool.insert(repl, 0, U256::MAX), Err(Refused::FeeLimit));
        }

        #[test]
        fn only_vacated_nonces_need_floor_space() {
            let mut pool = roomy();
            pool.capacity = 2;
            for sender in 1..=3 {
                pool.insert(single(sender, 0, 10), 0, U256::MAX).unwrap();
                pool.insert(single(sender, 0, 11), 0, U256::MAX).unwrap();
                pool.seal(SystemTime::UNIX_EPOCH);
                let road = u64::from(sender);
                pool.finalise(road);
                pool.executed(road, |_| 1);
            }
            assert!(pool.floors.is_empty());
            pool.insert_batch(priced(4, 0, 2, 10), 0, U256::MAX)
                .unwrap();
            pool.insert(single(4, 0, 11), 0, U256::MAX).unwrap();
            pool.insert(single(4, 1, 11), 0, U256::MAX).unwrap();
            pool.seal(SystemTime::UNIX_EPOCH);
            pool.finalise(4);
            pool.executed(4, |_| 2);
            assert!(pool.floors.is_empty());
        }

        #[test]
        fn a_longer_replacement_releases_its_held_successors() {
            let mut pool = roomy();
            pool.executed(0, |_| 0);
            pool.insert(single(1, 0, 10), 0, U256::MAX).unwrap();
            pool.insert(single(1, 2, 10), 0, U256::MAX).unwrap();
            assert_eq!(pool.held_len, 1);
            pool.insert_batch(priced(1, 0, 2, 11), 0, U256::MAX)
                .unwrap();
            assert_eq!(pool.held_len, 0);
            assert_eq!(nonces(&pool), [(0, 11), (1, 11), (2, 10)]);
        }

        #[test]
        fn a_replacement_must_fit_before_any_member_is_queued() {
            let mut pool = roomy();
            pool.insert(single(1, 0, 10), 0, U256::MAX).unwrap();
            let mut batch = priced(1, 0, 2, 11);
            batch[1].cost = U256::MAX.to_be_bytes();
            assert_eq!(
                pool.insert_batch(batch, 0, U256::MAX),
                Err(Refused::Funds { want: U256::MAX })
            );
            assert_eq!(nonces(&pool), [(0, 10)]);
            assert_eq!(pool.replaced(), 0);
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
                Err(Refused::Known)
            );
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

        let first = pool.seal_ready(false, 2).unwrap();
        assert_eq!(first.txs.len(), 2);
        assert_eq!(first.total_gas_wanted, Some(42_000));
        assert_eq!(pool.seal(SystemTime::UNIX_EPOCH).txs.len(), 2);
        assert!(pool.seal_ready(true, 2).is_none());
        pool.finalise(3);
        pool.finalise(3);
        assert!(pool.seal_ready(true, 2).is_none());
        pool.executed(3, |_| 1);
        assert!(pool.seal_ready(false, 2).is_none());
        assert_eq!(pool.seal_ready(true, 1).unwrap().txs.len(), 1);
        assert!(pool.is_empty() && !pool.is_full());
        assert!(pool.seal(SystemTime::UNIX_EPOCH).txs.is_empty());
    }

    #[test]
    fn idle_seals_share_the_buffer_and_never_jump_queued_work() {
        let limits = Limits {
            txs: 1,
            gas_wanted: 21_000,
            gas_estimated: 21_000,
        };
        let mut pool = Mempool::new(limits, 2);
        assert!(pool.seal_ready(true, 1).is_none());
        assert!(pool.seal_idle(1).unwrap().txs.is_empty());
        assert!(pool.seal_idle(1).is_none());
        pool.finalise(3);
        assert!(pool.seal_idle(1).is_none());
        pool.executed(3, |_| 1);
        pool.insert(tx(1, 21_000), 0, U256::ZERO).unwrap();
        assert!(pool.seal_idle(1).is_none());
        assert_eq!(pool.seal_ready(true, 1).unwrap().txs.len(), 1);
    }

    #[test]
    fn an_exact_fit_waits_for_the_interval_or_another_transaction() {
        let limits = Limits {
            txs: 1,
            gas_wanted: 21_000,
            gas_estimated: 21_000,
        };
        let mut pool = Mempool::new(limits, 2);
        pool.insert(tx(1, 21_000), 0, U256::ZERO).unwrap();
        assert!(pool.seal_ready(false, 2).is_none());
        pool.insert(tx(1, 21_000), 0, U256::ZERO).unwrap();
        assert_eq!(pool.seal_ready(false, 2).unwrap().txs.len(), 1);
        assert_eq!(pool.seal_ready(true, 2).unwrap().txs.len(), 1);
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
        pool.try_executed(6, |_| Ok(1), pays, |_, _| false).unwrap();
        assert_eq!(pool.next_nonce(&[1; 20], 1), 2);
        assert_eq!(pool.insert(costing(2, 1), 1, U256::from(40)), funds(41));

        // A total past U256::MAX is refused even at the largest balance.
        let rich = |nonce, cost: U256| Tx {
            cost: cost.to_be_bytes(),
            batch: Default::default(),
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
        let result = pool.try_executed(8, nonce, |_, _| Ok(true), |_, _| false);
        assert_eq!(result, Err("nonce unavailable"));
        assert_eq!(pool.len(), 3);
        assert_eq!(pool.next_nonce(&[1; 20], 0), 2);
        assert_eq!(pool.next_nonce(&[2; 20], 0), 2);
        assert!(!pool.stale(8));

        let nonce = |sender: &[u8; 20]| {
            assert_eq!(*sender, [2; 20]);
            Ok::<_, Infallible>(0)
        };
        pool.try_executed(8, nonce, |_, _| Ok(true), |_, _| false)
            .unwrap();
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
        pool.try_executed(5, nonce, |_, _| Ok(false), |_, _| false)
            .unwrap();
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
        assert!(pool
            .try_executed(5, nonce, |_, _| Err(()), |_, _| false)
            .is_err());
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
        pool.try_executed(5, nonce, |_, _| Ok(false), |_, _| false)
            .unwrap();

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

    #[test]
    fn a_repeatedly_rejected_sender_is_evicted_after_max_requeues() {
        let limits = Limits {
            txs: 4,
            gas_wanted: u64::MAX,
            gas_estimated: u64::MAX,
        };
        let mut pool = Mempool::new(limits, 8);
        assert!(pool.insert(from(1, 0), 0, U256::ZERO).is_ok());
        assert!(pool.insert(from(1, 1), 0, U256::ZERO).is_ok());

        // The first MAX_REQUEUES roads that fail to advance nonce 0 requeue the run.
        for road in 1..=u64::from(MAX_REQUEUES) {
            assert_eq!(pool.seal(SystemTime::UNIX_EPOCH).txs.len(), 2);
            pool.finalise(road);
            pool.executed(road, |_| 0);
            assert_eq!(pool.len(), 2);
        }

        // One more failure at the same executed nonce evicts the stuck run so
        // the pool drains and accepts a fresh transaction at nonce 0.
        let road = u64::from(MAX_REQUEUES) + 1;
        assert_eq!(pool.seal(SystemTime::UNIX_EPOCH).txs.len(), 2);
        pool.finalise(road);
        pool.executed(road, |_| 0);
        assert_eq!(pool.len(), 0);
        assert_eq!(pool.depths().0, 0);
        assert_eq!(pool.next_nonce(&[1; 20], 0), 0);
        assert!(pool.insert(from(1, 0), 0, U256::ZERO).is_ok());
    }

    #[test]
    fn a_gas_limited_sender_is_not_evicted_during_congestion() {
        let limits = Limits {
            txs: 4,
            gas_wanted: u64::MAX,
            gas_estimated: u64::MAX,
        };
        let mut pool = Mempool::new(limits, 8);
        assert!(pool.insert(from(1, 0), 0, U256::ZERO).is_ok());
        assert!(pool.insert(from(1, 1), 0, U256::ZERO).is_ok());

        for road in 1..=u64::from(MAX_REQUEUES) + 5 {
            assert_eq!(pool.seal(SystemTime::UNIX_EPOCH).txs.len(), 2);
            pool.finalise(road);
            pool.try_executed(
                road,
                |_| Ok::<_, ()>(0),
                |_, _| Ok(true),
                |s, n| *s == [1; 20] && n == 0,
            )
            .unwrap();
            assert_eq!(pool.len(), 2);
        }

        // Once congestion clears, the sender's run executes normally.
        let road = u64::from(MAX_REQUEUES) + 6;
        assert_eq!(pool.seal(SystemTime::UNIX_EPOCH).txs.len(), 2);
        pool.finalise(road);
        pool.executed(road, |_| 2);
        assert_eq!(pool.len(), 0);
    }

    #[test]
    fn a_later_gas_limited_nonce_does_not_exempt_a_stuck_nonce() {
        let limits = Limits {
            txs: 4,
            gas_wanted: u64::MAX,
            gas_estimated: u64::MAX,
        };
        let mut pool = Mempool::new(limits, 8);
        assert!(pool.insert(from(1, 0), 0, U256::ZERO).is_ok());
        assert!(pool.insert(from(1, 1), 0, U256::ZERO).is_ok());

        // Nonce 0 fails for a non-gas reason while later nonce 1 hits the road
        // gas limit; the sender must still be evicted after MAX_REQUEUES.
        for road in 1..=u64::from(MAX_REQUEUES) {
            assert_eq!(pool.seal(SystemTime::UNIX_EPOCH).txs.len(), 2);
            pool.finalise(road);
            pool.try_executed(
                road,
                |_| Ok::<_, ()>(0),
                |_, _| Ok(true),
                |s, n| *s == [1; 20] && n == 1,
            )
            .unwrap();
            assert_eq!(pool.len(), 2);
        }

        let road = u64::from(MAX_REQUEUES) + 1;
        assert_eq!(pool.seal(SystemTime::UNIX_EPOCH).txs.len(), 2);
        pool.finalise(road);
        pool.try_executed(
            road,
            |_| Ok::<_, ()>(0),
            |_, _| Ok(true),
            |s, n| *s == [1; 20] && n == 1,
        )
        .unwrap();
        assert_eq!(pool.len(), 0);
    }
    #[cfg(feature = "sedna")]
    #[test]
    fn unseal_restores_sealed_sedna_bundles() {
        let limits = Limits {
            gas_wanted: u64::MAX,
            gas_estimated: u64::MAX,
            txs: 100,
        };
        let mut pool = Mempool::new(limits, 8);
        let b1 = vec![0x7e, 1, 2, 3];
        let b2 = vec![0x7e, 4, 5, 6];
        pool.insert_sedna(b1.clone(), 1, 10, 21_000).unwrap();
        pool.insert_sedna(b2.clone(), 1, 10, 21_000).unwrap();
        let sealed = pool.seal(SystemTime::UNIX_EPOCH);
        assert_eq!(sealed.txs, vec![b1.clone(), b2.clone()]);

        pool.unseal();
        let resealed = pool.seal(SystemTime::UNIX_EPOCH);
        assert_eq!(resealed.txs, vec![b1, b2]);

        pool.finalise(1);
        pool.unseal();
        assert!(pool.seal(SystemTime::UNIX_EPOCH).txs.is_empty());
    }

    #[cfg(feature = "sedna")]
    #[test]
    fn sedna_stats_tracks_queue_pending_limits_and_finalised() {
        let limits = Limits {
            gas_wanted: u64::MAX,
            gas_estimated: u64::MAX,
            txs: 100,
        };
        let mut pool = Mempool::new(limits, 8);
        let initial = pool.sedna_stats();
        assert_eq!(initial.queued_bundles, 0);
        assert_eq!(initial.pending_bundles, 0);
        assert_eq!(initial.pending_bundles_limit, 8);
        assert_eq!(initial.pending_bytes, 0);
        assert_eq!(initial.pending_bytes_limit, SednaPending::MAX_BYTES);
        assert_eq!(initial.finalised_bundles, 0);

        let b1 = vec![0x7e, 1, 2, 3];
        pool.insert_sedna(b1, 1, 10, 21_000).unwrap();
        let queued = pool.sedna_stats();
        assert_eq!(queued.queued_bundles, 1);
        assert_eq!(queued.pending_bundles, 1);
        assert!(queued.pending_bytes >= 4);
        assert_eq!(queued.finalised_bundles, 0);

        let _ = pool.seal(SystemTime::UNIX_EPOCH);
        pool.finalise(1);
        let finalised = pool.sedna_stats();
        assert_eq!(finalised.queued_bundles, 0);
        assert_eq!(finalised.pending_bundles, 1);
        assert_eq!(finalised.finalised_bundles, 1);
    }
}
