//! Transaction admission, sender-recovery caching, and mempool submission.
//!
//! Admits transactions and reads the head state's nonces and balances from
//! a view published after each road, so none of them waits for the chain
//! while it extends or saves.
//!
//! Lock-order invariant: [`Published`] locks only its own `RwLock` around the
//! published head snapshot and never nests under or above the chain lock;
//! [`Senders`] and [`SenderRecovery`] hold only their own mutexes.

pub mod metrics;

use std::collections::{HashMap, VecDeque};
use std::iter;
use std::panic;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, SyncSender};
#[cfg(feature = "pq")]
use std::sync::OnceLock;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, RwLock, RwLockWriteGuard};
use std::thread;
use std::time::Instant;

use alloy_primitives::{Address, B256, U256};
use axion_engine::{Cfg, Env, InvalidTransaction};
use axion_executor::{
    unsupported_type, AccountInfo, ChainSpec, DecodedTx, FlatState, Layer, Pending, Rows, Signed,
    StateReadError,
};
use axion_giga::autobahn::Alloc;
use axion_giga::block::{admission_base_fee, scheduled_base_fees};
#[cfg(feature = "pq")]
use axion_pq_auth::{state::Params, REGISTRY};
use axion_rpc::Decoded;
use axion_state_layout::flat::{self, AccountRow};
#[cfg(feature = "pq")]
use axion_state_layout::STORAGE_PREFIX;
use axion_state_layout::{CODE_PREFIX, NONCE_PREFIX};
#[cfg(feature = "pq")]
use axion_validator::mempool::{Batch, Fees};
use axion_validator::mempool::{Refused, Tx, MAX_SENDER_TXS};
use axion_validator::node::Node;
use axion_validator::stats::Actor;
use rayon::ThreadPool;

pub use crate::metrics::METRICS;

/// The EVM RPC of each member, by validator key.
pub type Routes = HashMap<[u8; 32], String>;

/// What `address` reads as with no state when road `next` executes: its
/// `alloc` balance until the alloc's road has run, and empty after.
pub fn absent(alloc: Option<&Alloc>, next: u64, address: Address) -> Option<AccountInfo> {
    let alloc = alloc?;
    let balance = (next <= alloc.height).then(|| alloc.balance(address));
    balance.flatten().map(AccountInfo::from_balance)
}

/// Layers past which a view's layers are merged into one.
const LAYERS: usize = 16;

/// The physical key of an account row, before its address.
const ACCOUNT: [u8; 5] = [b'e', b'v', b'm', b'/', NONCE_PREFIX];
/// The physical key of a code row, before its address.
const CODE: [u8; 5] = [b'e', b'v', b'm', b'/', CODE_PREFIX];
/// The physical key of a storage row of the SIP-5 registry, before its slot.
#[cfg(feature = "pq")]
const REGISTRY_SLOT: [u8; 25] = {
    let mut key = [0; 25];
    let prefix = [b'e', b'v', b'm', b'/', STORAGE_PREFIX];
    let mut i = 0;
    while i < 5 {
        key[i] = prefix[i];
        i += 1;
    }
    while i < 25 {
        key[i] = REGISTRY.0 .0[i - 5];
        i += 1;
    }
    key
};

/// How many roads of this node's own progress [`Senders`] keeps a recovered
/// sender for, so a node that falls behind keeps them until it catches up.
const KEPT_ROADS: u64 = 1 << 12;
/// How many locally admitted senders [`Senders`] keeps at most: about 70 s of
/// one validator's admissions at 15k transactions a second.
const KEPT_SENDERS: usize = 1 << 20;
/// Forwarding may use a further 4 s at 15k/s without displacing local admissions.
const KEPT_FORWARDED_SENDERS: usize = 1 << 16;
/// How many locks [`Senders`] spreads its senders across.
const SENDER_SHARDS: usize = 16;

/// The most submissions waiting for their senders to be recovered: about two
/// seconds at 100k submissions a second.
const MAX_RECOVERING: usize = 200_000;
/// The most bytes of submissions waiting for their senders to be recovered.
const MAX_RECOVERING_BYTES: usize = 256 << 20;
/// The refusal of a transaction admission has no room for.
const FULL: &str = "the lane's mempool cannot take it";

/// The senders of transactions this node admitted or forwarded, by hash, so
/// decoding a road that holds them need not recover them again.
pub struct Senders {
    shards: [Mutex<SenderShard>; SENDER_SHARDS],
}

#[derive(Default)]
struct SenderShard {
    admitted: KeptSenders<KEPT_SENDERS>,
    forwarded: KeptSenders<KEPT_FORWARDED_SENDERS>,
}

#[derive(Default)]
struct KeptSenders<const LIMIT: usize> {
    /// Queue position of the oldest entry. Two insertions of a hash can
    /// happen on the same road, so a road number cannot identify an entry.
    front: u64,
    /// The senders kept, by hash, with their queue positions.
    senders: HashMap<[u8; 32], ([u8; 20], u64)>,
    /// The hashes kept with the road this node had reached when it kept each,
    /// oldest first; a taken one stays until it is dropped.
    order: VecDeque<([u8; 32], u64)>,
}

impl Default for Senders {
    fn default() -> Self {
        Self {
            shards: std::array::from_fn(|_| Mutex::default()),
        }
    }
}

impl Senders {
    /// Only classical decoding consults the recovery cache. SIP-5
    /// transactions carry their origin and use separate authorization.
    fn keep_recovered(&self, tx: &DecodedTx, road: u64) {
        if matches!(tx.tx_type(), 0 | 1 | 2 | 4) {
            self.keep(tx.hash, tx.sender, road);
        }
    }

    /// Keeps `sender` for `hash`, admitted when this node had reached `road`,
    /// and drops the senders kept [`KEPT_ROADS`] roads before it, or the
    /// oldest once the shard holds its share of [`KEPT_SENDERS`].
    pub fn keep(&self, hash: [u8; 32], sender: [u8; 20], road: u64) {
        let mut shard = self.shard(&hash);
        shard.forwarded.senders.remove(&hash);
        shard
            .admitted
            .keep(hash, sender, road, || METRICS.sender_dropped());
    }

    /// Retains only a sender recovered locally from the forwarded bytes.
    /// Local admission takes precedence in either arrival order.
    pub fn keep_forwarded(&self, tx: &Signed, road: u64) {
        let tx = tx.tx();
        if !matches!(tx.tx_type(), 0 | 1 | 2 | 4) {
            return;
        }
        let mut shard = self.shard(&tx.hash);
        if !shard.admitted.senders.contains_key(&tx.hash) {
            shard.forwarded.keep(tx.hash, tx.sender, road, || {
                METRICS.forwarded_sender_dropped()
            });
        }
    }

    /// The sender kept for `hash`, which it forgets.
    pub fn take(&self, hash: &[u8; 32]) -> Option<[u8; 20]> {
        let mut shard = self.shard(hash);
        if let Some((sender, _)) = shard.admitted.senders.remove(hash) {
            METRICS.sender_taken();
            return Some(sender);
        }
        let (sender, _) = shard.forwarded.senders.remove(hash)?;
        METRICS.forwarded_sender_taken();
        Some(sender)
    }

    /// Only local admission can make a repeated submission already known.
    fn knows(&self, hash: &[u8; 32]) -> bool {
        self.shard(hash).admitted.senders.contains_key(hash)
    }

    fn shard(&self, hash: &[u8; 32]) -> MutexGuard<'_, SenderShard> {
        let shard = &self.shards[usize::from(hash[0]) % SENDER_SHARDS];
        shard.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl<const LIMIT: usize> KeptSenders<LIMIT> {
    fn keep(&mut self, hash: [u8; 32], sender: [u8; 20], road: u64, dropped: impl Fn()) {
        if self.senders.contains_key(&hash) {
            return;
        }
        while let Some(&(oldest, kept_at)) = self.order.front() {
            let full = self.order.len() >= LIMIT / SENDER_SHARDS;
            if !full && kept_at.saturating_add(KEPT_ROADS) > road {
                break;
            }
            self.order.pop_front();
            let position = self.front;
            self.front = self.front.wrapping_add(1);
            // A hash taken and kept again has a newer entry behind this one.
            if self
                .senders
                .get(&oldest)
                .is_some_and(|&(_, at)| at == position)
            {
                self.senders.remove(&oldest);
                dropped();
            }
        }
        let position = self.front.wrapping_add(self.order.len() as u64);
        self.senders.insert(hash, (sender, position));
        self.order.push_back((hash, road));
    }
}

/// The account and code rows some state changes, by address.
#[derive(Default)]
pub struct Accounts {
    /// `None` for a deleted row.
    rows: HashMap<[u8; 20], Option<AccountRow>>,
    /// The code each address holds.
    code: HashMap<[u8; 20], Code>,
    /// The SIP-5 registry's storage, by slot. Zero for a deleted slot.
    #[cfg(feature = "pq")]
    registry: HashMap<[u8; 32], [u8; 32]>,
}

impl Accounts {
    /// The account and code rows `pending` changes.
    pub fn of(pending: &Pending) -> Self {
        // Pending rows are in physical key order. Skip unrelated storage and
        // size each map from its own range. Reset still handles unsorted rows.
        let changes = pending.changes();
        let range = |prefix: &[u8]| {
            let start = changes.partition_point(|(key, _, _)| key.as_slice() < prefix);
            let tail = &changes[start..];
            &tail[..tail.partition_point(|(key, _, _)| key.starts_with(prefix))]
        };
        let rows = range(&ACCOUNT);
        let code = range(&CODE);
        #[cfg(feature = "pq")]
        let registry = range(&REGISTRY_SLOT);
        let mut accounts = Self {
            rows: HashMap::with_capacity(rows.len()),
            code: HashMap::with_capacity(code.len()),
            #[cfg(feature = "pq")]
            registry: HashMap::with_capacity(registry.len()),
        };
        for group in [
            rows,
            code,
            #[cfg(feature = "pq")]
            registry,
        ] {
            for (key, _, row) in group {
                // Keys with a matching prefix but the wrong length are misc.
                accounts.add(key, row.as_ref().map(|row| &row.1[..]));
            }
        }
        accounts
    }

    fn add(&mut self, key: &[u8], value: Option<&[u8]>) {
        if let Some(address) = address(key, &ACCOUNT) {
            self.rows.insert(address, value.and_then(AccountRow::parse));
        } else if let Some(address) = address(key, &CODE) {
            self.code
                .insert(address, value.map_or(Code::None, Code::of));
        }
        #[cfg(feature = "pq")]
        if let Some(slot) = key.strip_prefix(&REGISTRY_SLOT[..]) {
            if let Ok(slot) = slot.try_into() {
                self.registry.insert(slot, value.map_or([0; 32], word));
            }
        }
    }
}

/// The word a storage row holds after its 9-byte header.
#[cfg(feature = "pq")]
fn word(row: &[u8]) -> [u8; 32] {
    row.get(9..)
        .and_then(|word| word.try_into().ok())
        .unwrap_or([0; 32])
}

fn address(key: &[u8], prefix: &[u8; 5]) -> Option<[u8; 20]> {
    key.strip_prefix(&prefix[..])?.try_into().ok()
}

/// What a code row holds after its 9-byte header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Code {
    None,
    /// An EIP-7702 delegation, which still lets the account send transactions.
    Delegation,
    Contract,
}

impl Code {
    fn of(value: &[u8]) -> Self {
        match value.get(9..) {
            None | Some([]) => Self::None,
            Some(code) if code.len() == 23 && code.starts_with(&[0xef, 0x01, 0x00]) => {
                Self::Delegation
            }
            Some(_) => Self::Contract,
        }
    }
}

/// The accounts of the executed state, as one road left them.
#[derive(Default)]
struct View {
    /// The roads below this one have executed.
    next: u64,
    base: Option<Arc<dyn Rows>>,
    /// The rows changed since `base`, oldest first.
    layers: Vec<Arc<Accounts>>,
    /// The SIP-5 parameters, once read.
    #[cfg(feature = "pq")]
    params: OnceLock<Params>,
}

impl View {
    /// The SIP-5 parameters, read from the registry once.
    #[cfg(feature = "pq")]
    fn params(&self) -> Result<&Params, StateReadError> {
        if let Some(params) = self.params.get() {
            return Ok(params);
        }
        let params = Params::read(|slot| self.registry(slot))?;
        Ok(self.params.get_or_init(|| params))
    }

    fn account(&self, address: &[u8; 20]) -> Result<Option<AccountRow>, StateReadError> {
        if let Some(row) = self.layers.iter().rev().find_map(|l| l.rows.get(address)) {
            return Ok(*row);
        }
        Ok(self
            .base_row(&flat::account_row_key(address))?
            .as_deref()
            .and_then(AccountRow::parse))
    }

    /// Whether `address` has code, which makes it an account even without
    /// an account row.
    fn code(&self, address: &[u8; 20]) -> Result<Code, StateReadError> {
        if let Some(code) = self.layers.iter().rev().find_map(|l| l.code.get(address)) {
            return Ok(*code);
        }
        Ok(self
            .base_row(&flat::code_row_key(address))?
            .map_or(Code::None, |row| Code::of(&row)))
    }

    /// A storage word of the SIP-5 registry.
    #[cfg(feature = "pq")]
    fn registry(&self, slot: U256) -> Result<U256, StateReadError> {
        let slot = slot.to_be_bytes();
        let word = match self.layers.iter().rev().find_map(|l| l.registry.get(&slot)) {
            Some(word) => *word,
            None => self
                .base_row(&flat::storage_row_key(&REGISTRY.into_array(), &slot))?
                .map_or([0; 32], |row| word(&row)),
        };
        Ok(U256::from_be_bytes(word))
    }

    fn base_row(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StateReadError> {
        let Some(base) = &self.base else {
            return Ok(None);
        };
        Ok(base.get(key)?.map(|(_, value)| value))
    }

    fn nonce(&self, address: &[u8; 20]) -> Result<u64, StateReadError> {
        Ok(self
            .account(address)?
            .map_or(0, |row| u64::from_be_bytes(row.nonce)))
    }

    fn merged(&self) -> Accounts {
        let mut merged = Accounts::default();
        for layer in &self.layers {
            merged.rows.extend(&layer.rows);
            merged.code.extend(&layer.code);
            #[cfg(feature = "pq")]
            merged.registry.extend(&layer.registry);
        }
        merged
    }
}

/// The latest [`View`]. The chain publishes each under its write lock, and a
/// thread merges their layers without it.
pub struct Published {
    view: RwLock<Arc<View>>,
    /// Wakes the thread that merges the view's layers.
    merge: SyncSender<()>,
    /// The base fee a transaction must pay to be eligible at every road the
    /// head schedules one for.
    base_fee: RwLock<U256>,
    /// The head block timestamp (Unix seconds) used to resolve the active fork.
    timestamp: AtomicU64,
}

impl Published {
    /// An empty view, with a thread that merges its layers off the chain
    /// lock until it is dropped.
    pub fn new() -> Arc<Self> {
        let (merge, woken) = mpsc::sync_channel(1);
        let published = Arc::new(Self {
            view: RwLock::default(),
            merge,
            base_fee: RwLock::new(U256::ZERO),
            timestamp: AtomicU64::new(0),
        });
        let weak = Arc::downgrade(&published);
        thread::Builder::new()
            .name("axion-admission-merge".into())
            .spawn(move || {
                let _up = Actor::AdmissionMerge.up();
                while woken.recv().is_ok() {
                    let Some(published) = weak.upgrade() else {
                        return;
                    };
                    published.merge();
                }
            })
            .expect("spawn the admission merge thread");
        published
    }

    fn load(&self) -> Arc<View> {
        self.view
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn write(&self) -> RwLockWriteGuard<'_, Arc<View>> {
        self.view.write().unwrap_or_else(PoisonError::into_inner)
    }

    /// Publishes `state`, which executed the roads below `next`, copying the
    /// account and code rows it holds in memory.
    pub fn reset(&self, state: &FlatState, next: u64) {
        // A cursor that cannot be read refuses fee caps below the maximum until the next road.
        let base_fee =
            scheduled_base_fees(state.view()).map_or(U256::MAX, |fees| admission_base_fee(&fees));
        self.set_base_fee(base_fee);
        let mut accounts = Accounts::default();
        for (key, row) in state.changes() {
            accounts.add(key, row.map(|row| &row.1[..]));
        }
        *self.write() = Arc::new(View {
            next,
            base: state.base().cloned(),
            layers: vec![Arc::new(accounts)],
            #[cfg(feature = "pq")]
            params: OnceLock::new(),
        });
    }

    /// Publishes the state that executed the roads below `next`, the last of
    /// which changed `accounts`.
    pub fn road(&self, accounts: Accounts, next: u64) {
        let mut view = self.write();
        let layers: Vec<_> = (view.layers.iter().cloned())
            .chain(iter::once(Arc::new(accounts)))
            .collect();
        if layers.len() > LAYERS {
            // A wake already queued merges these layers too.
            let _ = self.merge.try_send(());
        }
        *view = Arc::new(View {
            next,
            base: view.base.clone(),
            layers,
            #[cfg(feature = "pq")]
            params: OnceLock::new(),
        });
    }

    pub fn set_timestamp(&self, timestamp: u64) {
        self.timestamp.store(timestamp, Ordering::Relaxed);
    }

    pub fn timestamp(&self) -> u64 {
        self.timestamp.load(Ordering::Relaxed)
    }

    pub fn set_base_fee(&self, base_fee: U256) {
        *self
            .base_fee
            .write()
            .unwrap_or_else(PoisonError::into_inner) = base_fee;
    }

    fn base_fee(&self) -> U256 {
        *self.base_fee.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// Merges the view's layers into one, while roads keep publishing.
    fn merge(&self) {
        let view = self.load();
        self.replace(&view, view.merged());
    }

    /// Replaces the layers of `view` with `merged`, if the view published
    /// since still starts with them.
    fn replace(&self, view: &View, merged: Accounts) {
        let mut current = self.write();
        let n = view.layers.len();
        let kept = current.layers.get(..n).is_some_and(|layers| {
            layers
                .iter()
                .zip(&view.layers)
                .all(|(a, b)| Arc::ptr_eq(a, b))
        });
        if !kept {
            return;
        }
        let layers = iter::once(Arc::new(merged))
            .chain(current.layers[n..].iter().cloned())
            .collect();
        *current = Arc::new(View {
            next: current.next,
            base: current.base.clone(),
            layers,
            #[cfg(feature = "pq")]
            params: current.params.clone(),
        });
    }

    /// Reads through `base`, which holds every row `layer` does, instead of
    /// `layer`, if the view still does.
    pub fn unfreeze(&self, layer: &Arc<Layer>, base: Arc<dyn Rows>) {
        let mut view = self.write();
        let frozen = Arc::as_ptr(layer).cast::<()>();
        if view.base.as_ref().map(|b| Arc::as_ptr(b).cast::<()>()) != Some(frozen) {
            return;
        }
        *view = Arc::new(View {
            next: view.next,
            base: Some(base),
            layers: view.layers.clone(),
            #[cfg(feature = "pq")]
            params: view.params.clone(),
        });
    }
}

/// The chain's [`axion_rpc::Admission`].
pub struct Gate {
    pub evm: ChainSpec,
    /// The gas limit of every block.
    pub gas_limit: u64,
    pub alloc: Option<Arc<Alloc>>,
    pub validator: Option<Arc<Node>>,
    pub routes: Arc<Routes>,
    pub published: Arc<Published>,
    pub senders: Arc<Senders>,
    pub recovering: Arc<SenderRecovery>,
}

/// Submitted transactions waiting for their senders to be recovered on the
/// bulk-priority pool that recovers the senders of roads. Each pool job
/// recovers one submission, and at most one job per thread waits in the pool,
/// so a road waits behind at most one submission on each thread, whether its
/// own work is queued behind them or a thread waiting inside it takes one.
pub struct SenderRecovery {
    shared: Arc<Shared>,
}

struct Shared {
    pool: Arc<ThreadPool>,
    max: usize,
    max_bytes: usize,
    waiting: Mutex<Waiting>, // guards the submissions waiting
    /// Wakes the thread that hands waiting submissions to the pool.
    wake: Condvar,
}

#[derive(Default)]
struct Waiting {
    raws: VecDeque<(Vec<u8>, Decoded)>,
    bytes: usize,
    /// Jobs in the pool that have not yet taken a submission.
    queued: usize,
    /// Whether the handing thread waits for `wake`.
    idle: bool,
    closed: bool,
}

impl SenderRecovery {
    pub fn new(pool: Arc<ThreadPool>) -> Arc<Self> {
        Self::bounded(pool, MAX_RECOVERING, MAX_RECOVERING_BYTES)
    }

    fn bounded(pool: Arc<ThreadPool>, max: usize, max_bytes: usize) -> Arc<Self> {
        let shared = Arc::new(Shared {
            pool,
            max,
            max_bytes,
            waiting: Mutex::default(),
            wake: Condvar::new(),
        });
        let handing = shared.clone();
        thread::Builder::new()
            .name("axion-admission-recover".into())
            .spawn(move || {
                #[cfg(target_os = "linux")]
                let _ = rustix::process::setpriority_process(None, 19);
                handing.hand();
            })
            .expect("a thread starts");
        Arc::new(Self { shared })
    }

    /// Queues `raw` for `done`, or refuses it when the queue is full.
    fn push(&self, raw: Vec<u8>, done: Decoded) -> Result<(), &'static str> {
        let shared = &self.shared;
        let mut waiting = shared.lock();
        if waiting.raws.len() >= shared.max || waiting.bytes + raw.len() > shared.max_bytes {
            return Err(FULL);
        }
        waiting.bytes += raw.len();
        waiting.raws.push_back((raw, done));
        if waiting.idle {
            shared.wake.notify_one();
        }
        Ok(())
    }
}

impl Drop for SenderRecovery {
    fn drop(&mut self) {
        self.shared.lock().closed = true;
        self.shared.wake.notify_one();
    }
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Waiting> {
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Keeps one job per thread, at most one per waiting submission, queued
    /// in the pool until the queue closes. A job is spawned from this thread,
    /// outside the pool, so it waits behind the roads already queued there.
    fn hand(self: Arc<Self>) {
        let threads = self.pool.current_num_threads();
        let mut waiting = self.lock();
        while !waiting.closed {
            let wanted = waiting
                .raws
                .len()
                .min(threads)
                .saturating_sub(waiting.queued);
            if wanted == 0 {
                waiting.idle = true;
                waiting = self
                    .wake
                    .wait(waiting)
                    .unwrap_or_else(PoisonError::into_inner);
                waiting.idle = false;
                continue;
            }
            waiting.queued += wanted;
            for _ in 0..wanted {
                let shared = self.clone();
                self.pool.spawn(move || shared.take());
            }
        }
    }

    /// Recovers the sender of the submission waiting longest.
    fn take(&self) {
        let next = {
            let mut waiting = self.lock();
            waiting.queued -= 1;
            let next = waiting.raws.pop_front();
            if let Some((raw, _)) = &next {
                waiting.bytes -= raw.len();
            }
            if waiting.idle && !waiting.raws.is_empty() {
                self.wake.notify_one();
            }
            next
        };
        let Some((raw, done)) = next else {
            return;
        };
        if let Ok(decoded) = panic::catch_unwind(|| Signed::decode(raw)) {
            done(decoded);
        }
    }
}

/// Runs `admit` on a transaction taken at `started`, counting it and the time
/// since if it refuses the transaction.
fn counted(
    started: Instant,
    admit: impl FnOnce() -> Result<[u8; 32], String>,
) -> Result<[u8; 32], String> {
    let admitted = admit();
    if admitted.is_err() {
        METRICS.refused(started);
    }
    admitted
}

impl axion_rpc::Admission for Gate {
    fn refusal(&self) -> Option<&'static str> {
        self.validator.is_none().then_some(REFUSAL)
    }

    fn owner(&self, sender: &[u8; 20]) -> Option<String> {
        let owner = self.validator.as_ref()?.evm_shard(sender)?;
        self.routes.get(&owner).cloned()
    }

    fn forwarded(&self, tx: &Signed) {
        self.senders.keep_forwarded(tx, self.published.load().next);
    }

    fn submit(&self, raw: Vec<u8>, started: Instant) -> Result<[u8; 32], String> {
        counted(started, || {
            let node = self.validator.as_ref().ok_or(REFUSAL)?;
            let base_fee = self.published.base_fee();
            let admit = |raw: &[u8]| {
                axion_executor::admit(raw, &self.evm, base_fee).map_err(|e| format!("{e:?}"))
            };
            #[cfg(feature = "pq")]
            if let Some(raws) = axion_pq_auth::tx::decode_batch(&raw) {
                let txs = raws.iter().map(|raw| admit(raw));
                let txs = txs.collect::<Result<Vec<_>, _>>()?;
                return self.pool_batch(node, raws, txs);
            }
            let tx = admit(&raw)?;
            self.pool(node, raw, tx)
        })
    }

    fn submit_signed(&self, tx: Signed, started: Instant) -> Result<[u8; 32], String> {
        counted(started, || {
            let node = self.validator.as_ref().ok_or(REFUSAL)?;
            let (raw, tx) = tx.into_parts();
            let base_fee = self.published.base_fee();
            let tx = axion_executor::admit_decoded(tx, &self.evm, base_fee)
                .map_err(|e| format!("{e:?}"))?;
            self.pool(node, raw, tx)
        })
    }

    #[cfg(feature = "pq")]
    fn submit_batch(
        &self,
        batch: axion_rpc::DecodedBatch,
        started: Instant,
    ) -> Result<[u8; 32], String> {
        counted(started, || {
            let node = self.validator.as_ref().ok_or(REFUSAL)?;
            let base_fee = self.published.base_fee();
            let (raws, txs) = batch.into_parts();
            let admit = |tx| {
                axion_executor::admit_decoded(tx, &self.evm, base_fee).map_err(|e| format!("{e:?}"))
            };
            let txs = txs.into_iter().map(admit).collect::<Result<Vec<_>, _>>()?;
            self.pool_batch(node, raws, txs)
        })
    }

    fn decode(&self, raw: Vec<u8>, done: Decoded) -> Result<(), &'static str> {
        self.recovering.push(raw, done)
    }

    fn nonce(&self, sender: &[u8; 20]) -> Result<u64, StateReadError> {
        self.published.load().nonce(sender)
    }

    fn pending_nonce(&self, sender: &[u8; 20]) -> Result<u64, StateReadError> {
        loop {
            let view = self.published.load();
            let executed = view.nonce(sender)?;
            let Some(node) = &self.validator else {
                return Ok(executed);
            };
            if let Some(nonce) = node.pending_nonce(sender, executed, view.next) {
                return Ok(nonce);
            }
        }
    }

    fn balance(&self, address: Address) -> Result<U256, StateReadError> {
        self.balance_in(&self.published.load(), address)
    }
}

impl Gate {
    /// The context of the next block, as far as admission checks a
    /// transaction against it.
    fn env(&self) -> Env {
        let timestamp = self.published.timestamp();
        Env {
            chain_id: self.evm.chain_id,
            spec: self.evm.spec_at(timestamp),
            number: 0,
            timestamp,
            time_nanos: 0,
            gas_limit: self.gas_limit,
            coinbase: Address::ZERO,
            base_fee: self.published.base_fee(),
            prevrandao: B256::ZERO,
            parent_hash: B256::ZERO,
            epoch: None,
            closing_epoch: None,
        }
    }

    /// Puts `tx`, which is `raw` checked for this node's lane, in `node`'s pool.
    fn pool(&self, node: &Node, raw: Vec<u8>, tx: DecodedTx) -> Result<[u8; 32], String> {
        check_tx(&tx, &self.env())?;
        let gas = tx.gas_limit();
        let cost = cost(&tx)?;
        // A view read before a road that the pool has since seen execute is
        // read again.
        let sender = Address::from(tx.sender);
        let (refused, balance) = loop {
            let view = self.published.load();
            let code = view
                .code(&tx.sender)
                .map_err(|_| "reading the state database")?;
            if code == Code::Contract {
                return Err(format!("sender not an eoa: address {sender}"));
            }
            let balance = self
                .balance_in(&view, sender)
                .map_err(|_| "reading the state database")?;
            let pending = Tx {
                raw: raw.clone(),
                sender: tx.sender,
                nonce: tx.nonce(),
                gas_wanted: gas,
                gas_estimated: gas,
                cost: cost.to_be_bytes(),
                #[cfg(feature = "pq")]
                fees: fees(&tx),
                ..Default::default()
            };
            let nonce = view
                .nonce(&tx.sender)
                .map_err(|_| "reading the state database")?;
            #[cfg(not(feature = "pq"))]
            let active = false;
            #[cfg(feature = "pq")]
            let active = {
                // Check the binding even for a future nonce: the transaction
                // may replace an entry in the sender's queued suffix.
                let params = view.params().map_err(|_| "reading the state database")?;
                let active = *params != Params::inactive();
                if !active {
                    // No account has a mode, and the chain has no SIP-5 types.
                    if tx.pq.is_some() {
                        return Err(format!("{:?}", unsupported_type(0, &tx)));
                    }
                } else if axion_evm_tx::batch_of(&tx).is_some()
                    && !axion_evm_tx::batches_at(self.evm.h_batch, view.next)
                {
                    return Err(format!("unauthorized: {}", axion_evm_tx::BEFORE_BATCHES));
                } else if tx.pq.is_some() || (tx.nonce() >= nonce && balance >= cost) {
                    axion_evm_tx::authorize(&tx, params, view.next, |slot| view.registry(slot))
                        .map_err(|_| "reading the state database")?
                        .map_err(|why| format!("unauthorized: {why}"))?;
                }
                active
            };
            match node.submit(pending, nonce, balance, view.next, active) {
                Ok(()) => {
                    self.senders.keep_recovered(&tx, view.next);
                    return Ok(tx.hash);
                }
                Err(Refused::Stale) => {}
                Err(Refused::Nonce { want })
                    if !active && tx.nonce() < want && self.senders.knows(&tx.hash) =>
                {
                    return Err("already known".into());
                }
                Err(refused) => break (refused, balance),
            }
        };
        Err(match refused {
            Refused::Full => FULL.into(),
            Refused::TooLarge => "no lane block can hold it".into(),
            Refused::Nonce { want } => format!("bad nonce: got {}, want {want}", tx.nonce()),
            Refused::Funds { want } => insufficient_funds(sender, balance, want),
            Refused::Sender => {
                format!("account limit exceeded: {MAX_SENDER_TXS} transactions not yet executed")
            }
            Refused::Stale => unreachable!("stale views are read again"),
            refused => replacement_refusal(refused),
        })
    }

    /// Puts one sender's whole batch `txs`, with bytes `raws`, in `node`'s
    /// pool, all or none, and returns the hash of its first transaction. Its
    /// one signature is always checked: nothing else ties it to its sender.
    #[cfg(feature = "pq")]
    fn pool_batch(
        &self,
        node: &Node,
        raws: Vec<Vec<u8>>,
        txs: Vec<DecodedTx>,
    ) -> Result<[u8; 32], String> {
        if txs.is_empty() || axion_evm_tx::batch_len(&txs) != txs.len() {
            return Err("not one whole batch".into());
        }
        // A member the base fee prices out, or one a replacement outbids at
        // its nonce alone, leaves the rest of the batch unauthorized.
        if txs.iter().any(|tx| fees(tx) != fees(&txs[0])) {
            return Err("batch transactions must share their fee caps".into());
        }
        let env = self.env();
        let (first, sender) = (&txs[0], Address::from(txs[0].sender));
        let mut pending = Vec::with_capacity(txs.len());
        let mut total = U256::ZERO;
        for (i, (tx, raw)) in txs.iter().zip(raws).enumerate() {
            check_tx(tx, &env)?;
            let cost = cost(tx)?;
            total = total.saturating_add(cost);
            pending.push(Tx {
                raw,
                sender: tx.sender,
                nonce: tx.nonce(),
                gas_wanted: tx.gas_limit(),
                gas_estimated: tx.gas_limit(),
                cost: cost.to_be_bytes(),
                batch: Batch {
                    before: i as u16,
                    after: (txs.len() - 1 - i) as u16,
                },
                fees: fees(tx),
            });
        }
        let (refused, balance) = loop {
            let view = self.published.load();
            let read = |_| "reading the state database";
            if view.code(&first.sender).map_err(read)? == Code::Contract {
                return Err(format!("sender not an eoa: address {sender}"));
            }
            let balance = self.balance_in(&view, sender).map_err(read)?;
            let nonce = view.nonce(&first.sender).map_err(read)?;
            if first.nonce() < nonce {
                break (Refused::Nonce { want: nonce }, balance);
            }
            if balance < total {
                break (Refused::Funds { want: total }, balance);
            }
            let params = view.params().map_err(read)?;
            if *params == Params::inactive() {
                return Err(format!("{:?}", unsupported_type(0, first)));
            }
            if !axion_evm_tx::batches_at(self.evm.h_batch, view.next) {
                return Err(format!("unauthorized: {}", axion_evm_tx::BEFORE_BATCHES));
            }
            axion_evm_tx::authorize_batch(&txs, params, view.next, |slot| view.registry(slot))
                .map_err(read)?
                .map_err(|why| format!("unauthorized: {why}"))?;
            match node.submit_batch(pending.clone(), nonce, balance, view.next, true) {
                // Every member is a SIP-5 transaction with an explicit origin.
                Ok(()) => return Ok(first.hash),
                Err(Refused::Stale) => {}
                Err(refused) => break (refused, balance),
            }
        };
        Err(match refused {
            Refused::Full => FULL.into(),
            Refused::TooLarge => "no lane block can hold the batch".into(),
            Refused::Nonce { want } => format!("bad nonce: got {}, want {want}", first.nonce()),
            Refused::Funds { want } => insufficient_funds(sender, balance, want),
            Refused::Sender => {
                format!("account limit exceeded: {MAX_SENDER_TXS} transactions not yet executed")
            }
            Refused::Stale => unreachable!("stale views are read again"),
            refused => replacement_refusal(refused),
        })
    }

    /// The balance of `address` in `view`, or what an absent account holds:
    /// its `evm_alloc` balance until the alloc's road has executed.
    fn balance_in(&self, view: &View, address: Address) -> Result<U256, StateReadError> {
        if let Some(row) = view.account(address.as_ref())? {
            return Ok(U256::from_be_bytes(row.balance));
        }
        if view.code(address.as_ref())? != Code::None {
            return Ok(U256::ZERO);
        }
        let absent = match &self.alloc {
            Some(alloc) if view.next <= alloc.height => alloc.balance(address),
            _ => None,
        };
        Ok(absent.unwrap_or(U256::ZERO))
    }
}

/// The fee caps a replacement of `tx` must outbid.
#[cfg(feature = "pq")]
fn fees(tx: &DecodedTx) -> Fees {
    let cap = tx.fee_cap();
    Fees {
        tip: tx.tip_cap().unwrap_or(cap),
        cap,
    }
}

/// Why the pool did not let a transaction or batch replace queued ones.
fn replacement_refusal(refused: Refused) -> String {
    match refused {
        Refused::Known => "already known".into(),
        Refused::Underpriced { want } => format!(
            "replacement transaction underpriced: every transaction needs \
             maxPriorityFeePerGas {} and maxFeePerGas {}",
            want.tip, want.cap
        ),
        Refused::Sealed => "replacement too late: the nonce is in a lane block".into(),
        Refused::FeeLimit => "replacement fee exceeds the maximum gas price".into(),
        Refused::MidBatch => "replacement must start where a batch starts".into(),
        other => format!("{other:?}"),
    }
}

/// The refusal of `sender`, whose balance `have` is below `want`.
fn insufficient_funds(sender: Address, have: U256, want: U256) -> String {
    format!(
        "insufficient funds for gas * price + value: address {} have {have} want {want}",
        sender.to_checksum(None)
    )
}

/// Refuses `tx` when a block at `env` would reject it before charging it gas,
/// apart from its nonce and its sender's code.
fn check_tx(tx: &DecodedTx, env: &Env) -> Result<(), String> {
    // Another package can enable SIP-5 decoding in the same Cargo build.
    #[cfg(not(feature = "pq"))]
    if matches!(tx.tx_type(), 0x70..=0x76) {
        return Err(format!("{:?}", unsupported_type(0, tx)));
    }
    match axion_engine::check_tx(env, tx) {
        Ok(_) => Ok(()),
        Err(InvalidTransaction::CallGasCostMoreThanGasLimit {
            gas_limit,
            initial_gas,
        }) => Err(format!(
            "intrinsic gas too low: have {gas_limit}, want {initial_gas}"
        )),
        Err(InvalidTransaction::TxGasLimitGreaterThanCap { gas_limit, cap }) => Err(format!(
            "transaction gas limit too high (cap: {cap}, tx: {gas_limit})"
        )),
        Err(InvalidTransaction::CreateInitCodeSizeLimit) => Err(format!(
            "max initcode size exceeded: code size {} limit {}",
            tx.input().len(),
            env.cfg().max_initcode_size()
        )),
        Err(InvalidTransaction::GasFloorMoreThanGasLimit {
            gas_floor,
            gas_limit,
        }) => Err(format!(
            "insufficient gas for floor data gas cost: have {gas_limit}, want {gas_floor}"
        )),
        Err(e) => Err(e.to_string()),
    }
}

/// The most `tx` can spend: its gas limit times its fee cap, plus its value.
fn cost(tx: &DecodedTx) -> Result<U256, String> {
    tx.cost()
        .ok_or_else(|| "ethereum transaction cost exceeds 256 bits".into())
}

/// Why the follower refuses transactions sent to it without `--forward`.
const REFUSAL: &str =
    "this node takes no transactions; start it with --forward or --validator-key to take them";

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_consensus::{SignableTransaction, TxEip1559, TxEip7702, TxEnvelope};
    use alloy_primitives::{Signature, TxKind};
    use axion_engine::SpecId;
    use axion_giga::block::Network;
    use axion_state_layout::flat::Write;
    use axion_state_layout::nonce_key;

    fn row(nonce: u64) -> Option<AccountRow> {
        Some(AccountRow {
            nonce: nonce.to_be_bytes(),
            ..AccountRow::default()
        })
    }

    fn rows(address: [u8; 20], row: Option<AccountRow>) -> Accounts {
        Accounts {
            rows: HashMap::from([(address, row)]),
            ..Accounts::default()
        }
    }

    fn with_nonce(nonce: u64) -> FlatState {
        let mut state = FlatState::new();
        let write = Write {
            key: nonce_key(&[1; 20]).to_vec(),
            value: Some(nonce.to_be_bytes().to_vec()),
        };
        state.apply(1, &[write]).unwrap();
        state
    }

    #[test]
    fn pending_admission_ranges_match_a_full_scan() {
        use axion_state_layout::{code_key, registry, storage_key};

        let state = with_nonce(1);
        let registry = registry::REGISTRY.into_array();
        let write = |key, value| Write { key, value };
        let writes = [
            write(nonce_key(&[1; 20]).to_vec(), None),
            write(
                nonce_key(&[2; 20]).to_vec(),
                Some(7u64.to_be_bytes().to_vec()),
            ),
            write(code_key(&[1; 20]).to_vec(), None),
            write(code_key(&[2; 20]).to_vec(), Some(vec![0x60])),
            write(storage_key(&[0; 20], &[0; 32]).to_vec(), Some(vec![1; 32])),
            write(storage_key(&registry, &[0; 32]).to_vec(), Some(vec![2; 32])),
            write(storage_key(&registry, &[255; 32]).to_vec(), None),
            write(
                storage_key(&[255; 20], &[0; 32]).to_vec(),
                Some(vec![3; 32]),
            ),
            // Misc keys inside each selected range must still be ignored.
            write(vec![NONCE_PREFIX], None),
            write(vec![CODE_PREFIX; 22], None),
            write(storage_key(&registry, &[0; 32])[..52].to_vec(), None),
        ];
        let pending = state.view().stage(2, &[("evm", &writes)]).unwrap();
        let mut full = Accounts::default();
        for (key, _, row) in pending.changes() {
            full.add(key, row.as_ref().map(|row| &row.1[..]));
        }
        let selected = Accounts::of(&pending);
        assert_eq!(selected.rows, full.rows);
        assert_eq!(selected.code, full.code);
        assert_eq!(
            selected.rows,
            HashMap::from([([1; 20], None), ([2; 20], row(7))])
        );
        assert_eq!(
            selected.code,
            HashMap::from([([1; 20], Code::None), ([2; 20], Code::Contract)])
        );
        #[cfg(feature = "pq")]
        {
            assert_eq!(selected.registry, full.registry);
            assert_eq!(
                selected.registry,
                HashMap::from([([0; 32], [2; 32]), ([255; 32], [0; 32])])
            );
        }
    }

    #[test]
    fn reads_the_rows_the_last_road_left() {
        let published = Published::new();
        let mut state = with_nonce(1);
        published.reset(&state, 2);
        assert_eq!(published.load().nonce(&[1; 20]).unwrap(), 1);
        for nonce in 2..2 + 2 * LAYERS as u64 {
            published.road(rows([1; 20], row(nonce)), nonce + 1);
        }
        while published.load().layers.len() > 1 {
            published.merge();
        }
        let view = published.load();
        assert_eq!((view.nonce(&[1; 20]).unwrap(), view.next), (33, 34));
        published.road(rows([1; 20], None), 35);
        assert_eq!(published.load().nonce(&[1; 20]).unwrap(), 0);

        // A saved layer is read through until the store holds it.
        let layer = state.freeze();
        published.reset(&state, 35);
        assert_eq!(published.load().nonce(&[1; 20]).unwrap(), 1);
        let saved: Arc<dyn Rows> = with_nonce(5).freeze();
        published.unfreeze(&with_nonce(6).freeze(), saved.clone());
        assert_eq!(published.load().nonce(&[1; 20]).unwrap(), 1);
        published.unfreeze(&layer, saved);
        assert_eq!(published.load().nonce(&[1; 20]).unwrap(), 5);

        // Layers a reset dropped are not merged back.
        published.road(rows([1; 20], row(7)), 36);
        let view = published.load();
        published.reset(&state, 36);
        published.replace(&view, view.merged());
        assert_eq!(published.load().nonce(&[1; 20]).unwrap(), 1);
    }

    #[test]
    fn keeps_the_newest_senders() {
        let senders = Senders::default();
        let per_shard = KEPT_SENDERS / SENDER_SHARDS;
        let hash = |i: usize| {
            let mut hash = [0; 32];
            hash[1..9].copy_from_slice(&(i as u64).to_be_bytes());
            hash
        };
        for i in 0..=per_shard {
            senders.keep(hash(i), [1; 20], 0);
        }
        assert_eq!(senders.take(&hash(0)), None);
        assert_eq!(senders.take(&hash(1)), Some([1; 20]));
        assert_eq!(senders.take(&hash(1)), None);
        let kept = &senders.shard(&hash(0)).admitted;
        assert_eq!(
            (kept.senders.len(), kept.order.len()),
            (per_shard - 1, per_shard)
        );
    }

    #[test]
    fn forwarded_senders_are_consumed_once_without_local_admission() {
        use alloy_eips::eip2718::Encodable2718;

        let raw = tx(21_000, 1, U256::ZERO).tx.encoded_2718();
        let signed = Signed::decode(raw).unwrap();
        let (hash, sender) = (signed.tx().hash, signed.tx().sender);
        let senders = Senders::default();
        senders.keep_forwarded(&signed, 1);
        senders.keep_forwarded(&signed, 1);
        assert!(!senders.knows(&hash));
        assert_eq!(senders.shard(&hash).forwarded.order.len(), 1);
        assert_eq!(senders.take(&hash), Some(sender));
        assert_eq!(senders.take(&hash), None);

        for local_first in [false, true] {
            let senders = Senders::default();
            if local_first {
                senders.keep(hash, sender, 1);
            }
            senders.keep_forwarded(&signed, 1);
            if !local_first {
                senders.keep(hash, sender, 1);
            }
            assert!(senders.knows(&hash));
            assert!(senders.shard(&hash).forwarded.senders.is_empty());
            assert_eq!(senders.take(&hash), Some(sender));
            assert_eq!(senders.take(&hash), None);
        }
    }

    #[test]
    fn forwarded_shard_evicts_only_its_own_senders() {
        let senders = Senders::default();
        let limit = KEPT_FORWARDED_SENDERS / SENDER_SHARDS;
        let hash = |i: usize| {
            let mut hash = [0; 32];
            hash[1..9].copy_from_slice(&(i as u64).to_be_bytes());
            hash
        };
        senders.keep(hash(0), [1; 20], 1);
        let dropped = METRICS.forwarded_senders_dropped.load(Ordering::Relaxed);
        {
            let forwarded = &mut senders.shard(&hash(0)).forwarded;
            for i in 1..=limit + 1 {
                forwarded.keep(hash(i), [2; 20], 1, || METRICS.forwarded_sender_dropped());
            }
            assert_eq!(forwarded.order.len(), limit);
            assert_eq!(forwarded.senders.len(), limit);
        }
        assert!(METRICS.forwarded_senders_dropped.load(Ordering::Relaxed) > dropped);
        assert_eq!(senders.take(&hash(1)), None);
        assert_eq!(senders.take(&hash(2)), Some([2; 20]));
        assert!(senders.knows(&hash(0)));
        assert_eq!(senders.take(&hash(0)), Some([1; 20]));
    }

    #[test]
    fn evicting_an_old_entry_preserves_a_same_road_reinsertion() {
        let mut kept = KeptSenders::<{ 2 * SENDER_SHARDS }>::default();
        let hash = [1; 32];
        kept.keep(hash, [7; 20], 1, || unreachable!());
        kept.senders.remove(&hash).unwrap();
        kept.keep(hash, [7; 20], 1, || unreachable!());
        kept.keep([2; 32], [8; 20], 1, || unreachable!());
        assert_eq!(kept.senders[&hash].0, [7; 20]);
        kept.keep([3; 32], [9; 20], 1, || {});
        assert!(!kept.senders.contains_key(&hash));
    }

    #[test]
    fn keeps_a_hash_kept_twice_once() {
        let senders = Senders::default();
        let hash = |i: usize| {
            let mut hash = [0; 32];
            hash[1..9].copy_from_slice(&(i as u64).to_be_bytes());
            hash
        };
        senders.keep(hash(0), [1; 20], 0);
        senders.keep(hash(0), [1; 20], 0);
        for i in 1..KEPT_SENDERS / SENDER_SHARDS {
            senders.keep(hash(i), [2; 20], 0);
        }
        assert_eq!(senders.take(&hash(0)), Some([1; 20]));
    }

    #[test]
    fn keeps_every_sender_admitted_within_the_kept_roads() {
        let senders = Senders::default();
        let hash = |i: usize| {
            let mut hash = [0; 32];
            hash[..8].copy_from_slice(&i.to_le_bytes());
            hash
        };
        // 1 << 19 senders over 32 roads, all well within KEPT_ROADS.
        for i in 0..1 << 19 {
            senders.keep(hash(i), [1; 20], (i >> 14) as u64);
        }
        assert_eq!(senders.take(&hash(0)), Some([1; 20]));
    }

    #[test]
    fn drops_senders_kept_roads_before() {
        let senders = Senders::default();
        let hash = |i: u8| {
            let mut hash = [0; 32];
            hash[1] = i;
            hash
        };
        senders.keep(hash(0), [1; 20], 10);
        senders.keep(hash(1), [2; 20], 10 + KEPT_ROADS - 1);
        assert_eq!(senders.shard(&hash(0)).admitted.senders.len(), 2);
        senders.keep(hash(2), [3; 20], 10 + KEPT_ROADS);
        assert_eq!(senders.take(&hash(0)), None);
        assert_eq!(senders.take(&hash(1)), Some([2; 20]));
        assert_eq!(senders.take(&hash(2)), Some([3; 20]));
    }

    #[test]
    fn keeps_a_sender_kept_again_after_it_was_taken() {
        let senders = Senders::default();
        let hash = |i: u8| {
            let mut hash = [0; 32];
            hash[1] = i;
            hash
        };
        senders.keep(hash(0), [1; 20], 0);
        assert_eq!(senders.take(&hash(0)), Some([1; 20]));
        senders.keep(hash(0), [2; 20], KEPT_ROADS);
        senders.keep(hash(1), [3; 20], KEPT_ROADS);
        assert_eq!(senders.take(&hash(0)), Some([2; 20]));
    }

    #[test]
    #[ignore = "measures a full cache; run with --ignored --nocapture"]
    fn measures_a_full_cache() {
        let resident_kib = || {
            let status = std::fs::read_to_string("/proc/self/status").unwrap();
            let line = status
                .lines()
                .find_map(|l| l.strip_prefix("VmRSS:"))
                .unwrap();
            line.trim()
                .trim_end_matches("kB")
                .trim()
                .parse::<u64>()
                .unwrap()
        };
        let hash = |i: usize| {
            let mut hash = [0; 32];
            hash[..8].copy_from_slice(&i.to_le_bytes());
            hash
        };
        let before = resident_kib();
        let senders = Senders::default();
        let started = Instant::now();
        for i in 0..2 * KEPT_SENDERS {
            senders.keep(hash(i), [1; 20], 0);
        }
        let kept = started.elapsed();
        let full = resident_kib();
        let started = Instant::now();
        let taken = (KEPT_SENDERS..2 * KEPT_SENDERS)
            .filter(|&i| senders.take(&hash(i)).is_some())
            .count();
        let took = started.elapsed();
        println!(
            "kept {} senders, the first {KEPT_SENDERS} dropped at the cap, at {:.0} ns each; \
             {} MiB more resident; took {taken} at {:.0} ns each",
            2 * KEPT_SENDERS,
            kept.as_nanos() as f64 / (2 * KEPT_SENDERS) as f64,
            (full - before) / 1024,
            took.as_nanos() as f64 / KEPT_SENDERS as f64,
        );
        assert_eq!(taken, KEPT_SENDERS);
    }

    /// A one-thread pool, and what holds it until dropped.
    fn held_pool() -> (Arc<ThreadPool>, mpsc::Sender<()>) {
        let pool = Arc::new(
            rayon::ThreadPoolBuilder::new()
                .num_threads(1)
                .build()
                .unwrap(),
        );
        let (hold, held) = mpsc::channel::<()>();
        pool.spawn(move || _ = held.recv());
        (pool, hold)
    }

    #[test]
    fn refuses_submissions_once_recovering_is_full() {
        for (max, max_bytes) in [(2, usize::MAX), (usize::MAX, 2)] {
            let (pool, hold) = held_pool();
            let recovering = SenderRecovery::bounded(pool, max, max_bytes);
            let (send, decoded) = mpsc::channel();
            let push = |raw| {
                let send = send.clone();
                recovering.push(raw, Box::new(move |tx| _ = send.send(tx.is_ok())))
            };
            assert_eq!(push(vec![1]), Ok(()));
            assert_eq!(push(vec![2]), Ok(()));
            assert_eq!(push(vec![3]), Err(FULL));
            drop(hold);
            assert_eq!(decoded.iter().take(2).collect::<Vec<_>>(), [false, false]);
            assert_eq!(push(vec![4]), Ok(()));
        }
    }

    #[test]
    fn queues_one_job_per_thread() {
        let pool = Arc::new(
            rayon::ThreadPoolBuilder::new()
                .num_threads(2)
                .build()
                .unwrap(),
        );
        let (hold, held) = mpsc::channel::<()>();
        let held = Arc::new(Mutex::new(held));
        for _ in 0..2 {
            let held = held.clone();
            pool.spawn(move || _ = held.lock().unwrap().recv());
        }
        let recovering = SenderRecovery::bounded(pool, usize::MAX, usize::MAX);
        for i in 0..10 {
            recovering.push(vec![i], Box::new(|_| {})).unwrap();
        }
        let queued = || recovering.shared.lock().queued;
        while queued() < 2 {
            thread::yield_now();
        }
        thread::sleep(std::time::Duration::from_millis(10));
        assert_eq!(queued(), 2);
        drop(hold);
    }

    #[test]
    fn recovers_roads_before_waiting_submissions() {
        let (pool, hold) = held_pool();
        let recovering = SenderRecovery::bounded(pool, usize::MAX, usize::MAX);
        let (send, order) = mpsc::channel();
        for i in 0..4 {
            let send = send.clone();
            let done = move |_| {
                if i == 0 {
                    let send = send.clone();
                    rayon::spawn(move || _ = send.send(u8::MAX));
                }
                _ = send.send(i);
            };
            recovering.push(vec![i], Box::new(done)).unwrap();
        }
        drop(hold);
        assert_eq!(
            order.iter().take(5).collect::<Vec<_>>(),
            [0, u8::MAX, 1, 2, 3]
        );
    }

    const SENDER: Address = Address::repeat_byte(0xaa);

    fn admission(alloc: Option<Alloc>) -> Gate {
        Gate {
            evm: Network::giga_testnet_0(1).evm,
            gas_limit: u64::MAX,
            alloc: alloc.map(Arc::new),
            validator: None,
            routes: Arc::default(),
            published: Published::new(),
            senders: Arc::default(),
            recovering: SenderRecovery::new(Arc::new(
                rayon::ThreadPoolBuilder::new().build().unwrap(),
            )),
        }
    }

    fn view(next: u64, balance: Option<u64>) -> View {
        let row = balance.map(|balance| AccountRow {
            balance: U256::from(balance).to_be_bytes(),
            nonce: [0; 8],
            code_hash: [0; 32],
        });
        View {
            next,
            base: None,
            layers: vec![Arc::new(rows(SENDER.into_array(), row))],
            #[cfg(feature = "pq")]
            params: OnceLock::new(),
        }
    }

    // Chapter 05's "batch transaction 1" vector.
    const SIP5_MEMBER: &[u8] = &alloy_primitives::hex!(
        "74f84a830ae3f306843b9aca008477359400830186a094111111111111111111"
        "11111111111111111111110184deadbeefc0c09449b66a8630f42d1dd135e1af"
        "6186aa432137c7ea0905030180"
    );

    #[cfg(feature = "pq")]
    #[test]
    fn only_classical_transactions_use_the_sender_cache() {
        let senders = Senders::default();
        let classical = tx(21_000, 1, U256::ZERO);
        let pq = axion_evm_tx::decode(SIP5_MEMBER).unwrap();
        senders.keep_recovered(&pq, 1);
        assert!(!senders.knows(&pq.hash));
        assert!(senders.shard(&pq.hash).admitted.order.is_empty());
        let signed = Signed::decode(SIP5_MEMBER.to_vec()).unwrap();
        senders.keep_forwarded(&signed, 1);
        assert!(senders.shard(&pq.hash).forwarded.order.is_empty());
        assert_eq!(senders.take(&pq.hash), None);

        senders.keep_recovered(&classical, 1);
        assert_eq!(senders.take(&classical.hash), Some(classical.sender));
    }

    #[cfg(not(feature = "pq"))]
    #[test]
    fn classical_admission_refuses_a_sip5_batch_member() {
        match axion_evm_tx::decode(SIP5_MEMBER) {
            Err(e) => assert!(e.to_string().contains("--features pq"), "{e}"),
            Ok(tx) => {
                assert_eq!(
                    check_tx(&tx, &env(SpecId::AMSTERDAM)),
                    Err(format!("{:?}", unsupported_type(0, &tx)))
                );
            }
        }
    }

    fn decoded(tx: TxEnvelope) -> DecodedTx {
        DecodedTx::classical([0; 32], SENDER.into_array(), tx)
    }

    fn tx(gas_limit: u64, max_fee_per_gas: u128, value: U256) -> DecodedTx {
        let tx = TxEip1559 {
            gas_limit,
            max_fee_per_gas,
            to: TxKind::Call(Address::ZERO),
            value,
            ..Default::default()
        };
        decoded(tx.into_signed(Signature::test_signature()).into())
    }

    #[cfg(feature = "pq")]
    #[test]
    fn legacy_gas_price_counts_as_both_replacement_caps() {
        let mut signed = tx(21_000, 11, U256::ZERO);
        assert_eq!(
            fees(&signed),
            Fees {
                tip: U256::ZERO,
                cap: U256::from(11),
            }
        );
        let legacy = alloy_consensus::TxLegacy {
            gas_price: 11,
            ..Default::default()
        };
        signed.tx = TxEnvelope::Legacy(legacy.into_signed(Signature::test_signature()));
        let want = fees(&signed);
        assert_eq!(
            want,
            Fees {
                tip: U256::from(11),
                cap: U256::from(11),
            }
        );
        assert_eq!(
            replacement_refusal(Refused::Underpriced { want }),
            "replacement transaction underpriced: every transaction needs maxPriorityFeePerGas 11 and maxFeePerGas 11"
        );
    }

    #[test]
    fn wide_fee_cost_uses_256_bit_fee_cap() {
        let raw = alloy_primitives::hex!("02f876830ae3f380019101000000000000000000000000000000008252089400000000000000000000000000000000000000a10180c080a0b148ebe446041ceff8739d1d99982d723762ca02f37bb55711e548644534fc74a0715ee9103d4129acf0ad9fe2c77a1a79345f443a08973127b44de69d4c71a1f2");
        let mut wide = axion_evm_tx::decode(&raw).unwrap();
        assert_eq!(
            cost(&wide).unwrap(),
            U256::from(21_000u64) * (U256::ONE << 128) + U256::ONE
        );
        #[cfg(feature = "pq")]
        assert_eq!(
            fees(&wide),
            Fees {
                tip: U256::ONE,
                cap: U256::ONE << 128,
            }
        );

        wide.wide = Some(Box::new(axion_evm_tx::WideFees {
            fee_cap: U256::MAX,
            tip_cap: Some(U256::ONE),
        }));
        assert!(cost(&wide).is_err());
    }

    #[test]
    fn refuses_gas_below_intrinsic_gas_or_the_calldata_floor() {
        let to = TxKind::Call(Address::ZERO);
        // 100 non-zero bytes cost 21_000+16*100 intrinsic gas and a
        // 21_000+10*4*100 calldata floor.
        let calldata = vec![0xff; 100];
        for (gas_limit, kind, input, refusal) in [
            (
                20_999,
                to,
                vec![],
                Some("intrinsic gas too low: have 20999, want 21000"),
            ),
            (21_000, to, vec![], None),
            (
                52_999,
                TxKind::Create,
                vec![],
                Some("intrinsic gas too low: have 52999, want 53000"),
            ),
            (53_000, TxKind::Create, vec![], None),
            (
                24_999,
                to,
                calldata.clone(),
                Some("insufficient gas for floor data gas cost: have 24999, want 25000"),
            ),
            (25_000, to, calldata, None),
        ] {
            let tx = TxEip1559 {
                gas_limit,
                to: kind,
                input: input.into(),
                ..Default::default()
            };
            let tx = decoded(tx.into_signed(Signature::test_signature()).into());
            assert_eq!(
                check_tx(&tx, &env(SpecId::AMSTERDAM)),
                refusal.map_or(Ok(()), |r| Err(r.into())),
                "gas limit {gas_limit}"
            );
        }
    }

    fn env(spec: SpecId) -> Env {
        Env {
            chain_id: 713_715,
            spec,
            number: 0,
            timestamp: 0,
            time_nanos: 0,
            gas_limit: 30_000_000,
            coinbase: Address::ZERO,
            base_fee: U256::ZERO,
            prevrandao: B256::ZERO,
            parent_hash: B256::ZERO,
            epoch: None,
            closing_epoch: None,
        }
    }

    #[test]
    fn refuses_what_execution_rejects_before_charging_gas() {
        let eip1559 = |tx: TxEip1559| decoded(tx.into_signed(Signature::test_signature()).into());
        let base = TxEip1559 {
            gas_limit: 21_000,
            max_fee_per_gas: 2,
            max_priority_fee_per_gas: 1,
            to: TxKind::Call(Address::ZERO),
            ..Default::default()
        };
        let env = env(SpecId::AMSTERDAM);
        assert_eq!(check_tx(&eip1559(base.clone()), &env), Ok(()));
        let tip_above_cap = TxEip1559 {
            max_priority_fee_per_gas: 3,
            ..base.clone()
        };
        let above_block = TxEip1559 {
            gas_limit: env.gas_limit + 1,
            ..base.clone()
        };
        let large_initcode = TxEip1559 {
            gas_limit: env.gas_limit,
            to: TxKind::Create,
            input: vec![0; 49_153].into(),
            ..base.clone()
        };
        let no_authorizations = TxEip7702 {
            gas_limit: 100_000,
            max_fee_per_gas: 2,
            to: Address::ZERO,
            ..Default::default()
        };
        for tx in [
            eip1559(tip_above_cap),
            eip1559(above_block),
            eip1559(large_initcode),
            decoded(
                no_authorizations
                    .into_signed(Signature::test_signature())
                    .into(),
            ),
        ] {
            assert!(check_tx(&tx, &env).is_err(), "{:?}", tx.tx);
        }
    }

    #[test]
    fn tells_a_delegation_from_contract_code() {
        let row = |code: &[u8]| [&[0; 9][..], code].concat();
        assert_eq!(Code::of(&row(&[])), Code::None);
        let delegation = [&[0xef, 0x01, 0x00][..], &[7; 20]].concat();
        assert_eq!(Code::of(&row(&delegation)), Code::Delegation);
        assert_eq!(Code::of(&row(&[0x60])), Code::Contract);
        assert_eq!(Code::of(&row(&delegation[..22])), Code::Contract);
    }

    #[test]
    fn refuses_gas_above_the_cap_or_initcode_above_the_limit() {
        let to = TxKind::Call(Address::ZERO);
        for (gas_limit, kind, len, refusal) in [
            (16_777_216, to, 0, None),
            (
                16_777_217,
                to,
                0,
                Some("transaction gas limit too high (cap: 16777216, tx: 16777217)"),
            ),
            (16_000_000, TxKind::Create, 131_072, None),
            (
                16_000_000,
                TxKind::Create,
                131_073,
                Some("max initcode size exceeded: code size 131073 limit 131072"),
            ),
            (16_000_000, to, 131_073, None),
        ] {
            let tx = TxEip1559 {
                gas_limit,
                to: kind,
                input: vec![0; len].into(),
                ..Default::default()
            };
            let tx = decoded(tx.into_signed(Signature::test_signature()).into());
            assert_eq!(
                check_tx(&tx, &env(SpecId::AMSTERDAM)),
                refusal.map_or(Ok(()), |r| Err(r.into())),
                "gas limit {gas_limit}, input {len}"
            );
        }
    }

    #[test]
    fn costs_gas_times_fee_cap_plus_value() {
        assert_eq!(cost(&tx(21_000, 3, U256::from(5))), Ok(U256::from(63_005)));
        assert_eq!(
            cost(&tx(u64::MAX, u128::MAX, U256::MAX)),
            Err("ethereum transaction cost exceeds 256 bits".into())
        );
    }

    #[test]
    fn reads_the_balance_a_sender_pays_from() {
        let gate = admission(None);
        let balance = |view: &View, address| gate.balance_in(view, address).unwrap();
        assert_eq!(balance(&view(9, Some(63_005)), SENDER), U256::from(63_005));
        assert_eq!(balance(&view(9, None), SENDER), U256::ZERO);
        assert_eq!(
            insufficient_funds(SENDER, U256::from(63_004), U256::from(63_005)),
            format!(
                "insufficient funds for gas * price + value: address {} have 63004 want 63005",
                SENDER.to_checksum(None)
            )
        );
    }

    #[test]
    fn pays_from_the_alloc_until_its_road_executes() {
        let alloc = Alloc::from_balances(3, vec![(SENDER, U256::from(100))]);
        let gate = admission(Some(alloc));
        let balance = |view: &View, address| gate.balance_in(view, address).unwrap();
        let absent = |next| view(next, None);
        assert_eq!(balance(&absent(3), SENDER), U256::from(100));
        assert_eq!(balance(&absent(3), Address::ZERO), U256::ZERO);
        assert_eq!(balance(&absent(4), SENDER), U256::ZERO);
        assert_eq!(balance(&view(4, Some(0)), SENDER), U256::ZERO);
    }

    #[test]
    fn admission_uses_published_timestamp_for_fork_schedule() {
        let mut gate = admission(None);
        gate.evm.forks = axion_executor::ForkSchedule {
            osaka_time: Some(1_000),
            sei_amsterdam_time: Some(2_000),
        };
        gate.gas_limit = 30_000_000;

        let env_before = gate.env();
        assert_eq!(env_before.spec, SpecId::PRAGUE);
        assert_eq!(env_before.timestamp, 0);

        let high_gas = decoded(
            TxEip1559 {
                chain_id: gate.evm.chain_id,
                gas_limit: 20_000_000,
                to: TxKind::Call(Address::repeat_byte(0xaa)),
                ..Default::default()
            }
            .into_signed(Signature::test_signature())
            .into(),
        );
        assert_eq!(check_tx(&high_gas, &env_before), Ok(()));

        gate.published.set_timestamp(1_000);
        let env_osaka = gate.env();
        assert_eq!(env_osaka.spec, SpecId::OSAKA);
        assert!(check_tx(&high_gas, &env_osaka).is_err());

        gate.published.set_timestamp(2_000);
        assert_eq!(gate.env().spec, SpecId::AMSTERDAM);

        gate.evm.forks = axion_executor::ForkSchedule::AMSTERDAM_AT_GENESIS;
        gate.published.set_timestamp(0);
        assert_eq!(gate.env().spec, SpecId::AMSTERDAM);
    }
}
