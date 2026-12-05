//! Admits transactions and reads the head state's nonces and balances from
//! a view published after each road, so none of them waits for the chain
//! while it extends or saves.

use std::collections::{HashMap, VecDeque};
use std::iter;
use std::panic;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::mpsc::{self, SyncSender};
use std::sync::{Arc, Condvar, LazyLock, Mutex, MutexGuard, PoisonError, RwLock, RwLockWriteGuard};
use std::thread;
use std::time::Instant;

use alloy_primitives::{keccak256, Address, B256, U256};
use rayon::ThreadPool;
use seth_engine::{Cfg, Env, InvalidTransaction, PreState};
use seth_executor::{
    AccountInfo, Auth, Bytecode, ChainSpec, DecodedTx, FlatState, Layer, Pending, Rows, Signed,
    StateReadError,
};
use seth_giga::autobahn::Alloc;
use seth_giga::block::{admission_base_fee, scheduled_base_fees};
use seth_pq::session;
use seth_rpc::Decoded;
use seth_state_layout::flat::{self, AccountRow};
use seth_state_layout::{CODE_PREFIX, NONCE_PREFIX, STORAGE_PREFIX};
use seth_validator::mac::Refused as MacRefused;
use seth_validator::mempool::{Refused, Tx, MAX_SENDER_TXS};
use seth_validator::node::Node;
use seth_validator::stats::Actor;

use crate::metrics::METRICS;
use crate::priority;
use crate::{Routes, REFUSAL};

/// Layers past which a view's layers are merged into one.
const LAYERS: usize = 16;

/// The physical key of an account row, before its address.
const ACCOUNT: [u8; 5] = [b'e', b'v', b'm', b'/', NONCE_PREFIX];
/// The physical key of a code row, before its address.
const CODE: [u8; 5] = [b'e', b'v', b'm', b'/', CODE_PREFIX];
/// The prefix of the row keys of the SIP-5 registry's storage.
const REGISTRY: [u8; 25] = {
    let mut key = [0; 25];
    let prefix = [b'e', b'v', b'm', b'/', STORAGE_PREFIX];
    let address = seth_pq::registry::REGISTRY.into_array();
    let mut i = 0;
    while i < 25 {
        key[i] = if i < 5 { prefix[i] } else { address[i - 5] };
        i += 1;
    }
    key
};

/// How many roads of this node's own progress [`Senders`] keeps an admitted
/// sender for, so a node that falls behind keeps them until it catches up.
const KEPT_ROADS: u64 = 1 << 12;
/// How many senders [`Senders`] keeps at most, however recent: about 70 s of
/// one validator's admissions at 15k transactions a second.
const KEPT_SENDERS: usize = 1 << 20;
/// How many locks [`Senders`] spreads its senders across.
const SENDER_SHARDS: usize = 16;

/// The most submissions waiting for their senders to be recovered: about two
/// seconds at 100k submissions a second.
const MAX_RECOVERING: usize = 200_000;
/// The most bytes of submissions waiting for their senders to be recovered.
const MAX_RECOVERING_BYTES: usize = 256 << 20;
/// The refusal of a transaction admission has no room for.
const FULL: &str = "the lane's mempool cannot take it";

/// The senders of transactions this node admitted, by transaction hash, so
/// decoding a road that holds them need not recover them again.
pub struct Senders {
    shards: [Mutex<KeptSenders>; SENDER_SHARDS],
}

#[derive(Default)]
struct KeptSenders {
    /// The senders kept, by hash, with the road each was kept at.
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
    /// Keeps `sender` for `hash`, admitted when this node had reached `road`,
    /// and drops the senders kept [`KEPT_ROADS`] roads before it, or the
    /// oldest once the shard holds its share of [`KEPT_SENDERS`].
    pub fn keep(&self, hash: [u8; 32], sender: [u8; 20], road: u64) {
        let mut kept = self.shard(&hash);
        if kept.senders.contains_key(&hash) {
            return;
        }
        while let Some(&(oldest, kept_at)) = kept.order.front() {
            let full = kept.order.len() >= KEPT_SENDERS / SENDER_SHARDS;
            if !full && kept_at.saturating_add(KEPT_ROADS) > road {
                break;
            }
            kept.order.pop_front();
            // A hash taken and kept again has a newer entry behind this one.
            if kept
                .senders
                .get(&oldest)
                .is_some_and(|&(_, at)| at == kept_at)
            {
                kept.senders.remove(&oldest);
                METRICS.sender_dropped();
            }
        }
        kept.senders.insert(hash, (sender, road));
        kept.order.push_back((hash, road));
    }

    /// The sender kept for `hash`, which it forgets.
    pub fn take(&self, hash: &[u8; 32]) -> Option<[u8; 20]> {
        let sender = self
            .shard(hash)
            .senders
            .remove(hash)
            .map(|(sender, _)| sender);
        if sender.is_some() {
            METRICS.sender_taken();
        }
        sender
    }

    /// Whether a sender is kept for `hash`.
    fn knows(&self, hash: &[u8; 32]) -> bool {
        self.shard(hash).senders.contains_key(hash)
    }

    fn shard(&self, hash: &[u8; 32]) -> std::sync::MutexGuard<'_, KeptSenders> {
        let shard = &self.shards[usize::from(hash[0]) % SENDER_SHARDS];
        shard.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The account and code rows some state changes, by address.
#[derive(Default)]
pub struct Accounts {
    /// `None` for a deleted row.
    rows: HashMap<[u8; 20], Option<AccountRow>>,
    /// The code each address holds.
    code: HashMap<[u8; 20], Code>,
    /// The slots of the SIP-5 registry.
    registry: HashMap<[u8; 32], U256>,
}

impl Accounts {
    /// The account and code rows `pending` changes.
    pub fn of(pending: &Pending) -> Self {
        let mut accounts = Self::default();
        for (key, _, row) in pending.changes() {
            accounts.add(key, row.as_ref().map(|row| &row.1[..]));
        }
        accounts
    }

    fn add(&mut self, key: &[u8], value: Option<&[u8]>) {
        if let Some(address) = address(key, &ACCOUNT) {
            self.rows.insert(address, value.and_then(AccountRow::parse));
        } else if let Some(address) = address(key, &CODE) {
            self.code
                .insert(address, value.map_or(Code::None, Code::of));
        } else if let Some(slot) = key.strip_prefix(&REGISTRY[..]) {
            if let Ok(slot) = slot.try_into() {
                self.registry
                    .insert(slot, value.map_or(U256::ZERO, slot_value));
            }
        }
    }
}

/// What a storage row holds after its 9-byte header.
fn slot_value(row: &[u8]) -> U256 {
    row.get(9..)
        .and_then(U256::try_from_be_slice)
        .unwrap_or_default()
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
}

impl View {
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

    /// A slot of the SIP-5 registry.
    fn registry(&self, slot: U256) -> Result<U256, StateReadError> {
        let slot = slot.to_be_bytes();
        let layers = self.layers.iter().rev();
        if let Some(value) = layers.flat_map(|l| l.registry.get(&slot)).next() {
            return Ok(*value);
        }
        let key = flat::storage_row_key(&seth_pq::registry::REGISTRY.into_array(), &slot);
        Ok(self
            .base_row(&key)?
            .as_deref()
            .map_or(U256::ZERO, slot_value))
    }

    fn merged(&self) -> Accounts {
        let mut merged = Accounts::default();
        for layer in &self.layers {
            merged.rows.extend(&layer.rows);
            merged.code.extend(&layer.code);
            merged.registry.extend(&layer.registry);
        }
        merged
    }
}

/// What SIP-5 authorization reads of a view: accounts without their code,
/// and the registry's storage.
struct Bindings<'a>(&'a View);

impl PreState for Bindings<'_> {
    fn account(&self, address: Address) -> Result<Option<AccountInfo>, StateReadError> {
        let row = self.0.account(address.as_ref())?;
        Ok(row.map(|row| AccountInfo {
            balance: U256::from_be_bytes(row.balance),
            nonce: u64::from_be_bytes(row.nonce),
            code_hash: B256::from(row.code_hash),
            ..AccountInfo::default()
        }))
    }

    fn storage(&self, address: Address, slot: U256) -> Result<U256, StateReadError> {
        if address != seth_pq::registry::REGISTRY {
            return Err(StateReadError::new(
                "admission reads only the registry's storage",
            ));
        }
        self.0.registry(slot)
    }

    fn code_by_hash(&self, _: B256) -> Result<Bytecode, StateReadError> {
        Err(StateReadError::new("admission reads no code"))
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
    base_fee: AtomicU64,
}

impl Published {
    /// An empty view, with a thread that merges its layers off the chain
    /// lock until it is dropped.
    pub fn new() -> Arc<Self> {
        let (merge, woken) = mpsc::sync_channel(1);
        let published = Arc::new(Self {
            view: RwLock::default(),
            merge,
            base_fee: AtomicU64::new(0),
        });
        let weak = Arc::downgrade(&published);
        thread::Builder::new()
            .name("seth-admission-merge".into())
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
        // A cursor that cannot be read refuses fee caps below u64::MAX until the next road.
        let base_fee = scheduled_base_fees(state.view())
            .map_or(u64::MAX, |fees| admission_base_fee(&fees).saturating_to());
        self.set_base_fee(base_fee);
        let mut accounts = Accounts::default();
        for (key, row) in state.changes() {
            accounts.add(key, row.map(|row| &row.1[..]));
        }
        *self.write() = Arc::new(View {
            next,
            base: state.base().cloned(),
            layers: vec![Arc::new(accounts)],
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
        });
    }

    pub fn set_base_fee(&self, base_fee: u64) {
        self.base_fee.store(base_fee, Relaxed);
    }

    fn base_fee(&self) -> u64 {
        self.base_fee.load(Relaxed)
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
        });
    }
}

/// The chain's [`seth_rpc::Admission`].
pub struct Gate {
    pub evm: ChainSpec,
    /// The gas limit of every block.
    pub gas_limit: u64,
    pub missing_account_balance: Option<U256>,
    pub alloc: Option<Arc<Alloc>>,
    pub validator: Option<Arc<Node>>,
    pub routes: Arc<Routes>,
    pub published: Arc<Published>,
    pub senders: Arc<Senders>,
    pub recovering: Arc<Recovering>,
}

/// The commitments this node took for its lane of late, so that it carries
/// one a sender and sequence number before the first is in the state.
#[derive(Default)]
struct Committed(Mutex<HashMap<(Address, u32, u32), u64>>);

static COMMITTED: LazyLock<Committed> = LazyLock::new(Committed::default);

impl Committed {
    /// How many blocks a commitment taken is remembered for.
    const KEPT: u64 = 64;

    /// Whether this is the first commitment of `sender` to `seq` of its
    /// session `sid` taken since the block before `next`, less
    /// [`Self::KEPT`].
    fn first(&self, sender: Address, sid: u32, seq: u32, next: u64) -> bool {
        let mut taken = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if taken.len() >= 1 << 20 {
            taken.retain(|_, at| *at + Self::KEPT > next);
        }
        match taken.get(&(sender, sid, seq)) {
            Some(at) if *at + Self::KEPT > next => false,
            _ => {
                taken.insert((sender, sid, seq), next);
                true
            }
        }
    }
}

/// Submitted transactions waiting for their senders to be recovered on the
/// bulk-priority pool that recovers the senders of roads. Each pool job
/// recovers one submission, and at most one job per thread waits in the pool,
/// so a road waits behind at most one submission on each thread, whether its
/// own work is queued behind them or a thread waiting inside it takes one.
pub struct Recovering {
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

impl Recovering {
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
        priority::spawn("seth-admission-recover", move || handing.hand());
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

impl Drop for Recovering {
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

impl seth_rpc::Admission for Gate {
    fn refusal(&self) -> Option<&'static str> {
        self.validator.is_none().then_some(REFUSAL)
    }

    fn owner(&self, sender: &[u8; 20]) -> Option<String> {
        let owner = self.validator.as_ref()?.evm_shard(sender)?;
        self.routes.get(&owner).cloned()
    }

    fn submit(&self, raw: Vec<u8>, started: Instant) -> Result<[u8; 32], String> {
        counted(started, || {
            let node = self.validator.as_ref().ok_or(REFUSAL)?;
            let base_fee = self.published.base_fee();
            let tx =
                seth_executor::admit(&raw, &self.evm, base_fee).map_err(|e| format!("{e:?}"))?;
            self.pool(node, raw, tx)
        })
    }

    fn submit_signed(&self, tx: Signed, started: Instant) -> Result<[u8; 32], String> {
        counted(started, || {
            let node = self.validator.as_ref().ok_or(REFUSAL)?;
            let (raw, tx) = tx.into_parts();
            let base_fee = self.published.base_fee();
            let tx = seth_executor::admit_decoded(tx, &self.evm, base_fee)
                .map_err(|e| format!("{e:?}"))?;
            self.pool(node, raw, tx)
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

    fn session_key(&self, sender: &[u8; 20]) -> Option<([u8; 32], [u8; 32])> {
        let node = self.validator.as_ref()?;
        Some((node.consensus_key(), node.session_admission_key(sender)))
    }
}

impl Gate {
    /// The context of the next block, as far as admission checks a
    /// transaction against it.
    fn env(&self) -> Env {
        Env {
            chain_id: self.evm.chain_id,
            spec: self.evm.spec,
            number: 0,
            timestamp: 0,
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

    /// Refuses `tx` if the next block would not take it as authorized.
    fn authorized(&self, tx: &DecodedTx) -> Result<(), String> {
        let view = self.published.load();
        let refused = seth_executor::authorize(&self.evm, view.next, tx, &Bindings(&view))
            .map_err(|_| "reading the state database")?;
        refused.map_or(Ok(()), |reject| Err(format!("unauthorized: {reject:?}")))
    }

    /// Has the committee check the tags of `tx`, which nothing puts in this
    /// node's pool: a bundle carries it to the lane.
    fn certify(&self, node: &Node, mut tx: DecodedTx) -> Result<[u8; 32], String> {
        let Auth::Mac(mac) = &mut tx.auth else {
            unreachable!("only MAC transactions are certified");
        };
        let tags = std::mem::take(&mut mac.tags);
        self.authorized(&tx)?;
        let certifier = node.mac().ok_or("this network has no MAC fast path")?;
        let view = self.published.load();
        let sender = Address::from(tx.sender);
        let nonce = view
            .nonce(&tx.sender)
            .map_err(|_| "reading the state database")?;
        let balance = self
            .balance_in(&view, sender)
            .map_err(|_| "reading the state database")?;
        let want = cost(&tx)?;
        if balance < want {
            return Err(insufficient_funds(sender, balance, want));
        }
        let (hash, got) = (tx.hash, tx.nonce());
        let Auth::Mac(mut mac) = tx.auth else {
            unreachable!("only MAC transactions are certified");
        };
        mac.tags = tags;
        certifier
            .submit(*mac, nonce)
            .map_err(|refused| match refused {
                MacRefused::Full => FULL.into(),
                MacRefused::Tag => "unauthorized: wrong MAC tag".into(),
                MacRefused::Nonce { want } => format!("bad nonce: got {got}, want {want}"),
            })?;
        Ok(hash)
    }

    /// Queues a session commitment or reveal for `node`'s lane if the next
    /// block would take it: no lane carries one that does nothing.
    fn session(&self, node: &Node, mut raw: Vec<u8>, tx: &DecodedTx) -> Result<[u8; 32], String> {
        let view = self.published.load();
        let registry = |slot: U256| view.registry(slot);
        // Without what the block expires first, which costs a block's
        // commitments to work out: one taken for a number about to close
        // is dropped when its lane is executed.
        let (pq, chain_id) = (&self.evm.pq, self.evm.chain_id);
        let mut block = session::Block::unexpired(pq, chain_id, view.next, &registry)
            .map_err(|_| "reading the state database")?;
        let refused = |reject: session::Reject| format!("unauthorized: {reject:?}");
        let gas = match &tx.auth {
            Auth::Commit(commit) => {
                // Only the sender has the key of this tag, so nobody else
                // fills the lane's budget with its numbers.
                let (carried, tag) = session::submitted(&raw).ok_or("no admission tag")?;
                let key = node.session_admission_key(&tx.sender);
                if session::admission_tag(&key, carried) != tag {
                    return Err("unauthorized: wrong admission tag".into());
                }
                let commit = session::Commit {
                    lane: node.session_lane(),
                    ..**commit
                };
                let taken = block.commit(&commit);
                let sid = taken
                    .map_err(|_| "reading the state database")?
                    .map_err(refused)?;
                if !COMMITTED.first(commit.sender, sid, commit.seq, view.next) {
                    return Err(refused(session::Reject::Duplicate));
                }
                raw.truncate(session::COMMIT_LEN);
                0
            }
            Auth::Reveal(reveal) => {
                let run = block.reveal(reveal);
                let run = run
                    .map_err(|_| "reading the state database")?
                    .map_err(refused)?;
                let gas = |body: &session::Revealed| {
                    session::Body::decode(&body.body).map_or(0, |body| body.fees.gas_limit)
                };
                run.iter().map(gas).fold(0u64, u64::saturating_add)
            }
            _ => return Err("a revealed body is not submitted".into()),
        };
        let hash = keccak256(&raw).0;
        match node.submit_session(raw, gas) {
            true => Ok(hash),
            false => Err(FULL.into()),
        }
    }

    /// Puts `tx`, which is `raw` checked for this node's lane, in `node`'s pool.
    fn pool(&self, node: &Node, raw: Vec<u8>, tx: DecodedTx) -> Result<[u8; 32], String> {
        if matches!(
            tx.auth,
            Auth::Commit(_) | Auth::Reveal(_) | Auth::Session(..)
        ) {
            return self.session(node, raw, &tx);
        }
        check_tx(&tx, &self.env())?;
        match tx.auth {
            Auth::Classical => {}
            Auth::Mac(_) => return self.certify(node, tx),
            _ => self.authorized(&tx)?,
        }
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
            };
            let nonce = view
                .nonce(&tx.sender)
                .map_err(|_| "reading the state database")?;
            match node.submit(pending, nonce, balance, view.next) {
                Ok(()) => {
                    self.senders.keep(tx.hash, tx.sender, view.next);
                    return Ok(tx.hash);
                }
                Err(Refused::Stale) => {}
                // A sender is kept until a road's decode takes it, which
                // covers the pool and the lane blocks not yet executed.
                Err(Refused::Nonce { want })
                    if tx.nonce() < want && self.senders.knows(&tx.hash) =>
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
            _ => self.missing_account_balance,
        };
        Ok(absent.unwrap_or(U256::ZERO))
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
    match seth_engine::check_tx(env, tx) {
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
    (U256::from(tx.gas_limit()) * U256::from(tx.max_fee_per_gas()))
        .checked_add(tx.value())
        .ok_or_else(|| "ethereum transaction cost exceeds 256 bits".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_consensus::{SignableTransaction, TxEip1559, TxEip7702, TxEnvelope};
    use alloy_primitives::{Signature, TxKind};
    use seth_engine::SpecId;
    use seth_giga::block::Network;
    use seth_state_layout::flat::Write;
    use seth_state_layout::nonce_key;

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
            hash[1..9].copy_from_slice(&i.to_be_bytes());
            hash
        };
        for i in 0..=per_shard {
            senders.keep(hash(i), [1; 20], 0);
        }
        assert_eq!(senders.take(&hash(0)), None);
        assert_eq!(senders.take(&hash(1)), Some([1; 20]));
        assert_eq!(senders.take(&hash(1)), None);
        let kept = senders.shard(&hash(0));
        assert_eq!(
            (kept.senders.len(), kept.order.len()),
            (per_shard - 1, per_shard)
        );
    }

    #[test]
    fn keeps_a_hash_kept_twice_once() {
        let senders = Senders::default();
        let hash = |i: usize| {
            let mut hash = [0; 32];
            hash[1..9].copy_from_slice(&i.to_be_bytes());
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
        assert_eq!(senders.shard(&hash(0)).senders.len(), 2);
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
            let recovering = Recovering::bounded(pool, max, max_bytes);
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
        let recovering = Recovering::bounded(pool, usize::MAX, usize::MAX);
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
        let recovering = Recovering::bounded(pool, usize::MAX, usize::MAX);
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

    fn admission(alloc: Option<Alloc>, missing_account_balance: Option<U256>) -> Gate {
        Gate {
            evm: Network::giga_testnet_0(1).evm,
            gas_limit: u64::MAX,
            missing_account_balance,
            alloc: alloc.map(Arc::new),
            validator: None,
            routes: Arc::default(),
            published: Published::new(),
            senders: Arc::default(),
            recovering: Recovering::new(Arc::new(rayon::ThreadPoolBuilder::new().build().unwrap())),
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
        }
    }

    fn tx(gas_limit: u64, max_fee_per_gas: u128, value: U256) -> DecodedTx {
        let tx = TxEip1559 {
            gas_limit,
            max_fee_per_gas,
            to: TxKind::Call(Address::ZERO),
            value,
            ..Default::default()
        };
        DecodedTx {
            hash: [0; 32],
            sender: SENDER.into_array(),
            tx: TxEnvelope::Eip1559(tx.into_signed(Signature::test_signature())),
            auth: seth_executor::Auth::Classical,
        }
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
            let tx = DecodedTx {
                hash: [0; 32],
                sender: SENDER.into_array(),
                tx: TxEnvelope::Eip1559(tx.into_signed(Signature::test_signature())),
                auth: seth_executor::Auth::Classical,
            };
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
            base_fee: 0,
            prevrandao: B256::ZERO,
            parent_hash: B256::ZERO,
            epoch: None,
            closing_epoch: None,
        }
    }

    #[test]
    fn refuses_what_execution_rejects_before_charging_gas() {
        let decoded = |tx: TxEnvelope| DecodedTx {
            hash: [0; 32],
            sender: SENDER.into_array(),
            tx,
            auth: seth_executor::Auth::Classical,
        };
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
            let tx = DecodedTx {
                hash: [0; 32],
                sender: SENDER.into_array(),
                tx: TxEnvelope::Eip1559(tx.into_signed(Signature::test_signature())),
                auth: seth_executor::Auth::Classical,
            };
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
        let gate = admission(None, None);
        let balance = |view: &View, address| gate.balance_in(view, address).unwrap();
        assert_eq!(balance(&view(9, Some(63_005)), SENDER), U256::from(63_005));
        assert_eq!(balance(&view(9, None), SENDER), U256::ZERO);
        let funded = admission(None, Some(U256::from(1) << 200));
        let funded = funded.balance_in(&view(9, None), SENDER).unwrap();
        assert_eq!(funded, U256::from(1) << 200);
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
        let gate = admission(Some(alloc), Some(U256::from(1) << 200));
        let balance = |view: &View, address| gate.balance_in(view, address).unwrap();
        let absent = |next| view(next, None);
        assert_eq!(balance(&absent(3), SENDER), U256::from(100));
        assert_eq!(balance(&absent(3), Address::ZERO), U256::ZERO);
        assert_eq!(balance(&absent(4), SENDER), U256::from(1) << 200);
        assert_eq!(balance(&view(4, Some(0)), SENDER), U256::ZERO);
    }

    #[test]
    fn takes_a_number_once_a_session() {
        let (taken, sender) = (Committed::default(), Address::repeat_byte(7));
        assert!(taken.first(sender, 1, 1, 10));
        assert!(!taken.first(sender, 1, 1, 11));
        // A new anchor starts the numbers over.
        assert!(taken.first(sender, 2, 1, 11));
        assert!(taken.first(sender, 1, 1, 10 + Committed::KEPT));
    }
}
