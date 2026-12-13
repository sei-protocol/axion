//! Executes one ordered road block of raw Ethereum transactions against the
//! FlatKV state and produces the receipts and the state hash (chapter 03,
//! TARGET [Giga]).

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;
use std::ops::Bound::{Included, Unbounded};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use alloy_primitives::{keccak256, map, Address, Bloom, Bytes, B256, U256};
use rayon::prelude::*;
use revm::state::Bytecode;
use seth_engine::{
    effective_gas_price, AccountChange, Engine, Env, Natives, Outcome, Overlay, PreState,
    Sequential,
};
#[cfg(feature = "pq")]
use seth_engine::{pq::Registry, EngineError};
use seth_evm_tx::{check_chain_id, decode_with, TxError};
use seth_lthash::LtHash;
#[cfg(feature = "pq")]
use seth_sip5::state::Params;
#[cfg(feature = "pq")]
pub use seth_sip5::REGISTRY;
use seth_state_layout::{balance_key, code_hash_key, code_key, flat, nonce_key, storage_key};
use seth_types::{BlockContext, OrderedBlock};

mod cut;

pub use revm::state::AccountInfo;
pub use seth_engine::{NoNatives, Refusal, Rejection, SpecId, StateReadError};
pub use seth_evm_tx::{DecodedTx, Path, Signed, RECOVERED};

// Below these sizes, sender recovery and lattice hashing stay on the
// calling thread, where they cost less than waking the thread pool.
const PARALLEL_TXS: usize = 2;
const PARALLEL_WRITES: usize = 32;

const CODE_PREFIX: &[u8] = b"evm/\x07";

/// Executor configuration for the Giga EVM-only state transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainSpec {
    pub chain_id: u64,
    pub spec: SpecId,
    /// The height from which a batch is authorized: never, when `None`.
    pub h_batch: Option<u64>,
}

/// A stored row: its database and value.
pub type Row = (flat::Database, Vec<u8>);

/// Called with a row and its key, until it fails.
pub type Visit<'a> = &'a mut dyn FnMut(&[u8], &Row) -> Result<(), Box<dyn Error + Send + Sync>>;

/// Why row traversal stopped.
#[derive(Debug)]
pub enum VisitError {
    /// The backend could not read a row.
    Read(StateReadError),
    /// The visitor could not process a row.
    Visitor(Box<dyn Error + Send + Sync>),
}

impl fmt::Display for VisitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read(error) => fmt::Display::fmt(error, f),
            Self::Visitor(error) => fmt::Display::fmt(error, f),
        }
    }
}

impl Error for VisitError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Read(error) => Some(error),
            Self::Visitor(error) => Some(error.as_ref()),
        }
    }
}

/// Rows a [`FlatState`] reads when it holds no newer copy of them, such as a
/// database on disk. Implementations return only well-formed rows.
pub trait Rows: Send + Sync {
    /// The stored row, or `Ok(None)` if the key is absent.
    fn get(&self, key: &[u8]) -> Result<Option<Row>, StateReadError>;
    /// Every row whose key starts with `prefix`, in key order.
    fn prefixed(&self, prefix: &[u8]) -> Result<Vec<(Vec<u8>, Row)>, StateReadError>;

    /// Calls `f` with every row, in key order, until it fails.
    fn each(&self, f: Visit<'_>) -> Result<(), VisitError> {
        self.prefixed(&[])
            .map_err(VisitError::Read)?
            .iter()
            .try_for_each(|(key, row)| f(key, row).map_err(VisitError::Visitor))
    }
}

impl Rows for flat::Entries {
    fn get(&self, key: &[u8]) -> Result<Option<Row>, StateReadError> {
        Ok(BTreeMap::get(self, key).cloned())
    }

    fn prefixed(&self, prefix: &[u8]) -> Result<Vec<(Vec<u8>, Row)>, StateReadError> {
        Ok(self
            .range::<[u8], _>((Included(prefix), Unbounded))
            .take_while(|(key, _)| key.starts_with(prefix))
            .map(|(key, row)| (key.clone(), row.clone()))
            .collect())
    }
}

/// The rows a [`FlatState`] changed over its base, frozen by
/// [`FlatState::freeze`] so they can be saved while the state goes on.
pub struct Layer {
    rows: Shards,
    base: Option<Arc<dyn Rows>>,
}

impl Layer {
    /// The rows that differ from the base, `None` for deleted ones.
    pub fn changes(&self) -> impl Iterator<Item = (&[u8], Option<&Row>)> {
        self.rows.changes()
    }
}

impl Rows for Layer {
    fn get(&self, key: &[u8]) -> Result<Option<Row>, StateReadError> {
        let shard = self.rows.shard(key);
        if let Some(row) = shard.entries.get(key) {
            return Ok(Some(row.clone()));
        }
        if shard.deleted.contains(key) {
            return Ok(None);
        }
        self.base.as_ref().map_or(Ok(None), |base| base.get(key))
    }

    fn prefixed(&self, prefix: &[u8]) -> Result<Vec<(Vec<u8>, Row)>, StateReadError> {
        let mut rows: BTreeMap<_, _> = match &self.base {
            Some(base) => base
                .prefixed(prefix)?
                .into_iter()
                .filter(|(key, _)| !self.rows.is_deleted(key))
                .collect(),
            None => BTreeMap::new(),
        };
        let held = self.rows.prefixed(prefix);
        rows.extend(held.map(|(key, row)| (key.clone(), row.clone())));
        Ok(rows.into_iter().collect())
    }
}

/// How many [`Shards`] the rows held in memory split into.
const SHARDS: usize = 64;

/// Rows held in memory, split by key hash so that a block's changes apply
/// to every shard at once.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Shards(Vec<Shard>);

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Shard {
    entries: flat::Entries,
    /// Rows of the base deleted since.
    deleted: BTreeSet<Vec<u8>>,
    /// Rows written since that the base does not hold, so deleting one
    /// leaves nothing to delete from the base.
    fresh: BTreeSet<Vec<u8>>,
}

impl Default for Shards {
    fn default() -> Self {
        Self(vec![Shard::default(); SHARDS])
    }
}

impl From<flat::Entries> for Shards {
    fn from(entries: flat::Entries) -> Self {
        let mut shards = Self::default();
        for (key, row) in entries {
            shards.0[shard(&key)].entries.insert(key, row);
        }
        shards
    }
}

impl Shards {
    fn shard(&self, key: &[u8]) -> &Shard {
        &self.0[shard(key)]
    }

    fn is_deleted(&self, key: &[u8]) -> bool {
        self.shard(key).deleted.contains(key)
    }

    /// The rows, in key order.
    fn entries(&self) -> flat::Entries {
        let rows = self.0.iter().flat_map(|shard| shard.entries.iter());
        rows.map(|(key, row)| (key.clone(), row.clone())).collect()
    }

    /// The rows, `None` for deleted ones, a shard at a time.
    fn changes(&self) -> impl Iterator<Item = (&[u8], Option<&Row>)> {
        self.0.iter().flat_map(|shard| {
            let written = shard.entries.iter();
            let written = written.map(|(key, row)| (key.as_slice(), Some(row)));
            written.chain(shard.deleted.iter().map(|key| (key.as_slice(), None)))
        })
    }

    /// The rows whose keys start with `prefix`, a shard at a time.
    fn prefixed<'a>(&'a self, prefix: &'a [u8]) -> impl Iterator<Item = (&'a Vec<u8>, &'a Row)> {
        self.0.iter().flat_map(move |shard| {
            let rows = shard
                .entries
                .range::<[u8], _>((Included(prefix), Unbounded));
            rows.take_while(move |(key, _)| key.starts_with(prefix))
        })
    }

    /// Applies `changes`, keeping the deleted keys of base rows if `based`.
    fn apply(&mut self, changes: Vec<RowChange>, based: bool) {
        let at: Vec<usize> = changes.par_iter().map(|(key, _, _)| shard(key)).collect();
        let mut parts = vec![Vec::new(); SHARDS];
        for (change, at) in changes.into_iter().zip(at) {
            parts[at].push(change);
        }
        let shards = self.0.par_iter_mut().zip(parts);
        shards.for_each(|(shard, changes)| shard.apply(changes, based));
    }
}

impl Shard {
    fn apply(&mut self, changes: Vec<RowChange>, based: bool) {
        for (key, old, new) in changes {
            if based {
                if new.is_none() {
                    if !self.fresh.remove(&key) {
                        self.deleted.insert(key.clone());
                    }
                } else if !self.deleted.remove(&key) && old.is_none() {
                    self.fresh.insert(key.clone());
                }
            }
            match new {
                Some(row) => self.entries.insert(key, row),
                None => self.entries.remove(&key),
            };
        }
    }
}

/// The shard of `key`, by its FNV-1a hash.
fn shard(key: &[u8]) -> usize {
    let hash = key.iter().fold(0xcbf2_9ce4_8422_2325_u64, |h, &b| {
        (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
    });
    (hash % SHARDS as u64) as usize
}

/// FlatKV state and its incremental lattice commitment. It holds every row
/// in memory, or, over a base of [`Rows`], only the rows changed since.
#[derive(Clone, Default)]
pub struct FlatState {
    rows: Shards,
    base: Option<Arc<dyn Rows>>,
    lattice: LtHash,
    /// Analyzed once, and content addressed, so the entry of code since
    /// replaced stays valid.
    code_by_hash: Arc<BTreeMap<[u8; 32], Bytecode>>,
    /// Names these rows, so [`Pending`] rows apply only on the state they
    /// were staged on.
    revision: Revision,
}

/// Names the rows of a [`FlatState`]: new for each state and each applied
/// block, so only clones that have not changed since share one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Revision(u64);

impl Default for Revision {
    fn default() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        Revision(NEXT.fetch_add(1, Ordering::Relaxed))
    }
}

impl fmt::Debug for FlatState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FlatState")
            .field("rows", &self.rows)
            .field("base", &self.base.is_some())
            .finish_non_exhaustive()
    }
}

impl FlatState {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_entries(entries: flat::Entries) -> Self {
        let mut lattice = LtHash::new();
        for (key, (_, value)) in &entries {
            lattice.update(key, None, Some(value));
        }
        let code_by_hash = Arc::new(code_index(&entries));
        Self {
            rows: Shards::from(entries),
            lattice,
            code_by_hash,
            ..Self::default()
        }
    }

    /// The state whose rows are `base`, committed to by `lattice`. The code
    /// of every contract in `base` is kept in memory.
    pub fn over(base: Arc<dyn Rows>, lattice: LtHash) -> Result<Self, StateReadError> {
        let code_by_hash = base
            .prefixed(CODE_PREFIX)?
            .iter()
            .filter_map(|(key, (_, value))| code_entry(key, value))
            .collect();
        Ok(Self {
            code_by_hash: Arc::new(code_by_hash),
            base: Some(base),
            lattice,
            ..Self::default()
        })
    }

    /// Reads from `base` from now on, which must hold every row as this
    /// state has it, and drops the rows held in memory.
    pub fn rebase(&mut self, base: Arc<dyn Rows>) {
        self.rows = Shards::default();
        self.base = Some(base);
    }

    /// Moves the rows changed since the base into a [`Layer`] over it, reads
    /// through that layer from now on, and returns it to be saved.
    pub fn freeze(&mut self) -> Arc<Layer> {
        let layer = Arc::new(Layer {
            rows: std::mem::take(&mut self.rows),
            base: self.base.take(),
        });
        self.base = Some(layer.clone());
        layer
    }

    /// Reads from `base`, which must hold every row `layer` does, instead of
    /// `layer`. Does nothing unless the state still reads through `layer`.
    pub fn unfreeze(&mut self, layer: &Arc<Layer>, base: Arc<dyn Rows>) {
        let frozen = Arc::as_ptr(layer).cast::<()>();
        if self.base.as_ref().map(|b| Arc::as_ptr(b).cast::<()>()) == Some(frozen) {
            self.base = Some(base);
        }
    }

    /// A copy of the rows held in memory: all of them unless the state has
    /// a base.
    pub fn entries(&self) -> flat::Entries {
        self.rows.entries()
    }

    /// The rows read through for those not held in memory.
    pub fn base(&self) -> Option<&Arc<dyn Rows>> {
        self.base.as_ref()
    }

    /// Whether no rows are held in memory.
    pub fn is_empty(&self) -> bool {
        self.rows.0.iter().all(|shard| shard.entries.is_empty())
    }

    /// How many rows are held in memory, and how many base rows are deleted.
    pub fn held(&self) -> (usize, usize) {
        let shards = self.rows.0.iter();
        shards.fold((0, 0), |(rows, deleted), shard| {
            (rows + shard.entries.len(), deleted + shard.deleted.len())
        })
    }

    /// The rows that differ from the base, `None` for deleted ones.
    pub fn changes(&self) -> impl Iterator<Item = (&[u8], Option<&Row>)> {
        self.rows.changes()
    }

    /// The stored row at physical key `key`.
    pub fn row(&self, key: &[u8]) -> Result<Option<Cow<'_, Row>>, StateReadError> {
        let shard = self.rows.shard(key);
        if let Some(row) = shard.entries.get(key) {
            return Ok(Some(Cow::Borrowed(row)));
        }
        let Some(base) = &self.base else {
            return Ok(None);
        };
        if shard.deleted.contains(key) {
            return Ok(None);
        }
        Ok(base.get(key)?.map(Cow::Owned))
    }

    pub fn lattice(&self) -> &LtHash {
        &self.lattice
    }

    pub fn checksum(&self) -> [u8; 32] {
        self.lattice.checksum()
    }

    pub fn balance(&self, addr: &[u8; 20]) -> Result<U256, StateReadError> {
        self.view().balance(addr)
    }

    pub fn nonce(&self, addr: &[u8; 20]) -> Result<u64, StateReadError> {
        self.view().nonce(addr)
    }

    pub fn code(&self, addr: &[u8; 20]) -> Result<Vec<u8>, StateReadError> {
        self.view().code(addr)
    }

    pub fn code_hash(&self, addr: &[u8; 20]) -> Result<Option<[u8; 32]>, StateReadError> {
        self.view().code_hash(addr)
    }

    pub fn storage(&self, addr: &[u8; 20], slot: &[u8; 32]) -> Result<[u8; 32], StateReadError> {
        self.view().storage(addr, slot)
    }

    /// This state as execution reads it.
    pub fn view(&self) -> View<'_> {
        View {
            state: self,
            pending: None,
        }
    }

    /// This state as it reads once `pending`, staged on it, applies.
    pub fn after<'a>(&'a self, pending: &'a Pending) -> Result<View<'a>, String> {
        self.check_staged(pending)?;
        pending.index();
        Ok(View {
            state: self,
            pending: Some(pending),
        })
    }

    /// Fails unless `pending` was staged on this state as it is now.
    pub fn check_staged(&self, pending: &Pending) -> Result<(), String> {
        if pending.on == self.revision {
            Ok(())
        } else {
            Err("rows staged on another state".to_owned())
        }
    }

    /// Applies `pending`, staged on this state. On error the state is
    /// unchanged.
    pub fn apply_pending(&mut self, pending: Pending) -> Result<(), String> {
        self.check_staged(&pending)?;
        self.lattice.merge(pending.delta());
        let Pending {
            revision,
            changes,
            code,
            index,
            ..
        } = pending;
        let based = self.base.is_some();
        // A big block's index takes a while to free, so free it alongside.
        rayon::join(|| drop(index), || self.rows.apply(changes, based));
        if !code.is_empty() {
            let index = Arc::make_mut(&mut self.code_by_hash);
            for (hash, code) in code {
                index.entry(hash).or_insert(code);
            }
        }
        self.revision = revision;
        Ok(())
    }

    /// Applies one block of writes. On error the state is unchanged.
    pub fn apply(&mut self, height: u64, writes: &[flat::Write]) -> Result<(), BlockError> {
        self.apply_store("evm", height, writes)
    }

    /// Applies one block of writes to `store`. On error the state is unchanged.
    pub fn apply_store(
        &mut self,
        store: &str,
        height: u64,
        writes: &[flat::Write],
    ) -> Result<(), BlockError> {
        let pending = self.view().stage(height, &[(store, writes)])?;
        self.apply_pending(pending).map_err(BlockError::Internal)
    }

    pub fn with_account(
        height: u64,
        addr: [u8; 20],
        balance: U256,
        nonce: u64,
        code: Vec<u8>,
        storage: impl IntoIterator<Item = ([u8; 32], [u8; 32])>,
    ) -> Result<Self, BlockError> {
        let mut state = Self::new();
        let mut balance_bytes = [0u8; 32];
        balance.to_be_bytes::<32>().clone_into(&mut balance_bytes);
        let mut writes = vec![
            flat::Write {
                key: balance_key(&addr).to_vec(),
                value: if balance.is_zero() {
                    None
                } else {
                    Some(balance_bytes.to_vec())
                },
            },
            flat::Write {
                key: nonce_key(&addr).to_vec(),
                value: if nonce == 0 {
                    None
                } else {
                    Some(nonce.to_be_bytes().to_vec())
                },
            },
            flat::Write {
                key: code_key(&addr).to_vec(),
                value: if code.is_empty() {
                    None
                } else {
                    Some(code.clone())
                },
            },
            flat::Write {
                key: code_hash_key(&addr).to_vec(),
                value: if code.is_empty() {
                    None
                } else {
                    Some(keccak256(&code).to_vec())
                },
            },
        ];
        writes.extend(storage.into_iter().map(|(slot, value)| flat::Write {
            key: storage_key(&addr, &slot).to_vec(),
            value: if value == [0; 32] {
                None
            } else {
                Some(value.to_vec())
            },
        }));
        state.apply(height, &writes)?;
        Ok(state)
    }
}

/// A row change one block makes: the physical key, and its row before and
/// after.
pub type RowChange = (Vec<u8>, Option<Row>, Option<Row>);

/// One block's row changes, read through a [`View`] but not yet applied, so
/// the next block can execute on them while their lattice delta and the
/// block's hashes are computed.
#[derive(Debug)]
pub struct Pending {
    /// The revision of the [`FlatState`] they apply on, and its revision
    /// once they have.
    on: Revision,
    revision: Revision,
    /// One per physical key, in key order.
    changes: Vec<RowChange>,
    code: BTreeMap<[u8; 32], Bytecode>,
    delta: OnceLock<LtHash>,
    /// Where each key is in `changes`, built for a block reading through them.
    index: OnceLock<map::HashMap<Box<[u8]>, usize>>,
}

impl Pending {
    /// The changed rows, in physical key order.
    pub fn changes(&self) -> &[RowChange] {
        &self.changes
    }

    /// The row at `key` once these changes apply, if they change it.
    fn get(&self, key: &[u8]) -> Option<Option<&Row>> {
        let at = match self.index.get() {
            Some(index) => *index.get(key)?,
            None => self
                .changes
                .binary_search_by(|(changed, _, _)| changed.as_slice().cmp(key))
                .ok()?,
        };
        Some(self.changes[at].2.as_ref())
    }

    fn index(&self) {
        self.index.get_or_init(|| {
            self.changes
                .par_iter()
                .enumerate()
                .map(|(at, (key, _, _))| (key.clone().into_boxed_slice(), at))
                .collect()
        });
    }

    /// What applying these changes adds to the lattice, computed once.
    pub fn delta(&self) -> &LtHash {
        self.delta.get_or_init(|| {
            let add = |mut delta: LtHash, (key, old, new): &RowChange| {
                let old = old.as_ref().map(|(_, value)| value.as_slice());
                let new = new.as_ref().map(|(_, value)| value.as_slice());
                if old != new {
                    delta.update(key, old, new);
                }
                delta
            };
            if self.changes.len() < PARALLEL_WRITES {
                self.changes.iter().fold(LtHash::new(), add)
            } else {
                self.changes.par_iter().fold(LtHash::new, add).reduce(
                    LtHash::new,
                    |mut left, right| {
                        left.merge(&right);
                        left
                    },
                )
            }
        })
    }
}

/// A [`FlatState`] as execution reads it, optionally with a [`Pending`]
/// block's changes over it.
#[derive(Clone, Copy)]
pub struct View<'a> {
    state: &'a FlatState,
    pending: Option<&'a Pending>,
}

impl<'a> View<'a> {
    /// The row at physical key `key`.
    pub fn row(&self, key: &[u8]) -> Result<Option<Cow<'a, Row>>, StateReadError> {
        match self.pending.and_then(|pending| pending.get(key)) {
            Some(row) => Ok(row.map(Cow::Borrowed)),
            None => self.state.row(key),
        }
    }

    pub fn balance(&self, addr: &[u8; 20]) -> Result<U256, StateReadError> {
        Ok(self
            .account_row(addr)?
            .map(|row| U256::from_be_slice(&row.balance))
            .unwrap_or(U256::ZERO))
    }

    pub fn nonce(&self, addr: &[u8; 20]) -> Result<u64, StateReadError> {
        Ok(self
            .account_row(addr)?
            .map(|row| u64::from_be_bytes(row.nonce))
            .unwrap_or(0))
    }

    pub fn code(&self, addr: &[u8; 20]) -> Result<Vec<u8>, StateReadError> {
        Ok(self
            .row(&flat::code_row_key(addr))?
            .and_then(|row| row.1.get(9..).map(ToOwned::to_owned))
            .unwrap_or_default())
    }

    pub fn code_hash(&self, addr: &[u8; 20]) -> Result<Option<[u8; 32]>, StateReadError> {
        Ok(self
            .account_row(addr)?
            .map(|row| row.code_hash)
            .filter(|hash| *hash != [0; 32]))
    }

    pub fn storage(&self, addr: &[u8; 20], slot: &[u8; 32]) -> Result<[u8; 32], StateReadError> {
        Ok(self
            .row(&flat::storage_row_key(addr, slot))?
            .and_then(|row| row.1.get(9..).and_then(|value| value.try_into().ok()))
            .unwrap_or([0; 32]))
    }

    /// Reads one block's writes to each store at `height` against this view
    /// into the rows they change, without applying them. Writes to one store
    /// apply in order.
    pub fn stage(
        &self,
        height: u64,
        stores: &[(&str, &[flat::Write])],
    ) -> Result<Pending, BlockError> {
        let changes = self.changes(height, stores)?;
        let code = code_of(&changes);
        Ok(self.pending(changes, code))
    }

    /// [`View::stage`] of `stores` added to `staged`, which this view staged.
    /// `stores` must not change a row `staged` changes.
    pub fn stage_onto(
        &self,
        staged: Pending,
        height: u64,
        stores: &[(&str, &[flat::Write])],
    ) -> Result<Pending, BlockError> {
        if staged.on != self.revision() {
            return Err(BlockError::Internal("rows staged on another state".into()));
        }
        let more = self.changes(height, stores)?;
        let mut code = staged.code;
        code.extend(code_of(&more));
        let mut more = more.into_iter().peekable();
        let mut changes = Vec::with_capacity(staged.changes.len() + more.len());
        for change in staged.changes {
            while let Some(next) = more.next_if(|next| next.0 < change.0) {
                changes.push(next);
            }
            if more.peek().is_some_and(|next| next.0 == change.0) {
                return Err(BlockError::Internal("a row is staged twice".into()));
            }
            changes.push(change);
        }
        changes.extend(more);
        Ok(self.pending(changes, code))
    }

    fn changes(
        &self,
        height: u64,
        stores: &[(&str, &[flat::Write])],
    ) -> Result<Vec<RowChange>, BlockError> {
        let writes = stores
            .iter()
            .flat_map(|(store, writes)| writes.iter().map(move |write| (*store, write)))
            .collect::<Vec<_>>();
        let parallel = writes.len() >= PARALLEL_WRITES;
        fn part<'w>(&(store, write): &(&str, &'w flat::Write)) -> Result<flat::Part<'w>, String> {
            flat::part(store, write)
        }
        let mut parts = if parallel {
            writes.par_iter().map(part).collect::<Result<Vec<_>, _>>()
        } else {
            writes.iter().map(part).collect::<Result<Vec<_>, _>>()
        }
        .map_err(BlockError::Internal)?;
        parts.par_sort_by(|left, right| left.key().cmp(right.key()));
        let updates = flat::group(parts);
        let change = |update: flat::Update| -> Result<RowChange, BlockError> {
            let old = self.row(update.key())?.map(Cow::into_owned);
            let (key, new) = update
                .into_change(height, old.as_ref().map(|(_, value)| value.as_slice()))
                .map_err(BlockError::Internal)?;
            Ok((key, old, new))
        };
        if parallel {
            updates.into_par_iter().map(change).collect()
        } else {
            updates.into_iter().map(change).collect()
        }
    }

    fn pending(&self, changes: Vec<RowChange>, code: BTreeMap<[u8; 32], Bytecode>) -> Pending {
        Pending {
            on: self.revision(),
            revision: Revision::default(),
            changes,
            code,
            delta: OnceLock::new(),
            index: OnceLock::new(),
        }
    }

    /// The revision this view reads.
    fn revision(&self) -> Revision {
        self.pending
            .map_or(self.state.revision, |pending| pending.revision)
    }

    fn account_row(&self, addr: &[u8; 20]) -> Result<Option<flat::AccountRow>, StateReadError> {
        Ok(self
            .row(&flat::account_row_key(addr))?
            .and_then(|row| flat::AccountRow::parse(&row.1)))
    }

    fn analyzed_code(&self, hash: &[u8; 32]) -> Option<&'a Bytecode> {
        self.pending
            .and_then(|pending| pending.code.get(hash))
            .or_else(|| self.state.code_by_hash.get(hash))
    }

    fn storage_slots(&self, addr: &[u8; 20]) -> Result<BTreeSet<[u8; 32]>, StateReadError> {
        let mut slots = self.state.storage_slots(addr)?;
        let Some(pending) = self.pending else {
            return Ok(slots);
        };
        let prefix = [&b"evm/\x03"[..], addr].concat();
        let from = pending
            .changes
            .partition_point(|(key, _, _)| key.as_slice() < prefix.as_slice());
        for (key, _, new) in pending.changes[from..]
            .iter()
            .take_while(|(key, _, _)| key.starts_with(&prefix))
        {
            let Some(slot) = key.get(25..).and_then(|slot| slot.try_into().ok()) else {
                continue;
            };
            if new.is_some() {
                slots.insert(slot);
            } else {
                slots.remove(&slot);
            }
        }
        Ok(slots)
    }
}

/// The contracts `changes` deploy, by code hash.
fn code_of(changes: &[RowChange]) -> BTreeMap<[u8; 32], Bytecode> {
    changes
        .iter()
        .filter_map(|(key, _, new)| new.as_ref().and_then(|(_, value)| code_entry(key, value)))
        .collect()
}

/// What an account with no state reads as during execution.
pub type Absent = dyn Fn(Address) -> Option<AccountInfo> + Sync;

/// FlatState as execution sees it: an account with no row reads as `absent`
/// says.
struct WithAbsent<'a> {
    state: View<'a>,
    absent: &'a Absent,
}

impl PreState for WithAbsent<'_> {
    fn account(&self, address: Address) -> Result<Option<AccountInfo>, StateReadError> {
        Ok(self
            .state
            .account(address)?
            .or_else(|| (self.absent)(address)))
    }

    fn account_without_code(
        &self,
        address: Address,
    ) -> Result<Option<AccountInfo>, StateReadError> {
        Ok(self
            .state
            .account_without_code(address)?
            .or_else(|| (self.absent)(address)))
    }

    fn storage(&self, address: Address, slot: U256) -> Result<U256, StateReadError> {
        PreState::storage(&self.state, address, slot)
    }

    fn code_by_hash(&self, code_hash: B256) -> Result<Bytecode, StateReadError> {
        self.state.code_by_hash(code_hash)
    }
}

impl PreState for FlatState {
    fn account(&self, address: Address) -> Result<Option<AccountInfo>, StateReadError> {
        self.view().account(address)
    }

    fn account_without_code(
        &self,
        address: Address,
    ) -> Result<Option<AccountInfo>, StateReadError> {
        self.view().account_without_code(address)
    }

    fn code_by_hash(&self, code_hash: B256) -> Result<Bytecode, StateReadError> {
        self.view().code_by_hash(code_hash)
    }

    fn storage(&self, address: Address, slot: U256) -> Result<U256, StateReadError> {
        PreState::storage(&self.view(), address, slot)
    }
}

impl View<'_> {
    /// The account at `address`; without its analyzed code unless `with_code`.
    fn account_info(
        &self,
        address: Address,
        with_code: bool,
    ) -> Result<Option<AccountInfo>, StateReadError> {
        let addr = address.into_array();
        let row = self.account_row(&addr)?;
        let code_hash = row.map_or(B256::ZERO, |row| B256::from(row.code_hash));
        let hash_absent = code_hash.is_zero();
        let cached = if hash_absent {
            None
        } else {
            self.analyzed_code(&code_hash.0)
        };
        let code = match cached {
            Some(code) => with_code.then(|| code.clone()),
            None => {
                let code = self.code(&addr)?;
                if code.is_empty() && !hash_absent && code_hash != revm::primitives::KECCAK_EMPTY {
                    return Err(StateReadError::new(MissingCode(code_hash)));
                }
                (!code.is_empty()).then(|| analyzed(Bytes::from(code)))
            }
        };
        if row.is_none() && code.is_none() {
            return Ok(None);
        }
        let row = row.unwrap_or_default();
        Ok(Some(AccountInfo {
            balance: U256::from_be_slice(&row.balance),
            nonce: u64::from_be_bytes(row.nonce),
            code_hash: if hash_absent {
                revm::primitives::KECCAK_EMPTY
            } else {
                code_hash
            },
            code,
            account_id: None,
        }))
    }
}

impl PreState for View<'_> {
    fn account(&self, address: Address) -> Result<Option<AccountInfo>, StateReadError> {
        self.account_info(address, true)
    }

    fn account_without_code(
        &self,
        address: Address,
    ) -> Result<Option<AccountInfo>, StateReadError> {
        self.account_info(address, false)
    }

    fn code_by_hash(&self, code_hash: B256) -> Result<Bytecode, StateReadError> {
        if let Some(code) = self.analyzed_code(&code_hash.0) {
            Ok(code.clone())
        } else if empty_code_hash(code_hash) {
            Ok(Bytecode::default())
        } else {
            Err(StateReadError::new(MissingCode(code_hash)))
        }
    }

    fn storage(&self, address: Address, slot: U256) -> Result<U256, StateReadError> {
        Ok(U256::from_be_slice(&View::storage(
            self,
            &address.into_array(),
            &slot.to_be_bytes(),
        )?))
    }
}

fn empty_code_hash(hash: B256) -> bool {
    hash.is_zero() || hash == revm::primitives::KECCAK_EMPTY
}

#[derive(Debug)]
struct MissingCode(B256);

impl fmt::Display for MissingCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "missing bytecode for {}", self.0)
    }
}

impl std::error::Error for MissingCode {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Log {
    pub address: [u8; 20],
    pub topics: Vec<[u8; 32]>,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Receipt {
    pub tx_type: u8,
    pub status: bool,
    pub gas_used: u64,
    pub cumulative_gas_used: u64,
    pub effective_gas_price: U256,
    pub logs: Vec<Log>,
    pub bloom: [u8; 256],
    pub tx_hash: [u8; 32],
    pub tx_index: u64,
    pub sender: [u8; 20],
    pub contract_address: Option<[u8; 20]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockOutput {
    /// The receipts of the executed transactions, in block order.
    pub receipts: Vec<Receipt>,
    /// The position in the block of the transaction of each receipt.
    pub txs: Vec<usize>,
    pub gas_used: u64,
    pub writes: Vec<flat::Write>,
    pub evm_lattice: [u8; 32],
    /// The transactions the block rejected without running them, in order.
    pub rejected: Vec<Rejected>,
}

impl BlockOutput {
    /// Takes the executed transactions out of the block's `txs`, in receipt order.
    pub fn take_executed<T: Default>(&self, txs: &mut [T]) -> Vec<T> {
        self.txs
            .iter()
            .map(|&position| std::mem::take(&mut txs[position]))
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InvalidTx {
    Decode(String),
    WrongChainId {
        have: u64,
        want: u64,
    },
    FeeCapBelowBaseFee {
        fee_cap: Box<U256>,
        base_fee: Box<U256>,
    },
    Ethereum(String),
}

#[derive(Debug)]
pub enum BlockError {
    ZeroGasLimit,
    InvalidTx {
        index: usize,
        tx_hash: Option<[u8; 32]>,
        reason: InvalidTx,
    },
    Internal(String),
    State(StateReadError),
    Engine(seth_engine::EngineError),
}

impl From<StateReadError> for BlockError {
    fn from(error: StateReadError) -> Self {
        Self::State(error)
    }
}

impl fmt::Display for BlockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::State(error) => error.fmt(f),
            Self::Engine(error) => error.fmt(f),
            Self::Internal(message) => f.write_str(message),
            _ => write!(f, "{self:?}"),
        }
    }
}

impl std::error::Error for BlockError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::State(error) => Some(error),
            Self::Engine(error) => Some(error),
            _ => None,
        }
    }
}

/// Executes `block` with the [`Sequential`] reference engine.
pub fn execute_block(
    state: &mut FlatState,
    block: &OrderedBlock,
    chain: &ChainSpec,
) -> Result<BlockOutput, BlockError> {
    execute_block_with(&Sequential, state, block, chain)
}

/// Executes `block` with `engine`. On error the state is unchanged.
pub fn execute_block_with(
    engine: &dyn Engine,
    state: &mut FlatState,
    block: &OrderedBlock,
    chain: &ChainSpec,
) -> Result<BlockOutput, BlockError> {
    execute_block_over(engine, &NoNatives, state, &|_| None, block, chain)
}

/// [`execute_block_with`], where an account with no state reads as `absent`
/// says instead of as empty.
pub fn execute_block_over(
    engine: &dyn Engine,
    natives: &dyn Natives,
    state: &mut FlatState,
    absent: &Absent,
    block: &OrderedBlock,
    chain: &ChainSpec,
) -> Result<BlockOutput, BlockError> {
    let planned = plan_block(engine, natives, state, absent, block, chain)?;
    state.apply(block.context.number, &planned.writes)?;
    Ok(BlockOutput {
        receipts: planned.receipts,
        txs: planned.txs,
        gas_used: planned.gas_used,
        evm_lattice: state.checksum(),
        writes: planned.writes,
        rejected: planned.rejected,
    })
}

/// A block's receipts and `evm` store writes, not yet applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Planned {
    pub receipts: Vec<Receipt>,
    /// The position in the block of the transaction of each receipt.
    pub txs: Vec<usize>,
    pub gas_used: u64,
    pub writes: Vec<flat::Write>,
    /// The transactions the block rejected without running them, in order.
    pub rejected: Vec<Rejected>,
}

/// A transaction a block rejected without running it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rejected {
    pub hash: [u8; 32],
    pub sender: [u8; 20],
    pub nonce: u64,
    pub gas_limit: u64,
    pub refusal: Refusal,
}

/// Executes `block` on `state` without changing it.
pub fn plan_block(
    engine: &dyn Engine,
    natives: &dyn Natives,
    state: &FlatState,
    absent: &Absent,
    block: &OrderedBlock,
    chain: &ChainSpec,
) -> Result<Planned, BlockError> {
    let decoded = decode_block(&block.txs, chain)?;
    plan_decoded(
        engine,
        natives,
        state.view(),
        absent,
        &block.context,
        &decoded,
        chain,
    )
}

/// Decodes a block's transactions and recovers their senders, which needs
/// no state, so it can run before the block's turn to execute.
pub fn decode_block(txs: &[Vec<u8>], chain: &ChainSpec) -> Result<Vec<DecodedTx>, BlockError> {
    decode_block_with(txs, chain, Path::Block, &|_| None)
}

/// [`decode_block`], taking each sender `known` has for a transaction's hash
/// instead of recovering it.
pub fn decode_block_with(
    txs: &[Vec<u8>],
    chain: &ChainSpec,
    path: Path,
    known: &(dyn Fn(&[u8; 32]) -> Option<[u8; 20]> + Sync),
) -> Result<Vec<DecodedTx>, BlockError> {
    let decode_one = |(index, raw): (usize, &Vec<u8>)| decode_tx(index, raw, chain, path, known);
    if txs.len() < PARALLEL_TXS {
        txs.iter().enumerate().map(decode_one).collect()
    } else {
        txs.par_iter().enumerate().map(decode_one).collect()
    }
}

/// Decodes a transaction offered for blocks at up to `base_fee`, refusing
/// one that would make a block invalid or whose fee cap is below `base_fee`.
pub fn admit(raw: &[u8], chain: &ChainSpec, base_fee: U256) -> Result<DecodedTx, BlockError> {
    let tx = decode_tx(0, raw, chain, Path::Admission, &|_| None)?;
    check_fee_cap(&tx, base_fee)?;
    Ok(tx)
}

/// [`admit`] for a transaction already decoded, so its sender is not
/// recovered again.
pub fn admit_decoded(
    tx: DecodedTx,
    chain: &ChainSpec,
    base_fee: U256,
) -> Result<DecodedTx, BlockError> {
    let tx = validate_decoded(0, tx, chain)?;
    check_fee_cap(&tx, base_fee)?;
    Ok(tx)
}

/// Why SIP-5 refuses each of `txs` in the block at `env`, `None` for one it
/// permits; empty when it permits all. Every signature is checked against
/// the registry as `state` has it when the block begins, so the checks run
/// in parallel and a binding takes effect in the block after the one that
/// writes it. The registry itself checks a `SetPQKeyTx` or
/// `CreatePQAccountTx` again as it runs.
///
/// `MaxPQAuthBytesPerBlock` bounds the signature bytes the block verifies,
/// whether or not they verify: a refusal that verified nothing uses none.
#[cfg(feature = "pq")]
fn unauthorized(
    env: &Env,
    txs: &[DecodedTx],
    state: &dyn PreState,
    h_batch: Option<u64>,
    ordered: bool,
) -> Result<Authorization, EngineError> {
    let slot = |slot| state.storage(REGISTRY, slot);
    let params = Params::read(slot).map_err(EngineError::State)?;
    if params == Params::inactive() && txs.iter().all(|tx| tx.pq.is_none()) {
        return Ok(Authorization::default());
    }
    // Each leader names its own members. A follower has no signature or
    // proof field, so its signing hash identifies its entire envelope.
    let followers =
        seth_evm_tx::Followers::new(txs, &params, env.number, slot).map_err(EngineError::State)?;
    let mut units = Vec::with_capacity(txs.len());
    for (i, tx) in txs.iter().enumerate() {
        let Some(lead) = seth_evm_tx::batch_member(tx) else {
            units.push(vec![i]);
            continue;
        };
        if !lead.leads() {
            continue;
        }
        let mut unit = vec![i];
        for j in followers.indices(lead) {
            if ordered && j <= unit[unit.len() - 1] {
                break;
            }
            unit.push(j);
        }
        units.push(unit);
    }
    // Three passes, so that a unit's signatures are verified only once its
    // bytes are counted, and the bytes of a failed signature stay counted:
    // what verifies no signature, in parallel; the budget, in block order;
    // the signatures of what fits, in parallel.
    let members: Vec<Vec<&DecodedTx>> = units
        .iter()
        .map(|unit| unit.iter().map(|&i| &txs[i]).collect())
        .collect();
    let batches = seth_evm_tx::batches_at(h_batch, env.number);
    let checks: Vec<_> = members
        .par_iter()
        .map(|members| {
            if seth_evm_tx::batch_of(members[0]).is_some() && !batches {
                return Ok(Err(seth_evm_tx::BEFORE_BATCHES));
            }
            let first = members[0];
            if first.pq.is_some() {
                let sender = state.account_without_code(Address::from(first.sender))?;
                if first.nonce() < sender.map_or(0, |account| account.nonce) {
                    return Ok(Err("transaction below its sender's nonce"));
                }
            }
            if seth_evm_tx::batch_len(members) != members.len() {
                return seth_evm_tx::check(first, &params, env.number, slot);
            }
            followers.check(members, &params, env.number, slot)
        })
        .collect();
    let mut budget = params.max_auth_bytes_per_block;
    let mut fits = Vec::with_capacity(units.len());
    // Several leaders can name one follower, which is debited once. Its
    // bytes, never zero, are saved so later leaders subtract them.
    let mut debited = vec![0; txs.len()];
    for (check, unit) in checks.into_iter().zip(&units) {
        fits.push(check.map_err(EngineError::State)?.and_then(|checked| {
            let followers = &unit[1..];
            let paid: u64 = followers.iter().map(|&i| debited[i]).sum();
            let cost = checked.auth_bytes() - paid;
            if cost > budget {
                return Err("MaxPQAuthBytesPerBlock reached");
            }
            budget -= cost;
            for &i in followers {
                if debited[i] == 0 {
                    debited[i] = txs[i]
                        .pq
                        .as_ref()
                        .expect("checked batch member")
                        .auth_bytes();
                }
            }
            Ok(checked)
        }));
    }
    let verdicts: Vec<_> = fits
        .par_iter()
        .map(|fit| match fit {
            Ok(checked) => checked.verify(&params, env.number, slot).map(Result::err),
            Err(why) => Ok(Some(*why)),
        })
        .collect();
    let mut refused = vec![Some("batched transaction outside its whole batch"); txs.len()];
    let mut whole = Vec::new();
    for (verdict, unit) in verdicts.into_iter().zip(units) {
        let why = verdict.map_err(EngineError::State)?;
        for &i in &unit {
            // Several leaders may name the same follower. A successful
            // authorization is sufficient, regardless of their order.
            if refused[i].is_some() {
                refused[i] = why;
            }
        }
        if !ordered && why.is_none() && unit.len() > 1 {
            whole.push(unit);
        }
    }
    Ok(Authorization { refused, whole })
}

/// SIP-5 authorization of a block's transactions.
#[derive(Default)]
struct Authorization {
    /// Why SIP-5 refuses each, `None` for one it permits; empty when it
    /// permits all.
    refused: Vec<Option<&'static str>>,
    whole: Vec<Vec<usize>>,
}

/// Executes a block of transactions [`decode_block`] decoded on `state`
/// without changing it.
pub fn plan_decoded(
    engine: &dyn Engine,
    natives: &dyn Natives,
    state: View<'_>,
    absent: &Absent,
    context: &BlockContext,
    decoded: &[DecodedTx],
    chain: &ChainSpec,
) -> Result<Planned, BlockError> {
    plan_input(
        engine,
        natives,
        state,
        absent,
        context,
        Input::Ordered(decoded),
        chain,
    )
}

/// Authorize a cut before resolving nonce conflicts. Transaction positions
/// in the plan refer to the original cut, not the candidate or execution order.
pub fn plan_cut(
    engine: &dyn Engine,
    natives: &dyn Natives,
    state: View<'_>,
    absent: &Absent,
    context: &BlockContext,
    decoded: Vec<DecodedTx>,
    chain: &ChainSpec,
) -> Result<(Planned, seth_ordering::Removed), BlockError> {
    let mut cut = cut::Cut::new(decoded);
    let mut plan = plan_input(
        engine,
        natives,
        state,
        absent,
        context,
        Input::Cut(&mut cut),
        chain,
    )?;
    for position in &mut plan.txs {
        *position = cut.positions[*position];
    }
    Ok((plan, cut.removed))
}

enum Input<'a> {
    Ordered(&'a [DecodedTx]),
    Cut(&'a mut cut::Cut),
}

impl Input<'_> {
    fn txs(&self) -> &[DecodedTx] {
        match self {
            Self::Ordered(txs) => txs,
            Self::Cut(cut) => &cut.txs,
        }
    }
}

#[cfg(not(feature = "pq"))]
pub const REGISTRY: Address =
    alloy_primitives::address!("0000000000000000000000000000000000005105");

/// Slot zero stores the registration height plus one, even for height zero.
/// Check resumed state as well as genesis before starting a node.
pub fn require_classical_state(state: View<'_>) -> Result<(), BlockError> {
    let height = state
        .storage(&REGISTRY.into_array(), &[0; 32])
        .map_err(|e| BlockError::Engine(seth_engine::EngineError::State(e)))?;
    if height != [0; 32] {
        return Err(BlockError::Internal(
            "SIP-5 registry requires a build with --features pq".into(),
        ));
    }
    Ok(())
}

fn plan_input(
    engine: &dyn Engine,
    natives: &dyn Natives,
    state: View<'_>,
    absent: &Absent,
    context: &BlockContext,
    mut input: Input<'_>,
    chain: &ChainSpec,
) -> Result<Planned, BlockError> {
    if context.gas_limit == 0 {
        return Err(BlockError::ZeroGasLimit);
    }
    let env = Env {
        chain_id: chain.chain_id,
        spec: chain.spec,
        number: context.number,
        timestamp: context.timestamp,
        time_nanos: context.time_nanos,
        gas_limit: context.gas_limit,
        coinbase: Address::from(context.coinbase),
        base_fee: U256::from_be_slice(&context.base_fee),
        prevrandao: B256::from(context.prevrandao),
        parent_hash: B256::from(context.parent_hash),
        epoch: context.epoch,
        closing_epoch: context.closing_epoch,
    };
    let pre = WithAbsent { state, absent };
    #[cfg(not(feature = "pq"))]
    require_classical_state(state)?;
    // A chain that never wrote the registry's parameters has no registry.
    #[cfg(feature = "pq")]
    let params = Params::read(|slot| pre.storage(REGISTRY, slot));
    #[cfg(feature = "pq")]
    let active =
        params.map_err(|e| BlockError::Engine(EngineError::State(e)))? != Params::inactive();
    // Until SIP-5 is active its transactions are of no type the chain has.
    #[cfg(feature = "pq")]
    if let Some((index, tx)) = input
        .txs()
        .iter()
        .enumerate()
        .find(|(_, tx)| tx.pq.is_some())
    {
        if !active {
            return Err(unsupported_type(index, tx));
        }
    }
    #[cfg(feature = "pq")]
    let natives: &dyn Natives = &Registry::new(natives, active);
    let begun = seth_engine::begin_block(&env, &pre, natives).map_err(BlockError::Engine)?;
    let start = Overlay {
        base: &pre,
        changes: &begun,
    };
    #[cfg(feature = "pq")]
    if let Input::Cut(cut) = &mut input {
        if active {
            cut.candidates(env.base_fee);
        }
    }
    #[cfg(feature = "pq")]
    let mut auth = unauthorized(
        &env,
        input.txs(),
        &start,
        chain.h_batch,
        matches!(input, Input::Ordered(_)),
    )
    .map_err(BlockError::Engine)?;
    #[cfg(not(feature = "pq"))]
    let mut auth = Authorization::default();
    let mut denied = Vec::new();
    if let Input::Cut(cut) = &mut input {
        for (tx, reason) in cut.txs.iter().zip(&auth.refused) {
            if let Some(why) = reason {
                denied.push(Rejected {
                    hash: tx.hash,
                    sender: tx.sender,
                    nonce: tx.nonce(),
                    gas_limit: tx.gas_limit(),
                    refusal: Refusal::Unauthorized(why),
                });
            }
        }
        cut.order(state, env.base_fee, &mut auth)?;
    }
    let decoded = input.txs();
    let refused = auth.refused;
    let mut output = if refused.iter().all(Option::is_none) {
        engine.execute(&env, decoded, &start, natives)
    } else {
        // The engines run only what SIP-5 permits. A refusal is the rare
        // case, so it alone pays for copying the rest.
        let permitted: Vec<DecodedTx> = decoded
            .iter()
            .zip(&refused)
            .filter(|(_, refused)| refused.is_none())
            .map(|(tx, _)| tx.clone())
            .collect();
        engine
            .execute(&env, &permitted, &start, natives)
            .map(|mut output| {
                let mut ran = std::mem::take(&mut output.outcomes).into_iter();
                output.outcomes = refused
                    .iter()
                    .filter_map(|refused| match refused {
                        Some(why) => Some(Outcome::Rejected(Refusal::Unauthorized(why))),
                        None => ran.next(),
                    })
                    .collect();
                output
            })
    }
    .map_err(BlockError::Engine)?;
    let changes = seth_engine::merge(begun, std::mem::take(&mut output.changes));
    let over = Overlay {
        base: &pre,
        changes: &changes,
    };
    if output.outcomes.len() != decoded.len() {
        return Err(BlockError::Internal(
            "engine returned the wrong number of outcomes".to_owned(),
        ));
    }
    let ended = seth_engine::end_block(&env, &over, natives, &[]).map_err(BlockError::Engine)?;
    output.changes = seth_engine::merge(changes, ended);
    let cumulative_gas = output
        .outcomes
        .iter()
        .scan(0u64, |cumulative, outcome| {
            if let Outcome::Executed(result) = outcome {
                *cumulative = cumulative.saturating_add(result.tx_gas_used());
            }
            Some(*cumulative)
        })
        .collect::<Vec<_>>();
    let cumulative = cumulative_gas.last().copied().unwrap_or(0);
    let executed: Vec<_> = output
        .outcomes
        .iter()
        .enumerate()
        .filter_map(|(position, outcome)| match outcome {
            Outcome::Executed(result) => Some((position, result)),
            Outcome::Rejected(_) => None,
        })
        .collect();
    // A rejected transaction is left out of the block, so the transaction
    // index counts only the executed ones.
    let to_receipt = |(index, &(position, result)): (usize, &(usize, _))| {
        let tx = &decoded[position];
        let effective = effective_gas_price(tx, env.base_fee);
        receipt(
            tx,
            index as u64,
            cumulative_gas[position],
            effective,
            result,
        )
    };
    let receipts: Vec<_> = if executed.len() < PARALLEL_TXS {
        executed.iter().enumerate().map(to_receipt).collect()
    } else {
        executed.par_iter().enumerate().map(to_receipt).collect()
    };
    let txs = executed.iter().map(|&(position, _)| position).collect();
    let mut rejected = rejected(decoded, &output.outcomes);
    rejected.append(&mut denied);
    let writes = diff_writes(state, absent, &output.changes)?;
    rayon::spawn(move || drop(output));
    Ok(Planned {
        receipts,
        txs,
        gas_used: cumulative,
        writes,
        rejected,
    })
}

fn validate_decoded(
    index: usize,
    tx: DecodedTx,
    chain: &ChainSpec,
) -> Result<DecodedTx, BlockError> {
    if let Err(error) = check_chain_id(&tx, chain.chain_id) {
        return Err(invalid(
            index,
            &tx,
            match error {
                TxError::ChainIdMismatch { actual, .. } => InvalidTx::WrongChainId {
                    have: actual,
                    want: chain.chain_id,
                },
                other => InvalidTx::Decode(other.to_string()),
            },
        ));
    }
    if !matches!(tx.tx_type(), 0 | 1 | 2 | 4) {
        #[cfg(feature = "pq")]
        if matches!(tx.tx_type(), 0x70..=0x73 | seth_sip5::PQ_RELAY_TX_TYPE) {
            return Ok(tx);
        }
        return Err(unsupported_type(index, &tx));
    }
    Ok(tx)
}

fn decode_tx(
    index: usize,
    raw: &[u8],
    chain: &ChainSpec,
    path: Path,
    known: &dyn Fn(&[u8; 32]) -> Option<[u8; 20]>,
) -> Result<DecodedTx, BlockError> {
    let tx = decode_with(raw, path, known).map_err(|error| BlockError::InvalidTx {
        index,
        tx_hash: None,
        reason: InvalidTx::Decode(error.to_string()),
    })?;
    validate_decoded(index, tx, chain)
}

fn check_fee_cap(tx: &DecodedTx, base_fee: U256) -> Result<(), BlockError> {
    let fee_cap = U256::from(tx.max_fee_per_gas());
    if fee_cap < base_fee {
        return Err(invalid(
            0,
            tx,
            InvalidTx::FeeCapBelowBaseFee {
                fee_cap: Box::new(fee_cap),
                base_fee: Box::new(base_fee),
            },
        ));
    }
    Ok(())
}

/// Why a block is not valid whose transaction `index` is `tx`, of a type the
/// chain does not have.
pub fn unsupported_type(index: usize, tx: &DecodedTx) -> BlockError {
    let reason = format!("unsupported transaction type {}", tx.tx_type());
    invalid(index, tx, InvalidTx::Decode(reason))
}

fn invalid(index: usize, tx: &DecodedTx, reason: InvalidTx) -> BlockError {
    BlockError::InvalidTx {
        index,
        tx_hash: Some(tx.hash),
        reason,
    }
}

/// The transactions of `decoded` that `outcomes` rejected.
fn rejected(decoded: &[DecodedTx], outcomes: &[Outcome]) -> Vec<Rejected> {
    decoded
        .iter()
        .zip(outcomes)
        .filter_map(|(tx, outcome)| match outcome {
            Outcome::Rejected(refusal) => Some(Rejected {
                hash: tx.hash,
                sender: tx.sender,
                nonce: tx.nonce(),
                gas_limit: tx.gas_limit(),
                refusal: refusal.clone(),
            }),
            Outcome::Executed(_) => None,
        })
        .collect()
}

fn receipt(
    tx: &DecodedTx,
    index: u64,
    cumulative: u64,
    effective: U256,
    result: &revm::context::result::ExecutionResult,
) -> Receipt {
    let logs = result
        .logs()
        .iter()
        .map(|log| Log {
            address: log.address.into_array(),
            topics: log.topics().iter().map(|topic| topic.0).collect(),
            data: log.data.data.to_vec(),
        })
        .collect::<Vec<_>>();
    let mut bloom = Bloom::ZERO;
    for log in result.logs() {
        bloom.accrue_log(log);
    }
    Receipt {
        tx_type: tx.tx_type(),
        status: result.is_success(),
        gas_used: result.tx_gas_used(),
        cumulative_gas_used: cumulative,
        effective_gas_price: effective,
        logs,
        bloom: *bloom.0,
        tx_hash: tx.hash,
        tx_index: index,
        sender: tx.sender,
        contract_address: tx
            .to()
            .is_none()
            .then(|| Address::from(tx.sender).create(tx.nonce()).into_array()),
    }
}

fn diff_writes(
    original: View<'_>,
    absent: &Absent,
    changes: &BTreeMap<Address, AccountChange>,
) -> Result<Vec<flat::Write>, BlockError> {
    let per_account = |(address, change): (&Address, &AccountChange)| {
        let mut writes = Vec::new();
        account_writes(original, absent, address, change, &mut writes).map(|()| writes)
    };
    let mut writes = if changes.len() < PARALLEL_WRITES {
        changes
            .iter()
            .map(per_account)
            .collect::<Result<Vec<_>, _>>()?
    } else {
        changes
            .par_iter()
            .map(per_account)
            .collect::<Result<Vec<_>, _>>()?
    }
    .into_iter()
    .flatten()
    .collect::<Vec<_>>();
    if writes.len() < PARALLEL_WRITES {
        writes.sort_by(|left, right| left.key.cmp(&right.key));
    } else {
        writes.par_sort_by(|left, right| left.key.cmp(&right.key));
    }
    Ok(writes)
}

fn account_writes(
    original: View<'_>,
    absent: &Absent,
    address: &Address,
    change: &AccountChange,
    writes: &mut Vec<flat::Write>,
) -> Result<(), BlockError> {
    let addr = address.into_array();
    // Like FlatKV, only changed fields are merged into the stored row, so an
    // absent account's balance is stored only once it changes.
    let (old_balance, old_nonce) = match original.account_row(&addr)? {
        Some(row) => (
            U256::from_be_bytes(row.balance),
            u64::from_be_bytes(row.nonce),
        ),
        None => (absent(*address).map_or(U256::ZERO, |info| info.balance), 0),
    };
    let old_code = original.code(&addr)?;
    let info = change.info.clone().unwrap_or_default();
    let new_code =
        if info.code_hash == revm::primitives::KECCAK_EMPTY || info.code_hash == B256::ZERO {
            Vec::new()
        } else if let Some(code) = &info.code {
            code.original_byte_slice().to_vec()
        } else if keccak256(&old_code) == info.code_hash {
            old_code.clone()
        } else {
            return Err(BlockError::Internal(format!(
                "code for hash {} not found",
                info.code_hash
            )));
        };
    let new_balance = info.balance;
    let new_nonce = info.nonce;
    let storage = &change.storage;
    if new_balance != old_balance {
        writes.push(flat::Write {
            key: balance_key(&addr).to_vec(),
            value: if new_balance.is_zero() {
                None
            } else {
                Some(new_balance.to_be_bytes::<32>().to_vec())
            },
        });
    }
    if new_nonce != old_nonce {
        writes.push(flat::Write {
            key: nonce_key(&addr).to_vec(),
            value: if new_nonce == 0 {
                None
            } else {
                Some(new_nonce.to_be_bytes().to_vec())
            },
        });
    }
    if new_code != old_code {
        writes.push(flat::Write {
            key: code_key(&addr).to_vec(),
            value: if new_code.is_empty() {
                None
            } else {
                Some(new_code.clone())
            },
        });
        writes.push(flat::Write {
            key: code_hash_key(&addr).to_vec(),
            value: if new_code.is_empty() {
                None
            } else {
                Some(keccak256(&new_code).to_vec())
            },
        });
    }
    let mut slots = storage
        .keys()
        .map(|key| key.to_be_bytes::<32>())
        .collect::<Vec<_>>();
    if change.storage_reset {
        slots.extend(original.storage_slots(&addr)?);
        slots.sort_unstable();
        slots.dedup();
    }
    let slot_write = |slot: &[u8; 32]| -> Result<Option<flat::Write>, StateReadError> {
        let old = original.storage(&addr, slot)?;
        let new = storage
            .get(&U256::from_be_slice(slot))
            .map(|value| value.to_be_bytes::<32>())
            .unwrap_or(if change.storage_reset { [0; 32] } else { old });
        Ok((old != new).then(|| flat::Write {
            key: storage_key(&addr, slot).to_vec(),
            value: (new != [0; 32]).then(|| new.to_vec()),
        }))
    };
    if slots.len() < PARALLEL_WRITES {
        for slot in &slots {
            writes.extend(slot_write(slot)?);
        }
    } else {
        let more = slots
            .par_iter()
            .filter_map(|slot| slot_write(slot).transpose())
            .collect::<Result<Vec<_>, _>>()?;
        writes.extend(more);
    }
    Ok(())
}

impl FlatState {
    fn storage_slots(&self, addr: &[u8; 20]) -> Result<BTreeSet<[u8; 32]>, StateReadError> {
        let prefix = [&b"evm/\x03"[..], addr].concat();
        let slot = |key: &[u8]| key.get(25..).and_then(|slot| slot.try_into().ok());
        let held = self.rows.prefixed(&prefix);
        let mut slots = held
            .filter_map(|(key, _)| slot(key))
            .collect::<BTreeSet<_>>();
        if let Some(base) = &self.base {
            let rows = base.prefixed(&prefix)?;
            let kept = rows.iter().filter(|(key, _)| !self.rows.is_deleted(key));
            slots.extend(kept.filter_map(|(key, _)| slot(key)));
        }
        Ok(slots)
    }
}

fn code_index(entries: &flat::Entries) -> BTreeMap<[u8; 32], Bytecode> {
    entries
        .iter()
        .filter_map(|(key, (_, value))| code_entry(key, value))
        .collect()
}

/// Analyzes `code` as revm runs it. Code with the delegation prefix that is
/// not a valid delegation runs as legacy bytecode, as in go-ethereum.
fn analyzed(code: Bytes) -> Bytecode {
    Bytecode::new_raw_checked(code.clone()).unwrap_or_else(|_| Bytecode::new_legacy(code))
}

fn code_entry(key: &[u8], value: &[u8]) -> Option<([u8; 32], Bytecode)> {
    if key.len() == 25 && key.starts_with(CODE_PREFIX) {
        let code = value.get(9..)?;
        Some((keccak256(code).0, analyzed(Bytes::copy_from_slice(code))))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_consensus::{
        SignableTransaction, Signed, TxEip1559, TxEip7702, TxEnvelope, TxLegacy,
    };
    use alloy_eips::{eip2718::Encodable2718, eip7702::Authorization};
    use alloy_primitives::{address, hex, Signature, TxKind};
    use k256::ecdsa::SigningKey;
    use seth_evm_tx::decode;

    #[test]
    fn a_frozen_state_reads_through_its_layer_until_saved() {
        let key = |addr: u8| flat::physical_key("evm", &balance_key(&[addr; 20])).1;
        let write = |addr: u8, value: Option<u8>| flat::Write {
            key: balance_key(&[addr; 20]).to_vec(),
            value: value.map(|v| vec![v; 32]),
        };
        let mut state = FlatState::new();
        state
            .apply(1, &[write(1, Some(1)), write(2, Some(2))])
            .unwrap();
        let mut disk = state.entries();
        let mut state = FlatState::over(Arc::new(disk.clone()), state.lattice().clone()).unwrap();
        state
            .apply(2, &[write(1, None), write(3, Some(3))])
            .unwrap();
        assert_eq!(state.held(), (1, 1));
        let mut want = state.clone();

        let layer = state.freeze();
        assert!(state.entries().is_empty());
        assert_eq!(state.held(), (0, 0));
        state
            .apply(3, &[write(2, Some(4)), write(3, None)])
            .unwrap();
        assert_eq!(state.held(), (1, 1));
        want.apply(3, &[write(2, Some(4)), write(3, None)]).unwrap();
        let check = |state: &FlatState| {
            assert_eq!(state.checksum(), want.checksum());
            for addr in 1..=3 {
                assert_eq!(
                    state.row(&key(addr)).unwrap(),
                    want.row(&key(addr)).unwrap(),
                    "row {addr}"
                );
            }
        };
        check(&state);
        assert_eq!(layer.prefixed(b"evm/").unwrap().len(), 2);

        for (key, row) in layer.changes() {
            match row {
                Some(row) => disk.insert(key.to_vec(), row.clone()),
                None => disk.remove(key),
            };
        }
        let stale = Arc::new(Layer {
            rows: Default::default(),
            base: None,
        });
        state.unfreeze(&stale, Arc::new(flat::Entries::new()));
        check(&state);
        state.unfreeze(&layer, Arc::new(disk));
        check(&state);
    }

    #[test]
    fn deletes_only_the_base_rows_it_must() {
        let key = |addr: u8| flat::physical_key("evm", &balance_key(&[addr; 20])).1;
        let write = |addr: u8, value: Option<u8>| flat::Write {
            key: balance_key(&[addr; 20]).to_vec(),
            value: value.map(|v| vec![v; 32]),
        };
        let mut want = FlatState::new();
        want.apply(1, &[write(1, Some(1))]).unwrap();
        let base = Arc::new(want.entries());
        let mut state = FlatState::over(base, want.lattice().clone()).unwrap();
        let mut block = 1;
        let mut apply = |state: &mut FlatState, want: &mut FlatState, addr, value| {
            block += 1;
            state.apply(block, &[write(addr, value)]).unwrap();
            want.apply(block, &[write(addr, value)]).unwrap();
        };
        let check = |state: &FlatState, want: &FlatState, deleted: u8| {
            let deletes = state.changes().filter(|(_, row)| row.is_none());
            let deletes: Vec<_> = deletes.map(|(key, _)| key.to_vec()).collect();
            assert_eq!(deletes, [key(deleted)]);
            assert_eq!(state.checksum(), want.checksum());
            for addr in 1..=3 {
                let (got, wanted) = (state.row(&key(addr)), want.row(&key(addr)));
                assert_eq!(got.unwrap(), wanted.unwrap(), "row {addr}");
            }
        };

        for i in 0..2_000 {
            apply(&mut state, &mut want, 2 + (i % 200) as u8, Some(1));
            apply(&mut state, &mut want, 2 + (i % 200) as u8, None);
        }
        assert_eq!(state.changes().count(), 0, "churn holds no rows");
        // A base row deleted, written again and deleted again stays deleted.
        for value in [None, Some(2), None] {
            apply(&mut state, &mut want, 1, value);
        }
        // A new row deleted and written again reads as written.
        for value in [Some(3), None, Some(4)] {
            apply(&mut state, &mut want, 2, value);
        }
        check(&state, &want, 1);

        // Rows held before a save are in the base after it.
        let _saving = state.freeze();
        apply(&mut state, &mut want, 2, None);
        apply(&mut state, &mut want, 3, Some(5));
        apply(&mut state, &mut want, 3, None);
        check(&state, &want, 2);
    }

    #[test]
    fn rows_over_a_base_match_rows_without_one() {
        let key = |addr: u8| flat::physical_key("evm", &balance_key(&[addr; 20])).1;
        let write = |addr: u8, value: Option<u8>| flat::Write {
            key: balance_key(&[addr; 20]).to_vec(),
            value: value.map(|v| vec![v; 32]),
        };
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next = move |n: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % n
        };
        let check = |state: &FlatState, want: &FlatState, block: u64| {
            assert_eq!(state.checksum(), want.checksum(), "checksum at {block}");
            for addr in 0..6 {
                let (got, wanted) = (state.row(&key(addr)), want.row(&key(addr)));
                assert_eq!(got.unwrap(), wanted.unwrap(), "row {addr} at {block}");
            }
        };
        let mut want = FlatState::new();
        let mut disk = flat::Entries::new();
        let mut saved = want.lattice().clone();
        let mut state = FlatState::over(Arc::new(disk.clone()), saved.clone()).unwrap();
        let mut since = Vec::new();
        for block in 1..=3_000u64 {
            let mut writes = Vec::new();
            for addr in 0..6 {
                if next(3) == 0 {
                    let value = next(3) as u8;
                    writes.push(write(addr, (value != 0).then_some(value)));
                }
            }
            want.apply(block, &writes).unwrap();
            state.apply(block, &writes).unwrap();
            since.push((block, writes));
            if block % 50 == 0 {
                let layer = state.freeze();
                check(&state, &want, block);
                if block % 150 == 0 {
                    // The save fails, and a restart executes again from the
                    // last save.
                    state = FlatState::over(Arc::new(disk.clone()), saved.clone()).unwrap();
                    for (block, writes) in &since {
                        state.apply(*block, writes).unwrap();
                    }
                } else {
                    for (key, row) in layer.changes() {
                        match row {
                            Some(row) => disk.insert(key.to_vec(), row.clone()),
                            None => disk.remove(key),
                        };
                    }
                    assert_eq!(disk, want.entries(), "saved rows at {block}");
                    state.unfreeze(&layer, Arc::new(disk.clone()));
                    (saved, since) = (want.lattice().clone(), Vec::new());
                }
            }
            check(&state, &want, block);
        }
    }

    #[test]
    fn failed_apply_leaves_state_unchanged() {
        let mut state = FlatState::new();
        let writes = [
            flat::Write {
                key: balance_key(&[1; 20]).to_vec(),
                value: Some(vec![1; 32]),
            },
            flat::Write {
                key: nonce_key(&[2; 20]).to_vec(),
                value: Some(vec![1; 3]),
            },
        ];
        assert!(state.apply(1, &writes).is_err());
        assert!(state.entries().is_empty());
        assert_eq!(state.checksum(), FlatState::new().checksum());

        state.apply(1, &writes[..1]).unwrap();
        let base = Arc::new(state.entries());
        let mut over = FlatState::over(base, state.lattice().clone()).unwrap();
        assert!(over.apply(2, &writes).is_err());
        assert_eq!(over.changes().count(), 0);
        assert_eq!(over.checksum(), state.checksum());
    }

    #[test]
    fn malformed_delegation_code_is_read_as_legacy_code() {
        let addr = [0x23; 20];
        let code = vec![0xef, 0x01, 0x00, 0x01];
        let mut state = FlatState::new();
        state
            .apply(
                0,
                &[flat::Write {
                    key: code_key(&addr).to_vec(),
                    value: Some(code.clone()),
                }],
            )
            .expect("malformed code is stored");
        let read = PreState::account(&state, Address::from(addr))
            .unwrap()
            .and_then(|info| info.code)
            .expect("contract code");
        assert!(read.is_legacy());
        assert_eq!(read.original_byte_slice(), code.as_slice());
    }

    #[test]
    fn a_missing_contract_code_row_is_a_state_error() {
        use std::error::Error;

        let addr = [0x23; 20];
        let hash = keccak256([0x60, 0, 0]);
        let mut state = FlatState::new();
        state
            .apply(
                0,
                &[flat::Write {
                    key: code_hash_key(&addr).to_vec(),
                    value: Some(hash.to_vec()),
                }],
            )
            .unwrap();

        for error in [
            state.account(addr.into()).unwrap_err(),
            state.account_without_code(addr.into()).unwrap_err(),
            state.code_by_hash(hash).unwrap_err(),
        ] {
            assert!(error.source().unwrap().is::<MissingCode>());
        }
    }

    #[test]
    fn reads_of_a_contract_share_its_analyzed_code() {
        let addr = [0x22; 20];
        let code = vec![0x60, 0x03, 0x56, 0x5b, 0x00];
        let mut state = FlatState::new();
        state
            .apply(
                0,
                &[
                    flat::Write {
                        key: code_key(&addr).to_vec(),
                        value: Some(code.clone()),
                    },
                    flat::Write {
                        key: code_hash_key(&addr).to_vec(),
                        value: Some(keccak256(&code).to_vec()),
                    },
                ],
            )
            .expect("contract state");
        let read = || {
            PreState::account(&state, Address::from(addr))
                .unwrap()
                .and_then(|info| info.code)
                .expect("contract code")
        };
        let (first, second) = (read(), read());
        assert_eq!(first.original_byte_slice(), code.as_slice());
        assert_eq!(first.bytecode_ptr(), second.bytecode_ptr());
    }

    #[test]
    fn an_account_read_without_code_points_at_its_code() {
        let (contract, eoa) = ([0x24; 20], [0x25; 20]);
        let code = vec![0x60, 0x00, 0x00];
        let mut state = FlatState::new();
        state
            .apply(
                0,
                &[
                    flat::Write {
                        key: code_key(&contract).to_vec(),
                        value: Some(code.clone()),
                    },
                    flat::Write {
                        key: code_hash_key(&contract).to_vec(),
                        value: Some(keccak256(&code).to_vec()),
                    },
                    flat::Write {
                        key: balance_key(&eoa).to_vec(),
                        value: Some(vec![1; 32]),
                    },
                ],
            )
            .expect("state");
        let full = PreState::account(&state, Address::from(contract))
            .unwrap()
            .expect("contract");
        let bare = state
            .account_without_code(Address::from(contract))
            .unwrap()
            .expect("contract");
        assert_eq!(bare.code, None);
        assert_eq!(full.code, Some(state.code_by_hash(bare.code_hash).unwrap()));
        assert_eq!(AccountInfo { code: None, ..full }, bare);
        assert_eq!(
            state.account_without_code(Address::from(eoa)).unwrap(),
            PreState::account(&state, Address::from(eoa)).unwrap()
        );
    }

    #[test]
    fn parallel_lattice_update_matches_recomputed_checksum() {
        let mut state = FlatState::new();
        let balance = |seed: u8| flat::Write {
            key: balance_key(&[seed; 20]).to_vec(),
            value: Some(vec![seed; 32]),
        };
        let writes = (1..=PARALLEL_WRITES as u8 * 2)
            .map(balance)
            .collect::<Vec<_>>();
        state.apply(1, &writes).expect("insert");
        let updates = writes
            .iter()
            .enumerate()
            .map(|(index, write)| flat::Write {
                key: write.key.clone(),
                value: (index % 2 == 0).then(|| vec![0xee; 32]),
            })
            .collect::<Vec<_>>();
        state.apply(2, &updates).expect("update and delete");
        let recomputed = FlatState::from_entries(state.entries());
        assert_eq!(state.checksum(), recomputed.checksum());
    }

    #[test]
    fn pending_rows_read_and_apply_as_applied_ones() {
        let (addr, slot) = ([7; 20], [1; 32]);
        let mut state =
            FlatState::with_account(1, addr, U256::from(5), 1, vec![0x60], [(slot, [2; 32])])
                .expect("genesis");
        let balance = |seed: u8, value: Option<Vec<u8>>| flat::Write {
            key: balance_key(&[seed; 20]).to_vec(),
            value,
        };
        let storage = |slot: [u8; 32], value: Option<[u8; 32]>| flat::Write {
            key: storage_key(&addr, &slot).to_vec(),
            value: value.map(|v| v.to_vec()),
        };
        let first = (1..=PARALLEL_WRITES as u8 * 2)
            .map(|seed| balance(seed, Some(vec![seed; 32])))
            .chain([storage(slot, None), storage([3; 32], Some([4; 32]))])
            .collect::<Vec<_>>();
        let second = (1..=PARALLEL_WRITES as u8)
            .map(|seed| balance(seed, (seed % 2 == 0).then(|| vec![0xee; 32])))
            .chain([storage([3; 32], Some([5; 32]))])
            .collect::<Vec<_>>();
        let mut applied = state.clone();
        applied.apply(2, &first).expect("first");

        let pending = state.view().stage(2, &[("evm", &first)]).expect("stage");
        let view = state.after(&pending).expect("staged on state");
        for seed in [1, 2, PARALLEL_WRITES as u8 * 2] {
            assert_eq!(
                view.balance(&[seed; 20]).unwrap(),
                applied.balance(&[seed; 20]).unwrap()
            );
        }
        assert_eq!(view.storage(&addr, &slot).unwrap(), [0; 32]);
        assert_eq!(view.storage(&addr, &[3; 32]).unwrap(), [4; 32]);
        assert_eq!(
            view.storage_slots(&addr).unwrap(),
            applied.storage_slots(&addr).unwrap()
        );
        assert_eq!(
            PreState::account(&view, Address::from(addr)).unwrap(),
            PreState::account(&applied, Address::from(addr)).unwrap()
        );
        let next = view
            .stage(3, &[("evm", &second)])
            .expect("stage on pending");
        applied.apply(3, &second).expect("second");

        let mut other = state.clone();
        let sibling = state.view().stage(2, &[("evm", &first)]).expect("sibling");
        other.apply_pending(sibling).expect("sibling");
        assert!(other.after(&pending).is_err());
        assert!(other.apply_pending(next).is_err());
        let next = state
            .after(&pending)
            .expect("staged on state")
            .stage(3, &[("evm", &second)])
            .expect("stage on pending");
        state.apply_pending(pending).expect("first");
        state.apply_pending(next).expect("second");
        assert_eq!(state.entries(), applied.entries());
        assert_eq!(state.checksum(), applied.checksum());
    }

    #[test]
    fn stages_onto_as_in_one_go() {
        let addr = [7; 20];
        let state =
            FlatState::with_account(1, addr, U256::from(5), 1, vec![0x60], []).expect("state");
        let evm = (1..=PARALLEL_WRITES as u8 * 2)
            .map(|seed| flat::Write {
                key: balance_key(&[seed; 20]).to_vec(),
                value: Some(vec![seed; 32]),
            })
            .collect::<Vec<_>>();
        let misc = vec![flat::Write {
            key: b"cursor".to_vec(),
            value: Some(vec![1; 8]),
        }];
        let view = state.view();
        let whole = view
            .stage(2, &[("evm", &evm), ("misc", &misc)])
            .expect("whole");
        let staged = view.stage(2, &[("evm", &evm)]).expect("evm");
        let onto = view
            .stage_onto(staged, 2, &[("misc", &misc)])
            .expect("onto");
        assert_eq!(onto.changes(), whole.changes());
        assert_eq!(onto.delta(), whole.delta());
        let staged = view.stage(2, &[("evm", &evm)]).expect("evm");
        assert!(view.stage_onto(staged, 2, &[("evm", &evm[..1])]).is_err());
        let other = FlatState::default();
        let staged = other.view().stage(2, &[("evm", &evm)]).expect("other");
        assert!(view.stage_onto(staged, 2, &[("misc", &misc)]).is_err());
    }

    fn block(txs: Vec<Vec<u8>>) -> OrderedBlock {
        OrderedBlock {
            context: seth_types::BlockContext {
                number: 5,
                timestamp: 1_700_000_000,
                time_nanos: 1_700_000_000_000_000_000,
                gas_limit: 30_000_000,
                chain_id: 713_715,
                coinbase: [0xd2; 20],
                base_fee: {
                    let mut value = [0; 32];
                    value[31] = 7;
                    value
                },
                prevrandao: [1; 32],
                parent_hash: [2; 32],
                epoch: None,
                closing_epoch: None,
            },
            txs,
        }
    }

    #[test]
    fn classical_state_has_no_registration_height() {
        require_classical_state(FlatState::new().view()).unwrap();
        let state = FlatState::with_account(
            4,
            REGISTRY.into_array(),
            U256::ZERO,
            0,
            Vec::new(),
            [([0; 32], U256::ONE.to_be_bytes())],
        )
        .unwrap();
        assert!(require_classical_state(state.view())
            .unwrap_err()
            .to_string()
            .contains("--features pq"));
        #[cfg(not(feature = "pq"))]
        {
            let chain = ChainSpec {
                chain_id: 713_715,
                spec: SpecId::AMSTERDAM,
                h_batch: None,
            };
            let mut state = state;
            let result = execute_block(&mut state, &block(vec![signed_transfer().0]), &chain);
            assert!(
                matches!(result, Err(BlockError::Internal(msg)) if msg.contains("SIP-5 registry"))
            );
        }
    }

    #[test]
    fn admits_what_a_block_may_hold() {
        let (raw, _) = signed_transfer();
        let chain = |chain_id| ChainSpec {
            chain_id,
            spec: SpecId::AMSTERDAM,
            h_batch: Some(0),
        };
        let cap = U256::from(seth_evm_tx::decode(&raw).unwrap().max_fee_per_gas());
        assert!(admit(&raw, &chain(713_715), U256::ZERO).is_ok());
        assert!(admit(&raw, &chain(713_715), cap).is_ok());
        assert!(admit(&raw, &chain(713_715), cap + U256::ONE).is_err());
        assert!(admit(&raw, &chain(1), U256::ZERO).is_err());
        assert!(admit(&[0x02], &chain(713_715), U256::ZERO).is_err());
        let decoded = || DecodedTx {
            sender: [9; 20],
            ..seth_evm_tx::decode(&raw).unwrap()
        };
        let admitted = admit_decoded(decoded(), &chain(713_715), U256::ZERO).unwrap();
        assert_eq!(admitted.sender, [9; 20]);
        assert!(admit_decoded(decoded(), &chain(713_715), cap + U256::ONE).is_err());
        assert!(admit_decoded(decoded(), &chain(1), U256::ZERO).is_err());
    }

    #[test]
    fn decodes_a_known_sender_without_recovering_it() {
        let (raw, sender) = signed_transfer();
        let hash = keccak256(&raw).0;
        let chain = ChainSpec {
            chain_id: 713_715,
            spec: SpecId::AMSTERDAM,
            h_batch: Some(0),
        };
        let txs = [raw];
        let known = |h: &[u8; 32]| (*h == hash).then_some([9; 20]);
        assert_eq!(
            decode_block_with(&txs, &chain, Path::Block, &known).unwrap()[0].sender,
            [9; 20]
        );
        assert_eq!(decode_block(&txs, &chain).unwrap()[0].sender, sender);
    }

    fn signed_transfer() -> (Vec<u8>, [u8; 20]) {
        sign(TxEip1559 {
            chain_id: 713_715,
            nonce: 0,
            max_priority_fee_per_gas: 1,
            max_fee_per_gas: 10,
            gas_limit: 21_000,
            to: TxKind::Call(address!("1111111111111111111111111111111111111111")),
            value: U256::from(100u64),
            access_list: Default::default(),
            input: Bytes::new(),
        })
    }

    fn sign<T: SignableTransaction<Signature>>(tx: T) -> (Vec<u8>, [u8; 20])
    where
        TxEnvelope: From<Signed<T>>,
    {
        let signer = SigningKey::from_slice(&[1; 32]).expect("signer");
        let hash = tx.signature_hash();
        let (sig, recid) = signer
            .sign_prehash_recoverable(hash.as_slice())
            .expect("signature");
        let signature = Signature::new(
            U256::from_be_slice(&sig.to_bytes()[..32]),
            U256::from_be_slice(&sig.to_bytes()[32..]),
            recid.is_y_odd(),
        );
        let mut raw = Vec::new();
        TxEnvelope::from(tx.into_signed(signature)).encode_2718(&mut raw);
        let sender = decode(&raw).expect("decode").sender;
        (raw, sender)
    }

    #[test]
    fn eip7702_zero_authorization_clears_delegation_code() {
        let signer = SigningKey::from_slice(&[1; 32]).expect("signer");
        let authority = SigningKey::from_slice(&[2; 32]).expect("authority");
        let public_key = authority.verifying_key().to_encoded_point(false);
        let authority_address: [u8; 20] = keccak256(&public_key.as_bytes()[1..])[12..]
            .try_into()
            .expect("address");
        let designator = {
            let mut code = vec![0xef, 0x01, 0x00];
            code.extend_from_slice(&[0x11; 20]);
            code
        };
        let authorization = Authorization {
            chain_id: U256::from(713_715),
            address: Address::ZERO,
            nonce: 0,
        }
        .into_signed({
            let hash = Authorization {
                chain_id: U256::from(713_715),
                address: Address::ZERO,
                nonce: 0,
            }
            .signature_hash();
            let (sig, recid) = authority
                .sign_prehash_recoverable(hash.as_slice())
                .expect("authorization signature");
            Signature::new(
                U256::from_be_slice(&sig.to_bytes()[..32]),
                U256::from_be_slice(&sig.to_bytes()[32..]),
                recid.is_y_odd(),
            )
        });
        let tx = TxEip7702 {
            chain_id: 713_715,
            nonce: 0,
            gas_limit: 100_000,
            max_fee_per_gas: 10,
            max_priority_fee_per_gas: 1,
            to: address!("1111111111111111111111111111111111111111"),
            value: U256::ZERO,
            access_list: Default::default(),
            input: Bytes::new(),
            authorization_list: vec![authorization],
        };
        let hash = tx.signature_hash();
        let (sig, recid) = signer
            .sign_prehash_recoverable(hash.as_slice())
            .expect("transaction signature");
        let mut raw = Vec::new();
        TxEnvelope::Eip7702(tx.into_signed(Signature::new(
            U256::from_be_slice(&sig.to_bytes()[..32]),
            U256::from_be_slice(&sig.to_bytes()[32..]),
            recid.is_y_odd(),
        )))
        .encode_2718(&mut raw);
        let sender = decode(&raw).expect("decode").sender;
        let mut state =
            FlatState::with_account(0, sender, U256::from(2_000_000u64), 0, Vec::new(), [])
                .expect("sender state");
        state
            .apply(
                0,
                &[
                    flat::Write {
                        key: code_key(&authority_address).to_vec(),
                        value: Some(designator),
                    },
                    flat::Write {
                        key: code_hash_key(&authority_address).to_vec(),
                        value: Some(
                            keccak256({
                                let mut code = vec![0xef, 0x01, 0x00];
                                code.extend_from_slice(&[0x11; 20]);
                                code
                            })
                            .to_vec(),
                        ),
                    },
                ],
            )
            .expect("authority state");
        let output = execute_block(
            &mut state,
            &block(vec![raw]),
            &ChainSpec {
                chain_id: 713_715,
                spec: SpecId::AMSTERDAM,
                h_batch: Some(0),
            },
        )
        .expect("clear delegation");
        assert!(state.code(&authority_address).unwrap().is_empty());
        assert_eq!(state.code_hash(&authority_address).unwrap(), None);
        assert!(output
            .writes
            .iter()
            .any(|write| write.key == code_key(&authority_address) && write.value.is_none()));
        assert!(output.writes.iter().any(|write| {
            write.key == code_hash_key(&authority_address) && write.value.is_none()
        }));
    }

    #[test]
    fn empty_state_has_stable_checksum() {
        assert_eq!(FlatState::new().checksum(), LtHash::new().checksum());
    }

    #[test]
    fn empty_block_succeeds_without_mutating_state() {
        let mut state = FlatState::new();
        let before = state.clone();
        let output = execute_block(
            &mut state,
            &block(Vec::new()),
            &ChainSpec {
                chain_id: 713_715,
                spec: SpecId::AMSTERDAM,
                h_batch: Some(0),
            },
        )
        .expect("empty block");
        assert!(output.receipts.is_empty());
        assert_eq!(output.gas_used, 0);
        assert!(output.writes.is_empty());
        assert_eq!(state.entries(), before.entries());
        assert_eq!(state.checksum(), before.checksum());
    }

    fn wide_fee_context(base_fee: [u8; 32]) -> BlockContext {
        BlockContext {
            number: 1,
            timestamp: 1,
            time_nanos: 1,
            gas_limit: 30_000_000,
            chain_id: 713_715,
            coinbase: [0; 20],
            base_fee,
            prevrandao: [0; 32],
            parent_hash: [0; 32],
            epoch: None,
            closing_epoch: None,
        }
    }

    #[test]
    fn transaction_validation_compares_the_full_base_fee() {
        let env = Env {
            chain_id: 713_715,
            spec: SpecId::AMSTERDAM,
            number: 1,
            timestamp: 1,
            time_nanos: 1,
            gas_limit: 30_000_000,
            coinbase: Address::ZERO,
            base_fee: U256::ONE << 64usize,
            prevrandao: B256::ZERO,
            parent_hash: B256::ZERO,
            epoch: None,
            closing_epoch: None,
        };
        let tx = |max_fee_per_gas| {
            let (raw, _) = sign(TxEip1559 {
                chain_id: env.chain_id,
                max_fee_per_gas,
                gas_limit: 21_000,
                to: TxKind::Call(Address::ZERO),
                ..Default::default()
            });
            decode(&raw).unwrap()
        };
        assert!(seth_engine::check_tx(&env, &tx(u128::from(u64::MAX))).is_err());
        assert!(seth_engine::check_tx(&env, &tx(1u128 << 64)).is_ok());
    }

    #[test]
    fn transfer_with_wide_base_fee_matches_giga() {
        let sender = Address::from(hex!("f39fd6e51aad88f6f4ce6ab8827279cfffb92266"));
        let recipient = hex!("00000000000000000000000000000000000000a5");
        let coinbase = hex!("00000000000000000000000000000000000000cb");
        let mut context = wide_fee_context((U256::ONE << 64usize).to_be_bytes());
        context.chain_id = 713_700;
        context.time_nanos = 1_000_000_000;
        context.coinbase = coinbase;
        let block = OrderedBlock {
            context,
            txs: vec![hex!("02f86e830ae3e48001890100000000000000018252089400000000000000000000000000000000000000a50180c080a0a2a4af84f35e9725f611969dfaeb80af2ecb4deb7cf6ccf23cf7321b68de8531a01ca26df5b5f058fe9c8e77fecc6b0fef320393dc0008d0d1f7dc560f1ae45434").to_vec()],
        };
        let mut state = FlatState::default();
        let output = execute_block_over(
            &Sequential,
            &NoNatives,
            &mut state,
            &move |address| {
                (address == sender).then(|| AccountInfo {
                    balance: U256::ONE << 90usize,
                    ..Default::default()
                })
            },
            &block,
            &ChainSpec {
                chain_id: 713_700,
                spec: SpecId::AMSTERDAM,
                h_batch: None,
            },
        )
        .unwrap();
        let [receipt] = output.receipts.as_slice() else {
            panic!("expected one receipt, got {output:?}");
        };
        let vector = (
            u8::from(receipt.status),
            receipt.gas_used,
            output.gas_used,
            state.balance(&recipient).unwrap(),
            state.balance(&coinbase).unwrap(),
            receipt.logs.len(),
        );
        eprintln!(
            "status={} gas={} block_gas={} recipient={} coinbase={} logs={}",
            vector.0, vector.1, vector.2, vector.3, vector.4, vector.5
        );
        assert_eq!(
            vector,
            (
                1,
                21_000,
                21_000,
                U256::ONE,
                U256::from(387381625547900583957000u128),
                1
            )
        );
    }

    #[test]
    fn empty_block_accepts_wide_base_fee() {
        let mut fee = [0; 32];
        fee[23] = 1;
        let state = FlatState::default();
        let absent = |_: Address| None;
        let result = plan_decoded(
            &Sequential,
            &NoNatives,
            state.view(),
            &absent,
            &wide_fee_context(fee),
            &[],
            &ChainSpec {
                chain_id: 713_715,
                spec: SpecId::AMSTERDAM,
                h_batch: None,
            },
        );
        assert!(result.is_ok(), "wide base fee was rejected: {result:?}");
    }

    #[test]
    fn unprotected_legacy_transaction_invalidates_the_block() {
        let (raw, sender) = sign(TxLegacy {
            chain_id: None,
            nonce: 0,
            gas_price: 10,
            gas_limit: 21_000,
            to: TxKind::Call(address!("1111111111111111111111111111111111111111")),
            value: U256::from(100u64),
            input: Bytes::new(),
        });
        let mut state =
            FlatState::with_account(0, sender, U256::from(1_000_000u64), 0, Vec::new(), [])
                .expect("state");
        let before = state.clone();
        let chain = ChainSpec {
            chain_id: 713_715,
            spec: SpecId::AMSTERDAM,
            h_batch: Some(0),
        };
        let error = execute_block(&mut state, &block(vec![raw.clone()]), &chain).unwrap_err();
        assert!(
            matches!(
                &error,
                BlockError::InvalidTx { index: 0, reason: InvalidTx::Decode(reason), .. }
                    if reason == "unprotected Ethereum transaction"
            ),
            "{error:?}"
        );
        assert_eq!(state.checksum(), before.checksum());
        assert!(admit(&raw, &chain, U256::ZERO).is_err());
    }

    #[test]
    fn a_rejected_transaction_has_no_receipt() {
        let (raw, sender) = signed_transfer();
        let chain = ChainSpec {
            chain_id: 713_715,
            spec: SpecId::AMSTERDAM,
            h_batch: Some(0),
        };
        // Stale, then with too low a balance.
        for (nonce, balance) in [(1, 1_000_000u64), (0, 1)] {
            let mut state =
                FlatState::with_account(0, sender, U256::from(balance), nonce, Vec::new(), [])
                    .expect("state");
            let output =
                execute_block(&mut state, &block(vec![raw.clone()]), &chain).expect("rejection");
            assert!(
                output.receipts.is_empty() && output.txs.is_empty(),
                "nonce {nonce}"
            );
        }
    }

    #[test]
    fn a_stale_transaction_over_the_block_gas_is_refused_for_gas() {
        let (raw, sender) = signed_transfer();
        let mut state =
            FlatState::with_account(0, sender, U256::from(1_000_000u64), 1, Vec::new(), [])
                .expect("state");
        let mut block = block(vec![raw]);
        block.context.gas_limit = 20_999;
        let chain = ChainSpec {
            chain_id: 713_715,
            spec: SpecId::PRAGUE,
            h_batch: Some(0),
        };
        let output = execute_block(&mut state, &block, &chain).expect("rejection");
        assert!(output.receipts.is_empty());
        assert_eq!(output.rejected[0].refusal, Refusal::GasLimitReached);
    }

    #[test]
    fn replayed_transaction_is_rejected_without_gas() {
        let (raw, sender) = signed_transfer();
        let mut state =
            FlatState::with_account(0, sender, U256::from(1_000_000u64), 0, Vec::new(), [])
                .expect("state");
        let block = block(vec![raw.clone(), raw]);
        let output = execute_block(
            &mut state,
            &block,
            &ChainSpec {
                chain_id: 713_715,
                spec: SpecId::AMSTERDAM,
                h_batch: Some(0),
            },
        )
        .expect("transfer");
        assert_eq!(output.receipts.len(), 1);
        assert!(output.receipts[0].status);
        assert_eq!(output.gas_used, output.receipts[0].gas_used);
        assert!(output
            .writes
            .windows(2)
            .all(|writes| writes[0].key <= writes[1].key));
        assert!(output
            .writes
            .iter()
            .all(|write| !matches!(write.value.as_deref(), Some(value) if value.is_empty())));
        assert_eq!(state.nonce(&sender).unwrap(), 1);
        assert_eq!(
            state
                .balance(&address!("1111111111111111111111111111111111111111").into_array())
                .unwrap(),
            U256::from(100)
        );
        assert_eq!(
            state.balance(&[0xd2; 20]).unwrap(),
            U256::from(output.receipts[0].gas_used as u128 * 8)
        );
    }

    #[test]
    fn failed_creation_reports_its_contract_address() {
        let (raw, sender) = sign(TxEip1559 {
            chain_id: 713_715,
            nonce: 0,
            max_priority_fee_per_gas: 1,
            max_fee_per_gas: 10,
            gas_limit: 100_000,
            to: TxKind::Create,
            value: U256::ZERO,
            access_list: Default::default(),
            // PUSH1 0 PUSH1 0 REVERT
            input: Bytes::from_static(&[0x60, 0x00, 0x60, 0x00, 0xfd]),
        });
        let mut state = FlatState::new();
        let balance = U256::from(10_000_000u64).to_be_bytes::<32>().to_vec();
        state
            .apply(
                1,
                &[flat::Write {
                    key: balance_key(&sender).to_vec(),
                    value: Some(balance),
                }],
            )
            .expect("fund sender");
        let output = execute_block(
            &mut state,
            &block(vec![raw]),
            &ChainSpec {
                chain_id: 713_715,
                spec: SpecId::AMSTERDAM,
                h_batch: Some(0),
            },
        )
        .expect("creation");
        assert!(!output.receipts[0].status);
        assert_eq!(
            output.receipts[0].contract_address,
            Some(Address::from(sender).create(0).into_array())
        );
    }

    #[test]
    fn accounts_without_state_read_as_funded() {
        let funded = U256::from(1u8) << 200;
        let (raw, sender) = signed_transfer();
        let mut state = FlatState::new();
        let output = execute_block_over(
            &Sequential,
            &NoNatives,
            &mut state,
            &move |_| Some(AccountInfo::from_balance(funded)),
            &block(vec![raw]),
            &ChainSpec {
                chain_id: 713_715,
                spec: SpecId::AMSTERDAM,
                h_batch: Some(0),
            },
        )
        .expect("transfer");
        assert!(output.receipts[0].status);
        let fee = U256::from(output.receipts[0].gas_used * 8);
        assert_eq!(
            state.balance(&sender).unwrap(),
            funded - fee - U256::from(100)
        );
        assert_eq!(
            state
                .balance(&address!("1111111111111111111111111111111111111111").into_array())
                .unwrap(),
            funded + U256::from(100)
        );
        assert_eq!(state.balance(&[0xd2; 20]).unwrap(), funded + fee);
    }

    #[test]
    fn executing_from_the_same_pre_state_is_deterministic() {
        let (raw, sender) = signed_transfer();
        let initial =
            FlatState::with_account(0, sender, U256::from(1_000_000u64), 0, Vec::new(), [])
                .expect("state");
        let block = block(vec![raw]);
        let chain = ChainSpec {
            chain_id: 713_715,
            spec: SpecId::AMSTERDAM,
            h_batch: Some(0),
        };
        let mut first_state = initial.clone();
        let mut second_state = initial;
        let first = execute_block(&mut first_state, &block, &chain).expect("first");
        let second = execute_block(&mut second_state, &block, &chain).expect("second");
        assert_eq!(first, second);
        assert_eq!(first_state.entries(), second_state.entries());
        assert_eq!(first_state.checksum(), second_state.checksum());
    }
}
