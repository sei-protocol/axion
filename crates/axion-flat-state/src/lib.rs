//! In-memory FlatKV state, layered views, and LtHash commitments.
//!
//! Owns [`FlatState`], [`Rows`], [`Layer`], [`View`], [`Pending`], analyzed
//! bytecode caching by hash, and FlatKV write diffing. Guards revision
//! consistency (`Pending` changes apply only on their original state revision)
//! and incremental lattice commitment equivalence. Carries no locks or disk
//! I/O; frozen layers keep reads consistent until the caller saves and rebases.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;
use std::ops::Bound::{Included, Unbounded};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use alloy_primitives::{
    keccak256,
    map::{HashMap, HashSet},
    Bytes, U256,
};
use axion_engine::StateReadError;
use axion_lthash::LtHash;
use axion_state_layout::{balance_key, code_hash_key, code_key, flat, nonce_key, storage_key};
use rayon::prelude::*;
use revm::state::Bytecode;

mod compact;
mod shared;
#[cfg(test)]
mod tests;
mod view;
mod writes;

pub use compact::{EvmWrites, StagedEvm};
pub use shared::{SharedKey, SharedRow};
pub use view::{Absent, AccountRows, Pending, Prior, RowChange, SharedChange, View, WithAbsent};
pub use writes::{diff_compact, diff_staged, diff_writes};

#[cfg(test)]
use view::MissingCode;

// Below this size, lattice hashing and write diffing stay on the calling
// thread, where they cost less than waking the thread pool.
const PARALLEL_WRITES: usize = 32;

const ACCOUNT_PREFIX: [u8; 5] = [b'e', b'v', b'm', b'/', axion_state_layout::NONCE_PREFIX];

fn is_account(key: &[u8]) -> bool {
    key.len() == 25 && key.starts_with(&ACCOUNT_PREFIX)
}

const CODE_PREFIX: &[u8] = b"evm/\x07";

/// Why staging or applying FlatKV writes failed.
#[derive(Debug)]
pub enum FlatStateError {
    Internal(String),
    State(StateReadError),
}

impl From<StateReadError> for FlatStateError {
    fn from(error: StateReadError) -> Self {
        Self::State(error)
    }
}

impl fmt::Display for FlatStateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::State(error) => error.fmt(f),
            Self::Internal(message) => f.write_str(message),
        }
    }
}

impl Error for FlatStateError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::State(error) => Some(error),
            Self::Internal(_) => None,
        }
    }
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

    /// The same result as [`Rows::get`], held independently of any snapshot
    /// or lock. A later save must not change the returned bytes.
    fn get_shared(&self, key: &[u8]) -> Result<Option<SharedRow>, StateReadError> {
        Ok(self.get(key)?.map(SharedRow::new))
    }

    /// Look up the prior image for a staged change. Immutable backings can
    /// lend both handles. A lock-backed store must release the lock and
    /// return an independently owned value instead.
    fn prior(&self, key: &[u8]) -> Result<Prior<'_>, StateReadError> {
        self.get_shared(key).map(Prior::Base)
    }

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
    pub(crate) rows: Shards,
    pub(crate) base: Option<Arc<dyn Rows>>,
}

impl Layer {
    /// The rows that differ from the base, `None` for deleted ones.
    pub fn changes(&self) -> impl Iterator<Item = (&[u8], Option<&Row>)> {
        self.rows.changes()
    }

    /// As in [`Self::changes`], but a store can retain a value without
    /// copying its bytes or keeping this layer alive.
    pub fn shared_changes(&self) -> impl Iterator<Item = (&[u8], Option<&SharedRow>)> {
        self.rows.shared_changes()
    }
}

impl Rows for Layer {
    fn get(&self, key: &[u8]) -> Result<Option<Row>, StateReadError> {
        match self.rows.lookup(key) {
            Some((_, row)) => Ok(row.map(SharedRow::to_row)),
            None => self.base.as_ref().map_or(Ok(None), |base| base.get(key)),
        }
    }

    fn get_shared(&self, key: &[u8]) -> Result<Option<SharedRow>, StateReadError> {
        match self.rows.lookup(key) {
            Some((_, row)) => Ok(row.cloned()),
            None => self
                .base
                .as_ref()
                .map_or(Ok(None), |base| base.get_shared(key)),
        }
    }

    fn prior(&self, key: &[u8]) -> Result<Prior<'_>, StateReadError> {
        match self.rows.lookup(key) {
            Some(row) => Ok(Prior::Held(row)),
            None => self
                .base
                .as_ref()
                .map_or(Ok(Prior::Base(None)), |base| base.prior(key)),
        }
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
        rows.extend(held.map(|(key, row)| (key.to_vec(), row.to_row())));
        Ok(rows.into_iter().collect())
    }
}

/// How many [`Shards`] the rows held in memory split into.
const SHARDS: usize = 64;

/// Rows held in memory, split by key hash so that a block's changes apply
/// to every shard at once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Shards(Vec<Shard>);

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Shard {
    // Account reads use the entire physical key. Keep range scans on the
    // ordered map for storage, code and metadata. Each row has one owner.
    accounts: HashMap<SharedKey, SharedRow>,
    ordered: BTreeMap<SharedKey, SharedRow>,
    /// Rows of the base deleted since.
    deleted: BTreeSet<SharedKey>,
    /// Rows written since that the base does not hold, so deleting one
    /// leaves nothing to delete from the base.
    /// Only membership matters. Saves iterate the ordered tombstones.
    fresh: HashSet<SharedKey>,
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
            shards.0[shard(&key)].set(key.as_slice().into(), Some(SharedRow::new(row)));
        }
        shards
    }
}

type Resident<'a> = (&'a SharedKey, Option<&'a SharedRow>);

impl Shards {
    fn shard(&self, key: &[u8]) -> &Shard {
        &self.0[shard(key)]
    }

    /// A miss falls through to the base. A found key with no value is a tombstone.
    fn lookup(&self, key: &[u8]) -> Option<Resident<'_>> {
        let shard = self.shard(key);
        let entry = if is_account(key) {
            shard.accounts.get_key_value(key)
        } else {
            shard.ordered.get_key_value(key)
        };
        if let Some((key, row)) = entry {
            return Some((key, Some(row)));
        }
        shard.deleted.get(key).map(|key| (key, None))
    }

    fn is_deleted(&self, key: &[u8]) -> bool {
        self.shard(key).deleted.contains(key)
    }

    /// The rows, in key order.
    fn entries(&self) -> flat::Entries {
        let rows = self.0.iter().flat_map(Shard::entries);
        rows.map(|(key, row)| (key.to_vec(), row.to_row()))
            .collect()
    }

    /// The rows, `None` for deleted ones, a shard at a time.
    fn changes(&self) -> impl Iterator<Item = (&[u8], Option<&Row>)> {
        self.shared_changes()
            .map(|(key, row)| (key, row.map(SharedRow::as_ref)))
    }

    fn shared_changes(&self) -> impl Iterator<Item = (&[u8], Option<&SharedRow>)> {
        self.0.iter().flat_map(|shard| {
            let written = shard.writes().map(|(key, row)| (key.as_ref(), Some(row)));
            written.chain(shard.deleted.iter().map(|key| (key.as_ref(), None)))
        })
    }

    /// The rows whose keys start with `prefix`, a shard at a time.
    fn prefixed<'a>(&'a self, prefix: &'a [u8]) -> impl Iterator<Item = (&'a [u8], &'a SharedRow)> {
        let accounts = prefix.len() <= 25
            && (prefix.starts_with(&ACCOUNT_PREFIX) || ACCOUNT_PREFIX.starts_with(prefix));
        self.0.iter().flat_map(move |shard| {
            let rows = shard
                .ordered
                .range::<[u8], _>((Included(prefix), Unbounded))
                .take_while(move |(key, _)| key.starts_with(prefix));
            let matching = accounts
                .then_some(&shard.accounts)
                .into_iter()
                .flatten()
                .filter(move |(key, _)| key.starts_with(prefix));
            rows.chain(matching).map(|(key, row)| (key.as_ref(), row))
        })
    }

    /// Applies `changes`, keeping the deleted keys of base rows if `based`.
    /// Batches of two or more rows carry a shard number for each change.
    fn apply(&mut self, changes: Vec<SharedChange>, at: &[u8], based: bool) {
        // Skip partitioning and scheduling when there is at most one row.
        match changes.as_slice() {
            [] => return,
            [(key, _, _)] => return self.0[shard(key)].apply(changes, based),
            _ => {}
        }
        assert_eq!(at.len(), changes.len());
        // A small commit spends more time handing off to Rayon than it
        // saves from parallel updates. The sealer already routed every key.
        const LOCAL_ROWS: usize = 1024;
        if changes.len() <= LOCAL_ROWS || rayon::current_num_threads() == 1 {
            for (change, &bucket) in changes.into_iter().zip(at) {
                self.0[usize::from(bucket)].apply_one(change, based);
            }
            return;
        }
        // Count each bucket first so growing it never recopies the row descriptors.
        let mut counts = [0; SHARDS];
        for &bucket in at {
            counts[usize::from(bucket)] += 1;
        }
        let mut parts = counts.map(Vec::with_capacity);
        for (change, &bucket) in changes.into_iter().zip(at) {
            parts[usize::from(bucket)].push(change);
        }
        // Avoid waking a full pool for a handful of inserts per shard.
        // Leave large commits free to split down to individual shards.
        const TARGET_ROWS_PER_TASK: usize = 256;
        let min_shards = (SHARDS * TARGET_ROWS_PER_TASK / at.len()).clamp(1, SHARDS);
        let shards = self.0.par_iter_mut().zip(parts).with_min_len(min_shards);
        shards.for_each(|(shard, changes)| shard.apply(changes, based));
    }
}

impl Shard {
    fn entries(&self) -> impl Iterator<Item = (&SharedKey, &SharedRow)> {
        self.ordered.iter().chain(&self.accounts)
    }

    /// Saving a layer visits written keys in order within each shard.
    /// Sort only references to accounts and stream the other rows in place.
    fn writes(&self) -> impl Iterator<Item = (&SharedKey, &SharedRow)> {
        let mut accounts: Vec<_> = self.accounts.iter().collect();
        accounts.sort_unstable_by_key(|&(key, _)| key);
        let mut accounts = accounts.into_iter().peekable();
        let mut ordered = self.ordered.iter().peekable();
        std::iter::from_fn(move || match (accounts.peek(), ordered.peek()) {
            (Some((a, _)), Some((b, _))) if a < b => accounts.next(),
            (_, Some(_)) => ordered.next(),
            _ => accounts.next(),
        })
    }

    fn set(&mut self, key: SharedKey, new: Option<SharedRow>) {
        match (is_account(&key), new) {
            (true, Some(row)) => self.accounts.insert(key, row),
            (true, None) => self.accounts.remove(&key),
            (false, Some(row)) => self.ordered.insert(key, row),
            (false, None) => self.ordered.remove(&key),
        };
    }

    fn apply(&mut self, changes: Vec<SharedChange>, based: bool) {
        for change in changes {
            self.apply_one(change, based);
        }
    }

    #[inline]
    fn apply_one(&mut self, (key, old, new): SharedChange, based: bool) {
        if new.is_none() {
            if old.is_none() {
                return;
            }
            if based && !self.fresh.remove(&key) {
                self.deleted.insert(key.clone());
            }
        } else if based && old.is_none() && !self.deleted.remove(&key) {
            // Overwrites already have a live row, so they cannot unmask
            // a base deletion. Only a previously absent key can be fresh.
            self.fresh.insert(key.clone());
        }
        self.set(key, new);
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
        self.rows
            .0
            .iter()
            .all(|shard| shard.ordered.is_empty() && shard.accounts.is_empty())
    }

    /// How many rows are held in memory, and how many base rows are deleted.
    pub fn held(&self) -> (usize, usize) {
        let shards = self.rows.0.iter();
        shards.fold((0, 0), |(rows, deleted), shard| {
            (
                rows + shard.ordered.len() + shard.accounts.len(),
                deleted + shard.deleted.len(),
            )
        })
    }

    /// The rows that differ from the base, `None` for deleted ones.
    pub fn changes(&self) -> impl Iterator<Item = (&[u8], Option<&Row>)> {
        self.rows.changes()
    }

    /// Changes without materialising a vector for each value.
    pub fn shared_changes(&self) -> impl Iterator<Item = (&[u8], Option<&SharedRow>)> {
        self.rows.shared_changes()
    }

    /// The stored row at physical key `key`.
    pub fn row(&self, key: &[u8]) -> Result<Option<Cow<'_, Row>>, StateReadError> {
        match self.rows.lookup(key) {
            Some((_, row)) => Ok(row.map(|row| Cow::Borrowed(row.as_ref()))),
            None => match &self.base {
                Some(base) => Ok(base.get(key)?.map(Cow::Owned)),
                None => Ok(None),
            },
        }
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

    /// Applies one block of writes. On error the state is unchanged.
    pub fn apply(&mut self, height: u64, writes: &[flat::Write]) -> Result<(), FlatStateError> {
        self.apply_store("evm", height, writes)
    }

    /// Applies one block of writes to `store`. On error the state is unchanged.
    pub fn apply_store(
        &mut self,
        store: &str,
        height: u64,
        writes: &[flat::Write],
    ) -> Result<(), FlatStateError> {
        let pending = self.view().stage(height, &[(store, writes)])?;
        self.apply_pending(pending)
            .map_err(FlatStateError::Internal)
    }

    pub fn with_account(
        height: u64,
        addr: [u8; 20],
        balance: U256,
        nonce: u64,
        code: Vec<u8>,
        storage: impl IntoIterator<Item = ([u8; 32], [u8; 32])>,
    ) -> Result<Self, FlatStateError> {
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

impl FlatState {
    pub(crate) fn storage_slots(
        &self,
        addr: &[u8; 20],
    ) -> Result<BTreeSet<[u8; 32]>, StateReadError> {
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
