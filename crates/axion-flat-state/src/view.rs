//! Stages and reads row changes for execution without saving them.
//! Pending changes apply only to their original state revision; their index
//! and lattice delta are initialized once.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::hash::BuildHasher;
use std::sync::{Arc, OnceLock};

use alloy_primitives::{map, Address, Bytes, B256, U256};
use axion_engine::{PreState, StateReadError};
use axion_lthash::LtHash;
use axion_state_layout::{flat, STORAGE_PREFIX};
use rayon::prelude::*;
use revm::state::{AccountInfo, Bytecode};

use crate::{
    analyzed, code_entry, FlatState, FlatStateError, Revision, Row, SharedKey, SharedRow,
    PARALLEL_WRITES,
};

/// A row change one block makes: the physical key, and its row before and
/// after.
pub type RowChange = (Vec<u8>, Option<Row>, Option<Row>);

/// A physical change retaining only the affected rows, independently of
/// the parent plan or frozen layer that supplied them.
pub type SharedChange = (SharedKey, Option<SharedRow>, Option<SharedRow>);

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
    changes: Vec<SharedChange>,
    owned: OnceLock<Vec<RowChange>>,
    code: BTreeMap<[u8; 32], Bytecode>,
    prepared: OnceLock<PreparedRows>,
    /// A candidate row per key hash. The full keys stay in `changes`.
    index: OnceLock<map::HashMap<u64, usize>>,
}

impl Pending {
    /// The changed rows in physical key order. Materialises an owned copy
    /// on first use. Prefer [`Self::shared_changes`] when reading rows.
    pub fn changes(&self) -> &[RowChange] {
        self.owned.get_or_init(|| {
            self.changes
                .iter()
                .map(|(key, old, new)| {
                    (
                        key.to_vec(),
                        old.as_ref().map(SharedRow::to_row),
                        new.as_ref().map(SharedRow::to_row),
                    )
                })
                .collect()
        })
    }

    /// The changed rows in physical key order, without copying their bytes.
    pub fn shared_changes(&self) -> &[SharedChange] {
        &self.changes
    }

    /// Returns the changed word (zero for a deletion), or no result if
    /// the caller must read the pre-state.
    pub fn storage_change(&self, address: &[u8; 20], slot: &[u8; 32]) -> Option<[u8; 32]> {
        self.get(&flat::storage_row_key(address, slot))
            .map(|(_, row)| slot_value(row.map(SharedRow::value)))
    }

    /// The row at `key` once these changes apply, if they change it.
    fn get(&self, key: &[u8]) -> Option<crate::Resident<'_>> {
        if let Some(index) = self.index.get() {
            let at = *index.get(&index.hasher().hash_one(key))?;
            let (candidate, _, new) = &self.changes[at];
            if candidate.as_ref() == key {
                return Some((candidate, new.as_ref()));
            }
            // A collision can hide another changed key, including a deletion.
            // Fall back to the same exact search as an unindexed read.
        }
        let at = self
            .changes
            .binary_search_by(|(changed, _, _)| changed.as_ref().cmp(key))
            .ok()?;
        let (key, _, new) = &self.changes[at];
        Some((key, new.as_ref()))
    }

    fn index(&self) {
        self.index.get_or_init(|| {
            let mut index = map::HashMap::<u64, usize>::with_capacity_and_hasher(
                self.changes.len(),
                Default::default(),
            );
            for (at, (key, _, _)) in self.changes.iter().enumerate() {
                let hash = index.hasher().hash_one(key.as_ref());
                index.insert(hash, at);
            }
            index
        });
    }

    /// What applying these changes adds to the lattice, computed once.
    pub fn delta(&self) -> &LtHash {
        &self
            .prepared
            .get_or_init(|| PreparedRows::new(&self.changes))
            .delta
    }

    /// The delta without changes to physical keys starting with `prefix`,
    /// or `None` if no changes match. Call before [`Self::delta`] to compute
    /// both deltas and shard destinations in a single pass.
    pub fn delta_without_prefix(&self, prefix: &[u8]) -> Option<LtHash> {
        let start = self
            .changes
            .partition_point(|(key, _, _)| key.as_ref() < prefix);
        let (before, rest) = self.changes.split_at(start);
        if !rest.first()?.0.starts_with(prefix) {
            return None;
        }
        let (matching, after) =
            rest.split_at(rest.partition_point(|(key, _, _)| key.starts_with(prefix)));
        if matching.len() == self.changes.len() {
            self.delta();
            return Some(LtHash::new());
        }

        // If another caller already populated the full delta, undo a small
        // matching range rather than rehashing a much larger remainder.
        if let Some(full) = self
            .prepared
            .get()
            .filter(|_| matching.len() < before.len() + after.len())
        {
            let mut kept = full.delta.clone();
            for (key, old, new) in matching {
                let old = old.as_ref().map(SharedRow::value);
                let new = new.as_ref().map(SharedRow::value);
                if old != new {
                    kept.update(key, new, old);
                }
            }
            return Some(kept);
        }

        let mut shards = vec![0; self.changes.len()];
        let (leading, rest) = shards.split_at_mut(start);
        let (excluded, trailing) = rest.split_at_mut(matching.len());
        let mut kept = row_delta(before, leading);
        if !after.is_empty() {
            kept.merge(&row_delta(after, trailing));
        }
        if self.prepared.get().is_none() {
            let mut delta = row_delta(matching, excluded);
            delta.merge(&kept);
            let _ = self.prepared.set(PreparedRows { delta, shards });
        }
        Some(kept)
    }
}

/// Compute shard destinations alongside the lattice delta while each key
/// is hot. The follower normally does this while sealing the road.
#[derive(Debug)]
struct PreparedRows {
    delta: LtHash,
    shards: Vec<u8>,
}

impl PreparedRows {
    fn new(changes: &[SharedChange]) -> Self {
        // A single row applies directly, without a routing buffer.
        if changes.len() <= 1 {
            let mut delta = LtHash::new();
            for row in changes {
                update(&mut delta, row);
            }
            return Self {
                delta,
                shards: Vec::new(),
            };
        }
        let mut shards = vec![0; changes.len()];
        let delta = row_delta(changes, &mut shards);
        Self { delta, shards }
    }
}

fn update(delta: &mut LtHash, (key, old, new): &SharedChange) {
    let old = old.as_ref().map(SharedRow::value);
    let new = new.as_ref().map(SharedRow::value);
    if old != new {
        delta.update(key, old, new);
    }
}

fn row_delta(changes: &[SharedChange], shards: &mut [u8]) -> LtHash {
    const { assert!(crate::SHARDS <= u8::MAX as usize + 1) };
    debug_assert_eq!(changes.len(), shards.len());
    let accumulate = |delta: &mut LtHash, rows: &[SharedChange], ids: &mut [u8]| {
        for (row, id) in rows.iter().zip(ids) {
            *id = crate::shard(&row.0) as u8;
            update(delta, row);
        }
    };
    if changes.len() <= PARALLEL_WRITES {
        let mut delta = LtHash::new();
        accumulate(&mut delta, changes, shards);
        delta
    } else {
        // Keep the 2 KiB accumulator out of recursive Rayon join frames
        // on the 2 MiB worker stack in unoptimized builds.
        changes
            .par_chunks(PARALLEL_WRITES)
            .zip(shards.par_chunks_mut(PARALLEL_WRITES))
            .fold(
                || Box::new(LtHash::new()),
                |mut delta, (rows, ids)| {
                    accumulate(&mut delta, rows, ids);
                    delta
                },
            )
            .reduce_with(|mut left, right| {
                left.merge(&right);
                left
            })
            .map(|delta| *delta)
            .unwrap_or_default()
    }
}

/// A [`FlatState`] as execution reads it, optionally with a [`Pending`]
/// block's changes over it.
#[derive(Clone, Copy)]
pub struct View<'a> {
    state: &'a FlatState,
    pending: Option<&'a Pending>,
    accounts: Option<&'a dyn AccountLookup>,
}

/// A bounded cache of physical account and code rows from one parent.
/// A collision costs another read. Only an exact key can supply a prior.
pub struct AccountRows<'a> {
    parent: View<'a>,
    hasher: map::DefaultHashBuilder,
    slots: Vec<OnceLock<([u8; 25], Prior<'a>)>>,
}

impl AccountRows<'_> {
    /// Share successful reads below all logical overlays and synthetic accounts.
    pub fn view(&self) -> View<'_> {
        View {
            state: self.parent.state,
            pending: self.parent.pending,
            accounts: Some(self),
        }
    }
}

trait AccountLookup: Sync {
    fn lookup(&self, key: &[u8; 25]) -> Result<Prior<'_>, StateReadError>;
}

impl AccountLookup for AccountRows<'_> {
    fn lookup(&self, key: &[u8; 25]) -> Result<Prior<'_>, StateReadError> {
        let start = self.hasher.hash_one(key) as usize;
        for i in 0..2 {
            let slot = &self.slots[start.wrapping_add(i) & (self.slots.len() - 1)];
            if let Some((stored, prior)) = slot.get() {
                if stored == key {
                    return Ok(prior.clone());
                }
                continue;
            }
            // Never hold a lock across the backing read or retain an error.
            // A concurrent first reader can win this slot for another key.
            let prior = self.parent.prior(key)?;
            let _ = slot.set((*key, prior.clone()));
            return Ok(prior);
        }
        self.parent.prior(key)
    }
}

pub(super) fn slot_value(row: Option<&[u8]>) -> [u8; 32] {
    row.and_then(|row| row.get(9..).and_then(|value| value.try_into().ok()))
        .unwrap_or([0; 32])
}

/// Borrow resident keys and rows until the diff actually emits a change.
/// Rows returned by a backing can be moved straight into the plan.
#[derive(Clone)]
pub enum Prior<'a> {
    /// The key must match the requested bytes. A missing value masks older rows.
    Held((&'a SharedKey, Option<&'a SharedRow>)),
    /// Snapshot of the value, or absence, from an external backing.
    Base(Option<SharedRow>),
}

impl Prior<'_> {
    pub(super) fn value(&self) -> Option<&[u8]> {
        match self {
            Self::Held((_, row)) => row.map(SharedRow::value),
            Self::Base(row) => row.as_ref().map(SharedRow::value),
        }
    }

    pub(super) fn change(self, key: &[u8], new: Option<SharedRow>) -> SharedChange {
        let (key, old) = match self {
            Self::Held((stored, row)) => {
                debug_assert_eq!(stored.as_ref(), key);
                (stored.clone(), row.cloned())
            }
            Self::Base(row) => (SharedKey::from(key), row),
        };
        (key, old, new)
    }
}

impl<'a> View<'a> {
    /// Reserve room for the two physical rows of each sender at half
    /// occupancy. Limit the allocation even for very large cuts.
    pub fn account_rows(&self, count: usize) -> AccountRows<'a> {
        let capacity = count.clamp(1, 4096).next_power_of_two() * 4;
        let mut slots = Vec::with_capacity(capacity);
        slots.resize_with(capacity, OnceLock::new);
        AccountRows {
            parent: *self,
            hasher: Default::default(),
            slots,
        }
    }

    /// Snapshot one physical row without requiring a vector of its bytes.
    /// Pending deletions mask both resident rows and the backing store.
    pub fn shared_row(&self, key: &[u8]) -> Result<Option<SharedRow>, StateReadError> {
        Ok(match self.prior(key)? {
            Prior::Held((_, row)) => row.cloned(),
            Prior::Base(row) => row,
        })
    }

    /// The row at physical key `key`.
    pub fn row(&self, key: &[u8]) -> Result<Option<Cow<'a, Row>>, StateReadError> {
        match self.pending.and_then(|pending| pending.get(key)) {
            Some((_, row)) => Ok(row.map(|row| Cow::Borrowed(row.as_ref()))),
            None => self.state.row(key),
        }
    }

    /// Only typed account and code accesses use the table. Storage and
    /// unrelated rows keep their usual read path.
    pub(super) fn account_prior(&self, key: &[u8; 25]) -> Result<Prior<'a>, StateReadError> {
        match self.accounts {
            Some(accounts) => accounts.lookup(key),
            None => self.prior(key),
        }
    }

    /// Snapshot a row for sealing without retaining the whole source view.
    pub(super) fn prior(&self, key: &[u8]) -> Result<Prior<'a>, StateReadError> {
        match self
            .pending
            .and_then(|pending| pending.get(key))
            .or_else(|| self.state.rows.lookup(key))
        {
            Some(row) => Ok(Prior::Held(row)),
            None => self
                .state
                .base
                .as_ref()
                .map_or(Ok(Prior::Base(None)), |base| base.prior(key)),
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
            .account_prior(&flat::code_row_key(addr))?
            .value()
            .and_then(|row| row.get(9..).map(ToOwned::to_owned))
            .unwrap_or_default())
    }

    pub fn code_hash(&self, addr: &[u8; 20]) -> Result<Option<[u8; 32]>, StateReadError> {
        Ok(self
            .account_row(addr)?
            .map(|row| row.code_hash)
            .filter(|hash| *hash != [0; 32]))
    }

    pub fn storage(&self, addr: &[u8; 20], slot: &[u8; 32]) -> Result<[u8; 32], StateReadError> {
        Ok(slot_value(
            self.prior(&flat::storage_row_key(addr, slot))?.value(),
        ))
    }

    /// Reads one block's writes to each store at `height` against this view
    /// into the rows they change, without applying them. Writes to one store
    /// apply in order.
    pub fn stage(
        &self,
        height: u64,
        stores: &[(&str, &[flat::Write])],
    ) -> Result<Pending, FlatStateError> {
        Ok(self.stage_rows(self.changes(height, stores)?))
    }

    /// The caller emits one change per physical key in strict key order.
    pub(super) fn stage_rows(&self, changes: Vec<SharedChange>) -> Pending {
        debug_assert!(changes.is_sorted_by(|a, b| a.0 < b.0));
        let code = code_of(&changes);
        self.pending(changes, code)
    }

    /// [`View::stage`] of `stores` added to `staged`, which this view staged.
    /// `stores` must not change a row `staged` changes.
    pub fn stage_onto(
        &self,
        staged: Pending,
        height: u64,
        stores: &[(&str, &[flat::Write])],
    ) -> Result<Pending, FlatStateError> {
        if staged.on != self.revision() {
            return Err(FlatStateError::Internal(
                "rows staged on another state".into(),
            ));
        }
        if stores.iter().all(|(_, writes)| writes.is_empty()) {
            // Keep the rows and any cached delta/index, but plans staged
            // against the pre-extension revision must still be rejected.
            return Ok(Pending {
                revision: Revision::default(),
                ..staged
            });
        }
        let more = self.changes(height, stores)?;
        let mut code = staged.code;
        code.extend(code_of(&more));
        // The usual evmonly/ metadata sorts strictly after all evm/ rows.
        // Equal boundary keys must still go through duplicate detection.
        if staged
            .changes
            .last()
            .zip(more.first())
            .is_none_or(|(last, first)| last.0 < first.0)
        {
            let mut changes = staged.changes;
            changes.reserve_exact(more.len());
            changes.extend(more);
            return Ok(self.pending(changes, code));
        }
        let mut more = more.into_iter().peekable();
        let mut changes = Vec::with_capacity(staged.changes.len() + more.len());
        for change in staged.changes {
            while let Some(next) = more.next_if(|next| next.0 < change.0) {
                changes.push(next);
            }
            if more.peek().is_some_and(|next| next.0 == change.0) {
                return Err(FlatStateError::Internal("a row is staged twice".into()));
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
    ) -> Result<Vec<SharedChange>, FlatStateError> {
        // A sorted EVM diff starts with unique storage keys. No account
        // field can map into this prefix. Fuse placement and row creation
        // for it and keep the general stable grouping for everything else.
        if let [("evm", writes)] = stores {
            let count = writes
                .iter()
                .take_while(|w| flat::kind(&w.key) == flat::Kind::Storage)
                .count();
            let (slots, tail) = writes.split_at(count);
            if count >= PARALLEL_WRITES
                && slots.is_sorted_by(|a, b| a.key < b.key)
                && tail
                    .iter()
                    .all(|w| w.key.first().is_some_and(|&p| p > STORAGE_PREFIX))
            {
                let (slots, tail) = rayon::join(
                    || {
                        slots
                            .par_iter()
                            .map(|w| {
                                let part =
                                    flat::part("evm", w).map_err(FlatStateError::Internal)?;
                                self.change(height, part.into_update())
                            })
                            .collect::<Result<Vec<_>, _>>()
                    },
                    || self.grouped_changes(height, &[("evm", tail)]),
                );
                let mut rows = slots?;
                let tail = tail?;
                rows.reserve_exact(tail.len());
                rows.extend(tail);
                return Ok(rows);
            }
        }
        self.grouped_changes(height, stores)
    }

    fn grouped_changes(
        &self,
        height: u64,
        stores: &[(&str, &[flat::Write])],
    ) -> Result<Vec<SharedChange>, FlatStateError> {
        let parallel =
            stores.iter().map(|(_, writes)| writes.len()).sum::<usize>() >= PARALLEL_WRITES;
        let accounts = match stores {
            [("evm", writes)] if parallel => flat::account_updates(writes),
            _ => None,
        };
        if let Some(updates) = accounts {
            return updates
                .into_par_iter()
                .map(|u| self.change(height, u))
                .collect();
        }
        let mut parts = if parallel {
            stores
                .par_iter()
                .flat_map(|(store, writes)| {
                    writes.par_iter().map(move |write| flat::part(store, write))
                })
                .collect::<Result<Vec<_>, _>>()
        } else {
            stores
                .iter()
                .flat_map(|(store, writes)| {
                    writes.iter().map(move |write| flat::part(store, write))
                })
                .collect::<Result<Vec<_>, _>>()
        }
        .map_err(FlatStateError::Internal)?;
        // A storage-only diff is already ordered. A stable sort is still
        // needed when multiple fields map to the same physical account row.
        if !parts.is_sorted_by(|left, right| left.key() <= right.key()) {
            parts.par_sort_by(|left, right| left.key().cmp(right.key()));
        }
        let updates = flat::group(parts);
        let change = |update| self.change(height, update);
        if parallel {
            updates.into_par_iter().map(change).collect()
        } else {
            updates.into_iter().map(change).collect()
        }
    }

    fn change(
        &self,
        height: u64,
        update: flat::Update<'_>,
    ) -> Result<SharedChange, FlatStateError> {
        let old = self.prior(update.key())?;
        let (key, new) = update
            .into_change(height, old.value())
            .map_err(FlatStateError::Internal)?;
        Ok(old.change(&key, new.map(SharedRow::new)))
    }

    fn pending(&self, changes: Vec<SharedChange>, code: BTreeMap<[u8; 32], Bytecode>) -> Pending {
        Pending {
            on: self.revision(),
            revision: Revision::default(),
            changes,
            owned: OnceLock::new(),
            code,
            prepared: OnceLock::new(),
            index: OnceLock::new(),
        }
    }

    /// The revision this view reads.
    fn revision(&self) -> Revision {
        self.pending
            .map_or(self.state.revision, |pending| pending.revision)
    }

    pub(super) fn account_row(
        &self,
        addr: &[u8; 20],
    ) -> Result<Option<flat::AccountRow>, StateReadError> {
        Ok(self
            .account_prior(&flat::account_row_key(addr))?
            .value()
            .and_then(flat::AccountRow::parse))
    }

    fn analyzed_code(&self, hash: &[u8; 32]) -> Option<&'a Bytecode> {
        self.pending
            .and_then(|pending| pending.code.get(hash))
            .or_else(|| self.state.code_by_hash.get(hash))
    }

    pub(crate) fn storage_slots(
        &self,
        addr: &[u8; 20],
    ) -> Result<BTreeSet<[u8; 32]>, StateReadError> {
        let mut slots = self.state.storage_slots(addr)?;
        let Some(pending) = self.pending else {
            return Ok(slots);
        };
        let prefix = [&b"evm/\x03"[..], addr].concat();
        let from = pending
            .changes
            .partition_point(|(key, _, _)| key.as_ref() < prefix.as_slice());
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
fn code_of(changes: &[SharedChange]) -> BTreeMap<[u8; 32], Bytecode> {
    let first = changes.partition_point(|(key, _, _)| key.as_ref() < crate::CODE_PREFIX);
    changes[first..]
        .iter()
        .take_while(|(key, _, _)| key.starts_with(crate::CODE_PREFIX))
        .filter_map(|(key, _, new)| new.as_ref().and_then(|row| code_entry(key, row.value())))
        .collect()
}

/// What an account with no state reads as during execution.
pub type Absent = dyn Fn(Address) -> Option<AccountInfo> + Sync;

/// FlatState as execution sees it: an account with no row reads as `absent`
/// says.
pub struct WithAbsent<'a> {
    pub state: View<'a>,
    pub absent: &'a Absent,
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
pub(crate) struct MissingCode(B256);

impl fmt::Display for MissingCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "missing bytecode for {}", self.0)
    }
}

impl std::error::Error for MissingCode {}

impl FlatState {
    /// This state as execution reads it.
    pub fn view(&self) -> View<'_> {
        View {
            state: self,
            pending: None,
            accounts: None,
        }
    }

    /// This state as it reads once `pending`, staged on it, applies.
    pub fn after<'a>(&'a self, pending: &'a Pending) -> Result<View<'a>, String> {
        self.check_staged(pending)?;
        pending.index();
        Ok(View {
            state: self,
            pending: Some(pending),
            accounts: None,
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
        let revision = pending.revision;
        self.apply_rows(pending);
        self.revision = revision;
        Ok(())
    }

    fn apply_rows(&mut self, pending: Pending) {
        let Pending {
            changes,
            prepared,
            code,
            index,
            ..
        } = pending;
        drop(index);
        let rows = prepared.get_or_init(|| PreparedRows::new(&changes));
        self.lattice.merge(&rows.delta);
        self.rows.apply(changes, &rows.shards, self.base.is_some());
        if !code.is_empty() {
            let index = Arc::make_mut(&mut self.code_by_hash);
            for (hash, code) in code {
                index.entry(hash).or_insert(code);
            }
        }
    }

    /// Applies `pending` together with a disjoint `extra` staged on the same
    /// state, advancing the state's revision to `pending`'s. A subsequent plan
    /// staged on [`FlatState::after`] of `pending` stays valid only if it
    /// neither reads nor writes any row touched by `extra`, since
    /// [`FlatState::after`] does not include `extra`'s writes.
    pub fn apply_pending_with(&mut self, pending: Pending, extra: Pending) -> Result<(), String> {
        self.check_staged(&pending)?;
        self.check_staged(&extra)?;
        for (key, _, _) in &extra.changes {
            if pending
                .changes
                .binary_search_by(|(k, _, _)| k.cmp(key))
                .is_ok()
            {
                return Err("a row is staged twice".to_owned());
            }
        }
        let revision = pending.revision;
        self.apply_rows(pending);
        self.apply_rows(extra);
        self.revision = revision;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parallel_row_delta_matches_serial_on_2mib_stack() {
        let changes: Vec<SharedChange> = (0..(PARALLEL_WRITES * 64) as u32)
            .map(|i| {
                let key = i.to_be_bytes().to_vec();
                let old = (i % 3 != 0).then(|| (flat::Database::Storage, vec![i as u8; 16]));
                let new = match i % 4 {
                    0 => old.clone(),
                    1 => None,
                    _ => Some((flat::Database::Storage, vec![i.wrapping_add(1) as u8; 16])),
                };
                (
                    key.as_slice().into(),
                    old.map(SharedRow::new),
                    new.map(SharedRow::new),
                )
            })
            .collect();

        let mut serial = LtHash::new();
        for (key, old, new) in &changes {
            let old = old.as_ref().map(SharedRow::value);
            let new = new.as_ref().map(SharedRow::value);
            if old != new {
                serial.update(key, old, new);
            }
        }

        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(4)
            .stack_size(2 * 1024 * 1024)
            .build()
            .unwrap();
        let parallel = pool.install(|| PreparedRows::new(&changes).delta);
        assert_eq!(parallel, serial);
    }

    #[test]
    fn pending_delta_matches_serial_updates_across_chunk_boundaries() {
        let state = FlatState::new();
        let n = PARALLEL_WRITES;
        for count in [0, 1, n - 1, n, n + 1, 2 * n, 3 * n + 7, 1025] {
            let mut expected = LtHash::new();
            let mut changes = Vec::new();
            for i in 0..count {
                let key = i.to_be_bytes().to_vec();
                let old = vec![1; 41];
                let new = vec![2; if i.is_multiple_of(7) { 1031 } else { 41 }];
                let (before, after) = match i % 4 {
                    0 => (None, Some(new)),
                    1 => (Some(old), None),
                    2 => (Some(old), Some(new)),
                    _ => (Some(old.clone()), Some(old)),
                };
                expected.update(&key, before.as_deref(), after.as_deref());
                let row = |bytes| SharedRow::new((flat::Database::Misc, bytes));
                changes.push((key.as_slice().into(), before.map(row), after.map(row)));
            }
            let pending = state.view().pending(changes, BTreeMap::new());
            assert_eq!(pending.delta(), &expected, "{count} rows");
            // Even unchanged rows have a destination. Singleton changes
            // take the direct path and need no routing buffer.
            let shards = &pending.prepared.get().unwrap().shards;
            if count <= 1 {
                assert!(shards.is_empty());
            } else {
                assert_eq!(shards.len(), count);
                for (id, (key, _, _)) in shards.iter().zip(pending.shared_changes()) {
                    assert_eq!(usize::from(*id), crate::shard(key));
                }
            }
        }
    }

    #[test]
    fn account_table_falls_back_when_both_slots_hold_other_keys() {
        let address = [7; 20];
        let key = flat::account_row_key(&address);
        let mut state = FlatState::new();
        let write = flat::Write {
            key: axion_state_layout::nonce_key(&address).to_vec(),
            value: Some(19u64.to_be_bytes().to_vec()),
        };
        state.apply(1, &[write]).unwrap();
        let rows = state.view().account_rows(1);
        let start = rows.hasher.hash_one(key) as usize;
        for i in 0..2 {
            let at = start.wrapping_add(i) & (rows.slots.len() - 1);
            let other = flat::account_row_key(&[i as u8; 20]);
            assert!(rows.slots[at].set((other, Prior::Base(None))).is_ok());
        }
        assert_eq!(rows.view().nonce(&address).unwrap(), 19);
    }

    #[test]
    fn pending_index_checks_full_keys_even_on_collisions() {
        let state = FlatState::new();
        let row = SharedRow::new((flat::Database::Misc, vec![7]));
        let mut pending = state.view().pending(
            vec![
                (SharedKey::from([1].as_slice()), None, Some(row.clone())),
                (SharedKey::from([2].as_slice()), Some(row.clone()), None),
            ],
            BTreeMap::new(),
        );
        let check = |pending: &Pending| {
            assert_eq!(pending.get(&[1]).map(|(_, r)| r), Some(Some(&row)));
            assert_eq!(pending.get(&[2]).map(|(_, r)| r), Some(None));
            assert_eq!(pending.get(&[3]), None);
        };
        check(&pending);
        pending.index();
        check(&pending);

        // Simulate each lookup hitting a different key's row offset.
        let index = pending.index.get_mut().unwrap();
        for (byte, at) in [(1u8, 1), (2, 0), (3, 0)] {
            let hash = index.hasher().hash_one([byte].as_slice());
            index.insert(hash, at);
        }
        check(&pending);
    }
}
