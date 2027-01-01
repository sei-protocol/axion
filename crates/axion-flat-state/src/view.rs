//! Stages and reads row changes for execution without saving them.
//! Pending changes apply only to their original state revision; their index
//! and lattice delta are initialized once.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::{Arc, OnceLock};

use alloy_primitives::{map, Address, Bytes, B256, U256};
use axion_engine::{PreState, StateReadError};
use axion_lthash::LtHash;
use axion_state_layout::flat;
use rayon::prelude::*;
use revm::state::{AccountInfo, Bytecode};

use crate::{analyzed, code_entry, FlatState, FlatStateError, Revision, Row, PARALLEL_WRITES};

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
        self.delta.get_or_init(|| row_delta(&self.changes))
    }

    /// The delta without changes to physical keys starting with `prefix`,
    /// or `None` if no changes match. Call before [`Self::delta`] to compute
    /// both deltas while hashing each changed value only once.
    pub fn delta_without_prefix(&self, prefix: &[u8]) -> Option<LtHash> {
        let start = self
            .changes
            .partition_point(|(key, _, _)| key.as_slice() < prefix);
        let (before, rest) = self.changes.split_at(start);
        if !rest.first()?.0.starts_with(prefix) {
            return None;
        }
        let (matching, after) =
            rest.split_at(rest.partition_point(|(key, _, _)| key.starts_with(prefix)));

        // If another caller already populated the full delta, undo a small
        // matching range rather than rehashing a much larger remainder.
        if let Some(full) = self
            .delta
            .get()
            .filter(|_| matching.len() < before.len() + after.len())
        {
            let mut kept = full.clone();
            for (key, old, new) in matching {
                let old = old.as_ref().map(|(_, value)| value.as_slice());
                let new = new.as_ref().map(|(_, value)| value.as_slice());
                if old != new {
                    kept.update(key, new, old);
                }
            }
            return Some(kept);
        }

        let mut kept = row_delta(before);
        if !after.is_empty() {
            kept.merge(&row_delta(after));
        }
        self.delta.get_or_init(|| {
            let mut full = row_delta(matching);
            full.merge(&kept);
            full
        });
        Some(kept)
    }
}

fn row_delta(changes: &[RowChange]) -> LtHash {
    let apply = |delta: &mut LtHash, (key, old, new): &RowChange| {
        let old = old.as_ref().map(|(_, value)| value.as_slice());
        let new = new.as_ref().map(|(_, value)| value.as_slice());
        if old != new {
            delta.update(key, old, new);
        }
    };
    if changes.len() < PARALLEL_WRITES {
        let mut delta = LtHash::new();
        for change in changes {
            apply(&mut delta, change);
        }
        delta
    } else {
        // Box the 2 KiB LtHash accumulator so rayon's recursive join frames
        // do not overflow the 2 MiB worker stack in unoptimized builds.
        changes
            .par_iter()
            .fold(
                || Box::new(LtHash::new()),
                |mut delta, change| {
                    apply(&mut delta, change);
                    delta
                },
            )
            .reduce_with(|mut left, right| {
                left.merge(&right);
                left
            })
            .map(|delta| *delta)
            .unwrap_or_else(LtHash::new)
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
    ) -> Result<Pending, FlatStateError> {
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
    ) -> Result<Pending, FlatStateError> {
        if staged.on != self.revision() {
            return Err(FlatStateError::Internal(
                "rows staged on another state".into(),
            ));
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
    ) -> Result<Vec<RowChange>, FlatStateError> {
        let sorted = match stores {
            [("evm", writes)] if writes.len() >= PARALLEL_WRITES => flat::sorted_updates(writes),
            _ => None,
        };
        if let Some((rows, accounts)) = sorted {
            let rows = rows.par_iter().map(|write| {
                let part = flat::part("evm", write).map_err(FlatStateError::Internal)?;
                self.row_change(height, part.into())
            });
            let accounts = accounts
                .into_par_iter()
                .map(|update| self.row_change(height, update));
            return rows.chain(accounts).collect();
        }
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
        .map_err(FlatStateError::Internal)?;
        parts.par_sort_by(|left, right| left.key().cmp(right.key()));
        self.row_changes(height, flat::group(parts), parallel)
    }

    fn row_changes(
        &self,
        height: u64,
        updates: Vec<flat::Update<'_>>,
        parallel: bool,
    ) -> Result<Vec<RowChange>, FlatStateError> {
        let change = |update| self.row_change(height, update);
        if parallel {
            updates.into_par_iter().map(change).collect()
        } else {
            updates.into_iter().map(change).collect()
        }
    }

    fn row_change(
        &self,
        height: u64,
        update: flat::Update<'_>,
    ) -> Result<RowChange, FlatStateError> {
        let old = self.row(update.key())?.map(Cow::into_owned);
        let (key, new) = update
            .into_change(height, old.as_ref().map(|(_, value)| value.as_slice()))
            .map_err(FlatStateError::Internal)?;
        Ok((key, old, new))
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

    pub(super) fn account_row(
        &self,
        addr: &[u8; 20],
    ) -> Result<Option<flat::AccountRow>, StateReadError> {
        Ok(self
            .row(&flat::account_row_key(addr))?
            .and_then(|row| flat::AccountRow::parse(&row.1)))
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
        self.lattice.merge(pending.delta());
        self.lattice.merge(extra.delta());
        let Pending {
            revision,
            changes,
            code,
            index,
            ..
        } = pending;
        let Pending {
            changes: extra_changes,
            code: extra_code,
            ..
        } = extra;
        let based = self.base.is_some();
        rayon::join(
            || drop(index),
            || {
                self.rows.apply(changes, based);
                self.rows.apply(extra_changes, based);
            },
        );
        if !code.is_empty() || !extra_code.is_empty() {
            let index = Arc::make_mut(&mut self.code_by_hash);
            for (hash, code) in code.into_iter().chain(extra_code) {
                index.entry(hash).or_insert(code);
            }
        }
        self.revision = revision;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parallel_row_delta_matches_serial_on_2mib_stack() {
        let changes: Vec<RowChange> = (0..(PARALLEL_WRITES * 64) as u32)
            .map(|i| {
                let key = i.to_be_bytes().to_vec();
                let old = (i % 3 != 0).then(|| (flat::Database::Storage, vec![i as u8; 16]));
                let new = match i % 4 {
                    0 => old.clone(),
                    1 => None,
                    _ => Some((flat::Database::Storage, vec![i.wrapping_add(1) as u8; 16])),
                };
                (key, old, new)
            })
            .collect();

        let mut serial = LtHash::new();
        for (key, old, new) in &changes {
            let old = old.as_ref().map(|(_, value)| value.as_slice());
            let new = new.as_ref().map(|(_, value)| value.as_slice());
            if old != new {
                serial.update(key, old, new);
            }
        }

        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(4)
            .stack_size(2 * 1024 * 1024)
            .build()
            .unwrap();
        let parallel = pool.install(|| row_delta(&changes));
        assert_eq!(parallel, serial);
    }
}
