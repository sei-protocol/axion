//! Multi-version memory: every location keeps one entry per transaction that
//! wrote it, and a read at transaction `t` sees the highest entry below `t`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::hash::{BuildHasher, BuildHasherDefault, Hasher};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, RwLock};

use alloy_primitives::{Address, B256, U256};
use axion_engine::{AccountChange, EngineError, PreState, StateReadError};
use rayon::prelude::*;
use revm::primitives::KECCAK_EMPTY;
use revm::state::{AccountInfo, Bytecode};

use crate::metrics::ConflictKind;
use crate::MemoryError;

const SHARDS: usize = 64;

/// FxHash: locations are addresses and slots, so a fast hash is enough.
#[derive(Default)]
pub(crate) struct FxHasher(u64);

impl Hasher for FxHasher {
    fn write(&mut self, bytes: &[u8]) {
        for chunk in bytes.chunks(8) {
            let mut word = [0; 8];
            word[..chunk.len()].copy_from_slice(chunk);
            self.write_u64(u64::from_le_bytes(word));
        }
    }

    fn write_u64(&mut self, word: u64) {
        self.0 = (self.0.rotate_left(5) ^ word).wrapping_mul(0x51_7c_c1_b7_27_22_0a_95);
    }

    fn finish(&self) -> u64 {
        self.0
    }
}

pub(crate) type Fx = BuildHasherDefault<FxHasher>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Location {
    Account(Address),
    Slot(Address, U256),
    /// The account's storage was wiped, by creation or self-destruct.
    Reset(Address),
}

#[derive(Debug)]
pub(crate) enum Entry {
    /// The writer is re-executing; readers wait for it.
    Estimate,
    Account(Option<AccountInfo>),
    /// A fee credited to the coinbase; kept per transaction, outside the map.
    Credit(U256),
    Slot(U256),
    Reset,
}

/// The part of an account a transaction can observe through `basic`.
pub(crate) type Seen = Option<(U256, u64, B256)>;

pub(crate) fn account_fields(info: &AccountInfo) -> (U256, u64, B256) {
    (info.balance, info.nonce, info.code_hash)
}

pub(crate) fn seen(info: &Option<AccountInfo>) -> Seen {
    info.as_ref().map(account_fields)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Read {
    Account {
        address: Address,
        seen: Seen,
        from_pre: bool,
    },
    Slot {
        address: Address,
        slot: U256,
        value: U256,
        from_pre: bool,
    },
    UnwrittenSlot {
        address: Address,
        slot: U256,
    },
    RegistryUnwritten,
}

/// The entries of one location, sorted by writer. Most locations have one.
#[derive(Debug, Default)]
struct Versions(Vec<(usize, Entry)>);

impl Versions {
    // Account entries are large and most keys have exactly one writer.
    fn compact() -> Self {
        Self(Vec::with_capacity(1))
    }

    fn publish(&mut self, tx: usize, entry: Entry) {
        if self.0.last().is_none_or(|(writer, _)| *writer < tx) {
            self.0.push((tx, entry));
        } else {
            // Replacement, estimate or out-of-order writer.
            self.insert(tx, entry);
        }
    }

    /// The entries of writers below `tx`.
    fn below(&self, tx: usize) -> &[(usize, Entry)] {
        // In-order execution sees the newest writer. Validation often
        // finds the validating transaction's own write at the end.
        match self.0.last() {
            None => &[],
            Some((last, _)) if *last < tx => &self.0,
            Some((last, _)) if *last == tx => &self.0[..self.0.len() - 1],
            _ => &self.0[..self.0.partition_point(|(writer, _)| *writer < tx)],
        }
    }

    fn insert(&mut self, tx: usize, entry: Entry) {
        match self.0.binary_search_by_key(&tx, |(writer, _)| *writer) {
            Ok(index) => self.0[index].1 = entry,
            Err(index) => self.0.insert(index, (tx, entry)),
        }
    }

    fn remove(&mut self, tx: usize) {
        if let Ok(index) = self.0.binary_search_by_key(&tx, |(writer, _)| *writer) {
            self.0.remove(index);
        }
    }

    fn get_mut(&mut self, tx: usize) -> Option<&mut Entry> {
        let index = self
            .0
            .binary_search_by_key(&tx, |(writer, _)| *writer)
            .ok()?;
        Some(&mut self.0[index].1)
    }
}

/// The last writes in one shard, by kind.
#[derive(Default)]
struct Latest {
    resets: Vec<(Address, usize)>,
    infos: Vec<(Address, Option<AccountInfo>)>,
    slots: Vec<(Address, U256, usize, U256)>,
}

fn with_credit(
    info: Option<AccountInfo>,
    credit: U256,
) -> Result<Option<AccountInfo>, MemoryError> {
    if credit.is_zero() {
        return Ok(info);
    }
    let mut info = info.unwrap_or_default();
    info.balance = info
        .balance
        .checked_add(credit)
        .ok_or(MemoryError::BalanceOverflow)?;
    Ok(Some(info))
}

pub(crate) struct Memory<'a> {
    pre: &'a dyn PreState,
    shards: Vec<RwLock<HashMap<Location, Versions, Fx>>>,
    // Most calls publish once. Keep the keys for withdrawal, but build
    // membership sets only when a later incarnation replaces a write.
    written: Vec<Mutex<Vec<Location>>>,
    /// Whether any transaction wiped storage; until then slot reads skip it.
    resets: AtomicBool,
    /// Lowest transaction index that wrote to the SIP-5 registry (`usize::MAX`
    /// while unwritten); earlier transactions skip per-slot live-auth lookups.
    first_registry_writer: AtomicUsize,
    code: RwLock<HashMap<B256, Bytecode>>,
    coinbase: Address,
    /// The fee each transaction credits to the coinbase. Kept apart from
    /// the coinbase account so fees commute: only reads of it conflict.
    fees: Vec<Mutex<Fee>>,
}

#[derive(Debug, Clone, Copy)]
enum Fee {
    None,
    Estimate,
    Paid(U256),
}

impl<'a> Memory<'a> {
    pub(crate) fn new(pre: &'a dyn PreState, len: usize, coinbase: Address) -> Self {
        let mut memory = Self::parent(pre, coinbase);
        memory.shards = (0..SHARDS).map(|_| RwLock::default()).collect();
        memory.written = (0..len).map(|_| Mutex::default()).collect();
        memory.fees = (0..len).map(|_| Mutex::new(Fee::None)).collect();
        memory
    }

    /// Private workers keep writes, including fees, in their own queues.
    /// A retained prefix is already part of `pre`. Never use this view
    /// for publication, which requires the tables allocated by `new`.
    pub(super) fn parent(pre: &'a dyn PreState, coinbase: Address) -> Self {
        Self {
            pre,
            shards: Vec::new(),
            written: Vec::new(),
            resets: AtomicBool::new(false),
            first_registry_writer: AtomicUsize::new(usize::MAX),
            code: RwLock::default(),
            coinbase,
            fees: Vec::new(),
        }
    }

    fn shard(&self, location: &Location) -> &RwLock<HashMap<Location, Versions, Fx>> {
        &self.shards[(Fx::default().hash_one(location) >> 32) as usize % SHARDS]
    }

    /// Marks each `(tx, location)` as about to be written by `tx`, before
    /// worker threads start, avoiding per-entry lock contention.
    pub(crate) fn expect_writes(&mut self, pairs: impl IntoIterator<Item = (usize, Location)>) {
        for (tx, location) in pairs {
            let shard = (Fx::default().hash_one(location) >> 32) as usize % SHARDS;
            self.shards[shard]
                .get_mut()
                .unwrap_or_else(|e| e.into_inner())
                .entry(location)
                .or_insert_with(Versions::compact)
                .publish(tx, Entry::Estimate);
            self.written[tx]
                .get_mut()
                .unwrap_or_else(|e| e.into_inner())
                .push(location);
        }
    }

    /// Takes the owned allocations so they can be dropped off the execution
    /// path without borrowing the backing pre-state.
    pub(crate) fn take_garbage(&mut self) -> impl Send + 'static {
        (
            std::mem::take(&mut self.shards),
            std::mem::take(&mut self.written),
            std::mem::take(&mut self.code),
            std::mem::take(&mut self.fees),
        )
    }

    /// Reads the highest entry of `location` below `tx` while it is locked.
    fn latest<T>(
        &self,
        location: Location,
        tx: usize,
        read: impl FnOnce(&Entry) -> T,
    ) -> Result<Option<(usize, T)>, MemoryError> {
        if self.shards.is_empty() {
            return Ok(None);
        }
        let shard = self
            .shard(&location)
            .read()
            .unwrap_or_else(|e| e.into_inner());
        match shard
            .get(&location)
            .and_then(|versions| versions.below(tx).last())
        {
            Some((writer, Entry::Estimate)) => Err(MemoryError::Blocked(*writer)),
            Some((writer, entry)) => Ok(Some((*writer, read(entry)))),
            None => Ok(None),
        }
    }

    /// A worker may reuse an immutable contract only when the current
    /// transaction still reads the parent. Estimates must block as usual.
    pub(crate) fn reads_parent(&self, address: Address, tx: usize) -> Result<bool, MemoryError> {
        Ok(address != self.coinbase
            && self
                .latest(Location::Account(address), tx, |_| ())?
                .is_none())
    }

    /// The account `tx` sees, and whether it came directly from immutable
    /// pre-state (no earlier writer and not the coinbase). Its `code` may be
    /// `None` where [`Memory::code_by_hash`] returns it.
    pub(crate) fn account(
        &self,
        address: Address,
        tx: usize,
    ) -> Result<(Option<AccountInfo>, bool), MemoryError> {
        let latest = self.latest(Location::Account(address), tx, |entry| match entry {
            Entry::Account(info) => info.clone(),
            _ => unreachable!("account location holds accounts"),
        })?;
        let (writer, info) = match latest {
            Some((writer, info)) => (Some(writer), info),
            None => (
                None,
                self.pre
                    .account_without_code(address)
                    .map_err(MemoryError::State)?,
            ),
        };
        if address != self.coinbase {
            return Ok((info, writer.is_none()));
        }
        let from = writer.map_or(0, |writer| writer + 1);
        let mut credit = U256::ZERO;
        for (index, fee) in self.fees[from..tx.min(self.fees.len())].iter().enumerate() {
            match *fee.lock().unwrap_or_else(|e| e.into_inner()) {
                Fee::None => {}
                Fee::Estimate => return Err(MemoryError::Blocked(from + index)),
                Fee::Paid(amount) => {
                    credit = credit
                        .checked_add(amount)
                        .ok_or(MemoryError::BalanceOverflow)?;
                }
            }
        }
        Ok((with_credit(info, credit)?, false))
    }

    pub(crate) fn registry_written_before(&self, tx: usize) -> bool {
        self.first_registry_writer.load(Ordering::SeqCst) < tx
    }

    pub(crate) fn pre_storage(&self, address: Address, slot: U256) -> Result<U256, StateReadError> {
        self.pre.storage(address, slot)
    }

    pub(crate) fn written_slot(
        &self,
        address: Address,
        slot: U256,
        tx: usize,
    ) -> Result<Option<U256>, MemoryError> {
        let written = self.latest(Location::Slot(address, slot), tx, |entry| match entry {
            Entry::Slot(value) => Some(*value),
            _ => None,
        })?;
        let reset = if self.resets.load(Ordering::SeqCst) {
            self.latest(Location::Reset(address), tx, |_| ())?
                .map(|(writer, _)| writer)
        } else {
            None
        };
        match (written, reset) {
            (Some((writer, Some(value))), reset) if reset.is_none_or(|r| writer >= r) => {
                Ok(Some(value))
            }
            (_, Some(_)) => Ok(Some(U256::ZERO)),
            _ => Ok(None),
        }
    }

    pub(crate) fn storage(
        &self,
        address: Address,
        slot: U256,
        tx: usize,
    ) -> Result<(U256, bool), MemoryError> {
        let written = self.latest(Location::Slot(address, slot), tx, |entry| match entry {
            Entry::Slot(value) => Some(*value),
            _ => None,
        })?;
        let reset = if self.resets.load(Ordering::SeqCst) {
            self.latest(Location::Reset(address), tx, |_| ())?
                .map(|(writer, _)| writer)
        } else {
            None
        };
        match (written, reset) {
            (Some((writer, Some(value))), reset) if reset.is_none_or(|r| writer >= r) => {
                Ok((value, false))
            }
            (_, Some(_)) => Ok((U256::ZERO, false)),
            (_, None) => Ok((
                self.pre
                    .storage(address, slot)
                    .map_err(MemoryError::State)?,
                true,
            )),
        }
    }

    pub(crate) fn code_by_hash(&self, hash: B256) -> Result<Bytecode, StateReadError> {
        let created = self
            .code
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&hash)
            .cloned();
        created.map_or_else(|| self.pre.code_by_hash(hash), Ok)
    }

    pub(crate) fn add_code(&self, hash: B256, code: Bytecode) {
        self.code
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .entry(hash)
            .or_insert(code);
    }

    /// Returns `None` if every read of `tx` still sees the same value, or the
    /// [`ConflictKind`] of the first read that changed.
    pub(crate) fn validate(
        &self,
        tx: usize,
        reads: &[Read],
    ) -> Result<Option<ConflictKind>, StateReadError> {
        let has_resets = self.resets.load(Ordering::SeqCst);
        for read in reads {
            let kind = match read {
                Read::Account { .. } => ConflictKind::Account,
                Read::Slot { .. } | Read::UnwrittenSlot { .. } | Read::RegistryUnwritten => {
                    ConflictKind::Slot
                }
            };
            let same = match read {
                Read::Account {
                    address,
                    seen: observed,
                    from_pre,
                } if *address != self.coinbase => {
                    match self.latest(Location::Account(*address), tx, |entry| match entry {
                        Entry::Account(info) => seen(info),
                        _ => unreachable!("account location holds accounts"),
                    }) {
                        Ok(Some((_, current))) => Ok(current == *observed),
                        Ok(None) if *from_pre => Ok(true),
                        Ok(None) => self
                            .pre
                            .account_without_code(*address)
                            .map(|info| seen(&info) == *observed)
                            .map_err(MemoryError::State),
                        Err(error) => Err(error),
                    }
                }
                Read::Account {
                    address,
                    seen: observed,
                    ..
                } => self
                    .account(*address, tx)
                    .map(|(info, _)| seen(&info) == *observed),
                Read::Slot {
                    address,
                    slot,
                    value: observed,
                    from_pre,
                } => {
                    let written =
                        self.latest(Location::Slot(*address, *slot), tx, |entry| match entry {
                            Entry::Slot(value) => Some(*value),
                            _ => None,
                        });
                    match written {
                        Err(error) => Err(error),
                        Ok(written) => {
                            let reset = if has_resets {
                                match self.latest(Location::Reset(*address), tx, |_| ()) {
                                    Ok(r) => r.map(|(writer, _)| writer),
                                    Err(error) => {
                                        return match error {
                                            MemoryError::Blocked(_)
                                            | MemoryError::BalanceOverflow => Ok(Some(kind)),
                                            MemoryError::State(error) => Err(error),
                                        }
                                    }
                                }
                            } else {
                                None
                            };
                            match (written, reset) {
                                (Some((writer, Some(value))), reset)
                                    if reset.is_none_or(|r| writer >= r) =>
                                {
                                    Ok(value == *observed)
                                }
                                (_, Some(_)) => Ok(observed.is_zero()),
                                (_, None) if *from_pre => Ok(true),
                                (_, None) => self
                                    .pre
                                    .storage(*address, *slot)
                                    .map(|value| value == *observed)
                                    .map_err(MemoryError::State),
                            }
                        }
                    }
                }
                Read::UnwrittenSlot { address, slot } => {
                    self.written_slot(*address, *slot, tx).map(|w| w.is_none())
                }
                Read::RegistryUnwritten => Ok(!self.registry_written_before(tx)),
            };
            match same {
                Ok(true) => {}
                Ok(false) | Err(MemoryError::Blocked(_) | MemoryError::BalanceOverflow) => {
                    return Ok(Some(kind))
                }
                Err(MemoryError::State(error)) => return Err(error),
            }
        }
        Ok(None)
    }

    /// Sample before starting STM workers or after they join. Keep the work
    /// bounded even if one call produced a very large write set.
    pub(crate) fn sample_slots(&self, tx: usize, limit: usize) -> Option<Vec<Location>> {
        let written = self
            .written
            .get(tx)?
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if written.len() > limit {
            return None;
        }
        let mut slots = Vec::new();
        for &key in written.iter() {
            match key {
                Location::Reset(_) => return None,
                Location::Slot(..) => slots.push(key),
                _ => {}
            }
        }
        Some(slots)
    }

    /// Replaces the writes of `tx`. Returns whether it wrote a location its
    /// previous incarnation did not.
    pub(crate) fn record(&self, tx: usize, mut writes: Vec<(Location, Entry)>) -> bool {
        let mut written = self.written[tx].lock().unwrap_or_else(|e| e.into_inner());
        let mut paid = Fee::None;
        writes.retain(|(location, entry)| match (location, entry) {
            (Location::Account(address), Entry::Credit(amount)) if *address == self.coinbase => {
                paid = Fee::Paid(*amount);
                false
            }
            _ => true,
        });
        let new_fee = {
            let mut fee = self.fees[tx].lock().unwrap_or_else(|e| e.into_inner());
            let new_fee = matches!(*fee, Fee::None) && matches!(paid, Fee::Paid(_));
            *fee = paid;
            new_fee
        };
        let next = writes
            .iter()
            .map(|(location, _)| *location)
            .collect::<Vec<_>>();
        if next
            .iter()
            .any(|location| matches!(location, Location::Reset(_)))
        {
            self.resets.store(true, Ordering::SeqCst);
        }
        if next.iter().any(|location| {
            matches!(location, Location::Slot(address, _) if *address == axion_evm_tx::PQ_REGISTRY)
        }) {
            self.first_registry_writer.fetch_min(tx, Ordering::SeqCst);
        }
        let withdraw = |stale: &Location| {
            let mut shard = self.shard(stale).write().unwrap_or_else(|e| e.into_inner());
            if let Some(versions) = shard.get_mut(stale) {
                versions.remove(tx);
            }
        };
        let wrote_new = if written.is_empty() {
            !next.is_empty()
        } else if written.len().min(next.len()) <= 4 {
            // A sender estimate often leaves just one key. Bound the
            // smaller side so the comparisons stay linear in total writes.
            written
                .iter()
                .filter(|key| !next.contains(key))
                .for_each(withdraw);
            next.iter().any(|key| !written.contains(key))
        } else {
            let old = written.iter().copied().collect::<HashSet<_, Fx>>();
            let new = next.iter().copied().collect::<HashSet<_, Fx>>();
            old.difference(&new).for_each(withdraw);
            !new.is_subset(&old)
        };
        for (location, entry) in writes {
            self.shard(&location)
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .entry(location)
                .or_insert_with(Versions::compact)
                .publish(tx, entry);
        }
        *written = next;
        new_fee || wrote_new
    }

    /// Marks every write of `tx` as an estimate, before it re-executes.
    pub(crate) fn estimate(&self, tx: usize) {
        let mut fee = self.fees[tx].lock().unwrap_or_else(|e| e.into_inner());
        if matches!(*fee, Fee::Paid(_)) {
            *fee = Fee::Estimate;
        }
        drop(fee);
        let written = self.written[tx].lock().unwrap_or_else(|e| e.into_inner());
        for location in written.iter() {
            if let Some(entry) = self
                .shard(location)
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .get_mut(location)
                .and_then(|versions| versions.get_mut(tx))
            {
                *entry = Entry::Estimate;
            }
        }
    }

    /// The state of every written account after the last transaction.
    pub(crate) fn changes(&self) -> Result<BTreeMap<Address, AccountChange>, EngineError> {
        self.changes_with_accounts(std::iter::empty())
    }

    pub(crate) fn changes_with_accounts(
        &self,
        final_accounts: impl Iterator<Item = (Address, AccountInfo)>,
    ) -> Result<BTreeMap<Address, AccountChange>, EngineError> {
        let latest = self
            .shards
            .par_iter()
            .map(|shard| {
                let shard = shard.read().unwrap_or_else(|e| e.into_inner());
                let mut latest = Latest::default();
                for (location, versions) in shard.iter() {
                    let Some(&(writer, ref last)) = versions.0.last() else {
                        continue;
                    };
                    match (location, last) {
                        (_, Entry::Estimate) => return None,
                        (Location::Reset(address), _) => latest.resets.push((*address, writer)),
                        (Location::Slot(address, slot), Entry::Slot(value)) => {
                            latest.slots.push((*address, *slot, writer, *value));
                        }
                        (Location::Account(address), Entry::Account(info)) => {
                            latest.infos.push((*address, info.clone()));
                        }
                        _ => return None,
                    }
                }
                Some(latest)
            })
            .collect::<Option<Vec<_>>>()
            .ok_or(EngineError::Invariant("estimate left after scheduling"))?;
        let mut resets = HashMap::<Address, usize, Fx>::default();
        let mut infos = HashMap::<Address, Option<AccountInfo>, Fx>::default();
        let mut slots = Vec::with_capacity(latest.iter().map(|shard| shard.slots.len()).sum());
        infos.reserve(latest.iter().map(|shard| shard.infos.len()).sum());
        for latest in latest {
            resets.extend(latest.resets);
            infos.extend(latest.infos);
            slots.extend(latest.slots);
        }
        // Avoid scheduling another parallel sort for ordinary batches.
        if slots.len() <= 8192 {
            slots.sort_unstable_by_key(|&(address, slot, _, _)| (address, slot));
        } else {
            slots.par_sort_unstable_by_key(|&(address, slot, _, _)| (address, slot));
        }
        let mut changes = BTreeMap::<Address, AccountChange>::new();
        for address in resets.keys() {
            changes.entry(*address).or_default().storage_reset = true;
        }
        for slots in slots.chunk_by(|left, right| left.0 == right.0) {
            let address = slots[0].0;
            let reset = resets.get(&address);
            changes.entry(address).or_default().storage = slots
                .iter()
                .filter(|(_, _, writer, _)| reset.is_none_or(|reset| writer >= reset))
                .map(|&(_, slot, _, value)| (slot, value))
                .collect();
        }
        let paid = self
            .fees
            .iter()
            .any(|fee| matches!(*fee.lock().unwrap_or_else(|e| e.into_inner()), Fee::Paid(_)));
        if paid || infos.contains_key(&self.coinbase) {
            let (info, _) = self
                .account(self.coinbase, self.fees.len())
                .map_err(|error| match error {
                    MemoryError::State(error) => EngineError::State(error),
                    MemoryError::BalanceOverflow => EngineError::BalanceOverflow,
                    MemoryError::Blocked(_) => {
                        EngineError::Invariant("estimate left after scheduling")
                    }
                })?;
            infos.insert(self.coinbase, info);
        }
        // These distinct sender accounts are newer than any prefix version.
        // Merge before code hydration and before resolving storage-only rows.
        for (address, info) in final_accounts {
            debug_assert_ne!(address, self.coinbase);
            infos.insert(address, Some(info));
        }
        for (address, info) in &mut infos {
            changes.entry(*address).or_default();
            if let Some(info) = info
                .as_mut()
                .filter(|info| info.code.is_none() && info.code_hash != KECCAK_EMPTY)
            {
                info.code = Some(
                    self.code_by_hash(info.code_hash)
                        .map_err(EngineError::State)?,
                );
            }
        }
        for (address, change) in &mut changes {
            change.info = match infos.remove(address) {
                Some(info) => info,
                None => self.pre.account(*address).map_err(EngineError::State)?,
            };
        }
        Ok(changes)
    }
}

// The ordered publisher never creates estimates. On its first pass it
// needs the version map, but the reverse index is only used to withdraw
// a rejected or superseded version. This path is not used by Block-STM.
#[cfg(feature = "exact-repair")]
impl Memory<'_> {
    /// Once per fresh (index, location), including any detached account.
    /// No replacement writes, duplicate fees or estimates.
    /// Call restore_suffix after joining workers before replacing any of
    /// these versions with record(). No estimate() calls are permitted.
    pub(crate) fn install_first(&self, tx: usize, writes: Vec<(Location, Entry)>) {
        self.install::<false>(tx, writes);
    }

    /// Same first-write contract. Most fresh keys have a single version.
    pub(crate) fn install_compact(&self, tx: usize, writes: Vec<(Location, Entry)>) {
        self.install::<true>(tx, writes);
    }

    fn install<const COMPACT: bool>(&self, tx: usize, writes: Vec<(Location, Entry)>) {
        for (location, entry) in writes {
            match (&location, &entry) {
                (Location::Account(a), Entry::Credit(amount)) if *a == self.coinbase => {
                    *self.fees[tx].lock().unwrap_or_else(|e| e.into_inner()) = Fee::Paid(*amount);
                    continue;
                }
                (Location::Reset(_), _) => self.resets.store(true, Ordering::SeqCst),
                (Location::Slot(a, _), _) if *a == axion_evm_tx::PQ_REGISTRY => {
                    self.first_registry_writer.fetch_min(tx, Ordering::SeqCst);
                }
                _ => {}
            }
            let mut shard = self
                .shard(&location)
                .write()
                .unwrap_or_else(|e| e.into_inner());
            if COMPACT {
                shard
                    .entry(location)
                    .or_insert_with(Versions::compact)
                    .publish(tx, entry);
            } else {
                shard.entry(location).or_default().insert(tx, entry);
            }
        }
    }

    /// Reconstruct the withdrawal index once, at the first replacement.
    /// The publisher has exclusive use of memory here. Collect each shard's
    /// keys before taking any per-transaction locks to avoid lock inversion.
    pub(crate) fn restore_suffix(&self, start: usize, end: usize) {
        for written in &self.written[start..end] {
            written.lock().unwrap_or_else(|e| e.into_inner()).clear();
        }
        self.shards.par_iter().for_each(|shard| {
            let mut keys = Vec::new();
            {
                let map = shard.read().unwrap_or_else(|e| e.into_inner());
                for (location, versions) in map.iter() {
                    for (writer, _) in versions.below(end).iter().rev() {
                        if *writer < start {
                            break;
                        }
                        keys.push((*writer, *location));
                    }
                }
            }
            for (tx, key) in keys {
                self.written[tx]
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(key);
            }
        });
    }
}

impl Drop for Memory<'_> {
    fn drop(&mut self) {
        if self.shards.is_empty() {
            return;
        }
        std::mem::take(&mut self.shards)
            .into_par_iter()
            .for_each(drop);
        std::mem::take(&mut self.written)
            .into_par_iter()
            .for_each(drop);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use super::*;

    struct CountingPreState {
        reads: AtomicUsize,
        slot_value: U256,
    }

    impl PreState for CountingPreState {
        fn account(&self, _address: Address) -> Result<Option<AccountInfo>, StateReadError> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            Ok(Some(AccountInfo::default()))
        }

        fn code_by_hash(&self, _hash: B256) -> Result<Bytecode, StateReadError> {
            Ok(Bytecode::default())
        }

        fn storage(&self, _address: Address, _slot: U256) -> Result<U256, StateReadError> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            Ok(self.slot_value)
        }
    }

    #[test]
    fn parent_view_matches_unpublished_memory_without_version_tables() {
        let pre = CountingPreState {
            reads: AtomicUsize::new(0),
            slot_value: U256::from(7),
        };
        let miner = Address::repeat_byte(1);
        let sender = Address::repeat_byte(2);
        let parent = Memory::parent(&pre, miner);
        let full = Memory::new(&pre, 500, miner);
        assert!(parent.shards.is_empty() && parent.written.is_empty() && parent.fees.is_empty());
        for tx in [0, 1, 499] {
            for address in [miner, sender] {
                assert_eq!(
                    parent.reads_parent(address, tx).unwrap(),
                    full.reads_parent(address, tx).unwrap()
                );
                assert_eq!(
                    parent.account(address, tx).unwrap(),
                    full.account(address, tx).unwrap()
                );
                assert_eq!(
                    parent.storage(address, U256::ONE, tx).unwrap(),
                    full.storage(address, U256::ONE, tx).unwrap()
                );
            }
        }
        // The ordinary publisher still sees earlier fees and writes.
        full.record(
            0,
            vec![
                (Location::Account(miner), Entry::Credit(U256::ONE)),
                (Location::Slot(sender, U256::ONE), Entry::Slot(U256::ZERO)),
            ],
        );
        assert_eq!(
            full.account(miner, 1).unwrap().0.unwrap().balance,
            U256::ONE
        );
        assert_eq!(
            full.storage(sender, U256::ONE, 1).unwrap(),
            (U256::ZERO, false)
        );
    }

    #[test]
    fn replacements_withdraw_stale_slots_and_report_only_new_locations() {
        let pre = CountingPreState {
            reads: AtomicUsize::new(0),
            slot_value: U256::from(7),
        };
        let addr = Address::repeat_byte(0x20);
        for n in [1u64, 4, 5, 64] {
            let memory = Memory::new(&pre, 2, Address::ZERO);
            let slots = |start, end| {
                (start..end)
                    .map(|k| (Location::Slot(addr, U256::from(k)), Entry::Slot(U256::ONE)))
                    .collect()
            };
            assert!(memory.record(0, slots(0, n)));
            memory.estimate(0);
            assert!(!memory.record(0, slots(0, n)));
            assert!(memory.record(0, slots(1, n + 1)));
            assert_eq!(
                memory.storage(addr, U256::ZERO, 1).unwrap(),
                (U256::from(7), true)
            );
            assert_eq!(
                memory.storage(addr, U256::from(n), 1).unwrap(),
                (U256::ONE, false)
            );
            assert!(!memory.record(0, slots(1, n)));
            assert!(!memory.record(0, Vec::new()));
            assert!(memory.changes().unwrap().is_empty());
        }
    }

    #[test]
    fn changes_distinguish_deletion_from_storage_only_and_drop_pre_reset_slots() {
        let pre = CountingPreState {
            reads: AtomicUsize::new(0),
            slot_value: U256::from(7),
        };
        let memory = Memory::new(&pre, 2, Address::ZERO);
        let deleted = Address::repeat_byte(1);
        let kept = Address::repeat_byte(2);
        let slot = |a, key| (Location::Slot(a, key), Entry::Slot(U256::ONE));
        memory.record(0, vec![slot(deleted, U256::ZERO), slot(kept, U256::ZERO)]);
        memory.record(
            1,
            vec![
                (Location::Reset(deleted), Entry::Reset),
                (Location::Account(deleted), Entry::Account(None)),
            ],
        );
        let changes = memory.changes().unwrap();
        assert_eq!(pre.reads.load(Ordering::SeqCst), 1);
        assert!(changes[&deleted].storage_reset);
        assert!(changes[&deleted].storage.is_empty());
        assert!(changes[&deleted].info.is_none());
        assert!(changes[&kept].info.is_some());
        assert_eq!(changes[&kept].storage[&U256::ZERO], U256::ONE);
    }

    #[test]
    fn compact_versions_handle_reverse_order_estimates_and_withdrawals() {
        let parent = CountingPreState {
            reads: AtomicUsize::new(0),
            slot_value: U256::from(7),
        };
        let memory = Memory::new(&parent, 5, Address::ZERO);
        let addr = Address::repeat_byte(0x24);
        let slot = U256::from(3);
        let write = |tx, value: u64| {
            memory.record(
                tx,
                vec![(Location::Slot(addr, slot), Entry::Slot(U256::from(value)))],
            );
        };
        let read = |tx| memory.storage(addr, slot, tx);
        write(3, 30);
        write(1, 10);
        write(2, 20);
        assert_eq!(read(1).unwrap(), (U256::from(7), true));
        assert_eq!(read(2).unwrap(), (U256::from(10), false));
        assert_eq!(read(3).unwrap(), (U256::from(20), false));
        memory.estimate(2);
        assert!(matches!(read(3), Err(MemoryError::Blocked(2))));
        assert_eq!(read(4).unwrap(), (U256::from(30), false));
        write(2, 21);
        memory.record(3, vec![]);
        assert_eq!(read(4).unwrap(), (U256::from(21), false));
        memory.record(2, vec![]);
        assert_eq!(read(4).unwrap(), (U256::from(10), false));
    }

    #[test]
    fn validate_skips_prestate_for_unwritten_reads_and_rechecks_removed_writes() {
        let pre = CountingPreState {
            reads: AtomicUsize::new(0),
            slot_value: U256::from(7),
        };
        let memory = Memory::new(&pre, 2, Address::ZERO);
        let addr = Address::repeat_byte(0x11);
        let slot = U256::from(1);

        let (info, acc_from_pre) = memory.account(addr, 1).unwrap();
        let (val, slot_from_pre) = memory.storage(addr, slot, 1).unwrap();
        assert!(acc_from_pre && slot_from_pre);
        let reads_after_exec = pre.reads.load(Ordering::SeqCst);

        let reads = vec![
            Read::Account {
                address: addr,
                seen: seen(&info),
                from_pre: acc_from_pre,
            },
            Read::Slot {
                address: addr,
                slot,
                value: val,
                from_pre: slot_from_pre,
            },
        ];
        assert_eq!(memory.validate(1, &reads).unwrap(), None);
        assert_eq!(pre.reads.load(Ordering::SeqCst), reads_after_exec);

        // If tx 0 wrote slot = 9, tx 1 read it (from_pre = false), then tx 0
        // dropped its write, validation must re-read pre-state (7 != 9) and fail.
        memory.record(
            0,
            vec![(Location::Slot(addr, slot), Entry::Slot(U256::from(9)))],
        );
        let (written_val, from_pre) = memory.storage(addr, slot, 1).unwrap();
        assert_eq!(written_val, U256::from(9));
        assert!(!from_pre);
        memory.record(0, Vec::new());
        let stale = vec![Read::Slot {
            address: addr,
            slot,
            value: written_val,
            from_pre,
        }];
        assert_eq!(
            memory.validate(1, &stale).unwrap(),
            Some(ConflictKind::Slot)
        );
    }
}

#[cfg(all(test, feature = "exact-repair"))]
#[path = "memory_install_tests.rs"]
mod memory_install_tests;
