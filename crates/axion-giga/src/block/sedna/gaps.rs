//! V7 nonce-gap retries. The applied parent (or its staged overlay) is the
//! only source of retries. The speculative symbol accumulator never owns them.

use std::collections::{BTreeMap, BTreeSet};

use axion_executor::NonceGap;

use super::{GasTurn, Road};
use crate::block::{
    decode_block_with, internal, physical_key, value_header, Block, DecodedTxs, ExecuteError,
    Network, Path, RoadGas, View, Write, SEDNA_STORE, U256,
};

const INDEX: &[u8] = b"gaps";
pub const MAX_WAITING: usize = 1024;
pub const MAX_BYTES: usize = 8 * 1024 * 1024;
const MAX_PER_SENDER: usize = 64;
const MAX_AHEAD: u64 = 64;
const ENTRY_SIZE: usize = 20 + 8 + 8 + 8 + 4 + 32;
type Sender = [u8; 20];

/// Why a fresh Sedna nonce-gap transaction was not retained for retry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetryDropReason {
    QueueFull,
    BytesFull,
    Expired,
    GasLimit,
    Duplicate,
    SenderLimit,
    NonceAhead,
}

impl RetryDropReason {
    pub const ALL: [Self; 7] = [
        Self::QueueFull,
        Self::BytesFull,
        Self::Expired,
        Self::GasLimit,
        Self::Duplicate,
        Self::SenderLimit,
        Self::NonceAhead,
    ];

    pub const fn index(self) -> usize {
        self as usize
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::QueueFull => "queue_full",
            Self::BytesFull => "bytes_full",
            Self::Expired => "expired",
            Self::GasLimit => "gas_limit",
            Self::Duplicate => "duplicate",
            Self::SenderLimit => "sender_limit",
            Self::NonceAhead => "nonce_ahead",
        }
    }
}

/// Per-road Sedna nonce-gap retry queue accounting.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RetryStats {
    pub queue_txs: usize,
    pub queue_bytes: usize,
    pub enqueued: u64,
    pub released: u64,
    pub expired: u64,
    pub dropped: [u64; RetryDropReason::ALL.len()],
}

struct Entry {
    sender: Sender,
    nonce: u64,
    expiry: u64,
    gas: u64,
    len: u32,
    hash: [u8; 32],
}

fn gap_key(hash: &[u8; 32]) -> Vec<u8> {
    [b"gap/".as_slice(), hash].concat()
}

impl Entry {
    fn read(bytes: &[u8; ENTRY_SIZE]) -> Self {
        Self {
            sender: bytes[..20].try_into().unwrap(),
            nonce: u64::from_be_bytes(bytes[20..28].try_into().unwrap()),
            expiry: u64::from_be_bytes(bytes[28..36].try_into().unwrap()),
            gas: u64::from_be_bytes(bytes[36..44].try_into().unwrap()),
            len: u32::from_be_bytes(bytes[44..48].try_into().unwrap()),
            hash: bytes[48..].try_into().unwrap(),
        }
    }

    fn append(&self, bytes: &mut Vec<u8>) {
        bytes.extend(self.sender);
        bytes.extend(self.nonce.to_be_bytes());
        bytes.extend(self.expiry.to_be_bytes());
        bytes.extend(self.gas.to_be_bytes());
        bytes.extend(self.len.to_be_bytes());
        bytes.extend(self.hash);
    }
}

#[derive(Default)]
pub(super) struct Waiting {
    entries: Vec<Entry>,
    // A new envelope can contain the same transaction on the expiry road.
    // Emit each storage key just once, including in the BUD.
    updates: BTreeMap<[u8; 32], Option<Vec<u8>>>,
    pub(super) stats: RetryStats,
}

fn read(state: View<'_>, key: &[u8]) -> Result<Option<Vec<u8>>, ExecuteError> {
    let key = physical_key(SEDNA_STORE, key).1;
    state
        .row(&key)
        .map_err(|e| internal(e.to_string()))?
        .map(|row| {
            row.1
                .get(value_header(0).len()..)
                .map(<[u8]>::to_vec)
                .ok_or_else(|| internal("truncated Sedna retry row".into()))
        })
        .transpose()
}

/// On a retry-first road the decoder must leave space for due retries.
/// Read the bounded index only. Planning repeats the identical selection
/// against the same parent and loads signed bytes only for selected entries.
pub fn gas_after_retries(state: View<'_>, height: u64, limit: u64) -> Result<u64, ExecuteError> {
    let Some(index) = read(state, INDEX)? else {
        return Ok(limit);
    };
    select(state, &index, height, limit, limit, |_, _| {})
}

enum Action {
    Release,
    Keep,
    Remove,
}

fn select(
    state: View<'_>,
    index: &[u8],
    height: u64,
    limit: u64,
    mut gas: u64,
    mut visit: impl FnMut(Entry, Action),
) -> Result<u64, ExecuteError> {
    let (rows, tail) = index.as_chunks::<ENTRY_SIZE>();
    if rows.is_empty() || rows.len() > MAX_WAITING || !tail.is_empty() {
        return Err(internal("invalid Sedna nonce index".into()));
    }
    let mut senders = BTreeMap::new();
    let mut seen = BTreeSet::new();
    let mut bytes = 0usize;
    for row in rows {
        let entry = Entry::read(row);
        let len = entry.len as usize;
        bytes += len;
        if len == 0
            || len > 128 * 1024
            || bytes > MAX_BYTES
            || entry.gas < 21_000
            || entry.gas > limit
            || !seen.insert(entry.hash)
        {
            return Err(internal("invalid Sedna nonce entry".into()));
        }
        let (nonce, count) = match senders.entry(entry.sender) {
            std::collections::btree_map::Entry::Vacant(slot) => {
                let nonce = state
                    .nonce(&entry.sender)
                    .map_err(|e| internal(e.to_string()))?;
                slot.insert((nonce, 0usize))
            }
            std::collections::btree_map::Entry::Occupied(slot) => slot.into_mut(),
        };
        *count += 1;
        if *count > MAX_PER_SENDER {
            return Err(internal("Sedna sender retry limit exceeded".into()));
        }
        if entry.nonce == *nonce && entry.expiry >= height && entry.gas <= gas {
            gas -= entry.gas;
            visit(entry, Action::Release);
        } else if entry.nonce >= *nonce && entry.expiry > height {
            visit(entry, Action::Keep);
        } else {
            visit(entry, Action::Remove);
        }
    }
    Ok(gas)
}

impl Road {
    pub(crate) fn new(
        changes: Vec<Write>,
        first_tx: usize,
        members: Vec<(u64, u64)>,
        remaining_gas: Option<u64>,
    ) -> Self {
        Self {
            changes,
            first_tx,
            members,
            remaining_gas,
            ..Self::default()
        }
    }

    /// Retry only a nonce reached in the parent. On retry-first roads the
    /// decoder already budgeted solves against what this selection leaves.
    /// Without solves there is no decoder reservation to reuse.
    pub(crate) fn release(
        &mut self,
        state: View<'_>,
        network: &Network,
        block: &mut Block,
        txs: &mut DecodedTxs,
        base_fee: U256,
    ) -> Result<(), ExecuteError> {
        if self.remaining_gas.is_none() && !self.members.is_empty() {
            return Err(internal("missing Sedna solve budget".into()));
        }
        let Some(index) = read(state, INDEX)? else {
            return Ok(());
        };
        let gas = match (GasTurn::at(block.height), self.remaining_gas) {
            (GasTurn::Retries, _) | (GasTurn::Payloads, None) => network.gas_limit,
            (_, Some(left)) => left,
            (GasTurn::Ordinary, None) => RoadGas {
                limit: network.gas_limit,
                base_fee,
                pq_active: network
                    .pq_active(state, block.height)
                    .map_err(ExecuteError::Invalid)?,
            }
            .after_plain(&txs.txs, |sender| {
                state.nonce(&sender).map_err(|e| e.to_string())
            })
            .map_err(internal)?,
        };
        let mut due = Vec::new();
        select(
            state,
            &index,
            block.height,
            network.gas_limit,
            gas,
            |entry, action| {
                if matches!(action, Action::Keep) {
                    self.waiting.entries.push(entry);
                } else {
                    self.waiting.updates.insert(entry.hash, None);
                    if matches!(action, Action::Release) {
                        self.waiting.stats.released += 1;
                        due.push(entry);
                    } else {
                        self.waiting.stats.expired += 1;
                    }
                }
            },
        )?;
        if due.is_empty() {
            return Ok(());
        }
        let first = block.txs.len();
        for entry in &due {
            let raw = read(state, &gap_key(&entry.hash))?
                .ok_or_else(|| internal("missing Sedna retry".into()))?;
            if raw.len() != entry.len as usize {
                return Err(internal("wrong Sedna retry length".into()));
            }
            block.txs.push(raw);
        }
        let suffix = decode_block_with(&block.txs[first..], &network.evm, Path::Follow, &|_| None);
        if !suffix.dropped.is_empty()
            || suffix.txs.len() != due.len()
            || suffix.txs.iter().zip(due).any(|(tx, entry)| {
                tx.hash != entry.hash
                    || tx.sender != entry.sender
                    || tx.nonce() != entry.nonce
                    || tx.gas_limit() > entry.gas
            })
        {
            return Err(internal(
                "Sedna retry does not match signed transaction".into(),
            ));
        }
        txs.txs.extend(suffix.txs);
        Ok(())
    }

    /// Independent, authorized members can wait for a missing nonce or for
    /// gas consumed by a predecessor. Only fresh members create rows. A
    /// retry gets one attempt under the usual authorization and ordering rules.
    pub(crate) fn retain_gaps(
        &mut self,
        state: View<'_>,
        block: &Block,
        gaps: Vec<NonceGap>,
    ) -> Result<(), ExecuteError> {
        if !gaps.is_empty() {
            let queue = &mut self.waiting;
            let mut seen = BTreeSet::new();
            let mut counts = BTreeMap::new();
            let mut bytes = 0;
            for entry in &queue.entries {
                seen.insert(entry.hash);
                *counts.entry(entry.sender).or_insert(0) += 1;
                bytes += entry.len as usize;
            }
            // SIP-6 can report the ordinary copy of a signed transaction.
            // Match exact bytes, then use fresh Sedna order and reservations.
            let mut by_raw = std::collections::HashMap::with_capacity(gaps.len());
            for gap in gaps {
                let raw = block
                    .txs
                    .get(gap.index)
                    .ok_or_else(|| internal("missing signed nonce gap".into()))?;
                by_raw.insert(raw.as_slice(), gap);
            }
            let fresh = block
                .txs
                .get(self.first_tx..self.first_tx + self.members.len())
                .ok_or_else(|| internal("missing signed Sedna members".into()))?;
            for (raw, &(gas, expiry)) in fresh.iter().zip(&self.members) {
                let Some(gap) = by_raw.get(raw.as_slice()) else {
                    continue;
                };
                if queue.entries.len() >= MAX_WAITING {
                    queue.stats.dropped[RetryDropReason::QueueFull.index()] += 1;
                    continue;
                }
                if expiry <= block.height {
                    queue.stats.dropped[RetryDropReason::Expired.index()] += 1;
                    continue;
                }
                if gap.gas_limit < 21_000 || gap.gas_limit > gas {
                    queue.stats.dropped[RetryDropReason::GasLimit.index()] += 1;
                    continue;
                }
                if raw.len() + bytes > MAX_BYTES {
                    queue.stats.dropped[RetryDropReason::BytesFull.index()] += 1;
                    continue;
                }
                if seen.contains(&gap.hash) {
                    queue.stats.dropped[RetryDropReason::Duplicate.index()] += 1;
                    continue;
                }
                if counts.get(&gap.sender).copied().unwrap_or(0) >= MAX_PER_SENDER {
                    queue.stats.dropped[RetryDropReason::SenderLimit.index()] += 1;
                    continue;
                }
                let parent = state
                    .nonce(&gap.sender)
                    .map_err(|e| internal(e.to_string()))?;
                if gap.nonce <= parent || gap.nonce - parent > MAX_AHEAD {
                    queue.stats.dropped[RetryDropReason::NonceAhead.index()] += 1;
                    continue;
                }
                let entry = Entry {
                    sender: gap.sender,
                    nonce: gap.nonce,
                    expiry,
                    gas,
                    len: raw.len() as u32,
                    hash: gap.hash,
                };
                queue.updates.insert(entry.hash, Some(raw.clone()));
                seen.insert(entry.hash);
                *counts.entry(entry.sender).or_insert(0) += 1;
                bytes += raw.len();
                queue.entries.push(entry);
                queue.stats.enqueued += 1;
            }
        }
        self.waiting.stats.queue_txs = self.waiting.entries.len();
        self.waiting.stats.queue_bytes = self.waiting.entries.iter().map(|e| e.len as usize).sum();
        if !self.waiting.updates.is_empty() {
            for (hash, value) in std::mem::take(&mut self.waiting.updates) {
                self.changes.push(Write {
                    key: gap_key(&hash),
                    value,
                });
            }
            let mut index = Vec::with_capacity(self.waiting.entries.len() * ENTRY_SIZE);
            for entry in &self.waiting.entries {
                entry.append(&mut index);
            }
            self.changes.push(Write {
                key: INDEX.to_vec(),
                value: (!index.is_empty()).then_some(index),
            });
        }
        Ok(())
    }
}
