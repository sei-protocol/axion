//! Block Update Digest (BUD) wire types, Merkle tree, and `no_std` proof verifier
//! (chapter 02 §2.6 and §2.6.3, pinned to `sei-chain@b14f92339`).

#![no_std]

extern crate alloc;

use alloc::vec::Vec;
use core::fmt;

#[cfg(feature = "rayon")]
use rayon::prelude::*;
use sha2::{Digest, Sha256};

pub type Hash = [u8; 32];

/// Version of the `AppHashData` wire format (chapter 02 §2.6).
pub const APPHASH_VERSION: u8 = 2;
/// Serialized length of `data(S)` (chapter 02 §2.6, version 2).
pub const APPHASH_DATA_LEN: usize = 177;

/// BUD tree/hash schema version (chapter 02 §2.6.3).
pub const BUD_VERSION: u8 = 1;
/// BUD proof wire format version (chapter 02 §2.6.3).
pub const BUD_PROOF_VERSION: u8 = 1;
/// BUD state proof wire format version (chapter 02 §2.6.3).
pub const BUD_STATE_PROOF_VERSION: u8 = 1;

const APPHASH_DOMAIN: &[u8] = b"sei-apphash";
const BUD_HASH_DOMAIN: &[u8] = b"sei-bud";

/// Leaf count threshold above which `rayon` parallelizes hashing.
#[cfg(feature = "rayon")]
const PARALLEL_LEAVES: usize = 1024;

/// Errors returned by BUD encoding, decoding, tree construction, and verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BudError {
    EmptyKey,
    KeysNotStrictlyIncreasing,
    FieldTooLarge,
    EmptyInput,
    UnsupportedVersion {
        expected: u8,
        got: u8,
    },
    UnsupportedBudVersion {
        expected: u8,
        got: u8,
    },
    Truncated,
    IndexOutOfRange {
        index: u64,
        count: u64,
    },
    InvalidSiblingCount {
        expected: usize,
        got: usize,
    },
    TrailingBytes,
    InvalidAppHashData(&'static str),
    BudHashMismatch,
    InvalidNotModifiedSince {
        not_modified_since: u64,
        block_height: u64,
    },
}

impl fmt::Display for BudError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyKey => write!(f, "empty BUD key"),
            Self::KeysNotStrictlyIncreasing => write!(f, "BUD keys are not strictly increasing"),
            Self::FieldTooLarge => write!(f, "BUD field longer than 2^32 - 1 bytes"),
            Self::EmptyInput => write!(f, "empty BUD input"),
            Self::UnsupportedVersion { expected, got } => {
                write!(f, "unsupported version: expected {expected}, got {got}")
            }
            Self::UnsupportedBudVersion { expected, got } => {
                write!(f, "unsupported BUD version: expected {expected}, got {got}")
            }
            Self::Truncated => write!(f, "truncated BUD encoding"),
            Self::IndexOutOfRange { index, count } => {
                write!(f, "leaf index {index} out of range for count {count}")
            }
            Self::InvalidSiblingCount { expected, got } => {
                write!(f, "invalid sibling count: expected {expected}, got {got}")
            }
            Self::TrailingBytes => write!(f, "trailing bytes in BUD encoding"),
            Self::InvalidAppHashData(msg) => write!(f, "invalid app hash data: {msg}"),
            Self::BudHashMismatch => write!(f, "BUD proof hash does not match app hash data"),
            Self::InvalidNotModifiedSince {
                not_modified_since,
                block_height,
            } => write!(
                f,
                "not_modified_since ({not_modified_since}) must be less than block_height ({block_height})"
            ),
        }
    }
}

impl core::error::Error for BudError {}

/// The inputs of one block's application hash (chapter 02 §2.6, version 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppHashData {
    pub chain_id: u64,
    pub height: u64,
    pub block_hash: Hash,
    pub state_hash: Hash,
    pub bud_hash: Hash,
    pub receipt_hash: Hash,
    /// The app hash of the previous block, or zero at the first block.
    pub previous: Hash,
}

impl AppHashData {
    /// Serializes `data(S)` in the 177-byte version-2 format (chapter 02 §2.6).
    pub fn encode(&self) -> [u8; APPHASH_DATA_LEN] {
        let mut out = [0u8; APPHASH_DATA_LEN];
        out[0] = APPHASH_VERSION;
        out[1..9].copy_from_slice(&self.chain_id.to_be_bytes());
        out[9..17].copy_from_slice(&self.height.to_be_bytes());
        out[17..49].copy_from_slice(&self.block_hash);
        out[49..81].copy_from_slice(&self.state_hash);
        out[81..113].copy_from_slice(&self.bud_hash);
        out[113..145].copy_from_slice(&self.receipt_hash);
        out[145..177].copy_from_slice(&self.previous);
        out
    }

    /// Parses a 177-byte version-2 `data(S)` buffer (chapter 02 §2.6).
    pub fn decode(bytes: &[u8; APPHASH_DATA_LEN]) -> Result<Self, &'static str> {
        if bytes[0] != APPHASH_VERSION {
            return Err("unsupported app hash data version");
        }
        Ok(Self {
            chain_id: u64::from_be_bytes(bytes[1..9].try_into().expect("8 bytes")),
            height: u64::from_be_bytes(bytes[9..17].try_into().expect("8 bytes")),
            block_hash: bytes[17..49].try_into().expect("32 bytes"),
            state_hash: bytes[49..81].try_into().expect("32 bytes"),
            bud_hash: bytes[81..113].try_into().expect("32 bytes"),
            receipt_hash: bytes[113..145].try_into().expect("32 bytes"),
            previous: bytes[145..177].try_into().expect("32 bytes"),
        })
    }

    /// Parses a byte slice as a 177-byte version-2 `AppHashData`.
    pub fn decode_slice(bytes: &[u8]) -> Result<Self, BudError> {
        let arr: &[u8; APPHASH_DATA_LEN] = bytes
            .try_into()
            .map_err(|_| BudError::InvalidAppHashData("unexpected app hash data length"))?;
        Self::decode(arr).map_err(BudError::InvalidAppHashData)
    }

    /// Computes `SHA-256("sei-apphash" || data(S))`.
    pub fn hash(&self) -> Hash {
        hash_data(&self.encode())
    }
}

/// `SHA-256("sei-apphash" || data(S))` (chapter 02 §2.6).
pub fn hash_data(data: &[u8; APPHASH_DATA_LEN]) -> Hash {
    Sha256::new()
        .chain_update(APPHASH_DOMAIN)
        .chain_update(data)
        .finalize()
        .into()
}

/// Borrowed record of one key a block wrote: its new and previous BUD payloads
/// (empty when absent), and the height that last wrote the previous payload
/// (`0` when `previous` is empty).
///
/// When `previous` is empty, `not_modified_since` is a sentinel for an absent
/// entry at `N - 1` and must not be read as "the key was absent earlier".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Budlet<'a> {
    pub key: &'a [u8],
    pub value: &'a [u8],
    pub previous: &'a [u8],
    pub not_modified_since: u64,
}

impl Budlet<'_> {
    /// Serializes this budlet in the BUD v1 wire format.
    pub fn serialize(&self) -> Result<Vec<u8>, BudError> {
        if self.key.is_empty() {
            return Err(BudError::EmptyKey);
        }
        let key_len = u32::try_from(self.key.len()).map_err(|_| BudError::FieldTooLarge)?;
        let val_len = u32::try_from(self.value.len()).map_err(|_| BudError::FieldTooLarge)?;
        let prev_len = u32::try_from(self.previous.len()).map_err(|_| BudError::FieldTooLarge)?;
        let total = 20usize
            .checked_add(self.key.len())
            .and_then(|n| n.checked_add(self.value.len()))
            .and_then(|n| n.checked_add(self.previous.len()))
            .filter(|&n| n <= isize::MAX as usize)
            .ok_or(BudError::FieldTooLarge)?;
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&key_len.to_be_bytes());
        out.extend_from_slice(self.key);
        out.extend_from_slice(&val_len.to_be_bytes());
        out.extend_from_slice(self.value);
        out.extend_from_slice(&prev_len.to_be_bytes());
        out.extend_from_slice(self.previous);
        out.extend_from_slice(&self.not_modified_since.to_be_bytes());
        Ok(out)
    }

    /// Computes `SHA-256(0x00 || serialize(self))` without allocating a buffer.
    pub fn leaf_hash(&self) -> Result<Hash, BudError> {
        if self.key.is_empty() {
            return Err(BudError::EmptyKey);
        }
        let key_len = u32::try_from(self.key.len()).map_err(|_| BudError::FieldTooLarge)?;
        let val_len = u32::try_from(self.value.len()).map_err(|_| BudError::FieldTooLarge)?;
        let prev_len = u32::try_from(self.previous.len()).map_err(|_| BudError::FieldTooLarge)?;
        let mut hasher = Sha256::new();
        hasher.update([0x00]);
        hasher.update(key_len.to_be_bytes());
        hasher.update(self.key);
        hasher.update(val_len.to_be_bytes());
        hasher.update(self.value);
        hasher.update(prev_len.to_be_bytes());
        hasher.update(self.previous);
        hasher.update(self.not_modified_since.to_be_bytes());
        Ok(hasher.finalize().into())
    }

    /// Clones this borrowed budlet into an [`OwnedBudlet`].
    pub fn to_owned(&self) -> OwnedBudlet {
        OwnedBudlet {
            key: self.key.to_vec(),
            value: self.value.to_vec(),
            previous: self.previous.to_vec(),
            not_modified_since: self.not_modified_since,
        }
    }
}

/// Owned record of one key a block wrote. See [`Budlet`] for field semantics;
/// when `previous` is empty, `not_modified_since` must not be read as proving
/// absence before `N - 1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedBudlet {
    pub key: Vec<u8>,
    pub value: Vec<u8>,
    pub previous: Vec<u8>,
    pub not_modified_since: u64,
}

impl OwnedBudlet {
    pub fn as_budlet(&self) -> Budlet<'_> {
        Budlet {
            key: &self.key,
            value: &self.value,
            previous: &self.previous,
            not_modified_since: self.not_modified_since,
        }
    }

    pub fn serialize(&self) -> Result<Vec<u8>, BudError> {
        self.as_budlet().serialize()
    }

    pub fn leaf_hash(&self) -> Result<Hash, BudError> {
        self.as_budlet().leaf_hash()
    }

    /// Decodes a standalone serialized budlet, rejecting trailing bytes.
    pub fn deserialize(bytes: &[u8]) -> Result<Self, BudError> {
        let (budlet, rest) = Self::decode_prefix(bytes)?;
        if !rest.is_empty() {
            return Err(BudError::TrailingBytes);
        }
        Ok(budlet)
    }

    /// Decodes one budlet from the start of `bytes`, returning the budlet and
    /// remaining unconsumed slice.
    pub fn decode_prefix(bytes: &[u8]) -> Result<(Self, &[u8]), BudError> {
        let (key, rest) = read_len_prefixed(bytes)?;
        if key.is_empty() {
            return Err(BudError::EmptyKey);
        }
        let (value, rest) = read_len_prefixed(rest)?;
        let (previous, rest) = read_len_prefixed(rest)?;
        let (since_bytes, rest) = rest.split_first_chunk::<8>().ok_or(BudError::Truncated)?;
        let not_modified_since = u64::from_be_bytes(*since_bytes);
        Ok((
            Self {
                key: key.to_vec(),
                value: value.to_vec(),
                previous: previous.to_vec(),
                not_modified_since,
            },
            rest,
        ))
    }

    /// Approximate heap footprint in bytes for cache accounting.
    pub fn heap_bytes(&self) -> usize {
        self.key.capacity() + self.value.capacity() + self.previous.capacity()
    }
}

fn read_len_prefixed(bytes: &[u8]) -> Result<(&[u8], &[u8]), BudError> {
    let (len_bytes, rest) = bytes.split_first_chunk::<4>().ok_or(BudError::Truncated)?;
    let len = u32::from_be_bytes(*len_bytes) as usize;
    if rest.len() < len {
        return Err(BudError::Truncated);
    }
    Ok(rest.split_at(len))
}

/// Splits a stored FlatKV value into its BUD payload (version byte and data)
/// and the height that wrote it.
pub fn bud_payload(stored: &[u8]) -> Option<(Vec<u8>, u64)> {
    let mut payload = Vec::new();
    let height = append_bud_payload(stored, &mut payload)?;
    Some((payload, height))
}

/// Appends a stored FlatKV value's version and data to a block buffer.
/// Returns its height, leaving the buffer unchanged for a malformed header.
pub fn append_bud_payload(stored: &[u8], payload: &mut Vec<u8>) -> Option<u64> {
    let (&version, rest) = stored.split_first()?;
    let (height, data) = rest.split_first_chunk::<8>()?;
    payload.reserve(1 + data.len());
    payload.push(version);
    payload.extend_from_slice(data);
    Some(u64::from_be_bytes(*height))
}

/// Computes `SHA-256("sei-bud" || u8(1) || u64be(count) || root)`.
pub fn compute_bud_hash(count: u64, root: Hash) -> Hash {
    Sha256::new()
        .chain_update(BUD_HASH_DOMAIN)
        .chain_update([BUD_VERSION])
        .chain_update(count.to_be_bytes())
        .chain_update(root)
        .finalize()
        .into()
}

/// Empty BUD Merkle tree root: `SHA-256("")`.
pub fn empty_tree_root() -> Hash {
    Sha256::digest([]).into()
}

#[inline]
fn inner_hash(left: &Hash, right: &Hash) -> Hash {
    Sha256::new()
        .chain_update([0x01])
        .chain_update(left)
        .chain_update(right)
        .finalize()
        .into()
}

/// Returns the number of sibling hashes in a BUD proof for leaf `index` in a
/// tree of `count` leaves. Overflow-safe for all `u64` inputs.
pub fn sibling_count(count: u64, index: u64) -> Result<usize, BudError> {
    if index >= count {
        return Err(BudError::IndexOutOfRange { index, count });
    }
    let mut size = count;
    let mut idx = index;
    let mut siblings = 0usize;
    while size > 1 {
        if (idx ^ 1) < size {
            siblings += 1;
        }
        size = size / 2 + size % 2;
        idx >>= 1;
    }
    Ok(siblings)
}

/// Full retained BUD Merkle tree over one block's sorted budlets.
///
/// Retaining the tree built during block sealing lets proof generation run in
/// `O(log N)` with zero extra SHA-256 hashes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BudTree {
    count: u64,
    levels: Vec<Vec<Hash>>,
}

impl BudTree {
    /// Builds a BUD Merkle tree from strictly ascending budlets with non-empty keys.
    pub fn from_budlets(budlets: &[Budlet<'_>]) -> Result<Self, BudError> {
        validate_sorted_budlets(budlets)?;
        Self::from_validated_budlets(budlets)
    }

    fn from_validated_budlets(budlets: &[Budlet<'_>]) -> Result<Self, BudError> {
        let leaf_hashes = map_try(budlets, Budlet::leaf_hash)?;
        Ok(Self::from_leaf_hashes(leaf_hashes))
    }

    /// Builds a BUD Merkle tree from strictly ascending owned budlets with non-empty keys.
    pub fn from_owned(budlets: &[OwnedBudlet]) -> Result<Self, BudError> {
        if budlets.iter().any(|b| b.key.is_empty()) {
            return Err(BudError::EmptyKey);
        }
        if budlets.windows(2).any(|w| w[0].key >= w[1].key) {
            return Err(BudError::KeysNotStrictlyIncreasing);
        }
        let leaf_hashes = map_try(budlets, OwnedBudlet::leaf_hash)?;
        Ok(Self::from_leaf_hashes(leaf_hashes))
    }

    fn from_leaf_hashes(leaves: Vec<Hash>) -> Self {
        let count = leaves.len() as u64;
        if leaves.is_empty() {
            return Self {
                count: 0,
                levels: Vec::new(),
            };
        }
        let mut levels = Vec::new();
        levels.push(leaves);
        while levels.last().expect("non-empty").len() > 1 {
            let prev = levels.last().expect("non-empty");
            let next = hash_next_level(prev);
            levels.push(next);
        }
        Self { count, levels }
    }

    /// Number of leaves in the tree.
    pub fn count(&self) -> u64 {
        self.count
    }

    /// The 32-byte Merkle root (`SHA-256("")` when empty).
    pub fn root(&self) -> Hash {
        self.levels
            .last()
            .and_then(|top| top.first().copied())
            .unwrap_or_else(empty_tree_root)
    }

    /// The 32-byte BUD hash committing to `count` and `root`.
    pub fn bud_hash(&self) -> Hash {
        compute_bud_hash(self.count, self.root())
    }

    /// Extracts the Merkle sibling hashes for leaf `index` in `O(log N)`.
    pub fn siblings(&self, index: u64) -> Result<Vec<Hash>, BudError> {
        let expected = sibling_count(self.count, index)?;
        let mut out = Vec::with_capacity(expected);
        let mut idx = usize::try_from(index).map_err(|_| BudError::IndexOutOfRange {
            index,
            count: self.count,
        })?;
        for level in &self.levels {
            if level.len() <= 1 {
                break;
            }
            let sib = idx ^ 1;
            if sib < level.len() {
                out.push(level[sib]);
            }
            idx >>= 1;
        }
        debug_assert_eq!(out.len(), expected);
        Ok(out)
    }

    /// Builds a [`BudProof`] for `key` using the retained tree levels.
    /// `budlets` MUST be the same sorted slice used to build this tree.
    pub fn prove(&self, budlets: &[Budlet<'_>], key: &[u8]) -> Result<Option<BudProof>, BudError> {
        if budlets.len() as u64 != self.count {
            return Err(BudError::IndexOutOfRange {
                index: budlets.len() as u64,
                count: self.count,
            });
        }
        let Ok(idx) = budlets.binary_search_by(|b| b.key.cmp(key)) else {
            return Ok(None);
        };
        if budlets[idx].leaf_hash()? != self.levels[0][idx] {
            return Err(BudError::BudHashMismatch);
        }
        let siblings = self.siblings(idx as u64)?;
        Ok(Some(BudProof {
            budlet: budlets[idx].to_owned(),
            count: self.count,
            index: idx as u64,
            siblings,
        }))
    }

    /// Builds a [`BudProof`] for `key` from owned budlets using the retained tree levels.
    ///
    /// `budlets` must be the same strictly ascending slice used to construct `self`.
    pub fn prove_owned(
        &self,
        budlets: &[OwnedBudlet],
        key: &[u8],
    ) -> Result<Option<BudProof>, BudError> {
        if budlets.len() as u64 != self.count {
            return Err(BudError::IndexOutOfRange {
                index: budlets.len() as u64,
                count: self.count,
            });
        }
        let Ok(idx) = budlets.binary_search_by(|b| b.key.as_slice().cmp(key)) else {
            return Ok(None);
        };
        if budlets[idx].as_budlet().leaf_hash()? != self.levels[0][idx] {
            return Err(BudError::BudHashMismatch);
        }
        let siblings = self.siblings(idx as u64)?;
        Ok(Some(BudProof {
            budlet: budlets[idx].clone(),
            count: self.count,
            index: idx as u64,
            siblings,
        }))
    }

    /// Approximate heap footprint in bytes for cache accounting.
    pub fn heap_bytes(&self) -> usize {
        self.levels
            .iter()
            .map(|lvl| lvl.capacity() * core::mem::size_of::<Hash>())
            .sum::<usize>()
            + self.levels.capacity() * core::mem::size_of::<Vec<Hash>>()
    }
}

fn validate_sorted_budlets(budlets: &[Budlet<'_>]) -> Result<(), BudError> {
    if budlets.iter().any(|b| b.key.is_empty()) {
        return Err(BudError::EmptyKey);
    }
    if budlets.windows(2).any(|w| w[0].key >= w[1].key) {
        return Err(BudError::KeysNotStrictlyIncreasing);
    }
    Ok(())
}

fn hash_next_level(prev: &[Hash]) -> Vec<Hash> {
    let pairs = prev.len() / 2;
    let has_odd = prev.len() % 2 == 1;
    let out_len = pairs + usize::from(has_odd);
    #[cfg(feature = "rayon")]
    if pairs >= PARALLEL_LEAVES {
        let mut out = Vec::with_capacity(out_len);
        (0..pairs)
            .into_par_iter()
            .map(|i| inner_hash(&prev[2 * i], &prev[2 * i + 1]))
            .collect_into_vec(&mut out);
        if has_odd {
            out.push(prev[prev.len() - 1]);
        }
        return out;
    }
    let (pairs_slice, remainder) = prev.as_chunks::<2>();
    let mut out = Vec::with_capacity(out_len);
    for [left, right] in pairs_slice {
        out.push(inner_hash(left, right));
    }
    if let [odd] = remainder {
        out.push(*odd);
    }
    out
}

fn map_try<T: Sync, U: Send>(
    items: &[T],
    f: impl Fn(&T) -> Result<U, BudError> + Sync + Send,
) -> Result<Vec<U>, BudError> {
    #[cfg(feature = "rayon")]
    if items.len() >= PARALLEL_LEAVES {
        return items.par_iter().map(f).collect();
    }
    items.iter().map(f).collect()
}

/// Computes the BUD hash of a block's budlets without retaining the Merkle tree.
///
/// Budlets must be in strictly increasing key order with non-empty keys.
pub fn bud_hash(budlets: &[Budlet<'_>]) -> Result<Hash, &'static str> {
    if budlets.iter().any(|b| b.key.is_empty()) {
        return Err("empty BUD key");
    }
    if budlets.windows(2).any(|w| w[0].key >= w[1].key) {
        return Err("BUD keys are not strictly increasing");
    }
    let mut level = map_try(budlets, Budlet::leaf_hash).map_err(|e| match e {
        BudError::EmptyKey => "empty BUD key",
        BudError::FieldTooLarge => "BUD field longer than 2^32 - 1 bytes",
        _ => "invalid BUD input",
    })?;
    let root = if level.is_empty() {
        empty_tree_root()
    } else {
        while level.len() > 1 {
            level = hash_next_level(&level);
        }
        level[0]
    };
    Ok(compute_bud_hash(budlets.len() as u64, root))
}

/// Inclusion proof of one [`OwnedBudlet`] in a block's BUD Merkle tree
/// (chapter 02 §2.6.3, version 1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BudProof {
    pub budlet: OwnedBudlet,
    pub count: u64,
    pub index: u64,
    pub siblings: Vec<Hash>,
}

impl BudProof {
    /// Builds a BUD proof for `key` from strictly ascending budlets.
    /// Returns `Ok(None)` if `key` is not present.
    pub fn new(budlets: &[Budlet<'_>], key: &[u8]) -> Result<Option<Self>, BudError> {
        validate_sorted_budlets(budlets)?;
        let Ok(idx) = budlets.binary_search_by(|b| b.key.cmp(key)) else {
            return Ok(None);
        };
        let tree = BudTree::from_validated_budlets(budlets)?;
        let siblings = tree.siblings(idx as u64)?;
        Ok(Some(Self {
            budlet: budlets[idx].to_owned(),
            count: tree.count(),
            index: idx as u64,
            siblings,
        }))
    }

    /// Serializes this BUD proof in the version 1 wire format.
    pub fn serialize(&self) -> Result<Vec<u8>, BudError> {
        let expected_sibs = sibling_count(self.count, self.index)?;
        if self.siblings.len() != expected_sibs {
            return Err(BudError::InvalidSiblingCount {
                expected: expected_sibs,
                got: self.siblings.len(),
            });
        }
        let budlet_bytes = self.budlet.serialize()?;
        let total = 2usize
            .checked_add(budlet_bytes.len())
            .and_then(|n| n.checked_add(16))
            .and_then(|n| n.checked_add(self.siblings.len().checked_mul(32)?))
            .filter(|&n| n <= isize::MAX as usize)
            .ok_or(BudError::FieldTooLarge)?;
        let mut out = Vec::with_capacity(total);
        out.push(BUD_PROOF_VERSION);
        out.push(BUD_VERSION);
        out.extend_from_slice(&budlet_bytes);
        out.extend_from_slice(&self.count.to_be_bytes());
        out.extend_from_slice(&self.index.to_be_bytes());
        for sib in &self.siblings {
            out.extend_from_slice(sib);
        }
        Ok(out)
    }

    /// Deserializes a version 1 BUD proof, rejecting unknown versions, invalid
    /// budlets, out-of-range indices, wrong sibling counts, and trailing bytes.
    pub fn deserialize(bytes: &[u8]) -> Result<Self, BudError> {
        let (&version, rest) = bytes.split_first().ok_or(BudError::EmptyInput)?;
        if version != BUD_PROOF_VERSION {
            return Err(BudError::UnsupportedVersion {
                expected: BUD_PROOF_VERSION,
                got: version,
            });
        }
        let (&bud_version, rest) = rest.split_first().ok_or(BudError::Truncated)?;
        if bud_version != BUD_VERSION {
            return Err(BudError::UnsupportedBudVersion {
                expected: BUD_VERSION,
                got: bud_version,
            });
        }
        let (budlet, rest) = OwnedBudlet::decode_prefix(rest)?;
        let (count_bytes, rest) = rest.split_first_chunk::<8>().ok_or(BudError::Truncated)?;
        let (index_bytes, rest) = rest.split_first_chunk::<8>().ok_or(BudError::Truncated)?;
        let count = u64::from_be_bytes(*count_bytes);
        let index = u64::from_be_bytes(*index_bytes);
        let expected_sibs = sibling_count(count, index)?;
        let expected_bytes = expected_sibs.checked_mul(32).ok_or(BudError::Truncated)?;
        if rest.len() < expected_bytes {
            return Err(BudError::Truncated);
        }
        if rest.len() > expected_bytes {
            return Err(BudError::TrailingBytes);
        }
        let (chunks, _) = rest.as_chunks::<32>();
        let siblings = chunks.to_vec();
        Ok(Self {
            budlet,
            count,
            index,
            siblings,
        })
    }

    /// Recomputes the 32-byte BUD hash from this proof.
    pub fn compute_bud_hash(&self) -> Result<Hash, BudError> {
        let expected_sibs = sibling_count(self.count, self.index)?;
        if self.siblings.len() != expected_sibs {
            return Err(BudError::InvalidSiblingCount {
                expected: expected_sibs,
                got: self.siblings.len(),
            });
        }
        let mut cur = self.budlet.leaf_hash()?;
        let mut size = self.count;
        let mut idx = self.index;
        let mut sib_iter = self.siblings.iter();
        while size > 1 {
            if (idx ^ 1) < size {
                let sib = sib_iter.next().ok_or(BudError::Truncated)?;
                cur = if idx & 1 == 0 {
                    inner_hash(&cur, sib)
                } else {
                    inner_hash(sib, &cur)
                };
            }
            size = size / 2 + size % 2;
            idx >>= 1;
        }
        Ok(compute_bud_hash(self.count, cur))
    }

    /// Returns `Ok(true)` if this proof recomputes `expected_bud_hash`.
    pub fn verify(&self, expected_bud_hash: &Hash) -> Result<bool, BudError> {
        Ok(self.compute_bud_hash()? == *expected_bud_hash)
    }
}

/// Self-contained BUD state proof pairing [`AppHashData`] with a [`BudProof`]
/// (chapter 02 §2.6.3, version 1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BudStateProof {
    app_hash_data: AppHashData,
    bud_proof: BudProof,
}

impl BudStateProof {
    pub fn app_hash_data(&self) -> &AppHashData {
        &self.app_hash_data
    }

    pub fn bud_proof(&self) -> &BudProof {
        &self.bud_proof
    }
    /// Constructs a validated BUD state proof, checking that the proof's BUD
    /// hash matches `app_hash_data.bud_hash` and `not_modified_since < height`.
    pub fn new(app_hash_data: AppHashData, bud_proof: BudProof) -> Result<Self, BudError> {
        let computed = bud_proof.compute_bud_hash()?;
        if computed != app_hash_data.bud_hash {
            return Err(BudError::BudHashMismatch);
        }
        if bud_proof.budlet.not_modified_since >= app_hash_data.height {
            return Err(BudError::InvalidNotModifiedSince {
                not_modified_since: bud_proof.budlet.not_modified_since,
                block_height: app_hash_data.height,
            });
        }
        Ok(Self {
            app_hash_data,
            bud_proof,
        })
    }

    /// Serializes this BUD state proof in the version 1 wire format.
    pub fn serialize(&self) -> Result<Vec<u8>, BudError> {
        let ah_bytes = self.app_hash_data.encode();
        let proof_bytes = self.bud_proof.serialize()?;
        let mut out = Vec::with_capacity(1 + 4 + ah_bytes.len() + proof_bytes.len());
        out.push(BUD_STATE_PROOF_VERSION);
        out.extend_from_slice(&(ah_bytes.len() as u32).to_be_bytes());
        out.extend_from_slice(&ah_bytes);
        out.extend_from_slice(&proof_bytes);
        Ok(out)
    }

    /// Deserializes and validates a version 1 BUD state proof.
    pub fn deserialize(bytes: &[u8]) -> Result<Self, BudError> {
        let (&version, rest) = bytes.split_first().ok_or(BudError::EmptyInput)?;
        if version != BUD_STATE_PROOF_VERSION {
            return Err(BudError::UnsupportedVersion {
                expected: BUD_STATE_PROOF_VERSION,
                got: version,
            });
        }
        let (ah_bytes, rest) = read_len_prefixed(rest)?;
        let app_hash_data = AppHashData::decode_slice(ah_bytes)?;
        let bud_proof = BudProof::deserialize(rest)?;
        Self::new(app_hash_data, bud_proof)
    }

    /// Computes the application hash of the bundled `AppHashData`.
    pub fn app_hash(&self) -> Hash {
        self.app_hash_data.hash()
    }

    /// Verifies that the bundled `AppHashData` hashes to `trusted_app_hash`
    /// and belongs to `expected_chain_id`.
    pub fn verify(&self, trusted_app_hash: &Hash, expected_chain_id: u64) -> bool {
        self.app_hash_data.chain_id == expected_chain_id && self.app_hash() == *trusted_app_hash
    }

    /// Returns the proven BUD payload of `key` at `height`, or `None` if
    /// `height` is not proven by this state proof.
    ///
    /// For a proof of block `N`:
    /// - at `N`, returns `Some(&value)`;
    /// - when `previous` is non-empty, returns `Some(&previous)` for every
    ///   height in `[not_modified_since, N - 1]`;
    /// - when `previous` is empty, proves only absence at `N - 1` (`Some(&[])`)
    ///   and makes no claim about any block before `N - 1` (`None`);
    ///   `not_modified_since` must not be read as "the key was absent earlier".
    pub fn value_at(&self, height: u64) -> Option<&[u8]> {
        let block_height = self.app_hash_data.height;
        if height == block_height {
            Some(&self.bud_proof.budlet.value)
        } else if self.bud_proof.budlet.previous.is_empty() {
            (block_height > 0 && height == block_height - 1)
                .then_some(&self.bud_proof.budlet.previous[..])
        } else if height >= self.bud_proof.budlet.not_modified_since && height < block_height {
            Some(&self.bud_proof.budlet.previous)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;

    fn h(s: &str) -> Hash {
        hex::decode(s).unwrap().try_into().unwrap()
    }

    #[test]
    fn appending_payloads_strips_only_the_height_and_checks_before_writing() {
        let mut bytes = vec![0x11];
        let stored = [[0x32].as_slice(), &129u64.to_be_bytes(), &[0xac, 0x17]].concat();
        for len in 0..9 {
            assert_eq!(append_bud_payload(&stored[..len], &mut bytes), None);
            assert_eq!(bytes, [0x11]);
        }
        assert_eq!(append_bud_payload(&stored[..9], &mut bytes), Some(129));
        assert_eq!(append_bud_payload(&stored, &mut bytes), Some(129));
        assert_eq!(bytes, [0x11, 0x32, 0x32, 0xac, 0x17]);
    }

    #[test]
    fn sibling_count_handles_u64_max_without_overflow() {
        assert_eq!(sibling_count(1, 0), Ok(0));
        assert_eq!(sibling_count(2, 0), Ok(1));
        assert_eq!(sibling_count(3, 0), Ok(2));
        assert_eq!(sibling_count(3, 2), Ok(1));
        assert_eq!(sibling_count(5, 4), Ok(1));
        assert_eq!(sibling_count(u64::MAX, 0), Ok(64));
        assert_eq!(sibling_count(u64::MAX, u64::MAX - 1), Ok(63));
        assert!(sibling_count(0, 0).is_err());
        assert!(sibling_count(5, 5).is_err());
    }

    #[test]
    fn bud_tree_matches_bud_hash_and_roundtrips_proofs() {
        let budlets = [
            Budlet {
                key: b"evm/a",
                value: &[0, 0xaa, 0xbb],
                previous: &[0, 0xaa],
                not_modified_since: 0,
            },
            Budlet {
                key: b"evm/b",
                value: &[0, 0xbb, 0xcc],
                previous: &[0, 0xbb],
                not_modified_since: 7,
            },
            Budlet {
                key: b"evm/c",
                value: &[0, 0xcc],
                previous: &[],
                not_modified_since: 8,
            },
        ];
        let tree = BudTree::from_budlets(&budlets).unwrap();
        assert_eq!(
            tree.root(),
            h("bc19858156c6b699dd78dd68213e06fbf347d30a6c5596cb3686902775148282")
        );
        assert_eq!(tree.bud_hash(), bud_hash(&budlets).unwrap());

        for b in &budlets {
            let proof = tree.prove(&budlets, b.key).unwrap().unwrap();
            let raw = proof.serialize().unwrap();
            let decoded = BudProof::deserialize(&raw).unwrap();
            assert_eq!(decoded, proof);
            assert_eq!(decoded.verify(&tree.bud_hash()), Ok(true));
            let mut wrong_bud_hash = tree.bud_hash();
            wrong_bud_hash[0] ^= 1;
            assert_eq!(decoded.verify(&wrong_bud_hash), Ok(false));
        }
        assert_eq!(tree.prove(&budlets, b"evm/missing").unwrap(), None);
    }

    #[test]
    fn state_proof_value_at_and_verify() {
        let budlets = [Budlet {
            key: b"k1",
            value: &[0, 0x02],
            previous: &[0, 0x01],
            not_modified_since: 5,
        }];
        let tree = BudTree::from_budlets(&budlets).unwrap();
        let proof = tree.prove(&budlets, b"k1").unwrap().unwrap();
        let ah = AppHashData {
            chain_id: 713715,
            height: 10,
            block_hash: [0x11; 32],
            state_hash: [0x22; 32],
            bud_hash: tree.bud_hash(),
            receipt_hash: [0x44; 32],
            previous: [0x55; 32],
        };
        let sp = BudStateProof::new(ah, proof).unwrap();
        let raw = sp.serialize().unwrap();
        let dec = BudStateProof::deserialize(&raw).unwrap();
        assert_eq!(dec, sp);
        assert!(dec.verify(&ah.hash(), 713715));
        assert!(!dec.verify(&ah.hash(), 1));
        let mut wrong_app_hash = ah.hash();
        wrong_app_hash[0] ^= 1;
        assert!(!dec.verify(&wrong_app_hash, 713715));
        assert_eq!(dec.value_at(4), None);
        assert_eq!(dec.value_at(5), Some(&[0, 0x01][..]));
        assert_eq!(dec.value_at(9), Some(&[0, 0x01][..]));
        assert_eq!(dec.value_at(10), Some(&[0, 0x02][..]));
        assert_eq!(dec.value_at(11), None);
    }

    #[test]
    fn deserialize_rejects_u64_max_count_without_oom() {
        // Adversarial proof claiming count = u64::MAX, index = 0, with zero sibling bytes.
        let mut raw = vec![1u8, 1u8];
        raw.extend_from_slice(&1u32.to_be_bytes());
        raw.push(b'a');
        raw.extend_from_slice(&0u32.to_be_bytes());
        raw.extend_from_slice(&0u32.to_be_bytes());
        raw.extend_from_slice(&0u64.to_be_bytes());
        raw.extend_from_slice(&u64::MAX.to_be_bytes());
        raw.extend_from_slice(&0u64.to_be_bytes());
        assert_eq!(BudProof::deserialize(&raw), Err(BudError::Truncated));
    }

    #[test]
    fn large_tree_matches_bud_hash_and_verifies_proofs() {
        let owned: Vec<OwnedBudlet> = (0u32..2049)
            .map(|i| OwnedBudlet {
                key: i.to_be_bytes().to_vec(),
                value: vec![0, (i & 0xff) as u8],
                previous: vec![0, ((i + 1) & 0xff) as u8],
                not_modified_since: u64::from(i),
            })
            .collect();
        let refs: Vec<Budlet<'_>> = owned.iter().map(OwnedBudlet::as_budlet).collect();
        let tree = BudTree::from_owned(&owned).unwrap();
        assert_eq!(tree.bud_hash(), bud_hash(&refs).unwrap());
        for idx in [0usize, 1024, 2048] {
            let proof = tree.prove_owned(&owned, &owned[idx].key).unwrap().unwrap();
            assert_eq!(proof.verify(&tree.bud_hash()), Ok(true));
        }
    }

    #[test]
    fn state_proof_zero_sentinel_does_not_claim_prior_absence() {
        // Key written at height 1, deleted at height 5, recreated at height 10:
        // without FlatKV tombstones, the recreate budlet has previous=[] and not_modified_since=0.
        let b = [Budlet {
            key: b"recreated",
            value: &[0, 0x99],
            previous: &[],
            not_modified_since: 0,
        }];
        let tree = BudTree::from_budlets(&b).unwrap();
        let proof = tree.prove(&b, b"recreated").unwrap().unwrap();
        let ah = AppHashData {
            chain_id: 713715,
            height: 10,
            block_hash: [0x11; 32],
            state_hash: [0x22; 32],
            bud_hash: tree.bud_hash(),
            receipt_hash: [0x44; 32],
            previous: [0x55; 32],
        };
        let sp = BudStateProof::new(ah, proof).unwrap();
        assert_eq!(sp.value_at(10), Some(&[0, 0x99][..]));
        assert_eq!(sp.value_at(9), Some(&[][..]));
        assert_eq!(sp.value_at(8), None);
        assert_eq!(sp.value_at(5), None);
        assert_eq!(sp.value_at(1), None);
        assert_eq!(sp.value_at(0), None);

        // Even with a positive not_modified_since, an empty previous proves only N - 1.
        let b_pos = [Budlet {
            key: b"recreated",
            value: &[0, 0x99],
            previous: &[],
            not_modified_since: 3,
        }];
        let tree_pos = BudTree::from_budlets(&b_pos).unwrap();
        let proof_pos = tree_pos.prove(&b_pos, b"recreated").unwrap().unwrap();
        let ah_pos = AppHashData {
            bud_hash: tree_pos.bud_hash(),
            ..ah
        };
        let sp_pos = BudStateProof::new(ah_pos, proof_pos).unwrap();
        assert_eq!(sp_pos.value_at(10), Some(&[0, 0x99][..]));
        assert_eq!(sp_pos.value_at(9), Some(&[][..]));
        for h in 0..=8 {
            assert_eq!(sp_pos.value_at(h), None, "height {h} must not be claimed");
        }
    }

    #[test]
    fn prove_rejects_mismatched_budlets_slice() {
        let block_a = [
            Budlet {
                key: b"k1",
                value: &[0, 1],
                previous: &[],
                not_modified_since: 0,
            },
            Budlet {
                key: b"k2",
                value: &[0, 2],
                previous: &[],
                not_modified_since: 0,
            },
        ];
        let block_b = [
            Budlet {
                key: b"k1",
                value: &[0, 9],
                previous: &[],
                not_modified_since: 0,
            },
            Budlet {
                key: b"k2",
                value: &[0, 8],
                previous: &[],
                not_modified_since: 0,
            },
        ];
        let tree = BudTree::from_budlets(&block_a).unwrap();
        assert_eq!(tree.prove(&block_b, b"k1"), Err(BudError::BudHashMismatch));
        let owned_b: Vec<OwnedBudlet> = block_b.iter().map(Budlet::to_owned).collect();
        assert_eq!(
            tree.prove_owned(&owned_b, b"k1"),
            Err(BudError::BudHashMismatch)
        );
    }
}
