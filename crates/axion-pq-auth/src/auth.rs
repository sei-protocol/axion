//! Signature checks against a binding, shared by block execution, admission
//! and the registry.

use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

use alloy_primitives::{keccak256, Address, B256};

use crate::mode::Mode;
use crate::state::Binding;
use crate::tx::recover;

/// About 13 MiB of verified signatures, over all shards.
const MAX_VERIFIED: usize = 400_000;
/// Verifying threads rarely meet on one of this many locks.
const SHARDS: usize = 64;

fn verified(id: &B256) -> &'static Mutex<HashSet<B256>> {
    static VERIFIED: OnceLock<Vec<Mutex<HashSet<B256>>>> = OnceLock::new();
    let shards = VERIFIED.get_or_init(|| (0..SHARDS).map(|_| Mutex::default()).collect());
    &shards[usize::from(id[0]) % SHARDS]
}

static VERIFIES: AtomicU64 = AtomicU64::new(0);
static VERIFY_NANOS: AtomicU64 = AtomicU64::new(0);
static SIG_CACHE_HITS: AtomicU64 = AtomicU64::new(0);
static SIG_CACHE_MISSES: AtomicU64 = AtomicU64::new(0);
static SIG_CACHE_CLEARS: AtomicU64 = AtomicU64::new(0);

pub fn debit(remaining: &mut u64, cost: u64) -> bool {
    let Some(left) = remaining.checked_sub(cost) else {
        return false;
    };
    *remaining = left;
    true
}

pub fn tuple_chain_matches(chain_id: u64, tuple_chain_id: u64) -> bool {
    tuple_chain_id != 0 && tuple_chain_id == chain_id
}

/// How many account signatures this process has verified, and the
/// nanoseconds verifying them took.
pub fn verified_so_far() -> (u64, u64) {
    (VERIFIES.load(Relaxed), VERIFY_NANOS.load(Relaxed))
}

/// Verified-signature cache `(hits, misses, shard_clears)`.
pub fn sig_cache_stats() -> (u64, u64, u64) {
    (
        SIG_CACHE_HITS.load(Relaxed),
        SIG_CACHE_MISSES.load(Relaxed),
        SIG_CACHE_CLEARS.load(Relaxed),
    )
}

/// Whether `sig` is a signature of `alg` over `message` under the key `pk`.
/// Admission and execution verify the same signature, so one that verified
/// is remembered by the hash of everything verification reads; a failure is
/// never remembered, since changing one byte of a wrong signature makes
/// another.
pub fn verify(alg: u8, pk: &[u8], message: &B256, sig: &[u8]) -> bool {
    verify_as(alg, pk, message, sig, |_| {
        keccak256([&[alg], pk, message.as_slice(), sig].concat())
    })
}

/// [`verify`] for the signature that the transaction with hash `tx` carries
/// over `message` for a signer whose key hashes to `key_hash`. The three
/// name what verification reads without hashing the key and the signature
/// again: the transaction's hash covers its signatures, and `message` tells
/// the signatures of one transaction apart.
fn verify_bound(binding: &Binding, pk: &[u8], message: &B256, sig: &[u8], tx: &B256) -> bool {
    verify_as(binding.alg, pk, message, sig, |alg| {
        let mut id = [0; 97];
        id[0] = alg;
        id[1..33].copy_from_slice(&binding.key_hash);
        id[33..65].copy_from_slice(message.as_slice());
        id[65..].copy_from_slice(tx.as_slice());
        keccak256(id)
    })
}

fn verify_as(alg: u8, pk: &[u8], message: &B256, sig: &[u8], id: impl Fn(u8) -> B256) -> bool {
    let Some((pk_len, sig_len)) = crate::lengths(alg) else {
        return false;
    };
    if pk.len() != pk_len || sig.len() != sig_len {
        return false;
    }
    let id = id(alg);
    if verified(&id).lock().unwrap().contains(&id) {
        SIG_CACHE_HITS.fetch_add(1, Relaxed);
        return true;
    }
    SIG_CACHE_MISSES.fetch_add(1, Relaxed);
    let started = Instant::now();
    let valid = axion_pq::account::verify(alg, pk, message.as_slice(), sig);
    VERIFIES.fetch_add(1, Relaxed);
    VERIFY_NANOS.fetch_add(started.elapsed().as_nanos() as u64, Relaxed);
    if !valid {
        return false;
    }
    let mut verified = verified(&id).lock().unwrap();
    if verified.len() >= MAX_VERIFIED / SHARDS {
        verified.clear();
        SIG_CACHE_CLEARS.fetch_add(1, Relaxed);
    }
    verified.insert(id);
    true
}

/// A binding with its public key.
pub type Bound<'a> = Option<(&'a Binding, &'a [u8])>;

/// Whether `classical` and `pq`, each empty when absent, authorize `signer`
/// with `binding` in `mode` over `message`: the combination is one the mode
/// permits and every signature present verifies. The cheap checks run first.
/// `tx` is the hash of the transaction whose fields the signatures are, when
/// the caller has it.
pub fn authorized(
    mode: Mode,
    binding: Bound<'_>,
    signer: Address,
    message: &B256,
    classical: &[u8],
    pq: &[u8],
    tx: Option<&B256>,
) -> bool {
    if !mode.permits_authorization(!classical.is_empty(), !pq.is_empty()) {
        return false;
    }
    if !classical.is_empty() && recover(message, classical) != Some(signer) {
        return false;
    }
    pq.is_empty()
        || binding.is_some_and(|(b, pk)| match tx {
            Some(tx) => verify_bound(b, pk, message, pq, tx),
            None => verify(b.alg, pk, message, pq),
        })
}
