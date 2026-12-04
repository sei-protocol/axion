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

/// About 13 MiB of verified signatures.
const MAX_VERIFIED: usize = 400_000;

fn verified() -> &'static Mutex<HashSet<B256>> {
    static VERIFIED: OnceLock<Mutex<HashSet<B256>>> = OnceLock::new();
    VERIFIED.get_or_init(Default::default)
}

static VERIFIES: AtomicU64 = AtomicU64::new(0);
static VERIFY_NANOS: AtomicU64 = AtomicU64::new(0);

/// How many account signatures this process has verified, and the
/// nanoseconds verifying them took.
pub fn verified_so_far() -> (u64, u64) {
    (VERIFIES.load(Relaxed), VERIFY_NANOS.load(Relaxed))
}

/// Whether `sig` is a signature of `alg` over `message` under the key `pk`.
/// Admission and execution verify the same signature, so one that verified
/// is remembered by the hash of everything verification reads; a failure is
/// never remembered.
pub fn verify(alg: u8, pk: &[u8], message: &B256, sig: &[u8]) -> bool {
    let Some((pk_len, sig_len)) = crate::lengths(alg) else {
        return false;
    };
    if pk.len() != pk_len || sig.len() != sig_len {
        return false;
    }
    let id = keccak256([&[alg], pk, message.as_slice(), sig].concat());
    if verified().lock().unwrap().contains(&id) {
        return true;
    }
    let started = Instant::now();
    let valid = seth_pq::account::verify(alg, pk, message.as_slice(), sig);
    VERIFIES.fetch_add(1, Relaxed);
    VERIFY_NANOS.fetch_add(started.elapsed().as_nanos() as u64, Relaxed);
    if !valid {
        return false;
    }
    let mut verified = verified().lock().unwrap();
    if verified.len() >= MAX_VERIFIED {
        verified.clear();
    }
    verified.insert(id);
    true
}

/// A binding with its public key.
pub type Bound<'a> = Option<(&'a Binding, &'a [u8])>;

/// Whether `classical` and `pq`, each empty when absent, authorize `signer`
/// with `binding` in `mode` over `message`: the combination is one the mode
/// permits and every signature present verifies. The cheap checks run first.
pub fn authorized(
    mode: Mode,
    binding: Bound<'_>,
    signer: Address,
    message: &B256,
    classical: &[u8],
    pq: &[u8],
) -> bool {
    if !mode.permits_authorization(!classical.is_empty(), !pq.is_empty()) {
        return false;
    }
    if !classical.is_empty() && recover(message, classical) != Some(signer) {
        return false;
    }
    pq.is_empty() || binding.is_some_and(|(b, pk)| verify(b.alg, pk, message, pq))
}
