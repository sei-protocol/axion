#![cfg(feature = "pq")]

//! Post-quantum primitives for the PQ signature proof of concept.
//!
//! - [`account`]: the SIP-5 account schemes, ML-DSA-65 (`0x08`) primary,
//!   SLH-DSA-SHAKE-192f (`0x0b`) backup, and optional ML-DSA-87 (`0x09`), pure
//!   mode under the SIP-5 context.
//! - [`hot`]: the validator hot key that signs every consensus message,
//!   primary ML-DSA-65 or optional ML-DSA-87.
//! - [`root`]: the offline SLH-DSA-SHA2-256s validator root key that certifies
//!   hot keys.
//! - [`kem`]: ML-KEM-768 for the hybrid transport handshake.
//!
//! No audited Rust crate offers all of these. ML-DSA for consensus and ML-KEM
//! come from AWS-LC; its safe Rust API has no FIPS 204 context parameter, so
//! the account profile, which SIP-5 pins to a context, uses the unaudited
//! `fips204` crate. SLH-DSA uses the unaudited RustCrypto `slh-dsa` crate and
//! the tests cross-check it against `fips205`.

pub mod account;
pub mod hot;
pub mod kem;
pub mod root;

use sha2::{Digest, Sha256};

/// `len` bytes derived from `seed` under `label`, for deterministic keys.
fn expand(seed: &[u8; 32], label: &[u8], len: usize) -> Vec<u8> {
    debug_assert!(len <= 32);
    let mut h = Sha256::new();
    h.update(b"seth_pq_keygen");
    h.update([label.len() as u8]);
    h.update(label);
    h.update(seed);
    h.finalize()[..len].to_vec()
}
