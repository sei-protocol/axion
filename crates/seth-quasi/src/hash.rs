//! SHAKE256 tweakable hashing in the style of FIPS 205: every call hashes
//! `public seed || address || input`, where the public seed is the
//! validator's own and the 32-byte address names the certificate kind,
//! epoch, one-time key, chain and step. No two calls anywhere share a
//! domain, so finding a preimage for any one of the 2^40 chain values a
//! network reveals is as hard as for one, and the output length alone sets
//! the security level: 24 bytes for NIST category 3, 32 for category 5.

use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::Shake256;

use crate::Kind;

/// `N` bytes of SHAKE256 over the concatenation of `parts`.
pub fn shake<const N: usize>(parts: &[&[u8]]) -> [u8; N] {
    let mut h = Shake256::default();
    for p in parts {
        h.update(p);
    }
    let mut out = [0; N];
    h.finalize_xof().read(&mut out);
    out
}

/// What a hash call computes, the address's word at bytes 16..20.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum Use {
    /// A chain step: `a` is the chain, `b` the step.
    Chain = 0,
    /// The compression of a one-time key's chain ends into its leaf.
    Leaf = 1,
    /// A tree node: `a` is its height, `b` its index at that height.
    Tree = 2,
    /// The secret start of chain `a`.
    Secret = 3,
}

/// A hash call's address: kind (4 bytes), epoch (8), one-time key (4),
/// use (4), `a` (4), `b` (4), zero (4), all big endian.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Address([u8; 32]);

impl Address {
    pub fn new(kind: Kind, epoch: u64) -> Self {
        let mut a = [0; 32];
        a[..4].copy_from_slice(&(kind as u32).to_be_bytes());
        a[4..12].copy_from_slice(&epoch.to_be_bytes());
        Self(a)
    }

    pub fn with_leaf(mut self, leaf: u32) -> Self {
        self.0[12..16].copy_from_slice(&leaf.to_be_bytes());
        self
    }

    pub fn with(mut self, use_: Use, a: u32, b: u32) -> Self {
        self.0[16..20].copy_from_slice(&(use_ as u32).to_be_bytes());
        self.0[20..24].copy_from_slice(&a.to_be_bytes());
        self.0[24..28].copy_from_slice(&b.to_be_bytes());
        self
    }
}

/// The tweakable hash of `input` at `address` under `public_seed`.
pub fn tweak<const N: usize>(public_seed: &[u8; N], address: &Address, input: &[&[u8]]) -> [u8; N] {
    let mut h = Shake256::default();
    h.update(public_seed);
    h.update(&address.0);
    for p in input {
        h.update(p);
    }
    let mut out = [0; N];
    h.finalize_xof().read(&mut out);
    out
}
