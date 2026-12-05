//! PIN, not SIP-5: same-sender batching, to measure what it saves. An
//! account signs the Merkle root of the messages of up to
//! `2^MAX_DEPTH` of its `PQAuthTx`s once. The batch's first transaction, its
//! leader, carries that signature; each carries its position and Merkle
//! path in place of a signature of its own, after the signature in the
//! leader's `pq_signature`.
//!
//! A root an account's leader authorized is remembered in memory, not in
//! state, so a member is authorized only where its leader was seen first: a
//! node that restarts mid-batch refuses the rest of it. A real design would
//! store the root in the binding.

use std::collections::HashSet;
use std::sync::{Mutex, OnceLock};

use alloy_primitives::{keccak256, Address, B256};

/// The deepest tree: 1,024 transactions a signature.
pub const MAX_DEPTH: usize = 10;

/// About 60 MiB of roots.
const MAX_ROOTS: usize = 1_000_000;

/// A transaction's place in a batch: its leaf index and Merkle path.
pub struct Proof<'a> {
    pub index: u16,
    pub path: &'a [u8],
}

/// Splits a `pq_signature` field of an algorithm whose signatures are
/// `sig_len` bytes into the signature, empty in a batch member, and the
/// proof, absent in a transaction signed alone. `None` for any other length.
pub fn split(field: &[u8], sig_len: usize) -> Option<(&[u8], Option<Proof<'_>>)> {
    if field.len() == sig_len {
        return Some((field, None));
    }
    let (sig, proof) = match field.len().checked_sub(sig_len) {
        Some(_) => field.split_at(sig_len),
        None => field.split_at(0),
    };
    let (index, path) = proof.split_first_chunk::<2>()?;
    let depth = path.len() / 32;
    let index = u16::from_be_bytes(*index);
    let whole = path.len() % 32 == 0 && (1..=MAX_DEPTH).contains(&depth);
    (whole && usize::from(index) < 1 << depth).then_some((sig, Some(Proof { index, path })))
}

fn node(left: &[u8], right: &[u8]) -> B256 {
    keccak256([&[1u8][..], left, right].concat())
}

fn leaf(message: &B256) -> B256 {
    keccak256([&[0u8][..], message.as_slice()].concat())
}

impl Proof<'_> {
    /// The root of the tree with `message` at this place.
    pub fn root(&self, message: &B256) -> B256 {
        let mut at = leaf(message);
        for (level, sibling) in self.path.chunks_exact(32).enumerate() {
            at = match self.index >> level & 1 {
                0 => node(at.as_slice(), sibling),
                _ => node(sibling, at.as_slice()),
            };
        }
        at
    }
}

/// What the leader's signature covers for the tree of `root`.
pub fn message(root: &B256) -> B256 {
    keccak256([&b"SEI_SIP_5_BATCH_V1"[..], root.as_slice()].concat())
}

/// The `pq_signature` field of each of `messages`, a batch of one account
/// in nonce order, given the signature over [`message`] of the root that
/// `sign` returns.
pub fn fields(messages: &[B256], sign: impl FnOnce(&B256) -> Vec<u8>) -> Vec<Vec<u8>> {
    let depth = messages.len().next_power_of_two().trailing_zeros().max(1) as usize;
    assert!(depth <= MAX_DEPTH, "a batch of at most 2^MAX_DEPTH");
    let mut levels = vec![messages.iter().map(leaf).collect::<Vec<_>>()];
    levels[0].resize(1 << depth, B256::ZERO);
    for level in 0..depth {
        let next = levels[level]
            .chunks_exact(2)
            .map(|pair| node(pair[0].as_slice(), pair[1].as_slice()))
            .collect();
        levels.push(next);
    }
    let signature = sign(&message(&levels[depth][0]));
    (0..messages.len())
        .map(|i| {
            let mut field = if i == 0 {
                signature.clone()
            } else {
                Vec::new()
            };
            field.extend((i as u16).to_be_bytes());
            for (level, nodes) in levels[..depth].iter().enumerate() {
                field.extend(nodes[(i >> level) ^ 1].as_slice());
            }
            field
        })
        .collect()
}

fn roots() -> &'static Mutex<HashSet<(Address, B256)>> {
    static ROOTS: OnceLock<Mutex<HashSet<(Address, B256)>>> = OnceLock::new();
    ROOTS.get_or_init(Default::default)
}

/// Remembers that `signer`'s bound key signed `root`.
pub fn remember(signer: Address, root: B256) {
    let mut roots = roots().lock().unwrap();
    if roots.len() >= MAX_ROOTS {
        roots.clear();
    }
    roots.insert((signer, root));
}

/// Whether `signer`'s bound key is remembered to have signed `root`.
pub fn remembered(signer: Address, root: B256) -> bool {
    roots().lock().unwrap().contains(&(signer, root))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_member_of_a_batch_proves_the_signed_root() {
        for n in [1usize, 2, 3, 16, 64] {
            let messages: Vec<B256> = (0..n).map(|i| keccak256([i as u8])).collect();
            let mut signed = B256::ZERO;
            let fields = fields(&messages, |m| {
                signed = *m;
                vec![7; 40]
            });
            for (i, field) in fields.iter().enumerate() {
                let (sig, proof) = split(field, 40).unwrap();
                assert_eq!(sig.is_empty(), i != 0);
                let proof = proof.unwrap();
                assert_eq!(message(&proof.root(&messages[i])), signed);
                assert_ne!(message(&proof.root(&keccak256([0xff]))), signed);
            }
        }
        assert!(split(&[7; 40], 40).unwrap().1.is_none());
        // No path, half a node and an index outside the tree.
        assert!(split(&[0; 2], 40).is_none());
        assert!(split(&[0; 2 + 48], 40).is_none());
        assert!(split(&[&[0, 2][..], &[0; 32]].concat(), 40).is_none());
    }
}
