//! What a Seth node needs to sign as a Giga committee member: its validator
//! key and the consensus state it must not forget across a crash.

pub mod app;
pub mod blocks;
pub mod consensus;
pub mod key;
pub mod lanes;
pub mod mempool;
pub mod node;
pub mod persisted;
pub mod persister;
pub mod served;
pub mod stats;
pub mod tips;

use seth_p2p::autobahn::{Hash, PublicKey, Signature};
use seth_p2p::{ed25519, hot};

/// The signature of the validator with `seed` over a message hash, in the
/// scheme of the epoch the validator has entered.
fn signature(seed: &[u8; 32], hash: &Hash) -> Option<Signature> {
    signed(seed, hot::sign(seed, hash))
}

/// The signature of the validator with `seed` over the hash of a message
/// of `epoch`.
fn signature_at(seed: &[u8; 32], epoch: u64, hash: &Hash) -> Option<Signature> {
    signed(seed, hot::sign_at(epoch, seed, hash))
}

fn signed(seed: &[u8; 32], sig: Vec<u8>) -> Option<Signature> {
    Some(Signature {
        key: Some(PublicKey {
            ed25519: Some(ed25519::public(seed).to_vec()),
        }),
        sig: Some(sig),
    })
}
