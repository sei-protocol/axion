//! What an Axion node needs to sign as a Giga committee member: its validator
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

use axion_p2p::autobahn::{Hash, PublicKey, Signature};
use axion_p2p::{ed25519, hot};

/// The signature of the validator with `seed` over a message hash.
fn signature(epoch: u64, seed: &[u8; 32], hash: &Hash) -> Option<Signature> {
    Some(Signature {
        key: Some(PublicKey {
            ed25519: Some(ed25519::public(seed).to_vec()),
        }),
        sig: Some(hot::sign(epoch, seed, hash)),
    })
}
