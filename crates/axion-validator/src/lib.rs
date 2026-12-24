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

/// The validator's identity stays the same when the signing scheme changes.
struct Signer {
    seed: [u8; 32],
    key: [u8; 32],
}

impl Signer {
    fn new(seed: [u8; 32]) -> Self {
        Self {
            seed,
            key: ed25519::public(&seed),
        }
    }

    fn signature(&self, epoch: u64, hash: &Hash) -> Option<Signature> {
        Some(Signature {
            key: Some(PublicKey {
                ed25519: Some(self.key.to_vec()),
            }),
            sig: Some(hot::sign(epoch, &self.seed, hash)),
        })
    }
}

/// The signature of the validator with `seed` over a message hash.
fn signature(epoch: u64, seed: &[u8; 32], hash: &Hash) -> Option<Signature> {
    Signer::new(*seed).signature(epoch, hash)
}
