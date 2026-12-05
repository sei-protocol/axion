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

/// Whether a member signs what it emits in a tick with one signature, over
/// the Merkle root of those messages: `SETH_VOTE_BATCH=tick`, under a
/// post-quantum committee.
fn batching() -> bool {
    static TICK: std::sync::LazyLock<bool> =
        std::sync::LazyLock::new(|| std::env::var("SETH_VOTE_BATCH").is_ok_and(|v| v == "tick"));
    *TICK && hot::scheme().is_some()
}

/// The signatures of the validator with `seed` over each of `hashes`,
/// messages of `epoch`, made with one signature.
fn signatures_at(seed: &[u8; 32], epoch: u64, hashes: &[Hash]) -> Vec<Option<Signature>> {
    let msgs: Vec<&[u8]> = hashes.iter().map(|h| &h[..]).collect();
    let sigs = hot::sign_batch_at(epoch, seed, &msgs);
    sigs.into_iter().map(|sig| signed(seed, sig)).collect()
}

fn signed(seed: &[u8; 32], sig: Vec<u8>) -> Option<Signature> {
    Some(Signature {
        key: Some(PublicKey {
            ed25519: Some(ed25519::public(seed).to_vec()),
        }),
        sig: Some(sig),
    })
}
