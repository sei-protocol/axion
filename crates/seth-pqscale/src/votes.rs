//! One signature over the Merkle root of a tick's votes against one
//! signature a vote, in each committee scheme.

use std::time::Instant;

use serde_json::{json, Value};
use seth_p2p::hot;
use seth_pq::hot::{Key, Public, Scheme};

fn ms(started: Instant) -> f64 {
    (started.elapsed().as_secs_f64() * 1e5).round() / 100.0
}

pub fn rows() -> Vec<Value> {
    let seed = [7; 32];
    let validator = seth_p2p::ed25519::public(&seed);
    let schedule: Vec<(u64, Scheme)> = (0..).zip(Scheme::ALL).collect();
    let keys = Scheme::ALL.map(|scheme| {
        let key = Key::from_seed(scheme, &hot::hot_seed(&seed));
        let public = Public::new(scheme, &key.public()).expect("a public key");
        (validator, public)
    });
    hot::install_schedule(schedule.clone(), keys);
    let mut rows = Vec::new();
    for (epoch, scheme) in schedule {
        for count in [1usize, 2, 3, 4, 8, 16, 32, 64] {
            let msgs: Vec<[u8; 32]> = (0..count)
                .map(|i| {
                    [epoch as u8, count as u8, i as u8].repeat(11)[..32]
                        .try_into()
                        .unwrap()
                })
                .collect();
            let refs: Vec<&[u8]> = msgs.iter().map(|m| &m[..]).collect();
            let started = Instant::now();
            let each: Vec<Vec<u8>> = refs.iter().map(|m| hot::sign_at(epoch, &seed, m)).collect();
            let each_ms = ms(started);
            let started = Instant::now();
            let batch = hot::sign_batch_at(epoch, &seed, &refs);
            let batch_ms = ms(started);
            let verify = |sigs: &[Vec<u8>]| {
                let started = Instant::now();
                for (msg, sig) in refs.iter().zip(sigs) {
                    assert!(hot::verify_at(epoch, &validator, msg, sig));
                }
                ms(started)
            };
            let (each_verify_ms, batch_verify_ms) = (verify(&each), verify(&batch));
            // A vote with a path names its own message and no other.
            assert!(!hot::verify_at(epoch, &validator, &[9; 32], &batch[0]));
            if count > 1 {
                assert!(!hot::verify_at(epoch, &validator, refs[0], &batch[1]));
            }
            rows.push(json!({
                "scheme": scheme.name(),
                "votes": count,
                "per_vote": {
                    "sign_ms": each_ms,
                    "verify_ms": each_verify_ms,
                    "signature_bytes_per_vote": each[0].len(),
                },
                "batched": {
                    "sign_ms": batch_ms,
                    "verify_ms": batch_verify_ms,
                    "signature_bytes_per_vote": batch.iter().map(Vec::len).max(),
                    "path_bytes_per_vote": batch.iter().map(Vec::len).max().map(|l| l - each[0].len()),
                    "bytes_if_root_signature_is_sent_once":
                        each[0].len() + batch.iter().map(|b| b.len() - each[0].len()).sum::<usize>(),
                },
            }));
        }
    }
    rows
}
