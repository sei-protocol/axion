//! Isolated process for the global hot-key schedule. See docs/reward-validation.md.
use std::time::{Duration, Instant};

use axion_p2p::autobahn::{
    hash, msg_hash, AppProposal, CommitVote, Hash, LaneId, LaneRange, MsgKind, Payload, PublicKey,
    RoadBlockHeader, Signature, SignedAppVote, SignedCommitVote, Timestamp,
};
use axion_p2p::rewards::{valid_frame, Evidence, Verified};
use axion_p2p::verify::{Committee, Epoch, Member};
use axion_p2p::{ed25519, hot};
use prost::Message;

const DOMAIN: Hash = [42; 32];
const FIRST: u64 = 10_000;

fn seed(i: usize) -> Hash {
    [u8::try_from(i).unwrap(); 32]
}

fn public(key: Hash) -> Option<PublicKey> {
    Some(PublicKey {
        ed25519: Some(key.to_vec()),
    })
}

#[test]
#[ignore = "measure signed reward evidence size and cost in release mode"]
fn reward_cost() {
    for n in [4, axion_types::MAX_VALIDATORS] {
        measure("Ed25519", 0, n, 128);
    }
    #[cfg(feature = "pq")]
    {
        use axion_pq::hot::{Public, Scheme};
        let schemes = [
            Scheme::MlDsa65,
            Scheme::MlDsa44,
            Scheme::MlDsa87,
            Scheme::Shake192f,
        ];
        let schedule = hot::Schedule::new(vec![
            (0, schemes[0]),
            (1, schemes[1]),
            (2, schemes[2]),
            (3, schemes[3]),
        ])
        .unwrap();
        let keys = (0..axion_types::MAX_VALIDATORS).flat_map(|i| {
            schemes.map(|scheme| {
                let key = hot::hot_key(scheme, &seed(i));
                (
                    ed25519::public(&seed(i)),
                    Public::new(scheme, &key.public()).unwrap(),
                )
            })
        });
        hot::install(1, schedule, keys).unwrap();
        for n in [4, axion_types::MAX_VALIDATORS] {
            measure("ML-DSA-65", 0, n, 128);
            measure("ML-DSA-44", 1, n, 128);
            measure("ML-DSA-87", 2, n, 128);
            measure("SLH-DSA-SHAKE-192f", 3, n, 16);
        }
    }
}

fn measure(scheme: &str, index: u64, validators: usize, samples: u64) {
    let members = (0..validators)
        .map(|i| Member {
            key: ed25519::public(&seed(i)),
            joined: 0,
            weight: 1,
        })
        .collect();
    let epoch = Epoch {
        index,
        first_road: FIRST,
        next_road: FIRST + samples + 1,
        committee: Committee::new(713715, members).unwrap(),
    };
    let lanes: Vec<_> = epoch
        .committee
        .members()
        .iter()
        .map(|m| LaneRange {
            first: Some(1000),
            next: Some(1001),
            last_hash: Some(vec![7; 32]),
            lane_id: Some(LaneId {
                validator: public(m.key),
                joined: Some(m.joined),
            }),
        })
        .collect();

    let key = ed25519::public(&seed(0));
    let signature = |digest: Hash| {
        Some(Signature {
            key: public(key),
            sig: Some(hot::sign(index, &seed(0), &digest)),
        })
    };
    let mut binding = Duration::ZERO;
    let mut verify = Duration::ZERO;
    let mut payload_bytes = 0;
    let mut sizes = [0; 2];
    // Distinct votes keep the PQ signature cache cold, including across
    // committee sizes. Discard the first measurement to warm up the signer.
    for road in epoch.first_road..epoch.next_road {
        let header = RoadBlockHeader {
            chain_id: Some(713715),
            timestamp: Some(Timestamp {
                seconds: Some(1_800_000_000),
                nanos: Some(100_000_000),
            }),
            lane_ranges: lanes.clone(),
            index: Some(road),
            epoch_index: Some(index),
            parent_hash: Some(vec![8; 32]),
        };
        let commitment = hash(&header);
        let msg = CommitVote {
            header: Some(header),
            view_number: Some(1),
        };
        let commit = SignedCommitVote {
            sig: signature(msg_hash(MsgKind::CommitVote, &msg)),
            msg: Some(msg),
        };
        let app_hash = [validators as u8; 32];
        let msg = AppProposal {
            chain_id: Some(713715),
            epoch_index: Some(index),
            road_index: Some(road),
            app_hash: Some(app_hash.to_vec()),
        };
        let app = SignedAppVote {
            sig: signature(msg_hash(MsgKind::AppVote, &msg)),
            msg: Some(msg),
        };

        let start = Instant::now();
        let records = vec![
            Evidence::commit(DOMAIN, &seed(0), commit).to_bytes(),
            Evidence::app(DOMAIN, &seed(0), app).to_bytes(),
        ];
        let encode_time = start.elapsed();
        assert!(valid_frame(&records));
        let start = Instant::now();
        let check = |bytes: &[u8]| {
            Evidence::from_bytes(bytes)
                .unwrap()
                .verify(DOMAIN, &epoch)
                .unwrap()
        };
        let votes = [check(&records[0]), check(&records[1])];
        let verify_time = start.elapsed();
        let expected = Verified {
            key,
            road,
            epoch: index,
            view: Some(1),
            commitment,
        };
        assert_eq!(
            votes,
            [
                expected,
                Verified {
                    view: None,
                    commitment: app_hash,
                    ..expected
                }
            ]
        );

        let lengths = [records[0].len(), records[1].len()];
        let bytes = Payload {
            reward_evidence: records,
            ..Payload::default()
        }
        .encoded_len();
        if road == FIRST {
            payload_bytes = bytes;
            sizes = lengths;
        } else {
            assert_eq!((bytes, lengths), (payload_bytes, sizes));
            binding += encode_time;
            verify += verify_time;
        }
    }
    let mean_us = |elapsed: Duration| elapsed.as_secs_f64() * 1e6 / samples as f64;
    println!(
        "{scheme} validators={validators} samples={samples} commit_bytes={} app_bytes={} \
         lane_payload_bytes={payload_bytes} committee_payload_bytes={} \
         bind_encode_pair_us={:.2} decode_verify_pair_us={:.2}",
        sizes[0],
        sizes[1],
        payload_bytes * validators,
        mean_us(binding),
        mean_us(verify)
    );
}
