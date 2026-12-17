#![cfg(feature = "pq")]

use std::sync::OnceLock;

use seth_p2p::autobahn::{BlockHeader, LaneId, Payload, PublicKey, Timestamp};
use seth_p2p::ed25519;
use seth_p2p::giga::LaneProposal;
use seth_p2p::hot;
use seth_p2p::verify::{block_header_hash, MAX_LANE_BATCH};
use seth_pq::hot::{Public, Scheme};
use seth_validator::blocks::Blocks;
use seth_validator::lanes::{header, Lanes, Pushed};

const SEEDS: [[u8; 32]; 4] = [[1; 32], [2; 32], [3; 32], [4; 32]];

fn install_hot_keys() {
    static INSTALLED: OnceLock<()> = OnceLock::new();
    INSTALLED.get_or_init(|| {
        let scheme = Scheme::MlDsa65;
        let schedule = hot::Schedule::new(vec![(0, scheme)]).unwrap();
        let required: Vec<_> = schedule.required().collect();
        let keys = SEEDS
            .into_iter()
            .flat_map(|seed| {
                required.iter().map(move |&scheme| {
                    let bytes = hot::hot_key(scheme, &seed).public();
                    (ed25519::public(&seed), Public::new(scheme, &bytes).unwrap())
                })
            })
            .collect::<Vec<_>>();
        hot::install(schedule, keys).unwrap();
    });
}

fn lane_id(seed: &[u8; 32]) -> LaneId {
    LaneId {
        validator: Some(PublicKey {
            ed25519: Some(ed25519::public(seed).to_vec()),
        }),
        joined: Some(0),
    }
}

fn lane_ids() -> Vec<(LaneId, u64)> {
    SEEDS.iter().map(|seed| (lane_id(seed), 0)).collect()
}

fn payload(n: u8) -> Payload {
    Payload {
        created_at: Some(Timestamp {
            seconds: Some(1),
            nanos: Some(0),
        }),
        txs: vec![vec![n]],
        total_gas_wanted: Some(21_000),
        total_gas_estimated: Some(21_000),
    }
}

fn produce_batch() -> Vec<LaneProposal> {
    install_hot_keys();
    let mut owner = Lanes::new(SEEDS[0], lane_ids()).unwrap();
    owner
        .produce(vec![payload(1), payload(2), payload(3)])
        .unwrap()
}

#[test]
fn three_lane_blocks_share_one_signature_and_peers_accept_them() {
    let proposals = produce_batch();
    assert_eq!(proposals.len(), 3);
    let signature = &proposals[0].lane_proposal.as_ref().unwrap().sig;
    assert!(proposals
        .iter()
        .all(|p| &p.lane_proposal.as_ref().unwrap().sig == signature));

    let mut peer = Lanes::new(SEEDS[1], lane_ids()).unwrap();
    for proposal in proposals {
        assert_eq!(peer.push(proposal).unwrap(), Pushed::Added);
    }
    assert_eq!(peer.next(&ed25519::public(&SEEDS[0])), Some(3));
}

#[test]
fn rejects_malformed_or_tampered_lane_batches() {
    let proposals = produce_batch();
    let original = &proposals[0];

    let mut wrong_parent = original.clone();
    wrong_parent.later[0].parent_hash = Some(Vec::new());

    let mut wrong_lane = original.clone();
    wrong_lane.later[0].lane_id = Some(lane_id(&SEEDS[2]));

    let mut skipped_number = original.clone();
    skipped_number.later[0].block_number = Some(skipped_number.later[0].block_number.unwrap() + 1);

    let mut too_many = original.clone();
    too_many.later = vec![BlockHeader::default(); MAX_LANE_BATCH];

    let mut tampered = original.clone();
    let last = tampered.later.last_mut().unwrap();
    last.payload_hash = Some(vec![0xff]);

    let cases = [
        ("wrong parent", wrong_parent, false),
        ("different lane", wrong_lane, false),
        ("skipped number", skipped_number, false),
        ("too many headers", too_many, false),
        ("tampered header", tampered, true),
    ];
    for (name, proposal, bad_signature) in cases {
        let error = Lanes::check(proposal).err().unwrap();
        assert_eq!(error.is_bad_signature(), bad_signature, "{name}: {error}");
    }
}

#[test]
fn partial_and_complete_batches_restore_with_their_later_headers() {
    let proposals = produce_batch();
    let key = ed25519::public(&SEEDS[0]);

    let partial_dir = tempfile::tempdir().unwrap();
    let (mut store, _) = Blocks::open(partial_dir.path(), &[(key, 0)]).unwrap();
    for (n, proposal) in proposals.iter().take(2).enumerate() {
        store.append(&key, n as u64, proposal).unwrap();
    }
    store.sync(&key).unwrap();
    drop(store);

    let (_, held) = Blocks::open(partial_dir.path(), &[(key, 0)]).unwrap();
    let stored: Vec<_> = held.into_iter().flat_map(|(_, lane)| lane.blocks).collect();
    assert_eq!(stored, proposals[..2]);

    let mut restored = Lanes::new(SEEDS[0], lane_ids()).unwrap();
    let mut peer = Lanes::new(SEEDS[1], lane_ids()).unwrap();
    for proposal in stored {
        assert_eq!(restored.push(proposal.clone()).unwrap(), Pushed::Added);
        assert_eq!(peer.push(proposal).unwrap(), Pushed::Added);
    }
    assert_eq!(restored.next(&key), Some(2));

    let next = restored.produce(vec![payload(4)]).unwrap().remove(0);
    let next_header = header(&next).unwrap();
    let second_header = header(&proposals[1]).unwrap();
    assert_eq!(
        next_header.parent_hash.as_deref(),
        Some(&block_header_hash(second_header).unwrap()[..])
    );
    assert_eq!(peer.push(next).unwrap(), Pushed::Added);

    let full_dir = tempfile::tempdir().unwrap();
    let (mut store, _) = Blocks::open(full_dir.path(), &[(key, 0)]).unwrap();
    for (n, proposal) in proposals.iter().enumerate() {
        store.append(&key, n as u64, proposal).unwrap();
    }
    store.sync(&key).unwrap();
    drop(store);

    let (_, held) = Blocks::open(full_dir.path(), &[(key, 0)]).unwrap();
    let stored: Vec<_> = held.into_iter().flat_map(|(_, lane)| lane.blocks).collect();
    assert_eq!(stored, proposals);
    let mut peer = Lanes::new(SEEDS[1], lane_ids()).unwrap();
    for proposal in stored {
        assert_eq!(peer.push(proposal).unwrap(), Pushed::Added);
    }
    assert_eq!(peer.next(&key), Some(3));
}

#[test]
fn produce_rejects_batches_larger_than_the_limit() {
    install_hot_keys();
    let mut owner = Lanes::new(SEEDS[0], lane_ids()).unwrap();
    let payloads = (0..=MAX_LANE_BATCH).map(|n| payload(n as u8)).collect();
    assert!(owner.produce(payloads).is_err());
}

#[test]
fn produce_rejects_batches_larger_than_lane_room_without_advancing() {
    install_hot_keys();
    let key = ed25519::public(&SEEDS[0]);
    let mut owner = Lanes::new(SEEDS[0], lane_ids()).unwrap();
    while owner.room() >= MAX_LANE_BATCH as u64 {
        let payloads = (0..MAX_LANE_BATCH).map(|n| payload(n as u8)).collect();
        owner.produce(payloads).unwrap();
    }

    let room = owner.room();
    let next = owner.next(&key);
    let payloads: Vec<_> = (0..=room).map(|n| payload(n as u8)).collect();
    assert!(payloads.len() <= MAX_LANE_BATCH);
    assert!(owner.produce(payloads).is_err());
    assert_eq!(owner.next(&key), next);
}
