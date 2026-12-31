//! Exercise the wire, admission cache and accumulator together.
use std::collections::BTreeMap;
use std::sync::Arc;

use axion_sedna::{
    build_bundles_from, build_round_bundles_from, Accumulator, Bundle, IngressCache, LaneKey,
    PreparedRoad, RoadOutcome, SendParams, Variant, BUNDLE_HEADER_OVERHEAD, SIGMA_LEN,
};
use ed25519_dalek::SigningKey;

fn params(lanes: &[LaneKey], threshold: u16) -> SendParams<'_> {
    SendParams {
        variant: Variant::Rateless,
        nonce: 0,
        expiry: 32,
        fee_per_byte: 0,
        gas_limit: 21_000,
        bounty: 0,
        symbol_len: 64,
        decode_threshold: threshold,
        symbols_per_lane: 1,
        lanes,
        sigma: [7; SIGMA_LEN],
    }
}

fn wire(bundle: &Bundle) -> (LaneKey, Vec<u8>) {
    (bundle.lane, bundle.encode())
}

// A validator saw exactly one local shard before consensus. Replay from the
// same inputs without that receipt must produce identical checkpoint writes.
fn replay(seed: &Bundle, mut road: Vec<(LaneKey, Vec<u8>)>, hits: usize) -> RoadOutcome {
    let cache = Arc::new(IngressCache::default());
    cache.remember(seed.verify_for_admission().unwrap());
    let mut warm = Accumulator::new().with_ingress_cache(cache.clone());
    let mut cold = Accumulator::new();
    road.sort_by_key(|(lane, _)| *lane);
    let refs: Vec<_> = road.iter().map(|(lane, b)| (*lane, b.as_slice())).collect();
    let mut out = warm.ingest_road(1, &refs);
    let mut prepared = PreparedRoad::new(1, &refs);
    prepared.authenticate(&cache);
    // A prepared road keeps its own checks across the parent wait. A
    // replacement cache cannot change which admission receipts it reused.
    prepared.authenticate(&IngressCache::default());
    let mut early = Accumulator::new();
    assert_eq!(out, early.ingest_prepared_road(prepared, u64::MAX));
    assert_eq!(out.reused_checks, hits);
    out.reused_checks = 0;
    assert_eq!(out, cold.ingest_road(1, &refs));
    let expected = cold.take_changes();
    assert_eq!(warm.take_changes(), expected);
    assert_eq!(early.take_changes(), expected);
    out
}

#[test]
fn repeated_variants_on_one_lane_keep_distinct_rows_and_finalized_positions() {
    let lanes = [[1; 32], [2; 32], [3; 32]];
    let payload = vec![19; 3 * 64 - SIGMA_LEN];
    let key = SigningKey::from_bytes(&[8; 32]);
    let params = params(&lanes, 3);
    let (_, first) = build_round_bundles_from(&key, &params, &payload, 1).unwrap();
    let (_, second) = build_round_bundles_from(&key, &params, &payload, 4).unwrap();
    let (_, third) = build_bundles_from(&key, &params, &payload, 7).unwrap();
    let mut broken = second[0].clone();
    broken.symbols[0].1[0] ^= 1;
    let mut road = vec![(lanes[0], vec![]), (lanes[0], vec![0x7e])];
    for b in [
        &first[0], &broken, &second[0], &first[0], &second[0], &third[0], &broken,
    ] {
        road.push(wire(b));
    }
    let out = replay(&first[0], road, 1);
    assert_eq!(out.dropped_invalid, 4);
    assert_eq!(out.verified_bundles, 5);
    assert_eq!(out.decoded.len(), 1);
    assert_eq!(out.decoded[0].payload, payload);
    assert_eq!(out.decoded[0].pivotal_shares, [(lanes[0], 3)]);
}

#[test]
fn nineteen_of_thirty_two_reconstruct_without_the_cached_lane() {
    let lanes: Vec<_> = (0..32).map(|i| [i; 32]).collect();
    let payload = vec![42; 19 * 64 - SIGMA_LEN];
    let key = SigningKey::from_bytes(&[8; 32]);
    let (id, bundles) = build_round_bundles_from(&key, &params(&lanes, 19), &payload, 1).unwrap();
    // Withhold thirteen scattered leaves, including the cached one.
    let road = bundles
        .iter()
        .skip(1)
        .step_by(2)
        .chain([&bundles[4], &bundles[12], &bundles[24]])
        .map(wire)
        .collect();
    let out = replay(&bundles[0], road, 19);
    assert_eq!(out.verified_bundles, 19);
    assert_eq!(out.dropped_invalid, 0);
    assert_eq!(out.decoded.len(), 1);
    assert_eq!(out.decoded[0].tx_id, id);
    assert_eq!(out.decoded[0].payload, payload);
    assert_eq!(out.decoded[0].pivotal_shares.len(), 19);
}

#[test]
fn changed_inputs_cannot_borrow_a_cached_round_signature() {
    let lanes = [[1; 32], [2; 32], [3; 32], [4; 32], [5; 32]];
    let payload = vec![51; 3 * 64 - SIGMA_LEN];
    let key = SigningKey::from_bytes(&[8; 32]);
    let (_, b) = build_round_bundles_from(&key, &params(&lanes, 3), &payload, 1).unwrap();
    let mut bad = vec![b[0].clone(); 6];
    bad[0].lane = lanes[1];
    bad[1].symbols[0].1[0] ^= 1;
    bad[2].symbols[0].0 += 1;
    bad[3].header.pre.expiry += 1;
    bad[4].header.header_sig[0] ^= 1;
    bad[5].auth = b[1].auth.clone();
    for changed in &bad {
        assert!(changed.verify_for_admission().is_err());
    }
    let mut road: Vec<_> = bad.iter().map(wire).collect();
    // A cut-off path and a byte-exact receipt presented on the wrong lane.
    let mut short = b[0].encode();
    short.truncate(BUNDLE_HEADER_OVERHEAD);
    assert!(Bundle::decode(&short).is_err());
    road.push((lanes[0], short));
    road.push((lanes[1], b[0].encode()));
    let rejected = road.len();
    // The bad entries precede the honest copies. None may occupy their rows.
    road.extend(b[..3].iter().map(wire));
    let out = replay(&b[0], road, 3);
    assert_eq!(out.dropped_invalid, rejected);
    assert_eq!(out.verified_bundles, 3);
    assert_eq!(out.decoded.len(), 1);
    assert_eq!(out.decoded[0].payload, payload);
}

#[test]
fn fresh_proofs_and_direct_signatures_repair_the_same_id_after_restart() {
    let lanes = [[1; 32], [2; 32], [3; 32], [4; 32], [5; 32]];
    let payload = vec![13; 3 * 64 - SIGMA_LEN];
    let key = SigningKey::from_bytes(&[8; 32]);
    for (first_round, repair_round) in [(true, false), (false, true), (true, true)] {
        let first = if first_round {
            build_round_bundles_from
        } else {
            build_bundles_from
        };
        let repair = if repair_round {
            build_round_bundles_from
        } else {
            build_bundles_from
        };
        let (id, initial) = first(&key, &params(&lanes, 3), &payload, 1).unwrap();
        let (repair_id, next) = repair(&key, &params(&lanes[2..], 3), &payload, 6).unwrap();
        assert_eq!(id, repair_id);
        let mut acc = Accumulator::new();
        let wires = [initial[0].encode(), initial[1].encode()];
        let first = acc.ingest_road(1, &[(lanes[0], &wires[0]), (lanes[1], &wires[1])]);
        assert_eq!(first.incomplete_first_road, 1);
        assert!(first.decoded.is_empty());
        let checkpoint: BTreeMap<_, _> = acc
            .take_changes()
            .into_iter()
            .map(|change| (change.key, change.value.unwrap()))
            .collect();
        let mut restarted = Accumulator::restore(2, |k| Ok(checkpoint.get(k).cloned())).unwrap();
        let cache = Arc::new(IngressCache::default());
        cache.remember(initial[0].verify_for_admission().unwrap());
        acc = acc.with_ingress_cache(cache);
        let row = next[2].encode();
        let road = [(next[2].lane, row.as_slice())];
        let out = acc.ingest_road(2, &road);
        assert_eq!(out.reused_checks, 0);
        assert_eq!(out, restarted.ingest_road(2, &road));
        assert_eq!(acc.take_changes(), restarted.take_changes());
        assert_eq!(out.new_payloads, 0);
        assert_eq!(out.decoded.len(), 1);
        assert_eq!(out.decoded[0].tx_id, id);
        assert_eq!(out.decoded[0].payload, payload);
        assert_eq!(acc.pending_count(), 0);
        assert!(acc.ingest_road(3, &road).decoded.is_empty());
    }
}

#[test]
fn cache_hits_follow_a_signed_round_or_one_direct_lane() {
    let lanes = [[1; 32], [2; 32], [3; 32], [4; 32]];
    let key = SigningKey::from_bytes(&[8; 32]);
    let params = params(&lanes, 3);
    let payload = vec![19; 3 * 64 - SIGMA_LEN];
    let (_, first) = build_round_bundles_from(&key, &params, &payload, 1).unwrap();
    let (_, repair) = build_round_bundles_from(&key, &params, &payload, 5).unwrap();
    let (_, direct) = build_bundles_from(&key, &params, &payload, 9).unwrap();
    // Interleave distinct rounds and direct signatures for the same payload ID.
    let road: Vec<_> = (0..lanes.len())
        .flat_map(|i| [wire(&first[i]), wire(&repair[i]), wire(&direct[i])])
        .collect();
    // Cross the parallel indexing threshold with the same distinct inputs.
    for copies in [1, 100] {
        for (seed, hits) in [(&first[2], 4), (&repair[1], 4), (&direct[3], 1)] {
            let repeated = road
                .iter()
                .cycle()
                .take(road.len() * copies)
                .cloned()
                .collect();
            let out = replay(seed, repeated, hits);
            assert_eq!(out.verified_bundles, road.len() * copies);
            assert_eq!(out.decoded.len(), 1);
            assert_eq!(out.decoded[0].payload, payload);
        }
    }
}

#[test]
fn the_same_row_in_both_formats_counts_once_toward_threshold() {
    let lanes = [[1; 32], [2; 32], [3; 32]];
    let payload = vec![63; 3 * 64 - SIGMA_LEN];
    let key = SigningKey::from_bytes(&[8; 32]);
    let params = params(&lanes, 3);
    let (_, round) = build_round_bundles_from(&key, &params, &payload, 1).unwrap();
    let (_, direct) = build_bundles_from(&key, &params, &payload, 1).unwrap();
    let duplicate = [wire(&direct[0]), wire(&round[0]), wire(&round[1])];
    let out = replay(&round[0], duplicate.into(), 2);
    assert_eq!(out.verified_bundles, 3);
    assert_eq!(out.new_payloads, 1);
    assert_eq!(out.incomplete_first_road, 1);
    assert!(out.decoded.is_empty());
    assert_eq!(out.remaining_gas, Some(u64::MAX));
}

#[test]
fn parallel_header_index_preserves_mixed_repairs_and_conflicting_variants() {
    let lanes = [[1; 32], [2; 32], [3; 32], [4; 32]];
    let key = SigningKey::from_bytes(&[21; 32]);
    let payload = vec![19; 3 * 64 - SIGMA_LEN];
    let mut road = Vec::new();
    let mut seeds = Vec::new();
    // Enough distinct inputs to spread the headers over multiple locks.
    for nonce in 0..48 {
        let p = SendParams {
            nonce,
            ..params(&lanes, 3)
        };
        let (_, first) = build_round_bundles_from(&key, &p, &payload, 1).unwrap();
        let (_, repair) = build_round_bundles_from(&key, &p, &payload, 5).unwrap();
        let (_, direct) = build_bundles_from(&key, &p, &payload, 9).unwrap();
        let mut bad = first[0].clone();
        bad.header.header_sig[0] ^= 1;
        let mut wrong_id = first[0].clone();
        wrong_id.header.pre.nonce += 1;
        road.extend([
            wire(&bad),
            wire(&wrong_id),
            wire(&first[0]),
            wire(&first[0]),
            wire(&first[1]),
            wire(&repair[2]),
            wire(&direct[3]),
        ]);
        if nonce == 0 {
            seeds.extend([first[1].clone(), direct[3].clone()]);
        }
    }
    for (seed, hits) in seeds.iter().zip([2, 1]) {
        let out = replay(seed, road.clone(), hits);
        assert_eq!(out.dropped_invalid, 48 * 2);
        assert_eq!(out.verified_bundles, 48 * 5);
        assert_eq!(out.decoded.len(), 48);
        for dec in out.decoded {
            assert_eq!(dec.payload, payload);
            assert_eq!(
                dec.pivotal_shares,
                [(lanes[0], 1), (lanes[1], 1), (lanes[2], 1)]
            );
        }
        road.reverse();
    }
}
