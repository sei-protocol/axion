//! Comparative benchmark: Naive replication vs Sedna MDS vs Sedna Rateless.
//!
//! Run with:
//! `cargo test --release -p axion-sedna --test bench_compare -- --ignored --nocapture`

use std::time::Instant;

use axion_sedna::bundle::{build_bundles, SendParams};
use axion_sedna::planner::{plan_mds, plan_naive, plan_rateless};
use axion_sedna::{Accumulator, LaneKey, Variant};
use ed25519_dalek::SigningKey;

const TX_COUNT: usize = 250;
const SYMBOL_LENS: &[usize] = &[64, 128, 256, 512, 1024, 2048];

fn lane_keys(count: usize) -> Vec<LaneKey> {
    (0..count)
        .map(|i| {
            SigningKey::from_bytes(&[i as u8; 32])
                .verifying_key()
                .to_bytes()
        })
        .collect()
}

#[test]
#[ignore = "comparative benchmark; run with --release -- --ignored --nocapture"]
fn compare_naive_mds_rateless() {
    let sk = SigningKey::from_bytes(&[7u8; 32]);
    let scenarios = [(40usize, 13usize, 1e-6f64), (100usize, 33usize, 1e-6f64)];
    let payload_sizes = [256usize, 1024, 4096, 16384];

    println!(
        "{:<10} {:>6} {:<9} {:>4} {:>3} {:>4} {:>5} {:>10} {:>7} {:>10} {:>10} {:>10}",
        "committee",
        "size",
        "mode",
        "m",
        "s",
        "K",
        "l_sym",
        "bytes/tx",
        "ovh",
        "P_early",
        "enc tx/s",
        "dec tx/s"
    );
    println!("{}", "-".repeat(104));

    for &(n, c_e, delta) in &scenarios {
        for &payload_len in &payload_sizes {
            let payload: Vec<u8> = (0..payload_len).map(|i| (i * 31 + 7) as u8).collect();
            let committee = format!("n={n},c={c_e}");

            // 1. Naive replication baseline
            if let Some(naive) = plan_naive(n, c_e, delta, payload_len) {
                let ovh = naive.total_bytes as f64 / payload_len as f64;
                println!(
                    "{:<10} {:>6} {:<9} {:>4} {:>3} {:>4} {:>5} {:>10} {:>6.2}x {:>10.2e} {:>10} {:>10}",
                    committee,
                    payload_len,
                    "naive",
                    naive.lanes,
                    1,
                    1,
                    payload_len,
                    naive.total_bytes,
                    ovh,
                    naive.early_decode_prob,
                    "-",
                    "-"
                );
            }

            // 2. Sedna MDS baseline
            if let Some(mds) = plan_mds(n, c_e, delta, payload_len) {
                let lanes = lane_keys(mds.lanes);
                let t_enc = Instant::now();
                let mut all_bundles: Vec<(LaneKey, Vec<u8>)> =
                    Vec::with_capacity(TX_COUNT * mds.lanes);
                for nonce in 0..TX_COUNT as u64 {
                    let params = SendParams {
                        variant: Variant::Mds,
                        nonce,
                        expiry: 100 + nonce, // Keep the codec benchmark below each expiry quota.
                        fee_per_byte: 0,
                        gas_limit: 21_000,
                        bounty: 0,
                        symbol_len: mds.share_bytes as u16,
                        decode_threshold: mds.threshold as u16,
                        symbols_per_lane: 1,
                        lanes: &lanes,
                        sigma: [(nonce & 0xff) as u8; 32],
                    };
                    let (_, bundles) = build_bundles(&sk, &params, &payload).unwrap();
                    for b in bundles {
                        all_bundles.push((b.lane, b.encode()));
                    }
                }
                let enc_tps = TX_COUNT as f64 / t_enc.elapsed().as_secs_f64();

                let refs: Vec<(LaneKey, &[u8])> = all_bundles
                    .iter()
                    .map(|(l, r)| (*l, r.as_slice()))
                    .collect();
                // Measure the full batch independent of per-road scheduling.
                let mut acc = Accumulator::with_decode_budget(u64::MAX);
                let t_dec = Instant::now();
                let out = acc.ingest_road(1, &refs);
                let dec_tps = out.decoded.len() as f64 / t_dec.elapsed().as_secs_f64();
                assert_eq!(out.dropped_capacity, 0);
                assert_eq!(out.decoded.len(), TX_COUNT);

                let ovh = mds.total_bytes as f64 / payload_len as f64;
                println!(
                    "{:<10} {:>6} {:<9} {:>4} {:>3} {:>4} {:>5} {:>10} {:>6.2}x {:>10.2e} {:>10.0} {:>10.0}",
                    committee,
                    payload_len,
                    "sedna-mds",
                    mds.lanes,
                    1,
                    mds.threshold,
                    mds.share_bytes,
                    mds.total_bytes,
                    ovh,
                    mds.early_decode_prob,
                    enc_tps,
                    dec_tps
                );
            }

            // 3. Rateless first round (the certified Vandermonde prefix).
            if let Some(rtl) = plan_rateless(n, c_e, delta, 1e-7, 0.05, payload_len, SYMBOL_LENS) {
                let lanes = lane_keys(rtl.lanes);
                let t_enc = Instant::now();
                let mut all_bundles: Vec<(LaneKey, Vec<u8>)> =
                    Vec::with_capacity(TX_COUNT * rtl.lanes);
                for nonce in 0..TX_COUNT as u64 {
                    let params = SendParams {
                        variant: Variant::Rateless,
                        nonce,
                        expiry: 100 + nonce, // Keep the codec benchmark below each expiry quota.
                        fee_per_byte: 0,
                        gas_limit: 21_000,
                        bounty: 0,
                        symbol_len: rtl.symbol_len as u16,
                        decode_threshold: rtl.decode_threshold as u16,
                        symbols_per_lane: rtl.symbols_per_lane,
                        lanes: &lanes,
                        sigma: [(nonce & 0xff) as u8; 32],
                    };
                    let (_, bundles) = build_bundles(&sk, &params, &payload).unwrap();
                    for b in bundles {
                        all_bundles.push((b.lane, b.encode()));
                    }
                }
                let enc_tps = TX_COUNT as f64 / t_enc.elapsed().as_secs_f64();

                let refs: Vec<(LaneKey, &[u8])> = all_bundles
                    .iter()
                    .map(|(l, r)| (*l, r.as_slice()))
                    .collect();
                // Measure the full batch independent of per-road scheduling.
                let mut acc = Accumulator::with_decode_budget(u64::MAX);
                let t_dec = Instant::now();
                let out = acc.ingest_road(1, &refs);
                let dec_tps = out.decoded.len() as f64 / t_dec.elapsed().as_secs_f64();
                assert_eq!(out.dropped_capacity, 0);
                assert_eq!(out.decoded.len(), TX_COUNT);

                let ovh = rtl.total_bytes as f64 / payload_len as f64;
                println!(
                    "{:<10} {:>6} {:<9} {:>4} {:>3} {:>4} {:>5} {:>10} {:>6.2}x {:>10.2e} {:>10.0} {:>10.0}",
                    committee,
                    payload_len,
                    "sedna-rtl",
                    rtl.lanes,
                    rtl.symbols_per_lane,
                    rtl.decode_threshold,
                    rtl.symbol_len,
                    rtl.total_bytes,
                    ovh,
                    rtl.early_decode_prob,
                    enc_tps,
                    dec_tps
                );
            }
        }
    }
}

#[test]
#[ignore = "measures PoA-layer stateless bundle verification cost"]
fn bench_poa_verify_cost() {
    use axion_sedna::Bundle;
    use rayon::prelude::*;

    let sk = SigningKey::from_bytes(&[7u8; 32]);
    let payload = vec![0xabu8; 1024];
    let lanes = lane_keys(20);
    let params = SendParams {
        variant: Variant::Rateless,
        nonce: 1,
        expiry: 100,
        fee_per_byte: 0,
        gas_limit: 21_000,
        bounty: 0,
        symbol_len: 128,
        decode_threshold: 10,
        symbols_per_lane: 2,
        lanes: &lanes,
        sigma: [1u8; 32],
    };
    let (_, bundles) = build_bundles(&sk, &params, &payload).unwrap();
    let sample = bundles[0].encode();
    let n_bundles = 10_000usize;
    let raw_batch: Vec<Vec<u8>> = vec![sample; n_bundles];

    let t1 = Instant::now();
    for raw in &raw_batch {
        let b = Bundle::decode(raw).unwrap();
        b.verify_crypto().unwrap();
    }
    let dt1 = t1.elapsed();

    let t_par = Instant::now();
    raw_batch.par_iter().for_each(|raw| {
        let b = Bundle::decode(raw).unwrap();
        b.verify_crypto().unwrap();
    });
    let dt_par = t_par.elapsed();

    println!(
        "1-thread: {n_bundles} bundles in {:.2} ms ({:.1} us/bundle, {:.0} bundles/s)",
        dt1.as_secs_f64() * 1e3,
        dt1.as_secs_f64() * 1e6 / n_bundles as f64,
        n_bundles as f64 / dt1.as_secs_f64(),
    );
    println!(
        "8-thread: {n_bundles} bundles in {:.2} ms ({:.1} us/bundle, {:.0} bundles/s)",
        dt_par.as_secs_f64() * 1e3,
        dt_par.as_secs_f64() * 1e6 / n_bundles as f64,
        n_bundles as f64 / dt_par.as_secs_f64(),
    );
}

/// Isolate accumulator work on one road. The payloads have the sizes of
/// unbatched PQ transfers. No RPC or EVM execution.
#[test]
#[ignore = "five-lane rateless A/B; run in release mode"]
fn compare_five_lane_plans() {
    use axion_sedna::{plan_rateless_compact, plan_rateless_with_gas, SenderRatchet};

    const COUNT: usize = 300;
    let sk = SigningKey::from_bytes(&[7; 32]);
    let committee: Vec<LaneKey> = (0..5).map(|i| [i; 32]).collect();
    // Representative 44/65 sizes with empty calldata, then with the
    // loader's default 1024 bytes. RLP length also depends on fees and nonce.
    for (len, gas) in [
        (2493, 200_000),
        (3382, 250_000),
        (3519, 200_000),
        (4408, 250_000),
    ] {
        let payload: Vec<_> = (0..len).map(|i| (i * 31 + 7) as u8).collect();
        let grid = &[64, 128, 256, 512, 1024];
        let old = plan_rateless_with_gas(5, 1, 1e-4, 0.0, 0.05, len, gas, grid).unwrap();
        let compact = plan_rateless_compact(5, 1, 1e-4, 0.0, 0.05, len, gas, grid).unwrap();
        for (name, plan) in [("grid", old), ("compact", compact)] {
            // Distinct expiries isolate CPU work. A shared expiry exercises the
            // actual accumulator quota with all lane blocks in the same road.
            for shared in [false, true] {
                let mut sender = SenderRatchet::new(&committee, [1; 32]);
                let mut wire = Vec::with_capacity(COUNT * plan.lanes);
                for nonce in 0..COUNT as u64 {
                    let lanes = sender.sample_lanes(plan.lanes);
                    let params = SendParams {
                        variant: Variant::Rateless,
                        nonce,
                        expiry: if shared { 100 } else { 100 + nonce },
                        fee_per_byte: 0,
                        gas_limit: gas,
                        bounty: 0,
                        symbol_len: plan.symbol_len as u16,
                        decode_threshold: plan.decode_threshold as u16,
                        symbols_per_lane: plan.symbols_per_lane,
                        lanes: &lanes,
                        sigma: [(nonce & 255) as u8; 32],
                    };
                    let (_, bundles) = build_bundles(&sk, &params, &payload).unwrap();
                    wire.extend(bundles.into_iter().map(|b| (b.lane, b.encode())));
                }
                wire.sort_by_key(|(lane, _)| *lane);
                let refs: Vec<_> = wire
                    .iter()
                    .map(|(lane, raw)| (*lane, raw.as_slice()))
                    .collect();
                let mut samples = Vec::new();
                let mut counts = None;
                for _ in 0..7 {
                    let mut acc = Accumulator::default();
                    let start = Instant::now();
                    let mut out = acc.ingest_road(1, &refs);
                    // The largest grid plan can exhaust the per-road work
                    // budget even without capacity drops. Time the deferred
                    // solves too, and report how many finished on road one.
                    let first = out.decoded.len();
                    if acc.has_deferred() {
                        out.decoded.extend(acc.ingest_road(2, &[]).decoded);
                    }
                    samples.push(start.elapsed());
                    assert!(!acc.has_deferred());
                    assert_eq!(out.verified_bundles, refs.len());
                    assert!(out.decoded.iter().all(|tx| tx.payload == payload));
                    let observed = (first, out.decoded.len(), out.dropped_capacity);
                    assert_eq!(*counts.get_or_insert(observed), observed);
                    if plan == compact {
                        assert_eq!(observed, (COUNT, COUNT, 0));
                    } else if !shared {
                        assert_eq!(observed, (first, COUNT, 0));
                    }
                }
                samples.sort_unstable();
                let (first, decoded, drops) = counts.unwrap();
                println!(
                    "{len}B {name} shared_expiry={shared} bytes={} first_road={first} decoded={decoded}/{COUNT} capacity_drops={drops} median={:?}",
                    plan.total_bytes, samples[samples.len()/2]
                );
            }
        }
    }
}

/// Isolate parsing and Merkle hashing from signature verification and solving.
/// Use the same RAYON_NUM_THREADS on both revisions. The payload has the size
/// of one ML-DSA-65 transfer. Only the Sedna round signatures are exercised.
#[test]
#[ignore = "round proof preparation benchmark, run in release mode"]
fn prepare_round_proofs() {
    use axion_sedna::{build_round_bundles_from, PreparedRoad, SenderRatchet};

    let key = SigningKey::from_bytes(&[7; 32]);
    let payload = vec![3; 3383];
    for (n, fanout, count, sampled) in [
        (40, 21, 4512, false),
        (40, 21, 4512, true),
        (128, 83, 1200, true),
    ] {
        let mut lanes = lane_keys(n);
        let mut sender = SenderRatchet::new(&lanes, [1; 32]);
        let mut wires = Vec::with_capacity(count * fanout);
        for nonce in 0..count as u64 {
            let selected = if sampled {
                sender.sample_lanes(fanout)
            } else {
                lanes.rotate_left(1);
                lanes[..fanout].to_vec()
            };
            let params = SendParams {
                variant: Variant::Rateless,
                nonce,
                expiry: 33 + nonce % 32,
                fee_per_byte: 0,
                gas_limit: 160_000,
                bounty: 0,
                symbol_len: 380,
                decode_threshold: 9,
                symbols_per_lane: 1,
                lanes: &selected,
                sigma: [71; 32],
            };
            let (_, bundles) = build_round_bundles_from(&key, &params, &payload, 1).unwrap();
            wires.extend(bundles.into_iter().map(|b| (b.lane, b.encode())));
        }
        wires.sort_by_key(|(lane, _)| *lane);
        let refs: Vec<_> = wires
            .iter()
            .map(|(lane, w)| (*lane, w.as_slice()))
            .collect();
        let mut samples = Vec::new();
        for _ in 0..9 {
            let start = Instant::now();
            let road = PreparedRoad::new(1, &refs);
            samples.push(start.elapsed());
            let out = Accumulator::new().ingest_prepared_road(road, u64::MAX);
            assert_eq!(out.verified_bundles, refs.len());
            assert_eq!(out.decoded.len(), count);
            assert!(out.decoded.iter().all(|tx| tx.payload == payload));
        }
        samples.sort_unstable();
        println!(
            "lanes={n} fanout={fanout} sampled={sampled} wires={} median_prepare={:?}",
            refs.len(),
            samples[samples.len() / 2]
        );
    }
}
