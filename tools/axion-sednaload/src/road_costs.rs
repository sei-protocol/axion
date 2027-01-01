//! CPU-only replay of consecutive 150 ms cuts. No RPC, disk, consensus or EVM.
//! RAYON_NUM_THREADS=8 SEDNA_GROUP=32 SEDNA_TXS=4512 SEDNA_CUTS=12 cargo test
//! --release -p axion-sednaload --bin axion-sednaload forty_lane_costs -- --ignored --nocapture
//! SEDNA_EXPIRIES=4 optionally spreads groups over four adjacent expiry heights.
use super::*;
use axion_pq_auth::tx::Tx;
use axion_sedna::{decode_microbatch, Accumulator, MAX_MICROBATCH};
use rayon::prelude::*;
use std::collections::{HashMap, HashSet};

const GAS: u64 = 160_000;
const AUTH: AuthChoice = AuthChoice::Mldsa65;

fn setting(name: &str, default: usize) -> usize {
    std::env::var(name).map_or(default, |s| s.parse().unwrap())
}

fn prepare(
    senders: &mut [Sender],
    client: &mut SednaClient,
    height: u64,
    width: usize,
    expiries: usize,
) -> Vec<(LaneKey, Vec<u8>)> {
    let txs: Vec<_> = senders
        .par_iter_mut()
        .map(|(account, _, nonce)| {
            *nonce = height - 1;
            account.sign(
                *nonce,
                2_000_000_000,
                GAS,
                Address::repeat_byte(0xab),
                0,
                Bytes::new(),
            )
        })
        .collect();
    let mut wire = Vec::new();
    let mut coding = Coding {
        gas_limit: GAS,
        byz: 13,
        expiry: height + 32,
        offsets: (0..expiries as u64).cycle(),
    };
    for (i, chunk) in txs.chunks_exact(width).enumerate() {
        let sources: Vec<_> = senders[i * width..][..width].iter().collect();
        let raws: Vec<_> = chunk.iter().map(Vec::as_slice).collect();
        let mut groups = coding.code(client, &sources, &raws, width, width).unwrap();
        assert_eq!(groups.len(), 1, "planner split the requested group");
        for bundle in groups.pop().unwrap().round.into_bundles() {
            wire.push((bundle.lane, bundle.encode()));
        }
    }
    wire.sort_by_key(|(lane, _)| *lane);
    wire
}

#[test]
#[ignore = "CPU benchmark, run in release mode"]
fn forty_lane_costs() {
    let width = setting("SEDNA_GROUP", 32);
    let count = setting("SEDNA_TXS", 4512);
    let cuts = setting("SEDNA_CUTS", 12);
    let expiries = setting("SEDNA_EXPIRIES", 1);
    assert!((1..=MAX_MICROBATCH).contains(&width));
    assert!(count > 0 && count.is_multiple_of(width) && cuts > 0);
    assert!((1..=MAX_EXPIRY_WINDOW as usize - 31).contains(&expiries));
    let lanes = (0..40)
        .map(|i| LaneEndpoint {
            lane: [i; 32],
            rpc_url: "http://127.0.0.1:9000".to_string(),
        })
        .collect();
    let round_proofs = setting("SEDNA_ROUND_PROOFS", 1) != 0;
    let config = SednaPlanConfig {
        round_proofs,
        extra_wire_percent: setting(
            "SEDNA_EXTRA_WIRE_PERCENT",
            axion_sedna::DEFAULT_EXTRA_WIRE_PERCENT.into(),
        )
        .try_into()
        .unwrap(),
        ..Default::default()
    };
    let mut client = SednaClient::new(lanes, [7; 32], config).unwrap();
    let mut senders: Vec<Sender> = (1..=count as u64)
        .into_par_iter()
        .map(|i| {
            let account = Account::new(i, 713799, AUTH).unwrap();
            let key = EdSigningKey::from_bytes(&seed_bytes(i, AUTH));
            (Arc::new(account), key, 0)
        })
        .collect();
    let public: HashMap<_, _> = senders
        .iter()
        .map(|(account, _, _)| {
            let Signer::Pq(key) = &account.signer else {
                unreachable!()
            };
            (account.address, key.public())
        })
        .collect();
    assert_eq!(public.len(), count);
    println!(
        "lanes=40 f=13 round_proofs={round_proofs} workers={} group={width} expiries={expiries} txs={count} offered_tps={:.1}",
        rayon::current_num_threads(),
        count as f64 / 0.15,
    );

    let mut acc = Accumulator::new();
    let mut seen = HashSet::new();
    let mut elapsed = Vec::new();
    // Replay consecutive roads without interleaving seconds of sender work.
    let roads: Vec<_> = (1..=cuts as u64)
        .map(|height| prepare(&mut senders, &mut client, height, width, expiries))
        .collect();
    for (height, wire) in (1u64..).zip(&roads) {
        let refs: Vec<_> = wire
            .iter()
            .map(|(lane, raw)| (*lane, raw.as_slice()))
            .collect();
        let bytes = wire.iter().map(|(_, raw)| raw.len()).sum::<usize>();
        let start = Instant::now();
        let prepared = axion_sedna::PreparedRoad::new(height, &refs);
        let parsed = Instant::now();
        let out = acc.ingest_prepared_road(prepared, 2_000_000_000);
        let changes = acc.take_changes();
        std::hint::black_box(&changes);
        let verified = Instant::now();
        let checked: Vec<_> = out
            .decoded
            .par_iter()
            .flat_map_iter(|payload| {
                let members = decode_microbatch(&payload.payload, payload.gas_limit)
                    .unwrap()
                    .unwrap_or_else(|| vec![(payload.payload.as_slice(), payload.gas_limit)]);
                assert_eq!(members.len(), width);
                members.into_iter().map(|(raw, gas)| {
                    let Tx::Auth(tx) = Tx::decode(raw).unwrap() else {
                        panic!("expected SIP-5")
                    };
                    assert_eq!(tx.alg_id, ML_DSA_65);
                    assert!(tx.batch.is_none() && tx.data.is_empty() && tx.value.is_zero());
                    assert_eq!(tx.fees.gas_limit, gas);
                    assert!(axion_pq::account::verify(
                        tx.alg_id,
                        &public[&tx.sender],
                        tx.message().as_slice(),
                        &tx.pq_signature
                    ));
                    (tx.sender, tx.fees.nonce)
                })
            })
            .collect();
        let end = Instant::now();
        elapsed.push(end - start);
        // Deferred payloads can have an earlier nonce. Never count them twice.
        for &(sender, nonce) in &checked {
            assert!(nonce < height && seen.insert((sender, nonce)));
        }
        println!(
            "cut={height} wire_bytes={bytes} bundles={} verified_bundles={} admitted_groups={} deferred_groups={} invalid_bundles={} capacity_drops={} checked_txs={} prepare={:?} ingest={:?} pq={:?} total={:?}",
            wire.len(), out.verified_bundles, out.new_payloads, out.deferred_payload_roads,
            out.dropped_invalid, out.dropped_capacity, checked.len(),
            parsed - start, verified - parsed, end - verified, end - start,
        );
    }
    elapsed.sort_unstable();
    println!(
        "checked={}/{} pending_groups={} median={:?} worst={:?} over_150ms={}/{}",
        seen.len(),
        count * cuts,
        acc.pending_count(),
        (elapsed[(cuts - 1) / 2] + elapsed[cuts / 2]) / 2,
        elapsed[cuts - 1],
        elapsed
            .iter()
            .filter(|&&d| d > Duration::from_millis(150))
            .count(),
        cuts
    );
}
