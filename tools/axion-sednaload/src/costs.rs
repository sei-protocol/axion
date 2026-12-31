//! CPU-only stages of a five-validator run with real SIP-5 transfers.
//! RPC, state reads, ordering, EVM execution, sealing and storage are excluded.
use super::*;
use axion_sedna::{decode_microbatch, Accumulator, Bundle, IngressCache};

const COUNT: usize = 96;
const SAMPLES: usize = 7;
const PRICE: u128 = 2_000_000_000;

fn time(mut run: impl FnMut()) -> Duration {
    let mut samples = [Duration::ZERO; SAMPLES];
    for sample in &mut samples {
        let start = Instant::now();
        run();
        *sample = start.elapsed() / COUNT as u32;
    }
    samples.sort_unstable();
    samples[SAMPLES / 2]
}

#[test]
#[ignore = "CPU benchmark, run in release mode with RAYON_NUM_THREADS=1"]
fn five_lane_costs() {
    let committee: Vec<LaneKey> = (1..=5).map(|i| [i; 32]).collect();
    let endpoints: Vec<_> = committee
        .iter()
        .map(|&lane| LaneEndpoint {
            lane,
            rpc_url: "http://127.0.0.1:9000".to_string(),
        })
        .collect();
    for auth in [AuthChoice::Mldsa44, AuthChoice::Mldsa65] {
        let senders: Vec<Sender> = (1..=COUNT as u8)
            .map(|seed| {
                (
                    Arc::new(Account::new(u64::from(seed), 1328, auth).unwrap()),
                    EdSigningKey::from_bytes(&[seed; 32]),
                    0,
                )
            })
            .collect();
        let public: Vec<_> = senders
            .iter()
            .map(|(account, _, _)| {
                let Signer::Pq(key) = &account.signer else {
                    unreachable!()
                };
                key.public()
            })
            .collect();
        let gas = auth.default_gas_limit();
        for bytes in [0, 1024] {
            let input = Bytes::from(vec![0x42; bytes]);
            let mut payloads = Vec::new();
            let sign = time(|| {
                payloads = senders
                    .iter()
                    .map(|(account, _, nonce)| {
                        account.sign(
                            *nonce,
                            PRICE,
                            gas,
                            Address::repeat_byte(0xab),
                            1,
                            input.clone(),
                        )
                    })
                    .collect();
            });
            let verify = time(|| {
                for (raw, pk) in payloads.iter().zip(&public) {
                    let axion_pq_auth::tx::Tx::Auth(tx) =
                        axion_pq_auth::tx::Tx::decode(raw).unwrap()
                    else {
                        unreachable!()
                    };
                    assert!(axion_pq_auth::auth::verify(
                        tx.alg_id,
                        pk,
                        &tx.message(),
                        &tx.pq_signature
                    ));
                }
            });
            let mut coding = Coding {
                gas_limit: gas,
                byz: 1,
                expiry: 32,
                offsets: (0..1).cycle(),
            };
            let sources: Vec<_> = senders.iter().collect();
            let raws: Vec<_> = payloads.iter().map(Vec::as_slice).collect();
            for width in [1, 4, 8, 16] {
                let mut wire = Vec::new();
                // Each sample uses the same keys, payloads, and lane sampling seed.
                let mut clients: Vec<_> = (0..SAMPLES)
                    .map(|_| {
                        SednaClient::new(
                            endpoints.clone(),
                            [7; 32],
                            SednaPlanConfig {
                                gas_limit: gas,
                                ..Default::default()
                            },
                        )
                        .unwrap()
                    })
                    .collect();
                let mut samples = clients.iter_mut();
                let build = time(|| {
                    wire.clear();
                    let groups = coding
                        .code(samples.next().unwrap(), &sources, &raws, width, COUNT)
                        .unwrap();
                    assert_eq!(groups.len(), COUNT / width);
                    for group in groups {
                        wire.extend(
                            group
                                .round
                                .into_bundles()
                                .into_iter()
                                .map(|b| (b.lane, b.encode())),
                        );
                    }
                });
                wire.sort_by_key(|(lane, _)| *lane);
                let refs: Vec<_> = wire
                    .iter()
                    .map(|(lane, raw)| (*lane, raw.as_slice()))
                    .collect();
                let local: Vec<_> = refs
                    .iter()
                    .filter(|(lane, _)| *lane == committee[0])
                    .collect();
                let cache = Arc::new(IngressCache::default());
                let ingress = time(|| {
                    for &&(_, bytes) in &local {
                        let bundle = Bundle::decode(bytes).unwrap();
                        cache.remember(bundle.verify_for_admission().unwrap());
                    }
                });
                let road = |warm: bool| {
                    time(|| {
                        let mut acc = Accumulator::new();
                        if warm {
                            acc = acc.with_ingress_cache(cache.clone());
                        }
                        let outcome = acc.ingest_road_with_gas(1, &refs, u64::MAX);
                        assert_eq!(outcome.decoded.len(), COUNT / width);
                        let mut members = 0;
                        for decoded in &outcome.decoded {
                            members += decode_microbatch(&decoded.payload, decoded.gas_limit)
                                .unwrap()
                                .map_or(1, |batch| batch.len());
                        }
                        assert_eq!(members, COUNT);
                        assert_eq!(outcome.reused_checks, if warm { local.len() } else { 0 });
                        std::hint::black_box(acc.take_changes());
                    })
                };
                let (cold, warm) = (road(false), road(true));
                let wire_bytes = wire.iter().map(|(_, raw)| raw.len()).sum::<usize>() / COUNT;
                println!(
                    "{auth:?} data={bytes} width={width} raw={} wire={wire_bytes} bundles={} local={} sign={sign:?} build={build:?} pq_verify={verify:?} ingress={ingress:?} road_cold={cold:?} road_warm={warm:?}",
                    payloads[0].len(), refs.len(), local.len(),
                );
            }
        }
    }
}
