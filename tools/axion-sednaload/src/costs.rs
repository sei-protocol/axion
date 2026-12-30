//! CPU-only stages of a five-validator run with real SIP-5 transfers.
//! RPC, state reads, ordering, EVM execution, sealing and storage are excluded.
use super::*;
use axion_sedna::{
    build_bundles, fee_address, plan_rateless_compact, Accumulator, Bundle, FeeQuote, IngressCache,
    SendParams, SenderRatchet,
};

const COUNT: usize = 96;
const PRICE: u128 = 2_000_000_000;

fn time(mut run: impl FnMut()) -> Duration {
    let mut samples = [Duration::ZERO; 7];
    for sample in &mut samples {
        let start = Instant::now();
        run();
        *sample = start.elapsed() / COUNT as u32;
    }
    samples.sort_unstable();
    samples[3]
}

#[test]
#[ignore = "CPU benchmark, run in release mode with RAYON_NUM_THREADS=1"]
fn five_lane_costs() {
    let committee: Vec<LaneKey> = (1..=5).map(|i| [i; 32]).collect();
    let signer = EdSigningKey::from_bytes(&[7; 32]);
    for auth in [AuthChoice::Mldsa44, AuthChoice::Mldsa65] {
        let account = Account::new(7, 1328, auth).unwrap();
        let Signer::Pq(_, key) = &account.signer else {
            unreachable!()
        };
        let public = key.public();
        let sponsor = Account::new(8, 1328, auth).unwrap();
        let gas = auth.default_gas_limit();
        for bytes in [0, 1024] {
            let input = Bytes::from(vec![0x42; bytes]);
            let mut payloads = Vec::new();
            let sign = time(|| {
                payloads = (0..COUNT as u64)
                    .map(|n| {
                        account.sign(n, PRICE, gas, Address::repeat_byte(0xab), 1, input.clone())
                    })
                    .collect();
            });
            let verify = time(|| {
                for raw in &payloads {
                    let axion_pq_auth::tx::Tx::Auth(tx) =
                        axion_pq_auth::tx::Tx::decode(raw).unwrap()
                    else {
                        unreachable!()
                    };
                    assert!(axion_pq_auth::auth::verify(
                        tx.alg_id,
                        &public,
                        &tx.message(),
                        &tx.pq_signature
                    ));
                }
            });
            let mut wire = Vec::new();
            let mut transfers = Vec::new();
            let build = time(|| {
                wire.clear();
                transfers.clear();
                let mut sender = SenderRatchet::new(&committee, [7; 32]);
                for (i, raw) in payloads.iter().enumerate() {
                    let plan = plan_rateless_compact(
                        5,
                        1,
                        1e-4,
                        0.0,
                        0.05,
                        raw.len(),
                        gas,
                        &[64, 128, 256, 512, 1024],
                    )
                    .unwrap();
                    let nonce = i as u64;
                    let mut params = SendParams {
                        variant: Variant::Rateless,
                        nonce,
                        expiry: 32,
                        fee_per_byte: 0,
                        gas_limit: gas,
                        bounty: 0,
                        symbol_len: plan.symbol_len as u16,
                        decode_threshold: plan.decode_threshold as u16,
                        symbols_per_lane: plan.symbols_per_lane,
                        lanes: &sender.sample_lanes(plan.lanes),
                        sigma: derive_sigma(&signer, nonce, raw),
                    };
                    params.fee_per_byte = params.minimum_fee_per_byte(raw.len(), PRICE).unwrap();
                    let (id, bundles) = build_bundles(&signer, &params, raw).unwrap();
                    let amount = bundles.iter().map(|b| b.fee(PRICE).unwrap()).sum::<u128>();
                    transfers.push((Address::from(fee_address(1328, &id)), amount));
                    wire.extend(bundles.into_iter().map(|b| (b.lane, b.encode())));
                }
            });
            let fund = time(|| {
                for (i, &(payer, amount)) in transfers.iter().enumerate() {
                    std::hint::black_box(sponsor.sign(
                        i as u64,
                        PRICE,
                        sponsor.transfer_gas(),
                        payer,
                        amount,
                        Bytes::new(),
                    ));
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
                    let mut acc = Accumulator::new(1);
                    if warm {
                        acc = acc.with_ingress_cache(cache.clone());
                    }
                    let outcome = acc
                        .ingest_paid_road(1, &refs, u64::MAX, |b| {
                            Ok(Some(FeeQuote {
                                payer: fee_address(1328, &b.tx_id),
                                amount: b.fee(PRICE).unwrap(),
                                balance: u128::MAX,
                            }))
                        })
                        .unwrap();
                    assert_eq!(outcome.decoded.len(), COUNT);
                    assert_eq!(outcome.reused_checks, if warm { local.len() } else { 0 });
                    std::hint::black_box(acc.take_changes());
                })
            };
            let (cold, warm) = (road(false), road(true));
            println!("{auth:?} data={bytes} raw={} lanes={} local={}/{} sign={sign:?} build={build:?} sponsor={fund:?} pq_verify={verify:?} ingress={ingress:?} road_cold={cold:?} road_warm={warm:?}",payloads[0].len(),refs.len()/COUNT,local.len(),COUNT);
        }
    }
}
