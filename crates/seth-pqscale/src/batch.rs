//! What one signature over a sender's batch costs per transaction, in the
//! SIP-5 codec itself: bytes, gas, and the time to sign and to verify.

use std::time::Instant;

use alloy_primitives::{Address, Bytes, TxKind, U256};
use serde_json::{json, Value};
use seth_pq::account::Key;
use seth_sip5::tx::{batch_message, decode_batch, encode_batch, sign_batch, Fees, PqAuthTx, Tx};
use seth_sip5::{ML_DSA_44, ML_DSA_87, SLH_DSA_SHA2_128S, SLH_DSA_SHAKE_192F, SLH_DSA_SHAKE_192S};

/// An ERC-20 transfer's calldata length.
const CALLDATA: usize = 68;

fn txs(key: &Key, count: u64) -> Vec<PqAuthTx> {
    (0..count)
        .map(|nonce| PqAuthTx {
            fees: Fees {
                chain_id: 713_715,
                nonce: 1_000 + nonce,
                max_priority_fee_per_gas: 0,
                max_fee_per_gas: 2_000_000_000,
                gas_limit: 200_000,
            },
            to: TxKind::Call(Address::repeat_byte(0x11)),
            value: U256::ZERO,
            data: Bytes::from(vec![nonce as u8 | 1; CALLDATA]),
            access_list: Default::default(),
            sender: Address::repeat_byte(0x22),
            alg_id: key.alg(),
            batch: None,
            classical_signature: Bytes::new(),
            pq_signature: Bytes::new(),
        })
        .collect()
}

/// The median of `runs` timings of `f`, in microseconds.
fn median_us(runs: usize, mut f: impl FnMut()) -> f64 {
    let mut took: Vec<f64> = (0..runs)
        .map(|_| {
            let at = Instant::now();
            f();
            at.elapsed().as_secs_f64() * 1e6
        })
        .collect();
    took.sort_by(f64::total_cmp);
    took[runs / 2]
}

fn row(key: &Key, name: &str, count: u64) -> Value {
    let runs = if matches!(key.alg(), ML_DSA_44 | ML_DSA_87) {
        50
    } else {
        3
    };
    let public = key.public();
    let sign = |txs: &mut Vec<PqAuthTx>| {
        if count == 1 {
            txs[0].pq_signature = key.sign(txs[0].message().as_slice()).into();
        } else {
            assert!(sign_batch(txs, |m| key.sign(m.as_slice())));
        }
    };
    let mut signed = txs(key, count);
    let sign_us = median_us(runs, || {
        signed = txs(key, count);
        sign(&mut signed);
    });
    let raws: Vec<Vec<u8>> = signed.iter().map(PqAuthTx::encode).collect();
    let submitted = if count == 1 {
        raws[0].clone()
    } else {
        encode_batch(&raws)
    };
    let in_block: usize = raws.iter().map(Vec::len).sum();
    let verify = || {
        let raws = if count == 1 {
            vec![submitted.clone()]
        } else {
            decode_batch(&submitted).expect("a batch")
        };
        let txs: Vec<PqAuthTx> = raws
            .iter()
            .map(|raw| match Tx::decode(raw) {
                Ok(Tx::Auth(tx)) => tx,
                _ => panic!("not a PQ transaction"),
            })
            .collect();
        let leaves: Vec<_> = txs.iter().map(PqAuthTx::message).collect();
        let message = batch_message(&txs[0], &leaves).unwrap_or(leaves[0]);
        let ok =
            seth_pq::account::verify(key.alg(), &public, message.as_slice(), &txs[0].pq_signature);
        assert!(ok, "the batch verifies");
    };
    let verify_us = median_us(runs.max(20), verify);
    let n = count as f64;
    let per = |total: f64| (total / n * 10.0).round() / 10.0;
    json!({
        "scheme": name,
        "txs": count,
        "calldata_bytes": CALLDATA,
        "submitted_bytes_per_tx": per(submitted.len() as f64),
        "block_bytes_per_tx": per(in_block as f64),
        "auth_bytes_per_tx": per(signed.iter().map(PqAuthTx::auth_bytes).sum::<u64>() as f64),
        "surcharge_gas_per_tx": per(signed.iter().map(PqAuthTx::surcharge).sum::<u64>() as f64),
        "sign_us_per_batch": sign_us.round(),
        "sign_us_per_tx": per(sign_us),
        "verify_us_per_batch": verify_us.round(),
        "verify_us_per_tx": per(verify_us),
    })
}

pub fn rows() -> Vec<Value> {
    let schemes = [
        (ML_DSA_44, "ml-dsa-44"),
        (ML_DSA_87, "ml-dsa-87"),
        (SLH_DSA_SHA2_128S, "slh-dsa-sha2-128s"),
        (SLH_DSA_SHAKE_192F, "slh-dsa-shake-192f"),
        (SLH_DSA_SHAKE_192S, "slh-dsa-shake-192s"),
    ];
    let mut rows = Vec::new();
    for (alg, name) in schemes {
        let key = Key::from_seed(alg, &[7; 32]).expect("a known algorithm");
        for count in [1, 2, 4, 8, 16, 32, 64, 128, 256] {
            eprintln!("{name} x{count}");
            rows.push(row(&key, name, count));
        }
    }
    rows
}
