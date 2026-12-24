//! End-to-end integration test for Sedna road decoding + SIP-6 ordering.

use std::convert::Infallible;

use alloy_consensus::{SignableTransaction, TxEip1559};
use alloy_eips::eip2718::Encodable2718;
use alloy_primitives::{Address, TxKind, U256};
use axion_executor::decode_block;
use axion_giga::block::{Block, Network};
use axion_p2p::autobahn::{LaneId, PublicKey};
use axion_pipeline::decoding::resolve_sedna_road;
use axion_sedna::bundle::{build_bundles, SendParams, BUNDLE_TYPE_BYTE};
use axion_sedna::{Accumulator, Variant};
use ed25519_dalek::SigningKey;
use k256::ecdsa::SigningKey as SecpSigningKey;

fn sign_eip1559(sk: &SecpSigningKey, chain_id: u64, nonce: u64, priority_fee: u128) -> Vec<u8> {
    let tx = TxEip1559 {
        chain_id,
        nonce,
        gas_limit: 21_000,
        max_fee_per_gas: priority_fee + 1_000_000_000,
        max_priority_fee_per_gas: priority_fee,
        to: TxKind::Call(Address::repeat_byte(0xab)),
        value: U256::from(1),
        ..Default::default()
    };
    let hash = tx.signature_hash();
    let (sig, rec) = sk.sign_prehash_recoverable(hash.as_slice()).unwrap();
    let alloy_sig = alloy_primitives::Signature::from_signature_and_parity(sig, rec.is_y_odd());
    let signed = tx.into_signed(alloy_sig);
    let mut out = Vec::new();
    signed.encode_2718(&mut out);
    out
}

fn lane_id_for(lane: u32) -> LaneId {
    let mut key = vec![0u8; 32];
    key[..4].copy_from_slice(&lane.to_be_bytes());
    LaneId {
        validator: Some(PublicKey { ed25519: Some(key) }),
        joined: Some(0),
    }
}

#[test]
fn sedna_bundles_decode_across_roads_and_enter_sip6_order() {
    let evm_low = SecpSigningKey::from_slice(&[1u8; 32]).unwrap();
    let evm_high = SecpSigningKey::from_slice(&[2u8; 32]).unwrap();
    let evm_plain = SecpSigningKey::from_slice(&[3u8; 32]).unwrap();

    let network = Network::giga_testnet_0(30_000_000);
    let cid = network.evm.chain_id;

    let raw_low = sign_eip1559(&evm_low, cid, 0, 1_000_000_000);
    let raw_high = sign_eip1559(&evm_high, cid, 0, 10_000_000_000);
    let raw_plain = sign_eip1559(&evm_plain, cid, 0, 5_000_000_000);

    let sedna_sk = SigningKey::from_bytes(&[9u8; 32]);
    let lanes: Vec<u32> = (100..108).collect();
    let params = SendParams {
        variant: Variant::Rateless,
        nonce: 1,
        expiry: 50,
        fee_per_byte: 1,
        symbol_len: 64,
        decode_threshold: 6,
        symbols_per_lane: 2,
        lanes: &lanes,
        sigma: [42u8; 32],
    };

    let (_, bundles_low) = build_bundles(&sedna_sk, &params, &raw_low).unwrap();
    let params_high = SendParams {
        nonce: 2,
        sigma: [43u8; 32],
        ..params
    };
    let (_, bundles_high) = build_bundles(&sedna_sk, &params_high, &raw_high).unwrap();

    let mut acc = Accumulator::new(0);

    // Road 10: 1 bundle of each Sedna tx (below K) + 1 plain EVM tx + 1 corrupt Sedna bundle.
    let corrupt = vec![BUNDLE_TYPE_BYTE, 0xff, 0x00, 0x01];
    let mut road1 = Block {
        height: 10,
        timestamp: 1000,
        time_nanos: 1_000_000_000_000,
        prevrandao: [0u8; 32],
        hash: [1u8; 32],
        txs: vec![
            bundles_low[0].encode(),
            raw_plain.clone(),
            bundles_high[0].encode(),
            corrupt,
        ],
    };
    let mut lane_map1 = vec![(lane_id_for(lanes[0]), 2), (lane_id_for(lanes[0]), 2)];
    let mut road1_clone = road1.clone();
    let mut lane_map1_clone = lane_map1.clone();
    let out1 = resolve_sedna_road(&mut acc, &mut road1, &mut lane_map1);
    assert_eq!(out1.decoded.len(), 0);
    assert_eq!(out1.dropped_invalid, 1);
    assert_eq!(road1.txs.len(), 1); // Only the plain EVM tx remains.
    assert_eq!(lane_map1.iter().map(|(_, n)| *n).sum::<usize>(), 1);

    // Road 11: remaining bundles arrive across lanes -> both Sedna txs decode.
    let mut txs2 = Vec::new();
    let mut lane_map2 = Vec::new();
    for i in 1..lanes.len() {
        txs2.push(bundles_low[i].encode());
        txs2.push(bundles_high[i].encode());
        lane_map2.push((lane_id_for(lanes[i]), 2));
    }
    let mut road2 = Block {
        height: 11,
        timestamp: 1001,
        time_nanos: 1_001_000_000_000,
        prevrandao: [0u8; 32],
        hash: [2u8; 32],
        txs: txs2,
    };
    let mut road2_clone = road2.clone();
    let mut lane_map2_clone = lane_map2.clone();
    let out2 = resolve_sedna_road(&mut acc, &mut road2, &mut lane_map2);
    assert_eq!(out2.decoded.len(), 2);
    assert_eq!(out2.dropped_invalid, 0);
    assert_eq!(road2.txs.len(), 2);
    assert_eq!(lane_map2.iter().map(|(_, n)| *n).sum::<usize>(), 2);

    // Simulating a restart/reconnect between Road 10 and Road 11: a fresh
    // accumulator that replays Road 10 before Road 11 produces identical txs.
    let mut resumed = Accumulator::new(0);
    resolve_sedna_road(&mut resumed, &mut road1_clone, &mut lane_map1_clone);
    let resumed_out2 = resolve_sedna_road(&mut resumed, &mut road2_clone, &mut lane_map2_clone);
    assert_eq!(resumed_out2.decoded.len(), 2);
    assert_eq!(road2_clone.txs, road2.txs);

    // A plain road past `expiry` (50) must still prune expired entries.
    let mut plain_road = Block {
        height: 51,
        timestamp: 1051,
        time_nanos: 1_051_000_000_000,
        prevrandao: [0u8; 32],
        hash: [3u8; 32],
        txs: vec![raw_plain],
    };
    let mut plain_lanes = vec![(lane_id_for(lanes[0]), 1)];
    let plain_out = resolve_sedna_road(&mut resumed, &mut plain_road, &mut plain_lanes);
    assert_eq!(plain_out.expired, 2);

    // Feed into Axion's normal decoder and verify SIP-6 tip-first ordering
    // places the 10 gwei tx ahead of the 1 gwei tx.
    let decoded = decode_block(&road2.txs, &network.evm);
    assert!(decoded.dropped.is_empty());
    assert_eq!(decoded.txs.len(), 2);
    let metas: Vec<axion_ordering::TxMeta> = decoded
        .txs
        .iter()
        .map(|t| axion_ordering::TxMeta {
            sender: t.sender,
            nonce: t.nonce(),
            tip: t.tip_cap(),
            hash: t.hash,
        })
        .collect();
    let ordered = axion_ordering::order::<Infallible>(&metas, |_| Ok(0)).unwrap();
    assert_eq!(ordered.txs.len(), 2);
    assert_eq!(
        decoded.txs[ordered.txs[0]].tip_cap(),
        Some(U256::from(10_000_000_000u128))
    );
    assert_eq!(
        decoded.txs[ordered.txs[1]].tip_cap(),
        Some(U256::from(1_000_000_000u128))
    );
}
