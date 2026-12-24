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
use axion_sedna::{Accumulator, LaneKey, Variant};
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

// All fixture keys share their first 31 bytes.
const fn lane_key(suffix: u8) -> LaneKey {
    let mut key = [0x42; 32];
    key[31] = suffix;
    key
}

fn lane_id_for(key: LaneKey) -> LaneId {
    LaneId {
        validator: Some(PublicKey {
            ed25519: Some(key.to_vec()),
        }),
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
    let lanes: Vec<_> = (100..108).map(lane_key).collect();
    let params = SendParams {
        variant: Variant::Rateless,
        nonce: 1,
        expiry: 50,
        fee_per_byte: 1,
        gas_limit: 21_000,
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
    let out1 = resolve_sedna_road(&mut acc, &mut road1, &mut lane_map1, 0);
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
    let out2 = resolve_sedna_road(&mut acc, &mut road2, &mut lane_map2, 0);
    assert_eq!(out2.decoded.len(), 2);
    assert_eq!(out2.dropped_invalid, 0);
    assert_eq!(road2.txs.len(), 2);
    assert_eq!(lane_map2.iter().map(|(_, n)| *n).sum::<usize>(), 2);

    // Simulating a restart/reconnect between Road 10 and Road 11: a fresh
    // accumulator that replays Road 10 before Road 11 produces identical txs.
    let mut resumed = Accumulator::new(0);
    resolve_sedna_road(&mut resumed, &mut road1_clone, &mut lane_map1_clone, 0);
    let resumed_out2 = resolve_sedna_road(&mut resumed, &mut road2_clone, &mut lane_map2_clone, 0);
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
    let plain_out = resolve_sedna_road(&mut resumed, &mut plain_road, &mut plain_lanes, 0);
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

fn road(height: u64, txs: Vec<Vec<u8>>) -> Block {
    Block {
        height,
        timestamp: 1_700_000_000 + height,
        time_nanos: (1_700_000_000 + height) * 1_000_000_000,
        prevrandao: [0; 32],
        hash: [height as u8; 32],
        txs,
    }
}

fn fixture(network: &Network, gas_limit: u64) -> Vec<Vec<u8>> {
    fixture_for(network, gas_limit, 1)
}

fn fixture_for(network: &Network, gas_limit: u64, key: u8) -> Vec<Vec<u8>> {
    let signer = SecpSigningKey::from_slice(&[key; 32]).unwrap();
    let tx = sign_eip1559(&signer, network.evm.chain_id, 0, 10_000_000_000);
    let params = SendParams {
        variant: Variant::Rateless,
        nonce: 1,
        expiry: 4,
        fee_per_byte: 1,
        gas_limit,
        symbol_len: 64,
        decode_threshold: 6,
        symbols_per_lane: 2,
        lanes: &[lane_key(1), lane_key(2), lane_key(3)],
        sigma: [9; 32],
    };
    build_bundles(&SigningKey::from_bytes(&[8; 32]), &params, &tx)
        .unwrap()
        .1
        .into_iter()
        .map(|b| b.encode())
        .collect()
}

#[test]
fn deferred_payload_waits_for_room_after_finalized_lane_reservations() {
    use axion_engine::Sequential;
    use axion_executor::FlatState;
    use axion_giga::block::{commit, plan, Tip};
    use axion_p2p::autobahn::{Block as LaneBlock, Payload};
    use axion_pipeline::decoding::{decode_sedna, restore_sedna, sedna_headroom};

    let mut network = Network::giga_testnet_0(6 * 21_000);
    network.sedna_height = Some(1);
    let mut acc = Accumulator::with_decode_budget(0, 1);
    let mut bundles = fixture_for(&network, 21_000, 1);
    bundles.extend(fixture_for(&network, 21_000, 2));
    let mut lanes = (1..=3)
        .cycle()
        .take(6)
        .map(|i| (lane_id_for(lane_key(i)), 1))
        .collect();
    let first_road = road(1, bundles);
    let first = decode_sedna(&network, first_road, &mut lanes, &mut acc, 0, &|_| None);
    assert_eq!(first.txs().len(), 1);
    assert!(acc.has_deferred());
    let mut state = FlatState::new();
    let mut tip = Tip::default();
    let first = plan(&Sequential, &state, &network, &tip, first).unwrap();
    tip = commit(&mut state, &network, &tip, first).unwrap().tip;

    let lane = |wanted, estimated| LaneBlock {
        header: None,
        payload: Some(Payload {
            total_gas_wanted: wanted,
            total_gas_estimated: estimated,
            ..Default::default()
        }),
    };
    let limit = network.gas_limit;
    assert_eq!(sedna_headroom(limit, &[lane(None, Some(1))]), 0);
    assert_eq!(
        sedna_headroom(
            limit,
            &[lane(Some(u64::MAX), Some(1)), lane(Some(1), Some(1))]
        ),
        0
    );

    let signer = SecpSigningKey::from_slice(&[3; 32]).unwrap();
    let transfer = |nonce| sign_eip1559(&signer, network.evm.chain_id, nonce, 1_000_000_000);
    // Replay the pending head with understated lane totals. Both a sixth
    // ordinary transfer and an incomplete bundle reserve the final 21k.
    let claimed = sedna_headroom(limit, &[lane(Some(0), Some(0))]);
    let partial = fixture_for(&network, 21_000, 4).remove(0);
    for (last, plain_count) in [(transfer(5), 6), (partial, 5), (vec![0x02], 5)] {
        let mut replay = restore_sedna(&network, &state, 2).unwrap();
        let mut raw: Vec<_> = (0..5).map(transfer).collect();
        raw.push(last);
        let decoded = decode_sedna(
            &network,
            road(2, raw),
            &mut vec![(lane_id_for(lane_key(1)), 6)],
            &mut replay,
            claimed,
            &|_| None,
        );
        assert!(replay.has_deferred());
        assert_eq!(decoded.txs().len(), plain_count);
    }

    // The deferred high-tip transaction cannot take a slot from ordinary
    // transfers on road 2. Road 3 has exactly one transfer's worth of gas left.
    for (height, start, count, expected_room) in [(2, 0, 6, 0), (3, 6, 5, 21_000)] {
        let plain: Vec<_> = (start..start + count).map(transfer).collect();
        let rest = (count - 1) * 21_000;
        let blocks = [
            lane(Some(21_000), Some(20_000)),
            lane(Some(rest - 1), Some(rest)),
        ];
        let headroom = sedna_headroom(limit, &blocks);
        assert_eq!(headroom, expected_room);
        let mut lanes = vec![
            (lane_id_for(lane_key(1)), 1),
            (lane_id_for(lane_key(2)), plain.len() - 1),
        ];
        let decoded = decode_sedna(
            &network,
            road(height, plain.clone()),
            &mut lanes,
            &mut acc,
            headroom,
            &|_| None,
        );
        assert!(decoded.block().txs.starts_with(&plain));
        assert_eq!(decoded.txs().len(), 6);
        let next = plan(&Sequential, &state, &network, &tip, decoded).unwrap();
        let executed = commit(&mut state, &network, &tip, next).unwrap();
        assert_eq!(executed.output.receipts.len(), 6);
        tip = executed.tip;
        acc = restore_sedna(&network, &state, height + 1).unwrap();
        assert_eq!(acc.has_deferred(), height == 2);
    }
}

#[test]
fn sedna_rejects_wrong_or_missing_lane_metadata_without_shifting_plain_txs() {
    let network = Network::giga_testnet_0(30_000_000);
    let bundles = fixture(&network, 21_000);
    let addressed = lane_id_for(lane_key(1));
    let wrong_suffix = lane_id_for(lane_key(2));
    let bad_key = |ed25519| LaneId {
        validator: Some(PublicKey { ed25519 }),
        joined: Some(0),
    };
    let mut no_epoch = addressed.clone();
    no_epoch.joined = None;

    for mut lanes in [
        vec![(wrong_suffix, 1)],
        vec![(LaneId::default(), 1)],
        vec![(bad_key(None), 1)],
        vec![(bad_key(Some(vec![0x42; 31])), 1)],
        vec![(bad_key(Some(vec![0x42; 33])), 1)],
        vec![(no_epoch, 1)],
        vec![(addressed.clone(), 0)],
        vec![],
    ] {
        let mut acc = Accumulator::new(0);
        let mut block = road(1, vec![bundles[0].clone()]);
        let out = resolve_sedna_road(&mut acc, &mut block, &mut lanes, 0);
        assert_eq!(out.dropped_invalid, 1);
        assert_eq!(out.verified_bundles, 0);
        assert_eq!(acc.pending_count(), 0);
        assert!(block.txs.is_empty());
    }

    // The last bundle is outside the lane's count, despite addressing it.
    let mut acc = Accumulator::new(0);
    let mut block = road(
        1,
        vec![
            vec![1],
            bundles[0].clone(),
            vec![2],
            bundles[0].clone(),
            vec![3],
        ],
    );
    let mut lanes = vec![(lane_id_for(lane_key(2)), 1), (addressed, 2)];
    let out = resolve_sedna_road(&mut acc, &mut block, &mut lanes, 0);
    assert_eq!(out.verified_bundles, 1);
    assert_eq!(out.dropped_invalid, 1);
    assert_eq!(acc.pending_count(), 1);
    assert_eq!(block.txs, vec![vec![1], vec![2], vec![3]]);
    assert_eq!(
        lanes,
        vec![
            (lane_id_for(lane_key(2)), 1),
            (lane_id_for(lane_key(1)), 1),
            (LaneId::default(), 1),
        ]
    );
}

#[test]
fn sedna_recovery_uses_applied_rows_even_with_read_ahead() {
    use axion_engine::Sequential;
    use axion_executor::FlatState;
    use axion_giga::block::{commit, plan, plan_next, Tip};
    use axion_pipeline::decoding::{decode_sedna, restore_sedna};

    let mut network = Network::giga_testnet_0(30_000_000);
    network.sedna_height = Some(1);
    let bundles = fixture(&network, 21_000);
    let mut live = Accumulator::new(0);
    let mut state = FlatState::new();
    let tip = Tip::default();
    let first = decode_sedna(
        &network,
        road(1, bundles[..2].to_vec()),
        &mut vec![(lane_id_for(lane_key(1)), 1), (lane_id_for(lane_key(2)), 1)],
        &mut live,
        0,
        &|_| None,
    );
    assert_eq!(live.pending_count(), 1);
    assert!(first.txs().is_empty());
    let one = plan(&Sequential, &state, &network, &tip, first).unwrap();

    // The decoder and planner can already see the completed transaction
    // when the saved head contains only four of the six symbols.
    let finish = |acc: &mut Accumulator| {
        decode_sedna(
            &network,
            road(2, bundles[2..].to_vec()),
            &mut vec![(lane_id_for(lane_key(3)), 1)],
            acc,
            0,
            &|_| None,
        )
    };
    let two = plan_next(&Sequential, &state, &network, &one, finish(&mut live)).unwrap();
    assert_eq!(live.pending_count(), 0);
    let head = commit(&mut state, &network, &tip, one).unwrap().tip;
    let mut restored = FlatState::from_entries(state.entries());
    let mut resumed = restore_sedna(&network, &restored, 2).unwrap();
    assert_eq!(resumed.pending_count(), 1);
    let again = plan(
        &Sequential,
        &restored,
        &network,
        &head,
        finish(&mut resumed),
    )
    .unwrap();
    let continuous = commit(&mut state, &network, &head, two).unwrap();
    let restarted = commit(&mut restored, &network, &head, again).unwrap();
    assert_eq!(continuous.output.receipts.len(), 1);
    assert_eq!(continuous.output.receipts, restarted.output.receipts);
    assert_eq!(continuous.tip, restarted.tip);
    assert_eq!(state.entries(), restored.entries());

    // A second reconnect must also remember already completed identifiers.
    let mut closed = restore_sedna(&network, &restored, 3).unwrap();
    let late = decode_sedna(
        &network,
        road(3, bundles),
        &mut vec![
            (lane_id_for(lane_key(1)), 1),
            (lane_id_for(lane_key(2)), 1),
            (lane_id_for(lane_key(3)), 1),
        ],
        &mut closed,
        0,
        &|_| None,
    );
    assert!(late.txs().is_empty());
    let end = resolve_sedna_road(&mut closed, &mut road(4, vec![]), &mut vec![], 0);
    assert_eq!(end.expired, 1);
    assert!(closed.take_changes().iter().all(|row| row.value.is_none()));
}

#[test]
fn sedna_requires_activation_and_a_sufficient_gas_reservation() {
    use axion_executor::FlatState;
    use axion_pipeline::decoding::{decode_sedna, restore_sedna};
    let mut network = Network::giga_testnet_0(30_000_000);
    network.sedna_height = Some(2);
    let mut acc = Accumulator::new(0);
    let mut lanes = vec![
        (lane_id_for(lane_key(1)), 1),
        (lane_id_for(lane_key(2)), 1),
        (lane_id_for(lane_key(3)), 1),
    ];
    let early = decode_sedna(
        &network,
        road(1, fixture(&network, 21_000)),
        &mut lanes,
        &mut acc,
        0,
        &|_| None,
    );
    assert_eq!(early.dropped().len(), 3);
    assert!(acc.take_changes().is_empty());
    let short = decode_sedna(
        &network,
        road(2, fixture(&network, 20_999)),
        &mut lanes,
        &mut acc,
        0,
        &|_| None,
    );
    assert!(short.txs().is_empty());
    assert_eq!(short.dropped().len(), 1);
    assert!(restore_sedna(&network, &FlatState::new(), 3).is_err());
}
