//! End-to-end integration test for Sedna road decoding + SIP-6 ordering.

use std::convert::Infallible;

use alloy_consensus::{SignableTransaction, TxEip1559};
use alloy_eips::eip2718::Encodable2718;
use alloy_primitives::{Address, TxKind, U256};
use axion_engine::Sequential;
use axion_executor::{decode_block, FlatState};
use axion_giga::base_fee::FEE_COLLECTOR;
use axion_giga::block::{commit, plan, Block, Network, Tip};
use axion_p2p::autobahn::{LaneId, PublicKey};
use axion_pipeline::decoding::{decode_sedna, resolve_sedna_road, restore_sedna};
use axion_sedna::bundle::{build_bundles, SendParams, BUNDLE_TYPE_BYTE, MAX_GAS_PER_BYTE};
use axion_sedna::{encode_microbatch, Accumulator, Bundle, LaneKey, Variant};
use axion_state_layout::{balance_key, flat::Write};
use ed25519_dalek::SigningKey;
use k256::ecdsa::SigningKey as SecpSigningKey;

const FUNDING: u128 = 100_000_000_000_000_000_000;

fn active_network(gas_limit: u64) -> Network {
    let mut network = Network::giga_testnet_0(gas_limit);
    network.sedna_height = Some(1);
    network.missing_account_balance = None;
    network
}

fn sign_eip1559(sk: &SecpSigningKey, chain_id: u64, nonce: u64, priority_fee: u128) -> Vec<u8> {
    sign_eip1559_with_gas(sk, chain_id, nonce, priority_fee, 21_000)
}

fn sign_eip1559_with_gas(
    sk: &SecpSigningKey,
    chain_id: u64,
    nonce: u64,
    priority_fee: u128,
    gas_limit: u64,
) -> Vec<u8> {
    let tx = TxEip1559 {
        chain_id,
        nonce,
        gas_limit,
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

// The only balances are those of the four ordinary EVM senders.
fn funded_senders(network: &Network) -> FlatState {
    let samples: Vec<_> = (1..=4)
        .map(|key| {
            let signer = SecpSigningKey::from_slice(&[key; 32]).unwrap();
            sign_eip1559(&signer, network.evm.chain_id, 0, 1_000_000_000)
        })
        .collect();
    let senders = decode_block(&samples, &network.evm);
    assert!(senders.dropped.is_empty());
    let writes: Vec<_> = senders
        .txs
        .into_iter()
        .map(|tx| Write {
            key: balance_key(&tx.sender).to_vec(),
            value: Some(U256::from(FUNDING).to_be_bytes::<32>().to_vec()),
        })
        .collect();
    let mut state = FlatState::new();
    state.apply(0, &writes).unwrap();
    state
}

// Inspect the partition and reconstruction outcome before execution.
fn resolve_fixture(
    acc: &mut Accumulator,
    block: &mut Block,
    lanes: &mut Vec<(LaneId, usize)>,
) -> axion_sedna::RoadOutcome {
    let network = active_network(30_000_000);
    let state = funded_senders(&network);
    let (plain, outcome) =
        resolve_sedna_road(&network, block.clone(), lanes, acc, &state, &|_| None).unwrap();
    block.txs = plain.into_txs();
    block
        .txs
        .extend(outcome.decoded.iter().map(|tx| tx.payload.clone()));
    outcome
}

#[test]
fn sedna_bundles_decode_across_roads_and_enter_sip6_order() {
    let evm_low = SecpSigningKey::from_slice(&[1u8; 32]).unwrap();
    let evm_high = SecpSigningKey::from_slice(&[2u8; 32]).unwrap();
    let evm_plain = SecpSigningKey::from_slice(&[3u8; 32]).unwrap();

    let network = active_network(30_000_000);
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
        fee_per_byte: 0,
        gas_limit: 21_000,
        bounty: 0,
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

    let mut acc = Accumulator::new();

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
    let out1 = resolve_fixture(&mut acc, &mut road1, &mut lane_map1);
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
    let out2 = resolve_fixture(&mut acc, &mut road2, &mut lane_map2);
    assert_eq!(out2.decoded.len(), 2);
    assert_eq!(out2.dropped_invalid, 0);
    assert_eq!(road2.txs.len(), 2);
    assert_eq!(lane_map2.iter().map(|(_, n)| *n).sum::<usize>(), 2);

    // Simulating a restart/reconnect between Road 10 and Road 11: a fresh
    // accumulator that replays Road 10 before Road 11 produces identical txs.
    let mut resumed = Accumulator::new();
    resolve_fixture(&mut resumed, &mut road1_clone, &mut lane_map1_clone);
    let resumed_out2 = resolve_fixture(&mut resumed, &mut road2_clone, &mut lane_map2_clone);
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
    let plain_out = resolve_fixture(&mut resumed, &mut plain_road, &mut plain_lanes);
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
    sharded_fixture(&tx, gas_limit)
}

fn sharded_fixture(tx: &[u8], gas_limit: u64) -> Vec<Vec<u8>> {
    sharded_fixture_until(tx, gas_limit, 4)
}

fn sharded_fixture_until(tx: &[u8], gas_limit: u64, expiry: u64) -> Vec<Vec<u8>> {
    let params = SendParams {
        variant: Variant::Rateless,
        nonce: 1,
        expiry,
        fee_per_byte: 0,
        gas_limit,
        bounty: 0,
        symbol_len: 64,
        decode_threshold: 6,
        symbols_per_lane: 2,
        lanes: &[lane_key(1), lane_key(2), lane_key(3)],
        sigma: [9; 32],
    };
    build_bundles(&SigningKey::from_bytes(&[8; 32]), &params, tx)
        .unwrap()
        .1
        .into_iter()
        .map(|b| b.encode())
        .collect()
}

// Rebuild both the ledger and the accumulator before every road. A retry
// must come from committed state, even on a road with no incoming bytes.
fn restored_road(
    network: &Network,
    state: &mut FlatState,
    tip: &mut Tip,
    block: Block,
    expected: &[(usize, &[u8])],
) {
    let height = block.height;
    *state = FlatState::from_entries(state.entries());
    let mut acc = restore_sedna(network, state, height).unwrap();
    let mut lanes = block
        .txs
        .iter()
        .map(|raw| {
            let lane = if raw.first() == Some(&BUNDLE_TYPE_BYTE) {
                Bundle::decode(raw).unwrap().lane
            } else {
                lane_key(1)
            };
            (lane_id_for(lane), 1)
        })
        .collect();
    let decoded = decode_sedna(network, block, &mut lanes, &mut acc, state, &|_| None).unwrap();
    let planned = plan(&Sequential, state, network, tip, decoded).unwrap();
    let executed = commit(state, network, tip, planned).unwrap();
    *tip = executed.tip;
    let output = executed.output;
    assert_eq!(
        output.txs,
        expected.iter().map(|&(pos, _)| pos).collect::<Vec<_>>(),
        "road {height}"
    );
    assert_eq!(output.receipts.len(), expected.len(), "road {height}");
    for (i, (receipt, &(_, raw))) in output.receipts.iter().zip(expected).enumerate() {
        assert!(receipt.status);
        assert_eq!(receipt.tx_index, i as u64);
        assert_eq!(receipt.tx_hash, alloy_primitives::keccak256(raw).0);
    }
}

#[test]
fn reconstructed_nonce_gap_survives_restore_and_either_predecessor_route() {
    let network = active_network(42_000);
    let signer = SecpSigningKey::from_slice(&[1; 32]).unwrap();
    let first = sign_eip1559(&signer, network.evm.chain_id, 0, 1_000_000_000);
    let early = sign_eip1559(&signer, network.evm.chain_id, 1, 10_000_000_000);
    let bundles = sharded_fixture(&early, 21_000);
    for predecessor in [vec![first.clone()], sharded_fixture(&first, 21_000)] {
        let mut state = funded_senders(&network);
        let mut tip = Tip::default();
        let mut apply = |block, expected: &[(usize, &[u8])]| {
            restored_road(&network, &mut state, &mut tip, block, expected)
        };
        apply(road(1, bundles.clone()), &[]);
        apply(road(2, predecessor), &[(0, &first)]);
        apply(road(3, vec![]), &[(0, &early)]);
        apply(road(4, bundles.clone()), &[]);
        assert_eq!(state.balance(&[0xab; 20]).unwrap(), U256::from(2));
    }
}

#[test]
fn ordinary_duplicate_cannot_hide_a_reconstructed_nonce_gap_or_consume_retry_gas() {
    let network = active_network(21_000);
    let signer = SecpSigningKey::from_slice(&[1; 32]).unwrap();
    let first = sign_eip1559(&signer, network.evm.chain_id, 0, 1_000_000_000);
    let early = sign_eip1559(&signer, network.evm.chain_id, 1, 10_000_000_000);
    let mut mixed = vec![early.clone()];
    mixed.extend(sharded_fixture(&early, 21_000));
    let mut state = funded_senders(&network);
    let mut tip = Tip::default();
    let mut apply = |block, expected: &[(usize, &[u8])]| {
        restored_road(&network, &mut state, &mut tip, block, expected)
    };
    apply(road(1, mixed), &[]);
    apply(road(2, vec![first.clone()]), &[(0, &first)]);
    // A stale plain copy takes no gas. Leave the retry its full 21k.
    apply(road(3, vec![first]), &[(1, &early)]);
    apply(road(4, vec![]), &[]);
}

#[test]
fn new_envelope_can_replace_the_same_waiting_transaction_on_its_expiry_road() {
    let network = active_network(21_000);
    let signer = SecpSigningKey::from_slice(&[1; 32]).unwrap();
    let first = sign_eip1559(&signer, network.evm.chain_id, 0, 1_000_000_000);
    let early = sign_eip1559(&signer, network.evm.chain_id, 1, 10_000_000_000);
    let mut state = funded_senders(&network);
    let mut tip = Tip::default();
    let mut apply = |block, expected: &[(usize, &[u8])]| {
        restored_road(&network, &mut state, &mut tip, block, expected)
    };
    apply(road(1, sharded_fixture_until(&early, 21_000, 2)), &[]);
    apply(road(2, sharded_fixture_until(&early, 21_000, 5)), &[]);
    apply(road(3, vec![first.clone()]), &[(0, &first)]);
    apply(road(4, vec![]), &[(0, &early)]);
    apply(road(5, vec![]), &[]);
    assert_eq!(state.balance(&[0xab; 20]).unwrap(), U256::from(2));
}

#[test]
fn reverse_nonce_run_drains_after_fresh_solves_in_parent_nonce_order() {
    let network = active_network(21_000);
    let signer = SecpSigningKey::from_slice(&[1; 32]).unwrap();
    let sign = |nonce| sign_eip1559(&signer, network.evm.chain_id, nonce, 10_000_000_000);
    let (zero, one, two) = (sign(0), sign(1), sign(2));
    let other = SecpSigningKey::from_slice(&[2; 32]).unwrap();
    let fresh = sign_eip1559(&other, network.evm.chain_id, 0, 1_000_000_000);
    let mut state = funded_senders(&network);
    let mut tip = Tip::default();
    let mut apply = |block, expected: &[(usize, &[u8])]| {
        restored_road(&network, &mut state, &mut tip, block, expected)
    };
    apply(road(1, sharded_fixture_until(&two, 21_000, 6)), &[]);
    apply(road(2, sharded_fixture_until(&one, 21_000, 6)), &[]);
    apply(road(3, vec![zero.clone()]), &[(0, &zero)]);
    // Fresh reconstruction consumes this road, even though the waiting bid
    // pays a higher tip. Never let the earlier arrival of nonce 2 block 1.
    apply(road(4, sharded_fixture(&fresh, 21_000)), &[(0, &fresh)]);
    apply(road(5, vec![]), &[(0, &one)]);
    apply(road(6, vec![]), &[(0, &two)]);
    apply(road(7, vec![]), &[]);
    assert_eq!(state.balance(&[0xab; 20]).unwrap(), U256::from(4));
}

#[test]
fn only_the_waiting_microbatch_member_reenters_sip6() {
    let network = active_network(42_000);
    let transfer = |key, nonce, fee| {
        let signer = SecpSigningKey::from_slice(&[key; 32]).unwrap();
        sign_eip1559(&signer, network.evm.chain_id, nonce, fee)
    };
    let early = transfer(1, 1, 10_000_000_000);
    let ready = transfer(2, 0, 1_000_000_000);
    let first = transfer(1, 0, 1_000_000_000);
    let plain = transfer(3, 0, 1_000_000_000);
    let payload = encode_microbatch(&[(&early, 21_000), (&ready, 21_000)]).unwrap();
    let bundles = sharded_fixture(&payload, 42_000);
    let mut state = funded_senders(&network);
    let mut tip = Tip::default();
    let mut apply = |block, expected: &[(usize, &[u8])]| {
        restored_road(&network, &mut state, &mut tip, block, expected)
    };
    apply(road(1, bundles.clone()), &[(1, &ready)]);
    apply(road(2, vec![first.clone()]), &[(0, &first)]);
    // Only 21k remains. The retry follows the plain bytes in the cut but
    // has a higher tip and executes first.
    apply(road(3, vec![plain.clone()]), &[(1, &early), (0, &plain)]);
    apply(road(4, bundles), &[]);
    assert_eq!(state.balance(&[0xab; 20]).unwrap(), U256::from(4));
}

#[test]
fn retry_waits_for_ordinary_headroom_only_through_signed_expiry() {
    let network = active_network(21_000);
    let signer = SecpSigningKey::from_slice(&[1; 32]).unwrap();
    let other = SecpSigningKey::from_slice(&[2; 32]).unwrap();
    let first = sign_eip1559(&signer, network.evm.chain_id, 0, 1_000_000_000);
    let early = sign_eip1559(&signer, network.evm.chain_id, 1, 10_000_000_000);
    let plain = sign_eip1559(&other, network.evm.chain_id, 0, 1_000_000_000);
    for full_at_expiry in [false, true] {
        let mut state = funded_senders(&network);
        let mut tip = Tip::default();
        let mut apply = |block, expected: &[(usize, &[u8])]| {
            restored_road(&network, &mut state, &mut tip, block, expected)
        };
        apply(road(1, sharded_fixture_until(&early, 21_000, 3)), &[]);
        apply(road(2, vec![first.clone()]), &[(0, &first)]);
        if full_at_expiry {
            apply(road(3, vec![plain.clone()]), &[(0, &plain)]);
        } else {
            apply(road(3, vec![]), &[(0, &early)]);
        }
        // A protected turn cannot resurrect an expired retry.
        apply(road(4, vec![]), &[]);
    }
}

#[test]
fn full_road_microbatch_progresses_under_sustained_higher_plain_bids() {
    let network = active_network(42_000);
    let cid = network.evm.chain_id;
    let sender = SecpSigningKey::from_slice(&[1; 32]).unwrap();
    let other = SecpSigningKey::from_slice(&[2; 32]).unwrap();
    let first = sign_eip1559(&sender, cid, 0, 1_000_000_000);
    let second = sign_eip1559(&sender, cid, 1, 2_000_000_000);
    let payload = encode_microbatch(&[(&second, 21_000), (&first, 21_000)]).unwrap();
    let plain = |nonce| sign_eip1559(&other, cid, nonce, 10_000_000_000);
    let mut state = funded_senders(&network);
    let mut tip = Tip::default();
    let mut apply = |block, expected: &[(usize, &[u8])]| {
        restored_road(&network, &mut state, &mut tip, block, expected)
    };
    for height in 1..=3 {
        let nonce = (height - 1) * 2;
        let (a, b) = (plain(nonce), plain(nonce + 1));
        let mut raw = vec![a.clone(), b.clone()];
        if height == 1 {
            raw.extend(sharded_fixture(&payload, 42_000));
        }
        apply(road(height, raw), &[(0, &a), (1, &b)]);
    }
    // At expiry the entire payload fits, with both members in nonce order.
    let (a, b) = (plain(6), plain(7));
    apply(
        road(4, vec![a.clone(), b.clone()]),
        &[(3, &first), (2, &second)],
    );
    apply(road(5, vec![a.clone(), b.clone()]), &[(0, &a), (1, &b)]);
}

#[test]
fn retry_progresses_against_both_fresh_and_ordinary_traffic() {
    let network = active_network(21_000);
    let transfer = |key, nonce, fee| {
        let signer = SecpSigningKey::from_slice(&[key; 32]).unwrap();
        sign_eip1559(&signer, network.evm.chain_id, nonce, fee)
    };
    let first = transfer(1, 0, 1_000_000_000);
    let retry = transfer(1, 1, 1_000_000_000);
    let fresh = transfer(2, 0, 5_000_000_000);
    let next = transfer(2, 1, 5_000_000_000);
    let plain = |nonce| transfer(3, nonce, 10_000_000_000);
    for mixed in [true, false] {
        let mut state = funded_senders(&network);
        let mut tip = Tip::default();
        let mut apply = |block, expected: &[(usize, &[u8])]| {
            restored_road(&network, &mut state, &mut tip, block, expected)
        };
        apply(road(1, sharded_fixture_until(&retry, 21_000, 8)), &[]);
        apply(road(2, vec![first.clone()]), &[(0, &first)]);
        let tx = plain(0);
        apply(road(3, vec![tx.clone()]), &[(0, &tx)]);
        let mut raw = vec![plain(1)];
        raw.extend(sharded_fixture(&fresh, 21_000));
        apply(road(4, raw), &[(1, &fresh)]);
        for nonce in 1..=3 {
            let tx = plain(nonce);
            apply(road(nonce + 4, vec![tx.clone()]), &[(0, &tx)]);
        }
        // Road 8 gives the waiting retry first claim, even on a shard-only road.
        let mut raw = sharded_fixture_until(&next, 21_000, 9);
        if mixed {
            raw.push(plain(4));
        }
        apply(road(8, raw), &[(usize::from(mixed), &retry)]);
        apply(road(9, vec![]), &[(0, &next)]);
    }
}

#[test]
fn protected_member_keeps_its_plain_predecessor_and_duplicate_position() {
    let network = active_network(42_000);
    let cid = network.evm.chain_id;
    let sender = SecpSigningKey::from_slice(&[1; 32]).unwrap();
    let other = SecpSigningKey::from_slice(&[2; 32]).unwrap();
    let first = sign_eip1559(&sender, cid, 0, 1_000_000_000);
    let second = sign_eip1559(&sender, cid, 1, 2_000_000_000);
    let high = sign_eip1559(&other, cid, 0, 10_000_000_000);
    let mut state = funded_senders(&network);
    let mut tip = Tip::default();
    for height in 1..=3 {
        restored_road(&network, &mut state, &mut tip, road(height, vec![]), &[]);
    }
    let mut raw = vec![high, second.clone(), first.clone()];
    raw.extend(sharded_fixture(&second, 21_000));
    restored_road(
        &network,
        &mut state,
        &mut tip,
        road(4, raw),
        &[(2, &first), (1, &second)],
    );
}

#[test]
fn protected_successor_uses_spare_gas_or_retries_after_its_plain_predecessor() {
    for limit in [21_000, 42_000] {
        let network = active_network(limit);
        let sender = SecpSigningKey::from_slice(&[1; 32]).unwrap();
        let first = sign_eip1559(&sender, network.evm.chain_id, 0, 1_000_000_000);
        let second = sign_eip1559(&sender, network.evm.chain_id, 1, 2_000_000_000);
        let mut state = funded_senders(&network);
        let mut tip = Tip::default();
        let mut apply = |block, expected: &[(usize, &[u8])]| {
            restored_road(&network, &mut state, &mut tip, block, expected)
        };
        for height in 1..=3 {
            apply(road(height, vec![]), &[]);
        }
        let mut raw = vec![first.clone()];
        raw.extend(sharded_fixture_until(&second, 21_000, 5));
        if limit == 21_000 {
            apply(road(4, raw), &[(0, &first)]);
            apply(road(5, vec![]), &[(0, &second)]);
        } else {
            apply(road(4, raw), &[(0, &first), (1, &second)]);
            apply(road(5, vec![]), &[]);
        }
    }
}

#[test]
fn unused_sedna_gas_returns_to_ordinary_traffic_on_the_same_road() {
    let network = active_network(42_000);
    let cid = network.evm.chain_id;
    let sender = SecpSigningKey::from_slice(&[1; 32]).unwrap();
    let other = SecpSigningKey::from_slice(&[2; 32]).unwrap();
    let plain = sign_eip1559(&other, cid, 0, 10_000_000_000);
    let mut state = funded_senders(&network);
    let mut tip = Tip::default();
    for height in 1..=3 {
        restored_road(&network, &mut state, &mut tip, road(height, vec![]), &[]);
    }
    // With no contention, SIP-6 keeps the higher bid first. With a full
    // reservation, the protected transfer runs first and uses only 21k.
    for gas in [21_000, 42_000] {
        let tx = sign_eip1559_with_gas(&sender, cid, 0, 1_000_000_000, gas);
        let mut raw = vec![vec![2], plain.clone()];
        raw.extend(sharded_fixture(&tx, gas));
        let mut expected = [(1, plain.as_slice()), (2, tx.as_slice())];
        if gas == 42_000 {
            expected.reverse();
        }
        let mut parent = tip;
        restored_road(
            &network,
            &mut state.clone(),
            &mut parent,
            road(4, raw),
            &expected,
        );
    }
}

#[test]
fn only_accepted_plain_transactions_reduce_deferred_headroom() {
    let network = active_network(6 * 21_000);
    let mut acc = Accumulator::with_decode_budget(1);
    let mut bundles = fixture_for(&network, 21_000, 1);
    bundles.extend(fixture_for(&network, 21_000, 2));
    let mut lanes = (1..=3)
        .cycle()
        .take(6)
        .map(|i| (lane_id_for(lane_key(i)), 1))
        .collect();
    let duplicate = bundles[0].clone();
    let repairs = fixture_for(&network, 50_000, 4);
    let mut state = funded_senders(&network);
    let first = decode_sedna(
        &network,
        road(1, bundles),
        &mut lanes,
        &mut acc,
        &state,
        &|_| None,
    )
    .unwrap();
    assert_eq!(first.txs().len(), 1);
    assert!(acc.has_deferred());
    let mut tip = Tip::default();
    let first = plan(&Sequential, &state, &network, &tip, first).unwrap();
    tip = commit(&mut state, &network, &tip, first).unwrap().tip;

    let signer = SecpSigningKey::from_slice(&[3; 32]).unwrap();
    let transfer = |nonce| sign_eip1559(&signer, network.evm.chain_id, nonce, 1_000_000_000);
    // Only an accepted ordinary transaction can consume the final 21k.
    // The partial bundle advertises 50k but has no completed payload.
    for (last, deferred) in [
        (transfer(5), true),
        (repairs[0].clone(), false),
        (duplicate, false),
        (vec![0x02], false),
        (vec![BUNDLE_TYPE_BYTE], false),
        (repairs[1].clone(), false), // wrong lane
    ] {
        let mut replay = restore_sedna(&network, &state, 2).unwrap();
        let mut raw: Vec<_> = (0..5).map(transfer).collect();
        raw.push(last);
        let decoded = decode_sedna(
            &network,
            road(2, raw),
            &mut vec![(lane_id_for(lane_key(1)), 6)],
            &mut replay,
            &state,
            &|_| None,
        )
        .unwrap();
        assert_eq!(replay.has_deferred(), deferred);
        assert_eq!(decoded.txs().len(), 6);
        let tip = if deferred {
            1_000_000_000u128
        } else {
            10_000_000_000u128
        };
        assert_eq!(decoded.txs()[5].tip_cap(), Some(U256::from(tip)));
    }

    // A second lane replicates the last transfer and a third submits a
    // competing bid. SIP-6 can execute only one of the three at nonce 4.
    let mut replay = restore_sedna(&network, &state, 2).unwrap();
    let mut raw: Vec<_> = (0..5).map(transfer).collect();
    raw.push(transfer(4));
    raw.push(sign_eip1559(
        &signer,
        network.evm.chain_id,
        4,
        2_000_000_000,
    ));
    let mut lanes = vec![
        (lane_id_for(lane_key(1)), 5),
        (lane_id_for(lane_key(2)), 1),
        (lane_id_for(lane_key(3)), 1),
    ];
    let decoded = decode_sedna(
        &network,
        road(2, raw),
        &mut lanes,
        &mut replay,
        &state,
        &|_| None,
    )
    .unwrap();
    assert!(!replay.has_deferred());
    assert_eq!(decoded.txs().len(), 8);
    let mut fork = FlatState::from_entries(state.entries());
    let planned = plan(&Sequential, &fork, &network, &tip, decoded).unwrap();
    let executed = commit(&mut fork, &network, &tip, planned).unwrap();
    assert_eq!(executed.output.receipts.len(), 6);

    // The deferred high-tip transaction cannot take a slot from ordinary
    // transfers on road 2. Road 3 has exactly one transfer's worth of gas left.
    for (height, start, count) in [(2, 0, 6), (3, 6, 5)] {
        let mut plain: Vec<_> = (start..start + count).map(transfer).collect();
        if height == 3 {
            // The parent has executed nonce 0 and the cut lacks nonce 11.
            // Neither a replay nor a future nonce can take the remaining slot.
            plain.extend([transfer(0), transfer(12)]);
        }
        let mut lanes = vec![
            (lane_id_for(lane_key(1)), 1),
            (lane_id_for(lane_key(2)), plain.len() - 1),
        ];
        let decoded = decode_sedna(
            &network,
            road(height, plain.clone()),
            &mut lanes,
            &mut acc,
            &state,
            &|_| None,
        )
        .unwrap();
        assert!(decoded.block().txs.starts_with(&plain));
        assert_eq!(decoded.txs().len(), plain.len() + usize::from(height == 3));
        let next = plan(&Sequential, &state, &network, &tip, decoded).unwrap();
        let executed = commit(&mut state, &network, &tip, next).unwrap();
        assert_eq!(executed.output.receipts.len(), 6);
        tip = executed.tip;
        acc = restore_sedna(&network, &state, height + 1).unwrap();
        assert_eq!(acc.has_deferred(), height == 2);
    }
}

#[test]
fn fresh_completion_waits_when_plain_transactions_fill_the_road() {
    let network = active_network(21_000);
    let signer = SecpSigningKey::from_slice(&[3; 32]).unwrap();
    let plain = sign_eip1559(&signer, network.evm.chain_id, 0, 1_000_000_000);
    let mut acc = Accumulator::new();
    let mut raw = vec![plain.clone()];
    raw.extend(fixture(&network, 21_000));
    let state = funded_senders(&network);
    let mut lanes = vec![
        (lane_id_for(lane_key(1)), 2),
        (lane_id_for(lane_key(2)), 1),
        (lane_id_for(lane_key(3)), 1),
    ];
    let decoded = decode_sedna(
        &network,
        road(1, raw),
        &mut lanes,
        &mut acc,
        &state,
        &|_| None,
    )
    .unwrap();
    assert_eq!(decoded.block().txs, vec![plain]);
    assert!(acc.has_deferred());
    let next = decode_sedna(
        &network,
        road(2, vec![]),
        &mut vec![],
        &mut acc,
        &state,
        &|_| None,
    )
    .unwrap();
    assert_eq!(next.txs().len(), 1);
    assert!(!acc.has_deferred());
}

#[test]
fn sharded_completion_waits_for_full_gas_and_charges_only_on_execution() {
    let network = active_network(84_000);
    let cid = network.evm.chain_id;
    let sender = SecpSigningKey::from_slice(&[1; 32]).unwrap();
    let gas = 63_000;
    let tx = sign_eip1559_with_gas(&sender, cid, 0, 10_000_000_000, gas);
    let mut bundles = sharded_fixture(&tx, gas);
    let mut state = funded_senders(&network);
    let last = bundles.pop().unwrap();
    let account = decode_block(std::slice::from_ref(&tx), &network.evm).txs[0].sender;
    assert!(gas > MAX_GAS_PER_BYTE * last.len() as u64);
    assert_eq!(Bundle::decode(&last).unwrap().gas_reservation(), 21_000);

    let other = SecpSigningKey::from_slice(&[2; 32]).unwrap();
    let plain = |nonce| sign_eip1559(&other, cid, nonce, 1_000_000_000);
    let lane = |i| lane_id_for(lane_key(i));
    // Road 2 has 21,000 gas left for the final share. After a restart,
    // road 3 has exactly 63,000 left for the reconstructed transaction.
    let finish = vec![plain(0), plain(1), plain(2), last];
    let mut acc = Accumulator::new();
    let mut tip = Tip::default();
    let mut balance = U256::from(FUNDING);
    for (height, raw, mut lanes, receipts) in [
        (1, bundles, vec![(lane(1), 1), (lane(2), 1)], 0),
        (2, finish, vec![(lane(3), 4)], 3),
        (3, vec![plain(3)], vec![(lane(3), 1)], 2),
        (4, vec![], vec![], 0),
    ] {
        let decoded = decode_sedna(
            &network,
            road(height, raw),
            &mut lanes,
            &mut acc,
            &state,
            &|_| None,
        )
        .unwrap();
        assert_eq!(decoded.txs().len(), receipts);
        if height == 3 {
            assert_eq!(decoded.block().txs[1], tx);
        }
        let next = plan(&Sequential, &state, &network, &tip, decoded).unwrap();
        let executed = commit(&mut state, &network, &tip, next).unwrap();
        assert_eq!(executed.output.receipts.len(), receipts);
        if height == 3 {
            let receipt = executed
                .output
                .receipts
                .iter()
                .find(|r| r.sender == account)
                .unwrap();
            assert!(receipt.status);
            balance -= U256::ONE + U256::from(receipt.gas_used) * receipt.effective_gas_price;
        }
        assert_eq!(state.balance(&account).unwrap(), balance);
        tip = executed.tip;
        acc = restore_sedna(&network, &state, height + 1).unwrap();
        assert_eq!(acc.has_deferred(), height == 2);
    }
}

#[test]
fn microbatch_reserves_full_gas_then_orders_each_member_after_restart() {
    let network = active_network(42_000);
    let transfer = |key, tip| {
        let sk = SecpSigningKey::from_slice(&[key; 32]).unwrap();
        sign_eip1559(&sk, network.evm.chain_id, 0, tip)
    };
    let low = transfer(1, 1_000_000_000);
    let high = transfer(2, 10_000_000_000);
    let plain = transfer(3, 5_000_000_000);
    let payload = encode_microbatch(&[(&low, 21_000), (&high, 21_000)]).unwrap();
    let mut txs = vec![plain.clone()];
    txs.extend(sharded_fixture(&payload, 42_000));

    let mut state = funded_senders(&network);
    let mut acc = Accumulator::new();
    let mut lanes = vec![
        (lane_id_for(lane_key(1)), 2),
        (lane_id_for(lane_key(2)), 1),
        (lane_id_for(lane_key(3)), 1),
    ];
    let first = decode_sedna(
        &network,
        road(1, txs),
        &mut lanes,
        &mut acc,
        &state,
        &|_| None,
    )
    .unwrap();
    // One member could fit, but the committed reservation covers both.
    assert_eq!(first.block().txs, [plain]);
    assert!(acc.has_deferred());
    let tip = Tip::default();
    let first = plan(&Sequential, &state, &network, &tip, first).unwrap();
    let tip = commit(&mut state, &network, &tip, first).unwrap().tip;

    let mut acc = restore_sedna(&network, &state, 2).unwrap();
    let mut lanes = Vec::new();
    let second = decode_sedna(
        &network,
        road(2, vec![]),
        &mut lanes,
        &mut acc,
        &state,
        &|_| None,
    )
    .unwrap();
    assert_eq!(lanes, [(LaneId::default(), 2)]);
    assert_eq!(second.block().txs, [low, high]);
    assert!(!acc.has_deferred());
    let next = plan(&Sequential, &state, &network, &tip, second).unwrap();
    let executed = commit(&mut state, &network, &tip, next).unwrap();
    assert_eq!(executed.output.txs, [1, 0]);
    assert_eq!(executed.output.receipts.len(), 2);
    assert_eq!(executed.output.gas_used, 42_000);
    assert_eq!(state.balance(&[0xab; 20]).unwrap(), U256::from(3));
}

#[test]
fn parallel_expansion_keeps_payload_and_member_order_across_bad_frames() {
    let network = active_network(30_000_000);
    let signer = SecpSigningKey::from_slice(&[1; 32]).unwrap();
    let transfer = |nonce| sign_eip1559(&signer, network.evm.chain_id, nonce, 1_000_000_000);
    let mut by_id = std::collections::BTreeMap::new();
    let mut wires = vec![transfer(0)];
    let mut lanes = vec![(lane_id_for(lane_key(4)), 1)];
    // Include a partial final worker chunk and frames that fail after the first member.
    for i in 0..19 {
        let a = transfer(2 * i + 1);
        let b = transfer(2 * i + 2);
        let (payload, gas, expected) = if i % 3 == 0 {
            (a.clone(), 21_000, vec![a])
        } else {
            let mut frame = encode_microbatch(&[(&a, 21_000), (&b, 21_000)]).unwrap();
            if i % 3 == 1 {
                frame.pop();
                (frame, 42_000, Vec::new())
            } else {
                (frame, 42_000, vec![a, b])
            }
        };
        let group = sharded_fixture(&payload, gas);
        let id = Bundle::decode(&group[0]).unwrap().tx_id;
        assert!(by_id.insert(id, expected).is_none());
        lanes.extend((1..=3).map(|i| (lane_id_for(lane_key(i)), 1)));
        wires.extend(group);
    }
    let mut acc = Accumulator::new();
    let decoded = decode_sedna(
        &network,
        road(1, wires),
        &mut lanes,
        &mut acc,
        &funded_senders(&network),
        &|_| None,
    )
    .unwrap();
    let mut expected = vec![transfer(0)];
    expected.extend(by_id.into_values().flatten());
    assert_eq!(decoded.block().txs, expected);
    assert_eq!(lanes.last(), Some(&(LaneId::default(), expected.len() - 1)));
    assert_eq!(decoded.txs().len(), expected.len());
    assert_eq!(acc.pending_count(), 0);
}

#[test]
fn malformed_microbatches_do_not_leak_a_prefix_or_shift_an_ordinary_transaction() {
    let network = active_network(30_000_000);
    let signer = SecpSigningKey::from_slice(&[1; 32]).unwrap();
    let transfer = |nonce| sign_eip1559(&signer, network.evm.chain_id, nonce, 1_000_000_000);
    let payload = encode_microbatch(&[(&transfer(1), 21_000), (&transfer(2), 21_000)]).unwrap();
    let truncated = &payload[..payload.len() - 1];
    for (bytes, gas) in [
        (truncated, 42_000),
        (&payload[..], 41_999),
        (&payload[..], 42_001),
    ] {
        let mut txs = sharded_fixture(bytes, gas);
        txs.insert(1, transfer(0));
        let mut lanes = vec![
            (lane_id_for(lane_key(1)), 2),
            (lane_id_for(lane_key(2)), 1),
            (lane_id_for(lane_key(3)), 1),
        ];
        let mut state = funded_senders(&network);
        let mut acc = Accumulator::new();
        let decoded = decode_sedna(
            &network,
            road(1, txs),
            &mut lanes,
            &mut acc,
            &state,
            &|_| None,
        )
        .unwrap();
        assert_eq!(decoded.block().txs, [transfer(0)]);
        assert_eq!(lanes.iter().map(|(_, n)| *n).sum::<usize>(), 1);
        assert_eq!(acc.pending_count(), 0);
        let tip = Tip::default();
        let prepared = plan(&Sequential, &state, &network, &tip, decoded).unwrap();
        let executed = commit(&mut state, &network, &tip, prepared).unwrap();
        assert_eq!(executed.output.txs, [0]);
        assert_eq!(executed.output.gas_used, 21_000);
        assert_eq!(state.balance(&[0xab; 20]).unwrap(), U256::ONE);
    }
}

#[test]
fn dropped_positions_include_invalid_plain_and_reconstructed_transactions() {
    let network = active_network(100_000);
    let signer = SecpSigningKey::from_slice(&[3; 32]).unwrap();
    let transfer = |nonce| sign_eip1559(&signer, network.evm.chain_id, nonce, 1_000_000_000);
    let block = road(1, vec![vec![2], transfer(0)]);
    let decoded = axion_giga::block::decode_with(&network, block, &|_| None).with_sedna_members(
        &network,
        &|_| None,
        vec![],
        [
            (vec![2], 21_000, 1),
            (transfer(1), 20_999, 1),
            (transfer(2), 21_000, 1),
        ]
        .into_iter(),
        Some(16_001),
    );
    assert_eq!(decoded.block().txs.len(), 5);
    assert_eq!(
        decoded
            .dropped()
            .iter()
            .map(|d| d.index)
            .collect::<Vec<_>>(),
        [0, 2, 3]
    );
    assert_eq!(
        decoded
            .txs()
            .iter()
            .map(|tx| tx.nonce())
            .collect::<Vec<_>>(),
        [0, 2]
    );
}

#[test]
fn shard_positions_do_not_reserve_plain_transaction_storage() {
    let network = active_network(30_000_000);
    let state = funded_senders(&network);
    let wire = fixture(&network, 21_000).remove(0);
    let lane = lane_id_for(lane_key(1));
    let signer = SecpSigningKey::from_slice(&[3; 32]).unwrap();
    let transfer = |nonce| sign_eip1559(&signer, network.evm.chain_id, nonce, 1_000_000_000);

    // Repeated copies count at every position but leave the payload incomplete.
    const SHARDS: usize = 256;
    for mixed in [false, true] {
        let mut txs = vec![wire.clone(); SHARDS];
        let mut lanes = vec![(lane.clone(), SHARDS)];
        let mut plain = Vec::new();
        if mixed {
            // One ordinary row inside the lane and one past its declared end.
            txs.insert(SHARDS / 2, transfer(0));
            lanes[0].1 += 1;
            txs.push(transfer(1));
            plain.push(txs[SHARDS / 2].as_ptr());
            plain.push(txs.last().unwrap().as_ptr());
        }
        let (decoded, outcome) = resolve_sedna_road(
            &network,
            road(1, txs),
            &mut lanes,
            &mut Accumulator::new(),
            &state,
            &|_| None,
        )
        .unwrap();
        assert_eq!(outcome.verified_bundles, SHARDS);
        assert!(outcome.decoded.is_empty());
        let kept = decoded.into_txs();
        assert!(kept.iter().map(Vec::as_ptr).eq(plain));
        if mixed {
            assert_eq!(lanes, [(lane.clone(), 1), (LaneId::default(), 1)]);
            assert!(kept.capacity() < SHARDS);
        } else {
            assert_eq!(lanes, [(lane.clone(), 0)]);
            assert_eq!(kept.capacity(), 0);
        }
    }
}

#[test]
fn sedna_rejects_wrong_or_missing_lane_metadata_without_shifting_plain_txs() {
    let network = active_network(30_000_000);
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
        let mut acc = Accumulator::new();
        let mut block = road(1, vec![bundles[0].clone()]);
        let out = resolve_fixture(&mut acc, &mut block, &mut lanes);
        assert_eq!(out.dropped_invalid, 1);
        assert_eq!(out.verified_bundles, 0);
        assert_eq!(acc.pending_count(), 0);
        assert!(block.txs.is_empty());
    }

    // The last bundle is outside the lane's count, despite addressing it.
    let mut acc = Accumulator::new();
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
    let out = resolve_fixture(&mut acc, &mut block, &mut lanes);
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
fn preparing_the_next_cut_keeps_mixed_gas_and_checkpoint_order() {
    use axion_pipeline::decoding::prepare_sedna;

    let network = active_network(21_000);
    let bundles = fixture(&network, 21_000);
    let other = SecpSigningKey::from_slice(&[2; 32]).unwrap();
    let plain = sign_eip1559(&other, network.evm.chain_id, 0, 1_000_000_000);
    let cache = axion_sedna::IngressCache::default();
    cache.remember(
        Bundle::decode(&bundles[2])
            .unwrap()
            .verify_for_admission()
            .unwrap(),
    );
    let lane = |i, n| (lane_id_for(lane_key(i)), n);
    let inputs = [
        (road(1, bundles[..2].to_vec()), vec![lane(1, 1), lane(2, 1)]),
        (
            road(
                2,
                vec![
                    bundles[2].clone(),
                    plain,
                    vec![BUNDLE_TYPE_BYTE],
                    bundles[2].clone(),
                ],
            ),
            vec![lane(3, 4)],
        ),
        (road(3, vec![]), vec![]),
    ];
    // Prepare the completion before its earlier rows have entered the
    // accumulator. Its gas decision must still see the applied parent.
    let mut prepared = inputs.iter().map(|(block, lanes)| {
        prepare_sedna(&network, block.clone(), lanes.clone(), &cache, &|_| None)
    });
    let mut next = prepared.next();
    let mut state = funded_senders(&network);
    let mut cold = state.clone();
    let mut tip = Tip::default();
    let mut live_acc = Accumulator::new();
    let mut cold_acc = Accumulator::new();
    for (block, lanes) in &inputs {
        let current = next.take().unwrap();
        next = prepared.next();
        let live = current
            .finish(&network, &mut live_acc, &state, &|_| None)
            .unwrap();
        let reference = decode_sedna(
            &network,
            block.clone(),
            &mut lanes.clone(),
            &mut cold_acc,
            &cold,
            &|_| None,
        )
        .unwrap();
        assert_eq!(live_acc.has_deferred(), block.height == 2);
        let plan_live = plan(&Sequential, &state, &network, &tip, live).unwrap();
        let plan_cold = plan(&Sequential, &cold, &network, &tip, reference).unwrap();
        let applied = commit(&mut state, &network, &tip, plan_live).unwrap();
        let expected = commit(&mut cold, &network, &tip, plan_cold).unwrap();
        assert_eq!(
            applied.output.receipts.len(),
            usize::from(block.height != 1)
        );
        assert_eq!(applied.output.receipts, expected.output.receipts);
        assert_eq!(applied.tip, expected.tip);
        assert_eq!(state.entries(), cold.entries());
        tip = applied.tip;
    }
}

#[test]
fn sedna_recovery_uses_only_applied_rows_and_preserves_app_hash() {
    let network = active_network(30_000_000);
    let bundles = fixture(&network, 21_000);
    let mut live = Accumulator::new();
    let mut state = funded_senders(&network);
    let tip = Tip::default();
    let first = decode_sedna(
        &network,
        road(1, bundles[..2].to_vec()),
        &mut vec![(lane_id_for(lane_key(1)), 1), (lane_id_for(lane_key(2)), 1)],
        &mut live,
        &state,
        &|_| None,
    )
    .unwrap();
    assert_eq!(live.pending_count(), 1);
    assert!(first.txs().is_empty());
    let one = plan(&Sequential, &state, &network, &tip, first).unwrap();
    let partial = commit(&mut state, &network, &tip, one).unwrap();
    assert!(partial.output.receipts.is_empty());
    assert_eq!(partial.output.gas_used, 0);
    assert_eq!(state.balance(&FEE_COLLECTOR).unwrap(), U256::ZERO);
    let head = partial.tip;

    let finish = |acc: &mut Accumulator, parent: &FlatState| {
        decode_sedna(
            &network,
            road(2, bundles[2..].to_vec()),
            &mut vec![(lane_id_for(lane_key(3)), 1)],
            acc,
            parent,
            &|_| None,
        )
        .unwrap()
    };
    // Road 2 has been decoded but has not been committed. Reconnecting
    // must start from the two verified bundles at the end of road 1.
    let two = plan(
        &Sequential,
        &state,
        &network,
        &head,
        finish(&mut live, &state),
    )
    .unwrap();
    assert_eq!(live.pending_count(), 0);
    let mut restored = FlatState::from_entries(state.entries());
    let mut resumed = restore_sedna(&network, &restored, 2).unwrap();
    assert_eq!(resumed.pending_count(), 1);
    let again = plan(
        &Sequential,
        &restored,
        &network,
        &head,
        finish(&mut resumed, &restored),
    )
    .unwrap();
    let continuous = commit(&mut state, &network, &head, two).unwrap();
    let restarted = commit(&mut restored, &network, &head, again).unwrap();
    assert_eq!(continuous.output.receipts.len(), 1);
    assert_eq!(continuous.output.receipts, restarted.output.receipts);
    assert_eq!(continuous.tip.app_hash, restarted.tip.app_hash);
    assert_eq!(continuous.tip, restarted.tip);
    assert_eq!(state.entries(), restored.entries());
    let sender = continuous.output.receipts[0].sender;
    let balance = state.balance(&sender).unwrap();
    let fees = state.balance(&FEE_COLLECTOR).unwrap();
    assert!(balance < U256::from(FUNDING));
    assert!(fees > U256::ZERO);

    // Replaying the same bundles after reconnect cannot cause another debit.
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
        &restored,
        &|_| None,
    )
    .unwrap();
    assert!(late.txs().is_empty());
    let three = plan(&Sequential, &restored, &network, &restarted.tip, late).unwrap();
    let replay = commit(&mut restored, &network, &restarted.tip, three).unwrap();
    assert!(replay.output.receipts.is_empty());
    assert_eq!(restored.balance(&sender).unwrap(), balance);
    assert_eq!(restored.balance(&FEE_COLLECTOR).unwrap(), fees);
    let end = resolve_fixture(&mut closed, &mut road(4, vec![]), &mut vec![]);
    assert_eq!(end.expired, 1);
    assert!(closed.take_changes().iter().all(|row| row.value.is_none()));
}

#[test]
fn sedna_requires_activation_and_a_sufficient_gas_reservation() {
    let mut network = active_network(30_000_000);
    network.sedna_height = Some(2);
    let mut acc = Accumulator::new();
    let mut lanes = vec![
        (lane_id_for(lane_key(1)), 1),
        (lane_id_for(lane_key(2)), 1),
        (lane_id_for(lane_key(3)), 1),
    ];
    let valid = fixture(&network, 21_000);
    let too_low = fixture(&network, 20_999);
    let state = funded_senders(&network);
    let early = decode_sedna(
        &network,
        road(1, valid),
        &mut lanes,
        &mut acc,
        &state,
        &|_| None,
    )
    .unwrap();
    assert_eq!(early.dropped().len(), 3);
    assert!(acc.take_changes().is_empty());
    let short = decode_sedna(
        &network,
        road(2, too_low),
        &mut lanes,
        &mut acc,
        &state,
        &|_| None,
    )
    .unwrap();
    assert!(short.txs().is_empty());
    assert_eq!(short.dropped().len(), 1);
    assert!(restore_sedna(&network, &FlatState::new(), 3).is_err());
}

#[test]
fn duplicate_and_expired_shards_cannot_cause_a_charge() {
    let network = active_network(30_000_000);
    let raw = fixture(&network, 21_000).remove(0);
    let mut state = FlatState::new();
    let mut acc = Accumulator::new();
    let decoded = decode_sedna(
        &network,
        road(1, vec![raw.clone(); 3]),
        &mut vec![(lane_id_for(lane_key(1)), 3)],
        &mut acc,
        &state,
        &|_| None,
    )
    .unwrap();
    assert!(decoded.txs().is_empty());
    assert_eq!(acc.pending_count(), 1);
    let tip = Tip::default();
    let first = plan(&Sequential, &state, &network, &tip, decoded).unwrap();
    let applied = commit(&mut state, &network, &tip, first).unwrap();
    assert!(applied.output.receipts.is_empty());
    assert_eq!(applied.output.gas_used, 0);
    assert_eq!(state.balance(&FEE_COLLECTOR).unwrap(), U256::ZERO);

    // An expired bundle cannot start a new entry.
    let mut expired = Accumulator::new();
    let (_, outcome) = resolve_sedna_road(
        &network,
        road(5, vec![raw]),
        &mut vec![(lane_id_for(lane_key(1)), 1)],
        &mut expired,
        &state,
        &|_| None,
    )
    .unwrap();
    assert_eq!(outcome.dropped_invalid, 1);
    assert_eq!(outcome.verified_bundles, 0);
    assert!(expired.take_changes().is_empty());
}

#[test]
fn unfunded_evm_sender_cannot_spend_through_sedna() {
    let network = active_network(30_000_000);
    let mut state = FlatState::new();
    let mut lanes = (1..=3).map(|i| (lane_id_for(lane_key(i)), 1)).collect();
    let decoded = decode_sedna(
        &network,
        road(1, fixture(&network, 21_000)),
        &mut lanes,
        &mut Accumulator::new(),
        &state,
        &|_| None,
    )
    .unwrap();
    assert_eq!(decoded.txs().len(), 1);
    let sender = decoded.txs()[0].sender;
    let tip = Tip::default();
    let planned = plan(&Sequential, &state, &network, &tip, decoded).unwrap();
    let executed = commit(&mut state, &network, &tip, planned).unwrap();
    assert!(executed.output.receipts.is_empty());
    assert_eq!(state.balance(&[0xab; 20]).unwrap(), U256::ZERO);
    assert_eq!(state.nonce(&sender).unwrap(), 0);
    assert_eq!(state.balance(&FEE_COLLECTOR).unwrap(), U256::ZERO);
}

struct NoParentRead;
impl axion_pipeline::decoding::SednaLedger for NoParentRead {
    fn read_parent<T>(
        &self,
        _: u64,
        _: impl FnOnce(&FlatState) -> Result<T, String>,
    ) -> Result<T, String> {
        Err("unexpected Sedna parent read".into())
    }
}

#[test]
fn folded_completion_respects_retry_priority_after_a_failed_parent_read() {
    use axion_pipeline::decoding::prepare_sedna;

    let network = active_network(21_000);
    let signer = SecpSigningKey::from_slice(&[1; 32]).unwrap();
    let first = sign_eip1559(&signer, network.evm.chain_id, 0, 1_000_000_000);
    let retry = sign_eip1559(&signer, network.evm.chain_id, 1, 1_000_000_000);
    let other = SecpSigningKey::from_slice(&[2; 32]).unwrap();
    let fresh = sign_eip1559(&other, network.evm.chain_id, 0, 5_000_000_000);
    let shards = sharded_fixture_until(&fresh, 21_000, 9);
    let mut state = funded_senders(&network);
    let mut tip = Tip::default();
    for height in 1..6 {
        restored_road(&network, &mut state, &mut tip, road(height, vec![]), &[]);
    }
    // Leave a nonce gap, then make the retry due while saving four of six rows.
    let gap = road(6, sharded_fixture_until(&retry, 21_000, 8));
    restored_road(&network, &mut state, &mut tip, gap, &[]);
    let parent = road(7, vec![first.clone(), shards[0].clone(), shards[1].clone()]);
    restored_road(&network, &mut state, &mut tip, parent, &[(0, &first)]);

    let cache = axion_sedna::IngressCache::default();
    let prepare = || {
        prepare_sedna(
            &network,
            road(8, vec![shards[2].clone()]),
            vec![(lane_id_for(lane_key(3)), 1)],
            &cache,
            &|_| None,
        )
    };
    let mut reference = state.clone();
    let mut acc = restore_sedna(&network, &reference, 8).unwrap();
    let parent_error = Some("unexpected Sedna parent read");
    let pending = prepare();
    assert!(pending.needs_parent(&acc));
    let failed = pending.finish(&network, &mut acc, &NoParentRead, &|_| None);
    assert_eq!(failed.err().as_deref(), parent_error);
    assert_eq!(acc.pending_count(), 1);
    assert!(!acc.has_deferred());
    assert!(acc.take_changes().is_empty());

    // A disconnected decoder loses its speculative completion. Reconnect
    // from the applied parent and replay the same final two rows exactly once.
    let mut folded = prepare().fold(restore_sedna(&network, &state, 8).unwrap());
    folded.predecode(&network);
    let failed = folded.finish(&network, &NoParentRead, &|_| None);
    assert_eq!(failed.err().as_deref(), parent_error);
    let resumed = restore_sedna(&network, &state, 8).unwrap();
    assert_eq!(resumed.pending_count(), 1);
    assert!(!resumed.has_deferred());
    let mut folded = prepare().fold(resumed);
    folded.predecode(&network);
    let (live, resumed) = folded.finish(&network, &state, &|_| None).unwrap();
    let normal = prepare()
        .finish(&network, &mut acc, &reference, &|_| None)
        .unwrap();
    assert!(live.txs().is_empty());
    assert!(resumed.has_deferred() && acc.has_deferred());
    let a = plan(&Sequential, &state, &network, &tip, live).unwrap();
    let b = plan(&Sequential, &reference, &network, &tip, normal).unwrap();
    let applied = commit(&mut state, &network, &tip, a).unwrap();
    let expected = commit(&mut reference, &network, &tip, b).unwrap();
    assert_eq!(applied.output, expected.output);
    assert_eq!(applied.tip, expected.tip);
    assert_eq!(state.entries(), reference.entries());
    assert_eq!(applied.output.receipts.len(), 1);
    let receipt = &applied.output.receipts[0];
    assert!(receipt.status);
    assert_eq!(receipt.tx_hash, alloy_primitives::keccak256(&retry).0);
    tip = applied.tip;
    let following = road(9, vec![]);
    restored_road(&network, &mut state, &mut tip, following, &[(0, &fresh)]);
}

#[test]
fn sedna_parent_reads_require_plain_work_and_a_candidate_or_backlog() {
    let network = active_network(30_000_000);
    let mut acc = Accumulator::new();
    let junk = vec![0x7e, 0xff, 0x00];
    let mut lanes = vec![(lane_id_for(lane_key(1)), 1)];
    let (_, result) = resolve_sedna_road(
        &network,
        road(1, vec![junk]),
        &mut lanes,
        &mut acc,
        &NoParentRead,
        &|_| None,
    )
    .expect("junk 0x7e should bypass parent reads");
    assert_eq!(result.dropped_invalid, 1);
    assert_eq!(result.verified_bundles, 0);
    assert_eq!(acc.pending_count(), 0);

    // A full road leaves a transaction ready for the next gas budget.
    let raw = fixture(&network, 21_000);
    let refs: Vec<_> = (1..=3)
        .zip(&raw)
        .map(|(i, bytes)| (lane_key(i), bytes.as_slice()))
        .collect();
    acc.ingest_road_with_gas(1, &refs, 0);
    assert!(acc.has_deferred());

    // Even if all new bundles are malformed, deferred work competes with
    // valid ordinary transactions and must still consult the parent.
    let signer = SecpSigningKey::from_slice(&[3; 32]).unwrap();
    let plain = sign_eip1559(&signer, network.evm.chain_id, 0, 1_000_000_000);
    let read = resolve_sedna_road(
        &network,
        road(2, vec![plain.clone(), vec![BUNDLE_TYPE_BYTE]]),
        &mut vec![(lane_id_for(lane_key(1)), 2)],
        &mut acc,
        &NoParentRead,
        &|_| None,
    );
    assert_eq!(read.err().as_deref(), Some("unexpected Sedna parent read"));

    let partial = fixture_for(&network, 21_000, 2).remove(0);
    let (_, outcome) = resolve_sedna_road(
        &network,
        road(2, vec![vec![BUNDLE_TYPE_BYTE], partial]),
        &mut vec![(lane_id_for(lane_key(1)), 2)],
        &mut acc,
        &NoParentRead,
        &|_| None,
    )
    .unwrap();
    assert_eq!(outcome.dropped_invalid, 1);
    assert_eq!(outcome.verified_bundles, 1);
    assert_eq!(outcome.decoded.len(), 1);
    assert!(!acc.has_deferred());

    // With no backlog, a repeated malformed wire, wrong lane, bad ID and
    // unmapped wire all count individually, without reading the parent.
    let mut bad_id = Bundle::decode(&raw[0]).unwrap();
    bad_id.tx_id[0] ^= 1;
    let inputs = vec![
        plain,
        vec![BUNDLE_TYPE_BYTE],
        vec![BUNDLE_TYPE_BYTE],
        raw[1].clone(),
        bad_id.encode(),
        raw[0].clone(),
    ];
    let (decoded, outcome) = resolve_sedna_road(
        &network,
        road(4, inputs),
        &mut vec![(lane_id_for(lane_key(1)), 5)],
        &mut acc,
        &NoParentRead,
        &|_| None,
    )
    .unwrap();
    assert_eq!(decoded.txs().len(), 1);
    assert_eq!(outcome.dropped_invalid, 5);
    assert_eq!(outcome.verified_bundles, 0);
    assert_eq!(outcome.expired, 2); // Closed ID and the incomplete second payload.
    assert_eq!(acc.pending_count(), 0);
}

#[cfg(feature = "pq")]
mod pq_sedna {
    use super::*;
    use alloy_primitives::{keccak256, Bytes};
    use axion_pq::account::Key;
    use axion_pq_auth::state::{Binding, Params};
    use axion_pq_auth::tx::{Fees, PqAuthTx, KECCAK_256};
    use axion_pq_auth::{pq_address, ML_DSA_44, ML_DSA_65, REGISTRY, SOLO};
    use axion_state_layout::storage_key;
    use std::time::Instant;

    const PQ_GAS: u64 = 200_000;
    const RECIPIENT: Address = Address::repeat_byte(0xcd);

    fn sign_pq(
        alg_id: u8,
        key: &Key,
        sender: Address,
        chain_id: u64,
        nonce: u64,
        priority_fee: u128,
        gas_limit: u64,
    ) -> Vec<u8> {
        let mut tx = pq_transfer(alg_id, sender, chain_id, nonce, priority_fee, gas_limit);
        tx.pq_signature = key.sign(tx.message().as_slice()).into();
        tx.encode()
    }

    fn pq_transfer(
        alg_id: u8,
        sender: Address,
        chain_id: u64,
        nonce: u64,
        priority_fee: u128,
        gas_limit: u64,
    ) -> PqAuthTx {
        PqAuthTx {
            fees: Fees {
                chain_id,
                nonce,
                max_priority_fee_per_gas: priority_fee,
                max_fee_per_gas: priority_fee + 1_000_000_000,
                gas_limit,
            },
            to: TxKind::Call(RECIPIENT),
            value: U256::from(7),
            data: Bytes::new(),
            access_list: Default::default(),
            authorization_list: Vec::new(),
            sender,
            alg_id,
            classical_signature: Bytes::new(),
            pq_signature: Bytes::new(),
            batch: None,
            hash_id: KECCAK_256,
            leaves: Bytes::new(),
            relay: None,
        }
    }

    // Measure the engine boundary without adding timers to validator code.
    #[derive(Default)]
    struct ReplayEngine {
        inner: axion_blockstm::BlockStm,
        execution: std::sync::Mutex<Option<(Instant, Instant)>>,
    }

    impl axion_engine::Engine for ReplayEngine {
        fn execute(
            &self,
            env: &axion_engine::Env,
            txs: &[axion_evm_tx::DecodedTx],
            state: &dyn axion_engine::PreState,
            natives: &dyn axion_engine::Natives,
        ) -> Result<axion_engine::EngineOutput, axion_engine::EngineError> {
            let start = Instant::now();
            let result = self.inner.execute(env, txs, state, natives);
            let end = Instant::now();
            assert!(self
                .execution
                .lock()
                .unwrap()
                .replace((start, end))
                .is_none());
            result
        }
    }

    // The overlap benchmark permits one decoder to work ahead of apply.
    // Wait only on a real parent read, including retry-first gas accounting.
    struct ReplayParent<'a> {
        state: &'a std::sync::Mutex<FlatState>,
        next: std::cell::Cell<u64>,
        applied: std::sync::mpsc::Receiver<u64>,
    }

    impl axion_pipeline::decoding::SednaLedger for ReplayParent<'_> {
        fn read_parent<T>(
            &self,
            height: u64,
            read: impl FnOnce(&FlatState) -> Result<T, String>,
        ) -> Result<T, String> {
            while self.next.get() < height {
                let next = self.applied.recv().map_err(|e| e.to_string())?;
                self.next.set(next);
            }
            assert_eq!(self.next.get(), height);
            read(&self.state.lock().unwrap())
        }
    }

    fn on_recovery<T: Send>(pool: Option<&rayon::ThreadPool>, job: impl FnOnce() -> T + Send) -> T {
        match pool {
            Some(pool) => pool.install(job),
            None => job(),
        }
    }

    // Repeat ABBA or BAAB windows to balance changes in host load. A
    // window spanning the whole run uses only the requested starting mode.
    fn overlapping(first: bool, window: usize, cut: usize) -> bool {
        first ^ matches!((cut / window) % 4, 1 | 2)
    }

    fn replay_prepared<T: Send>(
        mut work: impl Iterator<Item = T> + Send,
        mut finish: impl FnMut(T),
        first: bool,
        window: usize,
        cuts: usize,
    ) {
        for start in (0..cuts).step_by(window) {
            let section = work.by_ref().take(window);
            if overlapping(first, window, start) {
                // A rendezvous allows one future cut to be prepared.
                std::thread::scope(|scope| {
                    let (send, receive) = std::sync::mpsc::sync_channel(0);
                    scope.spawn(move || section.for_each(|cut| send.send(cut).unwrap()));
                    receive.into_iter().for_each(&mut finish);
                });
            } else {
                section.for_each(&mut finish);
            }
        }
    }

    /// Run in two fresh processes. SEDNA_PLAIN=1 selects the control so
    /// the process-wide signature cache cannot skew the second arm.
    /// Compare the same independently signed transfers through
    /// registry lookup, authorization, EVM, seal and in-memory apply.
    /// No validator network, consensus or persistent storage. Set
    /// SEDNA_PIPELINED=1 to overlap decoding with the previous execution.
    /// SEDNA_PHASES=1 splits plan time around the engine call. Signature
    /// time sums overlapping worker intervals and is not wall time per cut.
    #[test]
    #[ignore = "release benchmark, set RAYON_NUM_THREADS explicitly"]
    fn forty_lane_execution() {
        use axion_sedna::{
            build_round_bundles_from, plan_rateless_first_round_with_wire_budget,
            DEFAULT_EXTRA_WIRE_PERCENT,
        };
        use rayon::prelude::*;

        const GAS: u64 = 160_000;
        let setting =
            |name, default: usize| std::env::var(name).map_or(default, |s| s.parse().unwrap());
        let width = setting("SEDNA_GROUP", 32);
        let groups = setting("SEDNA_GROUPS", 141);
        let expiries = setting("SEDNA_EXPIRIES", 1);
        let n = setting("SEDNA_EXEC_CUTS", 8);
        let wire_budget = u8::try_from(setting(
            "SEDNA_EXTRA_WIRE_PERCENT",
            DEFAULT_EXTRA_WIRE_PERCENT.into(),
        ))
        .unwrap();
        assert!((1..=axion_sedna::MAX_MICROBATCH).contains(&width));
        assert!((1..=axion_sedna::MAX_EXPIRY_WINDOW as usize - 31).contains(&expiries));
        assert!(groups > 0 && n > 0);
        let ordinary = setting("SEDNA_ORDINARY_TXS", 0);
        let count = groups * width + ordinary;
        let fold_ahead = setting("SEDNA_FOLD_AHEAD", 1) != 0;
        let predecode = setting("SEDNA_PREDECODE", 1) != 0;
        println!("ordinary={ordinary} fold_ahead={fold_ahead} predecode={predecode}");
        let plain = std::env::var("SEDNA_PLAIN").as_deref() == Ok("1");
        let pipelined = std::env::var("SEDNA_PIPELINED").as_deref() == Ok("1");
        // An explicit 0 or 1 keeps authentication before the parent wait
        // in both arms. Unset retains the original replay decoder.
        let lookahead = match std::env::var("SEDNA_LOOKAHEAD").as_deref() {
            Ok("0") if pipelined && !plain => Some(false),
            Ok("1") if pipelined && !plain => Some(true),
            _ => None,
        };
        let window = setting("SEDNA_LOOKAHEAD_WINDOW", n);
        assert!(window > 0 && (window == n || (lookahead.is_some() && n.is_multiple_of(window))));
        let preview_window = setting("SEDNA_PREDECODE_WINDOW", n);
        assert!(
            preview_window > 0
                && (preview_window == n
                    || (lookahead.is_some()
                        && fold_ahead
                        && window == n
                        && n.is_multiple_of(preview_window)))
        );
        let recovery = ((lookahead.is_some() || (pipelined && plain))
            && std::env::var_os("AXION_RECOVER_THREADS").is_some())
        .then(|| {
            // Match the validator's priority on both worker pools.
            rayon::ThreadPoolBuilder::new()
                .start_handler(|_| axion_pipeline::priority::bulk())
                .build_global()
                .unwrap();
            axion_pipeline::pools::recoverer(true).unwrap()
        });
        let workers = recovery.as_ref().map_or(0, |p| p.current_num_threads());
        println!("lookahead={lookahead:?} window={window} recovery_workers={workers}");
        println!(
            "group={width} groups={groups} expiries={expiries} extra_wire={wire_budget} workers={}",
            rayon::current_num_threads()
        );
        // Model the local validator admitting its lane ahead of execution.
        // The default remains a cold replay, as on a recovering node.
        let lead = std::env::var("SEDNA_ADMISSION_LEAD")
            .ok()
            .filter(|_| !plain)
            .map(|s| s.parse::<usize>().unwrap());
        let ahead = lead.unwrap_or_default();
        let ingress = lead.map(|_| std::sync::Arc::new(axion_sedna::IngressCache::default()));
        println!("admission_lead={lead:?}");
        let mut network = active_network(2_000_000_000);
        if plain {
            network.sedna_height = None;
        }
        let keys: Vec<_> = (0..count)
            .into_par_iter()
            .map(|i| {
                let key = Key::from_seed(ML_DSA_65, &keccak256(i.to_be_bytes()).0).unwrap();
                (pq_address(ML_DSA_65, &key.public()), key)
            })
            .collect();
        let bindings: Vec<_> = keys.iter().map(|(a, k)| (*a, k)).collect();
        let funded: Vec<_> = keys.iter().map(|(a, _)| *a).collect();
        let mut state = pq_state(ML_DSA_65, &bindings, &funded);
        let mut tip = Tip::default();
        let engine = ReplayEngine::default();
        let mut phases = (setting("SEDNA_PHASES", 0) != 0).then(|| Vec::with_capacity(n));
        let mut acc = Accumulator::new();
        if let Some(cache) = &ingress {
            acc = acc.with_ingress_cache(cache.clone());
        }
        let grid = &[64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768];
        let gas_limit = GAS * width as u64;
        let mut cuts = Vec::new();
        let mut admissions = Vec::new();
        for height in 1u64..=n.checked_add(ahead).unwrap() as u64 {
            let mut raw: Vec<_> = keys
                .par_iter()
                .map(|(address, key)| {
                    let mut tx = pq_transfer(
                        ML_DSA_65,
                        *address,
                        network.evm.chain_id,
                        height - 1,
                        1_000_000_000,
                        GAS,
                    );
                    tx.value = U256::ZERO;
                    tx.pq_signature = key.sign(tx.message().as_slice()).into();
                    tx.encode()
                })
                .collect();
            let mut hashes: Vec<_> = raw.iter().map(|tx| keccak256(tx).0).collect();
            hashes.sort_unstable();
            if plain {
                cuts.push((road(height, raw), Vec::new(), hashes));
                continue;
            }
            let ordinary_txs = raw.split_off(groups * width);
            let groups: Vec<_> = raw
                .par_chunks(width)
                .enumerate()
                .map(|(i, txs)| {
                    let payload = if width == 1 {
                        txs[0].clone()
                    } else {
                        let inputs: Vec<_> = txs.iter().map(|tx| (tx.as_slice(), GAS)).collect();
                        encode_microbatch(&inputs).unwrap()
                    };
                    let p = plan_rateless_first_round_with_wire_budget(
                        40,
                        13,
                        1e-4,
                        payload.len(),
                        gas_limit,
                        grid,
                        wire_budget,
                    )
                    .unwrap();
                    let lanes: Vec<_> = (0..p.lanes)
                        .map(|j| lane_key(((i + j) % 40) as u8))
                        .collect();
                    let params = SendParams {
                        variant: Variant::Rateless,
                        nonce: height - 1,
                        expiry: height + 32 + (i % expiries) as u64,
                        fee_per_byte: 0,
                        gas_limit,
                        bounty: 0,
                        symbol_len: p.symbol_len as u16,
                        decode_threshold: p.decode_threshold as u16,
                        symbols_per_lane: p.symbols_per_lane,
                        lanes: &lanes,
                        sigma: keccak256(&payload).0,
                    };
                    let sk = SigningKey::from_bytes(&keccak256(i.to_be_bytes()).0);
                    build_round_bundles_from(&sk, &params, &payload, 1)
                        .unwrap()
                        .1
                })
                .collect();
            let mut by_lane = std::collections::BTreeMap::<_, Vec<_>>::new();
            let mut proposal_gas = 0u64;
            for bundle in groups.into_iter().flatten() {
                proposal_gas += bundle.gas_reservation();
                by_lane
                    .entry(bundle.lane)
                    .or_default()
                    .push(bundle.encode());
            }
            if ingress.is_some() {
                let local = by_lane.get(&lane_key(0)).map_or(&[][..], Vec::as_slice);
                let verified: Vec<_> = local
                    .par_iter()
                    .map(|raw| {
                        axion_sedna::Bundle::decode(raw)
                            .unwrap()
                            .verify_for_admission()
                            .unwrap()
                    })
                    .collect();
                admissions.push(verified);
                // Include future admissions even for the last measured cut.
                if height > n as u64 {
                    continue;
                }
            }
            // Send these separately, using the same signed transactions in
            // the plain control. Only coded bundles enter the ingress cache.
            for (i, tx) in ordinary_txs.into_iter().enumerate() {
                by_lane
                    .entry(lane_key((i % 40) as u8))
                    .or_default()
                    .push(tx);
                proposal_gas += GAS;
            }
            // lane_txs emits one range per lane block. A busy lane can
            // contribute several consecutive blocks to one road.
            let mut lanes = Vec::new();
            let mut wire_bytes = 0;
            for (&lane, bundles) in &by_lane {
                use axion_p2p::verify::{MAX_TXS, MAX_TXS_BYTES};
                let (mut count, mut bytes) = (0, 0);
                for bundle in bundles {
                    assert!(bundle.len() <= MAX_TXS_BYTES);
                    if count == MAX_TXS || bytes + bundle.len() > MAX_TXS_BYTES {
                        lanes.push((lane_id_for(lane), count));
                        (count, bytes) = (0, 0);
                    }
                    count += 1;
                    bytes += bundle.len();
                    wire_bytes += bundle.len();
                }
                lanes.push((lane_id_for(lane), count));
            }
            if height == 1 {
                println!(
                    "lanes={} lane_blocks={} wire_bytes={wire_bytes} proposal_gas={proposal_gas}",
                    by_lane.len(),
                    lanes.len(),
                );
            }
            let block = road(height, by_lane.into_values().flatten().collect());
            cuts.push((block, lanes, hashes));
        }
        // Confirm that separate processes timed the same signed transactions
        // at every height, irrespective of how Sedna grouped or ordered them.
        let mut inputs = alloy_primitives::Keccak256::new();
        for (_, _, hashes) in &cuts {
            inputs.update(hashes.as_flattened());
        }
        println!("input_hash={}", inputs.finalize());
        let mut elapsed = Vec::new();
        let mut admissions = admissions.into_iter();
        let cuts = cuts.into_iter().map(|(block, lanes, expected)| {
            let height = block.height;
            if let Some(cache) = &ingress {
                let incoming = if height == 1 { ahead + 1 } else { 1 };
                for _ in 0..incoming {
                    for receipt in admissions.next().unwrap() {
                        cache.remember(receipt);
                    }
                }
            }
            (block, lanes, expected)
        });
        let mut apply = |state: &mut FlatState,
                         decoded: axion_giga::block::Decoded,
                         expected: Vec<[u8; 32]>| {
            assert_eq!(decoded.txs().len(), count);
            use axion_blockstm::metrics::{RoadOutcome, METRICS};
            use std::sync::atomic::Ordering::Relaxed;
            let counters = || {
                let (checks, nanos) = axion_pq_auth::auth::verified_so_far();
                let reruns = METRICS.reruns.load(Relaxed);
                let fallbacks = METRICS.roads[RoadOutcome::Fallback as usize].load(Relaxed);
                (checks, nanos, reruns, fallbacks)
            };
            let before = phases.as_ref().map(|_| (counters(), Instant::now()));
            let executor: &dyn axion_engine::Engine = if before.is_some() {
                &engine
            } else {
                &engine.inner
            };
            let planned = plan(executor, state, &network, &tip, decoded).unwrap();
            let planned_at = Instant::now();
            let result = commit(state, &network, &tip, planned).unwrap();
            let end = Instant::now();
            if let (Some(rows), Some(((checks, nanos, reruns, fallbacks), start))) =
                (&mut phases, before)
            {
                let (enter, leave) = engine.execution.lock().unwrap().take().unwrap();
                let (verified, spent, aborted, fell_back) = counters();
                assert_eq!(verified - checks, count as u64);
                rows.push((
                    enter - start,
                    leave - enter,
                    planned_at - leave,
                    spent - nanos,
                    aborted - reruns,
                    fell_back - fallbacks,
                ));
            }
            tip = result.tip;
            let receipts = result.output.receipts;
            assert!(receipts.iter().all(|r| r.status));
            let mut hashes: Vec<_> = receipts.into_iter().map(|r| r.tx_hash).collect();
            hashes.sort_unstable();
            assert_eq!(hashes, expected);
            (planned_at, end)
        };
        if pipelined {
            use std::sync::{mpsc, Mutex};
            let state = Mutex::new(state);
            let before = axion_pq_auth::auth::verified_so_far().0;
            let start = Instant::now();
            let mut last = start;
            std::thread::scope(|scope| {
                // The execution handoff is identical in every mode.
                let (send, receive) = mpsc::sync_channel(0);
                let (ack, applied) = mpsc::channel();
                let parent = ReplayParent {
                    state: &state,
                    next: 1.into(),
                    applied,
                };
                let net = &network;
                if let Some(first) = lookahead {
                    use axion_pipeline::decoding::{PreparedSedna, SednaLedger};
                    let mut parent = parent;
                    let prep_pool = recovery.clone();
                    let cache = ingress.clone().unwrap_or_default();
                    let work = cuts.map(move |(block, lanes, expected)| {
                        let height = block.height;
                        let start = Instant::now();
                        let prepared = on_recovery(prep_pool.as_deref(), || {
                            axion_pipeline::decoding::prepare_sedna(
                                net,
                                block,
                                lanes,
                                &cache,
                                &|_| None,
                            )
                        });
                        (height, prepared, expected, start.elapsed())
                    });
                    let finish =
                        move |(height, prepared, expected, prep): (_, PreparedSedna, _, _)| {
                            let started = Instant::now();
                            // Keep mixed and retry-first parent waits off the
                            // recovery pool. Both modes use the same parent.
                            let wait = prepared.needs_parent(&acc);
                            let decoded = if wait && fold_ahead {
                                let current = std::mem::take(&mut acc);
                                let folded = on_recovery(recovery.as_deref(), move || {
                                    let mut folded = prepared.fold(current);
                                    if overlapping(predecode, preview_window, height as usize - 1) {
                                        folded.predecode(net);
                                    }
                                    folded
                                });
                                parent.read_parent(height, |_| Ok(())).unwrap();
                                let reader = &mut parent;
                                let (decoded, next) = on_recovery(recovery.as_deref(), move || {
                                    folded.finish(net, reader, &|_| None)
                                })
                                .unwrap();
                                acc = next;
                                decoded
                            } else {
                                if wait {
                                    parent.read_parent(height, |_| Ok(())).unwrap();
                                }
                                let (acc_ref, reader) = (&mut acc, &mut parent);
                                on_recovery(recovery.as_deref(), move || {
                                    prepared.finish(net, acc_ref, reader, &|_| None)
                                })
                                .unwrap()
                            };
                            let decode = prep + started.elapsed();
                            assert_eq!(acc.pending_count(), 0);
                            send.send((height, decoded, expected, decode)).unwrap();
                        };
                    scope.spawn(move || replay_prepared(work, finish, first, window, n));
                } else {
                    scope.spawn(move || {
                        for (block, mut lanes, expected) in cuts {
                            let height = block.height;
                            let started = Instant::now();
                            let decoded = if plain {
                                on_recovery(recovery.as_deref(), || {
                                    axion_giga::block::decode_with(net, block, &|_| None)
                                })
                            } else {
                                decode_sedna(net, block, &mut lanes, &mut acc, &parent, &|_| None)
                                    .unwrap()
                            };
                            let decode = started.elapsed();
                            assert_eq!(acc.pending_count(), 0);
                            send.send((height, decoded, expected, decode)).unwrap();
                        }
                    });
                }
                for (height, decoded, expected, decode) in receive {
                    assert_eq!(height, elapsed.len() as u64 + 1);
                    let parsed = Instant::now();
                    let (planned, end) = apply(&mut state.lock().unwrap(), decoded, expected);
                    // The decoder may already have handed off its final cut.
                    let _ = ack.send(height + 1);
                    let interval = end - last;
                    last = end;
                    elapsed.push(interval);
                    println!("cut={height} plain={plain} txs={count} decode={decode:?} plan={:?} commit={:?} interval={interval:?}", planned - parsed, end - planned);
                }
            });
            assert_eq!(elapsed.len(), n);
            assert_eq!(
                axion_pq_auth::auth::verified_so_far().0 - before,
                (n * count) as u64
            );
            let comparison = if preview_window < n {
                Some(("predecode", predecode, preview_window))
            } else {
                lookahead
                    .filter(|_| window < n)
                    .map(|first| ("lookahead", first, window))
            };
            if let Some((mode, first, window)) = comparison {
                for active in [false, true] {
                    let mut txs = 0;
                    let mut wall = std::time::Duration::ZERO;
                    for (i, interval) in elapsed.iter().enumerate() {
                        if overlapping(first, window, i) == active {
                            txs += count;
                            wall += *interval;
                        }
                    }
                    let seconds = wall.as_secs_f64();
                    println!(
                        "{mode}={active} txs={txs} seconds={seconds:.4} tps={:.1}",
                        txs as f64 / seconds
                    );
                }
            }
            let seconds = (last - start).as_secs_f64();
            println!(
                "pipelined cuts={n} txs={} seconds={seconds:.4} tps={:.1}",
                n * count,
                (n * count) as f64 / seconds
            );
        } else {
            for (block, mut lanes, expected) in cuts {
                let height = block.height;
                let before = axion_pq_auth::auth::verified_so_far().0;
                let start = Instant::now();
                let decoded =
                    decode_sedna(&network, block, &mut lanes, &mut acc, &state, &|_| None).unwrap();
                let parsed = Instant::now();
                let (planned_at, end) = apply(&mut state, decoded, expected);
                assert_eq!(
                    axion_pq_auth::auth::verified_so_far().0 - before,
                    count as u64
                );
                assert_eq!(acc.pending_count(), 0);
                elapsed.push(end - start);
                println!(
                    "cut={height} plain={plain} txs={count} decode={:?} plan={:?} commit={:?} total={:?}",
                    parsed - start,
                    planned_at - parsed,
                    end - planned_at,
                    end - start
                );
            }
        }
        if let Some(rows) = phases {
            for (i, (pre, engine, post, verify, reruns, fallbacks)) in rows.into_iter().enumerate()
            {
                println!("phases cut={} pre_engine={pre:?} engine={engine:?} post_engine={post:?} verify_worker_ns={verify} reruns={reruns} fallbacks={fallbacks}", i + 1);
            }
        }
        elapsed.sort_unstable();
        println!(
            "plain={plain} txs={count} mean={:?} median={:?} worst={:?} over_150ms={}/{n}",
            elapsed.iter().sum::<std::time::Duration>() / u32::try_from(n).unwrap(),
            (elapsed[(n - 1) / 2] + elapsed[n / 2]) / 2,
            elapsed[n - 1],
            elapsed
                .iter()
                .filter(|&&d| d > std::time::Duration::from_millis(150))
                .count()
        );
    }

    fn pq_state(
        alg_id: u8,
        bindings: &[(Address, &Key)],
        funded_accounts: &[Address],
    ) -> FlatState {
        let mut state = FlatState::new();
        let params = if alg_id == ML_DSA_65 {
            Params::genesis(0, 0)
        } else {
            Params::genesis(0, 0).allowing(alg_id)
        };
        let mut writes = Vec::new();
        for (slot, word) in params.words() {
            writes.push(Write {
                key: storage_key(&REGISTRY.into_array(), &slot.to_be_bytes()).to_vec(),
                value: Some(word.to_be_bytes::<32>().to_vec()),
            });
        }
        for &(addr, key) in bindings {
            let pk = key.public();
            let binding = Binding {
                alg: alg_id,
                transition_mode: SOLO,
                migration_nonce: 0,
                activate_height: 0,
                key_hash: *keccak256(&pk),
            };
            for (slot, word) in binding.words(addr, &pk, None) {
                writes.push(Write {
                    key: storage_key(&REGISTRY.into_array(), &slot.to_be_bytes()).to_vec(),
                    value: Some(word.to_be_bytes::<32>().to_vec()),
                });
            }
        }
        for account in funded_accounts {
            writes.push(Write {
                key: balance_key(&account.into_array()).to_vec(),
                value: Some(U256::from(FUNDING).to_be_bytes::<32>().to_vec()),
            });
        }
        state.apply(0, &writes).unwrap();
        state
    }

    fn make_bundles(payload: &[u8], nonce: u64, gas_limit: u64, expiry: u64) -> Vec<Vec<u8>> {
        let sender = SigningKey::from_bytes(&[0x55; 32]);
        let lanes = [lane_key(1), lane_key(2)];
        let params = SendParams {
            variant: Variant::Mds,
            nonce,
            expiry,
            fee_per_byte: 0,
            symbol_len: (payload.len() + axion_sedna::SIGMA_LEN)
                .div_ceil(4)
                .max(1024) as u16,
            decode_threshold: 4,
            gas_limit,
            bounty: 0,
            lanes: &lanes,
            symbols_per_lane: 2,
            sigma: [0x99; 32],
        };
        let (_, bundles) = build_bundles(&sender, &params, payload).unwrap();
        bundles.into_iter().map(|b| b.encode()).collect()
    }

    #[test]
    fn folded_mixed_road_matches_synchronous_execution_at_the_gas_boundary() {
        use axion_pipeline::decoding::prepare_sedna;

        let key = Key::from_seed(ML_DSA_65, &[0x35; 32]).unwrap();
        let sender = pq_address(ML_DSA_65, &key.public());
        for slots in [1, 2] {
            let network = active_network(slots * PQ_GAS);
            let sign = |nonce| {
                sign_pq(
                    ML_DSA_65,
                    &key,
                    sender,
                    network.evm.chain_id,
                    nonce,
                    10,
                    PQ_GAS,
                )
            };
            // Both shards precede the ordinary predecessor in the finalized
            // lane data. Only the larger budget admits both nonces on road one.
            let mut raw = make_bundles(&sign(1), 1, PQ_GAS, 10);
            raw.push(sign(0));
            let block = road(1, raw);
            let mut lanes = vec![(lane_id_for(lane_key(1)), 1), (lane_id_for(lane_key(2)), 2)];
            let prepared = prepare_sedna(
                &network,
                block.clone(),
                lanes.clone(),
                &axion_sedna::IngressCache::default(),
                &|_| None,
            );
            let fresh = Accumulator::new();
            assert!(prepared.needs_parent(&fresh));
            let mut folded = prepared.fold(fresh);
            folded.predecode(&network);
            let mut state = pq_state(ML_DSA_65, &[(sender, &key)], &[sender]);
            let mut cold = state.clone();
            let (live, acc) = folded.finish(&network, &state, &|_| None).unwrap();
            let mut reference = Accumulator::new();
            let normal = decode_sedna(&network, block, &mut lanes, &mut reference, &cold, &|_| {
                None
            })
            .unwrap();
            assert_eq!(acc.has_deferred(), slots == 1);
            assert_eq!(acc.has_deferred(), reference.has_deferred());
            let tip = Tip::default();
            let a = plan(&Sequential, &state, &network, &tip, live).unwrap();
            let b = plan(&Sequential, &cold, &network, &tip, normal).unwrap();
            let applied = commit(&mut state, &network, &tip, a).unwrap();
            let expected = commit(&mut cold, &network, &tip, b).unwrap();
            assert_eq!(applied.output, expected.output);
            assert_eq!(applied.tip, expected.tip);
            assert_eq!(state.entries(), cold.entries());
            assert_eq!(state.nonce(&sender.into_array()).unwrap(), slots);
            assert_eq!(applied.output.receipts.len(), slots as usize);
            assert!(applied.output.receipts.iter().all(|receipt| receipt.status));
        }
    }

    #[test]
    fn preview_requires_the_exact_selected_suffix_and_chain_and_rechecks_reservations() {
        let network = active_network(30_000_000);
        let key = Key::from_seed(ML_DSA_65, &[0x21; 32]).unwrap();
        let sender = pq_address(ML_DSA_65, &key.public());
        let signed = |nonce| {
            sign_pq(
                ML_DSA_65,
                &key,
                sender,
                network.evm.chain_id,
                nonce,
                10,
                PQ_GAS,
            )
        };
        let a = signed(1);
        let b = signed(2);
        let finish = |chain: &Network, selected: Vec<(&Vec<u8>, u64)>| {
            let mut plain = axion_giga::block::decode(&network, road(8, vec![]));
            plain.preview_sedna(&network, [a.as_slice(), b.as_slice()].into_iter());
            plain.with_sedna_members(
                chain,
                &|_| panic!("SIP-5 envelopes do not use cached senders"),
                vec![],
                selected
                    .into_iter()
                    .map(|(raw, gas)| (raw.clone(), gas, 10)),
                Some(0),
            )
        };
        let charged = finish(&network, vec![(&a, PQ_GAS - 1), (&b, PQ_GAS)]);
        assert_eq!(charged.dropped().len(), 1);
        assert_eq!(charged.dropped()[0].index, 0);
        assert_eq!(charged.txs().len(), 1);
        assert_eq!(charged.txs()[0].hash, keccak256(&b).0);

        let reversed = finish(&network, vec![(&b, PQ_GAS), (&a, PQ_GAS)]);
        assert_eq!(reversed.txs()[0].hash, keccak256(&b).0);
        assert_eq!(reversed.txs()[1].hash, keccak256(&a).0);
        let reduced = finish(&network, vec![(&b, PQ_GAS)]);
        assert_eq!(reduced.txs().len(), 1);
        assert_eq!(reduced.txs()[0].hash, keccak256(&b).0);
        assert!(finish(&network, vec![]).txs().is_empty());

        let mut other = network.clone();
        other.evm.chain_id += 1;
        let wrong_chain = finish(&other, vec![(&a, PQ_GAS), (&b, PQ_GAS)]);
        assert!(wrong_chain.txs().is_empty());
        assert_eq!(wrong_chain.dropped().len(), 2);
    }

    #[test]
    fn sedna_reconstructed_pq_tx_executes_and_restores_state() {
        for alg_id in [ML_DSA_65, ML_DSA_44] {
            let network = active_network(30_000_000);
            let key = Key::from_seed(alg_id, &[0x11; 32]).unwrap();
            let sender = pq_address(alg_id, &key.public());
            let raw_tx = sign_pq(alg_id, &key, sender, network.evm.chain_id, 0, 10, PQ_GAS);
            let bundles = make_bundles(&raw_tx, 1, PQ_GAS, 10);
            let mut state = pq_state(alg_id, &[(sender, &key)], &[sender]);

            // Run exactly the same signed transfer outside Sedna as the fee oracle.
            let mut plain_network = network.clone();
            plain_network.sedna_height = None;
            let mut plain_state = state.clone();
            let plain = axion_giga::block::execute(
                &Sequential,
                &mut plain_state,
                &plain_network,
                &Tip::default(),
                road(1, vec![raw_tx]),
            )
            .unwrap();

            let mut acc = Accumulator::new();
            let mut lanes = vec![(lane_id_for(lane_key(1)), 1), (lane_id_for(lane_key(2)), 1)];
            let decoded = decode_sedna(
                &network,
                road(1, bundles),
                &mut lanes,
                &mut acc,
                &state,
                &|_| None,
            )
            .unwrap();
            assert_eq!(decoded.txs().len(), 1);
            assert_eq!(decoded.txs()[0].tx_type(), axion_pq_auth::PQ_AUTH_TX_TYPE);

            let tip = Tip::default();
            let planned = plan(&Sequential, &state, &network, &tip, decoded).unwrap();
            let executed = commit(&mut state, &network, &tip, planned).unwrap();
            assert_eq!(executed.output.receipts.len(), 1);
            assert!(executed.output.receipts[0].status);
            assert_ne!(executed.tip.app_hash, [0u8; 32]);
            assert_eq!(state.balance(&RECIPIENT.0 .0).unwrap(), U256::from(7));
            assert_eq!(state.nonce(&sender.0 .0).unwrap(), 1);
            assert!(state.balance(&FEE_COLLECTOR).unwrap() > U256::ZERO);
            assert_eq!(executed.output.receipts, plain.output.receipts);
            assert_eq!(executed.output.gas_used, plain.output.gas_used);
            assert_eq!(executed.output.writes, plain.output.writes);
            assert_eq!(executed.output.evm_lattice, plain.output.evm_lattice);
            assert_eq!(
                state.balance(&sender.into_array()).unwrap(),
                plain_state.balance(&sender.into_array()).unwrap()
            );
            assert_eq!(
                state.balance(&FEE_COLLECTOR).unwrap(),
                plain_state.balance(&FEE_COLLECTOR).unwrap()
            );
            network.check_sedna_state(&state, 2).unwrap();
        }
    }

    #[test]
    fn restored_nonce_gap_rechecks_pq_authorization_against_the_current_parent() {
        let network = active_network(30_000_000);
        let key = Key::from_seed(ML_DSA_65, &[0x11; 32]).unwrap();
        let sender = pq_address(ML_DSA_65, &key.public());
        let sign = |nonce| {
            sign_pq(
                ML_DSA_65,
                &key,
                sender,
                network.evm.chain_id,
                nonce,
                10,
                PQ_GAS,
            )
        };
        let first = sign(0);
        let early = sign(1);
        let mut state = pq_state(ML_DSA_65, &[(sender, &key)], &[sender]);
        let mut tip = Tip::default();
        restored_road(
            &network,
            &mut state,
            &mut tip,
            road(1, make_bundles(&early, 1, PQ_GAS, 4)),
            &[],
        );
        restored_road(
            &network,
            &mut state,
            &mut tip,
            road(2, vec![first.clone()]),
            &[(0, &first)],
        );

        // Fork the same checkpoint with the binding removed. Successful
        // authorization at reconstruction must not authorize later execution.
        let mut revoked = state.clone();
        let mut revoked_tip = tip;
        let slot = axion_pq_auth::state::slot(sender, 0);
        revoked
            .apply(
                2,
                &[Write {
                    key: storage_key(&REGISTRY.into_array(), &slot.to_be_bytes()).to_vec(),
                    value: None,
                }],
            )
            .unwrap();
        restored_road(
            &network,
            &mut revoked,
            &mut revoked_tip,
            road(3, vec![]),
            &[],
        );
        assert_eq!(revoked.nonce(&sender.into_array()).unwrap(), 1);
        assert_eq!(
            revoked.balance(&sender.into_array()).unwrap(),
            state.balance(&sender.into_array()).unwrap()
        );

        restored_road(
            &network,
            &mut state,
            &mut tip,
            road(3, vec![]),
            &[(0, &early)],
        );
        assert_eq!(state.nonce(&sender.into_array()).unwrap(), 2);
        assert_eq!(
            state.balance(&RECIPIENT.into_array()).unwrap(),
            U256::from(14)
        );
    }

    #[test]
    fn unauthorized_sedna_pq_tx_is_refused_without_invalidating_road() {
        let network = active_network(30_000_000);
        let bound_key = Key::from_seed(ML_DSA_65, &[0x21; 32]).unwrap();
        let wrong_key = Key::from_seed(ML_DSA_65, &[0x22; 32]).unwrap();
        let sender = pq_address(ML_DSA_65, &bound_key.public());
        let raw_tx = sign_pq(
            ML_DSA_65,
            &wrong_key,
            sender,
            network.evm.chain_id,
            0,
            10,
            PQ_GAS,
        );
        let bundles = make_bundles(&raw_tx, 1, PQ_GAS, 10);
        let mut state = pq_state(ML_DSA_65, &[(sender, &bound_key)], &[sender]);

        let mut acc = Accumulator::new();
        let mut lanes = vec![(lane_id_for(lane_key(1)), 1), (lane_id_for(lane_key(2)), 1)];
        let decoded = decode_sedna(
            &network,
            road(1, bundles),
            &mut lanes,
            &mut acc,
            &state,
            &|_| None,
        )
        .unwrap();
        let tip = Tip::default();
        let planned = plan(&Sequential, &state, &network, &tip, decoded).unwrap();
        let executed = commit(&mut state, &network, &tip, planned).unwrap();
        assert!(executed.output.receipts.is_empty());
        assert_eq!(state.balance(&RECIPIENT.0 .0).unwrap(), U256::ZERO);
        assert_eq!(state.nonce(&sender.0 .0).unwrap(), 0);
        assert_eq!(
            state.balance(&sender.into_array()).unwrap(),
            U256::from(FUNDING)
        );
        assert_eq!(state.balance(&FEE_COLLECTOR).unwrap(), U256::ZERO);
    }

    #[test]
    fn mixed_microbatch_checks_each_signature_and_reservation_before_ordering() {
        let network = active_network(30_000_000);
        let key_a = Key::from_seed(ML_DSA_65, &[0x21; 32]).unwrap();
        let key_b = Key::from_seed(ML_DSA_65, &[0x22; 32]).unwrap();
        let a = pq_address(ML_DSA_65, &key_a.public());
        let b = pq_address(ML_DSA_65, &key_b.public());
        let sign = |key: &Key, sender, tip| {
            sign_pq(ML_DSA_65, key, sender, network.evm.chain_id, 0, tip, PQ_GAS)
        };
        let low = sign(&key_a, a, 10);
        let high = sign(&key_b, b, 20);
        let bad_key = sign(&key_a, b, 40);
        let over = sign(&key_b, b, 30);
        let secp = SecpSigningKey::from_slice(&[0x42; 32]).unwrap();
        let classical = sign_eip1559(&secp, network.evm.chain_id, 0, 100);
        let members: &[(&[u8], u64)] = &[
            (&low, PQ_GAS),
            (&[0x02], 21_000),
            (&over, PQ_GAS - 1),
            (&classical, 21_000),
            (&bad_key, PQ_GAS),
            (&high, PQ_GAS),
        ];
        let payload = encode_microbatch(members).unwrap();
        let bundles = make_bundles(&payload, 1, members.iter().map(|(_, gas)| gas).sum(), 10);
        let mut state = pq_state(ML_DSA_65, &[(a, &key_a), (b, &key_b)], &[a, b]);
        let mut lanes = vec![(lane_id_for(lane_key(1)), 1), (lane_id_for(lane_key(2)), 1)];
        let decoded = decode_sedna(
            &network,
            road(1, bundles),
            &mut lanes,
            &mut Accumulator::new(),
            &state,
            &|_| None,
        )
        .unwrap();
        assert_eq!(lanes.last(), Some(&(LaneId::default(), members.len())));
        assert_eq!(decoded.block().txs.len(), members.len());
        assert_eq!(
            decoded
                .dropped()
                .iter()
                .map(|d| d.index)
                .collect::<Vec<_>>(),
            [1, 2]
        );
        let tip = Tip::default();
        let prepared = plan(&Sequential, &state, &network, &tip, decoded).unwrap();
        let executed = commit(&mut state, &network, &tip, prepared).unwrap();
        assert_eq!(executed.output.txs, [5, 0]);
        assert_eq!(executed.output.rejected.len(), 1);
        assert_eq!(executed.output.rejected[0].hash, keccak256(&bad_key).0);
        assert_eq!(executed.output.receipts.len(), 2);
        assert_eq!(executed.output.receipts[0].tx_hash, keccak256(&high).0);
        assert_eq!(executed.output.receipts[1].tx_hash, keccak256(&low).0);
        assert_eq!(
            state.balance(&RECIPIENT.into_array()).unwrap(),
            U256::from(14)
        );
        assert_eq!(state.nonce(&a.into_array()).unwrap(), 1);
        assert_eq!(state.nonce(&b.into_array()).unwrap(), 1);
    }

    #[test]
    fn protected_pq_winner_still_needs_authorization_and_the_winning_nonce_bid() {
        let network = active_network(PQ_GAS + 21_000);
        let a = Key::from_seed(ML_DSA_65, &[0x21; 32]).unwrap();
        let b = Key::from_seed(ML_DSA_65, &[0x22; 32]).unwrap();
        let alice = pq_address(ML_DSA_65, &a.public());
        let bob = pq_address(ML_DSA_65, &b.public());
        let sign = |key: &Key, sender, tip| {
            sign_pq(ML_DSA_65, key, sender, network.evm.chain_id, 0, tip, PQ_GAS)
        };
        let plain = sign(&a, alice, 100);
        for (member, wins) in [
            (sign(&b, bob, 10), true),
            (sign(&a, bob, 10), false),
            (sign(&a, alice, 10), false),
        ] {
            let mut state = pq_state(ML_DSA_65, &[(alice, &a), (bob, &b)], &[alice, bob]);
            let mut tip = Tip::default();
            for height in 1..=3 {
                restored_road(&network, &mut state, &mut tip, road(height, vec![]), &[]);
            }
            // Removing an invalid reconstructed member must preserve both
            // the priority boundary and the reported receipt position.
            let payload = encode_microbatch(&[(&[2], 21_000), (&member, PQ_GAS)]).unwrap();
            let mut raw = vec![plain.clone()];
            raw.extend(make_bundles(&payload, 1, PQ_GAS + 21_000, 5));
            let (pos, expected) = if wins { (2, &member) } else { (0, &plain) };
            restored_road(
                &network,
                &mut state,
                &mut tip,
                road(4, raw),
                &[(pos, expected)],
            );
        }
    }

    #[test]
    fn remaining_gas_reserves_ordinary_pq_txs_on_axion_pq() {
        check_pq_reservation(true);
    }

    #[test]
    fn ordinary_pq_reservation_precedes_key_authorization() {
        check_pq_reservation(false);
    }

    fn check_pq_reservation(authorized: bool) {
        let network = active_network(350_000);
        let key_a = Key::from_seed(ML_DSA_65, &[0x31; 32]).unwrap();
        let key_b = Key::from_seed(ML_DSA_65, &[0x32; 32]).unwrap();
        let sender_a = pq_address(ML_DSA_65, &key_a.public());
        let sender_b = pq_address(ML_DSA_65, &key_b.public());

        // Chapter 07 reserves the same gas even if SIP-5 later refuses this signature.
        let signer = if authorized { &key_a } else { &key_b };
        let ordinary_pq = sign_pq(
            ML_DSA_65,
            signer,
            sender_a,
            network.evm.chain_id,
            0,
            10,
            PQ_GAS,
        );
        let sedna_pq = sign_pq(
            ML_DSA_65,
            &key_b,
            sender_b,
            network.evm.chain_id,
            0,
            10,
            PQ_GAS,
        );
        let bundles = make_bundles(&sedna_pq, 1, PQ_GAS, 10);

        let mut state = pq_state(
            ML_DSA_65,
            &[(sender_a, &key_a), (sender_b, &key_b)],
            &[sender_a, sender_b],
        );

        let mut acc = Accumulator::new();
        let mut r1_txs = vec![ordinary_pq];
        r1_txs.extend(bundles);
        let mut lanes1 = vec![(lane_id_for(lane_key(1)), 2), (lane_id_for(lane_key(2)), 1)];
        // Road 1: ordinary PQ tx reserves 200k of 350k gas, leaving 150k < 200k,
        // so the ready Sedna bundle must defer to road 2.
        let decoded1 = decode_sedna(
            &network,
            road(1, r1_txs),
            &mut lanes1,
            &mut acc,
            &state,
            &|_| None,
        )
        .unwrap();
        assert_eq!(decoded1.txs().len(), 1);
        assert!(acc.has_deferred());

        let tip = Tip::default();
        let p1 = plan(&Sequential, &state, &network, &tip, decoded1).unwrap();
        let exec1 = commit(&mut state, &network, &tip, p1).unwrap();
        assert_eq!(exec1.output.receipts.len(), usize::from(authorized));
        assert_eq!(exec1.output.rejected.len(), usize::from(!authorized));
        assert_eq!(state.nonce(&sender_a.0 .0).unwrap(), u64::from(authorized));
        let tip = exec1.tip;

        // Road 2: empty ordinary cut leaves full 350k gas; deferred Sedna PQ tx decodes and executes.
        let decoded2 = decode_sedna(
            &network,
            road(2, vec![]),
            &mut vec![],
            &mut acc,
            &state,
            &|_| None,
        )
        .unwrap();
        assert_eq!(decoded2.txs().len(), 1);
        assert!(!acc.has_deferred());

        let p2 = plan(&Sequential, &state, &network, &tip, decoded2).unwrap();
        let exec2 = commit(&mut state, &network, &tip, p2).unwrap();
        assert_eq!(exec2.output.receipts.len(), 1);
        assert!(exec2.output.receipts[0].status);
        let received = if authorized { 14 } else { 7 };
        assert_eq!(
            state.balance(&RECIPIENT.0 .0).unwrap(),
            U256::from(received)
        );
    }

    #[test]
    fn malformed_overgas_and_classical_sedna_payloads_drop_without_invalidating_pq_road() {
        let network = active_network(30_000_000);
        let key = Key::from_seed(ML_DSA_65, &[0x41; 32]).unwrap();
        let sender = pq_address(ML_DSA_65, &key.public());
        let secp = SecpSigningKey::from_slice(&[0x42; 32]).unwrap();

        let bad_bytes = vec![0xde, 0xad, 0xbe, 0xef];
        let over_gas_pq = sign_pq(
            ML_DSA_65,
            &key,
            sender,
            network.evm.chain_id,
            1,
            10,
            PQ_GAS + 1,
        );
        let classical_tx = sign_eip1559(&secp, network.evm.chain_id, 0, 10);
        let good_pq = sign_pq(ML_DSA_65, &key, sender, network.evm.chain_id, 0, 10, PQ_GAS);

        let b_bad = make_bundles(&bad_bytes, 1, 21_000, 10);
        let b_over = make_bundles(&over_gas_pq, 2, PQ_GAS, 10);
        let b_classical = make_bundles(&classical_tx, 3, 21_000, 10);
        let b_good = make_bundles(&good_pq, 4, PQ_GAS, 10);

        let mut all_txs = Vec::new();
        let mut lanes = Vec::new();
        for pair in [&b_bad, &b_over, &b_classical, &b_good] {
            all_txs.push(pair[0].clone());
            lanes.push((lane_id_for(lane_key(1)), 1));
            all_txs.push(pair[1].clone());
            lanes.push((lane_id_for(lane_key(2)), 1));
        }

        let mut state = pq_state(ML_DSA_65, &[(sender, &key)], &[sender]);
        let mut acc = Accumulator::new();
        let decoded = decode_sedna(
            &network,
            road(1, all_txs),
            &mut lanes,
            &mut acc,
            &state,
            &|_| None,
        )
        .unwrap();
        let good_index = decoded
            .block()
            .txs
            .iter()
            .position(|raw| raw == &good_pq)
            .expect("good reconstructed tx present in block.txs");

        let tip = Tip::default();
        let planned = plan(&Sequential, &state, &network, &tip, decoded).unwrap();
        let executed = commit(&mut state, &network, &tip, planned).unwrap();
        assert_eq!(executed.output.receipts.len(), 1);
        assert!(executed.output.receipts[0].status);
        assert_eq!(executed.output.txs, vec![good_index]);
    }

    #[test]
    fn initial_height_pq_alloc_activates_sedna_pq_rules_before_begin_block() {
        use std::sync::Arc;

        let mut network = active_network(350_000);
        network.initial_height = Some(1);

        let key_a = Key::from_seed(ML_DSA_65, &[0x51; 32]).unwrap();
        let key_b = Key::from_seed(ML_DSA_65, &[0x52; 32]).unwrap();
        let sender_a = pq_address(ML_DSA_65, &key_a.public());
        let sender_b = pq_address(ML_DSA_65, &key_b.public());
        let secp = SecpSigningKey::from_slice(&[0x53; 32]).unwrap();

        let ordinary_pq = sign_pq(
            ML_DSA_65,
            &key_a,
            sender_a,
            network.evm.chain_id,
            0,
            10,
            PQ_GAS,
        );
        let deferred_pq = sign_pq(
            ML_DSA_65,
            &key_b,
            sender_b,
            network.evm.chain_id,
            0,
            10,
            PQ_GAS,
        );
        let classical_sedna = sign_eip1559(&secp, network.evm.chain_id, 0, 10);

        let b_deferred = make_bundles(&deferred_pq, 1, PQ_GAS, 10);
        let b_classical = make_bundles(&classical_sedna, 2, 21_000, 10);

        let mut storage: Vec<(U256, U256)> = Params::genesis(0, 0).words();
        for &(addr, key) in &[(sender_a, &key_a), (sender_b, &key_b)] {
            let pk = key.public();
            let binding = Binding {
                alg: ML_DSA_65,
                transition_mode: SOLO,
                migration_nonce: 0,
                activate_height: 0,
                key_hash: *keccak256(&pk),
            };
            storage.extend(binding.words(addr, &pk, None));
        }
        storage.sort_by_key(|&(slot, _)| slot);
        let mut accounts = vec![
            (
                REGISTRY,
                axion_giga::autobahn::Account {
                    storage,
                    ..Default::default()
                },
            ),
            (
                sender_a,
                axion_giga::autobahn::Account {
                    balance: Some(U256::from(FUNDING)),
                    ..Default::default()
                },
            ),
        ];
        accounts.sort_by_key(|&(addr, _)| addr);
        network.alloc = Some(Arc::new(axion_giga::autobahn::Alloc {
            height: 1,
            accounts,
        }));

        // Genesis alloc supplies the first registry and sender balance.
        let mut state = FlatState::new();
        let mut acc = Accumulator::new();
        let txs = vec![
            ordinary_pq,
            b_classical[0].clone(),
            b_deferred[0].clone(),
            b_classical[1].clone(),
            b_deferred[1].clone(),
        ];
        let mut lanes = vec![(lane_id_for(lane_key(1)), 3), (lane_id_for(lane_key(2)), 2)];
        // Ordinary PQ tx reserves 200k of 350k gas via alloc, so the 21k classical
        // Sedna bundle decodes (and is stripped before PQ auth) while the 200k PQ
        // Sedna bundle defers.
        let decoded = decode_sedna(
            &network,
            road(1, txs),
            &mut lanes,
            &mut acc,
            &state,
            &|_| None,
        )
        .unwrap();
        assert!(acc.has_deferred());

        let tip = Tip::default();
        let planned = plan(&Sequential, &state, &network, &tip, decoded).unwrap();
        let executed = commit(&mut state, &network, &tip, planned).unwrap();
        assert_eq!(executed.output.receipts.len(), 1);
        assert!(executed.output.receipts[0].status);
        assert_eq!(state.balance(&RECIPIENT.0 .0).unwrap(), U256::from(7));
    }
}

#[test]
fn pipelined_retry_reads_the_staged_nonce_and_preserves_raw_receipt_positions() {
    use axion_giga::block::plan_next;

    let network = active_network(42_000);
    let signer = SecpSigningKey::from_slice(&[1; 32]).unwrap();
    let first = sign_eip1559(&signer, network.evm.chain_id, 0, 1_000_000_000);
    let early = sign_eip1559(&signer, network.evm.chain_id, 1, 10_000_000_000);
    let other = SecpSigningKey::from_slice(&[2; 32]).unwrap();
    let plain = sign_eip1559(&other, network.evm.chain_id, 0, 1_000_000_000);
    let mut state = funded_senders(&network);
    let mut tip = Tip::default();
    restored_road(
        &network,
        &mut state,
        &mut tip,
        road(1, sharded_fixture(&early, 21_000)),
        &[],
    );

    let mut acc = restore_sedna(&network, &state, 2).unwrap();
    let mut decode = |block: Block| {
        let mut lanes = vec![(lane_id_for(lane_key(1)), block.txs.len())];
        decode_sedna(&network, block, &mut lanes, &mut acc, &state, &|_| None).unwrap()
    };
    let parent = plan(
        &Sequential,
        &state,
        &network,
        &tip,
        decode(road(2, vec![first])),
    )
    .unwrap();
    // Only the pending parent has advanced the sender's nonce. The invalid
    // ordinary input still occupies position zero in the child's raw list.
    let child = road(3, vec![vec![2], plain.clone()]);
    let mut retry = plan_next(
        &Sequential,
        &state,
        &network,
        &parent,
        decode(child.clone()),
    )
    .unwrap();
    let raw = retry.take_txs();
    assert_eq!(raw, [vec![2], plain.clone(), early.clone()]);

    let head = commit(&mut state, &network, &tip, parent).unwrap().tip;
    let mut replay = state.clone();
    let applied = commit(&mut state, &network, &head, retry).unwrap();
    assert_eq!(applied.output.txs, [2, 1]);
    assert_eq!(applied.output.receipts.len(), 2);
    for (&pos, receipt) in applied.output.txs.iter().zip(&applied.output.receipts) {
        assert!(receipt.status);
        assert_eq!(receipt.tx_hash, alloy_primitives::keccak256(&raw[pos]).0);
    }

    let mut replay_tip = head;
    restored_road(
        &network,
        &mut replay,
        &mut replay_tip,
        child,
        &[(2, &early), (1, &plain)],
    );
    assert_eq!(replay_tip, applied.tip);
}
