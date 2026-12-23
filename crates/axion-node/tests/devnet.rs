//! A devnet produces blocks in SIP-6 order and recovers them on restart.

use alloy_consensus::{SignableTransaction, TxEip1559, TxEnvelope};
use alloy_eips::eip2718::Encodable2718;
use alloy_primitives::{keccak256, Signature, TxKind, U256};
use axion_node::{Chain, Node};
use k256::ecdsa::SigningKey;
use serde_json::json;

const CHAIN_ID: u64 = 713_714;

fn address(key: &SigningKey) -> [u8; 20] {
    let point = key.verifying_key().to_encoded_point(false);
    keccak256(&point.as_bytes()[1..])[12..]
        .try_into()
        .expect("address")
}

fn transfer(key: &SigningKey, nonce: u64, tip: u128, to: [u8; 20]) -> Vec<u8> {
    let tx = TxEip1559 {
        chain_id: CHAIN_ID,
        nonce,
        gas_limit: 21_000,
        max_fee_per_gas: tip,
        max_priority_fee_per_gas: tip,
        to: TxKind::Call(to.into()),
        value: U256::from(1_000),
        ..Default::default()
    };
    let (sig, recid) = key
        .sign_prehash_recoverable(tx.signature_hash().as_slice())
        .expect("signature");
    let signature = Signature::new(
        U256::from_be_slice(&sig.to_bytes()[..32]),
        U256::from_be_slice(&sig.to_bytes()[32..]),
        recid.is_y_odd(),
    );
    let mut raw = Vec::new();
    TxEnvelope::Eip1559(tx.into_signed(signature)).encode_2718(&mut raw);
    raw
}

/// Checks that every block holds the transaction of each of its receipts.
fn assert_blocks_match_receipts(node: &Node) {
    for number in 1..=node.head().number {
        let block = node.block(number).expect("block");
        let hashes: Vec<[u8; 32]> = block.txs.iter().map(|raw| keccak256(raw).0).collect();
        let receipts: Vec<[u8; 32]> = block.receipts.iter().map(|r| r.tx_hash).collect();
        assert_eq!(hashes, receipts, "block {number}");
    }
}

#[test]
fn produces_and_replays_blocks() {
    let alice = SigningKey::from_slice(&[1; 32]).expect("key");
    let bob = SigningKey::from_slice(&[2; 32]).expect("key");
    let carol = [0xcc; 20];
    let genesis = json!({
        "chain_id": CHAIN_ID,
        "gas_limit": 30_000_000,
        "alloc": [
            {"address": hex::encode(address(&alice)), "balance": "1000000000000000000"},
            {"address": hex::encode(address(&bob)), "balance": "1000000000000000000"},
        ],
    });
    let data = std::env::temp_dir().join(format!("axion-node-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    let mut node = Node::open(&genesis, &data).expect("open");

    // Submitted out of nonce order; Alice's nonce 3 is a gap and waits.
    for raw in [
        transfer(&alice, 1, 1, carol),
        transfer(&bob, 0, 5, carol),
        transfer(&alice, 0, 2, carol),
        transfer(&alice, 3, 9, carol),
    ] {
        node.submit(raw).expect("submit");
    }
    // A lower-tip replacement for Alice's nonce 0 loses the SIP-6 conflict.
    node.submit(transfer(&alice, 0, 1, [0; 20]))
        .expect("submit");
    let output = node.produce(10).expect("block 1");
    assert_eq!(output.receipts.len(), 3, "the gapped transaction waits");
    assert!(output.receipts.iter().all(|receipt| receipt.status));
    assert_eq!(node.state().nonce(&address(&alice)).unwrap(), 2);
    assert_eq!(node.state().nonce(&address(&bob)).unwrap(), 1);
    assert_eq!(node.state().balance(&carol).unwrap(), U256::from(3_000));
    assert_eq!(node.pending(), 1);
    assert!(
        node.submit(transfer(&alice, 1, 1, carol)).is_err(),
        "stale nonce"
    );

    // An unfunded sender with the higher tip is rejected during admission.
    let dave = SigningKey::from_slice(&[4; 32]).expect("key");
    node.submit(transfer(&alice, 2, 1, carol)).expect("submit");
    assert!(node.submit(transfer(&dave, 0, 9, carol)).is_err());
    let output = node.produce(11).expect("block 2");
    assert_eq!(
        output.receipts.len(),
        2,
        "the queued transactions have receipts"
    );
    assert!(output.receipts.iter().all(|receipt| receipt.status));
    assert_eq!(node.pending(), 0);
    assert_eq!(node.state().nonce(&address(&alice)).unwrap(), 4);
    assert_blocks_match_receipts(&node);
    let head = node.head();
    let checksum = node.state().checksum();
    drop(node);

    let log = data.join("blocks.jsonl");
    let mut torn = std::fs::OpenOptions::new().append(true).open(&log).unwrap();
    std::io::Write::write_all(&mut torn, b"{\"timestamp\":").unwrap();
    let node = Node::open(&genesis, &data).expect("reopen");
    assert_eq!(node.head(), head);
    assert_eq!(node.state().checksum(), checksum);
    drop(node);
    assert!(std::fs::read(&log).unwrap().ends_with(b"\n"));

    let mut other = genesis.clone();
    other["alloc"][0]["balance"] = json!("1");
    let error = Node::open(&other, &data).err().expect("other genesis");
    assert!(error.contains("different genesis"), "{error}");
    std::fs::remove_dir_all(&data).expect("cleanup");
}

#[test]
fn defers_what_does_not_fit_the_block() {
    let alice = SigningKey::from_slice(&[1; 32]).expect("key");
    let genesis = json!({
        "chain_id": CHAIN_ID,
        "gas_limit": 42_000,
        "alloc": [{"address": hex::encode(address(&alice)), "balance": "1000000000000000000"}],
    });
    let data = std::env::temp_dir().join(format!("axion-node-fit-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    let mut node = Node::open(&genesis, &data).expect("open");
    for nonce in 0..3 {
        node.submit(transfer(&alice, nonce, 1, [9; 20]))
            .expect("submit");
    }
    assert_eq!(node.produce(1).expect("block 1").receipts.len(), 2);
    assert_eq!(node.pending(), 1);
    assert_eq!(node.produce(2).expect("block 2").receipts.len(), 1);
    assert_eq!(node.state().nonce(&address(&alice)).unwrap(), 3);
    assert_blocks_match_receipts(&node);
    std::fs::remove_dir_all(&data).expect("cleanup");
}

#[test]
fn admission_requires_sender_capacity() {
    let alice = SigningKey::from_slice(&[1; 32]).expect("key");
    let bob = SigningKey::from_slice(&[2; 32]).expect("key");
    let dave = SigningKey::from_slice(&[4; 32]).expect("key");
    let genesis = json!({
        "chain_id": CHAIN_ID,
        "gas_limit": 30_000_000,
        "alloc": [
            {"address": hex::encode(address(&alice)), "balance": "22000"},
            {"address": hex::encode(address(&bob)), "balance": "21999"},
        ],
    });
    let data = std::env::temp_dir().join(format!("axion-node-admission-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    let mut node = Node::open(&genesis, &data).expect("open");

    let error = node
        .submit(transfer(&dave, 0, 1_000_000_000, [9; 20]))
        .expect_err("an unaffordable transaction was admitted");
    assert!(error.contains("insufficient balance"), "{error}");
    let error = node
        .submit(transfer(&bob, 0, 1, [9; 20]))
        .expect_err("one wei below sender capacity");
    assert!(error.contains("insufficient balance"), "{error}");
    assert_eq!(node.pending(), 0);
    let first = transfer(&alice, 0, 1, [9; 20]);
    let second = transfer(&alice, 1, 1, [9; 20]);
    let hash = node.submit(first).expect("exact sender capacity");
    node.submit(second).expect("capacity before execution");
    assert_eq!(node.pending(), 2);
    let output = node.produce(10).expect("block");
    assert_eq!(output.receipts.len(), 1);
    assert_eq!(output.receipts[0].tx_hash, hash);
    assert_eq!(node.pending(), 0);
    std::fs::remove_dir_all(&data).expect("cleanup");
}
