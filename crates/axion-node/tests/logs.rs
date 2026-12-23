//! Log queries count what they scan and what they refuse. In its own test
//! binary so no other server adds to the process-wide counts.

use alloy_consensus::{SignableTransaction, TxEip1559, TxEnvelope};
use alloy_eips::eip2718::Encodable2718;
use alloy_primitives::{keccak256, Signature, TxKind, U256};
use axion_node::Node;
use axion_rpc::{serve, Rpc, LOGS, MAX_LOGS, MAX_LOG_BLOCKS};
use jsonrpsee::core::client::ClientT;
use jsonrpsee::http_client::HttpClientBuilder;
use jsonrpsee::rpc_params;
use k256::ecdsa::SigningKey;
use serde_json::{json, Value};
use std::sync::atomic::Ordering::Relaxed;

const CHAIN_ID: u64 = 713_715;
/// Emits `LOG0` 10,001 times, one more than a query returns.
const SPAMMER: &str = "6127115b801560155760006000a0600190036003565b00";

fn spam(key: &SigningKey, to: [u8; 20]) -> String {
    let tx = TxEip1559 {
        chain_id: CHAIN_ID,
        gas_limit: 5_000_000,
        max_fee_per_gas: 1_000_000_000,
        max_priority_fee_per_gas: 1_000_000_000,
        to: TxKind::Call(to.into()),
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
    format!("0x{}", hex::encode(raw))
}

#[tokio::test(flavor = "multi_thread")]
async fn counts_queries_refused_at_each_limit() {
    let key = SigningKey::from_slice(&[1; 32]).expect("key");
    let point = key.verifying_key().to_encoded_point(false);
    let sender = &keccak256(&point.as_bytes()[1..])[12..];
    let spammer = [0x5e; 20];
    let genesis = json!({
        "chain_id": CHAIN_ID,
        "gas_limit": 30_000_000,
        "alloc": [
            {"address": hex::encode(sender), "balance": "1000000000000000000"},
            {"address": hex::encode(spammer), "code": SPAMMER},
        ],
    });
    let data = std::env::temp_dir().join(format!("axion-node-logs-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    let rpc = Rpc::new(Node::open(&genesis, &data).expect("open"));
    let (addr, _server) = serve(rpc.clone(), "127.0.0.1:0".parse().expect("addr"))
        .await
        .expect("serve");
    let client = HttpClientBuilder::default()
        .build(format!("http://{addr}"))
        .expect("client");
    client
        .request::<Value, _>("eth_sendRawTransaction", rpc_params![spam(&key, spammer)])
        .await
        .expect("send");
    for timestamp in 1..=MAX_LOG_BLOCKS + 1 {
        rpc.chain_mut().produce(timestamp).expect("produce");
    }
    let counts = || {
        [
            &LOGS.blocks,
            &LOGS.examined,
            &LOGS.matched,
            &LOGS.over_blocks,
            &LOGS.over_logs,
        ]
        .map(|count| count.load(Relaxed))
    };
    let refused = |range: Value| {
        let client = &client;
        async move {
            let error = client
                .request::<Value, _>("eth_getLogs", rpc_params![range])
                .await;
            assert!(error.is_err(), "{error:?}");
        }
    };

    refused(json!({"fromBlock": "0x1", "toBlock": "0x1"})).await;
    let over = MAX_LOGS as u64 + 1;
    assert_eq!(counts(), [1, over, over, 0, 1]);
    refused(json!({"fromBlock": "0x0", "toBlock": "latest"})).await;
    assert_eq!(counts(), [1, over, over, 1, 1]);
    std::fs::remove_dir_all(data).expect("cleanup");
}
