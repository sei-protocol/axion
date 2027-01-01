//! The JSON-RPC endpoint serves what `cast`, Foundry and sei-load read.

use alloy_consensus::{SignableTransaction, TxEip1559, TxEnvelope};
use alloy_eips::eip2718::Encodable2718;
use alloy_primitives::{keccak256, Signature, TxKind, U256};
use axion_node::Node;
use axion_rpc::{serve, Chain, Rpc};
use jsonrpsee::core::client::{ClientT, Error as ClientError};
use jsonrpsee::http_client::{HttpClient, HttpClientBuilder};
use jsonrpsee::rpc_params;
use jsonrpsee::server::ServerHandle;
use k256::ecdsa::SigningKey;
use serde_json::{json, Value};
use std::sync::atomic::Ordering::Relaxed;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::task::JoinHandle;

const CHAIN_ID: u64 = 713_714;
/// Returns the word 42.
const ANSWER: &str = "602a60005260206000f3";
/// Emits `LOG1(topic 7)` with no data.
const EMITTER: &str = "600760006000a100";
/// Counts down from 600,000, so that a call to it uses 15,621,003 gas.
const BURNER: &str = "620927c05b600190038060045700";
/// Reverts unless more than the EIP-7825 cap of 16,777,216 gas is left.
const GREEDY: &str = "5a630100000010600d575f5ffd5b00";

fn address(key: &SigningKey) -> [u8; 20] {
    let point = key.verifying_key().to_encoded_point(false);
    keccak256(&point.as_bytes()[1..])[12..]
        .try_into()
        .expect("address")
}

fn signed(key: &SigningKey, nonce: u64, to: [u8; 20], value: u64) -> String {
    signed_for(CHAIN_ID, key, nonce, to, value)
}

fn signed_for(chain_id: u64, key: &SigningKey, nonce: u64, to: [u8; 20], value: u64) -> String {
    let tx = TxEip1559 {
        chain_id,
        nonce,
        gas_limit: 100_000,
        max_fee_per_gas: 1_000_000_000,
        max_priority_fee_per_gas: 1_000_000_000,
        to: TxKind::Call(to.into()),
        value: U256::from(value),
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

fn hex20(address: [u8; 20]) -> String {
    format!("0x{}", hex::encode(address))
}

#[tokio::test]
async fn info_methods_answer_as_geth_or_seid() {
    let genesis = json!({"chain_id": CHAIN_ID, "gas_limit": 30_000_000, "alloc": []});
    let data = std::env::temp_dir().join(format!("axion-node-rpc-info-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    let rpc = Rpc::new(Node::open(&genesis, &data).expect("open"));
    let (addr, server) = serve(rpc, "127.0.0.1:0".parse().unwrap()).await.unwrap();
    let client = HttpClientBuilder::default()
        .build(format!("http://{addr}"))
        .unwrap();

    let method = "eth_blobBaseFee";
    for (params, code, message) in [
        (rpc_params![], -32000, "blobs not supported on this chain"),
        (
            rpc_params![true],
            -32602,
            "too many arguments, want at most 0",
        ),
    ] {
        let Err(ClientError::Call(error)) = client.request::<Value, _>(method, params).await else {
            panic!("{method} should return a JSON-RPC error");
        };
        assert_eq!(error.code(), code, "{method}");
        assert_eq!(error.message(), message, "{method}");
        assert!(error.data().is_none(), "{method}");
    }
    // A node that executes its own blocks is never behind, as in geth.
    let syncing: Value = client.request("eth_syncing", rpc_params![]).await.unwrap();
    assert_eq!(syncing, json!(false));
    let Err(ClientError::Call(error)) = client
        .request::<Value, _>("eth_syncing", rpc_params![true])
        .await
    else {
        panic!("eth_syncing should refuse arguments");
    };
    assert_eq!(error.code(), -32602);
    assert_eq!(error.message(), "too many arguments, want at most 0");
    server.stop().unwrap();
    server.stopped().await;
    std::fs::remove_dir_all(data).unwrap();
}

#[tokio::test]
async fn raw_transaction_errors_match_seid() {
    let genesis = json!({"chain_id": CHAIN_ID, "gas_limit": 30_000_000, "alloc": []});
    let data = std::env::temp_dir().join(format!("axion-node-rpc-raw-tx-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    let rpc = Rpc::new(Node::open(&genesis, &data).expect("open"));
    let (addr, server) = serve(rpc, "127.0.0.1:0".parse().unwrap()).await.unwrap();
    let client = HttpClientBuilder::default()
        .build(format!("http://{addr}"))
        .unwrap();
    let hash = format!("0X{}", "aB".repeat(32));
    let bad_hash = format!("0x{}g", "a".repeat(63));
    let missing = "missing value for required argument 0";
    for (params, code, message) in [
        (
            rpc_params![&hash],
            -32000,
            "debug_getRawTransaction is not supported on Sei EVM RPC",
        ),
        (rpc_params![], -32602, missing),
        (rpc_params![Value::Null], -32602, missing),
        (
            rpc_params![true],
            -32602,
            "invalid argument 0: json: cannot unmarshal non-string into Go value of type common.Hash",
        ),
        (
            rpc_params![""],
            -32602,
            "invalid argument 0: hex string has length 0, want 64 for common.Hash",
        ),
        (
            rpc_params!["0x00"],
            -32602,
            "invalid argument 0: hex string has length 2, want 64 for common.Hash",
        ),
        (
            rpc_params!["0x1"],
            -32602,
            "invalid argument 0: json: cannot unmarshal hex string of odd length into Go value of type common.Hash",
        ),
        (
            rpc_params!["aa"],
            -32602,
            "invalid argument 0: json: cannot unmarshal hex string without 0x prefix into Go value of type common.Hash",
        ),
        (
            rpc_params![bad_hash, true],
            -32602,
            "invalid argument 0: json: cannot unmarshal invalid hex string into Go value of type common.Hash",
        ),
        (
            rpc_params![&hash, Value::Null],
            -32602,
            "too many arguments, want at most 1",
        ),
    ] {
        let Err(ClientError::Call(error)) = client
            .request::<Value, _>("debug_getRawTransaction", params)
            .await
        else {
            panic!("debug_getRawTransaction should return a JSON-RPC error");
        };
        assert_eq!(error.code(), code);
        assert_eq!(error.message(), message);
        assert!(error.data().is_none());
    }
    server.stop().unwrap();
    server.stopped().await;
    std::fs::remove_dir_all(data).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn serves_the_ethereum_api() {
    let alice = SigningKey::from_slice(&[1; 32]).expect("key");
    let (answer, emitter, bob) = ([0xa1; 20], [0xe1; 20], [0xb0; 20]);
    let genesis = json!({
        "chain_id": CHAIN_ID,
        "gas_limit": 30_000_000,
        "alloc": [
            {"address": hex::encode(address(&alice)), "balance": "1000000000000000000"},
            {"address": hex::encode(answer), "code": ANSWER},
            {"address": hex::encode(emitter), "code": EMITTER},
        ],
    });
    let data = std::env::temp_dir().join(format!("axion-node-rpc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    let rpc = Rpc::new(Node::open(&genesis, &data).expect("open"));
    let (addr, _server) = serve(rpc.clone(), "127.0.0.1:0".parse().expect("addr"))
        .await
        .expect("serve");
    let client = HttpClientBuilder::default()
        .build(format!("http://{addr}"))
        .expect("client");
    let get = |method: &'static str, params| {
        let client = &client;
        async move {
            client
                .request::<Value, _>(method, params)
                .await
                .unwrap_or_else(|e| panic!("{method}: {e}"))
        }
    };

    assert_eq!(get("eth_chainId", rpc_params![]).await, json!("0xae3f2"));
    assert_eq!(get("eth_blockNumber", rpc_params![]).await, json!("0x0"));
    let method = "eth_feeHistory";
    let fees = get(method, rpc_params!["0x4", "latest", [0.0, 12.5, 100.0]]).await;
    assert_eq!(fees["oldestBlock"], json!("0x0"));
    assert_eq!(
        fees["reward"],
        json!([["0x3b9aca00", "0x3b9aca00", "0x3b9aca00"]])
    );
    assert_eq!(
        get(method, rpc_params!["0x0", "0x1", [50, 10]]).await,
        json!({"oldestBlock": "0x0", "gasUsedRatio": []})
    );
    let too_many = (0..=100).collect::<Vec<_>>();
    for (count, last, percentiles) in [
        ("0x0", json!({}), json!([])),
        ("0x0", json!("latest"), json!(50)),
        ("0x0", json!("latest"), json!(["50"])),
        ("0x1", json!("0x1"), json!([])),
        ("0x1", json!("latest"), json!([50, 10])),
        ("0x1", json!("latest"), json!([50, 50])),
        ("0x1", json!("latest"), json!([-1])),
        ("0x1", json!("latest"), json!([100.1])),
        ("0x1", json!("latest"), json!(["50"])),
        ("0x1", json!("latest"), json!(50)),
        ("0x1", json!("latest"), json!(too_many)),
    ] {
        let params = rpc_params![count, &last, &percentiles];
        let Err(ClientError::Call(error)) = client.request::<Value, _>(method, params).await else {
            panic!("{method} should reject {last} {percentiles}");
        };
        assert_eq!(error.code(), -32602, "{last} {percentiles}");
    }
    let call = json!({"to": hex20(answer)});
    assert_eq!(
        get("eth_call", rpc_params![call.clone(), "latest"]).await,
        json!(format!("0x{:064x}", 42))
    );
    let transfer = json!({"from": hex20(address(&alice)), "to": hex20(bob), "value": "0x1"});
    assert_eq!(
        get("eth_estimateGas", rpc_params![transfer.clone()]).await,
        json!("0x5208")
    );
    let empty = json!({hex20(address(&alice)): {}});
    let zero = json!({hex20(address(&alice)): {"balance": "0x0"}});
    let sender = alloy_primitives::Address::from(address(&alice)).to_checksum(None);
    for (method, expected) in [("eth_call", "0x"), ("eth_estimateGas", "0x5208")] {
        let params = rpc_params![transfer.clone(), "latest", empty.clone()];
        assert_eq!(get(method, params).await, json!(expected));
        let params = rpc_params![transfer.clone(), "latest", zero.clone()];
        let err = client
            .request::<Value, _>(method, params)
            .await
            .unwrap_err();
        assert!(matches!(err, ClientError::Call(e) if e.code() == -32000));

        let mut tx = transfer.clone();
        tx["chainId"] = json!("0xae3f2");
        tx["gasPrice"] = Value::Null;
        tx["maxFeePerGas"] = json!("0x0");
        assert_eq!(get(method, rpc_params![tx]).await, json!(expected));
        for (key, value, message) in [
            ("chainId", "0x1", "chainId does not match"),
            ("maxFeePerGas", "0x0", "both gasPrice"),
            ("maxPriorityFeePerGas", "0x0", "both gasPrice"),
        ] {
            let mut tx = transfer.clone();
            tx["gasPrice"] = json!("0x0");
            tx[key] = json!(value);
            let params = rpc_params![tx];
            let result = client.request::<Value, _>(method, params).await;
            let Err(ClientError::Call(error)) = result else {
                panic!("{method} should reject {key}");
            };
            assert_eq!(error.code(), -32000);
            assert!(error.message().contains(message), "{error}");
        }

        let mut tx = transfer.clone();
        tx["maxPriorityFeePerGas"] = json!("0x0");
        assert_eq!(get(method, rpc_params![&tx]).await, json!(expected));
        tx["maxPriorityFeePerGas"] = json!("0x2");
        tx["maxFeePerGas"] = json!("0x2");
        assert_eq!(get(method, rpc_params![tx]).await, json!(expected));
        for cap in [None, Some(1)] {
            let mut tx = transfer.clone();
            tx["maxPriorityFeePerGas"] = json!("0x2");
            if let Some(cap) = cap {
                tx["maxFeePerGas"] = json!(format!("0x{cap:x}"));
            }
            let result = client.request::<Value, _>(method, rpc_params![tx]).await;
            let Err(ClientError::Call(error)) = result else {
                panic!("{method} should reject a tip above the fee cap");
            };
            assert_eq!(error.code(), -32000);
            let cap = cap.unwrap_or_default();
            assert_eq!(
                error.message(),
                format!(
                    "max priority fee per gas higher than max fee per gas: address {sender}, \
                     maxPriorityFeePerGas: 2, maxFeePerGas: {cap}"
                )
            );
        }
    }
    let unfunded = json!({"from": hex20([0xf0; 20]), "to": hex20(bob), "value": "0x5"});
    let funded = json!({hex20([0xf0; 20]): {"balance": "0x5"}});
    assert_eq!(
        get(
            "eth_estimateGas",
            rpc_params![unfunded.clone(), "latest", funded.clone()]
        )
        .await,
        json!("0x5208")
    );
    let priced =
        json!({"from": hex20([0xf0; 20]), "to": hex20(bob), "value": "0x5", "gasPrice": "0x1"});
    assert!(client
        .request::<Value, _>(
            "eth_estimateGas",
            rpc_params![priced.clone(), "latest", funded]
        )
        .await
        .is_err());
    let affordable = json!({hex20([0xf0; 20]): {"balance": format!("0x{:x}", 21_005)}});
    assert_eq!(
        get("eth_estimateGas", rpc_params![priced, "latest", affordable]).await,
        json!("0x5208")
    );
    assert!(client
        .request::<Value, _>("eth_estimateGas", rpc_params![unfunded])
        .await
        .is_err());
    let listed = json!({
        "to": hex20(bob),
        "accessList": [{"address": hex20(bob), "storageKeys": [format!("0x{:064x}", 1)]}],
    });
    assert_eq!(
        get("eth_estimateGas", rpc_params![listed]).await,
        json!(format!("0x{:x}", 21_000 + 2_400 + 1_900))
    );

    let pay_raw = signed(&alice, 0, bob, 7);
    let pay = get("eth_sendRawTransaction", rpc_params![pay_raw.clone()]).await;
    let emit = get(
        "eth_sendRawTransaction",
        rpc_params![signed(&alice, 1, emitter, 0)],
    )
    .await;
    let alice_hex = hex20(address(&alice));
    assert_eq!(
        get(
            "eth_getTransactionCount",
            rpc_params![alice_hex.clone(), "pending"]
        )
        .await,
        json!("0x2")
    );
    assert_eq!(
        get(
            "eth_getTransactionCount",
            rpc_params![alice_hex.clone(), "latest"]
        )
        .await,
        json!("0x0")
    );
    assert_eq!(
        get("eth_getTransactionReceipt", rpc_params![pay.clone()]).await,
        Value::Null
    );
    let pending = get("eth_getTransactionByHash", rpc_params![pay.clone()]).await;
    assert_eq!(pending["hash"], json!(pay));
    assert_eq!(pending["blockHash"], Value::Null);
    let raw = |hash| get("eth_getRawTransactionByHash", rpc_params![hash]);
    assert_eq!(raw(pay.clone()).await, json!(pay_raw));
    assert_eq!(raw(json!(format!("0x{:064x}", 1))).await, Value::Null);
    assert_eq!(get("net_peerCount", rpc_params![]).await, json!("0x0"));

    let blocks = get("eth_newBlockFilter", rpc_params![]).await;
    let topic = format!("0x{:064x}", 7);
    let criteria = json!({"address": hex20(emitter), "topics": [topic]});
    let emitted = get("eth_newFilter", rpc_params![criteria]).await;
    let from_genesis = json!({"fromBlock": "earliest", "topics": [format!("0x{:064x}", 8)]});
    let unmatched = get("eth_newFilter", rpc_params![from_genesis]).await;
    let genesis = json!({"fromBlock": "earliest", "toBlock": "earliest"});
    let genesis = get("eth_newFilter", rpc_params![genesis]).await;
    let bad_hash = json!({"blockHash": "0x01"});
    assert!(client
        .request::<Value, _>("eth_newFilter", rpc_params![bad_hash])
        .await
        .is_err());
    assert_ne!(blocks, emitted);
    assert_eq!(
        get("eth_getFilterChanges", rpc_params![blocks.clone()]).await,
        json!([])
    );
    for (params, code, message) in [
        (
            rpc_params![],
            -32000,
            "eth_newPendingTransactionFilter is not supported on Sei EVM RPC",
        ),
        (
            rpc_params![true],
            -32000,
            "eth_newPendingTransactionFilter is not supported on Sei EVM RPC",
        ),
        (
            rpc_params![false, Value::Null],
            -32602,
            "too many arguments, want at most 1",
        ),
    ] {
        let Err(ClientError::Call(error)) = client
            .request::<Value, _>("eth_newPendingTransactionFilter", params)
            .await
        else {
            panic!("pending transaction filter should return a JSON-RPC error");
        };
        assert_eq!(error.code(), code);
        assert_eq!(error.message(), message);
        assert!(error.data().is_none());
    }

    rpc.chain_mut().produce(1).expect("block 1");
    rpc.announce();
    assert_eq!(get("eth_blockNumber", rpc_params![]).await, json!("0x1"));
    assert_eq!(
        get("eth_getBalance", rpc_params![hex20(bob), "latest"]).await,
        json!("0x7")
    );
    let again = client
        .request::<Value, _>(
            "eth_sendRawTransaction",
            rpc_params![signed(&alice, 0, bob, 7)],
        )
        .await;
    assert!(
        again
            .as_ref()
            .is_err_and(|e| e.to_string().contains("already known")),
        "{again:?}"
    );
    let receipt = get("eth_getTransactionReceipt", rpc_params![pay.clone()]).await;
    assert_eq!(raw(pay.clone()).await, json!(pay_raw));
    assert_eq!(receipt["status"], json!("0x1"));
    assert_eq!(receipt["gasUsed"], json!("0x5208"));
    assert_eq!(receipt["to"], json!(hex20(bob)));
    let receipt = get("eth_getTransactionReceipt", rpc_params![emit.clone()]).await;
    // The payment before it in the block emits the EIP-7708 transfer log 0.
    assert_eq!(receipt["logs"][0]["logIndex"], json!("0x1"));
    assert_eq!(receipt["logs"][0]["transactionIndex"], json!("0x1"));

    let block = get("eth_getBlockByNumber", rpc_params!["latest", false]).await;
    assert_eq!(block["transactions"], json!([pay, emit]));
    assert_eq!(
        get(
            "eth_getBlockByHash",
            rpc_params![block["hash"].clone(), false]
        )
        .await,
        block
    );
    let full = get("eth_getBlockByNumber", rpc_params!["latest", true]).await;
    assert_eq!(full["transactions"][1]["hash"], json!(emit));
    assert_eq!(full["transactions"][1]["transactionIndex"], json!("0x1"));
    let by_hash = rpc_params![block["hash"].clone(), "0x1"];
    assert_eq!(
        get("eth_getTransactionByBlockHashAndIndex", by_hash).await,
        full["transactions"][1]
    );
    assert_eq!(
        get(
            "eth_getTransactionByBlockNumberAndIndex",
            rpc_params!["0x1", "0x0"]
        )
        .await,
        full["transactions"][0]
    );
    assert_eq!(
        get(
            "eth_getTransactionByBlockNumberAndIndex",
            rpc_params!["0x1", "0x2"]
        )
        .await,
        Value::Null
    );
    let count = rpc_params![block["hash"].clone()];
    assert_eq!(
        get("eth_getBlockTransactionCountByHash", count).await,
        json!("0x2")
    );
    let receipts = get("eth_getBlockReceipts", rpc_params!["latest"]).await;
    assert_eq!(receipts[1], receipt);
    let by_hash = rpc_params![block["hash"].clone()];
    assert_eq!(get("eth_getBlockReceipts", by_hash).await, receipts);
    let by_object = rpc_params![json!({"blockHash": block["hash"]})];
    assert_eq!(get("eth_getBlockReceipts", by_object).await, receipts);
    // A lone call is answered with the block's shared JSON as the body, and
    // reads as the server's own answer does, which a batch still gets.
    let calls = axion_rpc::CALLS.get().expect("counted");
    let counted = || {
        let (_, count) = calls
            .iter()
            .find(|(m, _)| *m == "eth_getBlockReceipts")
            .unwrap();
        count.calls.load(Relaxed)
    };
    for (id, params) in [
        (json!(7), json!(["latest"])),
        (json!("a\"b"), json!([block["hash"]])),
        (Value::Null, json!([{"blockHash": block["hash"]}])),
        (json!(8), json!(["0x99"])),
        (json!(9), json!([])),
    ] {
        let call =
            json!({"jsonrpc": "2.0", "id": id, "method": "eth_getBlockReceipts", "params": params});
        // The last call has no block to name, which the server refuses.
        let (before, bodies, refused) = (counted(), calls.bodies(), id == json!(9));
        let lone = post(addr, call.clone()).await;
        assert!(counted() > before, "{call}");
        assert_eq!(calls.bodies() > bodies, !refused, "{call}");
        let bodies = calls.bodies();
        assert_eq!(json!([lone]), post(addr, json!([call])).await, "{call}");
        assert_eq!(calls.bodies(), bodies, "{call}");
    }
    // An array of a call's fields is a batch to the server, not a call.
    let bodies = calls.bodies();
    let fields = post(addr, json!(["2.0", 7, "eth_getBlockReceipts", ["latest"]])).await;
    assert_eq!(fields.as_array().map(Vec::len), Some(4), "{fields}");
    assert_eq!(calls.bodies(), bodies);
    let unknown = format!("0x{:064x}", 9);
    for (method, params) in [
        ("eth_getBlockReceipts", rpc_params![unknown.clone()]),
        (
            "eth_getBlockReceipts",
            rpc_params![json!({"blockHash": unknown})],
        ),
        (
            "eth_getBlockTransactionCountByHash",
            rpc_params![unknown.clone()],
        ),
        (
            "eth_getTransactionByBlockHashAndIndex",
            rpc_params![unknown.clone(), "0x0"],
        ),
    ] {
        assert_eq!(get(method, params).await, Value::Null, "{method}");
    }
    let topic = format!("0x{:064x}", 7);
    let scans = |logs: &axion_rpc::Logs| {
        [&logs.blocks, &logs.examined, &logs.matched].map(|count| count.load(Relaxed))
    };
    let before = scans(&axion_rpc::LOGS);
    let logs = get(
        "eth_getLogs",
        rpc_params![json!({"fromBlock": "0x0", "address": hex20(emitter), "topics": [topic]})],
    )
    .await;
    assert_eq!(logs.as_array().map(Vec::len), Some(1));
    // Other tests scan too, so the counts grow by at least these.
    let after = scans(&axion_rpc::LOGS);
    let head = get("eth_blockNumber", rpc_params![]).await;
    let head = u64::from_str_radix(head.as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
    for (grown, least) in after
        .iter()
        .zip(&before)
        .map(|(a, b)| a - b)
        .zip([head + 1, 1, 1])
    {
        assert!(grown >= least, "{before:?} {after:?}");
    }
    let changes = rpc_params![blocks.clone()];
    assert_eq!(
        get("eth_getFilterChanges", changes).await,
        json!([block["hash"]])
    );
    let changes = rpc_params![emitted.clone()];
    assert_eq!(get("eth_getFilterChanges", changes).await, logs);
    let changes = rpc_params![emitted.clone()];
    assert_eq!(get("eth_getFilterChanges", changes).await, json!([]));
    let all = rpc_params![emitted.clone()];
    assert_eq!(get("eth_getFilterLogs", all).await, logs);
    let changes = rpc_params![unmatched.clone()];
    assert_eq!(get("eth_getFilterChanges", changes).await, json!([]));
    let changes = rpc_params![genesis.clone()];
    assert_eq!(get("eth_getFilterChanges", changes).await, json!([]));
    let uninstall = rpc_params![emitted.clone()];
    assert_eq!(get("eth_uninstallFilter", uninstall).await, json!(true));
    let uninstall = rpc_params![emitted.clone()];
    assert_eq!(get("eth_uninstallFilter", uninstall).await, json!(false));
    assert!(client
        .request::<Value, _>("eth_getFilterChanges", rpc_params![emitted])
        .await
        .is_err());
    let none = get(
        "eth_getLogs",
        rpc_params![json!({"topics": [format!("0x{:064x}", 8)]})],
    )
    .await;
    assert_eq!(none, json!([]));
    assert!(client
        .request::<Value, _>("eth_getBalance", rpc_params![hex20(bob), "0x0"])
        .await
        .is_err());
    assert!(client
        .request::<Value, _>(
            "eth_sendRawTransaction",
            rpc_params![signed(&alice, 0, bob, 1)]
        )
        .await
        .is_err());
    std::fs::remove_dir_all(&data).expect("cleanup");
}

#[tokio::test(flavor = "multi_thread")]
async fn forwards_raw_transactions() {
    let alice = SigningKey::from_slice(&[1; 32]).expect("key");
    let genesis = json!({
        "chain_id": CHAIN_ID,
        "alloc": [{"address": hex::encode(address(&alice)), "balance": "1000000000000000000"}],
    });
    let dir =
        |name: &str| std::env::temp_dir().join(format!("axion-{name}-{}", std::process::id()));
    let open = |name: &str, gas_limit: u64| {
        let data = dir(name);
        let _ = std::fs::remove_dir_all(&data);
        let mut genesis = genesis.clone();
        genesis["gas_limit"] = json!(gas_limit);
        Node::open(&genesis, &data).expect("open")
    };
    let local = "127.0.0.1:0".parse().expect("addr");
    let upstream = Rpc::new(open("upstream", 30_000_000));
    let (upstream, _upstream) = serve(upstream, local).await.expect("serve");
    // Its block gas limit is below the transactions', so its own mempool would refuse them.
    let forwarding = Rpc::forwarding(open("forwarding", 50_000), &format!("http://{upstream}"));
    let (addr, _server) = serve(forwarding.expect("client"), local)
        .await
        .expect("serve");
    let client = |addr| {
        HttpClientBuilder::default()
            .build(format!("http://{addr}"))
            .expect("client")
    };
    let (upstream, forwarding) = (client(upstream), client(addr));
    let alice_hex = hex20(address(&alice));
    let nonce = |client| pending_nonce(client, alice_hex.clone());

    let pay = signed(&alice, 0, [0xb0; 20], 7);
    let send = |raw: &str| {
        forwarding.request::<Value, _>("eth_sendRawTransaction", rpc_params![raw.to_owned()])
    };
    let hash = keccak256(hex::decode(&pay[2..]).expect("hex"));
    assert_eq!(
        send(&pay).await.expect("forwarded"),
        json!(hash.to_string())
    );
    assert_eq!(nonce(&upstream).await, json!("0x1"));
    assert_eq!(nonce(&forwarding).await, json!("0x1"));
    let latest = rpc_params![alice_hex.clone(), "latest"];
    let count = forwarding.request::<Value, _>("eth_getTransactionCount", latest);
    assert_eq!(count.await.expect("nonce"), json!("0x0"));
    let by_hash = rpc_params![hash.to_string()];
    let pending: Value = forwarding
        .request("eth_getTransactionByHash", by_hash.clone())
        .await
        .expect("pending");
    let upstream_view: Value = upstream
        .request("eth_getTransactionByHash", by_hash)
        .await
        .expect("pending");
    assert_eq!(pending, upstream_view);
    assert_eq!(pending["hash"], json!(hash.to_string()));

    let foreign = signed_for(CHAIN_ID + 1, &alice, 1, [0xb0; 20], 7);
    let rejected = upstream
        .request::<Value, _>("eth_sendRawTransaction", rpc_params![foreign.clone()])
        .await
        .expect_err("foreign");
    assert_eq!(
        send(&foreign).await.expect_err("foreign").to_string(),
        rejected.to_string()
    );
    assert!(send("0x02").await.is_err());
    assert_eq!(nonce(&upstream).await, json!("0x1"));
    for name in ["upstream", "forwarding"] {
        std::fs::remove_dir_all(dir(name)).expect("cleanup");
    }
}

/// A node whose every sender is in the shard of the node at `owner`.
struct Routed {
    node: Node,
    owner: String,
}

impl axion_rpc::Chain for Routed {
    fn chain_id(&self) -> u64 {
        self.node.chain_id()
    }
    fn forks(&self) -> axion_executor::ForkSchedule {
        self.node.forks()
    }
    fn gas_limit(&self) -> u64 {
        self.node.gas_limit()
    }
    fn head(&self) -> axion_rpc::Head {
        self.node.head()
    }
    fn state(&self) -> &axion_executor::FlatState {
        self.node.state()
    }
    fn block(&self, number: u64) -> Option<axion_rpc::BlockRef<'_>> {
        self.node.block(number)
    }
    fn block_by_hash(&self, hash: &[u8; 32]) -> Option<axion_rpc::BlockRef<'_>> {
        self.node.block_by_hash(hash)
    }
    fn transaction(&self, hash: &[u8; 32]) -> axion_rpc::Transaction<'_> {
        self.node.transaction(hash)
    }
    fn submit(&self, raw: Vec<u8>) -> Result<[u8; 32], String> {
        self.node.submit(raw)
    }
    fn pending_nonce(&self, sender: &[u8; 20]) -> Result<u64, axion_executor::StateReadError> {
        self.node.pending_nonce(sender)
    }
    fn owner(&self, _sender: &[u8; 20]) -> Option<String> {
        Some(self.owner.clone())
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn routes_transactions_to_their_owner() {
    let alice = SigningKey::from_slice(&[1; 32]).expect("key");
    let genesis = json!({
        "chain_id": CHAIN_ID,
        "alloc": [{"address": hex::encode(address(&alice)), "balance": "1000000000000000000"}],
    });
    let local = "127.0.0.1:0".parse().expect("addr");
    let alice_hex = hex20(address(&alice));
    let pay = |nonce| signed(&alice, nonce, [0xb0; 20], 7);
    let client = |addr| {
        HttpClientBuilder::default()
            .build(format!("http://{addr}"))
            .expect("client")
    };
    for scheme in ["ws", "http", "ws-unreachable", "http-unreachable"] {
        let dir = |name: &str| {
            std::env::temp_dir().join(format!(
                "axion-route-{scheme}-{name}-{}",
                std::process::id()
            ))
        };
        let open = |name: &str, gas_limit: u64| {
            let data = dir(name);
            let _ = std::fs::remove_dir_all(&data);
            let mut genesis = genesis.clone();
            genesis["gas_limit"] = json!(gas_limit);
            Node::open(&genesis, &data).expect("open")
        };
        let (owner, _owner) = serve(Rpc::new(open("owner", 30_000_000)), local)
            .await
            .expect("serve");
        let (gas_limit, url) = match scheme {
            // The owner cannot be reached, so the transactions stay here.
            "ws-unreachable" => (30_000_000, "ws://127.0.0.1:1".to_owned()),
            "http-unreachable" => (30_000_000, "http://127.0.0.1:1".to_owned()),
            // Below the transactions' gas, so this node's mempool refuses them.
            _ => (50_000, format!("{scheme}://{owner}")),
        };
        let routed = Routed {
            node: open("routed", gas_limit),
            owner: url,
        };
        let (routed, _routed) = serve(Rpc::new(routed), local).await.expect("serve");
        let (owner, routed) = (client(owner), client(routed));
        let send = |raw: String| {
            let routed = &routed;
            async move {
                routed
                    .request::<Value, _>("eth_sendRawTransaction", rpc_params![raw])
                    .await
            }
        };
        // The owner is dialled on the first transaction for it.
        let mut sent = send(pay(0)).await;
        for _ in 0..100 {
            if sent.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
            sent = send(pay(0)).await;
        }
        let hash = keccak256(hex::decode(&pay(0)[2..]).expect("hex"));
        assert_eq!(sent.expect(scheme), json!(hash.to_string()), "{scheme}");
        // Wait until the owner has received the first routed transaction before
        // sending the next one.
        if !scheme.ends_with("unreachable") {
            tokio::time::timeout(Duration::from_secs(5), async {
                while pending_nonce(&owner, alice_hex.clone()).await != json!("0x1") {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap_or_else(|_| panic!("{scheme}: owner did not receive first routed tx"));
        } else {
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        assert!(send(pay(1)).await.is_ok(), "{scheme}");
        assert!(send("0x02".into()).await.is_err(), "{scheme}");
        let held = if scheme.ends_with("unreachable") {
            "0x0"
        } else {
            "0x2"
        };
        assert_eq!(pending_nonce(&owner, alice_hex.clone()).await, json!(held));
        assert_eq!(
            pending_nonce(&routed, alice_hex.clone()).await,
            json!("0x2")
        );
        let latest = rpc_params![alice_hex.clone(), "latest"];
        let count = routed.request::<Value, _>("eth_getTransactionCount", latest);
        assert_eq!(count.await.expect("nonce"), json!("0x0"));
        for name in ["owner", "routed"] {
            std::fs::remove_dir_all(dir(name)).expect("cleanup");
        }
    }
}

async fn pending_nonce(client: &HttpClient, address: String) -> Value {
    client
        .request("eth_getTransactionCount", rpc_params![address, "pending"])
        .await
        .expect("nonce")
}

/// Starts a 10M-gas `method` call to `code` on a node of its own, whose
/// genesis also holds `alloc`.
async fn spin(
    name: &str,
    code: &str,
    method: &'static str,
    mut alloc: Vec<Value>,
) -> (
    Arc<Rpc<Node>>,
    JoinHandle<Result<Value, ClientError>>,
    ServerHandle,
) {
    let spin = [0x5f; 20];
    alloc.push(json!({"address": hex::encode(spin), "code": code}));
    let genesis = json!({
        "chain_id": CHAIN_ID,
        "gas_limit": 30_000_000,
        "alloc": alloc,
    });
    let data = std::env::temp_dir().join(format!("axion-node-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    let rpc = Rpc::new(Node::open(&genesis, &data).expect("open"));
    let local = "127.0.0.1:0".parse().expect("addr");
    let (addr, server) = serve(rpc.clone(), local).await.expect("serve");
    let client = HttpClientBuilder::default()
        .build(format!("http://{addr}"))
        .expect("client");
    let call = tokio::spawn(async move {
        let spin = json!({"to": hex20(spin), "gas": "0x989680"});
        client.request::<Value, _>(method, rpc_params![spin]).await
    });
    (rpc, call, server)
}

#[tokio::test(flavor = "multi_thread")]
async fn serves_a_request_beside_hundreds_in_flight() {
    use tokio::io::AsyncWriteExt;
    let genesis = json!({"chain_id": CHAIN_ID, "gas_limit": 30_000_000, "alloc": []});
    let data = std::env::temp_dir().join(format!("axion-node-busy-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    let rpc = Rpc::new(Node::open(&genesis, &data).expect("open"));
    let local = "127.0.0.1:0".parse().expect("addr");
    let (addr, _server) = serve(rpc, local).await.expect("serve");
    // Each sends the head of a request and holds back its body.
    let mut waiting = Vec::new();
    for _ in 0..200 {
        let mut stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
        let head =
            "POST / HTTP/1.1\r\ncontent-type: application/json\r\ncontent-length: 64\r\n\r\n";
        stream.write_all(head.as_bytes()).await.expect("write");
        waiting.push(stream);
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    let client = HttpClientBuilder::default()
        .build(format!("http://{addr}"))
        .expect("client");
    let head = client.request::<Value, _>("eth_blockNumber", rpc_params![]);
    assert_eq!(head.await.expect("served"), json!("0x0"));
}

#[tokio::test(flavor = "multi_thread")]
async fn refuses_a_request_body_over_the_limit() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let genesis = json!({"chain_id": CHAIN_ID, "gas_limit": 30_000_000, "alloc": []});
    let data = std::env::temp_dir().join(format!("axion-node-body-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    let rpc = Rpc::new(Node::open(&genesis, &data).expect("open"));
    let local = "127.0.0.1:0".parse().expect("addr");
    let (addr, _server) = serve(rpc, local).await.expect("serve");
    let mut stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
    let head = format!(
        "POST / HTTP/1.1\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n",
        axion_rpc::MAX_REQUEST_BODY + 1
    );
    stream.write_all(head.as_bytes()).await.expect("write");
    let mut status = [0; 12];
    let read = stream.read_exact(&mut status);
    tokio::time::timeout(Duration::from_secs(10), read)
        .await
        .expect("answered before the body")
        .expect("read");
    assert_eq!(&status, b"HTTP/1.1 413");
}

#[tokio::test(flavor = "multi_thread")]
async fn serves_batches_up_to_the_limit() {
    let genesis = json!({"chain_id": CHAIN_ID, "gas_limit": 30_000_000, "alloc": []});
    let data = std::env::temp_dir().join(format!("axion-node-batch-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    let rpc = Rpc::new(Node::open(&genesis, &data).expect("open"));
    let local = "127.0.0.1:0".parse().expect("addr");
    let (addr, _server) = serve(rpc, local).await.expect("serve");
    let batch = |len: u32| {
        let calls = (0..len)
            .map(|id| json!({"jsonrpc": "2.0", "id": id, "method": "eth_blockNumber"}))
            .collect();
        post(addr, Value::Array(calls))
    };
    let full = batch(axion_rpc::MAX_BATCH).await;
    assert_eq!(
        full.as_array().map(Vec::len),
        Some(axion_rpc::MAX_BATCH as usize)
    );
    let over = batch(axion_rpc::MAX_BATCH + 1).await;
    let code = jsonrpsee::types::error::TOO_BIG_BATCH_REQUEST_CODE;
    assert_eq!(over["error"]["code"], json!(code), "{over}");
}

#[tokio::test(flavor = "multi_thread")]
async fn caps_only_the_responses_of_a_batch() {
    let big = [0xb1; 20];
    let code = "00".repeat(6 * 1024 * 1024);
    let genesis = json!({
        "chain_id": CHAIN_ID,
        "gas_limit": 30_000_000,
        "alloc": [{"address": hex::encode(big), "code": code}],
    });
    let data = std::env::temp_dir().join(format!("axion-node-response-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    let rpc = Rpc::new(Node::open(&genesis, &data).expect("open"));
    let local = "127.0.0.1:0".parse().expect("addr");
    let (addr, _server) = serve(rpc, local).await.expect("serve");
    let call = |id: u32| {
        let params = json!([format!("0x{}", hex::encode(big)), "latest"]);
        json!({"jsonrpc": "2.0", "id": id, "method": "eth_getCode", "params": params})
    };
    let one = post(addr, call(1)).await;
    let result = one["result"].as_str().expect("code");
    assert!(
        result.len() > 10 * 1024 * 1024
            && result.len() * 2 > axion_rpc::MAX_BATCH_RESPONSE as usize
    );
    let two = post(addr, json!([call(1), call(2)])).await;
    let code = jsonrpsee::types::error::TOO_BIG_BATCH_RESPONSE_CODE;
    assert_eq!(two["error"]["code"], json!(code));
    std::fs::remove_dir_all(&data).expect("cleanup");
}

#[tokio::test(flavor = "multi_thread")]
async fn refuses_raw_transactions_over_the_limit() {
    let genesis = json!({"chain_id": CHAIN_ID, "gas_limit": 30_000_000, "alloc": []});
    let data = std::env::temp_dir().join(format!("axion-node-raw-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    let rpc = Rpc::new(Node::open(&genesis, &data).expect("open"));
    let local = "127.0.0.1:0".parse().expect("addr");
    let (addr, _server) = serve(rpc, local).await.expect("serve");
    let send = |size: usize| {
        let raw = format!("0x{}", "00".repeat(size));
        let call =
            json!({"jsonrpc": "2.0", "id": 1, "method": "eth_sendRawTransaction", "params": [raw]});
        post(addr, call)
    };
    let max = axion_rpc::MAX_RAW_TX;
    let full = send(max).await;
    let refusal = full["error"]["message"].as_str().expect("refused");
    assert!(!refusal.contains("oversized"), "{full}");
    let over = send(max + 1).await;
    let refusal = format!("oversized data: transaction size {}, limit {max}", max + 1);
    assert_eq!(over["error"]["message"], json!(refusal), "{over}");
    std::fs::remove_dir_all(&data).expect("cleanup");
}

/// Posts `body` and returns the decoded answer.
async fn post(addr: std::net::SocketAddr, body: Value) -> Value {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let body = body.to_string();
    let mut stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
    let head = format!(
        "POST / HTTP/1.1\r\nhost: axion\r\ncontent-type: application/json\r\n\
         content-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await.expect("write");
    stream.write_all(body.as_bytes()).await.expect("write");
    let mut answer = String::new();
    stream.read_to_string(&mut answer).await.expect("read");
    let (_, body) = answer.split_once("\r\n\r\n").expect("http answer");
    serde_json::from_str(body).expect("json")
}

#[tokio::test(flavor = "multi_thread")]
async fn estimates_gas_up_to_the_most_a_transaction_may_declare() {
    let burner = [0xbe; 20];
    let genesis = json!({
        "chain_id": CHAIN_ID,
        "gas_limit": 30_000_000,
        "alloc": [
            {"address": hex::encode(burner), "code": BURNER},
            {"address": hex::encode([0x9e; 20]), "code": GREEDY},
        ],
    });
    let data = std::env::temp_dir().join(format!("axion-node-burner-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    let rpc = Rpc::new(Node::open(&genesis, &data).expect("open"));
    let (addr, _server) = serve(rpc, "127.0.0.1:0".parse().expect("addr"))
        .await
        .expect("serve");
    let client = HttpClientBuilder::default()
        .build(format!("http://{addr}"))
        .expect("client");
    let call = json!({"to": hex20(burner)});
    let gas = client
        .request::<Value, _>("eth_estimateGas", rpc_params![call])
        .await;
    assert_eq!(gas.expect("estimate"), json!(format!("0x{:x}", 15_621_003)));
    let greedy = json!({"to": hex20([0x9e; 20]), "gas": format!("0x{:x}", 30_000_000)});
    let called = client
        .request::<Value, _>("eth_call", rpc_params![greedy.clone()])
        .await;
    assert_eq!(called.expect("call"), json!("0x"));
    let estimated = client
        .request::<Value, _>("eth_estimateGas", rpc_params![greedy])
        .await;
    assert!(estimated.is_err(), "estimated {estimated:?} above the cap");
    std::fs::remove_dir_all(&data).expect("cleanup");
}

#[tokio::test(flavor = "multi_thread")]
async fn simulations_leave_the_chain_unlocked() {
    let (rpc, call, _server) = spin("spin", "5b600056", "eth_estimateGas", vec![]).await;
    let (started, mut longest) = (Instant::now(), Duration::ZERO);
    while !call.is_finished() {
        let waiting = Instant::now();
        drop(rpc.chain_mut());
        longest = longest.max(waiting.elapsed());
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    let ran = started.elapsed();
    assert!(call.await.expect("join").is_err(), "it runs out of gas");
    assert!(
        longest * 10 < ran,
        "waited {longest:?} for the lock during a {ran:?} simulation"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_simulation_sees_one_head_while_blocks_land() {
    let key = SigningKey::from_slice(&[7; 32]).expect("key");
    let (a, b) = ([0xa0; 20], [0xb0; 20]);
    // Returns the balance of `a`, then after 3000 reads of new accounts the
    // balance of `b`.
    let code = format!(
        "73{}31610bb85b80156029575a3150600190036019565b50600052\
         73{}3160205260406000f3",
        hex::encode(a),
        hex::encode(b),
    );
    let funded = json!({"address": hex::encode(address(&key)), "balance": "1000000000000000000"});
    let (rpc, call, _server) = spin("moving", &code, "eth_call", vec![funded]).await;
    // Every block pays `a` and `b` the same.
    let (mut nonce, mut timestamp) = (0, 1);
    while !call.is_finished() {
        for to in [a, b] {
            let raw = hex::decode(&signed(&key, nonce, to, 1)[2..]).expect("raw");
            rpc.chain().submit(raw).expect("submit");
            nonce += 1;
        }
        rpc.chain_mut().produce(timestamp).expect("produce");
        timestamp += 1;
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    let out = call.await.expect("join").expect("served");
    let out = out.as_str().expect("hex");
    assert_eq!(out.len(), 2 + 128, "{out}");
    assert_eq!(out[2..66], out[66..], "the balances of one head");
}

#[tokio::test(flavor = "multi_thread")]
async fn takes_a_transaction_while_a_reader_holds_the_chain() {
    let key = SigningKey::from_slice(&[7; 32]).expect("key");
    let genesis = json!({
        "chain_id": CHAIN_ID,
        "gas_limit": 30_000_000,
        "alloc": [{"address": hex::encode(address(&key)), "balance": "1000000000000000000"}],
    });
    let data = std::env::temp_dir().join(format!("axion-node-shared-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    let rpc = Rpc::new(Node::open(&genesis, &data).expect("open"));
    let local = "127.0.0.1:0".parse().expect("addr");
    let (addr, _server) = serve(rpc.clone(), local).await.expect("serve");
    let client = HttpClientBuilder::default()
        .build(format!("http://{addr}"))
        .expect("client");
    let (held, holding) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let reader = {
        let rpc = rpc.clone();
        std::thread::spawn(move || {
            let _chain = rpc.chain();
            held.send(()).expect("held");
            let _ = released.recv();
        })
    };
    holding.recv().expect("holding");
    let raw = signed(&key, 0, [1; 20], 1);
    let sent = client.request::<Value, _>("eth_sendRawTransaction", rpc_params![raw]);
    let sent = tokio::time::timeout(Duration::from_secs(10), sent).await;
    drop(release);
    reader.join().expect("reader");
    sent.expect("taken beside the reader").expect("taken");
    assert_eq!(rpc.chain().pending(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_call_runs_in_the_head_block() {
    let key = SigningKey::from_slice(&[7; 32]).expect("key");
    let context = [0xc0; 20];
    let genesis = json!({
        "chain_id": CHAIN_ID,
        "gas_limit": 30_000_000,
        "alloc": [
            {"address": hex::encode(address(&key)), "balance": "1000000000000000000"},
            // Returns NUMBER, TIMESTAMP and BLOCKHASH(NUMBER - 1).
            {"address": hex::encode(context), "code": "435f524260205243600190034060405260605ff3"},
        ],
    });
    let data = std::env::temp_dir().join(format!("axion-node-context-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    let rpc = Rpc::new(Node::open(&genesis, &data).expect("open"));
    for (nonce, timestamp) in [(0, 5), (1, 9)] {
        let raw = hex::decode(&signed(&key, nonce, [0xb0; 20], 1)[2..]).expect("raw");
        rpc.chain().submit(raw).expect("submit");
        rpc.chain_mut().produce(timestamp).expect("produce");
    }
    let (addr, _server) = serve(rpc.clone(), "127.0.0.1:0".parse().expect("addr"))
        .await
        .expect("serve");
    let client = HttpClientBuilder::default()
        .build(format!("http://{addr}"))
        .expect("client");
    let call = json!({"to": hex20(context)});
    let out: Value = client
        .request("eth_call", rpc_params![call, "latest"])
        .await
        .expect("call");
    let head: Value = client
        .request("eth_getBlockByNumber", rpc_params!["latest", false])
        .await
        .expect("head");
    let parent = head["parentHash"].as_str().expect("parent");
    assert_ne!(parent, format!("0x{}", "0".repeat(64)));
    assert_eq!(
        out,
        json!(format!("0x{:064x}{:064x}{}", 2, 9, &parent[2..])),
        "{head}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn counts_calls_by_method() {
    let genesis = json!({"chain_id": CHAIN_ID, "gas_limit": 30_000_000, "alloc": []});
    let data = std::env::temp_dir().join(format!("axion-node-calls-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    let rpc = Rpc::new(Node::open(&genesis, &data).expect("open"));
    let local = "127.0.0.1:0".parse().expect("addr");
    let (addr, _server) = serve(rpc, local).await.expect("serve");
    let calls = axion_rpc::CALLS.get().expect("counted");
    let counts = |method: &str| {
        let (_, c) = calls.iter().find(|(m, _)| *m == method).expect(method);
        (c.calls.load(Relaxed), c.errors.load(Relaxed))
    };
    let before = [
        counts("eth_chainId"),
        counts("eth_syncing"),
        counts("other"),
    ];
    let call = |id: u32, method: &str| json!({"jsonrpc": "2.0", "id": id, "method": method});
    post(addr, call(1, "eth_chainId")).await;
    post(addr, call(2, "eth_syncing")).await;
    post(addr, call(3, "no_suchMethod")).await;
    let batch = vec![call(4, "eth_chainId"), call(5, "no_suchMethod")];
    post(addr, Value::Array(batch)).await;
    let after = [
        counts("eth_chainId"),
        counts("eth_syncing"),
        counts("other"),
    ];
    // Other tests serve too, so each count only grows by at least this.
    for ((before, after), (calls, errors)) in before.iter().zip(after).zip([(2, 0), (1, 0), (2, 2)])
    {
        assert!(after.0 >= before.0 + calls, "{before:?} {after:?}");
        assert!(after.1 >= before.1 + errors, "{before:?} {after:?}");
    }
    std::fs::remove_dir_all(data).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn announces_each_head_in_order() {
    use jsonrpsee::core::client::SubscriptionClientT;
    use jsonrpsee::ws_client::WsClientBuilder;

    let genesis = json!({"chain_id": CHAIN_ID, "gas_limit": 30_000_000, "alloc": []});
    let data = std::env::temp_dir().join(format!("axion-node-rpc-heads-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    let rpc = Rpc::new(Node::open(&genesis, &data).expect("open"));
    let (addr, _server) = serve(rpc.clone(), "127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let ws = WsClientBuilder::default()
        .build(format!("ws://{addr}"))
        .await
        .expect("ws");
    let mut heads = ws
        .subscribe::<Value, _>("eth_subscribe", rpc_params!["newHeads"], "eth_unsubscribe")
        .await
        .expect("subscribe");

    for number in 1..=3 {
        rpc.chain_mut().produce(number).expect("block");
        rpc.announce();
    }
    for number in 1..=3 {
        let head = tokio::time::timeout(Duration::from_secs(5), heads.next())
            .await
            .expect("announced")
            .expect("subscribed")
            .expect("head");
        assert_eq!(head["number"], json!(format!("0x{number:x}")));
    }
    std::fs::remove_dir_all(data).unwrap();
}

/// A batch of `count` SIP-5 transfers from one sender, as it is sent: the
/// envelope and each transaction's hash.
#[cfg(feature = "pq")]
fn pq_batch(first_nonce: u64, count: u64) -> (String, Vec<String>) {
    use axion_pq_auth::tx::{encode_batch, sign_batch, Fees, PqAuthTx};
    let key =
        axion_pq::account::Key::from_seed(axion_pq::account::ML_DSA_87, &[7; 32]).expect("key");
    let mut txs: Vec<PqAuthTx> = (first_nonce..first_nonce + count)
        .map(|nonce| PqAuthTx {
            fees: Fees {
                chain_id: CHAIN_ID,
                nonce,
                max_priority_fee_per_gas: 1,
                max_fee_per_gas: 1_000_000_000,
                gas_limit: 100_000,
            },
            to: TxKind::Call([0xb0; 20].into()),
            value: U256::from(1),
            data: Default::default(),
            access_list: Default::default(),
            authorization_list: Vec::new(),
            sender: [0xa1; 20].into(),
            alg_id: key.alg(),
            batch: None,
            relay: None,
            hash_id: axion_pq_auth::tx::KECCAK_256,
            leaves: Default::default(),
            classical_signature: Default::default(),
            pq_signature: Default::default(),
        })
        .collect();
    assert!(sign_batch(&mut txs, |message| key.sign(message.as_slice())));
    let raws: Vec<Vec<u8>> = txs.iter().map(PqAuthTx::encode).collect();
    let hashes = raws.iter().map(|raw| keccak256(raw).to_string()).collect();
    (format!("0x{}", hex::encode(encode_batch(&raws))), hashes)
}

/// A follower that forwards transactions names every transaction of a
/// batch, serves each while it is pending and announces each, with a node
/// behind it that knows nothing but `eth_sendRawTransaction`.
#[tokio::test(flavor = "multi_thread")]
#[cfg(feature = "pq")]
async fn a_follower_names_and_serves_every_transaction_of_a_batch() {
    use jsonrpsee::core::client::SubscriptionClientT;
    use jsonrpsee::server::{RpcModule, ServerBuilder};
    use jsonrpsee::ws_client::WsClientBuilder;
    use std::sync::atomic::AtomicBool;

    // The node that sequences the batch: it answers the hash of the first
    // transaction, or another while `lying`, and serves no pending one:
    // only, while `mined`, whatever is asked for as in a block.
    let (lying, mined) = (
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
    );
    let mut validator = RpcModule::new((lying.clone(), mined.clone()));
    validator
        .register_method("eth_sendRawTransaction", |params, (lying, _), _| {
            let raw: String = params.one().expect("raw");
            let raw = hex::decode(&raw[2..]).expect("hex");
            let txs = axion_pq_auth::tx::decode_batch(&raw).expect("the envelope, as it was sent");
            let at = usize::from(lying.load(Relaxed));
            keccak256(&txs[at]).to_string()
        })
        .unwrap();
    for method in ["eth_getTransactionByHash", "eth_getRawTransactionByHash"] {
        validator
            .register_method(method, |_, (_, mined), _| match mined.load(Relaxed) {
                true => json!({"blockHash": "0x01"}),
                false => Value::Null,
            })
            .unwrap();
    }
    let server = ServerBuilder::default().build("127.0.0.1:0").await.unwrap();
    let upstream = server.local_addr().unwrap();
    let _validator = server.start(validator);

    let genesis = json!({"chain_id": CHAIN_ID, "gas_limit": 30_000_000, "alloc": []});
    let data = std::env::temp_dir().join(format!("axion-node-rpc-batch-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    let node = Node::open(&genesis, &data).expect("open");
    let rpc = Rpc::forwarding(node, &format!("http://{upstream}")).expect("client");
    let (addr, _server) = serve(rpc, "127.0.0.1:0".parse().unwrap()).await.unwrap();
    let client = HttpClientBuilder::default()
        .build(format!("http://{addr}"))
        .expect("client");
    let ws = WsClientBuilder::default()
        .build(format!("ws://{addr}"))
        .await
        .expect("ws");
    let mut pending = ws
        .subscribe::<Value, _>(
            "eth_subscribe",
            rpc_params!["newPendingTransactions"],
            "eth_unsubscribe",
        )
        .await
        .expect("subscribe");

    // The extension answers every hash; the standard method the first.
    let (envelope, hashes) = pq_batch(0, 4);
    let all: Vec<String> = client
        .request("sei_sendRawTransactionBatch", rpc_params![envelope.clone()])
        .await
        .expect("sent");
    assert_eq!(all, hashes);
    let first: String = client
        .request("eth_sendRawTransaction", rpc_params![envelope.clone()])
        .await
        .expect("sent");
    assert_eq!(first, hashes[0]);

    for (i, hash) in hashes.iter().enumerate() {
        let announced = tokio::time::timeout(Duration::from_secs(5), pending.next())
            .await
            .expect("announced")
            .expect("subscribed")
            .expect("hash");
        assert_eq!(announced, json!(hash));
        let tx: Value = client
            .request("eth_getTransactionByHash", rpc_params![hash])
            .await
            .expect("pending");
        assert_eq!(tx["hash"], json!(hash));
        assert_eq!(tx["nonce"], json!(format!("{i:#x}")));
        assert_eq!(tx["blockHash"], Value::Null);
        let raw: String = client
            .request("eth_getRawTransactionByHash", rpc_params![hash])
            .await
            .expect("raw");
        assert_eq!(
            keccak256(hex::decode(&raw[2..]).unwrap()).to_string(),
            *hash
        );
    }
    let batch: Value = client
        .request("sei_getBatchByHash", rpc_params![hashes[2].clone()])
        .await
        .expect("batch");
    assert_eq!(batch["leader"], json!(hashes[0]));
    assert_eq!(batch["count"], json!("0x4"));
    let listed: Vec<_> = batch["transactions"].as_array().unwrap().iter().collect();
    for (tx, hash) in listed.iter().zip(&hashes) {
        assert_eq!(tx["hash"], json!(hash));
        assert_eq!(tx["status"], json!("pending"));
    }

    // A hash that is none is an error, and so is asking for more than hashes.
    let error = client
        .request::<Value, _>("sei_getBatchByHash", rpc_params!["0x12"])
        .await
        .expect_err("malformed");
    assert!(error.to_string().contains("hash"), "{error}");
    let full = ws
        .subscribe::<Value, _>(
            "eth_subscribe",
            rpc_params!["newPendingTransactions", true],
            "eth_unsubscribe",
        )
        .await;
    assert!(full.is_err());

    // Once the sequencing node has the transaction in a block, its answer
    // is served, not the pending one, though this node follows no block.
    mined.store(true, Relaxed);
    let tx: Value = client
        .request("eth_getTransactionByHash", rpc_params![hashes[1].clone()])
        .await
        .expect("mined");
    assert_eq!(tx, json!({"blockHash": "0x01"}));
    mined.store(false, Relaxed);

    // A node that decoded another batch is not believed, and nothing of
    // the batch is served.
    lying.store(true, Relaxed);
    let (envelope, hashes) = pq_batch(4, 3);
    for method in ["sei_sendRawTransactionBatch", "eth_sendRawTransaction"] {
        let error = client
            .request::<Value, _>(method, rpc_params![envelope.clone()])
            .await
            .expect_err("disagreement");
        assert!(error.to_string().contains("not the hash of its first"));
    }
    let tx: Value = client
        .request("eth_getTransactionByHash", rpc_params![hashes[0].clone()])
        .await
        .expect("unknown");
    assert_eq!(tx, Value::Null);
    // Neither is an envelope that is no whole batch.
    let error = client
        .request::<Value, _>("sei_sendRawTransactionBatch", rpc_params!["0x75c0"])
        .await
        .expect_err("empty");
    assert!(error.to_string().contains("not a batch"));
    std::fs::remove_dir_all(&data).expect("cleanup");
}
