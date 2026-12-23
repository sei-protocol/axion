//! The RPC server's load gauges, alone in their process so that no other
//! server's calls move them.

use axion_node::Node;
use axion_rpc::{serve, Rpc};
use jsonrpsee::core::client::{ClientT, SubscriptionClientT};
use jsonrpsee::http_client::HttpClientBuilder;
use jsonrpsee::rpc_params;
use jsonrpsee::ws_client::WsClientBuilder;
use serde_json::{json, Value};
use std::time::Duration;

/// Waits for `load` to read `want`, failing after 5 s.
async fn settles(load: impl Fn() -> (u64, u64, Option<usize>), want: (u64, u64, Option<usize>)) {
    for _ in 0..500 {
        if load() == want {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(load(), want);
}

#[tokio::test(flavor = "multi_thread")]
async fn exports_calls_in_flight_connections_and_subscriptions() {
    let genesis = json!({"chain_id": 713_715, "gas_limit": 30_000_000, "alloc": []});
    let data = std::env::temp_dir().join(format!("axion-node-load-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    let rpc = Rpc::new(Node::open(&genesis, &data).expect("open"));
    let local = "127.0.0.1:0".parse().expect("addr");
    let (addr, _server) = serve(rpc.clone(), local).await.expect("serve");
    let calls = axion_rpc::CALLS.get().expect("counted");
    let load = || {
        (
            calls.in_flight(),
            calls.subscriptions(),
            calls.connections(),
        )
    };

    let ws = WsClientBuilder::default()
        .build(format!("ws://{addr}"))
        .await
        .expect("ws");
    let heads = ws
        .subscribe::<Value, _>("eth_subscribe", rpc_params!["newHeads"], "eth_unsubscribe")
        .await
        .expect("subscribe");
    settles(load, (0, 1, Some(1))).await;

    // A read waits while the chain is being extended.
    let (held, holding) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let extending = {
        let rpc = rpc.clone();
        std::thread::spawn(move || {
            let _chain = rpc.chain_mut();
            held.send(()).expect("held");
            released.recv()
        })
    };
    holding.recv().expect("held");
    let http = HttpClientBuilder::default()
        .build(format!("http://{addr}"))
        .expect("http");
    let call = tokio::spawn(async move {
        http.request::<Value, _>("eth_blockNumber", rpc_params![])
            .await
    });
    settles(load, (1, 1, Some(2))).await;
    release.send(()).expect("release");
    extending.join().expect("extending").expect("released");
    assert_eq!(call.await.expect("join").expect("served"), json!("0x0"));
    settles(load, (0, 1, Some(1))).await;

    drop(heads);
    drop(ws);
    settles(load, (0, 0, Some(0))).await;
    std::fs::remove_dir_all(data).unwrap();
}
