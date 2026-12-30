//! Admission tests check balance reads and transaction acceptance, including
//! RPC submission while road execution holds the chain lock.

use super::*;
use axion_state_layout::flat::Write;
use axion_state_layout::{balance_key, nonce_key};
use axion_validator::mempool::Refused;

/// [`transfer`] as a legacy transaction without EIP-155 replay protection.
fn unprotected_transfer(key: &k256::ecdsa::SigningKey, nonce: u64) -> Vec<u8> {
    use alloy_consensus::{SignableTransaction, TxEnvelope, TxLegacy};
    use alloy_eips::eip2718::Encodable2718;

    let tx = TxLegacy {
        nonce,
        gas_limit: 21_000,
        gas_price: u128::from(axion_rpc::GAS_PRICE),
        to: alloy_primitives::TxKind::Call(Address::ZERO),
        ..Default::default()
    };
    let hash = tx.signature_hash();
    let (sig, recid) = key.sign_prehash_recoverable(hash.as_slice()).unwrap();
    let signature = alloy_primitives::Signature::from_signature_and_parity(sig, recid.is_y_odd());
    let mut raw = Vec::new();
    TxEnvelope::Legacy(tx.into_signed(signature)).encode_2718(&mut raw);
    raw
}

#[test]
fn admission_reads_balances_as_the_chain_does() {
    use axion_engine::PreState as _;
    use axion_rpc::Chain as _;
    use axion_state_layout::code_key;

    let mut chain = chain();
    chain.network.alloc = Some(Arc::new(Alloc::from_balances(
        9,
        vec![([3; 20].into(), U256::from(5))],
    )));
    let write = |key: &[u8], value: &[u8]| Write {
        key: key.to_vec(),
        value: Some(value.to_vec()),
    };
    let check = |chain: &Chain| {
        let gate = chain.admission().unwrap();
        for address in [[1; 20], [2; 20], [3; 20], [4; 20]] {
            let address = Address::from(address);
            let want = chain
                .state
                .account(address)
                .unwrap()
                .or_else(|| absent(chain.network.alloc.as_deref(), chain.next, address));
            let want = want.map_or(U256::ZERO, |info| info.balance);
            assert_eq!(gate.balance(address).unwrap(), want, "{address}");
        }
    };
    let rows = [
        write(&balance_key(&[1; 20]), &[9; 32]),
        write(&code_key(&[2; 20]), &[0x60, 0]),
        write(&balance_key(&[4; 20]), &[9; 32]),
        write(&code_key(&[4; 20]), &[0x60, 0]),
    ];
    chain.state.apply(8, &rows).unwrap();
    check(&chain);
    chain.state.freeze();
    check(&chain);
    // An account row deleted over saved code.
    let zero = [write(&balance_key(&[4; 20]), &[0; 32])];
    chain.state.apply(9, &zero).unwrap();
    check(&chain);
}

#[test]
fn a_fresh_sender_pays_only_from_the_alloc() {
    let mut chain = chain();
    let cost = U256::from(1).to_be_bytes();
    assert!(!chain.pays(&[7; 20], &cost).unwrap());
    chain.network.alloc = Some(Arc::new(Alloc::from_balances(
        chain.next,
        vec![([7; 20].into(), U256::from(1))],
    )));
    assert!(chain.pays(&[7; 20], &cost).unwrap());
    chain.next += 1;
    assert!(!chain.pays(&[7; 20], &cost).unwrap());
}

#[tokio::test(flavor = "multi_thread")]
async fn forwarding_keeps_only_the_locally_recovered_sender_of_an_acknowledged_hash() {
    use alloy_primitives::hex::encode_prefixed;
    use axion_executor::Signed;
    use jsonrpsee::core::client::ClientT;
    use jsonrpsee::http_client::HttpClientBuilder;
    use jsonrpsee::server::Server;
    use jsonrpsee::types::ErrorObjectOwned;
    use jsonrpsee::{rpc_params, RpcModule};

    const METHOD: &str = "eth_sendRawTransaction";
    let key = k256::ecdsa::SigningKey::from_slice(&[7; 32]).unwrap();
    let acknowledged = alloy_primitives::keccak256(transfer(&key, 0)).0;
    let refused = encode_prefixed(transfer(&key, 2));
    let mut remote = RpcModule::new(());
    remote
        .register_method(METHOD, move |params, _, _| {
            if params.one::<String>()? == refused {
                return Err(ErrorObjectOwned::owned(-32000, "refused", None::<()>));
            }
            // Return the first hash for the second transaction too.
            Ok(encode_prefixed(acknowledged))
        })
        .unwrap();
    let server = Server::builder().build("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", server.local_addr().unwrap());
    let _remote = server.start(remote);
    let rpc = Rpc::forwarding(chain(), &url).unwrap();
    let senders = rpc.chain().senders.clone();
    let (addr, _local) = axion_rpc::serve(rpc, ([127, 0, 0, 1], 0).into())
        .await
        .unwrap();
    let client = HttpClientBuilder::default()
        .build(format!("http://{addr}"))
        .unwrap();
    for nonce in 0..3 {
        let tx = Signed::decode(transfer(&key, nonce)).unwrap();
        let answer = client
            .request::<String, _>(METHOD, rpc_params![encode_prefixed(tx.raw())])
            .await;
        if nonce == 2 {
            assert!(answer.unwrap_err().to_string().contains("refused"));
        } else {
            assert_eq!(answer.unwrap(), encode_prefixed(acknowledged));
        }
        assert_eq!(
            senders.take(&tx.tx().hash),
            (nonce == 0).then_some(tx.tx().sender)
        );
        assert_eq!(senders.take(&acknowledged), None);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn admits_transactions_while_a_road_holds_the_chain() {
    use alloy_primitives::U256;
    use axion_validator::mempool::Limits;
    use axion_validator::node::{Config, Node};
    use jsonrpsee::core::client::ClientT;
    use jsonrpsee::http_client::HttpClientBuilder;
    use jsonrpsee::rpc_params;
    use serde_json::json;
    use std::sync::mpsc;

    let key = k256::ecdsa::SigningKey::from_slice(&[7; 32]).unwrap();
    let raw = |nonce| alloy_primitives::hex::encode_prefixed(transfer(&key, nonce));
    let mut chain = chain();
    chain.network.gas_limit = 21_000;
    let sender = axion_executor::admit(&transfer(&key, 0), &chain.network.evm, U256::ZERO)
        .unwrap()
        .sender;
    let write = |key: &[u8], value: &[u8]| Write {
        key: key.to_vec(),
        value: Some(value.to_vec()),
    };
    // `poor` pays for one transfer, not two.
    let poor = k256::ecdsa::SigningKey::from_slice(&[8; 32]).unwrap();
    let cost = U256::from(21_000 * u128::from(axion_rpc::GAS_PRICE));
    let little = cost * U256::from(3) / U256::from(2);
    let poor_sender = axion_executor::admit(&transfer(&poor, 0), &chain.network.evm, U256::ZERO)
        .unwrap()
        .sender;
    let account = [
        write(&nonce_key(&sender), &3u64.to_be_bytes()),
        write(&balance_key(&sender), &[9; 32]),
        write(&balance_key(&poor_sender), &little.to_be_bytes::<32>()),
    ];
    chain.state.apply(8, &account).unwrap();
    let dir = env::temp_dir().join(format!("axion-follow-admits-{}", std::process::id()));
    chain.validator = Some(
        Node::open(Config {
            seed: [1; 32],
            dir: dir.clone(),
            epochs: Arc::new(chain.epochs.clone()),
            start: chain.next,
            genesis: axion_p2p::autobahn::Timestamp {
                seconds: Some(0),
                nanos: Some(0),
            },
            view_timeout: Duration::from_secs(2),
            lane_votes_to_owner: false,
            limits: Limits {
                txs: 100,
                gas_wanted: u64::MAX,
                gas_estimated: u64::MAX,
            },
            mempool: 100,
            tick: Duration::from_millis(20),
            road_interval: Duration::ZERO,
            served_bytes: 1,
            served_disk_roads: 1,
            served_disk_bytes: 1,
        })
        .unwrap(),
    );
    let (next, node) = (chain.next, chain.validator.clone().unwrap());
    let rpc = Rpc::new(chain);
    let (addr, _server) = axion_rpc::serve(rpc.clone(), ([127, 0, 0, 1], 0).into())
        .await
        .unwrap();
    let client = HttpClientBuilder::default()
        .build(format!("http://{addr}"))
        .unwrap();
    let call = |method: &'static str, params| {
        let answer = client.request::<Value, _>(method, params);
        async move {
            tokio::time::timeout(Duration::from_secs(5), answer)
                .await
                .expect("answered while the chain is held")
        }
    };

    let (held, release) = (mpsc::channel(), mpsc::channel::<()>());
    let holder = {
        let rpc = rpc.clone();
        std::thread::spawn(move || {
            let _chain = rpc.chain_mut();
            held.0.send(()).unwrap();
            release.1.recv().unwrap();
        })
    };
    held.1.recv().unwrap();
    let from = alloy_primitives::hex::encode_prefixed(sender);
    let count = |tag| call("eth_getTransactionCount", rpc_params![from.clone(), tag]);
    assert_eq!(count("latest").await.unwrap(), json!("0x3"));
    let balance = call("eth_getBalance", rpc_params![from.clone(), "latest"]);
    let nines = U256::from_be_bytes([9; 32]);
    assert_eq!(balance.await.unwrap(), json!(format!("{nines:#x}")));
    // Other tests refuse transactions too, so this one sees its own as a floor.
    let refused = axion_admission::METRICS.refused.load(Relaxed);
    let refuse_nanos = axion_admission::METRICS.refuse_nanos.load(Relaxed);
    let sent = call("eth_sendRawTransaction", rpc_params![raw(3)]).await;
    assert!(sent.is_ok(), "{sent:?}");
    let again = call("eth_sendRawTransaction", rpc_params![raw(3)]).await;
    let again = again.unwrap_err().to_string();
    assert!(again.contains("already known"), "{again}");
    let poor = |nonce| alloy_primitives::hex::encode_prefixed(transfer(&poor, nonce));
    let paid = call("eth_sendRawTransaction", rpc_params![poor(0)]).await;
    assert!(paid.is_ok(), "{paid:?}");
    let unpaid = call("eth_sendRawTransaction", rpc_params![poor(1)]).await;
    let unpaid = unpaid.unwrap_err().to_string();
    let want = format!("have {little} want {}", cost * U256::from(2));
    assert!(unpaid.contains(&want), "{unpaid}");
    let bare = alloy_primitives::hex::encode_prefixed(unprotected_transfer(&key, 4));
    let bare = call("eth_sendRawTransaction", rpc_params![bare]).await;
    let bare = bare.unwrap_err().to_string();
    assert!(bare.contains("unprotected Ethereum transaction"), "{bare}");
    let short = alloy_primitives::hex::encode_prefixed(transfer_with_gas(&key, 4, 20_999));
    let short = call("eth_sendRawTransaction", rpc_params![short]).await;
    let short = short.unwrap_err().to_string();
    assert!(
        short.contains("intrinsic gas too low: have 20999, want 21000"),
        "{short}"
    );
    assert_eq!(count("pending").await.unwrap(), json!("0x4"));
    assert!(axion_admission::METRICS.refused.load(Relaxed) >= refused + 4);
    assert!(axion_admission::METRICS.refuse_nanos.load(Relaxed) > refuse_nanos);
    release.0.send(()).unwrap();
    holder.join().unwrap();
    let hash = alloy_primitives::keccak256(transfer(&key, 3)).0;
    assert_eq!(rpc.chain().senders.take(&hash), Some(sender));
    // A transaction the RPC did not decode has its sender recovered here.
    let submitted = axion_rpc::Chain::submit(&*rpc.chain(), transfer(&key, 4));
    assert!(submitted.is_ok(), "{submitted:?}");
    assert_eq!(count("pending").await.unwrap(), json!("0x5"));

    // Once the pool has seen a road execute, a view from before it
    // admits nothing.
    node.executed(next, |_| 0);
    let tx = |nonce| axion_validator::mempool::Tx {
        raw: transfer(&key, nonce),
        sender: [2; 20],
        nonce,
        gas_wanted: 21_000,
        gas_estimated: 21_000,
        cost: [0; 32],
        ..Default::default()
    };
    assert_eq!(
        node.submit(tx(0), 0, U256::ZERO, next, false),
        Err(Refused::Stale)
    );
    assert_eq!(node.pending_nonce(&[2; 20], 0, next), None);
    let (waiting, admitted) = node.mempool_counts();
    assert_eq!(node.submit(tx(0), 0, U256::ZERO, next + 1, false), Ok(()));
    assert_eq!(node.mempool_counts(), (waiting + 1, admitted + 1));
    let rows = metrics::validator_rows(&node);
    let row = format!("axion_validator_admitted_total {}\n", admitted + 1);
    assert!(rows.contains(&row), "{rows}");
    let (epoch, road, view) = node.view();
    let (app_road, room) = node.app_progress();
    for row in [
        format!("axion_validator_epoch {epoch}\n"),
        format!("axion_validator_view_road {road}\n"),
        format!("axion_validator_view {view}\n"),
        format!("axion_validator_app_road {app_road}\n"),
        format!("axion_validator_room {}\n", u8::from(room)),
    ] {
        assert!(rows.contains(&row), "{row} in {rows}");
    }
    fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn admits_signed_wide_fee_tx_at_exact_cost_and_rejects_one_wei_short() {
    use alloy_primitives::U256;
    use axion_validator::mempool::Limits;
    use axion_validator::node::{Config, Node};
    use jsonrpsee::core::client::ClientT;
    use jsonrpsee::http_client::HttpClientBuilder;
    use jsonrpsee::rpc_params;
    use serde_json::json;

    // Signed EIP-1559 tx on chain 713_715: nonce 0, gas 21_000, maxFeePerGas 2^128,
    // maxPriorityFeePerGas 1, value 1.
    let wide = alloy_primitives::hex!("02f876830ae3f380019101000000000000000000000000000000008252089400000000000000000000000000000000000000a10180c080a0b148ebe446041ceff8739d1d99982d723762ca02f37bb55711e548644534fc74a0715ee9103d4129acf0ad9fe2c77a1a79345f443a08973127b44de69d4c71a1f2");
    let sender = alloy_primitives::hex!("2f2965c66227deda47c5815a5487637874ff4a4c");
    let exact = U256::from(21_000u64) * (U256::ONE << 128) + U256::ONE;
    let short = exact - U256::ONE;
    let raw_hex = alloy_primitives::hex::encode_prefixed(wide);
    let tx_hash = alloy_primitives::hex::encode_prefixed(alloy_primitives::keccak256(wide));
    let from = alloy_primitives::hex::encode_prefixed(sender);

    let open = |balance: U256, tag: &str| {
        let mut chain = chain();
        chain.network.gas_limit = 30_000_000;
        let write = Write {
            key: balance_key(&sender).to_vec(),
            value: Some(balance.to_be_bytes::<32>().to_vec()),
        };
        chain.state.apply(8, &[write]).unwrap();
        let dir = env::temp_dir().join(format!("axion-wide-admit-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        chain.validator = Some(
            Node::open(Config {
                seed: [1; 32],
                dir: dir.clone(),
                epochs: Arc::new(chain.epochs.clone()),
                start: chain.next,
                genesis: axion_p2p::autobahn::Timestamp {
                    seconds: Some(0),
                    nanos: Some(0),
                },
                view_timeout: Duration::from_secs(2),
                lane_votes_to_owner: false,
                limits: Limits {
                    txs: 100,
                    gas_wanted: u64::MAX,
                    gas_estimated: u64::MAX,
                },
                mempool: 100,
                tick: Duration::from_millis(20),
                road_interval: Duration::ZERO,
                served_bytes: 1,
                served_disk_roads: 1,
                served_disk_bytes: 1,
            })
            .unwrap(),
        );
        (Rpc::new(chain), dir)
    };

    // 1 wei short of full-width 256-bit cost is rejected end-to-end through RPC/admission.
    let (rpc_short, dir_short) = open(short, "short");
    let (addr_short, srv_short) = axion_rpc::serve(rpc_short, ([127, 0, 0, 1], 0).into())
        .await
        .unwrap();
    let client_short = HttpClientBuilder::default()
        .build(format!("http://{addr_short}"))
        .unwrap();
    let err = client_short
        .request::<Value, _>("eth_sendRawTransaction", rpc_params![raw_hex.clone()])
        .await
        .unwrap_err()
        .to_string();
    let want = format!("have {short} want {exact}");
    assert!(err.contains(&want), "{err}");
    drop(srv_short);
    fs::remove_dir_all(&dir_short).unwrap();

    // Funded at exact 256-bit cost is decoded, admitted to the mempool, and reflected in
    // the pending nonce.
    let (rpc_exact, dir_exact) = open(exact, "exact");
    let node = rpc_exact.chain().validator.clone().unwrap();
    let (addr_exact, srv_exact) = axion_rpc::serve(rpc_exact, ([127, 0, 0, 1], 0).into())
        .await
        .unwrap();
    let client_exact = HttpClientBuilder::default()
        .build(format!("http://{addr_exact}"))
        .unwrap();
    let res = client_exact
        .request::<Value, _>("eth_sendRawTransaction", rpc_params![raw_hex])
        .await
        .unwrap();
    assert_eq!(res, json!(tx_hash));
    assert_eq!(node.mempool_counts(), (1, 1));
    let pending_nonce = client_exact
        .request::<Value, _>("eth_getTransactionCount", rpc_params![from, "pending"])
        .await
        .unwrap();
    assert_eq!(pending_nonce, json!("0x1"));
    drop(srv_exact);
    drop(node);
    fs::remove_dir_all(&dir_exact).unwrap();
}
