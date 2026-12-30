//! RPC tests check that queries serve consistent head and stored history.
//! Stored reads must release the chain lock and share in-flight work.

use super::*;
use axion_storage::history::tests::{road, shared};

#[test]
fn counts_reads_of_kept_and_stored_roads() {
    use axion_rpc::Chain as _;

    let dir = env::temp_dir().join(format!("axion-follow-reads-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let store = RedbStore::open(&dir, Retention::ALL).unwrap();
    store.record(&shared(&[road(7)]), 0).unwrap();
    let mut chain = chain();
    chain.store = Some(Arc::new(store));
    let reads = || {
        let (kept, stored) = (&METRICS.history_reads_kept, &METRICS.history_reads_stored);
        (kept.load(Relaxed), stored.load(Relaxed))
    };
    let before = reads();
    assert_eq!(chain.block(7).map(|r| r.number), Some(7));
    let read = reads();
    assert!(read.1 > before.1, "{before:?} {read:?}");
    assert_eq!(chain.block(7).map(|r| r.number), Some(7));
    let kept = reads();
    assert!(kept.0 > read.0, "{read:?} {kept:?}");
    drop(chain);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn keeps_the_recent_roads_read_last() {
    let recent = RecentRoads::default();
    for number in 1..=RECENT_ROADS as u64 + 1 {
        recent.keep(Arc::new(road(number)));
    }
    recent.keep(Arc::new(road(5)));
    assert!(recent.find(|r| r.number == 1).is_none());
    assert_eq!(recent.find(|r| r.number == 2).map(|r| r.number), Some(2));
    assert_eq!(recent.kept.lock().unwrap().len(), RECENT_ROADS);
}

#[test]
fn reads_a_stored_road_once_the_chain_is_let_go() {
    use axion_rpc::Chain as _;

    let dir = env::temp_dir().join(format!("axion-follow-later-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let store = RedbStore::open(&dir, Retention::ALL).unwrap();
    // Road 12 was recorded before a restart that resumed at road 9.
    let roads = [road(7), road(8), road(12)];
    store.record(&shared(&roads), 0).unwrap();
    let mut chain = chain();
    chain.store = Some(Arc::new(store));
    let reads = [
        chain.lookup(8),
        chain.lookup_by_hash(&roads[1].hash),
        chain.lookup(12),
    ];
    let reads = reads.map(|read| match read {
        Some(Lookup::Stored(read)) => read,
        _ => panic!("not left for later"),
    });
    let recent = chain.recent_roads.clone();
    drop(chain);
    assert!(recent.find(|_| true).is_none());
    let [by_number, by_hash, past_head] = reads.map(|read| read().unwrap().map(|(road, ())| road));
    let by_number = by_number.unwrap();
    assert_eq!(*by_number, roads[1]);
    assert!(Arc::ptr_eq(&by_number, &by_hash.unwrap()));
    assert!(past_head.is_none());
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn reads_a_stored_transaction_once_the_chain_is_let_go() {
    use axion_rpc::Chain as _;

    let dir = env::temp_dir().join(format!("axion-follow-later-tx-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let store = RedbStore::open(&dir, Retention::ALL).unwrap();
    let roads = [road(7), road(8)];
    store.record(&shared(&roads), 0).unwrap();
    store.index(&shared(&roads)).unwrap();
    let mut chain = chain();
    chain.store = Some(Arc::new(store));
    let hash = roads[1].receipts[0].tx_hash;
    let (held, index) = chain.transaction(&hash).unwrap().unwrap();
    assert_eq!((held.number, index), (8, 0));
    let reads = (chain.lookup_transaction(&hash).unwrap(), chain.lookup(8));
    let Some(Lookup::Stored(unknown)) = chain.lookup_transaction(&[0xee; 32]).unwrap() else {
        panic!("not left for later");
    };
    assert!(unknown().unwrap().is_none());
    drop(held);
    let (Some(Lookup::Stored(transaction)), Some(Lookup::Stored(block))) = reads else {
        panic!("not left for later");
    };
    drop(chain);
    let (road, index) = transaction().unwrap().unwrap();
    assert_eq!((&*road, index), (&roads[1], 0));
    assert!(Arc::ptr_eq(&road, &block().unwrap().unwrap().0));
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn looks_up_transactions_on_the_head_without_history() {
    use axion_rpc::Chain as _;

    let mut chain = chain();
    let head = road(8);
    let hash = head.receipts[0].tx_hash;
    chain.head = Some(Arc::new(head));

    assert!(matches!(
        chain.transaction(&hash).unwrap(),
        Some((BlockRef::Shared(road), 0)) if Arc::ptr_eq(&road, chain.head.as_ref().unwrap())
    ));
    assert!(matches!(
        chain.lookup_transaction(&hash),
        Ok(Some(Lookup::Held(BlockRef::Shared(road), 0))) if Arc::ptr_eq(&road, chain.head.as_ref().unwrap())
    ));
}

#[test]
fn readers_of_a_stored_road_share_one_read() {
    let dir = env::temp_dir().join(format!("axion-follow-shared-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let store = RedbStore::open(&dir, Retention::ALL).unwrap();
    store.record(&shared(&[road(8)]), 0).unwrap();
    let mut chain = chain();
    chain.store = Some(Arc::new(store));
    let stored = chain.stored().unwrap();
    let start = std::sync::Barrier::new(8);
    let read = || {
        start.wait();
        stored.road(Named::Number(8), 0).unwrap()
    };
    let roads: Vec<_> = thread::scope(|scope| {
        let readers: Vec<_> = (0..8).map(|_| scope.spawn(read)).collect();
        readers.into_iter().map(|r| r.join().unwrap()).collect()
    });
    assert!(roads.iter().all(|road| Arc::ptr_eq(road, &roads[0])));
    assert!(stored.recent.reading.lock().unwrap().is_empty());
    // Kept, yet pruned since or above the head of whoever asks.
    assert!(stored.road(Named::Number(8), 9).is_none());
    let behind = Stored { next: 8, ..stored };
    assert!(behind.road(Named::Number(8), 0).is_none());
    assert!(behind.road(Named::Hash(road(8).hash), 0).is_none());
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn forgets_only_its_own_finished_read() {
    let recent = RecentRoads::default();
    let first = recent.reading(Named::Number(8));
    recent.read(Named::Number(8), &first);
    let second = recent.reading(Named::Number(8));
    assert!(!Arc::ptr_eq(&first, &second));
    recent.read(Named::Number(8), &first);
    assert!(Arc::ptr_eq(&second, &recent.reading(Named::Number(8))));
    recent.read(Named::Number(8), &second);
    assert!(recent.reading.lock().unwrap().is_empty());
}

#[test]
fn simulates_with_the_most_gas_a_lane_block_takes() {
    let mut chain = chain();
    chain.network.gas_limit = 100_000_000;
    for (max_gas, max_gas_wanted, expected) in [
        (100_000_000, 50_000_000, 50_000_000),
        (40_000_000, 50_000_000, 40_000_000),
        (u64::MAX, u64::MAX, 100_000_000),
    ] {
        let params = ConsensusParams {
            max_gas,
            max_gas_wanted,
            ..Default::default()
        };
        let committee = chain.epochs.epoch(1).unwrap().committee;
        chain.network.epochs = Some(Arc::new(epoch_params(1, params, &committee)));
        assert_eq!(axion_rpc::Chain::max_tx_gas(&chain), expected);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn rejects_oversized_log_filter_criteria() {
    use jsonrpsee::core::client::{ClientT, Error as ClientError};
    use jsonrpsee::http_client::HttpClientBuilder;
    use jsonrpsee::rpc_params;
    use serde_json::{json, Value};

    let (addr, _server) = axion_rpc::serve(Rpc::new(chain()), ([127, 0, 0, 1], 0).into())
        .await
        .unwrap();
    let client = HttpClientBuilder::default()
        .build(format!("http://{addr}"))
        .unwrap();
    let criteria = |size: usize| {
        let mut value = json!({"fromBlock": "earliest", "extra": ""});
        let overhead = serde_json::to_vec(&value).unwrap().len();
        value["extra"] = json!("x".repeat(size - overhead));
        value
    };
    client
        .request::<String, _>("eth_newFilter", rpc_params![criteria(1_048_576)])
        .await
        .unwrap();
    let result = client
        .request::<Value, _>("eth_newFilter", rpc_params![criteria(1_048_577)])
        .await;
    let Err(ClientError::Call(error)) = result else {
        panic!("expected a JSON-RPC error, got {result:?}");
    };
    assert_eq!(error.code(), -32000);
    assert_eq!(
        error.message(),
        "filter is too large: maximum is 1048576 bytes"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn serves_executed_roads_over_rpc() {
    use jsonrpsee::core::client::{ClientT, Error as ClientError};
    use jsonrpsee::http_client::HttpClientBuilder;
    use jsonrpsee::rpc_params;
    use serde_json::json;

    let dir = env::temp_dir().join(format!("axion-follow-rpc-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let store = RedbStore::open(&dir, Retention::ALL).unwrap();
    // Road 12 was recorded before a restart that resumed at road 9.
    let (eight, twelve) = (road(8), road(12));
    let roads = [road(7), eight.clone(), twelve.clone()];
    store.record(&shared(&roads), 0).unwrap();
    let store: Arc<dyn Store> = Arc::new(store);
    let mut chain = chain();
    (chain.store, chain.network.gas_limit) = (Some(store.clone()), 30_000_000_000);
    chain.next = 1;
    let rpc = Rpc::new(chain);
    let (addr, _server) = axion_rpc::serve(rpc.clone(), ([127, 0, 0, 1], 0).into())
        .await
        .unwrap();
    let client = HttpClientBuilder::default()
        .build(format!("http://{addr}"))
        .unwrap();
    let hex = |bytes: &[u8]| json!(format!("0x{}", hex::encode(bytes)));
    let get = |method: &'static str, params| client.request::<Value, _>(method, params);

    // A filter capped at genesis must not follow the retention floor to road 7.
    let install = |criteria: Value| get("eth_newFilter", rpc_params![criteria]);
    let changes = |id: &Value| get("eth_getFilterChanges", rpc_params![id]);
    let full = |id: &Value| get("eth_getFilterLogs", rpc_params![id]);
    let bounds = json!({"fromBlock": "earliest", "toBlock": "earliest"});
    let genesis = install(bounds.clone()).await.unwrap();
    let at_head = install(json!({"toBlock": "0x7"})).await.unwrap();
    rpc.chain_mut().next = 9;
    assert_eq!(full(&genesis).await.unwrap(), json!([]));
    assert_eq!(changes(&genesis).await.unwrap(), json!([]));
    let err = full(&at_head).await.unwrap_err();
    assert!(matches!(err, ClientError::Call(e) if e.code() == -32602));

    assert_eq!(
        get("eth_blockNumber", rpc_params![]).await.unwrap(),
        json!("0x8")
    );
    let block = get("eth_getBlockByNumber", rpc_params!["0x8", false]);
    assert_eq!(block.await.unwrap()["hash"], hex(&eight.hash));
    let block = get("eth_getBlockByHash", rpc_params![hex(&eight.hash), false]);
    assert_eq!(block.await.unwrap()["number"], json!("0x8"));
    let receipt = || {
        get(
            "eth_getTransactionReceipt",
            rpc_params![hex(&eight.receipts[1].tx_hash)],
        )
    };
    // A transaction whose road is not indexed yet is not found yet.
    assert_eq!(receipt().await.unwrap(), Value::Null);
    store.index(&shared(&roads)).unwrap();
    let receipt = receipt().await.unwrap();
    assert_eq!(
        (&receipt["blockNumber"], &receipt["transactionIndex"]),
        (&json!("0x8"), &json!("0x1"))
    );
    for (method, past_head) in [
        ("eth_getBlockByHash", hex(&twelve.hash)),
        (
            "eth_getTransactionReceipt",
            hex(&twelve.receipts[0].tx_hash),
        ),
    ] {
        let params = if method == "eth_getBlockByHash" {
            rpc_params![past_head, false]
        } else {
            rpc_params![past_head]
        };
        assert_eq!(get(method, params).await.unwrap(), Value::Null, "{method}");
    }

    // Accounts with no state hold nothing, as the chain executes them.
    let fresh = hex(&[0xf1; 20]);
    let balance = get("eth_getBalance", rpc_params![fresh.clone(), "latest"]);
    assert_eq!(balance.await.unwrap(), json!("0x0"));
    let transfer = json!({"from": fresh, "to": hex(&[2; 20])});
    let gas = get("eth_estimateGas", rpc_params![transfer]);
    assert_eq!(gas.await.unwrap(), json!("0x5208"));
    assert!(get("eth_sendRawTransaction", rpc_params!["0x02"])
        .await
        .is_err());
    // Roads 5 and 6 predate the history, so the fees start at road 7.
    let fees = get("eth_feeHistory", rpc_params!["0x4", "latest", [50]]);
    let fees = fees.await.unwrap();
    assert_eq!(fees["oldestBlock"], json!("0x7"));
    assert_eq!(fees["baseFeePerGas"].as_array().unwrap().len(), 3);
    assert_eq!(fees["reward"].as_array().unwrap().len(), 2);
    // Their logs are refused rather than read as none.
    let logs = |from: &str| get("eth_getLogs", rpc_params![json!({"fromBlock": from})]);
    let refused = logs("0x6").await.unwrap_err().to_string();
    assert!(refused.contains("starts at block 7"), "{refused}");
    // So are their blocks, while block 0 and earliest name road 7.
    let block = |tag: &str| get("eth_getBlockByNumber", rpc_params![tag, false]);
    let refused = block("0x6").await.unwrap_err().to_string();
    assert!(refused.contains("starts at block 7"), "{refused}");
    for tag in ["0x0", "earliest"] {
        assert_eq!(block(tag).await.unwrap()["number"], json!("0x7"), "{tag}");
    }
    let held = logs("0x7").await.unwrap();
    assert_eq!(held.as_array().map(Vec::len), Some(2));
    let range = |from, to| {
        let filter = json!({"fromBlock": from, "toBlock": to});
        get("eth_getLogs", rpc_params![filter])
    };
    assert_eq!(range("0x7", "0x8").await.unwrap(), held);
    for (from, to) in [("0x7", "0x9"), ("0x9", "0xa"), ("0x8", "0x7")] {
        let err = range(from, to).await.unwrap_err();
        assert!(matches!(err, ClientError::Call(e) if e.code() == -32602));
    }
    // A full read needs road 9, but incremental polls can already serve 7 and 8.
    let future = json!({"fromBlock": "0x7", "toBlock": "0x9"});
    let id = get("eth_newFilter", rpc_params![future]).await.unwrap();
    let all = get("eth_getFilterLogs", rpc_params![id.clone()]);
    assert!(matches!(all.await, Err(ClientError::Call(e)) if e.code() == -32602));
    let poll = get("eth_getFilterChanges", rpc_params![id]);
    assert_eq!(poll.await.unwrap(), held);
    // Both earliest spellings start at road 7. Reject already empty ranges.
    let refused = install(json!({"fromBlock": "0x6"})).await.unwrap_err();
    assert!(refused.to_string().contains("starts at block 7"));
    let invalid = json!({"fromBlock": "earliest", "toBlock": "0x6"});
    let err = install(invalid).await.unwrap_err();
    assert!(matches!(err, ClientError::Call(e) if e.code() == -32602));
    for tag in ["earliest", "0x0"] {
        assert_eq!(logs(tag).await.unwrap(), held);
        let id = install(json!({"fromBlock": tag})).await.unwrap();
        assert_eq!(changes(&id).await.unwrap(), held);
        assert_eq!(changes(&id).await.unwrap(), json!([]));
        let bounds = json!({"fromBlock": tag, "toBlock": tag});
        let id = install(bounds).await.unwrap();
        assert_eq!(full(&id).await.unwrap(), json!([held[0]]));
        assert_eq!(changes(&id).await.unwrap(), json!([held[0]]));
        assert_eq!(changes(&id).await.unwrap(), json!([]));
    }
    // If retention advances before the first poll, only the lower bound follows it.
    let open = install(json!({"fromBlock": "earliest"})).await.unwrap();
    let fixed = install(bounds).await.unwrap();
    {
        let mut chain = rpc.chain_mut();
        chain.head = Some(Arc::new(eight));
        chain.store = None;
    }
    assert_eq!(changes(&open).await.unwrap(), json!([held[1]]));
    assert_eq!(changes(&fixed).await.unwrap(), json!([]));
    assert_eq!(full(&fixed).await.unwrap(), json!([]));
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn reports_syncing_up_to_the_last_road_an_app_qc_checks() {
    use axion_rpc::{Chain as _, Syncing};
    let mut chain = chain();
    // Nothing has executed, so the follower is not ready.
    let behind = |highest| {
        Some(Syncing {
            starting: 8,
            current: 8,
            highest,
        })
    };
    assert_eq!(chain.syncing(), behind(8));
    chain.hashes.signed.insert(20, [0; 32]);
    assert_eq!(chain.syncing(), behind(20));
}

#[test]
fn a_follower_counts_the_validators_it_is_connected_with() {
    use axion_rpc::Chain as _;
    let chain = chain();
    assert_eq!(chain.peer_count(), 0);
    METRICS.peers.store(3, Relaxed);
    assert_eq!(chain.peer_count(), 3);
    METRICS.peers.store(0, Relaxed);
}

#[test]
fn serves_the_head_road_without_a_store() {
    use axion_rpc::Chain as _;

    let mut chain = chain();
    let head = road(8);
    chain.head = Some(Arc::new(head.clone()));
    assert_eq!(chain.head().timestamp, head.timestamp);
    assert_eq!(chain.block(8).as_deref(), Some(&head));
    assert_eq!(chain.block_by_hash(&head.hash).as_deref(), Some(&head));
    assert!(chain.block(7).is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn reports_transaction_history_read_errors_over_rpc() {
    use jsonrpsee::core::client::{ClientT, Error};
    use jsonrpsee::http_client::HttpClientBuilder;
    use jsonrpsee::rpc_params;
    use redb::{ReadableDatabase as _, TableDefinition, TableHandle as _};
    use serde_json::Value;

    let dir = tempfile::tempdir().unwrap();
    let road_data = road(8);
    let tx_hash = road_data.receipts[0].tx_hash;
    let hash = format!("0x{}", hex::encode(tx_hash));
    {
        let store = RedbStore::open(dir.path(), Retention::ALL).unwrap();
        let roads = shared(&[road_data]);
        store.record(&roads, 0).unwrap();
        store.index(&roads).unwrap();
        store.sync().unwrap();
        store.sync_index().unwrap();
    }
    {
        let db = redb::Database::open(dir.path().join("history.redb")).unwrap();
        let txn = db.begin_write().unwrap();
        txn.open_table(TableDefinition::<u64, &[u8]>::new("roads"))
            .unwrap()
            .insert(8, &b""[..])
            .unwrap();
        txn.commit().unwrap();
    }

    let store = Arc::new(RedbStore::open(dir.path(), Retention::ALL).unwrap());
    let mut chain = chain();
    chain.store = Some(store.clone());
    let (addr, _server) = axion_rpc::serve(Rpc::new(chain), ([127, 0, 0, 1], 0).into())
        .await
        .unwrap();
    let client = HttpClientBuilder::default()
        .build(format!("http://{addr}"))
        .unwrap();
    let absent = format!("0x{}", hex::encode([0xee; 32]));
    let methods = [
        "eth_getTransactionReceipt",
        "eth_getTransactionByHash",
        "eth_getRawTransactionByHash",
    ];
    for method in methods {
        assert_eq!(
            client
                .request::<Value, _>(method, rpc_params![&absent])
                .await
                .unwrap(),
            Value::Null,
        );
    }
    assert_eq!(store.tx(&tx_hash, 9).unwrap(), Some((8, 0)));
    for method in methods {
        let result = client.request::<Value, _>(method, rpc_params![&hash]).await;
        assert!(
            matches!(result, Err(Error::Call(e)) if e.code() == -32603),
            "{method}: road"
        );
    }

    let index_dir = tempfile::tempdir().unwrap();
    {
        let store = RedbStore::open(index_dir.path(), Retention::ALL).unwrap();
        let roads = shared(&[road(8)]);
        store.record(&roads, 0).unwrap();
        store.index(&roads).unwrap();
        store.sync().unwrap();
        store.sync_index().unwrap();
    }
    {
        let index_db = redb::Database::open(index_dir.path().join("history-index.redb")).unwrap();
        let table_name = {
            let read = index_db.begin_read().unwrap();
            let mut names = Vec::new();
            for h in read.list_tables().unwrap() {
                let name = h.name().to_owned();
                if name.starts_with("tx_index_") {
                    names.push(name);
                }
            }
            names.remove(0)
        };
        let txn = index_db.begin_write().unwrap();
        assert!(txn
            .delete_table(TableDefinition::<&[u8], &[u8]>::new(&table_name))
            .unwrap());
        txn.open_table(TableDefinition::<u64, ()>::new(&table_name))
            .unwrap();
        txn.commit().unwrap();
    }

    let store = Arc::new(RedbStore::open(index_dir.path(), Retention::ALL).unwrap());
    assert!(store.tx(&tx_hash, 9).is_err());
    let mut chain = super::chain();
    chain.store = Some(store);
    let (addr, _server) = axion_rpc::serve(Rpc::new(chain), ([127, 0, 0, 1], 0).into())
        .await
        .unwrap();
    let client = HttpClientBuilder::default()
        .build(format!("http://{addr}"))
        .unwrap();
    for method in methods {
        let result = client.request::<Value, _>(method, rpc_params![&hash]).await;
        assert!(
            matches!(result, Err(Error::Call(e)) if e.code() == -32603),
            "{method}: index"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn block_filter_retries_read_errors_but_commits_a_prefix_before_a_gap() {
    use jsonrpsee::core::client::{ClientT, Error};
    use jsonrpsee::http_client::HttpClientBuilder;
    use jsonrpsee::rpc_params;
    use redb::TableDefinition;
    use serde_json::json;

    let dir = tempfile::tempdir().unwrap();
    {
        let store = RedbStore::open(dir.path(), Retention::ALL).unwrap();
        store.record(&shared(&[road(7), road(8)]), 0).unwrap();
        store.sync().unwrap();
    }
    {
        let db = redb::Database::open(dir.path().join("history.redb")).unwrap();
        let txn = db.begin_write().unwrap();
        txn.open_table(TableDefinition::<u64, &[u8]>::new("roads"))
            .unwrap()
            .insert(8, &b""[..])
            .unwrap();
        txn.commit().unwrap();
    }

    let store = RedbStore::open(dir.path(), Retention::ALL).unwrap();
    let mut chain = chain();
    chain.next = 7;
    chain.store = Some(Arc::new(store));
    let rpc = Rpc::new(chain);
    let (addr, _server) = axion_rpc::serve(rpc.clone(), ([127, 0, 0, 1], 0).into())
        .await
        .unwrap();
    let client = HttpClientBuilder::default()
        .build(format!("http://{addr}"))
        .unwrap();
    let id: String = client
        .request("eth_newBlockFilter", rpc_params![])
        .await
        .unwrap();
    let poll = || client.request::<Value, _>("eth_getFilterChanges", rpc_params![&id]);
    let hash = |n| format!("0x{}", hex::encode(road(n).hash));
    assert_eq!(poll().await.unwrap(), json!([]));

    {
        let mut chain = rpc.chain_mut();
        chain.next = 11;
        chain.head = Some(Arc::new(road(10)));
    }
    // Road 8 is unreadable. The caller must still get road 7 on retry.
    assert!(matches!(poll().await, Err(Error::Call(e)) if e.code() == -32603));
    rpc.chain().recent_roads.keep(Arc::new(road(8)));
    assert_eq!(poll().await.unwrap(), json!([hash(7), hash(8)]));
    // Road 9 is absent. Resume there once it arrives, without replaying 7 or 8.
    rpc.chain().recent_roads.keep(Arc::new(road(9)));
    assert_eq!(poll().await.unwrap(), json!([hash(9), hash(10)]));
    assert_eq!(poll().await.unwrap(), json!([]));
}

#[tokio::test(flavor = "multi_thread")]
async fn reports_block_history_read_errors_over_rpc() {
    use jsonrpsee::core::client::{ClientT, Error};
    use jsonrpsee::http_client::HttpClientBuilder;
    use jsonrpsee::rpc_params;
    use redb::TableDefinition;
    use serde_json::Value;

    let dir = tempfile::tempdir().unwrap();
    let road = road(8);
    let hash = format!("0x{}", hex::encode(road.hash));
    {
        let store = RedbStore::open(dir.path(), Retention::ALL).unwrap();
        store.record(&shared(&[road]), 0).unwrap();
        store.sync().unwrap();
    }
    {
        let db = redb::Database::open(dir.path().join("history.redb")).unwrap();
        let txn = db.begin_write().unwrap();
        txn.open_table(TableDefinition::<u64, &[u8]>::new("roads"))
            .unwrap()
            .insert(8, &b""[..])
            .unwrap();
        txn.commit().unwrap();
    }

    let store = Arc::new(RedbStore::open(dir.path(), Retention::ALL).unwrap());
    let mut chain = chain();
    chain.store = Some(store);
    let (addr, _server) = axion_rpc::serve(Rpc::new(chain), ([127, 0, 0, 1], 0).into())
        .await
        .unwrap();
    let client = HttpClientBuilder::default()
        .build(format!("http://{addr}"))
        .unwrap();
    let absent_hash = format!("0x{}", hex::encode([0xee; 32]));
    for (method, missing, corrupt) in [
        ("eth_getBlockByNumber", "0x9", "0x8"),
        ("eth_getBlockByHash", absent_hash.as_str(), hash.as_str()),
        ("eth_getBlockReceipts", "0x9", "0x8"),
    ] {
        assert_eq!(
            client
                .request::<Value, _>(method, rpc_params![missing])
                .await
                .unwrap(),
            Value::Null,
            "{method}"
        );
        let result = client
            .request::<Value, _>(method, rpc_params![corrupt])
            .await;
        assert!(
            matches!(&result, Err(Error::Call(e)) if e.code() == -32603),
            "{method}: {result:?}"
        );
    }
}
