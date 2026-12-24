//! A one-validator devnet fills the execute latency histogram.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use std::{env, fs};

use alloy_consensus::{SignableTransaction, TxEip1559, TxEnvelope};
use alloy_eips::eip2718::Encodable2718;
use alloy_primitives::{keccak256, Signature, TxKind, U256};
use k256::ecdsa::SigningKey;
use serde_json::{json, Value};

mod support;

const CHAIN_ID: u64 = 713_715;
const DAO: &str = "0x00000000000000000000000000000000000da0da";
const FEE_BUILD: bool = cfg!(feature = "legacy-fees") != cfg!(feature = "weighted-fees");

fn port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// The body of the answer to `request` from `port`, if it answers before
/// `deadline`.
fn http(port: u16, request: &str, deadline: Instant) -> Option<String> {
    let left = deadline.checked_duration_since(Instant::now())?;
    let addr = ([127, 0, 0, 1], port).into();
    let mut stream = TcpStream::connect_timeout(&addr, left).ok()?;
    stream.set_read_timeout(Some(left)).ok()?;
    stream.set_write_timeout(Some(left)).ok()?;
    stream.write_all(request.as_bytes()).ok()?;
    let mut answer = String::new();
    stream.read_to_string(&mut answer).ok()?;
    Some(answer.split_once("\r\n\r\n")?.1.to_string())
}

fn transfer(key: &SigningKey, nonce: u64) -> Vec<u8> {
    let tx = TxEip1559 {
        chain_id: CHAIN_ID,
        nonce,
        gas_limit: 21_000,
        max_fee_per_gas: 1_000_000_000_000,
        max_priority_fee_per_gas: 1,
        to: TxKind::Call([2; 20].into()),
        value: U256::from(1),
        ..Default::default()
    };
    let (sig, recid) = key
        .sign_prehash_recoverable(tx.signature_hash().as_slice())
        .unwrap();
    let signature = Signature::new(
        U256::from_be_slice(&sig.to_bytes()[..32]),
        U256::from_be_slice(&sig.to_bytes()[32..]),
        recid.is_y_odd(),
    );
    let mut raw = Vec::new();
    TxEnvelope::Eip1559(tx.into_signed(signature)).encode_2718(&mut raw);
    raw
}

struct Killed(Child);

impl Drop for Killed {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn a_validator_observes_the_latency_of_its_lane_blocks() {
    let dir = env::temp_dir().join(format!("axion-devnet-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let (validator, node) = ([1; 32], [2; 32]);
    let (listen, rpc, metrics) = (port(), port(), port());
    let sender = SigningKey::from_slice(&[3; 32]).unwrap();
    let point = sender.verifying_key().to_encoded_point(false);
    let from = hex::encode(&keccak256(&point.as_bytes()[1..])[12..]);
    let public = |seed| hex::encode(axion_p2p::ed25519::public(seed));
    let val_pub = public(&validator);
    let node_pub = public(&node);
    let mut genesis = json!({
        "version": 1,
        "chain_id": "axion-devnet-test",
        "evm_chain_id": CHAIN_ID,
        "genesis_time": "2026-01-01T00:00:00Z",
        "initial_height": 1,
        "block_gas_limit": 35_000_000u64,
        "epoch": {"max_gas": 35_000_000u64},
        "validators": [{"validator_key": format!("0x{val_pub}")}],
        "evm_alloc": {format!("0x{from}"): {"balance": "0x1000000000000000000000000"}},
    });
    // Exercise the compiled node on a compatible fresh chain in each
    // restricted build. Keep the ordinary devnet free of distribution.
    if FEE_BUILD {
        support::add_staking(&mut genesis);
        let mut fees = if cfg!(feature = "weighted-fees") {
            json!({"track_collected_fees":true, "production_window":2, "settlement_offset":12,
                   "participation":{"activity_weights":[2,3,5],"evidence_grace":12}})
        } else {
            json!({})
        };
        fees["dao_address"] = json!(DAO);
        genesis["evm_distribution"] = fees;
    }
    let axion_toml = format!(
        "[[p2p.peers]]\nvalidator_key = \"{val_pub}\"\nnode_key = \"{node_pub}\"\naddress = \"127.0.0.1:{listen}\"\n"
    );
    fs::write(dir.join("genesis.json"), genesis.to_string()).unwrap();
    fs::write(dir.join("axion.toml"), axion_toml).unwrap();
    fs::write(
        dir.join("validator.pem"),
        axion_crypto::pem::encode_ed25519(&validator),
    )
    .unwrap();
    fs::write(
        dir.join("node.pem"),
        axion_crypto::pem::encode_ed25519(&node),
    )
    .unwrap();
    let path = |file: &str| dir.join(file).display().to_string();
    let addr = |port| format!("127.0.0.1:{port}");
    let validator = Killed(
        Command::new(env!("CARGO_BIN_EXE_axion"))
            .args(["--config", &path("axion.toml")])
            .args([
                "node",
                "--role",
                "validator",
                "--genesis",
                &path("genesis.json"),
                "--data",
                &path("data"),
            ])
            .args(["--metrics", &addr(metrics), "--rpc", &addr(rpc)])
            .args(["--node-key", &path("node.pem")])
            .args(["--validator-key", &path("validator.pem")])
            .args([
                "--validator-listen",
                &addr(listen),
                "--validator-addr",
                &addr(listen),
            ])
            .args(["--evm-rpc", &format!("http://{}", addr(rpc))])
            .env_remove("RUST_LOG")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );

    let count = "axion_latency_seconds_count{resource=\"blocks\",stage=\"execute\"} ";
    let deadline = Instant::now() + Duration::from_secs(60);
    let call = |method: &str, params: Value| -> Option<Value> {
        let body =
            json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).to_string();
        let reply = http(
            rpc,
            &format!(
                "POST / HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            ),
            deadline,
        )?;
        let value: Value = serde_json::from_str(&reply).unwrap();
        value.get("result").filter(|v| !v.is_null()).cloned()
    };
    let mut scraped = String::new();
    let mut submitted = None;
    let tx = format!("0x{}", hex::encode(transfer(&sender, 0)));
    while Instant::now() < deadline {
        if submitted.is_none() {
            submitted = call("eth_sendRawTransaction", json!([tx]));
        }
        scraped = http(
            metrics,
            "GET /metrics HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
            deadline,
        )
        .unwrap_or_default();
        let observed = scraped
            .lines()
            .find_map(|l| l.strip_prefix(count)?.parse::<u64>().ok());
        if observed.is_some_and(|n| n > 0) {
            if let Some(receipt) = submitted
                .as_ref()
                .and_then(|hash| call("eth_getTransactionReceipt", json!([hash])))
            {
                assert_eq!(receipt["status"], "0x1", "{receipt}");
                if FEE_BUILD {
                    let balance = call("eth_getBalance", json!([DAO, "latest"])).unwrap();
                    assert_ne!(balance, "0x0", "missing DAO credit");
                }
                drop(validator);
                let _ = fs::remove_dir_all(&dir);
                return;
            }
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    panic!("no executed lane transaction for {submitted:?}:\n{scraped}");
}
