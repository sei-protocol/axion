//! A one-validator devnet fills the execute latency histogram.

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command};
use std::time::{Duration, Instant};

use alloy_consensus::{SignableTransaction, TxEip1559, TxEnvelope};
use alloy_eips::eip2718::Encodable2718;
use alloy_primitives::{keccak256, Signature, TxKind, U256};
use axion_gov::distribution;
use k256::ecdsa::SigningKey;
use serde_json::{json, Value};

mod support;

const CHAIN_ID: u64 = 713_715;
const EPOCH: u64 = 12;
const GRACE: u64 = 8;
const DEPOSIT: u64 = 2_000;
const DAO: &str = "0x00000000000000000000000000000000000da0da";
const FEE_BUILD: bool = cfg!(feature = "legacy-fees") != cfg!(feature = "weighted-fees");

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
        // The legacy sweep splits this direct deposit with the tips.
        // Tracked fees must leave the deposit with the collector.
        to: TxKind::Call(distribution::FEE_COLLECTOR),
        value: U256::from(DEPOSIT),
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

struct Validator {
    child: Child,
    log: PathBuf,
}

impl Drop for Validator {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if std::thread::panicking() {
            if let Ok(log) = fs::read(&self.log) {
                eprintln!("validator output\n{}", String::from_utf8_lossy(&log));
            }
        }
    }
}

#[test]
fn a_validator_observes_the_latency_of_its_lane_blocks() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let (validator, node) = ([1; 32], [2; 32]);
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
        genesis["epoch"]["epoch_length"] = json!(EPOCH);
        let mut fees = if cfg!(feature = "weighted-fees") {
            json!({
                "track_collected_fees": true,
                "production_window": EPOCH,
                "settlement_offset": GRACE,
                "participation": {"activity_weights":[2,3,5], "evidence_grace":GRACE}
            })
        } else {
            json!({})
        };
        fees["dao_address"] = json!(DAO);
        genesis["evm_distribution"] = fees;
    }
    fs::write(dir.join("genesis.json"), genesis.to_string()).unwrap();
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
    let (mut validator, rpc, metrics) = 'launch: {
        for attempt in 0..3 {
            // Keep the reservations until launch so the OS cannot give this test
            // the same port twice.
            let sockets = [(); 3].map(|_| TcpListener::bind("127.0.0.1:0").unwrap());
            let [listen, rpc, metrics] = sockets.each_ref().map(|s| s.local_addr().unwrap().port());
            let axion_toml = format!(
                "[[p2p.peers]]\nvalidator_key = \"{val_pub}\"\nnode_key = \"{node_pub}\"\naddress = \"127.0.0.1:{listen}\"\n"
            );
            fs::write(dir.join("axion.toml"), axion_toml).unwrap();
            let _ = fs::remove_dir_all(dir.join("data"));
            let path = |file: &str| dir.join(file).display().to_string();
            let addr = |port| format!("127.0.0.1:{port}");
            let log = dir.join("validator.log");
            let output = fs::File::create(&log).unwrap();
            let mut command = Command::new(env!("CARGO_BIN_EXE_axion"));
            command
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
                .args(["--evm-rpc", &format!("ws://{}", addr(rpc))])
                .env_remove("RUST_LOG")
                .stdout(output.try_clone().unwrap())
                .stderr(output);
            drop(sockets);
            let mut validator = Validator {
                child: command.spawn().unwrap(),
                log: log.clone(),
            };
            let ready_deadline = Instant::now() + Duration::from_secs(30);
            loop {
                if let Some(status) = validator.child.try_wait().unwrap() {
                    let text = fs::read_to_string(&log).unwrap_or_default();
                    if attempt < 2 && text.contains("Address already in use") {
                        break;
                    }
                    panic!("validator exited during startup ({status}):\n{text}");
                }
                let probe_deadline =
                    (Instant::now() + Duration::from_millis(200)).min(ready_deadline);
                if http(
                    metrics,
                    "GET /metrics HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
                    probe_deadline,
                )
                .is_some_and(|body| body.contains("axion_"))
                    && validator.child.try_wait().unwrap().is_none()
                {
                    break 'launch (validator, rpc, metrics);
                }
                assert!(
                    Instant::now() < ready_deadline,
                    "validator did not become ready"
                );
                std::thread::sleep(Duration::from_millis(50));
            }
        }
        panic!("validator failed to bind ephemeral ports after retries");
    };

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
        if let Some(status) = validator.child.try_wait().unwrap() {
            panic!("validator exited before executing the transfer ({status})");
        }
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
                    check_settlement(&receipt, &call, deadline);
                }
                return;
            }
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    panic!("no executed lane transaction for {submitted:?}:\n{scraped}");
}

fn check_settlement(
    receipt: &Value,
    call: &impl Fn(&str, Value) -> Option<Value>,
    deadline: Instant,
) {
    let quantity =
        |v: &Value| u64::from_str_radix(v.as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
    let weighted = cfg!(feature = "weighted-fees");
    // Native chains start at road one. Use the actual inclusion height so
    // even a delayed submission waits for the correct epoch to settle.
    let close = quantity(&receipt["blockNumber"]).div_ceil(EPOCH) * EPOCH;
    let due = if weighted { close + 1 + GRACE } else { close };
    while call("eth_blockNumber", json!([])).is_none_or(|head| quantity(&head) < due) {
        assert!(
            Instant::now() < deadline,
            "never reached settlement road {due}"
        );
        std::thread::sleep(Duration::from_millis(100));
    }

    let balance =
        |account: &str| quantity(&call("eth_getBalance", json!([account, "latest"])).unwrap());
    // The single transfer pays a one-wei priority fee per gas. There is no
    // release and the sole validator has one production window per epoch.
    let gas = quantity(&receipt["gasUsed"]);
    let base = gas * (quantity(&receipt["effectiveGasPrice"]) - 1);
    let retained = if weighted { DEPOSIT } else { 0 };
    let split = gas + DEPOSIT - retained;
    assert_eq!(balance(DAO), base + split / 2);
    assert_eq!(
        balance(&format!("{:#x}", distribution::FEE_COLLECTOR)),
        retained
    );
    assert_eq!(
        balance(&format!("{:#x}", distribution::pending_escrow())),
        0
    );
    assert_eq!(
        balance(&format!("{:#x}", distribution::escrow())),
        split - split / 2
    );
}
