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
use serde_json::json;

const CHAIN_ID: u64 = 713_715;

fn base64(bytes: &[u8]) -> String {
    const DIGITS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, &b)| n | u32::from(b) << (16 - 8 * i));
        for i in 0..4 {
            out.push(match i <= chunk.len() {
                true => DIGITS[(n >> (18 - 6 * i) & 63) as usize].into(),
                false => '=',
            });
        }
    }
    out
}

/// A sei-tendermint key file for `seed`.
fn key_file(seed: &[u8; 32]) -> serde_json::Value {
    let public = axion_p2p::ed25519::public(seed);
    let secret = [&seed[..], &public].concat();
    json!({
        "priv_key": {"type": "tendermint/PrivKeyEd25519", "value": base64(&secret)},
        "pub_key": {"type": "tendermint/PubKeyEd25519", "value": base64(&public)},
    })
}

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
    let autobahn = json!({
        "evm_chain_id": CHAIN_ID,
        "evm_alloc": {format!("0x{from}"): "0x1000000000000000000000000"},
        "validators": [{
            "validator_key": format!("validator:ed25519:public:{}", public(&validator)),
            "node_key": format!("node:ed25519:public:{}", public(&node)),
            "address": format!("127.0.0.1:{listen}"),
        }],
    });
    let genesis = json!({
        "genesis_time": "2026-01-01T00:00:00Z",
        "consensus_params": {"block": {"max_gas": "35000000", "max_gas_wanted": "35000000"}},
    });
    for (file, value) in [
        ("autobahn.json", autobahn),
        ("genesis.json", genesis),
        ("validator.json", key_file(&validator)),
        ("node.json", key_file(&node)),
    ] {
        fs::write(dir.join(file), value.to_string()).unwrap();
    }
    let path = |file: &str| dir.join(file).display().to_string();
    let addr = |port| format!("127.0.0.1:{port}");
    let _follower = Killed(
        Command::new(env!("CARGO_BIN_EXE_axion-follow"))
            .arg(path("autobahn.json"))
            .args(["--genesis", &path("genesis.json"), "--data", &path("data")])
            .args(["--metrics", &addr(metrics), "--rpc", &addr(rpc)])
            .args(["--node-key", &path("node.json")])
            .args(["--validator-key", &path("validator.json")])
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

    let count = "axion_follow_latency_seconds_count{resource=\"blocks\",stage=\"execute\"} ";
    let deadline = Instant::now() + Duration::from_secs(60);
    let (mut nonce, mut scraped) = (0, String::new());
    while Instant::now() < deadline {
        let tx = format!("0x{}", hex::encode(transfer(&sender, nonce)));
        let body =
            json!({"jsonrpc": "2.0", "id": 1, "method": "eth_sendRawTransaction", "params": [tx]});
        let body = body.to_string();
        let sent = http(
            rpc,
            &format!(
                "POST / HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            ),
            deadline,
        );
        if sent.is_some_and(|s| s.contains("\"result\"")) {
            nonce += 1;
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
        if observed.is_some_and(|n| n > 0) && nonce > 0 {
            let _ = fs::remove_dir_all(&dir);
            return;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    panic!("no lane block observed after {nonce} transactions:\n{scraped}");
}
