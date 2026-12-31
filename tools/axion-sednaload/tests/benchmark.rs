//! Exercise the real CLI against a local RPC and reconstruct its accepted shards.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use alloy_primitives::{keccak256, Address, B256};
use axion_evm_tx::DecodedTx;
use axion_sedna::{decode_microbatch, Accumulator, Bundle, LaneKey};
use serde_json::{json, Value};

const CHAIN: u64 = 1328;
const START_NONCE: u64 = 7;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Case {
    Normal,
    GasOnlyBalance,
    DistinctNonces,
    RejectOnePayload,
    ShortReply,
    WrongId,
    RevertFirst,
    Pending,
    LaggingHash,
    LaggingBlock,
    QuietGap,
    LaggingAck,
    WrongReceipt,
}

#[derive(Default)]
struct Mock {
    senders: BTreeSet<Address>,
    plain: Vec<Vec<u8>>,
    bundles: Vec<(LaneKey, Vec<u8>)>,
    single_requests: usize,
    batch_sizes: Vec<usize>,
    rejected: Option<[u8; 32]>,
    delayed: Option<B256>,
    receipts_before_send: BTreeMap<[u8; 32], usize>,
    receipts: Vec<B256>,
    block_reads: usize,
    held_reply: Option<(TcpStream, String)>,
}

fn raw(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().unwrap().strip_prefix("0x").unwrap()).unwrap()
}

impl Mock {
    /// Preserve the payload boundary so tests can check both the signed gas
    /// reservation and the senders included in each wave.
    fn reconstruct(&self) -> BTreeMap<[u8; 32], Vec<DecodedTx>> {
        let wires: Vec<_> = self
            .bundles
            .iter()
            .map(|(lane, bytes)| (*lane, bytes.as_slice()))
            .collect();
        let road = Accumulator::new().ingest_road(17, &wires);
        assert_eq!(road.verified_bundles, wires.len());
        assert_eq!(road.dropped_invalid, 0);
        let mut payloads = BTreeMap::new();
        for p in road.decoded {
            let members = decode_microbatch(&p.payload, p.gas_limit)
                .unwrap()
                .unwrap_or_else(|| vec![(p.payload.as_slice(), p.gas_limit)]);
            let mut senders = BTreeSet::new();
            let txs = members
                .into_iter()
                .map(|(bytes, gas)| {
                    let tx = axion_evm_tx::decode(bytes).unwrap();
                    assert_eq!(tx.gas_limit(), gas);
                    assert!(senders.insert(tx.sender));
                    tx
                })
                .collect();
            assert!(payloads.insert(p.tx_id, txs).is_none());
        }
        payloads
    }

    fn transactions(&self) -> Vec<DecodedTx> {
        if self.plain.is_empty() {
            self.reconstruct().into_values().flatten().collect()
        } else {
            assert!(self.bundles.is_empty());
            self.plain
                .iter()
                .map(|bytes| axion_evm_tx::decode(bytes).unwrap())
                .collect()
        }
    }

    fn assert_receipts(&self, txs: &[DecodedTx]) {
        let mut expected = BTreeSet::new();
        for tx in txs {
            assert_eq!(tx.chain_id(), Some(CHAIN));
            assert!(self.senders.contains(&Address::from(tx.sender)));
            assert!(expected.insert(B256::from(tx.hash)));
        }
        assert_eq!(expected.len(), self.receipts.len());
        assert_eq!(
            expected,
            self.receipts.iter().copied().collect::<BTreeSet<_>>()
        );
    }

    fn admit(&mut self, value: &Value, case: Case) -> Value {
        let wire = raw(value);
        let bundle = Bundle::decode(&wire).unwrap();
        assert_eq!(bundle.header.pre.fee_per_byte, 0);
        let id = bundle.tx_id;
        self.receipts_before_send
            .entry(id)
            .or_insert(self.receipts.len());
        if case == Case::RejectOnePayload && *self.rejected.get_or_insert(id) == id {
            return json!([null, "mempool refused bundle: Full"]);
        }
        if case == Case::WrongId {
            return json!([format!("{:#x}", B256::ZERO), null]);
        }
        self.bundles.push((bundle.lane, wire));
        json!([format!("0x{}", hex::encode(id)), null])
    }

    fn reply(&mut self, req: &Value, case: Case) -> Value {
        let param = &req["params"][0];
        let first = || param.as_str().unwrap();
        match req["method"].as_str().unwrap() {
            "eth_chainId" => json!(format!("{CHAIN:#x}")),
            "eth_gasPrice" => json!("0x4190ab00"),
            "eth_blockNumber" if case == Case::QuietGap && !self.receipts.is_empty() => {
                json!("0x80")
            }
            "eth_blockNumber" => json!("0x10"),
            "eth_getTransactionCount" => {
                assert_eq!(req["params"][1], "pending");
                let address = first().parse::<Address>().unwrap();
                self.senders.insert(address);
                let nonce = if case == Case::DistinctNonces {
                    START_NONCE + u64::from(address[19])
                } else {
                    START_NONCE
                };
                json!(format!("{nonce:#x}"))
            }
            "eth_getBalance" => {
                assert!(self.senders.contains(&first().parse::<Address>().unwrap()));
                if case == Case::GasOnlyBalance {
                    json!(format!("{:#x}", 160_000 * 2_000_000_000u64))
                } else {
                    json!("0xffffffffffffffffffff")
                }
            }
            "eth_sendRawTransaction" => {
                let wire = raw(param);
                let hash = keccak256(&wire);
                self.plain.push(wire);
                json!(format!("{hash:#x}"))
            }
            "sedna_sendBundle" => {
                self.single_requests += 1;
                self.admit(param, case)[0].clone()
            }
            "sedna_sendBundles" => {
                let input = param.as_array().unwrap();
                assert!((1..=64).contains(&input.len()));
                let mut lanes = BTreeSet::new();
                let mut bytes = 0;
                for item in input {
                    let wire = raw(item);
                    bytes += wire.len();
                    lanes.insert(Bundle::decode(&wire).unwrap().lane);
                }
                assert_eq!(lanes.len(), 1);
                assert!(bytes <= 1 << 20);
                self.batch_sizes.push(input.len());
                let mut replies: Vec<_> = input.iter().map(|item| self.admit(item, case)).collect();
                if case == Case::ShortReply {
                    replies.pop();
                }
                Value::Array(replies)
            }
            "eth_getTransactionReceipt" => {
                let hash = first().parse().unwrap();
                // Plain submissions use separate RPCs. Let both members of
                // the step arrive before making the mixed receipts visible.
                if case == Case::RevertFirst
                    && !self.plain.is_empty()
                    && self.plain.len() < self.senders.len()
                {
                    return Value::Null;
                }
                // One hash cannot complete until the other sender has reused
                // its nonce stream. A wave-wide barrier would time out.
                if case == Case::LaggingHash
                    && *self.delayed.get_or_insert(hash) == hash
                    && self.plain.len() < 3
                    && self.receipts_before_send.len() < 2
                {
                    return Value::Null;
                }
                // Explicit refusals have no receipt. A truncated reply can
                // follow successful admission of every shard.
                if case == Case::WrongId
                    || (case == Case::RejectOnePayload
                        && !self
                            .transactions()
                            .iter()
                            .any(|tx| B256::from(tx.hash) == hash))
                {
                    return Value::Null;
                }
                self.receipts.push(hash);
                match case {
                    Case::Pending => Value::Null,
                    Case::WrongReceipt => {
                        json!({"transactionHash": format!("{:#x}", B256::ZERO), "status":"0x1"})
                    }
                    Case::RevertFirst if self.receipts.len() == 1 => {
                        json!({"transactionHash":first(), "status":"0x0"})
                    }
                    _ => json!({"transactionHash":first(), "status":"0x1"}),
                }
            }
            "eth_getBlockReceipts" => {
                self.block_reads += 1;
                let row = |hash: B256, status: &str| json!({"blockNumber":first(), "transactionHash":format!("{hash:#x}"), "status":status});
                if case == Case::QuietGap {
                    let i = self.receipts.len();
                    assert_eq!(first(), ["0x11", "0x81"][i]);
                    let tx = self
                        .transactions()
                        .into_iter()
                        .find(|tx| tx.nonce() == START_NONCE + i as u64)
                        .unwrap();
                    let hash = B256::from(tx.hash);
                    self.receipts.push(hash);
                    return json!([row(hash, "0x1")]);
                }
                if case == Case::LaggingBlock {
                    match first() {
                        "0x11" if self.plain.len() < 2 => return Value::Null,
                        "0x11" => {
                            let hash = keccak256(&self.plain[0]);
                            self.delayed = Some(keccak256(&self.plain[1]));
                            self.receipts.push(hash);
                            return json!([row(hash, "0x1")]);
                        }
                        "0x12" if self.plain.len() < 3 => return Value::Null,
                        "0x12" => {
                            let hashes = [keccak256(&self.plain[1]), keccak256(&self.plain[2])];
                            self.receipts.extend(hashes);
                            return json!([row(hashes[0], "0x1"), row(hashes[1], "0x1")]);
                        }
                        _ => panic!("read past receipt block"),
                    }
                }
                match first() {
                    // A missing block must be retried. Empty and unrelated
                    // blocks must not credit any requested transactions.
                    "0x11" if self.block_reads == 1 => Value::Null,
                    "0x11" => json!([]),
                    "0x12" => json!([row(B256::ZERO, "0x1")]),
                    "0x13" | "0x14" => {
                        let mut rows = Vec::new();
                        for (i, tx) in self.transactions().iter().enumerate() {
                            if (first() == "0x13") == (i == 0) {
                                let hash = B256::from(tx.hash);
                                self.receipts.push(hash);
                                let reverted = case == Case::RevertFirst && i == 0;
                                rows.push(row(hash, if reverted { "0x0" } else { "0x1" }));
                            }
                        }
                        Value::Array(rows)
                    }
                    _ => panic!("read past receipt block"),
                }
            }
            method => panic!("unexpected RPC {method}"),
        }
    }

    fn serve(&mut self, mut stream: TcpStream, case: Case) {
        stream.set_nonblocking(false).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut reader = BufReader::new(&stream);
        // A deadline can cancel a poll between its connect and its request.
        if reader.fill_buf().unwrap().is_empty() {
            return;
        }
        let mut length = 0;
        for line in reader.by_ref().lines() {
            let line = line.unwrap();
            if line.is_empty() {
                break;
            }
            if let Some(len) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                length = len.trim().parse().unwrap();
            }
        }
        let mut bytes = vec![0; length];
        reader.read_exact(&mut bytes).unwrap();
        let req: Value = serde_json::from_slice(&bytes).unwrap();
        let body = json!({"jsonrpc": "2.0", "id": req["id"], "result": self.reply(&req, case)})
            .to_string();
        let response = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}", body.len());
        if case == Case::LaggingAck && req["method"] == "sedna_sendBundle" {
            let b = Bundle::decode(&raw(&req["params"][0])).unwrap();
            let first = ed25519_dalek::SigningKey::from_bytes(&[1; 32]).verifying_key();
            if b.header.pre.sender == first.to_bytes()
                && self.held_reply.is_none()
                && self.receipts_before_send.len() < 3
            {
                // Withhold one response to the first sender until the second
                // sender has used its first receipt to dispatch a successor.
                self.held_reply = Some((stream, response));
                return;
            }
            if self.receipts_before_send.len() == 3 {
                if let Some((mut held, bytes)) = self.held_reply.take() {
                    held.write_all(bytes.as_bytes()).unwrap();
                }
            }
        }
        let _ = stream.write_all(response.as_bytes());
    }
}

fn run(args: &[&str], case: Case) -> (Mock, Value) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_axion-sednaload"));
    cmd.env("TOKIO_WORKER_THREADS", "2")
        .args(args)
        .arg("--json");
    for i in 1..=5 {
        cmd.arg("--lane")
            .arg(format!("{}=http://{addr}", hex::encode([i; 32])));
    }
    let mut child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut mock = Mock::default();
    let deadline = Instant::now() + Duration::from_secs(20);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() >= deadline {
            let _ = child.kill();
            panic!("CLI timed out: {:?}", child.wait_with_output().unwrap());
        }
        match listener.accept() {
            Ok((stream, _)) => mock.serve(stream, case),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(2));
            }
            Err(e) => panic!("{e}"),
        }
    }
    let output = child.wait_with_output().unwrap();
    let summary: Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|_| panic!("missing summary: {output:?}"));
    assert_eq!(
        output.status.success(),
        matches!(
            case,
            Case::Normal
                | Case::GasOnlyBalance
                | Case::DistinctNonces
                | Case::LaggingHash
                | Case::LaggingBlock
                | Case::QuietGap
                | Case::LaggingAck
        ),
        "{case:?}: {summary}"
    );
    if !args.contains(&"plain") {
        assert!(mock.plain.is_empty());
        assert_eq!(
            summary["shard_requests"],
            mock.single_requests + mock.batch_sizes.len()
        );
        assert_eq!(
            summary["bundles_sent"],
            mock.single_requests + mock.batch_sizes.iter().sum::<usize>()
        );
    }
    (mock, summary)
}

#[test]
fn explicit_cpu_affinity_takes_precedence_and_fails_before_network_setup() {
    let out = Command::new(env!("CARGO_BIN_EXE_axion-sednaload"))
        .env("AXION_CPU_AFFINITY", "0")
        .args(["--cpu-affinity", "3-1"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let err = String::from_utf8(out.stderr).unwrap();
    let expected = if !cfg!(feature = "cpu-pinning") {
        "--features cpu-pinning"
    } else if cfg!(target_os = "linux") {
        "reversed CPU range"
    } else {
        "requires Linux"
    };
    assert!(err.contains(expected), "{err}");
}

#[test]
fn single_shard_rpc_preserves_unframed_transactions() {
    let (mock, stats) = run(
        &[
            "--seed",
            "1,2",
            "--count",
            "2",
            "--microbatch-size",
            "1",
            "--shard-batch-size",
            "1",
        ],
        Case::Normal,
    );
    assert!(mock.batch_sizes.is_empty());
    assert_eq!(mock.single_requests, mock.bundles.len());
    assert_eq!(stats["coded_payloads"], 2);
    assert_eq!(stats["txs_executed"], 2);
    let payloads = mock.reconstruct();
    assert_eq!(payloads.len(), 2);
    assert!(payloads.values().all(|members| members.len() == 1));
    mock.assert_receipts(&payloads.into_values().flatten().collect::<Vec<_>>());
}

#[test]
fn expiry_spread_rotates_across_requests_and_keeps_each_payload_together() {
    let (mock, stats) = run(
        &[
            "--seed",
            "1,2,3,4,5,6,7,8",
            "--count",
            "8",
            "--microbatch-size",
            "1",
            "--shard-batch-size",
            "2",
            "--expiry-spread",
            "3",
            "--round-proofs",
        ],
        Case::Normal,
    );
    assert_eq!(stats["txs_executed"], 8);
    let mut ids = BTreeMap::<u64, BTreeSet<_>>::new();
    for (_, raw) in &mock.bundles {
        let b = Bundle::decode(raw).unwrap();
        ids.entry(b.header.pre.expiry).or_default().insert(b.tx_id);
    }
    let counts: Vec<_> = ids.iter().map(|(h, group)| (*h, group.len())).collect();
    assert_eq!(counts, [(48, 3), (49, 3), (50, 2)]);
    assert_eq!(mock.reconstruct().len(), 8);
    mock.assert_receipts(&mock.transactions());
}

#[test]
fn zero_value_transfers_only_need_gas_in_both_modes() {
    for mode in ["plain", "sedna"] {
        let (mock, stats) = run(
            &[
                "--mode",
                mode,
                "--round-proofs",
                "--auth",
                "mldsa65",
                "--value",
                "0",
                "--payload-bytes",
                "0",
                "--gas-limit",
                "160000",
                "--seed",
                "1,2",
                "--count",
                "3",
            ],
            Case::GasOnlyBalance,
        );
        assert_eq!(stats["txs_executed"], 3);
        if mode == "sedna" {
            assert!(!mock.bundles.is_empty());
            for (_, wire) in &mock.bundles {
                let b = Bundle::decode(wire).unwrap();
                assert!(matches!(b.auth, axion_sedna::BundleAuth::Round(_)));
                b.verify_for_admission().unwrap();
            }
        }
        let txs = mock.transactions();
        mock.assert_receipts(&txs);
        assert!(txs
            .iter()
            .all(|tx| tx.value().is_zero() && tx.input().is_empty()));
    }
}

#[test]
fn batched_shards_keep_transactions_and_receipts_independent() {
    for (auth, alg) in [
        ("mldsa65", axion_pq_auth::ML_DSA_65),
        ("mldsa44", axion_pq_auth::ML_DSA_44),
    ] {
        let (mock, stats) = run(
            &[
                "--auth",
                auth,
                "--seed",
                "1,2,3,4,5,6",
                "--count",
                "6",
                "--microbatch-size",
                "2",
                "--shard-batch-size",
                "2",
            ],
            Case::Normal,
        );
        assert_eq!(stats["auth"], auth);
        assert_eq!(stats["txs_attempted"], 6);
        assert_eq!(stats["txs_submitted"], 6);
        assert_eq!(stats["txs_executed"], 6);
        assert_eq!(stats["coded_payloads"], 3);
        assert_eq!(mock.single_requests, 0);
        assert!(mock.batch_sizes.contains(&2));
        assert!(mock.batch_sizes.iter().all(|&n| n <= 2));
        assert!(mock.batch_sizes.len() < mock.bundles.len());
        let payloads = mock.reconstruct();
        assert_eq!(payloads.len(), 3);
        assert!(payloads.values().all(|members| members.len() == 2));
        let txs: Vec<_> = payloads.into_values().flatten().collect();
        mock.assert_receipts(&txs);
        for tx in txs {
            assert_eq!(tx.tx_type(), axion_pq_auth::PQ_AUTH_TX_TYPE);
            let Some(axion_pq_auth::tx::Tx::Auth(pq)) = tx.pq.as_deref() else {
                panic!("expected an independently signed PQ transaction");
            };
            assert_eq!(pq.alg_id, alg);
            assert_eq!(pq.value, alloy_primitives::U256::ONE);
            assert!(!pq.pq_signature.is_empty());
        }
    }
}

#[test]
fn pending_nonces_stay_with_their_own_accounts_across_query_windows() {
    let (mock, stats) = run(
        &[
            "--auth",
            "mldsa65",
            "--seed",
            "1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18",
            "--count",
            "18",
        ],
        Case::DistinctNonces,
    );
    assert_eq!(stats["txs_executed"], 18);
    let txs = mock.transactions();
    mock.assert_receipts(&txs);
    for tx in txs {
        assert_eq!(tx.nonce(), START_NONCE + u64::from(tx.sender[19]));
    }
}

#[test]
fn adaptive_three_of_four_preserves_a_full_group_and_a_final_pair() {
    let (mock, stats) = run(
        &[
            "--auth",
            "mldsa65",
            "--seed",
            "1,2,3,4,5,6,7,8,9,10",
            "--ramp",
            "2000:5ms",
            "--microbatch-size",
            "8",
            "--extra-wire-percent",
            "6",
            "--adaptive-batching",
        ],
        Case::Normal,
    );
    assert_eq!(stats["txs_executed"], 10);
    assert_eq!(stats["coded_payloads"], 2);
    let groups = mock.reconstruct();
    let mut sizes: Vec<_> = groups.values().map(Vec::len).collect();
    sizes.sort_unstable();
    assert_eq!(sizes, [2, 8]);
    let id = groups.iter().find(|(_, txs)| txs.len() == 8).unwrap().0;
    let full: Vec<_> = mock
        .bundles
        .iter()
        .map(|(_, raw)| Bundle::decode(raw).unwrap())
        .filter(|b| &b.tx_id == id)
        .collect();
    assert_eq!(full.len(), 4);
    assert!(full.iter().all(|b| b.header.pre.decode_threshold == 3));
    mock.assert_receipts(&groups.into_values().flatten().collect::<Vec<_>>());
}

#[test]
fn one_refused_payload_does_not_discard_its_batch_peers() {
    let (mock, stats) = run(
        &[
            "--seed",
            "1,2,3,4",
            "--count",
            "8",
            "--microbatch-size",
            "2",
            "--receipt-timeout-ms",
            "500",
        ],
        Case::RejectOnePayload,
    );
    assert!(mock.batch_sizes.contains(&2));
    assert_eq!(stats["txs_attempted"], 4);
    assert_eq!(stats["txs_submitted"], 2);
    assert_eq!(stats["txs_executed"], 2);
    assert_eq!(stats["txs_timed_out"], 2);
    assert_eq!(stats["bundles_accepted"], mock.bundles.len());
    assert!(stats["bundles_failed"].as_u64().unwrap() > 0);
    assert_eq!(stats["mempool_full"], stats["bundles_failed"]);
    let accepted = mock.reconstruct();
    assert_eq!(accepted.len(), 1);
    assert!(!accepted.contains_key(&mock.rejected.unwrap()));
    mock.assert_receipts(&accepted.into_values().flatten().collect::<Vec<_>>());
}

#[test]
fn receipt_outcomes_are_independent_of_missing_or_invalid_shard_replies() {
    for (case, blocks) in [
        (Case::ShortReply, false),
        (Case::ShortReply, true),
        (Case::WrongId, false),
    ] {
        let mut args = vec![
            "--seed",
            "1,2",
            "--count",
            "4",
            "--microbatch-size",
            "1",
            "--receipt-timeout-ms",
            "500",
        ];
        if blocks {
            args.push("--block-receipts");
        }
        let (mock, stats) = run(&args, case);
        assert!(mock.batch_sizes.contains(&2));
        // No retries or sender reuse after the submission failure.
        assert_eq!(stats["txs_attempted"], 2);
        assert_eq!(stats["txs_submitted"], 0);
        let executed = if case == Case::ShortReply { 2 } else { 0 };
        assert_eq!(stats["txs_executed"], executed);
        assert_eq!(stats["txs_timed_out"], 2 - executed);
        assert_eq!(stats["bundles_failed"], stats["bundles_sent"]);
        assert!(stats["stop_reason"]
            .as_str()
            .unwrap()
            .contains("below Sedna submission threshold"));
        mock.assert_receipts(&mock.transactions());
    }
}

#[test]
fn sedna_ramp_waits_for_receipts_before_reusing_a_sender() {
    let (mock, stats) = run(&["--seed", "1,2", "--ramp", "50:100ms"], Case::Normal);
    assert_eq!(stats["txs_executed"], 5);
    assert_eq!(mock.single_requests, 0);
    let payloads = mock.reconstruct();
    assert_eq!(stats["coded_payloads"], payloads.len());
    let mut nonces = BTreeMap::<_, BTreeSet<_>>::new();
    for (id, members) in &payloads {
        for tx in members {
            if tx.nonce() > START_NONCE {
                let previous = payloads
                    .values()
                    .flatten()
                    .find(|prev| prev.sender == tx.sender && prev.nonce() + 1 == tx.nonce())
                    .unwrap();
                assert!(mock.receipts[..mock.receipts_before_send[id]]
                    .contains(&B256::from(previous.hash)));
            }
            assert!(nonces.entry(tx.sender).or_default().insert(tx.nonce()));
        }
    }
    assert_eq!(nonces.len(), 2);
    for values in nonces.values() {
        assert!(values
            .iter()
            .copied()
            .eq(START_NONCE..START_NONCE + values.len() as u64));
    }
    mock.assert_receipts(&payloads.into_values().flatten().collect::<Vec<_>>());
}

#[test]
fn slow_receipt_cannot_hold_an_independent_sender() {
    for (mode, case) in [
        ("plain", Case::LaggingHash),
        ("sedna", Case::LaggingHash),
        ("plain", Case::LaggingBlock),
    ] {
        let mut args = vec![
            "--mode",
            mode,
            "--seed",
            "1,256",
            "--ramp",
            "40:75ms",
            "--receipt-timeout-ms",
            "2000",
        ];
        if case == Case::LaggingBlock {
            args.push("--block-receipts");
        }
        let (mock, stats) = run(&args, case);
        let step = &stats["ramp_steps"][0];
        for counter in [
            "txs_scheduled",
            "txs_attempted",
            "txs_submitted",
            "txs_executed",
        ] {
            assert_eq!(step[counter], 3);
        }
        assert!(step["dispatch_ms"].as_u64().unwrap() >= 75);
        assert!(step["submission_ms"].as_u64() >= step["dispatch_ms"].as_u64());
        assert!(step["elapsed_ms"].as_u64() >= step["submission_ms"].as_u64());
        let txs = mock.transactions();
        mock.assert_receipts(&txs);
        let delayed = txs
            .iter()
            .find(|tx| B256::from(tx.hash) == mock.delayed.unwrap())
            .unwrap();
        assert_eq!(delayed.nonce(), START_NONCE);
        let successor = txs.iter().find(|tx| tx.nonce() == START_NONCE + 1).unwrap();
        assert_ne!(delayed.sender, successor.sender);
        assert_eq!(mock.senders.len(), 2);
    }
}

#[test]
fn plain_pq_ramp_uses_individual_transaction_hashes() {
    let (mock, stats) = run(
        &[
            "--mode",
            "plain",
            "--auth",
            "mldsa65",
            "--seed",
            "1,2",
            "--ramp",
            "20:100ms,40:100ms",
        ],
        Case::Normal,
    );
    assert_eq!(stats["ramp_steps"].as_array().unwrap().len(), 2);
    assert_eq!(stats["txs_requested"], 6);
    assert_eq!(stats["txs_submitted"], 6);
    assert_eq!(stats["txs_executed"], 6);
    assert_eq!(mock.plain.len(), 6);
    mock.assert_receipts(&mock.transactions());
}

#[test]
fn receipt_failure_stops_the_next_step_without_losing_successful_members() {
    // Independent hash polls can finish in either order. A successful sender
    // may advance within a step before the other sender's revert is observed.
    // The next step, however, must wait for all receipts and never start.
    for mode in ["plain", "sedna"] {
        let (mock, stats) = run(
            &[
                "--mode",
                mode,
                "--seed",
                "1,2",
                "--ramp",
                "2000:1ms,2000:1ms",
            ],
            Case::RevertFirst,
        );
        assert_eq!(stats["txs_requested"], 4);
        assert_eq!(stats["ramp_steps"].as_array().unwrap().len(), 1);
        assert_eq!(
            stats["stop_reason"],
            format!("{:#x} reverted", mock.receipts[0])
        );
        assert_eq!(stats["txs_attempted"], 2);
        assert_eq!(stats["txs_submitted"], 2);
        assert_eq!(stats["txs_reverted"], 1);
        assert_eq!(stats["txs_executed"], 1);
        mock.assert_receipts(&mock.transactions());
    }
}

#[test]
fn receipt_failure_stops_an_unpaced_sender_before_its_next_nonce() {
    for mode in ["plain", "sedna"] {
        let (mock, stats) = run(
            &["--mode", mode, "--seed", "1", "--count", "2"],
            Case::RevertFirst,
        );
        assert_eq!(stats["txs_attempted"], 1);
        assert_eq!(stats["txs_submitted"], 1);
        assert_eq!(stats["txs_reverted"], 1);
        assert_eq!(stats["txs_executed"], 0);
        assert_eq!(
            stats["stop_reason"],
            format!("{:#x} reverted", mock.receipts[0])
        );
        mock.assert_receipts(&mock.transactions());
    }
}

#[test]
fn pending_or_unrelated_receipts_are_never_counted() {
    for (case, counter) in [
        (Case::Pending, "txs_timed_out"),
        (Case::WrongReceipt, "receipt_errors"),
    ] {
        let (mock, stats) = run(
            &[
                "--mode",
                "plain",
                "--count",
                "1",
                "--receipt-timeout-ms",
                "250",
            ],
            case,
        );
        assert_eq!(stats["txs_submitted"], 1);
        assert_eq!(stats["txs_executed"], 0);
        assert_eq!(stats[counter], 1);
        assert!(!mock.receipts.is_empty());
        assert!(mock
            .receipts
            .iter()
            .all(|hash| *hash == keccak256(&mock.plain[0])));
    }
}

#[test]
fn block_receipts_match_member_hashes_across_missing_and_unrelated_blocks() {
    for (mode, case) in [("plain", Case::Normal), ("sedna", Case::RevertFirst)] {
        let (mock, stats) = run(
            &[
                "--mode",
                mode,
                "--seed",
                "1,2",
                "--count",
                "2",
                "--block-receipts",
            ],
            case,
        );
        assert_eq!(mock.block_reads, 5);
        let reverted = usize::from(case == Case::RevertFirst);
        assert_eq!(stats["txs_reverted"], reverted);
        assert_eq!(stats["txs_executed"], 2 - reverted);
        mock.assert_receipts(&mock.transactions());
    }
}

#[test]
fn idle_block_cursor_restarts_before_the_next_dispatch() {
    for mode in ["plain", "sedna"] {
        let (mock, stats) = run(
            &[
                "--mode",
                mode,
                "--seed",
                "1",
                "--count",
                "2",
                "--block-receipts",
            ],
            Case::QuietGap,
        );
        assert_eq!(mock.block_reads, 2);
        assert_eq!(stats["txs_executed"], 2);
        mock.assert_receipts(&mock.transactions());
    }
}

#[test]
fn a_slow_lane_reply_does_not_hold_other_senders_or_request_slots() {
    let (mock, stats) = run(
        &[
            "--seed",
            "1,2",
            "--count",
            "3",
            "--microbatch-size",
            "1",
            "--shard-batch-size",
            "1",
            "--max-misses",
            "2",
            "--sedna-in-flight",
            "2",
        ],
        Case::LaggingAck,
    );
    assert_eq!(stats["txs_submitted"], 3);
    assert_eq!(stats["txs_executed"], 3);
    assert_eq!(stats["bundles_failed"], 0);
    assert!(mock.held_reply.is_none());
    mock.assert_receipts(&mock.transactions());
}
