//! Drive the real CLI against a local RPC and settle its captured bundles.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use alloy_consensus::{transaction::SignerRecoverable, Transaction, TxEnvelope};
use alloy_eips::eip2718::Decodable2718;
use alloy_primitives::{keccak256, Address, B256};
use axion_sedna::{fee_address, Accumulator, Bundle, FeeQuote, LaneKey, MIN_FEE_PER_BYTE};
use k256::ecdsa::SigningKey;
use serde_json::{json, Value};

const CHAIN: u64 = 1328;
const QUOTE: u128 = 1_100_000_000;

fn account(seed: u8) -> Address {
    Address::from_private_key(&SigningKey::from_slice(&[seed; 32]).unwrap())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Case {
    Sedna,
    UnavailableLane,
    SlowLane,
    FirstRoundFails,
    RevertedDeposit,
    DepositReadFailed,
    PendingSponsor,
    NearExpiry,
    PlainRevert,
    PlainPending,
    PlainWrongHash,
}

impl Case {
    fn sedna(self) -> bool {
        matches!(
            self,
            Self::Sedna
                | Self::UnavailableLane
                | Self::SlowLane
                | Self::FirstRoundFails
                | Self::RevertedDeposit
                | Self::DepositReadFailed
                | Self::PendingSponsor
                | Self::NearExpiry
        )
    }
}

#[derive(Default)]
struct Mock {
    head_reads: usize,
    first_id: Option<[u8; 32]>,
    visibility_reads: usize,
    sponsor_tags: Vec<String>,
    sent: Option<TxEnvelope>,
    receipts: Vec<B256>,
    bundles: Vec<(LaneKey, Vec<u8>)>,
}

impl Mock {
    fn reply(&mut self, req: &Value, case: Case) -> Value {
        let first = || req["params"][0].as_str().unwrap();
        let raw = || hex::decode(first().strip_prefix("0x").unwrap()).unwrap();
        match req["method"].as_str().unwrap() {
            "eth_chainId" => json!(format!("{CHAIN:#x}")),
            "eth_gasPrice" => json!(format!("{QUOTE:#x}")),
            "eth_blockNumber" => {
                self.head_reads += 1;
                if case == Case::NearExpiry && self.head_reads > 1 {
                    json!("0x2f")
                } else {
                    json!("0x10")
                }
            }
            "eth_getTransactionCount" => {
                let tag = req["params"][1].as_str().unwrap();
                assert!(matches!(tag, "latest" | "pending"));
                if first().parse::<Address>().unwrap() == account(2) {
                    self.sponsor_tags.push(tag.to_owned());
                    if case == Case::PendingSponsor && tag == "latest" {
                        return json!("0x6");
                    }
                    json!("0x7")
                } else {
                    json!("0x0")
                }
            }
            "eth_getBalance" => {
                let addr = first().parse::<Address>().unwrap();
                if case == Case::FirstRoundFails || [account(1), account(2)].contains(&addr) {
                    return json!("0x56bc75e2d63100000");
                }
                assert_ne!(
                    case,
                    Case::PendingSponsor,
                    "read deposit with a pending sponsor"
                );
                if case == Case::DepositReadFailed {
                    return Value::Null;
                }
                if matches!(
                    case,
                    Case::Sedna | Case::UnavailableLane | Case::SlowLane | Case::FirstRoundFails
                ) && !self.receipts.is_empty()
                {
                    self.visibility_reads += 1;
                    if case == Case::SlowLane && self.visibility_reads > 2 {
                        return json!("0x0");
                    }
                    if case == Case::UnavailableLane && self.visibility_reads == 1 {
                        return Value::Null;
                    }
                    let tx = self.sent.as_ref().unwrap();
                    assert_eq!(tx.to(), Some(addr));
                    return json!(format!("{:#x}", tx.value()));
                }
                json!("0x0")
            }
            "eth_sendRawTransaction" => {
                let tx = TxEnvelope::decode_2718_exact(&raw()).unwrap();
                let (seed, nonce) = if case.sedna() { (2, 7) } else { (1, 0) };
                assert_eq!(tx.recover_signer().unwrap(), account(seed));
                assert_eq!(tx.chain_id(), Some(CHAIN));
                assert_eq!(tx.nonce(), nonce);
                assert_eq!(tx.input().is_empty(), case.sedna());
                let hash = *tx.tx_hash();
                assert!(self.sent.replace(tx).is_none());
                json!(format!("{hash:#x}"))
            }
            "eth_getTransactionReceipt" => {
                self.receipts.push(first().parse().unwrap());
                match case {
                    Case::PlainPending => Value::Null,
                    Case::PlainWrongHash => {
                        json!({"transactionHash": format!("{:#x}", B256::ZERO), "status": "0x1"})
                    }
                    Case::PlainRevert | Case::RevertedDeposit => {
                        json!({"transactionHash": first(), "status": "0x0"})
                    }
                    Case::Sedna
                    | Case::UnavailableLane
                    | Case::SlowLane
                    | Case::FirstRoundFails => {
                        json!({"transactionHash": first(), "status": "0x1"})
                    }
                    Case::PendingSponsor | Case::NearExpiry | Case::DepositReadFailed => {
                        panic!("unexpected deposit")
                    }
                }
            }
            "sedna_sendBundle" => {
                assert!(matches!(
                    case,
                    Case::Sedna | Case::UnavailableLane | Case::SlowLane | Case::FirstRoundFails
                ));
                if case != Case::FirstRoundFails {
                    assert_eq!(self.receipts, [*self.sent.as_ref().unwrap().tx_hash()]);
                }
                let bytes = raw();
                let bundle = Bundle::decode(&bytes).unwrap();
                self.bundles.push((bundle.lane, bytes));
                if case == Case::FirstRoundFails
                    && *self.first_id.get_or_insert(bundle.tx_id) == bundle.tx_id
                {
                    return json!("0x00");
                }
                json!(format!("0x{}", hex::encode(bundle.tx_id)))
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
        let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}", body.len());
    }
}

fn run(case: Case) -> (Mock, Output) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_axion-sednaload"));
    if case == Case::FirstRoundFails {
        cmd.args(["--seed", "1,3", "--count", "4", "--json"]);
    } else {
        cmd.args(["--seed", "1", "--count", "1", "--json"]);
    }
    let lanes = if case.sedna() {
        cmd.args(["--funding-seed", "2", "--max-misses", "1"]);
        4
    } else {
        cmd.args(["--mode", "plain", "--receipt-timeout-ms", "200"]);
        1
    };
    for i in 1..=lanes {
        cmd.arg("--lane")
            .arg(format!("{}=http://{addr}", hex::encode([i; 32])));
    }
    let mut child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut mock = Mock::default();
    let deadline = Instant::now() + Duration::from_secs(15);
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
    (mock, child.wait_with_output().unwrap())
}

#[test]
fn pays_for_all_lanes_and_observes_the_reconstructed_transaction() {
    let (mock, output) = run(Case::Sedna);
    assert!(output.status.success(), "{output:?}");
    let summary: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(summary["txs_submitted"], 1);
    assert_eq!(summary["txs_executed"], 1);
    assert_eq!(summary["funding_txs"], 1);

    let funding = mock.sent.unwrap();
    let bundles: Vec<_> = mock
        .bundles
        .iter()
        .map(|(lane, bytes)| (*lane, bytes.as_slice()))
        .collect();
    assert!(bundles.len() > 1);
    let balance = funding.value().to::<u128>();
    let road = Accumulator::new(MIN_FEE_PER_BYTE)
        .ingest_paid_road(17, &bundles, u64::MAX, |bundle| {
            let payer = fee_address(CHAIN, &bundle.tx_id);
            assert_eq!(funding.to(), Some(Address::from(payer)));
            Ok(Some(FeeQuote {
                payer,
                amount: bundle.fee(QUOTE).unwrap(),
                balance,
            }))
        })
        .unwrap();
    assert_eq!(road.verified_bundles, bundles.len());
    assert_eq!(road.fees.values().sum::<u128>(), balance);
    assert_eq!(road.decoded.len(), 1);
    assert_eq!(
        mock.receipts,
        [*funding.tx_hash(), keccak256(&road.decoded[0].payload)]
    );
}

#[test]
fn failed_preflight_stops_before_deposit() {
    for case in [
        Case::PendingSponsor,
        Case::NearExpiry,
        Case::DepositReadFailed,
    ] {
        let (mock, output) = run(case);
        assert!(!output.status.success(), "{case:?}: {output:?}");
        assert!(mock.sent.is_none());
        assert!(mock.bundles.is_empty());
        if case == Case::PendingSponsor {
            assert_eq!(mock.sponsor_tags, ["latest", "pending"]);
        } else if case == Case::NearExpiry {
            assert!(mock.head_reads >= 2);
        } else {
            let summary: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert!(summary["stop_reason"]
                .as_str()
                .unwrap()
                .contains("eth_getBalance"));
        }
    }
}

#[test]
fn a_failed_balance_read_does_not_block_a_decodable_round() {
    let (mock, output) = run(Case::UnavailableLane);
    assert!(output.status.success(), "{output:?}");
    let summary: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(summary["bundles_skipped"], 1);
    assert_eq!(summary["excluded_lanes"], 1);
    assert_eq!(summary["bundles_sent"], mock.bundles.len());
    assert_eq!(summary["txs_executed"], 1);
    let b = Bundle::decode(&mock.bundles[0].1).unwrap();
    assert!(mock.bundles.len() * b.symbols.len() >= usize::from(b.header.pre.decode_threshold));
}

#[test]
fn a_lagging_lane_is_skipped_without_an_rpc_miss() {
    let (_, output) = run(Case::SlowLane);
    assert!(output.status.success(), "{output:?}");
    let summary: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(summary["bundles_skipped"], 1);
    assert_eq!(summary["excluded_lanes"], 0);
}

#[test]
fn finishes_funded_batch_and_stops_before_the_next() {
    let (mock, output) = run(Case::FirstRoundFails);
    assert!(!output.status.success(), "{output:?}");
    let summary: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(summary["txs_attempted"], 2);
    assert_eq!(summary["txs_submitted"], 1);
    assert_eq!(summary["txs_executed"], 2);
    assert_eq!(mock.receipts.len(), 2);
    assert!(summary["stop_reason"]
        .as_str()
        .unwrap()
        .contains("threshold"));
}

#[test]
fn reverted_deposit_stops_before_fanout() {
    let (mock, output) = run(Case::RevertedDeposit);
    assert!(!output.status.success(), "{output:?}");
    assert_eq!(mock.receipts, [*mock.sent.unwrap().tx_hash()]);
    assert!(mock.bundles.is_empty());
}

#[test]
fn plain_acknowledgement_does_not_count_as_execution() {
    for (case, counter) in [
        (Case::PlainRevert, "txs_reverted"),
        (Case::PlainPending, "txs_timed_out"),
        (Case::PlainWrongHash, "receipt_errors"),
    ] {
        let (mock, output) = run(case);
        assert!(!output.status.success(), "{case:?}: {output:?}");
        let summary: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(summary["txs_submitted"], 1, "{summary}");
        assert_eq!(summary["txs_executed"], 0, "{summary}");
        assert_eq!(summary["funding_txs"], 0, "{summary}");
        assert_eq!(summary[counter], 1, "{summary}");
        let sent = *mock.sent.unwrap().tx_hash();
        assert!(!mock.receipts.is_empty());
        assert!(mock.receipts.iter().all(|hash| *hash == sent));
    }
}

mod pq_rpc {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};

    #[derive(Clone, Copy, PartialEq, Eq)]
    pub(super) enum Case {
        Normal,
        RequireOverlap,
        RequireRefill,
        RevertFollower,
        WrongBatchAck,
        RevertPayload,
        ExpireNextWave,
        IncompletePage,
    }

    pub(super) struct RunOut {
        pub(super) deposit_reads: usize,
        pub(super) funding_bytes: usize,
        pub(super) receipts: BTreeSet<B256>,
        pub(super) raw_txs: Vec<Vec<u8>>,
        pub(super) bundles: Vec<(LaneKey, Vec<u8>)>,
        pub(super) initial: BTreeMap<Address, u128>,
        pub(super) output: Output,
    }

    pub(super) fn run_custom(extra_args: &[&str], lanes: usize, case: Case) -> RunOut {
        let mut require_overlap = case == Case::RequireOverlap;
        let mut block_reads = 0;
        let mut deposit_reads = 0;
        let mut funding_bytes = 0;
        let mut receipts = BTreeSet::new();
        let mut held: Option<(String, TcpStream, String)> = None;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_axion-sednaload"));
        cmd.args(extra_args).arg("--json");
        for i in 1..=lanes {
            cmd.arg("--lane")
                .arg(format!("{}=http://{addr}", hex::encode([i as u8; 32])));
        }
        let mut child = cmd
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut raw_txs: Vec<Vec<u8>> = Vec::new();
        let mut bundles: Vec<(LaneKey, Vec<u8>)> = Vec::new();
        let mut sponsor = None;
        let mut initial = BTreeMap::new();
        let mut deposits = BTreeMap::new();
        let mut held_balance: Option<(TcpStream, String)> = None;
        let deadline = Instant::now() + Duration::from_secs(15);
        while child.try_wait().unwrap().is_none() {
            if Instant::now() >= deadline {
                let _ = child.kill();
                panic!("CLI timed out: {:?}", child.wait_with_output().unwrap());
            }
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let mut length = 0usize;
                    loop {
                        let mut line = String::new();
                        reader.read_line(&mut line).unwrap();
                        if line == "\r\n" || line.is_empty() {
                            break;
                        }
                        if let Some((k, v)) = line.split_once(':') {
                            if k.eq_ignore_ascii_case("content-length") {
                                length = v.trim().parse().unwrap();
                            }
                        }
                    }
                    let mut bytes = vec![0; length];
                    reader.read_exact(&mut bytes).unwrap();
                    let req: Value = serde_json::from_slice(&bytes).unwrap();
                    let method = req["method"].as_str().unwrap();
                    let mut defer_balance = false;
                    let result = match method {
                        "eth_chainId" => json!(format!("{CHAIN:#x}")),
                        "eth_gasPrice" => json!(format!("{QUOTE:#x}")),
                        "eth_blockNumber"
                            if case == Case::ExpireNextWave && !bundles.is_empty() =>
                        {
                            json!("0x40")
                        }
                        "eth_blockNumber" => json!("0x10"),
                        "sedna_getDeposits" => {
                            deposit_reads += 1;
                            let keys = req["params"][0].as_array().unwrap();
                            assert!((1..=64).contains(&keys.len()));
                            let mut rows: Vec<_> = keys
                                .iter()
                                .map(|addr| {
                                    let who = addr.as_str().unwrap().parse::<Address>().unwrap();
                                    let amount = deposits.entry(who).or_insert(0u128);
                                    json!([addr, format!("{amount:#x}")])
                                })
                                .collect();
                            if case == Case::IncompletePage {
                                rows.pop();
                            }
                            json!(rows)
                        }
                        "eth_getTransactionCount" => {
                            let who = req["params"][0]
                                .as_str()
                                .unwrap()
                                .parse::<Address>()
                                .unwrap();
                            if req["params"][1] == "latest" {
                                sponsor = Some(who);
                            }
                            json!(if sponsor == Some(who) { "0x7" } else { "0x0" })
                        }
                        "eth_getBalance" => {
                            let who = req["params"][0]
                                .as_str()
                                .unwrap()
                                .parse::<Address>()
                                .unwrap();
                            if sponsor.is_none() || sponsor == Some(who) {
                                json!("0xffffffffffffffffffff")
                            } else {
                                let balance = deposits.entry(who).or_insert_with(|| {
                                    // The first payer is fully funded. The others have
                                    // different shortfalls. Reply to the first read last.
                                    defer_balance = initial.is_empty();
                                    let existing = if defer_balance {
                                        u128::MAX
                                    } else {
                                        initial.len() as u128
                                    };
                                    initial.insert(who, existing);
                                    existing
                                });
                                json!(format!("{balance:#x}"))
                            }
                        }
                        "eth_sendRawTransaction" => {
                            let hex_tx = req["params"][0].as_str().unwrap();
                            let raw = hex::decode(hex_tx.trim_start_matches("0x")).unwrap();
                            let members = axion_pq_auth::tx::decode_batch(&raw);
                            let mut hash = keccak256(&raw);
                            if let Some(sponsor) = sponsor {
                                funding_bytes += raw.len();
                                // The RPC acknowledges the first member, never the envelope.
                                let members = members.unwrap_or_else(|| vec![raw]);
                                if case != Case::WrongBatchAck {
                                    hash = keccak256(&members[0]);
                                }
                                for member in members {
                                    let axion_pq_auth::tx::Tx::Auth(pq) =
                                        axion_pq_auth::tx::Tx::decode(&member).unwrap()
                                    else {
                                        panic!("expected PQ sponsor")
                                    };
                                    assert_eq!(pq.sender, sponsor);
                                    assert_eq!(pq.fees.nonce, 7 + raw_txs.len() as u64);
                                    let to = pq.to.to().unwrap();
                                    *deposits.get_mut(to).unwrap() += pq.value.to::<u128>();
                                    raw_txs.push(member);
                                }
                            } else {
                                raw_txs.push(raw);
                            }
                            json!(format!("{hash:#x}"))
                        }
                        "eth_getBlockReceipts" => {
                            block_reads += 1;
                            let height = req["params"][0].as_str().unwrap();
                            let row = |hash: B256, status: &str| json!({"blockNumber":height, "transactionHash":format!("{hash:#x}"), "status":status});
                            // Missing, empty and unrelated blocks must not advance
                            // the requested transaction count.
                            match height {
                                "0x11" if block_reads == 1 => Value::Null,
                                "0x11" => json!([]),
                                "0x12" => json!([row(B256::ZERO, "0x1")]),
                                "0x13" | "0x14" => {
                                    let mut rows = Vec::new();
                                    for (i, tx) in raw_txs.iter().enumerate() {
                                        if (height == "0x13") == (i == 0) {
                                            let hash = keccak256(tx);
                                            receipts.insert(hash);
                                            let failed = i == 1 && case == Case::RevertFollower;
                                            rows.push(row(
                                                hash,
                                                if failed { "0x0" } else { "0x1" },
                                            ));
                                        }
                                    }
                                    json!(rows)
                                }
                                _ => panic!("read past receipt block"),
                            }
                        }
                        "eth_getTransactionReceipt" => {
                            assert!(!extra_args.contains(&"--block-receipts"));
                            let h = req["params"][0].as_str().unwrap();
                            let hash = h.parse::<B256>().unwrap();
                            receipts.insert(hash);
                            let failed = (case == Case::RevertFollower
                                && hash == keccak256(&raw_txs[1]))
                                || (case == Case::RevertPayload
                                    && !raw_txs.iter().any(|tx| keccak256(tx) == hash));
                            let status = if failed { "0x0" } else { "0x1" };
                            json!({"transactionHash": h, "status": status})
                        }
                        "sedna_sendBundle" => {
                            assert!(raw_txs.iter().all(|raw| receipts.contains(&keccak256(raw))));
                            let hex_b = req["params"][0].as_str().unwrap();
                            let raw = hex::decode(hex_b.trim_start_matches("0x")).unwrap();
                            let bundle = axion_sedna::Bundle::decode(&raw).unwrap();
                            let id = format!("0x{}", hex::encode(bundle.tx_id));
                            bundles.push((bundle.lane, raw));
                            json!(id)
                        }
                        other => panic!("unexpected RPC method {other}"),
                    };
                    let body =
                        json!({"jsonrpc": "2.0", "id": req["id"], "result": result}).to_string();
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    if defer_balance {
                        held_balance = Some((stream, response));
                        continue;
                    }
                    // A serial sender will time out waiting for this acknowledgement.
                    // Another lane of the same payload cannot release it.
                    if method == "sedna_sendBundle" {
                        let id = result.as_str().unwrap();
                        // Hold one response for the first sender until a third
                        // sender starts with only two concurrent payloads.
                        if case == Case::RequireRefill {
                            let senders: BTreeSet<_> = bundles
                                .iter()
                                .map(|(_, raw)| Bundle::decode(raw).unwrap().header.pre.sender)
                                .collect();
                            let first_sender = ed25519_dalek::SigningKey::from_bytes(&[1; 32])
                                .verifying_key()
                                .to_bytes();
                            let current = Bundle::decode(&bundles.last().unwrap().1).unwrap();
                            if current.header.pre.sender == first_sender
                                && held.is_none()
                                && senders.len() < 3
                            {
                                held = Some((id.to_owned(), stream, response));
                                continue;
                            }
                            if senders.len() == 3 {
                                if let Some((_, mut first, reply)) = held.take() {
                                    first.write_all(reply.as_bytes()).unwrap();
                                }
                            }
                        } else if require_overlap {
                            held = Some((id.to_owned(), stream, response));
                            require_overlap = false;
                            continue;
                        }
                        if case == Case::RequireOverlap
                            && held.as_ref().is_some_and(|(first, _, _)| first != id)
                        {
                            let (_, mut first, reply) = held.take().unwrap();
                            first.write_all(reply.as_bytes()).unwrap();
                        }
                    }
                    let _ = stream.write_all(response.as_bytes());
                    if method == "eth_getBalance" {
                        if let Some((mut first, reply)) = held_balance.take() {
                            first.write_all(reply.as_bytes()).unwrap();
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(2));
                }
                Err(e) => panic!("{e}"),
            }
        }
        RunOut {
            deposit_reads,
            funding_bytes,
            receipts,
            raw_txs,
            bundles,
            initial,
            output: child.wait_with_output().unwrap(),
        }
    }
}

#[test]
fn prepaid_waves_need_matched_deposits_unexpired_ids_and_ordered_nonce_receipts() {
    use pq_rpc::{run_custom, Case};
    for case in [
        Case::Normal,
        Case::RevertPayload,
        Case::ExpireNextWave,
        Case::IncompletePage,
    ] {
        let run = run_custom(
            &[
                "--auth",
                "mldsa65",
                "--payload-bytes",
                "1024",
                "--seed",
                "1,3",
                "--funding-seed",
                "2",
                "--bulk-deposits",
                "--fund-ahead",
                "3",
                "--funding-batch-size",
                "16",
                "--ramp",
                "50:100ms",
            ],
            5,
            case,
        );
        let stats: Value = serde_json::from_slice(&run.output.stdout).unwrap();
        assert_eq!(run.output.status.success(), case == Case::Normal, "{stats}");
        if case == Case::IncompletePage {
            assert!(run.raw_txs.is_empty());
            assert!(run.bundles.is_empty());
            assert_eq!(run.deposit_reads, 1);
            continue;
        }
        let step = &stats["ramp_steps"][0];
        assert_eq!(step["funding_groups"], 1);
        assert_eq!(step["funding_submissions"], 1);
        assert_eq!(run.raw_txs.len(), 5);
        // The visibility grace period can expire after four of five
        // lanes answer. Each contacted lane still needs a single page for
        // the whole group, plus one preflight read on the observer.
        let mut lanes = std::collections::BTreeMap::<_, std::collections::BTreeSet<_>>::new();
        let mut nonces = std::collections::BTreeMap::<_, std::collections::BTreeSet<_>>::new();
        for (_, raw) in &run.bundles {
            let b = axion_sedna::Bundle::decode(raw).unwrap();
            assert!(lanes.entry(b.tx_id).or_default().insert(b.lane));
            assert_eq!(b.symbols.len(), 1);
            assert_eq!(b.header.pre.decode_threshold, 4);
            nonces
                .entry(b.header.pre.sender)
                .or_default()
                .insert(b.header.pre.nonce);
        }
        assert_eq!(nonces.len(), 2);
        let sent = if case == Case::Normal { 5 } else { 2 };
        assert_eq!(lanes.len(), sent);
        let visible = lanes.values().next().unwrap();
        assert!((4..=5).contains(&visible.len()));
        assert!(lanes.values().all(|seen| seen == visible));
        assert!((1 + visible.len()..=6).contains(&run.deposit_reads));
        assert_eq!(stats["bundles_skipped"], sent * (5 - visible.len()));
        assert_eq!(stats["bundles_accepted"], sent * visible.len());
        assert_eq!(stats["bundles_failed"], 0);
        if case == Case::Normal {
            assert_eq!(stats["txs_executed"], 5);
            assert_eq!(run.receipts.len(), 10);
            assert!(nonces
                .values()
                .all(|n| n.iter().copied().eq(0..n.len() as u64)));
        } else {
            assert!(nonces.values().all(|n| n.iter().copied().eq([0])));
            assert_eq!(stats["txs_attempted"], 2);
            if case == Case::RevertPayload {
                assert_eq!(stats["txs_reverted"], 2);
            } else {
                assert!(stats["stop_reason"].as_str().unwrap().contains("expired"));
            }
        }
    }
}

#[test]
fn block_receipts_match_plain_hashes_and_stop_fanout_on_a_reverted_deposit() {
    use pq_rpc::{run_custom, Case};
    let args = [
        "--mode",
        "plain",
        "--auth",
        "mldsa65",
        "--seed",
        "1,3",
        "--block-receipts",
        "--ramp",
        "20:100ms",
    ];
    let plain = run_custom(&args, 5, Case::Normal);
    let stats: Value = serde_json::from_slice(&plain.output.stdout).unwrap();
    assert!(plain.output.status.success(), "{stats}");
    assert_eq!(stats["txs_executed"], 2);
    assert_eq!(plain.receipts.len(), 2);

    let run = run_custom(
        &[
            "--auth",
            "mldsa65",
            "--seed",
            "1,3",
            "--funding-seed",
            "2",
            "--bulk-deposits",
            "--funding-batch-size",
            "2",
            "--block-receipts",
            "--ramp",
            "20:100ms",
        ],
        5,
        Case::RevertFollower,
    );
    let stats: Value = serde_json::from_slice(&run.output.stdout).unwrap();
    assert!(!run.output.status.success());
    assert_eq!(run.receipts.len(), 2);
    assert!(run.bundles.is_empty());
    assert!(stats["stop_reason"].as_str().unwrap().contains("reverted"));
}

#[test]
fn pq_funding_batches_require_the_lead_ack_and_all_member_receipts() {
    use pq_rpc::{run_custom, Case};
    // One of four payers is already funded. A two-member batch and one
    // unbatched transfer must pay the remaining three shortfalls.
    let args = [
        "--auth",
        "mldsa65",
        "--payload-bytes",
        "0",
        "--seed",
        "1,3,4,5",
        "--funding-seed",
        "2",
        "--funding-batch-size",
        "2",
        "--ramp",
        "40:100ms",
    ];
    for case in [Case::Normal, Case::RevertFollower, Case::WrongBatchAck] {
        let run = run_custom(&args, 5, case);
        let stats: Value = serde_json::from_slice(&run.output.stdout).unwrap();
        assert_eq!(run.output.status.success(), case == Case::Normal, "{stats}");
        if case == Case::WrongBatchAck {
            assert!(run.receipts.is_empty());
            assert!(run.bundles.is_empty());
            continue;
        }
        assert_eq!(run.raw_txs.len(), 3);
        assert_eq!(stats["funding_txs"], 3);
        assert_eq!(stats["funding_submissions"], 2);
        let expected =
            axion_pq_auth::tx::encode_batch(&run.raw_txs[..2]).len() + run.raw_txs[2].len();
        assert_eq!(run.funding_bytes, expected);
        assert_eq!(stats["funding_wire_bytes"], expected);
        for (i, raw) in run.raw_txs.iter().enumerate() {
            assert!(run.receipts.contains(&keccak256(raw)));
            let decoded = axion_evm_tx::decode(raw).unwrap();
            assert!(decoded.gas_limit() >= 21_000 + decoded.surcharge());
            let expected = if i < 2 {
                axion_pq_auth::PQ_BATCH_TX_TYPE
            } else {
                axion_pq_auth::PQ_AUTH_TX_TYPE
            };
            assert_eq!(decoded.tx_type(), expected);
        }
        if case == Case::RevertFollower {
            assert!(run.bundles.is_empty());
            assert!(stats["stop_reason"].as_str().unwrap().contains("reverted"));
        } else {
            assert!(!run.bundles.is_empty());
            assert_eq!(stats["txs_executed"], 4);
        }
    }
}

#[test]
fn a_slow_first_fanout_does_not_hold_a_completed_senders_slot() {
    let run = pq_rpc::run_custom(
        &[
            "--auth",
            "mldsa65",
            "--payload-bytes",
            "0",
            "--seed",
            "1,3,4",
            "--funding-seed",
            "2",
            "--ramp",
            "30:100ms",
            "--sedna-in-flight",
            "2",
        ],
        5,
        pq_rpc::Case::RequireRefill,
    );
    let stats: Value = serde_json::from_slice(&run.output.stdout).unwrap();
    assert!(run.output.status.success(), "{stats}");
    assert_eq!(stats["txs_executed"], 3);
    assert_eq!(stats["bundles_accepted"], 12);
    assert_eq!(stats["bundles_failed"], 0);
}

#[test]
fn pq_sedna_and_plain_ramp_end_to_end() {
    use pq_rpc::{run_custom, Case, RunOut};
    use std::collections::BTreeMap;
    let overlapped = run_custom(
        &[
            "--auth",
            "mldsa65",
            "--payload-bytes",
            "0",
            "--seed",
            "1,3,4",
            "--funding-seed",
            "2",
            "--ramp",
            "30:100ms",
            "--sedna-in-flight",
            "2",
            "--max-misses",
            "1",
        ],
        5,
        Case::RequireOverlap,
    );
    let output = overlapped.output;
    assert!(output.status.success(), "{output:?}");
    let stats: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(stats["txs_executed"], 3);
    assert_eq!(stats["txs_submitted"], 3);
    assert_eq!(stats["bundles_accepted"], 12);
    assert_eq!(stats["excluded_lanes"], 0);
    assert_eq!(stats["funding_txs"], 2);
    let step = &stats["ramp_steps"][0];
    assert_eq!(step["funding_txs"], 2);
    for name in [
        "preparation_ms",
        "funding_ms",
        "submission_ms",
        "receipt_drain_ms",
    ] {
        assert!(step[name].as_u64().unwrap() <= step["elapsed_ms"].as_u64().unwrap());
    }
    assert_eq!(overlapped.raw_txs.len(), 2);
    assert_eq!(overlapped.bundles.len(), 12);
    let mut due = BTreeMap::new();
    for (_, raw) in overlapped.bundles {
        let bundle = Bundle::decode(&raw).unwrap();
        bundle.verify_crypto().unwrap();
        assert_eq!(bundle.symbols.len(), 1);
        assert_eq!(bundle.header.pre.decode_threshold, 3);
        let payer = Address::from(fee_address(CHAIN, &bundle.tx_id));
        due.entry(bundle.header.pre.sender)
            .or_insert((payer, 0u128))
            .1 += bundle.fee(QUOTE).unwrap();
    }
    // Sponsor nonces follow sender order even if balance replies and
    // signatures complete out of order. Already funded IDs consume no nonce.
    let mut transfers = overlapped.raw_txs.iter();
    for seed in [1, 3, 4] {
        let sender = ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
            .verifying_key()
            .to_bytes();
        let (payer, amount) = due[&sender];
        let balance = overlapped.initial[&payer];
        if amount > balance {
            let axion_pq_auth::tx::Tx::Auth(pq) =
                axion_pq_auth::tx::Tx::decode(transfers.next().unwrap()).unwrap()
            else {
                panic!("expected PQ sponsor")
            };
            assert_eq!(pq.to.to(), Some(&payer));
            assert_eq!(pq.value.to::<u128>(), amount - balance);
        }
    }
    assert!(transfers.next().is_none());

    for (auth, expected_alg) in [
        ("mldsa65", axion_pq_auth::ML_DSA_65),
        ("mldsa44", axion_pq_auth::ML_DSA_44),
    ] {
        // 1. Sedna + PQ: reconstructed payload decodes as SIP-5 0x70 tx with the chosen alg.
        let RunOut {
            bundles, output, ..
        } = run_custom(
            &[
                "--mode",
                "sedna",
                "--auth",
                auth,
                "--seed",
                "1",
                "--count",
                "1",
                "--payload-bytes",
                "64",
            ],
            4,
            Case::Normal,
        );
        assert!(output.status.success(), "{output:?}");
        let summary: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(summary["auth"], auth);
        assert_eq!(summary["txs_executed"], 1);
        let refs: Vec<_> = bundles
            .iter()
            .map(|(lane, bytes)| (*lane, bytes.as_slice()))
            .collect();
        let road = Accumulator::new(MIN_FEE_PER_BYTE)
            .ingest_paid_road(17, &refs, u64::MAX, |bundle| {
                Ok(Some(FeeQuote {
                    payer: fee_address(CHAIN, &bundle.tx_id),
                    amount: bundle.fee(QUOTE).unwrap(),
                    balance: u128::MAX,
                }))
            })
            .unwrap();
        assert_eq!(road.decoded.len(), 1);
        let decoded = axion_evm_tx::decode(&road.decoded[0].payload).unwrap();
        assert_eq!(decoded.tx_type(), axion_pq_auth::PQ_AUTH_TX_TYPE);
        let axion_pq_auth::tx::Tx::Auth(pq) =
            axion_pq_auth::tx::Tx::decode(&road.decoded[0].payload).unwrap()
        else {
            panic!("expected PqAuthTx");
        };
        assert_eq!(pq.alg_id, expected_alg);

        // 2. Plain + PQ + --ramp: two steps, all 6 txs decode as 0x70 with the chosen alg.
        let RunOut {
            raw_txs: raws,
            output,
            ..
        } = run_custom(
            &[
                "--mode",
                "plain",
                "--auth",
                auth,
                "--seed",
                "1,3",
                "--payload-bytes",
                "32",
                "--ramp",
                "20:100ms,40:100ms",
            ],
            1,
            Case::Normal,
        );
        assert!(output.status.success(), "{output:?}");
        let summary: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(summary["auth"], auth);
        assert_eq!(summary["txs_requested"], 6);
        assert_eq!(summary["txs_submitted"], 6);
        assert_eq!(summary["txs_executed"], 6);
        assert_eq!(summary["ramp_steps"].as_array().unwrap().len(), 2);
        assert_eq!(raws.len(), 6);
        for raw in &raws {
            let decoded = axion_evm_tx::decode(raw).unwrap();
            assert_eq!(decoded.tx_type(), axion_pq_auth::PQ_AUTH_TX_TYPE);
            let axion_pq_auth::tx::Tx::Auth(pq) = axion_pq_auth::tx::Tx::decode(raw).unwrap()
            else {
                panic!("expected PqAuthTx");
            };
            assert_eq!(pq.alg_id, expected_alg);
        }
    }
}
