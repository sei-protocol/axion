//! CLI load generator for Sedna vs plain Giga A/B benchmarks.

mod rpc;

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use alloy_consensus::{SignableTransaction, TxEip1559};
use alloy_eips::eip2718::Encodable2718;
use alloy_primitives::{keccak256, Address, Bytes, Signature, TxKind, U256};
use axion_sedna::{LaneKey, Variant, MAX_EXPIRY_WINDOW};
use axion_sednaload::client::{
    build_rpc_client, derive_sigma, gas_price_rpc, LaneEndpoint, PreparedRound, SednaClient,
    SednaPlanConfig,
};
use clap::{Parser, ValueEnum};
use ed25519_dalek::SigningKey as EdSigningKey;
use jsonrpsee::http_client::HttpClient;
use k256::ecdsa::SigningKey as SecpSigningKey;
use serde::Serialize;

#[derive(Debug, Clone, Copy, ValueEnum)]
enum Mode {
    Sedna,
    Plain,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CodecChoice {
    Rateless,
    Mds,
}

#[derive(Debug, Parser)]
#[command(
    name = "axion-sednaload",
    about = "Sedna vs plain Giga A/B load generator"
)]
struct Args {
    /// Dissemination mode: `sedna` (coded fanout via sedna_sendBundle) or `plain` (eth_sendRawTransaction).
    #[arg(long, value_enum, default_value_t = Mode::Sedna)]
    mode: Mode,

    /// Codec variant used in Sedna mode.
    #[arg(long, value_enum, default_value_t = CodecChoice::Rateless)]
    variant: CodecChoice,

    /// Validator lane endpoints as `<64-hex-lane-key>=<http-rpc-url>` (repeatable).
    #[arg(long = "lane")]
    lanes: Vec<String>,

    /// Optional JSON file containing `[{"lane":[u8;32],"rpc_url":"http://..."}]`.
    #[arg(long)]
    lanes_file: Option<PathBuf>,

    /// Number of transactions to submit.
    #[arg(long, default_value_t = 100)]
    count: usize,

    /// Extra calldata bytes per EIP-1559 transaction (controls payload size for A/B sweeps).
    #[arg(long, default_value_t = 1024)]
    payload_bytes: usize,

    /// Assumed Byzantine lane count `f` for the Sedna planner (defaults to `(n - 1) / 3`).
    #[arg(long)]
    byzantine: Option<usize>,

    /// Target first-round failure probability epsilon for the planner.
    #[arg(long, default_value_t = 1e-4)]
    epsilon: f64,

    /// Chain ID for signed EIP-1559 transactions.
    #[arg(long, default_value_t = 1328)]
    chain_id: u64,

    /// Require this starting nonce. Defaults to the pending nonce on the first endpoint.
    #[arg(long)]
    start_nonce: Option<u64>,

    /// Pay Sedna deposit shortfalls from a separate devnet key. Surplus is unrecoverable.
    #[arg(long)]
    funding_seed: Option<u8>,

    /// Fixed Sedna bid (wei per wire byte). Zero quotes from eth_gasPrice.
    #[arg(long, default_value_t = 0)]
    fee_per_byte: u64,

    /// Maximum wait for each batch of funding or payload receipts.
    #[arg(long, default_value_t = 10_000, value_parser = clap::value_parser!(u64).range(1..))]
    receipt_timeout_ms: u64,

    /// Gas limit per EVM transaction (and Sedna reservation).
    #[arg(long, default_value_t = 100_000)]
    gas_limit: u64,

    /// PIVOT-K bounty attached to each Sedna preheader.
    #[arg(long, default_value_t = 0)]
    bounty: u64,

    /// Expiry window in roads ahead of the observed head block.
    #[arg(long, default_value_t = 32)]
    expiry_window: u64,

    /// Optionally exclude lanes after this many consecutive RPC failures.
    #[arg(long)]
    max_misses: Option<u32>,

    /// Devnet sender seed bytes. Use distinct funded senders for parallel payloads.
    #[arg(long = "seed", default_value = "1", value_delimiter = ',')]
    seeds: Vec<u8>,

    /// Emit JSON summary instead of human-readable text.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Default, Serialize)]
struct Summary {
    mode: &'static str,
    txs_requested: usize,
    txs_attempted: usize,
    txs_submitted: usize,
    txs_executed: usize,
    txs_reverted: usize,
    txs_timed_out: usize,
    receipt_errors: usize,
    funding_txs: usize,
    funding_wei: u128,
    funding_wire_bytes: usize,
    bundles_sent: usize,
    bundles_accepted: usize,
    bundles_failed: usize,
    bundles_skipped: usize,
    total_wire_bytes: usize,
    excluded_lanes: usize,
    elapsed_ms: u128,
    submission_ms: u128,
    submission_tps: f64,
    execution_tps: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    stop_reason: Option<String>,
}

fn load_endpoints(args: &Args) -> Result<Vec<LaneEndpoint>, String> {
    let mut out = Vec::new();
    if let Some(path) = &args.lanes_file {
        let data = std::fs::read_to_string(path).map_err(|e| format!("read lanes file: {e}"))?;
        let parsed: Vec<LaneEndpoint> =
            serde_json::from_str(&data).map_err(|e| format!("parse lanes file: {e}"))?;
        out.extend(parsed);
    }
    for spec in &args.lanes {
        let (key_hex, url) = spec
            .split_once('=')
            .ok_or_else(|| format!("expected <64-hex-key>=<url>, got {spec}"))?;
        let key_hex = key_hex.strip_prefix("0x").unwrap_or(key_hex);
        let bytes = hex::decode(key_hex).map_err(|e| format!("invalid lane key hex: {e}"))?;
        let lane: LaneKey = bytes
            .try_into()
            .map_err(|_| "lane key must be exactly 32 bytes (64 hex chars)".to_string())?;
        out.push(LaneEndpoint {
            lane,
            rpc_url: url.to_string(),
        });
    }
    Ok(out)
}

struct Account {
    chain_id: u64,
    key: SecpSigningKey,
    address: Address,
}

impl Account {
    fn new(seed: u8, chain_id: u64) -> Result<Self, String> {
        let key = SecpSigningKey::from_slice(&[seed.max(1); 32]).map_err(|e| e.to_string())?;
        Ok(Self {
            chain_id,
            address: Address::from_private_key(&key),
            key,
        })
    }

    fn sign(
        &self,
        nonce: u64,
        price: u128,
        gas_limit: u64,
        to: Address,
        value: u128,
        input: Bytes,
    ) -> Vec<u8> {
        let tx = TxEip1559 {
            chain_id: self.chain_id,
            nonce,
            gas_limit,
            max_fee_per_gas: price,
            max_priority_fee_per_gas: 1_000_000_000.min(price),
            to: TxKind::Call(to),
            value: U256::from(value),
            input,
            ..Default::default()
        };
        let hash = keccak256(tx.encoded_for_signing());
        let (sig, rec) = self.key.sign_prehash_recoverable(hash.as_slice()).unwrap();
        tx.into_signed(Signature::from_signature_and_parity(sig, rec.is_y_odd()))
            .encoded_2718()
    }
}

struct Payload {
    raw: Vec<u8>,
    round: Option<PreparedRound>,
    visible: BTreeSet<LaneKey>,
    failed_reads: BTreeSet<LaneKey>,
}

struct Benchmark<'a> {
    args: &'a Args,
    lanes: BTreeMap<LaneKey, HttpClient>,
    observer: HttpClient,
    sponsor: Option<Account>,
    receipt_timeout: Duration,
    submission_time: Duration,
    summary: Summary,
}

impl Benchmark<'_> {
    async fn fund(
        &mut self,
        batch: &mut [Payload],
        expiry: u64,
        price: u128,
    ) -> Result<(), String> {
        // A retry may have the same signed ID. Never top it up against a
        // stale balance while the previous transfer is still in the pool.
        let funding = if let Some(sponsor) = &self.sponsor {
            let start = rpc::nonce(&self.observer, sponsor.address, "latest").await?;
            if rpc::nonce(&self.observer, sponsor.address, "pending").await? != start {
                return Err("funding account has pending transfers".into());
            }
            Some((sponsor, start))
        } else {
            None
        };
        let mut transfers = Vec::new();
        let mut total = U256::ZERO;
        for round in batch.iter().filter_map(|tx| tx.round.as_ref()) {
            let (payer, amount) = round.deposit(self.args.chain_id);
            let payer = Address::from(payer);
            let balance = rpc::balance(&self.observer, payer)
                .await?
                .saturating_to::<u128>();
            if balance < amount {
                let shortfall = amount - balance;
                if self.args.expiry_window < 2 {
                    return Err("funding and inclusion need at least two roads".into());
                }
                if self.sponsor.is_none() {
                    return Err(format!("Sedna deposit {payer:#x} needs {shortfall} more wei. Supply --funding-seed for a separate funded devnet account"));
                }
                transfers.push((payer, shortfall));
                total += U256::from(shortfall) + U256::from(price) * U256::from(21_000);
            }
        }
        if let Some((sponsor, start)) = funding.filter(|_| !transfers.is_empty()) {
            if rpc::balance(&self.observer, sponsor.address).await? < total {
                return Err(format!(
                    "funding account {:#x} needs {total} wei for this batch",
                    sponsor.address
                ));
            }
            let mut hashes = Vec::new();
            for (i, (payer, amount)) in transfers.into_iter().enumerate() {
                let nonce = start
                    .checked_add(i as u64)
                    .ok_or("funding nonce overflow")?;
                let raw = sponsor.sign(nonce, price, 21_000, payer, amount, Bytes::new());
                // Funding must apply at least one road before inclusion.
                let head = rpc::number(&self.observer, "eth_blockNumber").await?;
                if expiry.saturating_sub(head) < 2 {
                    return Err("not enough roads left to fund and include the bundle".into());
                }
                hashes.push(
                    rpc::send(&self.observer, &raw)
                        .await
                        .map_err(|e| format!("deposit rejected ({e})"))?,
                );
                self.summary.funding_txs += 1;
                self.summary.funding_wei += amount;
                self.summary.funding_wire_bytes += raw.len();
            }
            if let Some(err) = rpc::receipts(&self.observer, hashes, self.receipt_timeout)
                .await
                .failure
            {
                return Err(format!("deposit failed ({err})"));
            }
        }

        self.wait_for_deposits(batch).await?;
        if rpc::number(&self.observer, "eth_blockNumber").await? >= expiry {
            return Err(
                "bundle expired during funding. Increase --expiry-window or use fewer senders"
                    .into(),
            );
        }
        Ok(())
    }

    // Check visibility concurrently. Once every payload has enough rows,
    // allow one more poll for stragglers without losing the entire window.
    async fn wait_for_deposits(&self, batch: &mut [Payload]) -> Result<(), String> {
        use tokio::time::{timeout_at, Instant};

        let mut tasks = tokio::task::JoinSet::new();
        let mut remaining = batch.len();
        let mut deadline = Instant::now() + self.receipt_timeout;
        for (i, tx) in batch.iter().enumerate() {
            let round = tx.round.as_ref().expect("Sedna batch");
            let (payer, amount) = round.deposit(self.args.chain_id);
            for lane in round.lanes() {
                let client = self.lanes[&lane].clone();
                tasks.spawn(async move {
                    loop {
                        match rpc::balance(&client, Address::from(payer)).await {
                            Ok(balance) if balance >= U256::from(amount) => return (i, lane, true),
                            Ok(_) => tokio::time::sleep(rpc::POLL).await,
                            Err(_) => return (i, lane, false),
                        }
                    }
                });
            }
        }
        while let Ok(Some(result)) = timeout_at(deadline, tasks.join_next()).await {
            let (i, lane, visible) = result.map_err(|e| e.to_string())?;
            let tx = &mut batch[i];
            if !visible {
                tx.failed_reads.insert(lane);
                continue;
            }
            tx.visible.insert(lane);
            if tx.visible.len() == tx.round.as_ref().unwrap().required_lanes() {
                remaining -= 1;
                if remaining == 0 {
                    deadline = deadline.min(Instant::now() + rpc::POLL);
                }
            }
        }
        Ok(())
    }

    async fn run(&mut self, mut endpoints: Vec<LaneEndpoint>) -> Result<(), String> {
        let args = self.args;
        if matches!(args.mode, Mode::Plain) && self.sponsor.is_some() {
            return Err("--funding-seed only applies to Sedna".into());
        }
        if args.count == 0 || args.payload_bytes > axion_sedna::MAX_PAYLOAD_LEN as usize {
            return Err("invalid transaction count or payload size".into());
        }
        let floor = 21_000 + 40 * args.payload_bytes as u64;
        if args.gas_limit < floor {
            return Err(format!(
                "--gas-limit must be at least {floor} for this nonzero calldata"
            ));
        }
        if matches!(args.mode, Mode::Sedna)
            && !(1..=MAX_EXPIRY_WINDOW).contains(&args.expiry_window)
        {
            return Err(format!(
                "--expiry-window must be in 1..={MAX_EXPIRY_WINDOW}"
            ));
        }
        let byz = args.byzantine.unwrap_or((endpoints.len() - 1) / 3);
        for ep in &endpoints {
            match rpc::number(&self.lanes[&ep.lane], "eth_chainId").await {
                Ok(id) if id != args.chain_id => {
                    return Err("lane chain ID does not match --chain-id".into())
                }
                Ok(_) => {}
                Err(_) => {
                    self.lanes.remove(&ep.lane);
                    self.summary.excluded_lanes += 1;
                }
            }
        }
        endpoints.retain(|ep| self.lanes.contains_key(&ep.lane));
        let first = endpoints.first().ok_or("no reachable RPC endpoints")?;
        self.observer = self.lanes[&first.lane].clone();
        // Independent Sedna IDs can complete out of order. Keep at most one
        // outstanding nonce per sender, including in the plain control.
        let mut senders = Vec::new();
        let mut addresses = BTreeSet::new();
        for &seed in &args.seeds {
            let sender = Account::new(seed, args.chain_id)?;
            if !addresses.insert(sender.address) {
                return Err("duplicate payload sender".into());
            }
            if self
                .sponsor
                .as_ref()
                .is_some_and(|s| s.address == sender.address)
            {
                return Err("use a different --funding-seed from --seed".into());
            }
            let start = rpc::nonce(&self.observer, sender.address, "pending").await?;
            if args.start_nonce.is_some_and(|requested| requested != start) {
                return Err(format!(
                    "expected pending nonce {start} for {:#x}",
                    sender.address
                ));
            }
            let sk = EdSigningKey::from_bytes(&[seed.max(1); 32]);
            senders.push((sender, sk, start));
        }
        let cfg = SednaPlanConfig {
            variant: match args.variant {
                CodecChoice::Rateless => Variant::Rateless,
                CodecChoice::Mds => Variant::Mds,
            },
            epsilon: args.epsilon,
            gas_limit: args.gas_limit,
            bounty: args.bounty,
            fee_per_byte: args.fee_per_byte,
            expiry_window: args.expiry_window,
            max_misses: args.max_misses.unwrap_or(3),
            ..Default::default()
        };
        let mut client = SednaClient::new(endpoints, [args.seeds[0]; 32], cfg)?;
        let calldata = Bytes::from(vec![0x42; args.payload_bytes]);
        let batch_size = senders.len();
        for offset in (0..args.count).step_by(batch_size) {
            let len = (args.count - offset).min(batch_size);
            let quote = gas_price_rpc(&self.observer).await?;
            let price = quote.max(2_000_000_000);
            let cost = U256::from(price) * U256::from(args.gas_limit) + U256::from(1);
            for (sender, _, _) in &senders[..len] {
                if rpc::balance(&self.observer, sender.address).await? < cost {
                    return Err(format!(
                        "sender {:#x} needs {cost} wei for this batch",
                        sender.address
                    ));
                }
            }
            let expiry = rpc::number(&self.observer, "eth_blockNumber")
                .await?
                .saturating_add(args.expiry_window);
            let mut batch = Vec::with_capacity(len);
            for (sender, sk, next) in &mut senders[..len] {
                let nonce = *next;
                *next = nonce.checked_add(1).ok_or("payload nonce overflow")?;
                let raw = sender.sign(
                    nonce,
                    price,
                    args.gas_limit,
                    Address::repeat_byte(0xab),
                    1,
                    calldata.clone(),
                );
                let round = match args.mode {
                    Mode::Plain => None,
                    Mode::Sedna => {
                        let plan = client.plan_for_payload(raw.len(), byz).ok_or_else(|| {
                            format!(
                                "no certified plan for {} eligible lanes (byzantine={byz})",
                                client.eligible_count()
                            )
                        })?;
                        let sigma = derive_sigma(sk, nonce, &raw);
                        Some(
                            client
                                .prepare_round(sk, &raw, nonce, expiry, sigma, &plan, 1, quote)?,
                        )
                    }
                };
                batch.push(Payload {
                    raw,
                    round,
                    visible: BTreeSet::new(),
                    failed_reads: BTreeSet::new(),
                });
            }
            if matches!(args.mode, Mode::Sedna) {
                self.fund(&mut batch, expiry, price).await?;
            }
            self.submit(&mut client, batch).await?;
        }
        Ok(())
    }

    async fn submit(
        &mut self,
        client: &mut SednaClient,
        batch: Vec<Payload>,
    ) -> Result<(), String> {
        let start = Instant::now();
        let mut hashes = Vec::with_capacity(batch.len());
        let mut failure = None;
        let stats = &mut self.summary;
        for Payload {
            raw,
            round,
            visible,
            failed_reads,
        } in batch
        {
            // These independent senders have already paid for the whole batch.
            // Process the remaining payloads before stopping on the first error.
            if let Some(round) = &round {
                if visible.len() < round.required_lanes() {
                    stats.bundles_skipped += round.lanes().count();
                    failure.get_or_insert_with(|| {
                        "too few lanes observed the deposit to reach the decoding threshold".into()
                    });
                    continue;
                }
            }
            stats.txs_attempted += 1;
            // A response can be lost after acceptance. Observe the local hash
            // even when an RPC acknowledgement is missing or malformed.
            hashes.push(keccak256(&raw));
            if let Some(round) = round {
                let needed = round.required_lanes();
                let mut report = match client
                    .submit_where(round, |lane| visible.contains(lane))
                    .await
                {
                    Ok(report) => report,
                    Err(err) => {
                        failure.get_or_insert(err);
                        continue;
                    }
                };
                stats.bundles_skipped += report.issued.len() - report.contacted.len();
                stats.bundles_sent += report.contacted.len();
                stats.bundles_accepted += report.accepted.len();
                stats.bundles_failed += report.contacted.len() - report.accepted.len();
                stats.total_wire_bytes += report.total_wire_bytes;
                if self.args.max_misses.is_some() {
                    // A lagging balance or cancelled poll gives no evidence of an RPC failure.
                    report
                        .issued
                        .retain(|b| visible.contains(&b.lane) || failed_reads.contains(&b.lane));
                    stats.excluded_lanes += client.observe_report(&report).len();
                }
                if report.accepted.len() < needed {
                    let cause = report
                        .failed
                        .first()
                        .map(|(_, e)| e.as_str())
                        .unwrap_or("too few symbols");
                    failure.get_or_insert_with(|| {
                        format!("below Sedna submission threshold ({cause})")
                    });
                    continue;
                }
            } else {
                // Keep consecutive nonces in a single validator's local mempool.
                stats.total_wire_bytes += raw.len();
                stats.bundles_sent += 1;
                match rpc::send(&self.observer, &raw).await {
                    Ok(_) => stats.bundles_accepted += 1,
                    Err(err) => {
                        stats.bundles_failed += 1;
                        failure.get_or_insert(err);
                        continue;
                    }
                }
            }
            stats.txs_submitted += 1;
        }
        self.submission_time += start.elapsed();
        let receipts = rpc::receipts(&self.observer, hashes, self.receipt_timeout).await;
        stats.txs_executed += receipts.succeeded;
        stats.txs_reverted += receipts.reverted;
        stats.txs_timed_out += receipts.timed_out;
        stats.receipt_errors += receipts.errors;
        if let Some(err) = failure.or(receipts.failure) {
            return Err(err);
        }
        Ok(())
    }
}

#[tokio::main]
async fn main() -> Result<ExitCode, Box<dyn std::error::Error>> {
    let args = Args::parse();
    let endpoints = load_endpoints(&args)?;
    let mut lanes = BTreeMap::new();
    for ep in &endpoints {
        let rpc = build_rpc_client(&ep.rpc_url, Duration::from_secs(5))?;
        if lanes.insert(ep.lane, rpc).is_some() {
            return Err("duplicate lane key".into());
        }
    }
    let first = endpoints
        .first()
        .ok_or("at least one --lane or --lanes-file endpoint is required")?;
    let mut benchmark = Benchmark {
        args: &args,
        observer: lanes[&first.lane].clone(),
        lanes,
        sponsor: args
            .funding_seed
            .map(|seed| Account::new(seed, args.chain_id))
            .transpose()?,
        receipt_timeout: Duration::from_millis(args.receipt_timeout_ms),
        submission_time: Duration::ZERO,
        summary: Summary {
            mode: match args.mode {
                Mode::Sedna => "sedna",
                Mode::Plain => "plain",
            },
            txs_requested: args.count,
            ..Default::default()
        },
    };
    let start = Instant::now();
    let result = benchmark.run(endpoints).await;
    let elapsed = start.elapsed();
    let mut summary = benchmark.summary;
    summary.stop_reason = result.err();
    summary.elapsed_ms = elapsed.as_millis();
    summary.submission_ms = benchmark.submission_time.as_millis();
    summary.submission_tps =
        summary.txs_submitted as f64 / benchmark.submission_time.as_secs_f64().max(1e-9);
    summary.execution_tps = summary.txs_executed as f64 / elapsed.as_secs_f64().max(1e-9);

    if args.json {
        println!("{}", serde_json::to_string_pretty(&summary)?);
    } else {
        println!("mode={} executed={}/{} submitted={} attempted={} reverted={} timed_out={} receipt_errors={} bundles={}/{} wire={}B funding_txs={} funding_wei={} elapsed={}ms submission_tps={:.1} execution_tps={:.1}",
            summary.mode, summary.txs_executed, summary.txs_requested, summary.txs_submitted, summary.txs_attempted,
            summary.txs_reverted, summary.txs_timed_out, summary.receipt_errors, summary.bundles_accepted, summary.bundles_sent,
            summary.total_wire_bytes, summary.funding_txs, summary.funding_wei, summary.elapsed_ms,
            summary.submission_tps, summary.execution_tps);
        if let Some(reason) = &summary.stop_reason {
            eprintln!("stopped: {reason}");
        }
    }
    Ok(
        if summary.stop_reason.is_none() && summary.txs_executed == summary.txs_requested {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        },
    )
}
