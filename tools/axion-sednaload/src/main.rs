//! CLI load generator for Sedna vs plain Giga A/B benchmarks.

#[cfg(test)]
mod costs;
mod funding;
mod rpc;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

use alloy_consensus::{SignableTransaction, TxEip1559};
use alloy_eips::eip2718::Encodable2718;
use alloy_primitives::{keccak256, Address, Bytes, Signature, TxKind, B256, U256};
use axion_pq::account::Key as PqKey;
use axion_pq_auth::tx::{Fees as PqFees, PqAuthTx, KECCAK_256};
use axion_pq_auth::{pq_address, ML_DSA_44, ML_DSA_65};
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
use tokio::task::JoinSet;

/// SIP-5 gas surcharge for an unbatched ML-DSA-44 (`0x70`) transaction.
const ML_DSA_44_SURCHARGE: u64 = 91_236;
/// SIP-5 gas surcharge for an unbatched ML-DSA-65 (`0x70`) transaction.
const ML_DSA_65_SURCHARGE: u64 = 135_460;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Mode {
    Sedna,
    Plain,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum AuthChoice {
    Classical,
    Mldsa44,
    Mldsa65,
}

impl AuthChoice {
    fn as_str(self) -> &'static str {
        match self {
            Self::Classical => "classical",
            Self::Mldsa44 => "mldsa44",
            Self::Mldsa65 => "mldsa65",
        }
    }

    fn base_gas(self) -> u64 {
        match self {
            Self::Classical => 21_000,
            Self::Mldsa44 => 21_000 + ML_DSA_44_SURCHARGE,
            Self::Mldsa65 => 21_000 + ML_DSA_65_SURCHARGE,
        }
    }

    fn default_gas_limit(self) -> u64 {
        match self {
            Self::Classical => 100_000,
            Self::Mldsa44 => 200_000,
            Self::Mldsa65 => 250_000,
        }
    }
}

/// One target-rate step in `--ramp` mode (`<tx_per_sec>:<hold_duration>`).
#[derive(Debug, Clone, Copy, PartialEq)]
struct RampStep {
    target_tps: f64,
    hold: Duration,
}

impl RampStep {
    fn parse(spec: &str) -> Result<Self, String> {
        let (rate_str, hold_str) = spec
            .split_once(':')
            .ok_or_else(|| format!("expected <tx/s>:<hold>, got {spec}"))?;
        let target_tps: f64 = rate_str
            .parse()
            .map_err(|_| format!("invalid ramp rate {rate_str:?} in {spec}"))?;
        if !target_tps.is_finite() || target_tps <= 0.0 {
            return Err(format!("ramp rate must be positive in {spec}"));
        }
        let hold = parse_duration(hold_str)?;
        if hold.is_zero() {
            return Err(format!("ramp hold duration must be positive in {spec}"));
        }
        Ok(Self { target_tps, hold })
    }

    fn target_txs(self) -> usize {
        (self.target_tps * self.hold.as_secs_f64()).round().max(1.0) as usize
    }
}

fn parse_duration(s: &str) -> Result<Duration, String> {
    if let Some(ms) = s.strip_suffix("ms") {
        let n: u64 = ms.parse().map_err(|_| format!("invalid duration {s:?}"))?;
        return Ok(Duration::from_millis(n));
    }
    if let Some(mins) = s.strip_suffix('m') {
        let n: f64 = mins
            .parse()
            .map_err(|_| format!("invalid duration {s:?}"))?;
        return Duration::try_from_secs_f64(n * 60.0)
            .map_err(|_| format!("invalid duration {s:?}"));
    }
    let secs_str = s.strip_suffix('s').unwrap_or(s);
    let secs: f64 = secs_str
        .parse()
        .map_err(|_| format!("invalid duration {s:?}"))?;
    Duration::try_from_secs_f64(secs).map_err(|_| format!("invalid duration {s:?}"))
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

    /// Compare against the original rateless planner with fixed symbol widths.
    #[arg(long)]
    fixed_symbol_grid: bool,

    /// Maximum concurrent payload fan-outs within a funded Sedna ramp wave.
    #[arg(long, default_value = "4")]
    sedna_in_flight: std::num::NonZeroUsize,

    /// Validator lane endpoints as `<64-hex-lane-key>=<http-rpc-url>` (repeatable).
    #[arg(long = "lane")]
    lanes: Vec<String>,

    /// Optional JSON file containing `[{"lane":[u8;32],"rpc_url":"http://..."}]`.
    #[arg(long)]
    lanes_file: Option<PathBuf>,

    /// Inner transaction signature scheme (`classical` EIP-1559 or unbatched `mldsa65`/`mldsa44` SIP-5 `0x70`).
    #[arg(long, value_enum, default_value_t = AuthChoice::Classical)]
    auth: AuthChoice,

    /// Target-rate ramp steps as `<tx/s>:<hold>` (repeatable or comma-separated, e.g. `10:30,50:30,100:30`).
    /// Hold accepts bare seconds or `ms`/`s`/`m` suffixes. Overrides `--count` when set.
    #[arg(long = "ramp", value_delimiter = ',')]
    ramp: Vec<String>,

    /// Number of transactions to submit (ignored when `--ramp` is set).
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

    /// Group up to this many consecutive ML-DSA deposits per SIP-8 signature (1 disables batching).
    #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u16).range(1..=axion_pq_auth::MAX_BATCH as i64))]
    funding_batch_size: u16,

    /// Read up to 64 actual deposits per request. Requires sedna_getDeposits on every lane.
    #[arg(long)]
    bulk_deposits: bool,

    /// Fetch each block's receipts for a batch instead of polling each hash (isolated devnets).
    #[arg(long)]
    block_receipts: bool,

    /// Prepay this many waves together in Sedna ramp mode, up to 256 payloads per group.
    #[arg(long, default_value_t=1, value_parser=clap::value_parser!(u16).range(1..=16))]
    fund_ahead: u16,

    /// Fixed Sedna bid (wei per wire byte). Zero quotes from eth_gasPrice.
    #[arg(long, default_value_t = 0)]
    fee_per_byte: u64,

    /// Maximum wait for each batch of funding or payload receipts.
    #[arg(long, default_value_t = 10_000, value_parser = clap::value_parser!(u64).range(1..))]
    receipt_timeout_ms: u64,

    /// Gas limit per EVM transaction (and Sedna reservation). Defaults to 100000 (classical), 200000 (mldsa44), or 250000 (mldsa65).
    #[arg(long)]
    gas_limit: Option<u64>,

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
struct StepSummary {
    target_tps: f64,
    hold_ms: u128,
    txs_attempted: usize,
    txs_submitted: usize,
    txs_executed: usize,
    txs_reverted: usize,
    txs_timed_out: usize,
    elapsed_ms: u128,
    preparation_ms: u128,
    funding_ms: u128,
    funding_groups: usize,
    nonce_wait_ms: u128,
    funding_txs: usize,
    funding_submissions: usize,
    submission_ms: u128,
    receipt_drain_ms: u128,
    achieved_submission_tps: f64,
    achieved_execution_tps: f64,
}

#[derive(Debug, Default, Serialize)]
struct Summary {
    mode: &'static str,
    auth: &'static str,
    txs_requested: usize,
    txs_attempted: usize,
    txs_submitted: usize,
    txs_executed: usize,
    txs_reverted: usize,
    txs_timed_out: usize,
    receipt_errors: usize,
    funding_txs: usize,
    funding_submissions: usize,
    funding_wei: u128,
    funding_wire_bytes: usize,
    bundles_sent: usize,
    bundles_accepted: usize,
    bundles_failed: usize,
    verification_busy: usize,
    mempool_full: usize,
    bundles_skipped: usize,
    total_wire_bytes: usize,
    excluded_lanes: usize,
    elapsed_ms: u128,
    submission_ms: u128,
    submission_tps: f64,
    execution_tps: f64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    ramp_steps: Vec<StepSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stop_reason: Option<String>,
}

impl Summary {
    fn record_bundles(&mut self, report: &axion_sednaload::client::RoundReport) {
        self.bundles_skipped += report.issued.len() - report.contacted.len();
        self.bundles_sent += report.contacted.len();
        self.bundles_accepted += report.accepted.len();
        self.bundles_failed += report.contacted.len() - report.accepted.len();
        self.total_wire_bytes += report.total_wire_bytes;
        // Best-effort diagnostics only. A transport error remains a failure.
        for (_, reason) in &report.failed {
            if reason.contains("Sedna verification busy") {
                self.verification_busy += 1;
            } else if reason.contains("mempool refused bundle: Full") {
                self.mempool_full += 1;
            }
        }
    }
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

enum Signer {
    Classical(SecpSigningKey),
    Pq(AuthChoice, PqKey),
}

struct Account {
    chain_id: u64,
    signer: Signer,
    address: Address,
}

impl Account {
    fn new(seed: u8, chain_id: u64, auth: AuthChoice) -> Result<Self, String> {
        let bytes = [seed.max(1); 32];
        match auth {
            AuthChoice::Classical => {
                let key = SecpSigningKey::from_slice(&bytes).map_err(|e| e.to_string())?;
                Ok(Self {
                    chain_id,
                    address: Address::from_private_key(&key),
                    signer: Signer::Classical(key),
                })
            }
            AuthChoice::Mldsa44 | AuthChoice::Mldsa65 => {
                let alg = match auth {
                    AuthChoice::Mldsa44 => ML_DSA_44,
                    AuthChoice::Mldsa65 => ML_DSA_65,
                    AuthChoice::Classical => unreachable!(),
                };
                let key = PqKey::from_seed(alg, &bytes)
                    .ok_or_else(|| format!("failed to derive {} key", auth.as_str()))?;
                let address = pq_address(alg, &key.public());
                Ok(Self {
                    chain_id,
                    address,
                    signer: Signer::Pq(auth, key),
                })
            }
        }
    }

    fn transfer_gas(&self) -> u64 {
        match &self.signer {
            Signer::Classical(_) => AuthChoice::Classical.base_gas(),
            Signer::Pq(auth, _) => auth.base_gas(),
        }
    }

    fn pq_tx(&self, key: &PqKey, fees: PqFees, to: Address, value: u128, data: Bytes) -> PqAuthTx {
        PqAuthTx {
            fees,
            to: TxKind::Call(to),
            value: U256::from(value),
            data,
            access_list: Default::default(),
            authorization_list: Vec::new(),
            sender: self.address,
            alg_id: key.alg(),
            classical_signature: Bytes::new(),
            pq_signature: Bytes::new(),
            batch: None,
            hash_id: KECCAK_256,
            leaves: Bytes::new(),
            relay: None,
        }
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
        let priority = 1_000_000_000.min(price);
        match &self.signer {
            Signer::Classical(key) => {
                let tx = TxEip1559 {
                    chain_id: self.chain_id,
                    nonce,
                    gas_limit,
                    max_fee_per_gas: price,
                    max_priority_fee_per_gas: priority,
                    to: TxKind::Call(to),
                    value: U256::from(value),
                    input,
                    ..Default::default()
                };
                let hash = keccak256(tx.encoded_for_signing());
                let (sig, rec) = key.sign_prehash_recoverable(hash.as_slice()).unwrap();
                tx.into_signed(Signature::from_signature_and_parity(sig, rec.is_y_odd()))
                    .encoded_2718()
            }
            Signer::Pq(_, key) => {
                let mut tx = self.pq_tx(
                    key,
                    PqFees {
                        chain_id: self.chain_id,
                        nonce,
                        max_priority_fee_per_gas: priority,
                        max_fee_per_gas: price,
                        gas_limit,
                    },
                    to,
                    value,
                    input,
                );
                tx.pq_signature = key.sign(tx.message().as_slice()).into();
                tx.encode()
            }
        }
    }
}

struct Payload {
    sender_idx: usize,
    raw: Vec<u8>,
    round: Option<PreparedRound>,
    visible: BTreeSet<LaneKey>,
    failed_reads: BTreeSet<LaneKey>,
}

type Sender = (Arc<Account>, EdSigningKey, u64);
const SIGN_WINDOW: usize = 4;

/// Each wave has at most one transaction per sender. Sign independent
/// payloads ahead of time, but sample lanes and advance nonces in seed order.
struct Wave<'a> {
    mode: Mode,
    calldata: &'a Bytes,
    gas_limit: u64,
    byz: usize,
    expiry: u64,
    quote: u128,
}

impl Wave<'_> {
    async fn prepare(
        &self,
        client: &mut SednaClient,
        senders: &mut [Sender],
    ) -> Result<Vec<Payload>, String> {
        if senders.iter().any(|s| s.2 == u64::MAX) {
            return Err("payload nonce overflow".into());
        }
        let price = self.quote.max(2_000_000_000);
        let gas_limit = self.gas_limit;
        let mut batch = Vec::with_capacity(senders.len());
        let mut pending = VecDeque::new();
        let mut inputs = senders.iter().enumerate();
        loop {
            for (sender_idx, (account, sk, next)) in
                inputs.by_ref().take(SIGN_WINDOW - pending.len())
            {
                let nonce = *next;
                let signer = Arc::clone(account);
                let calldata = self.calldata.clone();
                let job = tokio::task::spawn_blocking(move || {
                    signer.sign(
                        nonce,
                        price,
                        gas_limit,
                        Address::repeat_byte(0xab),
                        1,
                        calldata,
                    )
                });
                pending.push_back((sender_idx, sk, nonce, job));
            }
            let Some((sender_idx, sk, nonce, job)) = pending.pop_front() else {
                break;
            };
            let raw = job
                .await
                .map_err(|e| format!("payload signing failed ({e})"))?;
            let round = match self.mode {
                Mode::Plain => None,
                Mode::Sedna => {
                    let plan = client
                        .plan_for_payload(raw.len(), self.byz)
                        .ok_or_else(|| {
                            format!(
                                "no certified plan for {} eligible lanes (byzantine={})",
                                client.eligible_count(),
                                self.byz
                            )
                        })?;
                    let sigma = derive_sigma(sk, nonce, &raw);
                    Some(client.prepare_round(
                        sk,
                        &raw,
                        nonce,
                        self.expiry,
                        sigma,
                        &plan,
                        1,
                        self.quote,
                    )?)
                }
            };
            batch.push(Payload {
                sender_idx,
                raw,
                round,
                visible: BTreeSet::new(),
                failed_reads: BTreeSet::new(),
            });
        }
        for (_, _, next) in senders {
            *next += 1;
        }
        Ok(batch)
    }
}

struct Benchmark<'a> {
    args: &'a Args,
    lanes: BTreeMap<LaneKey, HttpClient>,
    observer: HttpClient,
    sponsor: Option<Arc<Account>>,
    receipt_timeout: Duration,
    submission_time: Duration,
    summary: Summary,
}

impl Benchmark<'_> {
    /// Return the last observed head before payload submission.
    async fn fund(
        &mut self,
        batch: &mut [Payload],
        expiry: u64,
        price: u128,
    ) -> Result<u64, String> {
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
        let deposits: Vec<_> = batch
            .iter()
            .filter_map(|tx| tx.round.as_ref())
            .map(|round| {
                let (payer, amount) = round.deposit(self.args.chain_id);
                (Address::from(payer), amount)
            })
            .collect();
        let balances = if self.args.bulk_deposits {
            let accounts: Vec<_> = deposits.iter().map(|d| d.0).collect();
            let mut replies = Vec::with_capacity(accounts.len());
            for page in accounts.chunks(rpc::DEPOSIT_PAGE) {
                replies.extend(rpc::deposits(&self.observer, page).await?);
            }
            replies
        } else {
            rpc::balances(&self.observer, deposits.iter().map(|d| d.0)).await?
        };
        let mut transfers = Vec::new();
        for ((payer, amount), balance) in deposits.into_iter().zip(balances) {
            let balance = balance.saturating_to::<u128>();
            if balance < amount {
                let shortfall = amount - balance;
                if self.args.expiry_window < 2 {
                    return Err("funding and inclusion need at least two roads".into());
                }
                let Some((_, start)) = funding else {
                    return Err(format!("Sedna deposit {payer:#x} needs {shortfall} more wei. Supply --funding-seed for a separate funded devnet account"));
                };
                let nonce = start
                    .checked_add(transfers.len() as u64)
                    .ok_or("funding nonce overflow")?;
                transfers.push(funding::Deposit {
                    nonce,
                    payer,
                    amount: shortfall,
                });
            }
        }
        if let Some((sponsor, _)) = funding.filter(|_| !transfers.is_empty()) {
            let signed =
                funding::prepare(sponsor, &transfers, price, self.args.funding_batch_size).await?;
            let total = signed.iter().fold(U256::ZERO, |sum, tx| {
                sum + U256::from(tx.amount) + U256::from(price) * U256::from(tx.gas)
            });
            if rpc::balance(&self.observer, sponsor.address).await? < total {
                return Err(format!(
                    "funding account {:#x} needs {total} wei for this batch",
                    sponsor.address
                ));
            }
            // Only signatures may run ahead. Preserve the sponsor's nonce
            // order and wait for every member's own execution receipt.
            let mut hashes = Vec::with_capacity(transfers.len());
            let mut receipt_head = None;
            for tx in signed {
                // Funding must apply at least one road before inclusion.
                let head = rpc::number(&self.observer, "eth_blockNumber").await?;
                if self.args.block_receipts {
                    receipt_head.get_or_insert(head);
                }
                if expiry.saturating_sub(head) < 2 {
                    return Err("not enough roads left to fund and include the bundle".into());
                }
                rpc::send_checked(&self.observer, &tx.wire, tx.hashes[0])
                    .await
                    .map_err(|e| format!("deposit rejected ({e})"))?;
                self.summary.funding_submissions += 1;
                self.summary.funding_txs += tx.hashes.len();
                self.summary.funding_wei += tx.amount;
                self.summary.funding_wire_bytes += tx.wire.len();
                hashes.extend(tx.hashes);
            }
            if let Some(err) =
                rpc::receipts(&self.observer, hashes, self.receipt_timeout, receipt_head)
                    .await
                    .failure
            {
                return Err(format!("deposit failed ({err})"));
            }
        }

        self.wait_for_deposits(batch).await?;
        let head = rpc::number(&self.observer, "eth_blockNumber").await?;
        if head >= expiry {
            return Err(
                "bundle expired during funding. Increase --expiry-window or use fewer senders"
                    .into(),
            );
        }
        Ok(head)
    }

    // Check visibility concurrently. Once every payload has enough rows,
    // allow one more poll for stragglers without losing the entire window.
    async fn wait_for_deposits(&self, batch: &mut [Payload]) -> Result<(), String> {
        use tokio::time::{timeout_at, Instant};

        let mut lanes = BTreeMap::<_, Vec<_>>::new();
        for (i, tx) in batch.iter().enumerate() {
            let round = tx.round.as_ref().expect("Sedna batch");
            let (payer, amount) = round.deposit(self.args.chain_id);
            for lane in round.lanes() {
                lanes
                    .entry(lane)
                    .or_default()
                    .push((i, Address::from(payer), U256::from(amount)));
            }
        }
        let bulk = self.args.bulk_deposits;
        let width = if bulk { rpc::DEPOSIT_PAGE } else { 1 };
        let mut tasks = JoinSet::new();
        let mut remaining = batch.len();
        let mut deadline = Instant::now() + self.receipt_timeout;
        // Some validators allow only one bulk read. Queue pages within
        // a lane and keep different validators independent.
        let gates: BTreeMap<_, _> = lanes
            .keys()
            .map(|&lane| (lane, Arc::new(tokio::sync::Mutex::new(()))))
            .collect();
        let read = |lane: LaneKey, page: Vec<(usize, Address, U256)>, retry: bool| {
            let client = self.lanes[&lane].clone();
            let gate = gates[&lane].clone();
            async move {
                if retry {
                    tokio::time::sleep(rpc::POLL).await;
                }
                let result = if bulk {
                    let keys: Vec<_> = page.iter().map(|row| row.1).collect();
                    let _permit = gate.lock().await;
                    rpc::deposits(&client, &keys).await
                } else {
                    rpc::balance(&client, page[0].1).await.map(|b| vec![b])
                };
                (lane, page, result)
            }
        };
        for (lane, entries) in lanes {
            for page in entries.chunks(width) {
                tasks.spawn(read(lane, page.to_vec(), false));
            }
        }
        while let Ok(Some(result)) = timeout_at(deadline, tasks.join_next()).await {
            let (lane, page, balances) = result.map_err(|e| e.to_string())?;
            let Ok(balances) = balances else {
                for (i, _, _) in page {
                    batch[i].failed_reads.insert(lane);
                }
                continue;
            };
            let mut retry = Vec::new();
            for ((i, payer, amount), balance) in page.into_iter().zip(balances) {
                if balance < amount {
                    retry.push((i, payer, amount));
                    continue;
                }
                let tx = &mut batch[i];
                tx.visible.insert(lane);
                if tx.visible.len() == tx.round.as_ref().unwrap().required_lanes() {
                    remaining -= 1;
                    if remaining == 0 {
                        deadline = deadline.min(Instant::now() + rpc::POLL);
                    }
                }
            }
            if !retry.is_empty() {
                tasks.spawn(read(lane, retry, true));
            }
        }
        Ok(())
    }

    async fn run(
        &mut self,
        mut endpoints: Vec<LaneEndpoint>,
        ramp: &[RampStep],
    ) -> Result<(), String> {
        let args = self.args;
        if matches!(args.mode, Mode::Plain) && self.sponsor.is_some() {
            return Err("--funding-seed only applies to Sedna".into());
        }
        if args.bulk_deposits && args.mode != Mode::Sedna {
            return Err("--bulk-deposits only applies to Sedna".into());
        }
        if args.fund_ahead > 1
            && (args.mode != Mode::Sedna || ramp.is_empty() || args.max_misses.is_some())
        {
            return Err(
                "--fund-ahead above one needs a Sedna ramp without adaptive lane exclusion".into(),
            );
        }
        if args.funding_batch_size > 1
            && (self.sponsor.is_none() || args.auth == AuthChoice::Classical)
        {
            return Err(
                "--funding-batch-size above one needs --funding-seed and ML-DSA authentication"
                    .into(),
            );
        }
        if (ramp.is_empty() && args.count == 0)
            || args.payload_bytes > axion_sedna::MAX_PAYLOAD_LEN as usize
        {
            return Err("invalid transaction count or payload size".into());
        }
        let gas_limit = args
            .gas_limit
            .unwrap_or_else(|| args.auth.default_gas_limit());
        let floor = args.auth.base_gas() + 40 * args.payload_bytes as u64;
        if gas_limit < floor {
            return Err(format!(
                "--gas-limit must be at least {floor} for this auth and calldata"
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
            let sender = Account::new(seed, args.chain_id, args.auth)?;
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
            senders.push((Arc::new(sender), sk, start));
        }
        let cfg = SednaPlanConfig {
            variant: match args.variant {
                CodecChoice::Rateless => Variant::Rateless,
                CodecChoice::Mds => Variant::Mds,
            },
            epsilon: args.epsilon,
            gas_limit,
            bounty: args.bounty,
            fee_per_byte: args.fee_per_byte,
            expiry_window: args.expiry_window,
            max_misses: args.max_misses.unwrap_or(3),
            ..Default::default()
        };
        let mut client = SednaClient::new(endpoints, [args.seeds[0]; 32], cfg)?;
        if args.fixed_symbol_grid {
            client = client.with_fixed_symbol_grid();
        }
        let calldata = Bytes::from(vec![0x42; args.payload_bytes]);
        if !ramp.is_empty() {
            return self
                .run_ramp(&mut client, &mut senders, &calldata, gas_limit, byz, ramp)
                .await;
        }
        let batch_size = senders.len();
        for offset in (0..args.count).step_by(batch_size) {
            let len = (args.count - offset).min(batch_size);
            let quote = gas_price_rpc(&self.observer).await?;
            let price = quote.max(2_000_000_000);
            let cost = U256::from(price) * U256::from(gas_limit) + U256::from(1);
            for (sender, _, _) in &senders[..len] {
                if rpc::balance(&self.observer, sender.address).await? < cost {
                    return Err(format!(
                        "sender {:#x} needs {cost} wei for this batch",
                        sender.address
                    ));
                }
            }
            let mut head = rpc::number(&self.observer, "eth_blockNumber").await?;
            let expiry = head.saturating_add(args.expiry_window);
            let mut batch = Wave {
                mode: args.mode,
                calldata: &calldata,
                gas_limit,
                byz,
                expiry,
                quote,
            }
            .prepare(&mut client, &mut senders[..len])
            .await?;
            if matches!(args.mode, Mode::Sedna) {
                head = self.fund(&mut batch, expiry, price).await?;
            }
            self.submit(&mut client, batch, args.block_receipts.then_some(head))
                .await?;
        }
        Ok(())
    }

    async fn run_ramp(
        &mut self,
        client: &mut SednaClient,
        senders: &mut [Sender],
        calldata: &Bytes,
        gas_limit: u64,
        byz: usize,
        ramp: &[RampStep],
    ) -> Result<(), String> {
        let args = self.args;
        let batch_size = senders.len();
        let mut first_error: Option<String> = None;

        let ahead = usize::from(args.fund_ahead);
        for &step in ramp {
            let step_txs = step.target_txs();
            let step_start = Instant::now();
            let step_end = step_start + step.hold;
            let mut preparation = Duration::ZERO;
            let mut funding = Duration::ZERO;
            let deposits_before = self.summary.funding_txs;
            let submissions_before = self.summary.funding_submissions;
            let submission_before = self.submission_time;
            // Bound both the pacing span and the memory held in prepaid
            // bundles. Only group whole waves until the final partial one.
            let pacing_limit =
                (args.expiry_window.saturating_sub(2) as f64 * 0.25 * step.target_tps).floor()
                    as usize;
            let wave_size = if args.mode == Mode::Sedna {
                pacing_limit.clamp(1, batch_size)
            } else {
                batch_size
            };
            let depth = ahead.min((pacing_limit.min(256) / wave_size).max(1));
            let mut pending = VecDeque::new();
            let mut expiry = 0;
            let mut funding_groups = 0;
            let mut nonce_wait = Duration::ZERO;
            let mut step_attempted = 0usize;
            let mut step_submitted = 0usize;
            let mut receipt_tasks: JoinSet<rpc::Receipts> = JoinSet::new();
            let mut setup_err: Option<String> = None;
            let mut step_executed = 0usize;
            let mut step_reverted = 0usize;
            let mut step_timed_out = 0usize;

            for offset in (0..step_txs).step_by(wave_size) {
                let len = (step_txs - offset).min(wave_size);
                let wave_target =
                    step_start + Duration::from_secs_f64(offset as f64 / step.target_tps);
                if let Some(wait) = wave_target.checked_duration_since(Instant::now()) {
                    tokio::time::sleep(wait).await;
                }
                let mut head;
                if pending.is_empty() {
                    let quote = match gas_price_rpc(&self.observer).await {
                        Ok(q) => q,
                        Err(e) => {
                            setup_err = Some(e);
                            break;
                        }
                    };
                    head = match rpc::number(&self.observer, "eth_blockNumber").await {
                        Ok(height) => height,
                        Err(e) => {
                            setup_err = Some(e);
                            break;
                        }
                    };
                    expiry = head.saturating_add(args.expiry_window);
                    let started = Instant::now();
                    let wave = Wave {
                        mode: args.mode,
                        calldata,
                        gas_limit,
                        byz,
                        expiry,
                        quote,
                    };
                    let group_len = (step_txs - offset).min(wave_size * depth);
                    let mut group = Vec::with_capacity(group_len);
                    while group.len() < group_len {
                        let n = (group_len - group.len()).min(wave_size);
                        match wave.prepare(client, &mut senders[..n]).await {
                            Ok(w) => group.extend(w),
                            Err(e) => {
                                setup_err = Some(e);
                                break;
                            }
                        }
                    }
                    preparation += started.elapsed();
                    if setup_err.is_some() {
                        break;
                    }
                    if args.mode == Mode::Sedna {
                        let started = Instant::now();
                        let funded = self
                            .fund(&mut group, expiry, quote.max(2_000_000_000))
                            .await;
                        funding_groups += 1;
                        funding += started.elapsed();
                        match funded {
                            Ok(height) => head = height,
                            Err(e) => {
                                setup_err = Some(e);
                                break;
                            }
                        }
                    }
                    pending = group.into();
                } else {
                    // The deposit wait checked the first wave. Later waves
                    // also need room to land after the current applied head.
                    match rpc::number(&self.observer, "eth_blockNumber").await {
                        Ok(height) if height < expiry => head = height,
                        Ok(_) => {
                            setup_err = Some("prepaid wave expired before submission".into());
                            break;
                        }
                        Err(e) => {
                            setup_err = Some(e);
                            break;
                        }
                    }
                }
                let receipt_head = args.block_receipts.then_some(head);
                let batch = pending.drain(..len).collect();
                let (hashes, attempted, submitted, unsent, err) = self
                    .submit_paced(client, batch, step_start, offset, step.target_tps)
                    .await;
                for sender_idx in unsent {
                    senders[sender_idx].2 -= 1;
                }
                step_attempted += attempted;
                step_submitted += submitted;
                if let Some(e) = err {
                    first_error.get_or_insert(e);
                }
                if ahead > 1 && offset + len < step_txs {
                    // Without another applied funding road between waves,
                    // a later nonce could reach its threshold first. Require
                    // successful receipts before reusing a sender.
                    let started = Instant::now();
                    let receipts =
                        rpc::receipts(&self.observer, hashes, self.receipt_timeout, receipt_head)
                            .await;
                    nonce_wait += started.elapsed();
                    step_executed += receipts.succeeded;
                    step_reverted += receipts.reverted;
                    step_timed_out += receipts.timed_out;
                    self.summary.receipt_errors += receipts.errors;
                    if let Some(e) = receipts.failure {
                        first_error.get_or_insert(e);
                    }
                    if first_error.is_some() {
                        break;
                    }
                } else if !hashes.is_empty() {
                    let observer = self.observer.clone();
                    let timeout = self.receipt_timeout;
                    receipt_tasks.spawn(async move {
                        rpc::receipts(&observer, hashes, timeout, receipt_head).await
                    });
                }
            }

            if setup_err.is_none() && !(ahead > 1 && first_error.is_some()) {
                if let Some(remaining) = step_end.checked_duration_since(Instant::now()) {
                    tokio::time::sleep(remaining).await;
                }
            }
            let submit_window = step_start.elapsed().max(step.hold);
            let drain = Instant::now();
            while let Some(res) = receipt_tasks.join_next().await {
                match res {
                    Ok(receipts) => {
                        step_executed += receipts.succeeded;
                        step_reverted += receipts.reverted;
                        step_timed_out += receipts.timed_out;
                        self.summary.receipt_errors += receipts.errors;
                        if let Some(e) = receipts.failure {
                            first_error.get_or_insert(e);
                        }
                    }
                    Err(e) => {
                        self.summary.receipt_errors += 1;
                        first_error.get_or_insert(e.to_string());
                    }
                }
            }
            self.summary.txs_executed += step_executed;
            self.summary.txs_reverted += step_reverted;
            self.summary.txs_timed_out += step_timed_out;
            let total_elapsed = step_start.elapsed().max(step.hold);
            self.summary.ramp_steps.push(StepSummary {
                target_tps: step.target_tps,
                hold_ms: step.hold.as_millis(),
                txs_attempted: step_attempted,
                txs_submitted: step_submitted,
                txs_executed: step_executed,
                txs_reverted: step_reverted,
                txs_timed_out: step_timed_out,
                elapsed_ms: total_elapsed.as_millis(),
                preparation_ms: preparation.as_millis(),
                funding_ms: funding.as_millis(),
                funding_groups,
                nonce_wait_ms: nonce_wait.as_millis(),
                funding_txs: self.summary.funding_txs - deposits_before,
                funding_submissions: self.summary.funding_submissions - submissions_before,
                submission_ms: (self.submission_time - submission_before).as_millis(),
                receipt_drain_ms: drain.elapsed().as_millis(),
                achieved_submission_tps: step_submitted as f64
                    / submit_window.as_secs_f64().max(1e-9),
                achieved_execution_tps: step_executed as f64
                    / total_elapsed.as_secs_f64().max(1e-9),
            });
            if let Some(e) = setup_err {
                first_error.get_or_insert(e);
                break;
            }
            if ahead > 1 && first_error.is_some() {
                break;
            }
        }
        match first_error {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    async fn submit_paced(
        &mut self,
        client: &mut SednaClient,
        batch: Vec<Payload>,
        step_start: Instant,
        offset: usize,
        target_tps: f64,
    ) -> (Vec<B256>, usize, usize, Vec<usize>, Option<String>) {
        let start = Instant::now();
        let mut hashes = Vec::with_capacity(batch.len());
        let mut unsent = Vec::new();
        let mut failure = None;
        let mut attempted = 0usize;
        let mut submitted = 0usize;
        let stats = &mut self.summary;

        if matches!(self.args.mode, Mode::Plain) {
            let mut sends = JoinSet::new();
            for (idx, Payload { raw, .. }) in batch.into_iter().enumerate() {
                let due = step_start + Duration::from_secs_f64((offset + idx) as f64 / target_tps);
                if let Some(wait) = due.checked_duration_since(Instant::now()) {
                    tokio::time::sleep(wait).await;
                }
                stats.txs_attempted += 1;
                attempted += 1;
                stats.total_wire_bytes += raw.len();
                stats.bundles_sent += 1;
                hashes.push(keccak256(&raw));
                let observer = self.observer.clone();
                sends.spawn(async move { rpc::send(&observer, &raw).await });
            }
            while let Some(res) = sends.join_next().await {
                match res {
                    Ok(Ok(_)) => {
                        stats.bundles_accepted += 1;
                        stats.txs_submitted += 1;
                        submitted += 1;
                    }
                    Ok(Err(err)) => {
                        stats.bundles_failed += 1;
                        failure.get_or_insert(err);
                    }
                    Err(err) => {
                        stats.bundles_failed += 1;
                        failure.get_or_insert(err.to_string());
                    }
                }
            }
            self.submission_time += start.elapsed();
            return (hashes, attempted, submitted, unsent, failure);
        }

        // A wave contains independent senders. Refill a free slot as soon
        // as any fan-out completes. Only the adaptive ratchet needs reports
        // in sender order, since it counts consecutive misses per lane.
        let mut ordered = VecDeque::new();
        let mut pending = JoinSet::new();
        let mut payloads = batch.into_iter().enumerate();
        loop {
            while pending.len() + ordered.len() < self.args.sedna_in_flight.get() {
                let Some((
                    idx,
                    Payload {
                        sender_idx,
                        raw,
                        round,
                        visible,
                        failed_reads,
                    },
                )) = payloads.next()
                else {
                    break;
                };
                let due = step_start + Duration::from_secs_f64((offset + idx) as f64 / target_tps);
                if let Some(wait) = due.checked_duration_since(Instant::now()) {
                    tokio::time::sleep(wait).await;
                }
                let Some(round) = round else {
                    continue;
                };
                if visible.len() < round.required_lanes() {
                    stats.bundles_skipped += round.lanes().count();
                    unsent.push(sender_idx);
                    failure.get_or_insert_with(|| {
                        "too few lanes observed the deposit to reach the decoding threshold".into()
                    });
                    continue;
                }
                stats.txs_attempted += 1;
                attempted += 1;
                hashes.push(keccak256(&raw));
                let needed = round.required_lanes();
                let request = match client.start_submission(round, |lane| visible.contains(lane)) {
                    Ok(request) => request,
                    Err(err) => {
                        failure.get_or_insert(err);
                        continue;
                    }
                };
                let finish = async move { (request.finish().await, needed, visible, failed_reads) };
                if self.args.max_misses.is_some() {
                    ordered.push_back(finish);
                } else {
                    pending.spawn(finish);
                }
            }
            let (result, needed, visible, failed_reads) = if let Some(first) = ordered.pop_front() {
                first.await
            } else {
                match pending.join_next().await {
                    Some(Ok(done)) => done,
                    Some(Err(err)) => {
                        failure.get_or_insert(err.to_string());
                        continue;
                    }
                    None => break,
                }
            };
            let mut report = match result {
                Ok(report) => report,
                Err(err) => {
                    failure.get_or_insert(err);
                    continue;
                }
            };
            stats.record_bundles(&report);
            if self.args.max_misses.is_some() {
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
                failure
                    .get_or_insert_with(|| format!("below Sedna submission threshold ({cause})"));
                continue;
            }
            stats.txs_submitted += 1;
            submitted += 1;
        }
        self.submission_time += start.elapsed();
        (hashes, attempted, submitted, unsent, failure)
    }

    async fn submit(
        &mut self,
        client: &mut SednaClient,
        batch: Vec<Payload>,
        receipt_head: Option<u64>,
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
            ..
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
                stats.record_bundles(&report);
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
        let receipts =
            rpc::receipts(&self.observer, hashes, self.receipt_timeout, receipt_head).await;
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
    let ramp: Vec<RampStep> = args
        .ramp
        .iter()
        .map(|spec| RampStep::parse(spec))
        .collect::<Result<_, _>>()?;
    let txs_requested = if ramp.is_empty() {
        args.count
    } else {
        ramp.iter()
            .fold(0usize, |acc, s| acc.saturating_add(s.target_txs()))
    };
    let mut benchmark = Benchmark {
        args: &args,
        observer: lanes[&first.lane].clone(),
        lanes,
        sponsor: args
            .funding_seed
            .map(|seed| Account::new(seed, args.chain_id, args.auth))
            .transpose()?
            .map(Arc::new),
        receipt_timeout: Duration::from_millis(args.receipt_timeout_ms),
        submission_time: Duration::ZERO,
        summary: Summary {
            mode: match args.mode {
                Mode::Sedna => "sedna",
                Mode::Plain => "plain",
            },
            auth: args.auth.as_str(),
            txs_requested,
            ..Default::default()
        },
    };
    let start = Instant::now();
    let result = benchmark.run(endpoints, &ramp).await;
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
        println!("mode={} auth={} executed={}/{} submitted={} attempted={} reverted={} timed_out={} receipt_errors={} bundles={}/{} wire={}B funding_txs={} funding_wei={} elapsed={}ms submission_tps={:.1} execution_tps={:.1}",
            summary.mode, summary.auth, summary.txs_executed, summary.txs_requested, summary.txs_submitted, summary.txs_attempted,
            summary.txs_reverted, summary.txs_timed_out, summary.receipt_errors, summary.bundles_accepted, summary.bundles_sent,
            summary.total_wire_bytes, summary.funding_txs, summary.funding_wei, summary.elapsed_ms,
            summary.submission_tps, summary.execution_tps);
        for (idx, step) in summary.ramp_steps.iter().enumerate() {
            println!(
                "  step[{}] target={:.1}tps hold={}ms submitted={} executed={} reverted={} timed_out={} achieved_sub={:.1}tps achieved_exec={:.1}tps",
                idx,
                step.target_tps,
                step.hold_ms,
                step.txs_submitted,
                step.txs_executed,
                step.txs_reverted,
                step.txs_timed_out,
                step.achieved_submission_tps,
                step.achieved_execution_tps,
            );
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pq_signing_produces_valid_unbatched_sip5_txs() {
        for (choice, alg_id, expected_surcharge) in [
            (AuthChoice::Mldsa65, ML_DSA_65, ML_DSA_65_SURCHARGE),
            (AuthChoice::Mldsa44, ML_DSA_44, ML_DSA_44_SURCHARGE),
        ] {
            let acct = Account::new(7, 1328, choice).unwrap();
            let calldata = Bytes::from(vec![0x42; 64]);
            let gas = acct.transfer_gas() + 40 * calldata.len() as u64;
            let raw = acct.sign(
                3,
                2_000_000_000,
                gas,
                Address::repeat_byte(0xab),
                1,
                calldata.clone(),
            );
            let decoded = axion_evm_tx::decode(&raw).expect("decodes as SIP-5 PQ tx");
            assert_eq!(decoded.tx_type(), axion_pq_auth::PQ_AUTH_TX_TYPE);
            assert_eq!(decoded.sender, acct.address.0 .0);
            assert_eq!(decoded.nonce(), 3);
            assert_eq!(decoded.surcharge(), expected_surcharge);

            let parsed = axion_pq_auth::tx::Tx::decode(&raw).expect("decodes PqAuthTx");
            let axion_pq_auth::tx::Tx::Auth(pq_tx) = parsed else {
                panic!("expected PqAuthTx");
            };
            assert!(pq_tx.batch.is_none());
            assert_eq!(pq_tx.alg_id, alg_id);
            assert_eq!(pq_tx.data, calldata);
            let Signer::Pq(_, key) = &acct.signer else {
                unreachable!();
            };
            assert!(axion_pq_auth::auth::verify(
                alg_id,
                &key.public(),
                &pq_tx.message(),
                &pq_tx.pq_signature,
            ));
        }
    }

    #[test]
    fn classical_signing_remains_eip1559() {
        let acct = Account::new(7, 1328, AuthChoice::Classical).unwrap();
        let raw = acct.sign(
            0,
            2_000_000_000,
            21_000,
            Address::repeat_byte(0xab),
            1,
            Bytes::new(),
        );
        let decoded = axion_evm_tx::decode(&raw).expect("decodes as EIP-1559");
        assert_eq!(decoded.tx_type(), 2);
        assert_eq!(decoded.sender, acct.address.0 .0);
    }

    #[test]
    fn ramp_step_parsing_and_target_counts() {
        let s1 = RampStep::parse("10:30").unwrap();
        assert_eq!(s1.target_tps, 10.0);
        assert_eq!(s1.hold, Duration::from_secs(30));
        assert_eq!(s1.target_txs(), 300);

        let s2 = RampStep::parse("25.5:10s").unwrap();
        assert_eq!(s2.target_txs(), 255);

        let s3 = RampStep::parse("200:500ms").unwrap();
        assert_eq!(s3.target_txs(), 100);

        let s4 = RampStep::parse("5:1m").unwrap();
        assert_eq!(s4.target_txs(), 300);

        for bad in [
            "10",
            "0:10",
            "-5:10",
            "10:0",
            "10:0ms",
            "nan:10",
            "10:abc",
            "10:1e300s",
            "10:1e300m",
        ] {
            assert!(RampStep::parse(bad).is_err(), "expected error for {bad:?}");
        }
    }
}
