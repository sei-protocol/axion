//! CLI load generator for Sedna vs plain Giga A/B benchmarks.

#[cfg(test)]
mod costs;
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
    /// Dissemination mode: `sedna` (coded fanout) or `plain` (eth_sendRawTransaction).
    #[arg(long, value_enum, default_value_t = Mode::Sedna)]
    mode: Mode,

    /// Codec variant used in Sedna mode.
    #[arg(long, value_enum, default_value_t = CodecChoice::Rateless)]
    variant: CodecChoice,

    /// Compare against the original rateless planner with fixed symbol widths.
    #[arg(long)]
    fixed_symbol_grid: bool,

    /// Maximum concurrent groups of per-lane requests within a Sedna wave.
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

    /// Complete signed transactions per coded payload, limited by available senders and bytes.
    #[arg(long, default_value_t = 8, value_parser = clap::value_parser!(u16).range(1..=32))]
    microbatch_size: u16,

    /// Coded payloads per validator RPC. Set to 1 to use sedna_sendBundle.
    #[arg(long, default_value_t = 32, value_parser = clap::value_parser!(u16).range(1..=64))]
    shard_batch_size: u16,

    /// Fetch each block's receipts for a batch instead of polling each hash (isolated devnets).
    #[arg(long)]
    block_receipts: bool,

    /// Maximum wait for each wave of receipts.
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
    nonce_wait_ms: u128,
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
    coded_payloads: usize,
    shard_requests: usize,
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
    Pq(PqKey),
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
                    signer: Signer::Pq(key),
                })
            }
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
            Signer::Pq(key) => {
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

type Sender = (Arc<Account>, EdSigningKey, u64);
const SIGN_WINDOW: usize = 4;

/// Each wave has at most one transaction per sender. Sign independent
/// payloads ahead of time, but sample lanes and advance nonces in seed order.
struct Wave<'a> {
    calldata: &'a Bytes,
    gas_limit: u64,
    byz: usize,
    expiry: u64,
    quote: u128,
}

impl Wave<'_> {
    async fn prepare(&self, senders: &[Sender]) -> Result<Vec<Vec<u8>>, String> {
        if senders.iter().any(|s| s.2 == u64::MAX) {
            return Err("payload nonce overflow".into());
        }
        let price = self.quote.max(2_000_000_000);
        let gas_limit = self.gas_limit;
        let mut batch = Vec::with_capacity(senders.len());
        let mut pending = VecDeque::new();
        let mut inputs = senders.iter();
        loop {
            for (account, _, next) in inputs.by_ref().take(SIGN_WINDOW - pending.len()) {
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
                pending.push_back(job);
            }
            let Some(job) = pending.pop_front() else {
                break;
            };
            batch.push(
                job.await
                    .map_err(|e| format!("payload signing failed ({e})"))?,
            );
        }
        Ok(batch)
    }

    /// Keep a member's exact signed bytes and transaction hash. The first
    /// sender supplies the outer dissemination key for the group.
    fn code(
        &self,
        client: &mut SednaClient,
        senders: &[Sender],
        raws: &[Vec<u8>],
        max: usize,
    ) -> Result<VecDeque<Coded>, String> {
        let mut groups = VecDeque::new();
        let mut i = 0;
        while i < raws.len() {
            let mut n = max.min(raws.len() - i);
            let group = loop {
                let items = &raws[i..i + n];
                let framed;
                let bytes = if n == 1 {
                    items[0].as_slice()
                } else {
                    let members: Vec<_> = items
                        .iter()
                        .map(|raw| (raw.as_slice(), self.gas_limit))
                        .collect();
                    let Ok(encoded) = axion_sedna::encode_microbatch(&members) else {
                        n /= 2;
                        continue;
                    };
                    framed = encoded;
                    &framed
                };
                let gas = self
                    .gas_limit
                    .checked_mul(n as u64)
                    .ok_or("gas reservation overflow")?;
                let Some(plan) = client.plan_for_reservation(bytes.len(), self.byz, gas) else {
                    if n == 1 {
                        return Err(format!(
                            "no certified plan for {} eligible lanes (byzantine={})",
                            client.eligible_count(),
                            self.byz
                        ));
                    }
                    n /= 2;
                    continue;
                };
                let (_, sk, nonce) = &senders[i];
                let sigma = derive_sigma(sk, *nonce, bytes);
                let round =
                    client.prepare_round(sk, bytes, *nonce, self.expiry, sigma, &plan, 1, gas)?;
                break Coded {
                    round,
                    hashes: items.iter().map(keccak256).collect(),
                };
            };
            groups.push_back(group);
            i += n;
        }
        Ok(groups)
    }
}

struct Coded {
    round: PreparedRound,
    hashes: Vec<B256>,
}

#[derive(Default)]
struct Submission {
    acknowledged: usize,
    hashes: Vec<B256>,
    failure: Option<String>,
}

#[derive(Clone, Copy)]
struct Pace {
    start: Instant,
    step: Option<RampStep>,
    offset: usize,
}

impl Pace {
    async fn wait(&self, sent: usize) {
        if let Some(step) = self.step {
            let due = ((self.offset + sent) as f64 / step.target_tps).min(step.hold.as_secs_f64());
            if let Some(delay) = Duration::from_secs_f64(due).checked_sub(self.start.elapsed()) {
                tokio::time::sleep(delay).await;
            }
        }
    }

    // Bound the coalescing delay of both levels of batching on paced runs.
    fn window(&self) -> usize {
        self.step.map_or(usize::MAX, |step| {
            (step.target_tps * 0.032).ceil().max(1.0) as usize
        })
    }
}

struct Benchmark<'a> {
    args: &'a Args,
    lanes: BTreeMap<LaneKey, HttpClient>,
    observer: HttpClient,
    receipt_timeout: Duration,
    submission_time: Duration,
    summary: Summary,
}

impl Benchmark<'_> {
    async fn run(
        &mut self,
        mut endpoints: Vec<LaneEndpoint>,
        ramp: &[RampStep],
    ) -> Result<(), String> {
        let args = self.args;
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
            expiry_window: args.expiry_window,
            max_misses: args.max_misses.unwrap_or(3),
            ..Default::default()
        };
        let mut client = SednaClient::new(endpoints, [args.seeds[0]; 32], cfg)?;
        if args.fixed_symbol_grid {
            client = client.with_fixed_symbol_grid();
        }
        let calldata = Bytes::from(vec![0x42; args.payload_bytes]);
        if ramp.is_empty() {
            return self
                .run_step(&mut client, &mut senders, &calldata, gas_limit, byz, None)
                .await;
        }
        for &step in ramp {
            self.run_step(
                &mut client,
                &mut senders,
                &calldata,
                gas_limit,
                byz,
                Some(step),
            )
            .await?;
        }
        Ok(())
    }

    async fn run_step(
        &mut self,
        client: &mut SednaClient,
        senders: &mut [Sender],
        calldata: &Bytes,
        gas_limit: u64,
        byz: usize,
        step: Option<RampStep>,
    ) -> Result<(), String> {
        let args = self.args;
        let count = step.map_or(args.count, RampStep::target_txs);
        let width = match (args.mode, step) {
            (Mode::Sedna, Some(rate)) => ((rate.target_tps * args.expiry_window as f64 * 0.25)
                as usize)
                .clamp(1, senders.len()),
            _ => senders.len(),
        };
        let mut stats = StepSummary::default();
        let start = Instant::now();
        let mut problem = None;
        let mut submit_window = Duration::ZERO;
        for offset in (0..count).step_by(width) {
            let prep = Instant::now();
            let len = width.min(count - offset);
            let senders = &mut senders[..len];
            let quote = gas_price_rpc(&self.observer).await?;
            if step.is_none() {
                let cost =
                    U256::from(quote.max(2_000_000_000)) * U256::from(gas_limit) + U256::from(1);
                for (sender, _, _) in senders.iter() {
                    if rpc::balance(&self.observer, sender.address).await? < cost {
                        return Err(format!(
                            "sender {:#x} needs {cost} wei for this wave",
                            sender.address
                        ));
                    }
                }
            }
            let head = rpc::number(&self.observer, "eth_blockNumber").await?;
            let wave = Wave {
                calldata,
                gas_limit,
                byz,
                expiry: head.saturating_add(args.expiry_window),
                quote,
            };
            let raws = wave.prepare(senders).await?;
            let pace = Pace {
                start,
                step,
                offset,
            };
            let groups = if matches!(args.mode, Mode::Sedna) {
                Some(wave.code(
                    client,
                    senders,
                    &raws,
                    pace.window().min(usize::from(args.microbatch_size)),
                )?)
            } else {
                None
            };
            stats.preparation_ms += prep.elapsed().as_millis();
            let submitting = Instant::now();
            let submission = match groups {
                None => self.submit_plain(raws, pace).await,
                Some(groups) => self.submit_coded(client, groups, pace).await,
            };
            let elapsed = submitting.elapsed();
            self.submission_time += elapsed;
            stats.submission_ms += elapsed.as_millis();
            submit_window = start.elapsed();
            self.summary.txs_attempted += len;
            self.summary.txs_submitted += submission.acknowledged;
            stats.txs_attempted += len;
            stats.txs_submitted += submission.acknowledged;
            let drain = Instant::now();
            let receipts = rpc::receipts(
                &self.observer,
                submission.hashes,
                self.receipt_timeout,
                args.block_receipts.then_some(head),
            )
            .await;
            if offset + len < count {
                stats.nonce_wait_ms += drain.elapsed().as_millis();
            } else {
                stats.receipt_drain_ms = drain.elapsed().as_millis();
            }
            stats.txs_executed += receipts.succeeded;
            stats.txs_reverted += receipts.reverted;
            stats.txs_timed_out += receipts.timed_out;
            self.summary.txs_executed += receipts.succeeded;
            self.summary.txs_reverted += receipts.reverted;
            self.summary.txs_timed_out += receipts.timed_out;
            self.summary.receipt_errors += receipts.errors;
            problem = submission.failure.or(receipts.failure);
            if problem.is_some() {
                break;
            }
            for (_, _, nonce) in senders {
                *nonce += 1;
            }
        }
        if let Some(step) = step {
            if problem.is_none() {
                if let Some(delay) = step.hold.checked_sub(start.elapsed()) {
                    tokio::time::sleep(delay).await;
                }
                submit_window = submit_window.max(step.hold);
            }
            let elapsed = start.elapsed();
            stats.target_tps = step.target_tps;
            stats.hold_ms = step.hold.as_millis();
            stats.elapsed_ms = elapsed.as_millis();
            stats.achieved_submission_tps =
                stats.txs_submitted as f64 / submit_window.as_secs_f64().max(1e-9);
            stats.achieved_execution_tps =
                stats.txs_executed as f64 / elapsed.as_secs_f64().max(1e-9);
            self.summary.ramp_steps.push(stats);
        }
        problem.map_or(Ok(()), Err)
    }

    async fn submit_plain(&mut self, raws: Vec<Vec<u8>>, pace: Pace) -> Submission {
        let mut tasks = JoinSet::new();
        let mut result = Submission::default();
        for (i, raw) in raws.into_iter().enumerate() {
            pace.wait(i).await;
            self.summary.total_wire_bytes += raw.len();
            self.summary.bundles_sent += 1;
            let rpc = self.observer.clone();
            let hash = keccak256(&raw);
            result.hashes.push(hash);
            tasks.spawn(async move { rpc::send(&rpc, &raw, hash).await });
        }
        while let Some(joined) = tasks.join_next().await {
            match joined.map_err(|e| e.to_string()).and_then(|r| r) {
                Ok(()) => {
                    result.acknowledged += 1;
                    self.summary.bundles_accepted += 1;
                }
                Err(e) => {
                    self.summary.bundles_failed += 1;
                    result.failure.get_or_insert(e);
                }
            }
        }
        result
    }

    async fn submit_coded(
        &mut self,
        client: &mut SednaClient,
        mut groups: VecDeque<Coded>,
        pace: Pace,
    ) -> Submission {
        let mut pending = JoinSet::new();
        let mut ordered = VecDeque::new();
        let mut result = Submission::default();
        let mut sent = 0;
        let max = usize::from(self.args.shard_batch_size);
        let stats = &mut self.summary;
        stats.coded_payloads += groups.len();
        loop {
            while !groups.is_empty()
                && pending.len() + ordered.len() < self.args.sedna_in_flight.get()
            {
                let mut rounds = Vec::new();
                let mut ids = Vec::new();
                let mut count = 0;
                while rounds.len() < max
                    && groups
                        .front()
                        .is_some_and(|g| count + g.hashes.len() <= pace.window())
                {
                    let group = groups.pop_front().unwrap();
                    count += group.hashes.len();
                    ids.push((group.round.required_lanes(), group.hashes));
                    rounds.push(group.round);
                }
                sent += count;
                pace.wait(sent - 1).await;
                let batch = match client.start_batch(rounds, max > 1) {
                    Ok(batch) => batch,
                    Err(err) => {
                        result.failure.get_or_insert(err);
                        continue;
                    }
                };
                // Poll the original hashes even if the lane responses get lost.
                for (_, hashes) in &ids {
                    result.hashes.extend_from_slice(hashes);
                }
                let job = async move { (batch.finish().await, ids) };
                if self.args.max_misses.is_some() {
                    ordered.push_back(job);
                } else {
                    pending.spawn(job);
                }
            }
            let (response, ids) = if let Some(first) = ordered.pop_front() {
                first.await
            } else {
                match pending.join_next().await {
                    Some(Ok(done)) => done,
                    Some(Err(err)) => {
                        result.failure.get_or_insert(err.to_string());
                        continue;
                    }
                    None => break,
                }
            };
            let (reports, calls) = match response {
                Ok(done) => done,
                Err(err) => {
                    result.failure.get_or_insert(err);
                    continue;
                }
            };
            stats.shard_requests += calls;
            for (report, (needed, hashes)) in reports.into_iter().zip(ids) {
                stats.record_bundles(&report);
                if self.args.max_misses.is_some() {
                    stats.excluded_lanes += client.observe_report(&report).len();
                }
                if report.accepted.len() >= needed {
                    result.acknowledged += hashes.len();
                } else {
                    let reason = report
                        .failed
                        .first()
                        .map_or("too few symbols", |(_, e)| e.as_str());
                    result.failure.get_or_insert_with(|| {
                        format!("below Sedna submission threshold ({reason})")
                    });
                }
            }
        }
        result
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
        println!("mode={} auth={} executed={}/{} submitted={} attempted={} reverted={} timed_out={} receipt_errors={} bundles={}/{} wire={}B coded_payloads={} shard_requests={} elapsed={}ms submission_tps={:.1} execution_tps={:.1}",
            summary.mode, summary.auth, summary.txs_executed, summary.txs_requested, summary.txs_submitted, summary.txs_attempted,
            summary.txs_reverted, summary.txs_timed_out, summary.receipt_errors, summary.bundles_accepted, summary.bundles_sent,
            summary.total_wire_bytes, summary.coded_payloads, summary.shard_requests, summary.elapsed_ms,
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
            let gas = choice.base_gas() + 40 * calldata.len() as u64;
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
            let Signer::Pq(key) = &acct.signer else {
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
