//! CLI load generator for Sedna vs plain Giga A/B benchmarks.

#[cfg(test)]
mod costs;
mod driver;
#[cfg(test)]
mod road_costs;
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
    /// Restrict this process to Linux logical CPUs (e.g. 0,2-4) before starting workers.
    #[arg(long, env = "AXION_CPU_AFFINITY", hide = !cfg!(feature = "cpu-pinning"))]
    cpu_affinity: Option<String>,

    /// Dissemination mode: `sedna` (coded fanout) or `plain` (eth_sendRawTransaction).
    #[arg(long, value_enum, default_value_t = Mode::Sedna)]
    mode: Mode,

    /// Codec variant used in Sedna mode.
    #[arg(long, value_enum, default_value_t = CodecChoice::Rateless)]
    variant: CodecChoice,

    /// Sign a Merkle root per round in place of separate lane signatures (V8).
    #[arg(long)]
    round_proofs: bool,

    /// Compare against the original rateless planner with fixed symbol widths.
    #[arg(long)]
    fixed_symbol_grid: bool,

    /// Extra wire bytes allowed for lower decode work (0 to 16%, default 3%, flexible rateless only).
    /// An explicit allowance requires a zero bounty.
    #[arg(long,
        value_parser = clap::value_parser!(u8).range(0..=i64::from(axion_sedna::MAX_EXTRA_WIRE_PERCENT)),
        conflicts_with = "fixed_symbol_grid")]
    extra_wire_percent: Option<u8>,

    /// Coalesce partial groups briefly when more signatures are due.
    #[arg(long)]
    adaptive_batching: bool,

    /// Maximum concurrent groups of per-lane requests.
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

    /// Wei sent per transaction in both plain and Sedna mode.
    #[arg(long, default_value_t = 1)]
    value: u128,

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

    /// Maximum receipt wait per dispatched transaction after the RPC completes.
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

    /// Cycle payloads across adjacent expiry heights starting at --expiry-window.
    #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u64).range(1..=MAX_EXPIRY_WINDOW))]
    expiry_spread: u64,

    /// Optionally exclude lanes after this many consecutive RPC failures.
    #[arg(long)]
    max_misses: Option<u32>,

    /// Devnet sender IDs. IDs above 255 use the axion-pqload index derivation.
    #[arg(long = "seed", default_value = "1", value_delimiter = ',')]
    seeds: Vec<u64>,

    /// Emit JSON summary instead of human-readable text.
    #[arg(long)]
    json: bool,
}

impl Args {
    fn check_expiry(&self) -> Result<(), String> {
        if self.mode == Mode::Plain {
            return if self.expiry_spread == 1 {
                Ok(())
            } else {
                Err("--expiry-spread requires --mode sedna".into())
            };
        }
        if !(1..=MAX_EXPIRY_WINDOW).contains(&self.expiry_window) {
            return Err(format!(
                "--expiry-window must be in 1..={MAX_EXPIRY_WINDOW}"
            ));
        }
        if self.expiry_spread > MAX_EXPIRY_WINDOW - self.expiry_window + 1 {
            return Err(format!("--expiry-window plus --expiry-spread minus one must be at most {MAX_EXPIRY_WINDOW}"));
        }
        Ok(())
    }

    fn wire_budget(&self) -> Result<u8, String> {
        let Some(percent) = self.extra_wire_percent else {
            return Ok(axion_sedna::DEFAULT_EXTRA_WIRE_PERCENT);
        };
        if self.mode != Mode::Sedna || !matches!(self.variant, CodecChoice::Rateless) {
            return Err("--extra-wire-percent requires --mode sedna and --variant rateless".into());
        }
        if self.bounty != 0 {
            return Err("--extra-wire-percent requires --bounty 0 (flexible symbol grid)".into());
        }
        Ok(percent)
    }
}

#[derive(Debug, Default, Serialize)]
struct StepSummary {
    target_tps: f64,
    hold_ms: u128,
    txs_scheduled: usize,
    txs_attempted: usize,
    txs_submitted: usize,
    txs_executed: usize,
    txs_reverted: usize,
    txs_timed_out: usize,
    elapsed_ms: u128,
    preparation_ms: u128,
    nonce_wait_ms: u128,
    dispatch_ms: u128,
    submission_ms: u128,
    receipt_drain_ms: u128,
    achieved_attempt_tps: f64,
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
    dispatch_ms: u128,
    attempt_tps: f64,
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

// Keep existing devnet balances and SIP-5 bindings usable. Above the byte
// range, reuse axion-pqload's deterministic account index convention.
fn seed_bytes(index: u64, auth: AuthChoice) -> [u8; 32] {
    // All-ones is outside the secp256k1 private key range.
    if index < 255 || (index == 255 && auth != AuthChoice::Classical) {
        [(index as u8).max(1); 32]
    } else {
        keccak256([&b"axion-pqload"[..], &index.to_be_bytes()].concat()).0
    }
}

impl Account {
    fn new(seed: u64, chain_id: u64, auth: AuthChoice) -> Result<Self, String> {
        let bytes = seed_bytes(seed, auth);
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
struct Coding {
    gas_limit: u64,
    byz: usize,
    expiry: u64,
    offsets: std::iter::Cycle<std::ops::Range<u64>>,
}

impl Coding {
    /// Keep a member's exact signed bytes and transaction hash. The first
    /// sender supplies the outer dissemination key for the group.
    fn code(
        &mut self,
        client: &mut SednaClient,
        senders: &[&Sender],
        raws: &[&[u8]],
        max: usize,
        max_groups: usize,
    ) -> Result<Vec<Coded>, String> {
        let mut groups = Vec::new();
        let mut i = 0;
        while i < raws.len() && groups.len() < max_groups {
            let mut n = max.min(raws.len() - i);
            let group = loop {
                let items = &raws[i..i + n];
                let framed;
                let bytes = if n == 1 {
                    items[0]
                } else {
                    let members: Vec<_> = items.iter().map(|&raw| (raw, self.gas_limit)).collect();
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
                let (_, sk, nonce) = senders[i];
                let sigma = derive_sigma(sk, *nonce, bytes);
                // Advance once per payload, across request boundaries and
                // head refreshes. All lanes receive the same signed expiry.
                let offset = self.offsets.next().expect("nonempty expiry spread");
                let expiry = self
                    .expiry
                    .checked_add(offset)
                    .ok_or("expiry height overflow")?;
                let round =
                    client.prepare_round(sk, bytes, *nonce, expiry, sigma, &plan, 1, gas)?;
                break Coded {
                    round,
                    hashes: items.iter().map(keccak256).collect(),
                };
            };
            groups.push(group);
            i += n;
        }
        Ok(groups)
    }
}

struct Coded {
    round: PreparedRound,
    hashes: Vec<B256>,
}

struct Benchmark<'a> {
    args: &'a Args,
    lanes: BTreeMap<LaneKey, HttpClient>,
    observer: HttpClient,
    receipt_timeout: Duration,
    started: Instant,
    dispatch_time: Duration,
    submission_time: Duration,
    summary: Summary,
}

// Query independent accounts concurrently before the first timed step. Keep
// the seed order stable even if the RPC replies arrive in a different order.
async fn prepare_senders(args: &Args, observer: &HttpClient) -> Result<Vec<Sender>, String> {
    const NONCE_WINDOW: usize = 16;
    let mut senders = Vec::with_capacity(args.seeds.len());
    let mut addresses = BTreeSet::new();
    let mut queries = JoinSet::new();
    for seeds in args.seeds.chunks(NONCE_WINDOW) {
        for &seed in seeds {
            let sender = Account::new(seed, args.chain_id, args.auth)?;
            let address = sender.address;
            if !addresses.insert(address) {
                return Err("duplicate payload sender".into());
            }
            let slot = senders.len();
            let rpc = observer.clone();
            queries.spawn(async move { (slot, rpc::nonce(&rpc, address, "pending").await) });
            let sk = EdSigningKey::from_bytes(&seed_bytes(seed, args.auth));
            senders.push((Arc::new(sender), sk, 0));
        }
        while let Some(joined) = queries.join_next().await {
            let (slot, result) = joined.map_err(|e| format!("nonce query failed ({e})"))?;
            let start = result?;
            if args.start_nonce.is_some_and(|requested| requested != start) {
                return Err(format!(
                    "expected pending nonce {start} for {:#x}",
                    senders[slot].0.address
                ));
            }
            senders[slot].2 = start;
        }
    }
    Ok(senders)
}

impl Benchmark<'_> {
    async fn run(
        &mut self,
        mut endpoints: Vec<LaneEndpoint>,
        ramp: &[RampStep],
    ) -> Result<(), String> {
        let args = self.args;
        let extra_wire_percent = args.wire_budget()?;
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
        args.check_expiry()?;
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
        let mut senders = prepare_senders(args, &self.observer).await?;
        let cfg = SednaPlanConfig {
            round_proofs: args.round_proofs,
            variant: match args.variant {
                CodecChoice::Rateless => Variant::Rateless,
                CodecChoice::Mds => Variant::Mds,
            },
            epsilon: args.epsilon,
            extra_wire_percent,
            gas_limit,
            bounty: args.bounty,
            expiry_window: args.expiry_window,
            max_misses: args.max_misses.unwrap_or(3),
            ..Default::default()
        };
        let mut client = SednaClient::new(endpoints, seed_bytes(args.seeds[0], args.auth), cfg)?;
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
}

fn main() -> Result<ExitCode, Box<dyn std::error::Error>> {
    let args = Args::parse();
    if let Some(cpus) = args.cpu_affinity.as_deref() {
        #[cfg(feature = "cpu-pinning")]
        axion_affinity::apply(cpus)?;
        #[cfg(not(feature = "cpu-pinning"))]
        return Err(
            format!("--cpu-affinity={cpus} requires a build with --features cpu-pinning").into(),
        );
    }
    run(args)
}

#[tokio::main]
async fn run(args: Args) -> Result<ExitCode, Box<dyn std::error::Error>> {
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
    let start = Instant::now();
    let mut benchmark = Benchmark {
        started: start,
        args: &args,
        observer: lanes[&first.lane].clone(),
        lanes,
        receipt_timeout: Duration::from_millis(args.receipt_timeout_ms),
        dispatch_time: Duration::ZERO,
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
    let result = benchmark.run(endpoints, &ramp).await;
    let elapsed = start.elapsed();
    let mut summary = benchmark.summary;
    summary.stop_reason = result.err();
    summary.elapsed_ms = elapsed.as_millis();
    summary.dispatch_ms = benchmark.dispatch_time.as_millis();
    summary.attempt_tps =
        summary.txs_attempted as f64 / benchmark.dispatch_time.as_secs_f64().max(1e-9);
    summary.submission_ms = benchmark.submission_time.as_millis();
    summary.submission_tps =
        summary.txs_submitted as f64 / benchmark.submission_time.as_secs_f64().max(1e-9);
    summary.execution_tps = summary.txs_executed as f64 / elapsed.as_secs_f64().max(1e-9);

    if args.json {
        println!("{}", serde_json::to_string_pretty(&summary)?);
    } else {
        println!("mode={} auth={} executed={}/{} submitted={} attempted={} reverted={} timed_out={} receipt_errors={} bundles={}/{} wire={}B coded_payloads={} shard_requests={} elapsed={}ms attempt_tps={:.1} submission_tps={:.1} execution_tps={:.1}",
            summary.mode, summary.auth, summary.txs_executed, summary.txs_requested, summary.txs_submitted, summary.txs_attempted,
            summary.txs_reverted, summary.txs_timed_out, summary.receipt_errors, summary.bundles_accepted, summary.bundles_sent,
            summary.total_wire_bytes, summary.coded_payloads, summary.shard_requests, summary.elapsed_ms,
            summary.attempt_tps, summary.submission_tps, summary.execution_tps);
        for (idx, step) in summary.ramp_steps.iter().enumerate() {
            println!(
                "  step[{}] target={:.1}tps hold={}ms attempted={} submitted={} executed={} reverted={} timed_out={} achieved_sub={:.1}tps achieved_exec={:.1}tps",
                idx,
                step.target_tps,
                step.hold_ms,
                step.txs_attempted,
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
    fn spread_stays_within_the_expiry_horizon() {
        let args = |spread| {
            Args::parse_from(["bench", "--expiry-window", "993", "--expiry-spread", spread])
        };
        assert!(args("8").check_expiry().is_ok());
        assert!(args("9").check_expiry().is_err());
        assert!(Args::try_parse_from(["bench", "--expiry-spread", "0"]).is_err());
        assert!(
            Args::parse_from(["bench", "--mode", "plain", "--expiry-spread", "2"])
                .check_expiry()
                .is_err()
        );
    }

    #[test]
    fn wire_budget_distinguishes_an_explicit_default_from_an_omitted_flag() {
        let bounty = Args::parse_from(["bench", "--bounty", "1"]);
        assert_eq!(bounty.wire_budget().unwrap(), 3);
        let budget = |bounty: &str, percent: &str| {
            let argv = ["bench", "--bounty", bounty, "--extra-wire-percent", percent];
            Args::parse_from(argv).wire_budget()
        };
        assert_eq!(budget("0", "16").unwrap(), 16);
        assert!(Args::try_parse_from(["bench", "--extra-wire-percent", "17"]).is_err());
        for percent in ["0", "3", "6", "16"] {
            let err = budget("1", percent).unwrap_err();
            assert!(err.contains("--extra-wire-percent") && err.contains("--bounty"));
        }
    }

    #[test]
    fn only_rateless_sedna_accepts_an_explicit_wire_budget() {
        for [flag, value] in [["--mode", "plain"], ["--variant", "mds"]] {
            let args = Args::parse_from(["bench", flag, value]);
            assert!(args.wire_budget().is_ok());
            let args = Args::parse_from(["bench", flag, value, "--extra-wire-percent", "6"]);
            let err = args.wire_budget().unwrap_err();
            assert!(err.contains("--extra-wire-percent") && err.contains(flag));
        }
    }

    #[test]
    fn extended_sender_ids_are_distinct_and_keep_existing_fixtures() {
        for auth in [
            AuthChoice::Classical,
            AuthChoice::Mldsa44,
            AuthChoice::Mldsa65,
        ] {
            for id in 1..=254 {
                assert_eq!(seed_bytes(id, auth), [id as u8; 32]);
            }
            if auth != AuthChoice::Classical {
                assert_eq!(seed_bytes(255, auth), [255; 32]);
            }
            let keys: BTreeSet<_> = (1..=4096).map(|id| seed_bytes(id, auth)).collect();
            assert_eq!(keys.len(), 4096);
            assert!(Account::new(255, 1328, auth).is_ok());
        }
    }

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
