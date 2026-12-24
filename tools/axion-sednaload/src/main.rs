//! CLI load generator for Sedna vs plain Giga A/B benchmarks.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use alloy_consensus::{SignableTransaction, TxEip1559};
use alloy_eips::eip2718::Encodable2718;
use alloy_primitives::{keccak256, Address, Bytes, Signature, TxKind, U256};
use axion_sedna::{LaneKey, Variant, MAX_EXPIRY_WINDOW};
use axion_sednaload::client::{
    block_number_rpc, build_rpc_client, derive_sigma, send_plain_tx_pooled, LaneEndpoint,
    SednaClient, SednaPlanConfig,
};
use clap::{Parser, ValueEnum};
use ed25519_dalek::SigningKey as EdSigningKey;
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

    /// Starting EVM nonce for the generated sender key.
    #[arg(long, default_value_t = 0)]
    start_nonce: u64,

    /// Gas limit per EVM transaction (and Sedna reservation).
    #[arg(long, default_value_t = 100_000)]
    gas_limit: u64,

    /// PIVOT-K bounty attached to each Sedna preheader.
    #[arg(long, default_value_t = 0)]
    bounty: u64,

    /// Expiry window in roads ahead of the observed head block.
    #[arg(long, default_value_t = 32)]
    expiry_window: u64,

    /// Consecutive misses before the adaptive ratchet excludes a lane.
    #[arg(long, default_value_t = 3)]
    max_misses: u32,

    /// Seed byte for deterministic sender keys and ratchet sampling.
    #[arg(long, default_value_t = 1)]
    seed: u8,

    /// Emit JSON summary instead of human-readable text.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Serialize)]
struct Summary {
    mode: &'static str,
    txs_requested: usize,
    txs_attempted: usize,
    txs_submitted: usize,
    bundles_sent: usize,
    bundles_accepted: usize,
    bundles_failed: usize,
    total_wire_bytes: usize,
    excluded_lanes: usize,
    elapsed_ms: u128,
    submission_tps: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    stop_reason: Option<String>,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    let endpoints = load_endpoints(&args)?;
    if endpoints.is_empty() {
        return Err("at least one --lane or --lanes-file endpoint is required".into());
    }
    if args.expiry_window == 0 || args.expiry_window > MAX_EXPIRY_WINDOW {
        return Err(format!(
            "--expiry-window must be in 1..={MAX_EXPIRY_WINDOW}, got {}",
            args.expiry_window
        )
        .into());
    }

    let evm_sk = SecpSigningKey::from_slice(&[args.seed.max(1); 32])?;
    let sedna_sk = EdSigningKey::from_bytes(&[args.seed.max(1); 32]);
    let timeout = Duration::from_secs(5);

    let mut txs_attempted = 0usize;
    let mut txs_submitted = 0usize;
    let mut bundles_sent = 0usize;
    let mut bundles_accepted = 0usize;
    let mut bundles_failed = 0usize;
    let mut total_wire_bytes = 0usize;
    let mut excluded_lanes = 0usize;
    let mut stop_reason: Option<String> = None;

    let start = match args.mode {
        Mode::Plain => {
            let clients: Vec<_> = endpoints
                .iter()
                .map(|ep| build_rpc_client(&ep.rpc_url, timeout))
                .collect::<Result<_, _>>()?;
            let start = Instant::now();
            for i in 0..args.count {
                txs_attempted += 1;
                let raw = sign_eip1559(
                    &evm_sk,
                    args.chain_id,
                    args.start_nonce + i as u64,
                    args.gas_limit,
                    args.payload_bytes,
                );
                total_wire_bytes = total_wire_bytes.saturating_add(raw.len());
                bundles_sent += 1;
                match send_plain_tx_pooled(&clients[i % clients.len()], &raw).await {
                    Ok(_) => {
                        txs_submitted += 1;
                        bundles_accepted += 1;
                    }
                    Err(_) => bundles_failed += 1,
                }
            }
            start
        }
        Mode::Sedna => {
            let head_url = endpoints[0].rpc_url.clone();
            let mut head = block_number_rpc(&head_url, timeout).await?;
            let mut last_head_refresh = Instant::now();
            let head_refresh_interval = if args.expiry_window <= 4 {
                Duration::ZERO
            } else {
                Duration::from_secs(2)
            };
            let variant = match args.variant {
                CodecChoice::Rateless => Variant::Rateless,
                CodecChoice::Mds => Variant::Mds,
            };
            let cfg = SednaPlanConfig {
                variant,
                epsilon: args.epsilon,
                gas_limit: args.gas_limit,
                bounty: args.bounty,
                expiry_window: args.expiry_window,
                max_misses: args.max_misses,
                ..Default::default()
            };
            let mut client = SednaClient::new(endpoints, [args.seed; 32], cfg)?;
            let initial_committee = client.eligible_count();
            let byz = args
                .byzantine
                .unwrap_or_else(|| initial_committee.saturating_sub(1) / 3);
            let start = Instant::now();

            for i in 0..args.count {
                if i > 0 && last_head_refresh.elapsed() >= head_refresh_interval {
                    match block_number_rpc(&head_url, timeout).await {
                        Ok(latest) => {
                            head = head.max(latest);
                            last_head_refresh = Instant::now();
                        }
                        Err(err) => {
                            stop_reason = Some(format!("head refresh failed: {err}"));
                            break;
                        }
                    }
                }
                let expiry = head.saturating_add(args.expiry_window);
                let nonce = args.start_nonce + i as u64;
                let raw = sign_eip1559(
                    &evm_sk,
                    args.chain_id,
                    nonce,
                    args.gas_limit,
                    args.payload_bytes,
                );
                let n = client.eligible_count();
                let Some(plan) = client.plan_for_payload(raw.len(), byz) else {
                    stop_reason = Some(format!(
                        "no certified plan for {n} eligible lanes (byzantine={byz})"
                    ));
                    break;
                };
                txs_attempted += 1;
                let sigma = derive_sigma(&sedna_sk, nonce, &raw);
                let report = client
                    .disseminate_round(&sedna_sk, &raw, nonce, expiry, sigma, &plan, 1)
                    .await?;
                bundles_sent += report.contacted.len();
                bundles_accepted += report.accepted.len();
                bundles_failed += report.failed.len();
                total_wire_bytes = total_wire_bytes.saturating_add(report.total_wire_bytes);
                if report.accepted.len() * plan.symbols_per_lane
                    >= usize::from(plan.decode_threshold)
                {
                    txs_submitted += 1;
                }
                let newly = client.observe_report(&report);
                excluded_lanes += newly.len();
            }
            start
        }
    };

    let elapsed = start.elapsed();
    let secs = elapsed.as_secs_f64().max(1e-9);
    let summary = Summary {
        mode: match args.mode {
            Mode::Sedna => "sedna",
            Mode::Plain => "plain",
        },
        txs_requested: args.count,
        txs_attempted,
        txs_submitted,
        bundles_sent,
        bundles_accepted,
        bundles_failed,
        total_wire_bytes,
        excluded_lanes,
        elapsed_ms: elapsed.as_millis(),
        submission_tps: txs_submitted as f64 / secs,
        stop_reason,
    };

    if args.json {
        println!("{}", serde_json::to_string_pretty(&summary)?);
    } else {
        print!(
            "mode={} txs={}/{}/{} bundles={}/{} (failed={}) wire={} B excluded={} elapsed={}ms submission_tps={:.1}",
            summary.mode,
            summary.txs_submitted,
            summary.txs_attempted,
            summary.txs_requested,
            summary.bundles_accepted,
            summary.bundles_sent,
            summary.bundles_failed,
            summary.total_wire_bytes,
            summary.excluded_lanes,
            summary.elapsed_ms,
            summary.submission_tps
        );
        if let Some(reason) = &summary.stop_reason {
            print!(" stop_reason=\"{reason}\"");
        }
        println!();
    }
    Ok(())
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

fn sign_eip1559(
    sk: &SecpSigningKey,
    chain_id: u64,
    nonce: u64,
    gas_limit: u64,
    calldata_len: usize,
) -> Vec<u8> {
    let tx = TxEip1559 {
        chain_id,
        nonce,
        gas_limit,
        max_fee_per_gas: 2_000_000_000,
        max_priority_fee_per_gas: 1_000_000_000,
        to: TxKind::Call(Address::repeat_byte(0xab)),
        value: U256::from(1),
        input: Bytes::from(vec![0x42u8; calldata_len]),
        ..Default::default()
    };
    let hash = keccak256(tx.encoded_for_signing());
    let (sig, rec) = sk.sign_prehash_recoverable(hash.as_slice()).unwrap();
    let alloy_sig = Signature::from_signature_and_parity(sig, rec.is_y_odd());
    tx.into_signed(alloy_sig).encoded_2718()
}
