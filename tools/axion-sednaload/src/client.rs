//! Multi-lane Sedna RPC dissemination client with planner and adaptive ratchet.

use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use axion_sedna::{
    build_bundles_from, plan_mds_with_gas, plan_rateless_compact, plan_rateless_with_gas, Bundle,
    LaneKey, SendParams, SenderRatchet, Variant, SIGMA_LEN,
};
use ed25519_dalek::SigningKey;
use jsonrpsee::core::client::ClientT;
use jsonrpsee::http_client::{HttpClient, HttpClientBuilder};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::task::JoinSet;

/// Mapping from a validator's full 32-byte Ed25519 `LaneKey` to its HTTP RPC URL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaneEndpoint {
    pub lane: LaneKey,
    pub rpc_url: String,
}

/// Parameters controlling Sedna planning, bundle signing, and repair rounds.
#[derive(Debug, Clone)]
pub struct SednaPlanConfig {
    pub variant: Variant,
    pub epsilon: f64,
    /// Fixed bid in wei per wire byte, or zero to quote at the observer gas price.
    pub fee_per_byte: u64,
    pub gas_limit: u64,
    pub bounty: u64,
    pub expiry_window: u64,
    pub max_misses: u32,
    pub max_repair_rounds: usize,
    /// When true, `send_with_repairs` feeds RPC-accepted tickets into the
    /// ratchet as a liveness fallback when on-chain ticket observation is
    /// unavailable.
    pub ratchet_on_rpc_ack: bool,
    pub poll_interval: Duration,
    pub rpc_timeout: Duration,
}

impl Default for SednaPlanConfig {
    fn default() -> Self {
        Self {
            variant: Variant::Rateless,
            epsilon: 1e-4,
            fee_per_byte: 0,
            gas_limit: 21_000,
            bounty: 0,
            expiry_window: 32,
            max_misses: 3,
            max_repair_rounds: 3,
            ratchet_on_rpc_ack: false,
            poll_interval: Duration::from_millis(500),
            rpc_timeout: Duration::from_secs(5),
        }
    }
}

/// Selected coding parameters for one dissemination round.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoundPlan {
    pub variant: Variant,
    pub lanes: usize,
    pub symbols_per_lane: usize,
    pub symbol_len: u16,
    pub decode_threshold: u16,
    pub total_bytes: usize,
}

/// The bid, expiry and signed payload fix the deposit address. Keep these
/// exact bundles intact while the funding transaction executes.
pub struct PreparedRound {
    tx_id: [u8; 32],
    bundles: Vec<Bundle>,
    deposit: u128,
}

impl PreparedRound {
    pub fn deposit(&self, chain_id: u64) -> ([u8; 20], u128) {
        (
            axion_sedna::fee_address(chain_id, &self.tx_id),
            self.deposit,
        )
    }

    /// Bundles in one round have the same number of disjoint rows.
    pub fn required_lanes(&self) -> usize {
        let bundle = &self.bundles[0];
        usize::from(bundle.header.pre.decode_threshold).div_ceil(bundle.symbols.len())
    }

    pub fn lanes(&self) -> impl Iterator<Item = LaneKey> + '_ {
        self.bundles.iter().map(|bundle| bundle.lane)
    }
}

/// Result of fanning out one round of Sedna bundles to `m` validator lanes.
#[derive(Debug, Clone)]
pub struct RoundReport {
    pub tx_id: [u8; 32],
    pub issued: Vec<Bundle>,
    pub contacted: Vec<LaneKey>,
    pub accepted: Vec<LaneKey>,
    pub failed: Vec<(LaneKey, String)>,
    pub total_wire_bytes: usize,
}

/// An in-flight fan-out. Dropping it cancels any outstanding RPC tasks.
#[must_use]
pub struct PendingRound {
    tasks: JoinSet<(LaneKey, Result<String, String>)>,
    report: RoundReport,
}

impl PendingRound {
    pub async fn finish(mut self) -> Result<RoundReport, String> {
        let report = &mut self.report;
        while let Some(joined) = self.tasks.join_next().await {
            match joined {
                Ok((lane, Ok(id))) if matches_hash(&id, &report.tx_id) => {
                    report.accepted.push(lane)
                }
                Ok((lane, Ok(_))) => report.failed.push((lane, "unexpected Sedna tx_id".into())),
                Ok((lane, Err(err))) => report.failed.push((lane, err)),
                Err(join_err) => return Err(format!("fanout task panicked: {join_err}")),
            }
        }
        report.accepted.sort_unstable();
        report.failed.sort_by_key(|(lane, _)| *lane);
        Ok(self.report)
    }
}

/// Result of disseminating a transaction across an initial round plus optional repairs.
#[derive(Debug, Clone)]
pub struct SendOutcome {
    pub tx_id: [u8; 32],
    pub rounds: Vec<RoundReport>,
    pub finalized: bool,
    pub excluded_lanes: Vec<LaneKey>,
    /// Populated when dissemination or repairs stopped early (e.g. exhausted
    /// eligible lanes, MDS symbol index cap >255, or a failed repair round).
    pub stop_reason: Option<String>,
}

// The remaining planner inputs are immutable for the life of the client.
#[derive(Clone, Copy, PartialEq, Eq)]
struct PlanKey {
    eligible: usize,
    payload_len: usize,
    byzantine: usize,
    fixed_symbol_grid: bool,
}

/// Client that plans coded symbols, fans bundles to validator lanes via
/// `sedna_sendBundle`, and ratchets non-responsive lanes across repair rounds.
pub struct SednaClient {
    endpoints: BTreeMap<LaneKey, HttpClient>,
    ratchet: SenderRatchet,
    config: SednaPlanConfig,
    fixed_symbol_grid: bool,
    last_plan: Mutex<Option<(PlanKey, RoundPlan)>>,
}

impl SednaClient {
    pub fn new(
        endpoints: Vec<LaneEndpoint>,
        seed: [u8; 32],
        config: SednaPlanConfig,
    ) -> Result<Self, String> {
        let mut map = BTreeMap::new();
        for ep in endpoints {
            let client = build_http(&ep.rpc_url, config.rpc_timeout)?;
            map.insert(ep.lane, client);
        }
        let committee: Vec<LaneKey> = map.keys().copied().collect();
        let ratchet = SenderRatchet::with_jitter_tolerance(&committee, seed, config.max_misses);
        Ok(Self {
            endpoints: map,
            ratchet,
            // Changing K can change the granularity of PIVOT-K payouts.
            // Fewer wire bytes can also raise the minimum bid per byte.
            fixed_symbol_grid: config.bounty != 0 || config.fee_per_byte != 0,
            last_plan: Mutex::new(None),
            config,
        })
    }

    /// Restrict rateless plans to the original power-of-two widths for A/B runs.
    pub fn with_fixed_symbol_grid(mut self) -> Self {
        self.fixed_symbol_grid = true;
        self
    }

    pub fn ratchet(&self) -> &SenderRatchet {
        &self.ratchet
    }

    pub fn eligible_count(&self) -> usize {
        self.ratchet.eligible().len()
    }

    /// Computes a certified coding plan for `payload_len` over the current
    /// eligible committee size with at most `byzantine` withholding lanes.
    pub fn plan_for_payload(&self, payload_len: usize, byzantine: usize) -> Option<RoundPlan> {
        let n = self.ratchet.eligible().len();
        if n == 0 || byzantine >= n {
            return None;
        }
        // Reuse only the coding dimensions. Lane sampling, quoting and
        // signing still happen separately for every prepared payload.
        let key = PlanKey {
            eligible: n,
            payload_len,
            byzantine,
            fixed_symbol_grid: self.fixed_symbol_grid,
        };
        let cached = *self
            .last_plan
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some((_, plan)) = cached.filter(|(k, _)| *k == key) {
            return Some(plan);
        }
        let plan = match self.config.variant {
            Variant::Rateless => {
                let planner = if self.fixed_symbol_grid {
                    plan_rateless_with_gas
                } else {
                    plan_rateless_compact
                };
                let p = planner(
                    n,
                    byzantine,
                    self.config.epsilon,
                    0.0,
                    0.05,
                    payload_len,
                    self.config.gas_limit,
                    &[64, 128, 256, 512, 1024],
                )?;
                RoundPlan {
                    variant: Variant::Rateless,
                    lanes: p.lanes,
                    symbols_per_lane: p.symbols_per_lane,
                    symbol_len: u16::try_from(p.symbol_len).ok()?,
                    decode_threshold: u16::try_from(p.decode_threshold).ok()?,
                    total_bytes: p.total_bytes,
                }
            }
            Variant::Mds => {
                let p = plan_mds_with_gas(
                    n,
                    byzantine,
                    self.config.epsilon,
                    payload_len,
                    self.config.gas_limit,
                )?;
                RoundPlan {
                    variant: Variant::Mds,
                    lanes: p.lanes,
                    symbols_per_lane: 1,
                    symbol_len: u16::try_from(p.share_bytes).ok()?,
                    decode_threshold: u16::try_from(p.threshold).ok()?,
                    total_bytes: p.total_bytes,
                }
            }
        };
        *self
            .last_plan
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some((key, plan));
        Some(plan)
    }

    /// Samples `plan.lanes` eligible lanes, encodes fresh bundles starting at
    /// `first_symbol_index` (1 for initial round; incremented by symbols sent
    /// on repair rounds for the same `tx_id`), and submits each bundle
    /// concurrently via its pooled `HttpClient`.
    ///
    /// A new quote can change the signed bid and deposit address. For manual
    /// repairs, use a fixed bid or pass the original gas price to
    /// [`Self::prepare_round`] and then call [`Self::submit_round`].
    #[allow(clippy::too_many_arguments)]
    pub async fn disseminate_round(
        &mut self,
        sk: &SigningKey,
        payload: &[u8],
        nonce: u64,
        expiry: u64,
        sigma: [u8; SIGMA_LEN],
        plan: &RoundPlan,
        first_symbol_index: u32,
    ) -> Result<RoundReport, String> {
        if first_symbol_index > 1 && self.config.fee_per_byte == 0 {
            return Err(
                "for repairs use prepare_round with the original gas price, then submit_round"
                    .into(),
            );
        }
        let gas_price = self.gas_price().await?;
        let prepared = self.prepare_round(
            sk,
            payload,
            nonce,
            expiry,
            sigma,
            plan,
            first_symbol_index,
            gas_price,
        )?;
        self.submit_round(prepared).await
    }

    async fn gas_price(&self) -> Result<u128, String> {
        let mut last_error = "no eligible lanes".to_string();
        for lane in self.ratchet.eligible() {
            match gas_price_rpc(&self.endpoints[lane]).await {
                Ok(price) => return Ok(price),
                Err(err) => last_error = err,
            }
        }
        Err(format!("eth_gasPrice failed ({last_error})"))
    }

    /// Sample, quote and sign exactly once, before transferring any funds.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_round(
        &mut self,
        sk: &SigningKey,
        payload: &[u8],
        nonce: u64,
        expiry: u64,
        sigma: [u8; SIGMA_LEN],
        plan: &RoundPlan,
        first_symbol_index: u32,
        gas_price: u128,
    ) -> Result<PreparedRound, String> {
        let lanes = self.ratchet.sample_lanes(plan.lanes);
        if lanes.is_empty() {
            return Err("no eligible lanes".into());
        }
        let mut params = SendParams {
            variant: plan.variant,
            nonce,
            expiry,
            fee_per_byte: self.config.fee_per_byte,
            gas_limit: self.config.gas_limit,
            bounty: self.config.bounty,
            symbol_len: plan.symbol_len,
            decode_threshold: plan.decode_threshold,
            symbols_per_lane: plan.symbols_per_lane,
            lanes: &lanes,
            sigma,
        };
        let minimum = params
            .minimum_fee_per_byte(payload.len(), gas_price)
            .ok_or("Sedna bid does not fit in u64")?;
        if params.fee_per_byte == 0 {
            params.fee_per_byte = minimum;
        } else if params.fee_per_byte < minimum {
            return Err(format!(
                "Sedna bid below quoted minimum of {minimum} wei per byte"
            ));
        }
        let (tx_id, bundles) = build_bundles_from(sk, &params, payload, first_symbol_index)
            .map_err(|e| format!("build_bundles_from failed: {e}"))?;

        let deposit = bundles
            .iter()
            .try_fold(0u128, |sum, b| sum.checked_add(b.fee(gas_price)?))
            .ok_or("invalid or overflowing Sedna deposit")?;
        Ok(PreparedRound {
            tx_id,
            bundles,
            deposit,
        })
    }

    /// Submit a previously funded round without sampling or signing again.
    pub async fn submit_round(&self, prepared: PreparedRound) -> Result<RoundReport, String> {
        self.submit_where(prepared, |_| true).await
    }

    /// Include skipped lanes in the failure report for the optional RPC ratchet,
    /// but count only transmitted bundles in contacted lanes and wire bytes.
    pub async fn submit_where(
        &self,
        prepared: PreparedRound,
        ready: impl Fn(&LaneKey) -> bool,
    ) -> Result<RoundReport, String> {
        self.start_submission(prepared, ready)?.finish().await
    }

    /// Start the lane RPCs immediately. The caller can overlap independent
    /// funded payloads and still apply ratchet reports in submission order.
    pub fn start_submission(
        &self,
        prepared: PreparedRound,
        ready: impl Fn(&LaneKey) -> bool,
    ) -> Result<PendingRound, String> {
        let PreparedRound { tx_id, bundles, .. } = prepared;
        let mut contacted = Vec::new();
        let mut failed = Vec::new();
        let mut total_wire_bytes = 0usize;
        let mut tasks = JoinSet::new();

        for bundle in &bundles {
            let lane = bundle.lane;
            if !ready(&lane) {
                failed.push((lane, "deposit not observed on lane".into()));
                continue;
            }
            contacted.push(lane);
            let raw = bundle.encode();
            total_wire_bytes = total_wire_bytes.saturating_add(raw.len());
            let rpc =
                self.endpoints.get(&lane).cloned().ok_or_else(|| {
                    format!("missing RPC endpoint for lane {}", hex::encode(lane))
                })?;
            tasks.spawn(async move {
                let hex_bundle = format!("0x{}", hex::encode(&raw));
                let res = rpc
                    .request::<String, _>("sedna_sendBundle", [hex_bundle])
                    .await
                    .map_err(|e| e.to_string());
                (lane, res)
            });
        }

        Ok(PendingRound {
            tasks,
            report: RoundReport {
                tx_id,
                issued: bundles,
                contacted,
                accepted: Vec::new(),
                failed,
                total_wire_bytes,
            },
        })
    }

    /// Feeds observed redemptions into the Section 7 adaptive sender ratchet
    /// and returns any newly excluded lanes.
    pub fn observe_and_ratchet(
        &mut self,
        issued: &[Bundle],
        finalized: &[(LaneKey, &[u8])],
    ) -> Vec<LaneKey> {
        self.ratchet.observe_finalized(issued, finalized)
    }

    /// RPC-level liveness fallback that treats RPC-accepted tickets from
    /// `report` as redeemed when on-chain lane-bundle inspection is unavailable.
    pub fn observe_report(&mut self, report: &RoundReport) -> Vec<LaneKey> {
        let accepted_wire: Vec<(LaneKey, Vec<u8>)> = report
            .issued
            .iter()
            .filter(|b| report.accepted.binary_search(&b.lane).is_ok())
            .map(|b| (b.lane, b.encode()))
            .collect();
        let accepted_refs: Vec<(LaneKey, &[u8])> = accepted_wire
            .iter()
            .map(|(lane, raw)| (*lane, raw.as_slice()))
            .collect();
        self.observe_and_ratchet(&report.issued, &accepted_refs)
    }

    /// Disseminates `payload` and, if `observer_rpc` and `evm_tx_hash` are
    /// provided, polls `eth_getTransactionReceipt` between rounds and issues
    /// up to `config.max_repair_rounds` ratcheted repair rounds until finalized.
    #[allow(clippy::too_many_arguments)]
    pub async fn send_with_repairs(
        &mut self,
        sk: &SigningKey,
        payload: &[u8],
        nonce: u64,
        expiry: u64,
        plan: &RoundPlan,
        observer_rpc: Option<&str>,
        evm_tx_hash: Option<[u8; 32]>,
    ) -> Result<SendOutcome, String> {
        let sigma = derive_sigma(sk, nonce, payload);
        let mut rounds = Vec::new();
        let mut excluded_lanes = Vec::new();
        let mut finalized = false;
        let mut stop_reason = None;

        // A new bid would change the tx_id and strand the first deposit.
        let gas_price = self.gas_price().await?;
        let total_attempts = 1 + self.config.max_repair_rounds;
        let mut next_j = 1u32;
        for attempt in 0..total_attempts {
            let eligible = self.eligible_count();
            if eligible == 0 {
                stop_reason = Some("no eligible lanes remaining".to_string());
                break;
            }
            let round_symbols = plan
                .lanes
                .min(eligible)
                .saturating_mul(plan.symbols_per_lane);
            if plan.variant == Variant::Mds
                && attempt > 0
                && next_j
                    .saturating_add(u32::try_from(round_symbols).unwrap_or(u32::MAX))
                    .saturating_sub(1)
                    > u32::from(u8::MAX)
            {
                stop_reason = Some(format!(
                    "mds symbol index range exhausted at next_j={next_j} (need {round_symbols}, max 255)"
                ));
                break;
            }
            let round =
                self.prepare_round(sk, payload, nonce, expiry, sigma, plan, next_j, gas_price);
            let result = match round {
                Ok(prepared) => self.submit_round(prepared).await,
                Err(err) => Err(err),
            };
            let report = match result {
                Ok(report) => report,
                Err(err) if attempt > 0 => {
                    stop_reason = Some(err);
                    break;
                }
                Err(err) => return Err(err),
            };
            let emitted =
                u32::try_from(report.contacted.len() * plan.symbols_per_lane).unwrap_or(u32::MAX);
            next_j = next_j.saturating_add(emitted);
            if self.config.ratchet_on_rpc_ack {
                let newly_excluded = self.observe_report(&report);
                excluded_lanes.extend(newly_excluded);
            }
            rounds.push(report);

            if let (Some(url), Some(hash)) = (observer_rpc, evm_tx_hash) {
                tokio::time::sleep(self.config.poll_interval).await;
                match tx_receipt_status(url, hash, self.config.rpc_timeout).await {
                    Ok(Some(success)) => {
                        finalized = true;
                        if !success {
                            stop_reason = Some("EVM transaction reverted".into());
                        }
                        break;
                    }
                    Ok(None) => {}
                    Err(err) => {
                        stop_reason = Some(format!("observer receipt check failed: {err}"));
                        break;
                    }
                }
            } else if attempt == 0 {
                break;
            }
        }

        let tx_id = rounds.first().map(|r| r.tx_id).unwrap_or([0u8; 32]);
        Ok(SendOutcome {
            tx_id,
            rounds,
            finalized,
            excluded_lanes,
            stop_reason,
        })
    }
}

/// Derives deterministic, secret-keyed commitment randomness `sigma` per
/// `(sk, nonce, payload)` so repair rounds reproduce the same `tx_id` while
/// preserving commitment hiding before decode.
pub fn derive_sigma(sk: &SigningKey, nonce: u64, payload: &[u8]) -> [u8; SIGMA_LEN] {
    let mut h = Sha256::new();
    h.update(b"sedna/v1/sigma");
    h.update(sk.to_bytes());
    h.update(nonce.to_be_bytes());
    h.update(payload);
    h.finalize().into()
}

/// Builds a pooled `HttpClient` for reuse across plain-mode A/B submissions.
pub fn build_rpc_client(url: &str, timeout: Duration) -> Result<HttpClient, String> {
    build_http(url, timeout)
}

/// Sends a plain signed EIP-2718 transaction over a pooled `HttpClient`.
pub async fn send_plain_tx_pooled(client: &HttpClient, raw: &[u8]) -> Result<String, String> {
    let hex_tx = format!("0x{}", hex::encode(raw));
    client
        .request::<String, _>("eth_sendRawTransaction", [hex_tx])
        .await
        .map_err(|e| e.to_string())
}

/// Sends a single encoded Sedna bundle to `url` via `sedna_sendBundle`.
pub async fn send_bundle_rpc(url: &str, raw: &[u8], timeout: Duration) -> Result<String, String> {
    let client = build_http(url, timeout)?;
    let hex_bundle = format!("0x{}", hex::encode(raw));
    client
        .request::<String, _>("sedna_sendBundle", [hex_bundle])
        .await
        .map_err(|e| e.to_string())
}

/// Sends a plain signed EIP-2718 transaction to `url` via `eth_sendRawTransaction`
/// (used by `--mode plain` for apples-to-apples A/B benchmarks).
pub async fn send_plain_tx_rpc(url: &str, raw: &[u8], timeout: Duration) -> Result<String, String> {
    let client = build_http(url, timeout)?;
    let hex_tx = format!("0x{}", hex::encode(raw));
    client
        .request::<String, _>("eth_sendRawTransaction", [hex_tx])
        .await
        .map_err(|e| e.to_string())
}

/// Queries `eth_blockNumber` on `url` and returns the current height.
pub async fn block_number_rpc(url: &str, timeout: Duration) -> Result<u64, String> {
    let client = build_http(url, timeout)?;
    let hex_num: String = client
        .request("eth_blockNumber", jsonrpsee::rpc_params![])
        .await
        .map_err(|e| e.to_string())?;
    let trimmed = hex_num.strip_prefix("0x").unwrap_or(&hex_num);
    u64::from_str_radix(trimmed, 16).map_err(|e| e.to_string())
}

/// Queries `eth_getTransactionReceipt` on `url`; returns `Ok(Some(true))` if mined with status 0x1.
pub async fn tx_receipt_status(
    url: &str,
    tx_hash: [u8; 32],
    timeout: Duration,
) -> Result<Option<bool>, String> {
    let client = build_http(url, timeout)?;
    receipt_status_pooled(&client, tx_hash).await
}

fn matches_hash(encoded: &str, hash: &[u8; 32]) -> bool {
    encoded
        .strip_prefix("0x")
        .is_some_and(|s| s.eq_ignore_ascii_case(&hex::encode(hash)))
}

/// Axion quotes the scheduled admission price with headroom.
pub async fn gas_price_rpc(client: &HttpClient) -> Result<u128, String> {
    let price: String = client
        .request("eth_gasPrice", jsonrpsee::rpc_params![])
        .await
        .map_err(|err| err.to_string())?;
    u128::from_str_radix(price.trim_start_matches("0x"), 16).map_err(|err| err.to_string())
}

/// A pending receipt is distinct from a revert or a malformed RPC response.
pub async fn receipt_status_pooled(
    client: &HttpClient,
    tx_hash: [u8; 32],
) -> Result<Option<bool>, String> {
    let hash_hex = format!("0x{}", hex::encode(tx_hash));
    let receipt: Value = client
        .request("eth_getTransactionReceipt", [hash_hex])
        .await
        .map_err(|e| e.to_string())?;
    if receipt.is_null() {
        return Ok(None);
    }
    if !receipt["transactionHash"]
        .as_str()
        .is_some_and(|s| matches_hash(s, &tx_hash))
    {
        return Err("receipt transaction hash mismatch".into());
    }
    match receipt["status"].as_str() {
        Some("0x1") => Ok(Some(true)),
        Some("0x0") => Ok(Some(false)),
        _ => Err("missing or invalid receipt status".into()),
    }
}

fn build_http(url: &str, timeout: Duration) -> Result<HttpClient, String> {
    HttpClientBuilder::default()
        .request_timeout(timeout)
        .build(url)
        .map_err(|e| e.to_string())
}

/// Convenience helper for encoding a bundle directly in tests or callers.
pub fn encode_bundle_hex(bundle: &Bundle) -> String {
    format!("0x{}", hex::encode(bundle.encode()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use axion_sedna::Bundle;

    type SeenIndices = Arc<Mutex<Vec<Vec<u32>>>>;

    fn spawn_mock_rpc(
        accept: bool,
        receipt_after_hits: usize,
        max_requests: usize,
    ) -> (String, Arc<AtomicUsize>, SeenIndices) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = hits.clone();
        let seen_indices: Arc<Mutex<Vec<Vec<u32>>>> = Arc::new(Mutex::new(Vec::new()));
        let seen_bg = Arc::clone(&seen_indices);
        std::thread::spawn(move || {
            for _ in 0..max_requests {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut content_len = 0usize;
                for line in reader.by_ref().lines() {
                    let line = line.unwrap();
                    if line.is_empty() {
                        break;
                    }
                    if let Some(len) = line.to_lowercase().strip_prefix("content-length:") {
                        content_len = len.trim().parse().unwrap();
                    }
                }
                let mut body = vec![0u8; content_len];
                reader.read_exact(&mut body).unwrap();
                let req: Value = serde_json::from_slice(&body).unwrap();
                let id = req.get("id").cloned().unwrap_or(Value::from(1));
                let method = req.get("method").and_then(Value::as_str).unwrap_or("");
                let reply = match method {
                    "eth_gasPrice" if !accept => serde_json::json!({
                        "jsonrpc": "2.0", "id": id, "error": {"code": -32000, "message": "no quote"}
                    }),
                    "eth_gasPrice" => serde_json::json!({"jsonrpc": "2.0", "id": id, "result": "0x1"}),
                    "eth_getTransactionReceipt" => {
                        if hits_bg.load(Ordering::SeqCst) >= receipt_after_hits {
                            serde_json::json!({"jsonrpc": "2.0", "id": id, "result": {"transactionHash": req["params"][0], "status": "0x1"}})
                        } else {
                            serde_json::json!({"jsonrpc": "2.0", "id": id, "result": null})
                        }
                    }
                    _ => {
                        hits_bg.fetch_add(1, Ordering::SeqCst);
                        let mut tx_id = String::new();
                        if let Some(hex_str) = req
                            .get("params")
                            .and_then(|p| p.get(0))
                            .and_then(Value::as_str)
                        {
                            let raw = hex::decode(hex_str.trim_start_matches("0x")).unwrap();
                            let bundle = Bundle::decode(&raw).unwrap();
                            tx_id = format!("0x{}", hex::encode(bundle.tx_id));
                            let idxs: Vec<u32> = bundle.symbols.iter().map(|s| s.0).collect();
                            seen_bg.lock().unwrap().push(idxs);
                        }
                        if accept {
                            serde_json::json!({"jsonrpc": "2.0", "id": id, "result": tx_id})
                        } else {
                            serde_json::json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "error": {"code": -32000, "message": "withheld"}
                            })
                        }
                    }
                }
                .to_string();
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{reply}",
                    reply.len()
                );
            }
        });
        (format!("http://{addr}"), hits, seen_indices)
    }

    #[tokio::test]
    async fn gas_quote_falls_back_only_to_eligible_lanes() {
        let endpoints = [false, true]
            .into_iter()
            .enumerate()
            .map(|(i, accept)| LaneEndpoint {
                lane: [i as u8; 32],
                rpc_url: spawn_mock_rpc(accept, 0, 2).0,
            })
            .collect();
        let mut client = SednaClient::new(endpoints, [1; 32], Default::default()).unwrap();
        assert_eq!(client.gas_price().await.unwrap(), 1);
        // Once the second lane is ineligible its quote cannot rescue the first.
        client.ratchet = SenderRatchet::new(&[[0; 32]], [1; 32]);
        let err = client.gas_price().await.unwrap_err();
        assert!(err.contains("no quote"), "{err}");
        client.ratchet = SenderRatchet::new(&[[1; 32]], [1; 32]);
        assert_eq!(client.gas_price().await.unwrap(), 1);
    }

    #[test]
    fn compact_default_respects_fixed_bids_bounties_and_comparisons() {
        let client = |bounty, fee_per_byte| {
            let endpoints = (0..5)
                .map(|i| LaneEndpoint {
                    lane: [i; 32],
                    rpc_url: "http://127.0.0.1:9000".to_string(),
                })
                .collect();
            let config = SednaPlanConfig {
                gas_limit: 250_000,
                bounty,
                fee_per_byte,
                ..Default::default()
            };
            SednaClient::new(endpoints, [1; 32], config).unwrap()
        };
        let auto = client(0, 0);
        let plan = auto.plan_for_payload(3382, 1).unwrap();
        assert_eq!((plan.symbols_per_lane, plan.total_bytes), (1, 6028));
        let fixed = auto.with_fixed_symbol_grid().plan_for_payload(3382, 1);
        assert_eq!(fixed, client(1000, 0).plan_for_payload(3382, 1));
        assert_eq!(fixed, client(0, 70).plan_for_payload(3382, 1));
        assert_eq!(fixed.unwrap().symbols_per_lane, 19);
    }

    #[test]
    fn repeated_plans_track_payload_length_fault_bound_and_exclusions() {
        let endpoints = (0..5)
            .map(|i| LaneEndpoint {
                lane: [i; 32],
                rpc_url: "http://127.0.0.1:9000".into(),
            })
            .collect();
        let config = SednaPlanConfig {
            gas_limit: 250_000,
            max_misses: 1,
            ..Default::default()
        };
        let mut client = SednaClient::new(endpoints, [1; 32], config).unwrap();
        let short = client.plan_for_payload(3382, 1).unwrap();
        assert_eq!(client.plan_for_payload(3382, 1), Some(short));
        assert_eq!(short.lanes, 4);
        assert_eq!(client.plan_for_payload(3382, 4).unwrap().lanes, 5);
        assert_eq!(client.plan_for_payload(3382, 1), Some(short));

        let payload = vec![0x42; 4408];
        let plan = client.plan_for_payload(payload.len(), 1).unwrap();
        assert_eq!(plan.lanes, 5);
        assert_eq!(client.ratchet().round(), 0);
        let key = SigningKey::from_bytes(&[7; 32]);
        let round = client
            .prepare_round(&key, &payload, 0, 32, [0; SIGMA_LEN], &plan, 1, 1)
            .unwrap();
        client.observe_and_ratchet(&round.bundles[..1], &[]);
        assert_eq!(client.eligible_count(), 4);
        assert_eq!(client.plan_for_payload(payload.len(), 1).unwrap().lanes, 4);
        assert_eq!(client.ratchet().round(), 1);
    }

    #[test]
    fn planner_produces_valid_round_plans_for_both_variants() {
        let eps: Vec<LaneEndpoint> = (0..40u8)
            .map(|i| LaneEndpoint {
                lane: [i; 32],
                rpc_url: format!("http://127.0.0.1:{}", 9000 + u16::from(i)),
            })
            .collect();
        for variant in [Variant::Rateless, Variant::Mds] {
            let cfg = SednaPlanConfig {
                variant,
                ..Default::default()
            };
            let client = SednaClient::new(eps.clone(), [1; 32], cfg).unwrap();
            let plan = client.plan_for_payload(4096, 13).expect("certified plan");
            assert!(plan.lanes >= 1 && plan.lanes <= 40);
            assert!(plan.symbol_len >= axion_sedna::MIN_SYMBOL_LEN);
            assert!(plan.decode_threshold >= 1);
        }
    }

    #[tokio::test]
    async fn send_with_repairs_ratchets_failing_lane_and_uses_disjoint_indices() {
        // 3 honest lanes + 1 withholding lane; receipt confirms after round 2.
        let (url0, hits0, idx0) = spawn_mock_rpc(true, 2, 6);
        let (url1, hits1, idx1) = spawn_mock_rpc(true, 2, 4);
        let (url2, hits2, idx2) = spawn_mock_rpc(true, 2, 4);
        let (url3, hits3, _idx3) = spawn_mock_rpc(false, 2, 4);

        let lanes = [[1u8; 32], [2u8; 32], [3u8; 32], [4u8; 32]];
        let observer = url0.clone();
        let eps = vec![
            LaneEndpoint {
                lane: lanes[0],
                rpc_url: url0,
            },
            LaneEndpoint {
                lane: lanes[1],
                rpc_url: url1,
            },
            LaneEndpoint {
                lane: lanes[2],
                rpc_url: url2,
            },
            LaneEndpoint {
                lane: lanes[3],
                rpc_url: url3,
            },
        ];

        let cfg = SednaPlanConfig {
            max_misses: 1,
            max_repair_rounds: 3,
            ratchet_on_rpc_ack: true,
            poll_interval: Duration::from_millis(5),
            ..Default::default()
        };
        let mut client = SednaClient::new(eps, [0x77; 32], cfg).unwrap();
        let sk = SigningKey::from_bytes(&[11u8; 32]);
        let payload = vec![0xab; 256];
        let plan = RoundPlan {
            variant: Variant::Rateless,
            lanes: 4,
            symbols_per_lane: 2,
            symbol_len: 64,
            decode_threshold: 6,
            total_bytes: 0,
        };

        let out = client
            .send_with_repairs(
                &sk,
                &payload,
                1,
                50,
                &plan,
                Some(&observer),
                Some([0x55; 32]),
            )
            .await
            .unwrap();
        assert!(out.finalized);
        assert_eq!(out.rounds.len(), 2);
        assert_eq!(out.rounds[0].tx_id, out.rounds[1].tx_id);
        assert_eq!(out.excluded_lanes, vec![lanes[3]]);
        assert_eq!(out.rounds[1].contacted.len(), 3);
        assert!(out.rounds[1].failed.is_empty());

        // A manual continuation must not obtain a fresh bid for this ID.
        let sigma = derive_sigma(&sk, 1, &payload);
        let err = client
            .disseminate_round(&sk, &payload, 1, 50, sigma, &plan, 15)
            .await
            .unwrap_err();
        assert!(err.contains("original gas price"));

        // Every honest lane received 2 bundles with strictly disjoint symbol indices.
        for seen in [&idx0, &idx1, &idx2] {
            let guard = seen.lock().unwrap();
            assert_eq!(guard.len(), 2);
            assert!(
                guard[1][0] > guard[0][1],
                "repair indices must advance: {guard:?}"
            );
        }
        assert_eq!(hits0.load(Ordering::SeqCst), 2);
        assert_eq!(hits1.load(Ordering::SeqCst), 2);
        assert_eq!(hits2.load(Ordering::SeqCst), 2);
        assert_eq!(hits3.load(Ordering::SeqCst), 1);
        assert!(out.stop_reason.is_none());
    }

    #[tokio::test]
    async fn send_with_repairs_reports_mds_index_exhaustion() {
        let (url, _hits, _idx) = spawn_mock_rpc(true, usize::MAX, 200);
        let eps: Vec<LaneEndpoint> = (0..130u8)
            .map(|i| LaneEndpoint {
                lane: [i; 32],
                rpc_url: url.clone(),
            })
            .collect();
        let cfg = SednaPlanConfig {
            variant: Variant::Mds,
            max_repair_rounds: 2,
            poll_interval: Duration::from_millis(1),
            ..Default::default()
        };
        let mut client = SednaClient::new(eps, [0x22; 32], cfg).unwrap();
        let sk = SigningKey::from_bytes(&[12u8; 32]);
        let payload = vec![0xcd; 256];
        let plan = RoundPlan {
            variant: Variant::Mds,
            lanes: 130,
            symbols_per_lane: 1,
            symbol_len: 64,
            decode_threshold: 5,
            total_bytes: 0,
        };

        let out = client
            .send_with_repairs(&sk, &payload, 1, 50, &plan, Some(&url), Some([0x99; 32]))
            .await
            .unwrap();
        assert!(!out.finalized);
        assert_eq!(out.rounds.len(), 1);
        assert!(
            out.stop_reason
                .as_deref()
                .is_some_and(|r| r.contains("mds symbol index range exhausted")),
            "expected MDS exhaustion stop_reason, got {:?}",
            out.stop_reason
        );
    }
}
