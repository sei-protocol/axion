//! Multi-lane Sedna RPC dissemination client with planner and adaptive ratchet.

use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use axion_sedna::{
    build_bundles_from, plan_mds_with_gas, plan_rateless_first_round_with_wire_budget,
    plan_rateless_with_gas, Bundle, LaneKey, SendParams, SenderRatchet, Variant, SIGMA_LEN,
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
    /// Use one signed root per round with an authentication path on each lane.
    pub round_proofs: bool,
    /// Additional wire bytes allowed for less first-round reconstruction work
    /// on flexible, zero-bounty rateless sends, as a percentage of the trimmed seed.
    pub extra_wire_percent: u8,
    pub epsilon: f64,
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
            round_proofs: false,
            extra_wire_percent: axion_sedna::DEFAULT_EXTRA_WIRE_PERCENT,
            epsilon: 1e-4,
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

/// Signed shards for one coded payload, ready for submission.
pub struct PreparedRound {
    tx_id: [u8; 32],
    bundles: Vec<Bundle>,
}

impl PreparedRound {
    /// Consume the signed round for a custom transport or local benchmark.
    pub fn into_bundles(self) -> Vec<Bundle> {
        self.bundles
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

impl RoundReport {
    /// Keep just the per-lane observations when earlier requests are pending.
    pub fn rpc_results(&self) -> Vec<(LaneKey, bool)> {
        self.issued
            .iter()
            .map(|b| (b.lane, self.accepted.binary_search(&b.lane).is_ok()))
            .collect()
    }
}

const PAGE_BYTES: usize = 1 << 20;
type Reply = (Option<String>, Option<String>);
type PageResult = (LaneKey, Vec<usize>, Result<Vec<Reply>, String>);

/// One ready-to-dispatch request. Keep the report index alongside each wire
/// because two payloads can sample different sets of validators.
struct ShardPage {
    lane: LaneKey,
    rpc: HttpClient,
    indices: Vec<usize>,
    params: Vec<String>,
    bytes: usize,
}

/// Per-validator requests indexed by payload, even when rounds sample different lanes.
#[must_use]
pub struct PendingBatch {
    tasks: JoinSet<PageResult>,
    reports: Vec<RoundReport>,
}

impl PendingBatch {
    pub async fn finish(mut self) -> Result<(Vec<RoundReport>, usize), String> {
        let calls = self.tasks.len();
        while let Some(joined) = self.tasks.join_next().await {
            let (lane, indices, result) =
                joined.map_err(|e| format!("fanout task panicked: {e}"))?;
            let result = result.and_then(|rows| {
                if rows.len() == indices.len() {
                    Ok(rows)
                } else {
                    Err("unexpected Sedna batch response length".to_string())
                }
            });
            match result {
                Err(err) => {
                    for index in indices {
                        self.reports[index].failed.push((lane, err.clone()));
                    }
                }
                Ok(rows) => {
                    for (index, row) in indices.into_iter().zip(rows) {
                        let report = &mut self.reports[index];
                        match row {
                            (Some(id), None) if matches_hash(&id, &report.tx_id) => {
                                report.accepted.push(lane)
                            }
                            (None, Some(err)) => report.failed.push((lane, err)),
                            _ => report
                                .failed
                                .push((lane, "unexpected Sedna tx_id or status".into())),
                        }
                    }
                }
            }
        }
        for report in &mut self.reports {
            report.accepted.sort_unstable();
            report.failed.sort_by_key(|(lane, _)| *lane);
        }
        Ok((self.reports, calls))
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
    gas_limit: u64,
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
        if config.extra_wire_percent > axion_sedna::MAX_EXTRA_WIRE_PERCENT {
            return Err(format!(
                "extra wire allowance exceeds {}%",
                axion_sedna::MAX_EXTRA_WIRE_PERCENT
            ));
        }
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
            fixed_symbol_grid: config.bounty != 0,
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
        self.plan_for_reservation(payload_len, byzantine, self.config.gas_limit)
    }

    /// The preheader reserves the sum of all member gas limits.
    pub fn plan_for_reservation(
        &self,
        payload_len: usize,
        byzantine: usize,
        gas_limit: u64,
    ) -> Option<RoundPlan> {
        let n = self.ratchet.eligible().len();
        if n == 0 || byzantine >= n {
            return None;
        }
        // Reuse only the coding dimensions. Lane sampling and
        // signing still happen separately for every prepared payload.
        let key = PlanKey {
            eligible: n,
            gas_limit,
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
        let mut plan = match self.config.variant {
            Variant::Rateless => {
                let p = if self.fixed_symbol_grid {
                    plan_rateless_with_gas(
                        n,
                        byzantine,
                        self.config.epsilon,
                        0.0,
                        0.05,
                        payload_len,
                        gas_limit,
                        &[64, 128, 256, 512, 1024],
                    )
                } else {
                    plan_rateless_first_round_with_wire_budget(
                        n,
                        byzantine,
                        self.config.epsilon,
                        payload_len,
                        gas_limit,
                        if payload_len > 8192 {
                            &[64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768]
                        } else {
                            &[64, 128, 256, 512, 1024]
                        },
                        self.config.extra_wire_percent,
                    )
                }?;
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
                let p =
                    plan_mds_with_gas(n, byzantine, self.config.epsilon, payload_len, gas_limit)?;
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
        if self.config.round_proofs && plan.lanes >= 3 {
            let extra = axion_sedna::round_proof_overhead(plan.lanes)?;
            plan.total_bytes += plan.lanes * extra;
            if plan.total_bytes / plan.lanes > axion_sedna::bundle::MAX_BUNDLE_LEN {
                return None;
            }
        }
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
        let prepared = self.prepare_round(
            sk,
            payload,
            nonce,
            expiry,
            sigma,
            plan,
            first_symbol_index,
            self.config.gas_limit,
        )?;
        self.submit_round(prepared).await
    }

    /// Encode and sign an ordinary payload or a bounded microbatch.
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
        gas_limit: u64,
    ) -> Result<PreparedRound, String> {
        let lanes = self.ratchet.sample_lanes(plan.lanes);
        if lanes.is_empty() {
            return Err("no eligible lanes".into());
        }
        let params = SendParams {
            variant: plan.variant,
            nonce,
            expiry,
            fee_per_byte: 0,
            gas_limit,
            bounty: self.config.bounty,
            symbol_len: plan.symbol_len,
            decode_threshold: plan.decode_threshold,
            symbols_per_lane: plan.symbols_per_lane,
            lanes: &lanes,
            sigma,
        };
        let build = if self.config.round_proofs && lanes.len() >= 3 {
            axion_sedna::build_round_bundles_from
        } else {
            build_bundles_from
        };
        let (tx_id, bundles) = build(sk, &params, payload, first_symbol_index)
            .map_err(|e| format!("build_bundles_from failed: {e}"))?;

        Ok(PreparedRound { tx_id, bundles })
    }

    pub async fn submit_round(&self, prepared: PreparedRound) -> Result<RoundReport, String> {
        let (mut reports, _) = self.start_batch(vec![prepared], false)?.finish().await?;
        Ok(reports.remove(0))
    }

    /// Each request holds at most 64 wires and 1 MiB of decoded shard data.
    pub fn start_batch(
        &self,
        rounds: Vec<PreparedRound>,
        batch_rpc: bool,
    ) -> Result<PendingBatch, String> {
        if !(1..=64).contains(&rounds.len()) || (!batch_rpc && rounds.len() != 1) {
            return Err("invalid Sedna shard batch size".into());
        }
        // A lane must not get a head start while the sender is still encoding
        // other lanes' pages. Validate and hex-encode everything before the
        // first spawn, then let all requests proceed without waiting on replies.
        let (reports, pages) = self.stage_pages(rounds)?;
        let mut tasks = JoinSet::new();
        for page in pages {
            tasks.spawn(async move {
                let result = if batch_rpc {
                    page.rpc
                        .request::<Vec<Reply>, _>("sedna_sendBundles", [page.params])
                        .await
                } else {
                    page.rpc
                        .request::<String, _>("sedna_sendBundle", page.params)
                        .await
                        .map(|id| vec![(Some(id), None)])
                };
                (page.lane, page.indices, result.map_err(|e| e.to_string()))
            });
        }
        Ok(PendingBatch { tasks, reports })
    }

    fn stage_pages(
        &self,
        rounds: Vec<PreparedRound>,
    ) -> Result<(Vec<RoundReport>, Vec<ShardPage>), String> {
        let mut reports = Vec::with_capacity(rounds.len());
        let mut pages = Vec::<ShardPage>::new();
        // Allocate pages in sampled order. Fill each lane's current page in
        // place without retaining a second wire copy.
        let mut current = BTreeMap::<LaneKey, usize>::new();
        for (index, PreparedRound { tx_id, bundles }) in rounds.into_iter().enumerate() {
            let mut contacted = Vec::with_capacity(bundles.len());
            let mut total_wire_bytes = 0;
            for bundle in &bundles {
                let wire = bundle.encode();
                if wire.len() > PAGE_BYTES {
                    return Err("Sedna wire exceeds RPC size limit".into());
                }
                let lane = bundle.lane;
                let slot = match current.get(&lane) {
                    Some(&slot) if pages[slot].bytes + wire.len() <= PAGE_BYTES => slot,
                    _ => {
                        let rpc = self
                            .endpoints
                            .get(&lane)
                            .ok_or("missing Sedna lane endpoint")?;
                        let slot = pages.len();
                        pages.push(ShardPage {
                            lane,
                            rpc: rpc.clone(),
                            indices: Vec::new(),
                            params: Vec::new(),
                            bytes: 0,
                        });
                        current.insert(lane, slot);
                        slot
                    }
                };
                let page = &mut pages[slot];
                page.bytes += wire.len();
                page.indices.push(index);
                page.params
                    .push(alloy_primitives::hex::encode_prefixed(&wire));
                total_wire_bytes += wire.len();
                contacted.push(lane);
            }
            reports.push(RoundReport {
                tx_id,
                issued: bundles,
                contacted,
                accepted: Vec::new(),
                failed: Vec::new(),
                total_wire_bytes,
            });
        }
        Ok((reports, pages))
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
        self.observe_rpc_results(&report.rpc_results())
    }

    /// Apply one round's RPC results in issuance order.
    pub fn observe_rpc_results(&mut self, results: &[(LaneKey, bool)]) -> Vec<LaneKey> {
        self.ratchet.observe_rpc_results(results)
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
            let round = self.prepare_round(
                sk,
                payload,
                nonce,
                expiry,
                sigma,
                plan,
                next_j,
                self.config.gas_limit,
            );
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

    #[test]
    fn stage_disjoint_lane_pages_before_dispatch() {
        let lanes = [[2; 32], [1; 32]];
        let endpoints = lanes
            .map(|lane| LaneEndpoint {
                lane,
                rpc_url: "http://127.0.0.1:9000".into(),
            })
            .into();
        let client = SednaClient::new(endpoints, [1; 32], Default::default()).unwrap();
        let key = SigningKey::from_bytes(&[7; 32]);
        let prepare = |nonce, lanes: &[LaneKey]| {
            let params = SendParams {
                variant: Variant::Rateless,
                nonce,
                expiry: 32,
                fee_per_byte: 0,
                gas_limit: 250_000,
                bounty: 0,
                symbol_len: u16::MAX,
                decode_threshold: 1,
                symbols_per_lane: 1,
                lanes,
                sigma: [0; SIGMA_LEN],
            };
            let (tx_id, bundles) = build_bundles_from(&key, &params, &[1; 64], 1).unwrap();
            PreparedRound { tx_id, bundles }
        };
        // One lane overflows on the 16th wire. The sparse lane still fits in
        // its original page, with replies corresponding to payloads 0 and 15.
        let rounds = (0..16)
            .map(|i| {
                prepare(
                    i,
                    if i == 0 || i == 15 {
                        &lanes
                    } else {
                        &lanes[..1]
                    },
                )
            })
            .collect();
        let (reports, pages) = client.stage_pages(rounds).unwrap();
        assert_eq!(pages.len(), 3);
        assert_eq!(pages[0].lane, lanes[0]);
        assert_eq!(pages[0].indices, (0..15).collect::<Vec<_>>());
        assert_eq!(pages[1].lane, lanes[1]);
        assert_eq!(pages[1].indices, [0, 15]);
        assert_eq!(pages[2].lane, lanes[0]);
        assert_eq!(pages[2].indices, [15]);
        for page in pages {
            assert!(page.bytes <= PAGE_BYTES);
            assert_eq!(page.params.len(), page.indices.len());
            for (wire, i) in page.params.iter().zip(page.indices) {
                let b = reports[i]
                    .issued
                    .iter()
                    .find(|b| b.lane == page.lane)
                    .unwrap();
                assert_eq!(*wire, encode_bundle_hex(b));
            }
        }

        // Intentionally no Tokio runtime. A bad final endpoint must fail
        // before any earlier page can spawn an RPC.
        let invalid = prepare(16, &[[1; 32], [3; 32]]);
        assert_eq!(
            client.start_batch(vec![invalid], true).err().as_deref(),
            Some("missing Sedna lane endpoint")
        );
    }

    #[test]
    fn compact_default_respects_bounties_and_comparisons() {
        let client = |bounty| {
            let endpoints = (0..5)
                .map(|i| LaneEndpoint {
                    lane: [i; 32],
                    rpc_url: "http://127.0.0.1:9000".to_string(),
                })
                .collect();
            let config = SednaPlanConfig {
                gas_limit: 250_000,
                bounty,
                ..Default::default()
            };
            SednaClient::new(endpoints, [1; 32], config).unwrap()
        };
        let auto = client(0);
        let plan = auto.plan_for_payload(3382, 1).unwrap();
        assert_eq!((plan.symbols_per_lane, plan.total_bytes), (1, 5800));
        let fixed = auto.with_fixed_symbol_grid().plan_for_payload(3382, 1);
        assert_eq!(fixed, client(1000).plan_for_payload(3382, 1));
        assert_eq!(fixed.unwrap().symbols_per_lane, 19);
    }

    #[test]
    fn three_of_four_recovers_without_any_one_of_the_sampled_lanes() {
        let endpoints: Vec<_> = (0..5)
            .map(|i| LaneEndpoint {
                lane: [i; 32],
                rpc_url: "http://127.0.0.1:9000".into(),
            })
            .collect();
        let config = SednaPlanConfig {
            extra_wire_percent: 6,
            gas_limit: 2_000_000,
            ..Default::default()
        };
        let mut client = SednaClient::new(endpoints.clone(), [1; 32], config.clone()).unwrap();
        let payload = vec![0x42; 35_374];
        let plan = client.plan_for_payload(payload.len(), 1).unwrap();
        let key = SigningKey::from_bytes(&[7; 32]);
        let round = client
            .prepare_round(
                &key,
                &payload,
                0,
                32,
                [0; SIGMA_LEN],
                &plan,
                1,
                config.gas_limit,
            )
            .unwrap();
        assert_eq!((round.required_lanes(), round.bundles.len()), (3, 4));
        let wires: Vec<_> = round.bundles.iter().map(Bundle::encode).collect();
        assert_eq!(wires.iter().map(Vec::len).sum::<usize>(), plan.total_bytes);
        for missing in 0..4 {
            let input: Vec<_> = round
                .lanes()
                .zip(&wires)
                .enumerate()
                .filter(|(index, _)| *index != missing)
                .map(|(_, (lane, wire))| (lane, wire.as_slice()))
                .collect();
            let out = axion_sedna::Accumulator::new().ingest_road(1, &input);
            assert_eq!(out.decoded.len(), 1);
            assert_eq!(out.decoded[0].payload, payload);
        }

        let fixed = client
            .with_fixed_symbol_grid()
            .plan_for_payload(payload.len(), 1);
        let bounty = SednaClient::new(
            endpoints,
            [1; 32],
            SednaPlanConfig {
                bounty: 1,
                ..config
            },
        )
        .unwrap();
        assert_ne!(fixed, Some(plan));
        assert_eq!(fixed, bounty.plan_for_payload(payload.len(), 1));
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

        // The small payload can save one lane within the wire budget.
        // An eight-member group still needs all five to stay within it.
        assert_eq!(client.plan_for_payload(4408, 1).unwrap().lanes, 4);
        let payload = vec![0x42; 35_374];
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

        // A manually prepared repair keeps the same commitment without a fee quote.
        let sigma = derive_sigma(&sk, 1, &payload);
        let repair = client
            .prepare_round(
                &sk,
                &payload,
                1,
                50,
                sigma,
                &plan,
                15,
                client.config.gas_limit,
            )
            .unwrap();
        assert_eq!(repair.tx_id, out.tx_id);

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
