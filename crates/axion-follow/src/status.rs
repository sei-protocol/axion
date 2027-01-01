//! `axion status` — read-only node status snapshot, JSON output, plain watch,
//! and `--watch` live TUI dashboard.
//!
//! All live data is collected strictly read-only over HTTP (`/healthz`,
//! `/readyz`, `/metrics`) and optional JSON-RPC. Live database files are never
//! opened; `--offline` explicitly opens a stopped node's store read-only.

use std::collections::BTreeMap;
use std::io::IsTerminal;
use std::process::ExitCode;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Serialize;

use crate::cli::CliErr;
use crate::config::Role;
use crate::http::{http_get, json_rpc_batch, PrometheusMetrics};

/// Minimum refresh interval for `--watch` so the CLI cannot hammer `/metrics`.
pub(crate) const MIN_INTERVAL_MS: u64 = 250;

pub(crate) struct StatusOpts {
    pub metrics: String,
    pub rpc: Option<String>,
    pub watch: bool,
    pub interval_ms: u64,
    pub timeout_secs: u64,
    pub json: bool,
}

/// Complete point-in-time status snapshot (also the `--json` / NDJSON schema).
#[derive(Debug, Clone, Serialize)]
pub(crate) struct StatusSnapshot {
    pub timestamp_ms: u64,
    pub metrics: String,
    pub healthy: bool,
    pub ready: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub role: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
    pub actors_down: Vec<String>,
    pub restarted: bool,
    // Legacy top-level keys kept for backwards compatibility with scripts reading old `--json status`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_road: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checked_road: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub roads_total: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub txs_total: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rpc_chain_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rpc_block_number: Option<String>,
    pub height: HeightStatus,
    pub throughput: ThroughputStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mempool: Option<MempoolStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub consensus: Option<ConsensusStatus>,
    pub peers: PeersStatus,
    pub blockstm: BlockStmStatus,
    pub resources: ResourceStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rpc: Option<RpcStatus>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub(crate) struct HeightStatus {
    pub next_road: Option<u64>,
    pub checked_road: Option<u64>,
    pub unserved_road: Option<u64>,
    pub lag: Option<u64>,
    pub validator_road: Option<u64>,
    pub epoch: Option<u64>,
    pub view_road: Option<u64>,
    pub view: Option<u64>,
    pub app_road: Option<u64>,
    pub room: Option<u64>,
    pub latency_p50_ms: Option<f64>,
    pub latency_p95_ms: Option<f64>,
    pub r2e_p50_ms: Option<f64>,
    pub r2e_p95_ms: Option<f64>,
    pub commit_p50_ms: Option<f64>,
    pub commit_p95_ms: Option<f64>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub(crate) struct ThroughputStatus {
    pub roads_total: Option<u64>,
    pub txs_total: Option<u64>,
    pub gas_total: Option<u64>,
    pub tx_bytes_total: Option<u64>,
    pub txs_success: Option<u64>,
    pub txs_reverted: Option<u64>,
    pub txs_rejected: Option<u64>,
    pub txs_dropped: Option<u64>,
    pub pq_verifies_total: Option<u64>,
    pub tx_per_s: Option<f64>,
    pub mgas_per_s: Option<f64>,
    pub roads_per_s: Option<f64>,
    pub tx_mb_per_s: Option<f64>,
    pub pq_per_s: Option<f64>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub(crate) struct MempoolStatus {
    pub txs: Option<u64>,
    pub senders: Option<u64>,
    pub sealed_blocks: Option<u64>,
    pub finalised_txs: Option<u64>,
    pub admitted_total: Option<u64>,
    pub admitted_per_s: Option<f64>,
    pub refused_total: Option<u64>,
    pub in_flight_by_stage: BTreeMap<String, u64>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub(crate) struct ConsensusStatus {
    pub proposals: Option<u64>,
    pub prepare_votes: Option<u64>,
    pub commit_votes: Option<u64>,
    pub timeout_votes: Option<u64>,
    pub views_timed_out: Option<u64>,
    pub lane_votes: Option<u64>,
    pub lane_qcs: Option<u64>,
    pub bad_signatures: Option<u64>,
    pub block_fetches: Option<u64>,
    pub fetch_misses: Option<u64>,
    pub fetch_failures: Option<u64>,
    pub leaders: Vec<LeaderStat>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct LeaderStat {
    pub leader: String,
    pub commits: u64,
    pub timeouts: u64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub(crate) struct PeersStatus {
    pub connected: usize,
    pub total: usize,
    pub wire_rx_bytes_total: Option<u64>,
    pub wire_tx_bytes_total: Option<u64>,
    pub wire_rx_bps: Option<f64>,
    pub wire_tx_bps: Option<f64>,
    pub peers: Vec<PeerStat>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct PeerStat {
    pub peer: String,
    pub connected: bool,
    pub quiet_seconds: Option<f64>,
    pub messages: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub(crate) struct BlockStmStatus {
    pub roads_by_outcome: BTreeMap<String, u64>,
    pub reruns_total: Option<u64>,
    pub conflicts_by_kind: BTreeMap<String, u64>,
    pub road_loop_seconds: BTreeMap<String, f64>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub(crate) struct ResourceStatus {
    pub rss_bytes: Option<u64>,
    pub threads: Option<u64>,
    pub open_fds: Option<u64>,
    pub max_fds: Option<u64>,
    pub cpus: Option<u64>,
    pub cpu_seconds_by_pool: BTreeMap<String, f64>,
    pub cpu_pct_by_pool: BTreeMap<String, f64>,
    pub disk_bytes_by_store: BTreeMap<String, u64>,
    pub disk_free_bytes: Option<u64>,
    pub disk_size_bytes: Option<u64>,
    pub record_queue: Option<u64>,
    pub record_failed: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub(crate) struct RpcStatus {
    pub addr: String,
    pub reachable: bool,
    pub chain_id: Option<String>,
    pub block_number: Option<String>,
    pub syncing: Option<bool>,
    pub peer_count: Option<String>,
    pub gas_price: Option<String>,
    pub in_flight: Option<u64>,
    pub connections: Option<u64>,
    pub connections_limit: Option<u64>,
    pub subscriptions: Option<u64>,
    pub calls_total: Option<u64>,
    pub errors_total: Option<u64>,
}

/// Previous poll sample used to compute live per-second rates.
#[derive(Debug, Clone)]
pub(crate) struct PrevSample {
    pub at: Instant,
    pub snapshot: StatusSnapshot,
}

/// Parses a human interval string such as `1s`, `500ms`, `2.5s`, or raw milliseconds.
pub(crate) fn parse_interval_ms(raw: &str) -> Result<u64, CliErr> {
    let s = raw.trim();
    let ms = if let Some(v) = s.strip_suffix("ms") {
        v.trim()
            .parse::<u64>()
            .map_err(|_| CliErr::config(format!("invalid --interval {raw:?}")))?
    } else if let Some(v) = s.strip_suffix('s') {
        let secs: f64 = v
            .trim()
            .parse()
            .map_err(|_| CliErr::config(format!("invalid --interval {raw:?}")))?;
        if !secs.is_finite() || secs <= 0.0 {
            return Err(CliErr::config(format!("invalid --interval {raw:?}")));
        }
        (secs * 1000.0).round() as u64
    } else {
        s.parse::<u64>()
            .map_err(|_| CliErr::config(format!("invalid --interval {raw:?}")))?
    };
    if ms < MIN_INTERVAL_MS {
        return Err(CliErr::config(format!(
            "--interval must be at least {MIN_INTERVAL_MS}ms (got {ms}ms)"
        )));
    }
    Ok(ms)
}

pub(crate) fn run_status(opts: StatusOpts) -> Result<ExitCode, CliErr> {
    let timeout = Duration::from_secs(opts.timeout_secs);
    let runtime = tokio::runtime::Runtime::new().map_err(|e| CliErr::runtime(e.to_string()))?;

    if !opts.watch {
        return runtime.block_on(async move {
            let snap =
                collect_status_snapshot(&opts.metrics, opts.rpc.as_deref(), timeout, None).await;
            if opts.json {
                println!(
                    "{}",
                    serde_json::to_string(&snap).map_err(|e| CliErr::runtime(e.to_string()))?
                );
            } else {
                print!("{}", render_one_shot_text(&snap));
            }
            if snap.healthy {
                Ok(ExitCode::SUCCESS)
            } else {
                Err(CliErr::runtime(snap.error.unwrap_or_else(|| {
                    format!("{} /healthz unhealthy", opts.metrics)
                })))
            }
        });
    }

    let use_tui = should_use_tui(opts.json);
    if use_tui {
        #[cfg(feature = "tui")]
        {
            return runtime.block_on(crate::status_tui::run_tui(
                opts.metrics,
                opts.rpc,
                Duration::from_millis(opts.interval_ms),
                timeout,
            ));
        }
    }

    runtime.block_on(run_plain_watch(
        opts.metrics,
        opts.rpc,
        Duration::from_millis(opts.interval_ms),
        timeout,
        opts.json,
    ))
}

fn should_use_tui(json: bool) -> bool {
    if json {
        return false;
    }
    if !cfg!(feature = "tui") {
        return false;
    }
    if !std::io::stdout().is_terminal() || !std::io::stdin().is_terminal() {
        return false;
    }
    if matches!(std::env::var("TERM").as_deref(), Ok("dumb") | Ok("")) {
        return false;
    }
    true
}

async fn run_plain_watch(
    metrics: String,
    rpc: Option<String>,
    interval: Duration,
    timeout: Duration,
    json: bool,
) -> Result<ExitCode, CliErr> {
    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut prev: Option<PrevSample> = None;

    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            _ = &mut shutdown => return Ok(ExitCode::SUCCESS),
            _ = ticker.tick() => {
                let now = Instant::now();
                let snap = tokio::select! {
                    _ = &mut shutdown => return Ok(ExitCode::SUCCESS),
                    s = collect_status_snapshot(
                        &metrics,
                        rpc.as_deref(),
                        timeout,
                        prev.as_ref().map(|p| (p, now)),
                    ) => s,
                };
                let line = if json {
                    serde_json::to_string(&snap).ok()
                } else {
                    Some(render_watch_plain_line(&snap))
                };
                if let Some(line) = line {
                    use std::io::Write;
                    let mut out = std::io::stdout().lock();
                    if let Err(e) = writeln!(out, "{line}") {
                        if e.kind() == std::io::ErrorKind::BrokenPipe {
                            return Ok(ExitCode::SUCCESS);
                        }
                        return Err(CliErr::runtime(format!("writing stdout: {e}")));
                    }
                }
                prev = Some(PrevSample { at: now, snapshot: snap });
            }
        }
    }
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut term =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = term {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// Fetches `/healthz`, `/readyz`, `/metrics`, and optional JSON-RPC in parallel.
pub(crate) async fn collect_status_snapshot(
    metrics_addr: &str,
    rpc_addr: Option<&str>,
    timeout: Duration,
    prev: Option<(&PrevSample, Instant)>,
) -> StatusSnapshot {
    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64);

    let rpc_fut = async {
        match rpc_addr {
            Some(addr) => Some(fetch_rpc_status(addr, timeout).await),
            None => None,
        }
    };

    let (healthz, readyz, metrics_res, rpc_status) = tokio::join!(
        http_get(metrics_addr, "/healthz", timeout),
        http_get(metrics_addr, "/readyz", timeout),
        http_get(metrics_addr, "/metrics", timeout),
        rpc_fut,
    );

    let healthy = matches!(&healthz, Ok((200, _)));
    let ready = matches!(&readyz, Ok((200, _)));
    let error = if !healthy {
        Some(match &healthz {
            Ok((code, _)) => format!("{metrics_addr} /healthz returned HTTP {code}"),
            Err(e) => format!("{metrics_addr} /healthz: {e}"),
        })
    } else {
        match &metrics_res {
            Ok((200, _)) => None,
            Ok((code, _)) => Some(format!("{metrics_addr} /metrics returned HTTP {code}")),
            Err(e) => Some(format!("{metrics_addr} /metrics: {e}")),
        }
    };

    let parsed = match metrics_res {
        Ok((200, body)) => PrometheusMetrics::parse(&body),
        _ => PrometheusMetrics::default(),
    };

    let mut snap = build_snapshot(
        ts_ms,
        metrics_addr,
        healthy,
        ready,
        error,
        &parsed,
        rpc_status,
    );
    if let Some((prev_sample, now)) = prev {
        apply_rates(&mut snap, prev_sample, now);
    }
    snap
}

async fn fetch_rpc_status(addr: &str, timeout: Duration) -> RpcStatus {
    let calls = [
        ("eth_chainId", serde_json::json!([])),
        ("eth_blockNumber", serde_json::json!([])),
        ("eth_syncing", serde_json::json!([])),
        ("net_peerCount", serde_json::json!([])),
        ("eth_gasPrice", serde_json::json!([])),
    ];
    let mut out = RpcStatus {
        addr: addr.to_owned(),
        ..RpcStatus::default()
    };
    let batch_ok = match json_rpc_batch(addr, &calls, timeout).await {
        Ok(results) if results.iter().any(Result::is_ok) => {
            out.reachable = true;
            if let Some(Ok(v)) = results.first() {
                out.chain_id = v.as_str().map(ToOwned::to_owned);
            }
            if let Some(Ok(v)) = results.get(1) {
                out.block_number = v.as_str().map(ToOwned::to_owned);
            }
            if let Some(Ok(v)) = results.get(2) {
                out.syncing = match v {
                    serde_json::Value::Bool(b) => Some(*b),
                    serde_json::Value::Object(_) => Some(true),
                    _ => None,
                };
            }
            if let Some(Ok(v)) = results.get(3) {
                out.peer_count = v.as_str().map(ToOwned::to_owned);
            }
            if let Some(Ok(v)) = results.get(4) {
                out.gas_price = v.as_str().map(ToOwned::to_owned);
            }
            true
        }
        _ => false,
    };
    if !batch_ok {
        // Fallback for proxies/gateways that reject JSON-RPC batch arrays.
        let chain_call = [("eth_chainId", serde_json::json!([]))];
        let blk_call = [("eth_blockNumber", serde_json::json!([]))];
        let sync_call = [("eth_syncing", serde_json::json!([]))];
        let (chain_res, blk_res, sync_res) = tokio::join!(
            json_rpc_batch(addr, &chain_call, timeout),
            json_rpc_batch(addr, &blk_call, timeout),
            json_rpc_batch(addr, &sync_call, timeout),
        );
        if let Ok(r) = chain_res {
            out.reachable = true;
            if let Some(Ok(v)) = r.first() {
                out.chain_id = v.as_str().map(ToOwned::to_owned);
            }
        }
        if let Ok(r) = blk_res {
            out.reachable = true;
            if let Some(Ok(v)) = r.first() {
                out.block_number = v.as_str().map(ToOwned::to_owned);
            }
        }
        if let Ok(r) = sync_res {
            out.reachable = true;
            if let Some(Ok(v)) = r.first() {
                out.syncing = match v {
                    serde_json::Value::Bool(b) => Some(*b),
                    serde_json::Value::Object(_) => Some(true),
                    _ => None,
                };
            }
        }
    }
    out
}

pub(crate) fn build_snapshot(
    timestamp_ms: u64,
    metrics_addr: &str,
    healthy: bool,
    ready: bool,
    error: Option<String>,
    m: &PrometheusMetrics,
    mut rpc_status: Option<RpcStatus>,
) -> StatusSnapshot {
    let build = m.samples("axion_build_info").first();
    let version = build.and_then(|s| s.labels.get("version").cloned());
    let commit = build.and_then(|s| s.labels.get("commit").cloned());

    let mut actors_down = Vec::new();
    for s in m.samples("axion_actor_up") {
        if s.value == 0.0 {
            if let Some(actor) = s.labels.get("actor") {
                actors_down.push(actor.clone());
            }
        }
    }

    let is_validator =
        m.get("axion_validator_road").is_some() || m.get("axion_validator_mempool_txs").is_some();
    // Archive nodes can serve RPC too. Prefer the configured role when available.
    let reported_role = build
        .and_then(|s| s.labels.get("role"))
        .and_then(|label| label.parse::<Role>().ok());
    let role = match reported_role {
        Some(role) => role.as_str(),
        _ if is_validator => "validator",
        _ if m.get("axion_rpc_connections_limit").is_some() => "rpc",
        _ => "node",
    }
    .to_owned();

    let next_road = m.get_u64("axion_next_road");
    let checked_road = m.get_u64("axion_checked_road");
    let lag = match (next_road, checked_road) {
        (Some(n), Some(c)) => Some(n.saturating_sub(c)),
        _ => None,
    };

    let height = HeightStatus {
        next_road,
        checked_road,
        unserved_road: m.get_u64("axion_unserved_road"),
        lag,
        validator_road: m.get_u64("axion_validator_road"),
        epoch: m.get_u64("axion_validator_epoch"),
        view_road: m.get_u64("axion_validator_view_road"),
        view: m.get_u64("axion_validator_view"),
        app_road: m.get_u64("axion_validator_app_road"),
        room: m.get_u64("axion_validator_room"),
        latency_p50_ms: m
            .histogram_quantile("axion_latency_seconds", &[("stage", "execute")], 0.50)
            .map(|s| s * 1000.0),
        latency_p95_ms: m
            .histogram_quantile("axion_latency_seconds", &[("stage", "execute")], 0.95)
            .map(|s| s * 1000.0),
        r2e_p50_ms: m
            .histogram_quantile("axion_receive_to_execute_seconds", &[], 0.50)
            .map(|s| s * 1000.0),
        r2e_p95_ms: m
            .histogram_quantile("axion_receive_to_execute_seconds", &[], 0.95)
            .map(|s| s * 1000.0),
        commit_p50_ms: m
            .histogram_quantile("axion_validator_commit_interval_seconds", &[], 0.50)
            .map(|s| s * 1000.0),
        commit_p95_ms: m
            .histogram_quantile("axion_validator_commit_interval_seconds", &[], 0.95)
            .map(|s| s * 1000.0),
    };

    let throughput = ThroughputStatus {
        roads_total: m.get_u64("axion_roads_total"),
        txs_total: m.get_u64("axion_txs_total"),
        gas_total: m.get_u64("axion_gas_total"),
        tx_bytes_total: m.get_u64("axion_tx_bytes_total"),
        txs_success: m
            .get_labeled("axion_txs_by_status_total", "status", "success")
            .map(|v| v as u64),
        txs_reverted: m
            .get_labeled("axion_txs_by_status_total", "status", "reverted")
            .map(|v| v as u64),
        txs_rejected: m.sum("axion_txs_rejected_total").map(|v| v as u64),
        txs_dropped: m.sum("axion_txs_dropped_total").map(|v| v as u64),
        pq_verifies_total: m.get_u64("axion_pq_verifies_total"),
        ..ThroughputStatus::default()
    };

    let mempool = if is_validator {
        let mut in_flight_by_stage = BTreeMap::new();
        for s in m.samples("axion_validator_lane_blocks_in_flight") {
            if let Some(stage) = s.labels.get("stage") {
                in_flight_by_stage.insert(stage.clone(), s.value as u64);
            }
        }
        Some(MempoolStatus {
            txs: m.get_u64("axion_validator_mempool_txs"),
            senders: m.get_u64("axion_validator_mempool_senders"),
            sealed_blocks: m.get_u64("axion_validator_mempool_sealed_blocks"),
            finalised_txs: m.get_u64("axion_validator_mempool_finalised_txs"),
            admitted_total: m.get_u64("axion_validator_admitted_total"),
            admitted_per_s: None,
            refused_total: m.sum("axion_refused_total").map(|v| v as u64),
            in_flight_by_stage,
        })
    } else {
        None
    };

    let consensus = if is_validator {
        let mut leader_map: BTreeMap<String, (u64, u64)> = BTreeMap::new();
        for s in m.samples("axion_validator_leader_commits_total") {
            if let Some(l) = s.labels.get("leader") {
                leader_map.entry(l.clone()).or_default().0 = s.value as u64;
            }
        }
        for s in m.samples("axion_validator_leader_timeouts_total") {
            if let Some(l) = s.labels.get("leader") {
                leader_map.entry(l.clone()).or_default().1 = s.value as u64;
            }
        }
        let leaders = leader_map
            .into_iter()
            .map(|(leader, (commits, timeouts))| LeaderStat {
                leader,
                commits,
                timeouts,
            })
            .collect();
        Some(ConsensusStatus {
            proposals: m.get_u64("axion_validator_proposals_total"),
            prepare_votes: m.get_u64("axion_validator_prepare_votes_total"),
            commit_votes: m.get_u64("axion_validator_commit_votes_total"),
            timeout_votes: m.get_u64("axion_validator_timeout_votes_total"),
            views_timed_out: m.get_u64("axion_validator_views_timed_out_total"),
            lane_votes: m.get_u64("axion_validator_lane_votes_total"),
            lane_qcs: m.get_u64("axion_validator_lane_qcs_total"),
            bad_signatures: m
                .sum("axion_validator_bad_signatures_total")
                .map(|v| v as u64),
            block_fetches: m.get_u64("axion_validator_block_fetches_total"),
            fetch_misses: m.get_u64("axion_validator_block_fetch_misses_total"),
            fetch_failures: m.get_u64("axion_validator_block_fetch_failures_total"),
            leaders,
        })
    } else {
        None
    };

    let mut peer_map: BTreeMap<String, PeerStat> = BTreeMap::new();
    for s in m.samples("axion_validator_peer_connected") {
        if let Some(peer) = s.labels.get("peer") {
            let entry = peer_map.entry(peer.clone()).or_insert_with(|| PeerStat {
                peer: peer.clone(),
                connected: false,
                quiet_seconds: None,
                messages: None,
            });
            entry.connected = s.value >= 1.0;
        }
    }
    for s in m.samples("axion_validator_peer_quiet_seconds") {
        if let Some(peer) = s.labels.get("peer") {
            let entry = peer_map.entry(peer.clone()).or_insert_with(|| PeerStat {
                peer: peer.clone(),
                connected: false,
                quiet_seconds: None,
                messages: None,
            });
            entry.quiet_seconds = Some(s.value);
        }
    }
    for s in m.samples("axion_validator_peer_messages_total") {
        if let Some(peer) = s.labels.get("peer") {
            let entry = peer_map.entry(peer.clone()).or_insert_with(|| PeerStat {
                peer: peer.clone(),
                connected: false,
                quiet_seconds: None,
                messages: None,
            });
            entry.messages = Some(entry.messages.unwrap_or(0).saturating_add(s.value as u64));
        }
    }
    let peers_vec: Vec<PeerStat> = peer_map.into_values().collect();
    let connected = peers_vec.iter().filter(|p| p.connected).count();
    let total = peers_vec.len();
    let mut rx_bytes: Option<u64> = None;
    let mut tx_bytes: Option<u64> = None;
    for s in m.samples("axion_p2p_message_bytes_total") {
        match s.labels.get("direction").map(String::as_str) {
            Some("received") | Some("in") | Some("recv") => {
                rx_bytes = Some(rx_bytes.unwrap_or(0).saturating_add(s.value as u64));
            }
            Some("sent") | Some("out") | Some("send") => {
                tx_bytes = Some(tx_bytes.unwrap_or(0).saturating_add(s.value as u64));
            }
            _ => {}
        }
    }
    let peers = PeersStatus {
        connected,
        total,
        wire_rx_bytes_total: rx_bytes,
        wire_tx_bytes_total: tx_bytes,
        wire_rx_bps: None,
        wire_tx_bps: None,
        peers: peers_vec,
    };

    let mut roads_by_outcome = BTreeMap::new();
    for s in m.samples("axion_blockstm_roads_total") {
        if let Some(o) = s.labels.get("outcome") {
            roads_by_outcome.insert(o.clone(), s.value as u64);
        }
    }
    let mut conflicts_by_kind = BTreeMap::new();
    for s in m.samples("axion_blockstm_conflicts_total") {
        if let Some(k) = s.labels.get("kind") {
            conflicts_by_kind.insert(k.clone(), s.value as u64);
        }
    }
    let mut road_loop_seconds = BTreeMap::new();
    for s in m.samples("axion_road_loop_seconds_total") {
        if let Some(step) = s.labels.get("step") {
            road_loop_seconds.insert(step.clone(), s.value);
        }
    }
    let blockstm = BlockStmStatus {
        roads_by_outcome,
        reruns_total: m.sum("axion_blockstm_reruns_total").map(|v| v as u64),
        conflicts_by_kind,
        road_loop_seconds,
    };

    let mut cpu_seconds_by_pool = BTreeMap::new();
    for s in m.samples("axion_thread_cpu_seconds_total") {
        if let Some(pool) = s.labels.get("pool") {
            cpu_seconds_by_pool.insert(pool.clone(), s.value);
        }
    }
    let mut disk_bytes_by_store = BTreeMap::new();
    for s in m.samples("axion_disk_bytes") {
        if let Some(store) = s.labels.get("store") {
            disk_bytes_by_store.insert(store.clone(), s.value as u64);
        }
    }
    let resources = ResourceStatus {
        rss_bytes: m.get_u64("axion_process_resident_bytes"),
        threads: m.get_u64("axion_process_threads"),
        open_fds: m.get_u64("axion_process_open_fds"),
        max_fds: m.get_u64("axion_process_max_fds"),
        cpus: m.get_u64("axion_cpus"),
        cpu_seconds_by_pool,
        cpu_pct_by_pool: BTreeMap::new(),
        disk_bytes_by_store,
        disk_free_bytes: m.get_u64("axion_disk_free_bytes"),
        disk_size_bytes: m.get_u64("axion_disk_size_bytes"),
        record_queue: m.get_u64("axion_record_queue"),
        record_failed: m.get_u64("axion_record_failed"),
    };

    // Enrich RPC status from Prometheus metrics even when --rpc was not passed.
    let has_rpc_metrics =
        m.get("axion_rpc_connections_limit").is_some() || m.get("axion_rpc_in_flight").is_some();
    if has_rpc_metrics {
        let rpc = rpc_status.get_or_insert_with(|| RpcStatus {
            addr: "(metrics)".to_owned(),
            reachable: true,
            ..RpcStatus::default()
        });
        rpc.in_flight = m.get_u64("axion_rpc_in_flight");
        rpc.connections = m.get_u64("axion_rpc_connections");
        rpc.connections_limit = m.get_u64("axion_rpc_connections_limit");
        rpc.subscriptions = m.get_u64("axion_rpc_subscriptions");
        rpc.calls_total = m.sum("axion_rpc_calls_total").map(|v| v as u64);
        rpc.errors_total = m.sum("axion_rpc_errors_total").map(|v| v as u64);
    }

    let rpc_chain_id = rpc_status.as_ref().and_then(|r| r.chain_id.clone());
    let rpc_block_number = rpc_status.as_ref().and_then(|r| r.block_number.clone());

    StatusSnapshot {
        timestamp_ms,
        metrics: metrics_addr.to_owned(),
        healthy,
        ready,
        error,
        role,
        version,
        commit,
        actors_down,
        restarted: false,
        next_road: height.next_road,
        checked_road: height.checked_road,
        roads_total: throughput.roads_total,
        txs_total: throughput.txs_total,
        rpc_chain_id,
        rpc_block_number,
        height,
        throughput,
        mempool,
        consensus,
        peers,
        blockstm,
        resources,
        rpc: rpc_status,
    }
}

pub(crate) fn apply_rates(curr: &mut StatusSnapshot, prev: &PrevSample, now: Instant) {
    let dt = now.saturating_duration_since(prev.at).as_secs_f64();
    if dt <= 0.0 {
        return;
    }
    let counter_rate = |c: Option<u64>, p: Option<u64>, restarted: &mut bool| -> Option<f64> {
        let (c, p) = (c?, p?);
        if c < p {
            *restarted = true;
            return None;
        }
        Some((c - p) as f64 / dt)
    };

    let mut restarted = false;
    curr.throughput.tx_per_s = counter_rate(
        curr.throughput.txs_total,
        prev.snapshot.throughput.txs_total,
        &mut restarted,
    );
    curr.throughput.mgas_per_s = counter_rate(
        curr.throughput.gas_total,
        prev.snapshot.throughput.gas_total,
        &mut restarted,
    )
    .map(|g| g / 1e6);
    curr.throughput.roads_per_s = counter_rate(
        curr.throughput.roads_total,
        prev.snapshot.throughput.roads_total,
        &mut restarted,
    );
    curr.throughput.tx_mb_per_s = counter_rate(
        curr.throughput.tx_bytes_total,
        prev.snapshot.throughput.tx_bytes_total,
        &mut restarted,
    )
    .map(|b| b / (1024.0 * 1024.0));
    curr.throughput.pq_per_s = counter_rate(
        curr.throughput.pq_verifies_total,
        prev.snapshot.throughput.pq_verifies_total,
        &mut restarted,
    );

    if let (Some(cm), Some(pm)) = (curr.mempool.as_mut(), prev.snapshot.mempool.as_ref()) {
        cm.admitted_per_s = counter_rate(cm.admitted_total, pm.admitted_total, &mut restarted);
    }

    curr.peers.wire_rx_bps = counter_rate(
        curr.peers.wire_rx_bytes_total,
        prev.snapshot.peers.wire_rx_bytes_total,
        &mut restarted,
    );
    curr.peers.wire_tx_bps = counter_rate(
        curr.peers.wire_tx_bytes_total,
        prev.snapshot.peers.wire_tx_bytes_total,
        &mut restarted,
    );

    for (pool, secs) in &curr.resources.cpu_seconds_by_pool {
        if let Some(prev_secs) = prev.snapshot.resources.cpu_seconds_by_pool.get(pool) {
            if secs >= prev_secs {
                curr.resources
                    .cpu_pct_by_pool
                    .insert(pool.clone(), ((secs - prev_secs) / dt) * 100.0);
            } else {
                restarted = true;
            }
        }
    }

    curr.restarted = restarted;
}

fn sanitize_text(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

pub(crate) fn render_one_shot_text(s: &StatusSnapshot) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(out, "metrics:      {}", sanitize_text(&s.metrics));
    let _ = writeln!(out, "healthy:      {}", s.healthy);
    let _ = writeln!(out, "ready:        {}", s.ready);
    let _ = writeln!(out, "role:         {}", sanitize_text(&s.role));
    if let Some(ref ver) = s.version {
        let ver = sanitize_text(ver);
        match &s.commit {
            Some(c) if !c.is_empty() => {
                let c = sanitize_text(c);
                let _ = writeln!(out, "build:        {ver} ({c})");
            }
            _ => {
                let _ = writeln!(out, "build:        {ver}");
            }
        }
    }
    if !s.actors_down.is_empty() {
        let actors: Vec<String> = s.actors_down.iter().map(|a| sanitize_text(a)).collect();
        let _ = writeln!(out, "actors_down:  {}", actors.join(", "));
    }

    if let Some(r) = s.height.next_road {
        let _ = writeln!(out, "next_road:    {r}");
    }
    if let Some(c) = s.height.checked_road {
        let _ = writeln!(out, "checked_road: {c}");
    }
    if let Some(lag) = s.height.lag {
        let _ = writeln!(out, "lag_roads:    {lag}");
    }
    if let Some(vr) = s.height.validator_road {
        let epoch = s.height.epoch.map_or("-".into(), |e| e.to_string());
        let view = s.height.view.map_or("-".into(), |v| v.to_string());
        let _ = writeln!(out, "consensus:    road={vr} epoch={epoch} view={view}");
    }
    if let (Some(p50), Some(p95)) = (s.height.latency_p50_ms, s.height.latency_p95_ms) {
        let _ = writeln!(out, "latency_ms:   p50={p50:.1} p95={p95:.1}");
    }
    if let Some(rt) = s.throughput.roads_total {
        let _ = writeln!(out, "roads_total:  {rt}");
    }
    if let Some(tx) = s.throughput.txs_total {
        let _ = writeln!(out, "txs_total:    {tx}");
    }
    if let Some(gas) = s.throughput.gas_total {
        let _ = writeln!(out, "gas_total:    {gas}");
    }

    if let Some(ref mp) = s.mempool {
        let txs = mp.txs.unwrap_or(0);
        let senders = mp.senders.unwrap_or(0);
        let sealed = mp.sealed_blocks.unwrap_or(0);
        let _ = writeln!(
            out,
            "mempool:      txs={txs} senders={senders} sealed={sealed}"
        );
    }

    if s.peers.total > 0 {
        let _ = writeln!(
            out,
            "peers:        {}/{} connected",
            s.peers.connected, s.peers.total
        );
    }

    if let Some(rss) = s.resources.rss_bytes {
        let threads = s.resources.threads.map_or("-".into(), |t| t.to_string());
        let fds = match (s.resources.open_fds, s.resources.max_fds) {
            (Some(o), Some(m)) => format!("{o}/{m}"),
            (Some(o), None) => o.to_string(),
            _ => "-".into(),
        };
        let _ = writeln!(
            out,
            "process:      rss={} threads={threads} fds={fds}",
            fmt_bytes(rss)
        );
    }
    if let (Some(free), Some(size)) = (s.resources.disk_free_bytes, s.resources.disk_size_bytes) {
        let pct = if size > 0 {
            (free as f64 / size as f64) * 100.0
        } else {
            0.0
        };
        let _ = writeln!(
            out,
            "disk:         free={} / {} ({pct:.1}% free)",
            fmt_bytes(free),
            fmt_bytes(size)
        );
    }

    if let Some(ref rpc) = s.rpc {
        let _ = writeln!(out, "rpc:          {}", sanitize_text(&rpc.addr));
        if let Some(ref cid) = rpc.chain_id {
            let _ = writeln!(out, "chain:        {}", sanitize_text(cid));
        }
        if let Some(ref blk) = rpc.block_number {
            let _ = writeln!(out, "head:         {}", sanitize_text(blk));
        }
        if let (Some(conns), Some(lim)) = (rpc.connections, rpc.connections_limit) {
            let inflight = rpc.in_flight.unwrap_or(0);
            let _ = writeln!(
                out,
                "rpc_load:     conns={conns}/{lim} in_flight={inflight}"
            );
        }
    }
    out
}

pub(crate) fn render_watch_plain_line(s: &StatusSnapshot) -> String {
    if !s.healthy {
        return format!(
            "ts={} status=UNHEALTHY err={}",
            s.timestamp_ms,
            s.error.as_deref().unwrap_or("unreachable")
        );
    }
    let road = s
        .height
        .next_road
        .or(s.height.validator_road)
        .map_or("-".into(), |r| r.to_string());
    let lag = s.height.lag.map_or("-".into(), |l| l.to_string());
    let tps = s
        .throughput
        .tx_per_s
        .map_or("-".into(), |v| format!("{v:.1}"));
    let mgas = s
        .throughput
        .mgas_per_s
        .map_or("-".into(), |v| format!("{v:.2}"));
    let peers = if s.peers.total > 0 {
        format!("{}/{}", s.peers.connected, s.peers.total)
    } else {
        "-".into()
    };
    let rss = s.resources.rss_bytes.map_or("-".into(), fmt_bytes);
    let state = if s.ready { "READY" } else { "LIVE" };
    if let Some(ref err) = s.error {
        return format!(
            "ts={} state={state} err={}",
            s.timestamp_ms,
            sanitize_text(err)
        );
    }
    format!(
        "ts={} state={state} road={road} lag={lag} tx/s={tps} Mgas/s={mgas} peers={peers} rss={rss}",
        s.timestamp_ms
    )
}

pub(crate) fn fmt_bytes(b: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    const TIB: f64 = GIB * 1024.0;
    let f = b as f64;
    if f >= TIB {
        format!("{:.2} TiB", f / TIB)
    } else if f >= GIB {
        format!("{:.2} GiB", f / GIB)
    } else if f >= MIB {
        format!("{:.1} MiB", f / MIB)
    } else if f >= KIB {
        format!("{:.1} KiB", f / KIB)
    } else {
        format!("{b} B")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_intervals_and_enforces_floor() {
        assert_eq!(parse_interval_ms("1s").unwrap(), 1000);
        assert_eq!(parse_interval_ms("500ms").unwrap(), 500);
        assert_eq!(parse_interval_ms("1.5s").unwrap(), 1500);
        assert_eq!(parse_interval_ms("250").unwrap(), 250);
        assert!(parse_interval_ms("100ms").is_err());
        assert!(parse_interval_ms("0s").is_err());
    }

    #[test]
    fn detects_counter_reset_and_computes_rates() {
        let m1 = PrometheusMetrics::parse("axion_txs_total 100\naxion_gas_total 2000000\n");
        let m2 = PrometheusMetrics::parse("axion_txs_total 300\naxion_gas_total 6000000\n");
        let m3 = PrometheusMetrics::parse("axion_txs_total 10\naxion_gas_total 1000\n");

        let t0 = Instant::now();
        let s1 = build_snapshot(1000, "127.0.0.1:9090", true, true, None, &m1, None);
        let mut s2 = build_snapshot(3000, "127.0.0.1:9090", true, true, None, &m2, None);
        let prev = PrevSample {
            at: t0,
            snapshot: s1,
        };
        apply_rates(&mut s2, &prev, t0 + Duration::from_secs(2));
        assert!(!s2.restarted);
        assert!((s2.throughput.tx_per_s.unwrap() - 100.0).abs() < 1e-6);
        assert!((s2.throughput.mgas_per_s.unwrap() - 2.0).abs() < 1e-6);

        let mut s3 = build_snapshot(5000, "127.0.0.1:9090", true, true, None, &m3, None);
        let prev2 = PrevSample {
            at: t0 + Duration::from_secs(2),
            snapshot: s2,
        };
        apply_rates(&mut s3, &prev2, t0 + Duration::from_secs(4));
        assert!(s3.restarted);
        assert!(s3.throughput.tx_per_s.is_none());
    }

    #[test]
    fn prefers_exported_role_and_falls_back_to_metrics() {
        let role = |body: &str| {
            let m = PrometheusMetrics::parse(body);
            build_snapshot(1000, "127.0.0.1:9090", true, true, None, &m, None).role
        };
        assert_eq!(
            role("axion_build_info{role=\"archive\"} 1\naxion_rpc_connections_limit 100\n"),
            "archive"
        );
        assert_eq!(role("axion_build_info{role=\"archive\"} 1\n"), "archive");
        assert_eq!(role("axion_rpc_connections_limit 100\n"), "rpc");
        assert_eq!(
            role("axion_build_info{role=\"none\"} 1\naxion_validator_road 10\n"),
            "validator"
        );
    }

    #[test]
    fn parses_real_exporter_labels_and_sanitizes_control_chars() {
        let body = r#"
axion_build_info{version="0.2.0\nINJECT",commit="dead\x1bbeef"} 1
axion_latency_seconds_bucket{stage="receive",le="0.01"} 100
axion_latency_seconds_bucket{stage="receive",le="+Inf"} 100
axion_latency_seconds_bucket{stage="execute",le="0.01"} 0
axion_latency_seconds_bucket{stage="execute",le="0.05"} 100
axion_latency_seconds_bucket{stage="execute",le="+Inf"} 100
axion_validator_road 10
axion_validator_admitted_total 42
axion_refused_total{reason="full"} 3
axion_validator_commit_interval_seconds_bucket{timed_out="false",le="0.05"} 0
axion_validator_commit_interval_seconds_bucket{timed_out="false",le="0.1"} 100
axion_validator_commit_interval_seconds_bucket{timed_out="false",le="+Inf"} 100
axion_validator_commit_interval_seconds_bucket{timed_out="true",le="0.05"} 0
axion_validator_commit_interval_seconds_bucket{timed_out="true",le="0.1"} 0
axion_validator_commit_interval_seconds_bucket{timed_out="true",le="+Inf"} 2
axion_p2p_message_bytes_total{direction="received",kind="block"} 1024
axion_p2p_message_bytes_total{direction="sent",kind="vote"} 2048
"#;
        let m = PrometheusMetrics::parse(body);
        let snap = build_snapshot(1000, "127.0.0.1:9090", true, true, None, &m, None);
        // execute stage p50 must be ~30ms (not polluted by receive stage's 5ms).
        let p50 = snap.height.latency_p50_ms.unwrap();
        assert!(
            p50 > 20.0 && p50 < 40.0,
            "expected execute p50 ~30ms, got {p50}"
        );
        let cp50 = snap.height.commit_p50_ms.unwrap();
        assert!(
            cp50 > 50.0 && cp50 < 100.0,
            "expected aggregated commit p50 ~75ms, got {cp50}"
        );
        let mp = snap.mempool.as_ref().unwrap();
        assert_eq!(mp.admitted_total, Some(42));
        assert_eq!(mp.refused_total, Some(3));
        assert_eq!(snap.peers.wire_rx_bytes_total, Some(1024));
        assert_eq!(snap.peers.wire_tx_bytes_total, Some(2048));
        let rendered = render_one_shot_text(&snap);
        assert!(!rendered.contains("INJECT\n") || !rendered.lines().any(|l| l == "INJECT"));
        assert!(!rendered.contains('\x1b'));

        // Scrape errors must surface in plain watch output even while /healthz is 200.
        let mut with_err = snap.clone();
        with_err.error = Some("127.0.0.1:9090 /metrics returned HTTP 503".into());
        let line = render_watch_plain_line(&with_err);
        assert!(line.contains("503"), "expected error in watch line: {line}");
    }

    #[test]
    fn rpc_fallback_fetches_chain_block_and_syncing_when_batch_rejected() {
        use std::io::{Read, Write};
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_c = stop.clone();
        let srv = std::thread::spawn(move || {
            while !stop_c.load(Ordering::Relaxed) {
                if let Ok((mut stream, _)) = listener.accept() {
                    let _ = stream.set_nonblocking(false);
                    let mut buf = Vec::with_capacity(1024);
                    let mut chunk = [0u8; 1024];
                    let header_end = loop {
                        match stream.read(&mut chunk) {
                            Ok(0) | Err(_) => break None,
                            Ok(n) => {
                                buf.extend_from_slice(&chunk[..n]);
                                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                    break Some(pos + 4);
                                }
                            }
                        }
                    };
                    if let Some(header_end) = header_end {
                        let head = String::from_utf8_lossy(&buf[..header_end]);
                        let content_len: usize = head
                            .lines()
                            .find_map(|line| {
                                let (name, val) = line.split_once(':')?;
                                name.eq_ignore_ascii_case("content-length")
                                    .then(|| val.trim().parse().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        let mut complete = true;
                        while buf.len() < header_end + content_len {
                            match stream.read(&mut chunk) {
                                Ok(0) | Err(_) => {
                                    complete = false;
                                    break;
                                }
                                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                            }
                        }
                        if !complete {
                            continue;
                        }
                        let body = String::from_utf8_lossy(&buf[header_end..]);
                        let (status_line, resp_body) = if body.trim_start().starts_with('[') {
                            ("HTTP/1.1 400 Bad Request", r#"{"error":"no batch"}"#)
                        } else if body.contains("eth_chainId") {
                            (
                                "HTTP/1.1 200 OK",
                                r#"{"jsonrpc":"2.0","id":1,"result":"0x531"}"#,
                            )
                        } else if body.contains("eth_blockNumber") {
                            (
                                "HTTP/1.1 200 OK",
                                r#"{"jsonrpc":"2.0","id":1,"result":"0x2a"}"#,
                            )
                        } else if body.contains("eth_syncing") {
                            (
                                "HTTP/1.1 200 OK",
                                r#"{"jsonrpc":"2.0","id":1,"result":true}"#,
                            )
                        } else {
                            (
                                "HTTP/1.1 200 OK",
                                r#"{"jsonrpc":"2.0","id":1,"result":null}"#,
                            )
                        };
                        let resp = format!(
                            "{status_line}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                            resp_body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes());
                    }
                } else {
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
        });
        let rt = tokio::runtime::Runtime::new().unwrap();
        let rpc = rt.block_on(fetch_rpc_status(&addr.to_string(), Duration::from_secs(2)));
        stop.store(true, Ordering::Relaxed);
        srv.join().unwrap();
        assert!(rpc.reachable);
        assert_eq!(rpc.chain_id.as_deref(), Some("0x531"));
        assert_eq!(rpc.block_number.as_deref(), Some("0x2a"));
        assert_eq!(rpc.syncing, Some(true));
    }
}
