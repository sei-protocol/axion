//! Read-only operator helper subcommands: `mempool`, `metrics`, and
//! `debug profile`. All commands query HTTP endpoints (`/metrics` or
//! `/debug/pprof/profile`) and never open live database files.

use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use serde_json::json;

use crate::cli::CliErr;
use crate::http::{http_get, http_get_bytes, PrometheusMetrics};
use crate::status::parse_interval_ms;

const MAX_PROFILE_BYTES: usize = 64 * 1024 * 1024;

pub(crate) struct MempoolOpts {
    pub metrics: String,
    pub timeout_secs: u64,
    pub json: bool,
}

pub(crate) fn run_mempool(opts: MempoolOpts) -> Result<ExitCode, CliErr> {
    if opts.timeout_secs == 0 {
        return Err(CliErr::config("timeout must be greater than 0"));
    }
    let timeout = Duration::from_secs(opts.timeout_secs);
    let runtime = tokio::runtime::Runtime::new().map_err(|e| CliErr::runtime(e.to_string()))?;

    runtime.block_on(async move {
        let (status, body) = http_get(&opts.metrics, "/metrics", timeout)
            .await
            .map_err(|e| CliErr::runtime(format!("{} /metrics: {e}", opts.metrics)))?;
        if status != 200 {
            return Err(CliErr::runtime(format!(
                "{} /metrics returned HTTP {status}",
                opts.metrics
            )));
        }
        let m = PrometheusMetrics::parse(&body);

        let txs = m.get_u64("axion_validator_mempool_txs");
        let senders = m.get_u64("axion_validator_mempool_senders");
        let sealed_blocks = m.get_u64("axion_validator_mempool_sealed_blocks");
        let finalised_txs = m.get_u64("axion_validator_mempool_finalised_txs");
        let admitted_total = m.get_u64("axion_validator_admitted_total");
        let refused_total = m.get_u64("axion_refused_total");
        let dropped_total = m.sum("axion_txs_dropped_total").map(|v| v as u64);

        let mut rejected_by_reason: BTreeMap<String, u64> = BTreeMap::new();
        for s in m.samples("axion_txs_rejected_total") {
            let reason = s
                .labels
                .get("reason")
                .cloned()
                .unwrap_or_else(|| "other".to_owned());
            let entry = rejected_by_reason.entry(reason).or_insert(0);
            *entry = entry.saturating_add(s.value as u64);
        }
        let rejected_total: Option<u64> = (!rejected_by_reason.is_empty()).then(|| {
            rejected_by_reason
                .values()
                .copied()
                .fold(0u64, u64::saturating_add)
        });

        let mut in_flight_by_stage: BTreeMap<String, u64> = BTreeMap::new();
        for s in m.samples("axion_validator_lane_blocks_in_flight") {
            if let Some(stage) = s.labels.get("stage") {
                in_flight_by_stage.insert(stage.clone(), s.value as u64);
            }
        }

        if opts.json {
            println!(
                "{}",
                json!({
                    "metrics": opts.metrics,
                    "txs": txs,
                    "senders": senders,
                    "sealed_blocks": sealed_blocks,
                    "finalised_txs": finalised_txs,
                    "admitted_total": admitted_total,
                    "refused_total": refused_total,
                    "rejected_total": rejected_total,
                    "rejected_by_reason": rejected_by_reason,
                    "dropped_total": dropped_total,
                    "in_flight_by_stage": in_flight_by_stage,
                })
            );
        } else {
            println!("metrics:        {}", opts.metrics);
            println!("mempool_txs:    {}", opt_u64(txs));
            println!("senders:        {}", opt_u64(senders));
            println!("sealed_blocks:  {}", opt_u64(sealed_blocks));
            println!("finalised_txs:  {}", opt_u64(finalised_txs));
            println!("admitted_total: {}", opt_u64(admitted_total));
            println!("refused_total:  {}", opt_u64(refused_total));
            if rejected_total.is_some() || dropped_total.is_some() {
                println!(
                    "tx_outcomes:    rejected={} dropped={}",
                    opt_u64(rejected_total),
                    opt_u64(dropped_total)
                );
            }
            if !rejected_by_reason.is_empty() {
                let parts: Vec<String> = rejected_by_reason
                    .iter()
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect();
                println!("rejected_by:    {}", parts.join(" "));
            }
            if !in_flight_by_stage.is_empty() {
                let parts: Vec<String> = in_flight_by_stage
                    .iter()
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect();
                println!("lane_in_flight: {}", parts.join(" "));
            }
        }
        Ok(ExitCode::SUCCESS)
    })
}

pub(crate) struct MetricsOpts {
    pub metrics: String,
    pub filter: Option<String>,
    pub diff: Option<String>,
    pub timeout_secs: u64,
    pub json: bool,
}

#[derive(Debug, Serialize)]
struct MetricSeries {
    series: String,
    value: f64,
}

#[derive(Debug, Serialize)]
struct MetricDelta {
    series: String,
    before: f64,
    after: f64,
    delta: f64,
    per_second: f64,
}

fn parse_series_map(body: &str, filter: Option<&str>) -> BTreeMap<String, f64> {
    let needle = filter.map(str::to_ascii_lowercase);
    let mut out = BTreeMap::new();
    for raw in body.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((series, val_str)) = split_metric_line(line) else {
            continue;
        };
        if let Some(ref n) = needle {
            if !series.to_ascii_lowercase().contains(n) {
                continue;
            }
        }
        if let Ok(v) = val_str.parse::<f64>() {
            out.insert(series.to_owned(), v);
        }
    }
    out
}

fn split_metric_line(line: &str) -> Option<(&str, &str)> {
    // Handles optional `{...}` labels which may contain spaces inside quoted values.
    let val_start = if let Some(brace_open) = line.find('{') {
        let mut in_quotes = false;
        let mut escaped = false;
        let mut close_idx = None;
        for (i, ch) in line[brace_open + 1..].char_indices() {
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' && in_quotes {
                escaped = true;
                continue;
            }
            if ch == '"' {
                in_quotes = !in_quotes;
                continue;
            }
            if ch == '}' && !in_quotes {
                close_idx = Some(brace_open + 1 + i);
                break;
            }
        }
        let close = close_idx?;
        close + 1
    } else {
        line.find(char::is_whitespace)?
    };
    let series = line[..val_start].trim();
    let rest = line[val_start..].trim();
    let val = rest.split_whitespace().next()?;
    (!series.is_empty()).then_some((series, val))
}

pub(crate) fn run_metrics(opts: MetricsOpts) -> Result<ExitCode, CliErr> {
    if opts.timeout_secs == 0 {
        return Err(CliErr::config("timeout must be greater than 0"));
    }
    let diff_ms = opts.diff.as_deref().map(parse_interval_ms).transpose()?;
    let timeout = Duration::from_secs(opts.timeout_secs);
    let runtime = tokio::runtime::Runtime::new().map_err(|e| CliErr::runtime(e.to_string()))?;

    runtime.block_on(async move {
        let t0 = Instant::now();
        let (status, body1) = http_get(&opts.metrics, "/metrics", timeout)
            .await
            .map_err(|e| CliErr::runtime(format!("{} /metrics: {e}", opts.metrics)))?;
        if status != 200 {
            return Err(CliErr::runtime(format!(
                "{} /metrics returned HTTP {status}",
                opts.metrics
            )));
        }
        let first = parse_series_map(&body1, opts.filter.as_deref());

        let Some(ms) = diff_ms else {
            if opts.json {
                let items: Vec<MetricSeries> = first
                    .into_iter()
                    .map(|(series, value)| MetricSeries { series, value })
                    .collect();
                println!(
                    "{}",
                    json!({
                        "metrics": opts.metrics,
                        "count": items.len(),
                        "series": items,
                    })
                );
            } else {
                for (series, value) in &first {
                    println!("{series} {value}");
                }
            }
            return Ok(ExitCode::SUCCESS);
        };

        tokio::time::sleep(Duration::from_millis(ms)).await;
        let t1 = Instant::now();
        let (status2, body2) = http_get(&opts.metrics, "/metrics", timeout)
            .await
            .map_err(|e| CliErr::runtime(format!("{} /metrics: {e}", opts.metrics)))?;
        let dt = t1.duration_since(t0).as_secs_f64().max(1e-6);
        if status2 != 200 {
            return Err(CliErr::runtime(format!(
                "{} /metrics returned HTTP {status2}",
                opts.metrics
            )));
        }
        let second = parse_series_map(&body2, opts.filter.as_deref());

        let mut deltas = Vec::new();
        let mut added = Vec::new();
        let mut removed = Vec::new();
        for (series, after) in &second {
            if let Some(&before) = first.get(series) {
                let delta = after - before;
                if delta.abs() > 0.0 {
                    deltas.push(MetricDelta {
                        series: series.clone(),
                        before,
                        after: *after,
                        delta,
                        per_second: delta / dt,
                    });
                }
            } else {
                added.push(MetricSeries {
                    series: series.clone(),
                    value: *after,
                });
            }
        }
        for (series, before) in &first {
            if !second.contains_key(series) {
                removed.push(MetricSeries {
                    series: series.clone(),
                    value: *before,
                });
            }
        }

        if opts.json {
            println!(
                "{}",
                json!({
                    "metrics": opts.metrics,
                    "elapsed_secs": dt,
                    "changed": deltas.len(),
                    "added": added,
                    "removed": removed,
                    "deltas": deltas,
                })
            );
        } else {
            println!(
                "metrics diff over {dt:.2}s ({} changed, {} added, {} removed):",
                deltas.len(),
                added.len(),
                removed.len()
            );
            for d in &deltas {
                println!(
                    "{:<55} {:>+12.2} ({:>+10.2}/s)",
                    d.series, d.delta, d.per_second
                );
            }
            for a in &added {
                println!("+ {:<53} {:>12.2}", a.series, a.value);
            }
            for r in &removed {
                println!("- {:<53} {:>12.2}", r.series, r.value);
            }
        }
        Ok(ExitCode::SUCCESS)
    })
}

pub(crate) struct DebugProfileOpts {
    pub metrics: String,
    pub seconds: u64,
    pub out: Option<PathBuf>,
    pub timeout_secs: u64,
    pub json: bool,
}

pub(crate) fn run_debug_profile(opts: DebugProfileOpts) -> Result<ExitCode, CliErr> {
    if opts.seconds == 0 || opts.seconds > 60 {
        return Err(CliErr::config("seconds must be between 1 and 60"));
    }
    if opts.timeout_secs == 0 {
        return Err(CliErr::config("timeout must be greater than 0"));
    }
    let out_path = opts.out.unwrap_or_else(|| {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        PathBuf::from(format!("axion-cpu-{ts}.folded"))
    });
    let total_timeout = Duration::from_secs(opts.seconds.saturating_add(opts.timeout_secs));
    let path = format!("/debug/pprof/profile?seconds={}", opts.seconds);
    let runtime = tokio::runtime::Runtime::new().map_err(|e| CliErr::runtime(e.to_string()))?;

    runtime.block_on(async move {
        let (status, bytes) =
            http_get_bytes(&opts.metrics, &path, total_timeout, MAX_PROFILE_BYTES)
                .await
                .map_err(|e| CliErr::runtime(format!("{} {path}: {e}", opts.metrics)))?;
        if status == 404 || status == 403 {
            return Err(CliErr::runtime(format!(
                "{} {path} returned HTTP {status} (enable --cpu-profile on the node and query via loopback)",
                opts.metrics
            )));
        }
        if status != 200 {
            return Err(CliErr::runtime(format!(
                "{} {path} returned HTTP {status}",
                opts.metrics
            )));
        }

        let mut opts_file = OpenOptions::new();
        opts_file.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts_file.mode(0o600);
        }
        let mut file = opts_file.open(&out_path).map_err(|e| {
            CliErr::runtime(format!("creating {}: {e}", out_path.display()))
        })?;
        if let Err(e) = file.write_all(&bytes) {
            drop(file);
            let _ = std::fs::remove_file(&out_path);
            return Err(CliErr::runtime(format!(
                "writing {}: {e}",
                out_path.display()
            )));
        }

        if opts.json {
            println!(
                "{}",
                json!({
                    "metrics": opts.metrics,
                    "seconds": opts.seconds,
                    "format": "folded",
                    "output": out_path.display().to_string(),
                    "bytes": bytes.len(),
                })
            );
        } else {
            println!(
                "wrote {} bytes ({}s folded-stack CPU profile) to {}",
                bytes.len(),
                opts.seconds,
                out_path.display()
            );
        }
        Ok(ExitCode::SUCCESS)
    })
}

fn opt_u64(v: Option<u64>) -> String {
    v.map_or_else(|| "-".into(), |n| n.to_string())
}
