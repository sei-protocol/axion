//! `axion state verify` — live AppHash/stateRoot comparison against a peer and
//! offline full LtHash recomputation from the local DB to detect disk rot.
//!
//! Offline verification never opens a database while a running node holds its
//! exclusive lock; it checks lock files first and refuses with a clear message.

use std::fs::OpenOptions;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use axion_lthash::LtHash;
use axion_storage::Retention;
use serde_json::{json, Value};

use crate::cli::CliErr;
use crate::config::StoreBackend;
use crate::db_snap::resolve_existing_backend;
use crate::http::{http_get, json_rpc_batch, PrometheusMetrics};

pub(crate) struct StateVerifyOpts {
    pub offline: bool,
    pub data: Option<PathBuf>,
    pub store: Option<StoreBackend>,
    pub height: Option<u64>,
    pub metrics: String,
    pub peer_metrics: Option<String>,
    pub rpc: String,
    pub peer_rpc: Option<String>,
    pub timeout_secs: u64,
    pub json: bool,
}

pub(crate) fn run_state_verify(opts: StateVerifyOpts) -> Result<ExitCode, CliErr> {
    if opts.timeout_secs == 0 {
        return Err(CliErr::config("timeout must be greater than 0"));
    }
    if opts.offline {
        let data = opts.data.ok_or_else(|| {
            CliErr::config("--offline requires --data <dir>, --home <dir>, or --config <file>")
        })?;
        return run_offline_verify(&data, opts.store, opts.json);
    }

    if opts.peer_metrics.is_none() && opts.peer_rpc.is_none() {
        return Err(CliErr::config(
            "state verify requires --peer-metrics <addr>, --peer-rpc <addr>, or --offline",
        ));
    }

    run_live_verify(opts)
}

/// Checks whether any known store lock file in `data` is currently held by
/// another process (e.g. a running `axion node`). Never creates files.
fn ensure_unlocked(data: &Path) -> Result<(), CliErr> {
    let candidates = [
        data.join("state").join("lock"),
        data.join("state.redb"),
        data.join("history.redb"),
    ];
    for path in candidates {
        if !path.is_file() {
            continue;
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .map_err(|e| CliErr::runtime(format!("checking lock on {}: {e}", path.display())))?;
        match file.try_lock() {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => {
                return Err(CliErr::runtime(format!(
                    "refusing offline state verify: {} is locked by a running node; stop the node first",
                    path.display()
                )));
            }
            Err(std::fs::TryLockError::Error(e)) => {
                return Err(CliErr::runtime(format!(
                    "checking lock on {}: {e}",
                    path.display()
                )));
            }
        }
        // Release the probe lock immediately before opening the store.
        let _ = file.unlock();
    }
    Ok(())
}

fn run_offline_verify(
    data: &Path,
    store_backend: Option<StoreBackend>,
    json: bool,
) -> Result<ExitCode, CliErr> {
    let (backend, backend_name) = resolve_existing_backend(data, store_backend)?;
    ensure_unlocked(data)?;

    let store = backend
        .open(data, Retention::ALL)
        .map_err(|e| CliErr::runtime(format!("{}: {e}", data.display())))?;
    let loaded = store
        .load()
        .map_err(|e| CliErr::runtime(format!("{}: {e}", data.display())))?;

    let Some((next_road, checked_road, tip, _unchecked, state)) = loaded else {
        return Err(CliErr::runtime(format!(
            "{}: store is empty (uninitialized)",
            data.display()
        )));
    };

    let stored = state.checksum();
    let mut lattice = LtHash::new();
    let mut rows_scanned: u64 = 0;

    if let Some(base) = state.base() {
        base.each(&mut |key, (_, value)| {
            lattice.update(key, None, Some(value));
            rows_scanned += 1;
            Ok(())
        })
        .map_err(|e| CliErr::runtime(format!("scanning state rows: {e}")))?;
    } else {
        for (key, (_, value)) in state.entries() {
            lattice.update(&key, None, Some(&value));
            rows_scanned += 1;
        }
    }

    let recomputed = lattice.checksum();
    let matched = recomputed == stored;
    let stored_hex = format!("0x{}", hex::encode(stored));
    let recomputed_hex = format!("0x{}", hex::encode(recomputed));
    let app_hash_hex = format!("0x{}", hex::encode(tip.app_hash));

    if json {
        println!(
            "{}",
            json!({
                "mode": "offline",
                "data": data,
                "store": backend_name,
                "next_road": next_road,
                "checked_road": checked_road,
                "rows_scanned": rows_scanned,
                "app_hash": app_hash_hex,
                "stored_state_hash": stored_hex,
                "recomputed_state_hash": recomputed_hex,
                "match": matched,
            })
        );
    } else {
        println!("mode:                  offline");
        println!("data:                  {}", data.display());
        println!("store:                 {backend_name}");
        println!("next_road:             {next_road}");
        println!("checked_road:          {checked_road}");
        println!("rows_scanned:          {rows_scanned}");
        println!("app_hash:              {app_hash_hex}");
        println!("stored_state_hash:     {stored_hex}");
        println!("recomputed_state_hash: {recomputed_hex}");
        println!(
            "result:                {}",
            if matched { "OK" } else { "MISMATCH" }
        );
    }

    if matched {
        Ok(ExitCode::SUCCESS)
    } else {
        Err(CliErr::runtime(format!(
            "state hash mismatch: stored {stored_hex} != recomputed {recomputed_hex}"
        )))
    }
}

fn run_live_verify(opts: StateVerifyOpts) -> Result<ExitCode, CliErr> {
    let timeout = Duration::from_secs(opts.timeout_secs);
    let runtime = tokio::runtime::Runtime::new().map_err(|e| CliErr::runtime(e.to_string()))?;

    runtime.block_on(async move {
        let mut all_ok = true;
        let mut apphash_report: Option<Value> = None;
        let mut rpc_report: Option<Value> = None;

        // 1. AppHash comparison via /apphash/<height> on local vs peer metrics endpoints.
        if let Some(ref peer_metrics) = opts.peer_metrics {
            let height = match opts.height {
                Some(h) => h,
                None => resolve_latest_metrics_height(&opts.metrics, timeout).await?,
            };
            let path = format!("/apphash/{height}");
            let (local_res, peer_res) = tokio::join!(
                http_get(&opts.metrics, &path, timeout),
                http_get(peer_metrics, &path, timeout),
            );
            let local_hash = extract_apphash(&opts.metrics, &path, local_res)?;
            let peer_hash = extract_apphash(peer_metrics, &path, peer_res)?;
            let matched = local_hash.eq_ignore_ascii_case(&peer_hash);
            if !matched {
                all_ok = false;
            }
            apphash_report = Some(json!({
                "height": height,
                "local_metrics": opts.metrics,
                "peer_metrics": peer_metrics,
                "local_app_hash": local_hash,
                "peer_app_hash": peer_hash,
                "match": matched,
            }));
        }

        // 2. Block hash & stateRoot comparison via JSON-RPC on local vs peer RPC endpoints.
        let mut rpc_err: Option<String> = None;
        if let Some(ref peer_rpc) = opts.peer_rpc {
            let rpc_check: Result<Value, CliErr> = async {
                let height = match opts.height {
                    Some(h) => h,
                    None => resolve_latest_rpc_height(&opts.rpc, timeout).await?,
                };
                let tag = format!("0x{height:x}");
                let calls = [("eth_getBlockByNumber", json!([tag, false]))];
                let (local_res, peer_res) = tokio::join!(
                    json_rpc_batch(&opts.rpc, &calls, timeout),
                    json_rpc_batch(peer_rpc, &calls, timeout),
                );
                let local_blk = extract_block(&opts.rpc, height, local_res)?;
                let peer_blk = extract_block(peer_rpc, height, peer_res)?;
                let local_hash = parse_hex32_field(&opts.rpc, &local_blk, "hash")?;
                let peer_hash = parse_hex32_field(peer_rpc, &peer_blk, "hash")?;
                let local_root = parse_hex32_field(&opts.rpc, &local_blk, "stateRoot")?;
                let peer_root = parse_hex32_field(peer_rpc, &peer_blk, "stateRoot")?;
                let matched = local_hash == peer_hash && local_root == peer_root;
                Ok(json!({
                    "height": height,
                    "local_rpc": opts.rpc,
                    "peer_rpc": peer_rpc,
                    "local_block_hash": local_hash,
                    "peer_block_hash": peer_hash,
                    "local_state_root": local_root,
                    "peer_state_root": peer_root,
                    "match": matched,
                }))
            }
            .await;
            match rpc_check {
                Ok(report) => {
                    if report["match"].as_bool() != Some(true) {
                        all_ok = false;
                    }
                    rpc_report = Some(report);
                }
                Err(e) => {
                    all_ok = false;
                    let msg = e.message;
                    rpc_err = Some(msg.clone());
                    rpc_report = Some(json!({
                        "local_rpc": opts.rpc,
                        "peer_rpc": peer_rpc,
                        "error": msg,
                        "match": false,
                    }));
                }
            }
        }

        if opts.json {
            println!(
                "{}",
                json!({
                    "mode": "live",
                    "match": all_ok,
                    "apphash": apphash_report,
                    "rpc": rpc_report,
                })
            );
        } else {
            println!("mode:   live");
            if let Some(ref r) = apphash_report {
                println!("height: {}", r["height"]);
                println!(
                    "local_app_hash: {}",
                    r["local_app_hash"].as_str().unwrap_or("-")
                );
                println!(
                    "peer_app_hash:  {}",
                    r["peer_app_hash"].as_str().unwrap_or("-")
                );
                println!(
                    "apphash:        {}",
                    if r["match"].as_bool() == Some(true) {
                        "OK"
                    } else {
                        "MISMATCH"
                    }
                );
            }
            if let Some(ref r) = rpc_report {
                if let Some(err) = r["error"].as_str() {
                    println!("rpc_error:      {err}");
                } else {
                    println!("height: {}", r["height"]);
                    println!(
                        "local_state_root: {}",
                        r["local_state_root"].as_str().unwrap_or("-")
                    );
                    println!(
                        "peer_state_root:  {}",
                        r["peer_state_root"].as_str().unwrap_or("-")
                    );
                    println!(
                        "local_block_hash: {}",
                        r["local_block_hash"].as_str().unwrap_or("-")
                    );
                    println!(
                        "peer_block_hash:  {}",
                        r["peer_block_hash"].as_str().unwrap_or("-")
                    );
                    println!(
                        "rpc:              {}",
                        if r["match"].as_bool() == Some(true) {
                            "OK"
                        } else {
                            "MISMATCH"
                        }
                    );
                }
            }
        }

        if all_ok {
            Ok(ExitCode::SUCCESS)
        } else if let Some(err) = rpc_err {
            Err(CliErr::runtime(err))
        } else {
            Err(CliErr::runtime("state verification mismatch against peer"))
        }
    })
}

async fn resolve_latest_metrics_height(addr: &str, timeout: Duration) -> Result<u64, CliErr> {
    let (status, body) = http_get(addr, "/metrics", timeout)
        .await
        .map_err(|e| CliErr::runtime(format!("{addr} /metrics: {e}")))?;
    if status != 200 {
        return Err(CliErr::runtime(format!(
            "{addr} /metrics returned HTTP {status}"
        )));
    }
    let m = PrometheusMetrics::parse(&body);
    m.get_u64("axion_checked_road")
        .or_else(|| m.get_u64("axion_next_road").and_then(|n| n.checked_sub(1)))
        .ok_or_else(|| {
            CliErr::runtime(format!(
                "{addr} /metrics did not report axion_checked_road or axion_next_road; pass --height"
            ))
        })
}

async fn resolve_latest_rpc_height(addr: &str, timeout: Duration) -> Result<u64, CliErr> {
    let res = json_rpc_batch(addr, &[("eth_blockNumber", json!([]))], timeout)
        .await
        .map_err(|e| CliErr::runtime(format!("{addr} RPC: {e}")))?;
    let val = res[0]
        .as_ref()
        .map_err(|e| CliErr::runtime(format!("eth_blockNumber: {e}")))?;
    let hex_str = val
        .as_str()
        .and_then(|s| s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")))
        .ok_or_else(|| CliErr::runtime(format!("invalid eth_blockNumber response: {val}")))?;
    u64::from_str_radix(hex_str, 16)
        .map_err(|e| CliErr::runtime(format!("invalid eth_blockNumber hex: {e}")))
}

fn extract_apphash(
    addr: &str,
    path: &str,
    res: Result<(u16, String), String>,
) -> Result<String, CliErr> {
    let (status, body) = res.map_err(|e| CliErr::runtime(format!("{addr} {path}: {e}")))?;
    if status == 404 {
        return Err(CliErr::runtime(format!(
            "{addr} {path} returned HTTP 404 (/apphash is served on loopback only; tunnel peer metrics over ssh -L or use --peer-rpc for remote peers)"
        )));
    }
    if status != 200 {
        return Err(CliErr::runtime(format!(
            "{addr} {path} returned HTTP {status}"
        )));
    }
    parse_hex32(body.trim())
        .map_err(|e| CliErr::runtime(format!("{addr} {path}: invalid 32-byte AppHash: {e}")))
}

fn extract_block(
    addr: &str,
    height: u64,
    res: Result<Vec<Result<Value, String>>, String>,
) -> Result<Value, CliErr> {
    let batch = res.map_err(|e| CliErr::runtime(format!("{addr} RPC: {e}")))?;
    let blk = batch[0]
        .as_ref()
        .map_err(|e| CliErr::runtime(format!("{addr} eth_getBlockByNumber({height}): {e}")))?
        .clone();
    if blk.is_null() {
        return Err(CliErr::runtime(format!(
            "{addr} has no block at height {height}"
        )));
    }
    let num_hex = blk
        .get("number")
        .and_then(Value::as_str)
        .and_then(|s| s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")))
        .ok_or_else(|| {
            CliErr::runtime(format!("{addr} block response missing hex number field"))
        })?;
    let got_height = u64::from_str_radix(num_hex, 16)
        .map_err(|e| CliErr::runtime(format!("{addr} invalid block number hex: {e}")))?;
    if got_height != height {
        return Err(CliErr::runtime(format!(
            "{addr} returned block {got_height} for requested height {height}"
        )));
    }
    Ok(blk)
}

fn parse_hex32_field(addr: &str, v: &Value, key: &str) -> Result<String, CliErr> {
    let raw = v
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| CliErr::runtime(format!("{addr} block response missing {key}")))?;
    parse_hex32(raw).map_err(|e| CliErr::runtime(format!("{addr} invalid 32-byte {key}: {e}")))
}

fn parse_hex32(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let bytes = hex::decode(stripped).map_err(|e| e.to_string())?;
    if bytes.len() != 32 {
        return Err(format!("expected 32 bytes, got {}", bytes.len()));
    }
    Ok(format!("0x{}", hex::encode(bytes)))
}
