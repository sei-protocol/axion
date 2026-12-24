//! Read-only chain and node inspection subcommands: `peers`, `road`, `tx`, and
//! `committee`. All live reads go strictly over HTTP (`/metrics`, `/apphash`,
//! JSON-RPC) without touching any live database files.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use axion_giga::genesis::Genesis;
use serde::Serialize;
use serde_json::{json, Value};

use crate::cli::CliErr;
use crate::config::PeerConfig;
use crate::http::{http_get, json_rpc_batch, PrometheusMetrics};

pub(crate) struct PeersOpts {
    pub metrics: String,
    pub configured_peers: Vec<PeerConfig>,
    pub timeout_secs: u64,
    pub json: bool,
}

#[derive(Debug, Serialize)]
struct PeerRow {
    peer: String,
    connected: bool,
    quiet_seconds: Option<f64>,
    messages: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    evm_rpc: Option<String>,
}

pub(crate) fn run_peers(opts: PeersOpts) -> Result<ExitCode, CliErr> {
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

        let mut cfg_by_key: BTreeMap<String, &PeerConfig> = BTreeMap::new();
        for p in &opts.configured_peers {
            let key = if !p.validator_key.is_empty() {
                p.validator_key.as_str()
            } else if !p.node_key.is_empty() {
                p.node_key.as_str()
            } else {
                p.address.as_str()
            };
            cfg_by_key.insert(key.to_owned(), p);
        }

        let mut map: BTreeMap<String, PeerRow> = BTreeMap::new();
        for s in m.samples("axion_validator_peer_connected") {
            if let Some(peer) = s.labels.get("peer") {
                let row = map.entry(peer.clone()).or_insert_with(|| PeerRow {
                    peer: peer.clone(),
                    connected: false,
                    quiet_seconds: None,
                    messages: None,
                    address: None,
                    evm_rpc: None,
                });
                row.connected = s.value >= 1.0;
            }
        }
        for s in m.samples("axion_validator_peer_quiet_seconds") {
            if let Some(peer) = s.labels.get("peer") {
                let row = map.entry(peer.clone()).or_insert_with(|| PeerRow {
                    peer: peer.clone(),
                    connected: false,
                    quiet_seconds: None,
                    messages: None,
                    address: None,
                    evm_rpc: None,
                });
                row.quiet_seconds = Some(s.value);
            }
        }
        for s in m.samples("axion_validator_peer_messages_total") {
            if let Some(peer) = s.labels.get("peer") {
                let row = map.entry(peer.clone()).or_insert_with(|| PeerRow {
                    peer: peer.clone(),
                    connected: false,
                    quiet_seconds: None,
                    messages: None,
                    address: None,
                    evm_rpc: None,
                });
                row.messages = Some(row.messages.unwrap_or(0).saturating_add(s.value as u64));
            }
        }
        let closed_total = m.sum("axion_validator_peer_closed_total").map(|v| v as u64);

        // Enrich with configured peer addresses when label prefixes match.
        for row in map.values_mut() {
            if let Some(cfg) = cfg_by_key
                .iter()
                .find(|(k, _)| k.starts_with(&row.peer) || row.peer.starts_with(k.as_str()))
                .map(|(_, c)| *c)
            {
                row.address = Some(cfg.address.clone());
                row.evm_rpc = cfg.evm_rpc.clone();
            }
        }

        let mut wire_rx_bytes: Option<u64> = None;
        let mut wire_tx_bytes: Option<u64> = None;
        for s in m.samples("axion_p2p_message_bytes_total") {
            match s.labels.get("direction").map(String::as_str) {
                Some("received") | Some("in") | Some("recv") => {
                    wire_rx_bytes = Some(wire_rx_bytes.unwrap_or(0).saturating_add(s.value as u64));
                }
                Some("sent") | Some("out") | Some("send") => {
                    wire_tx_bytes = Some(wire_tx_bytes.unwrap_or(0).saturating_add(s.value as u64));
                }
                _ => {}
            }
        }

        let peers: Vec<PeerRow> = map.into_values().collect();
        let connected = peers.iter().filter(|p| p.connected).count();
        let total = peers.len();

        if opts.json {
            println!(
                "{}",
                json!({
                    "metrics": opts.metrics,
                    "connected": connected,
                    "total": total,
                    "closed_total": closed_total,
                    "wire_rx_bytes": wire_rx_bytes,
                    "wire_tx_bytes": wire_tx_bytes,
                    "peers": peers,
                })
            );
        } else {
            let closed_suffix = closed_total.map_or_else(String::new, |c| format!(" closed={c}"));
            println!(
                "peers: {connected}/{total} connected{closed_suffix} ({})",
                opts.metrics
            );
            if !peers.is_empty() {
                println!(
                    "{:<18} {:<6} {:>9} {:>12}  ADDRESS",
                    "PEER", "STATE", "QUIET", "MESSAGES"
                );
                for p in &peers {
                    let st = if p.connected { "UP" } else { "DOWN" };
                    let quiet = p
                        .quiet_seconds
                        .map_or_else(|| "-".into(), |q| format!("{q:.1}s"));
                    let msgs = p.messages.map_or_else(|| "-".into(), |n| n.to_string());
                    let addr = p.address.as_deref().unwrap_or("-");
                    println!("{:<18} {:<6} {:>9} {:>12}  {addr}", p.peer, st, quiet, msgs);
                }
            }
        }
        Ok(ExitCode::SUCCESS)
    })
}

pub(crate) struct RoadOpts {
    pub height: String,
    pub rpc: String,
    pub metrics: Option<String>,
    pub receipts: bool,
    pub timeout_secs: u64,
    pub json: bool,
}

pub(crate) fn parse_block_tag(raw: &str) -> Result<(String, Option<u64>), CliErr> {
    let s = raw.trim();
    if matches!(s, "latest" | "earliest" | "pending" | "safe" | "finalized") {
        return Ok((s.to_owned(), None));
    }
    if let Some(hex_part) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        let n = u64::from_str_radix(hex_part, 16)
            .map_err(|_| CliErr::config(format!("invalid road height {raw:?}")))?;
        return Ok((format!("0x{n:x}"), Some(n)));
    }
    let n = s
        .parse::<u64>()
        .map_err(|_| CliErr::config(format!("invalid road height {raw:?}")))?;
    Ok((format!("0x{n:x}"), Some(n)))
}

pub(crate) fn run_road(opts: RoadOpts) -> Result<ExitCode, CliErr> {
    if opts.timeout_secs == 0 {
        return Err(CliErr::config("timeout must be greater than 0"));
    }
    let (tag, parsed_height) = parse_block_tag(&opts.height)?;
    let timeout = Duration::from_secs(opts.timeout_secs);
    let runtime = tokio::runtime::Runtime::new().map_err(|e| CliErr::runtime(e.to_string()))?;

    runtime.block_on(async move {
        let (block, receipts) = if opts.receipts && parsed_height.is_some() {
            let calls = [
                ("eth_getBlockByNumber", json!([tag, false])),
                ("eth_getBlockReceipts", json!([tag])),
            ];
            let results = json_rpc_batch(&opts.rpc, &calls, timeout)
                .await
                .map_err(|e| CliErr::runtime(format!("{} RPC: {e}", opts.rpc)))?;
            let block = results[0]
                .as_ref()
                .map_err(|e| CliErr::runtime(format!("eth_getBlockByNumber: {e}")))?
                .clone();
            if block.is_null() {
                return Err(CliErr::runtime(format!("road {} not found", opts.height)));
            }
            let r = results[1]
                .as_ref()
                .map_err(|e| CliErr::runtime(format!("eth_getBlockReceipts: {e}")))?
                .clone();
            (block, (!r.is_null()).then_some(r))
        } else {
            let calls = [("eth_getBlockByNumber", json!([tag, false]))];
            let results = json_rpc_batch(&opts.rpc, &calls, timeout)
                .await
                .map_err(|e| CliErr::runtime(format!("{} RPC: {e}", opts.rpc)))?;
            let block = results[0]
                .as_ref()
                .map_err(|e| CliErr::runtime(format!("eth_getBlockByNumber: {e}")))?
                .clone();
            if block.is_null() {
                return Err(CliErr::runtime(format!("road {} not found", opts.height)));
            }
            let receipts = if opts.receipts {
                // Pin receipts to the concrete block number returned for symbolic tags like "latest".
                let pin = block.get("number").and_then(Value::as_str).unwrap_or(&tag);
                let r_calls = [("eth_getBlockReceipts", json!([pin]))];
                let r_res = json_rpc_batch(&opts.rpc, &r_calls, timeout)
                    .await
                    .map_err(|e| CliErr::runtime(format!("{} RPC: {e}", opts.rpc)))?;
                let r = r_res[0]
                    .as_ref()
                    .map_err(|e| CliErr::runtime(format!("eth_getBlockReceipts: {e}")))?
                    .clone();
                (!r.is_null()).then_some(r)
            } else {
                None
            };
            (block, receipts)
        };

        let resolved_height = parsed_height.or_else(|| {
            block
                .get("number")
                .and_then(Value::as_str)
                .and_then(parse_hex_u64)
        });

        let app_hash = match (&opts.metrics, resolved_height) {
            (Some(metrics_addr), Some(h)) => {
                match http_get(metrics_addr, &format!("/apphash/{h}"), timeout).await {
                    Ok((200, body)) => {
                        let trimmed = body.trim();
                        trimmed
                            .strip_prefix("0x")
                            .or_else(|| trimmed.strip_prefix("0X"))
                            .and_then(|h| hex::decode(h).ok())
                            .filter(|b| b.len() == 32)
                            .map(|b| format!("0x{}", hex::encode(b)))
                    }
                    _ => None,
                }
            }
            _ => None,
        };

        if opts.json {
            println!(
                "{}",
                json!({
                    "height": resolved_height,
                    "app_hash": app_hash,
                    "block": block,
                    "receipts": receipts,
                })
            );
        } else {
            let num_str = resolved_height.map_or_else(
                || str_field(&block, "number").to_owned(),
                |h| format!("{h} (0x{h:x})"),
            );
            let tx_count = block
                .get("transactions")
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            println!("road:        {num_str}");
            println!("hash:        {}", str_field(&block, "hash"));
            println!("parent:      {}", str_field(&block, "parentHash"));
            println!("state_root:  {}", str_field(&block, "stateRoot"));
            if let Some(ref ah) = app_hash {
                println!("app_hash:    {ah}");
            }
            println!("timestamp:   {}", fmt_hex_u64_field(&block, "timestamp"));
            println!(
                "gas:         {} / {}",
                fmt_hex_u64_field(&block, "gasUsed"),
                fmt_hex_u64_field(&block, "gasLimit")
            );
            println!("txs:         {tx_count}");
            if let Some(arr) = receipts.as_ref().and_then(Value::as_array) {
                println!("receipts:    {}", arr.len());
                for r in arr {
                    let tx_hash = str_field(r, "transactionHash");
                    let status = match str_field(r, "status") {
                        "0x1" => "ok",
                        "0x0" => "revert",
                        other => other,
                    };
                    let gas = fmt_hex_u64_field(r, "gasUsed");
                    let logs = r.get("logs").and_then(Value::as_array).map_or(0, Vec::len);
                    println!("  {tx_hash}  status={status}  gas={gas}  logs={logs}");
                }
            }
        }
        Ok(ExitCode::SUCCESS)
    })
}

pub(crate) struct TxOpts {
    pub hash: String,
    pub rpc: String,
    pub timeout_secs: u64,
    pub json: bool,
}

pub(crate) fn validate_tx_hash(raw: &str) -> Result<String, CliErr> {
    let s = raw.trim();
    let hex_part = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    if hex_part.len() != 64 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(CliErr::config(format!(
            "invalid transaction hash {raw:?}: expected 32-byte hex string"
        )));
    }
    Ok(format!("0x{}", hex_part.to_ascii_lowercase()))
}

pub(crate) fn run_tx(opts: TxOpts) -> Result<ExitCode, CliErr> {
    if opts.timeout_secs == 0 {
        return Err(CliErr::config("timeout must be greater than 0"));
    }
    let hash = validate_tx_hash(&opts.hash)?;
    let timeout = Duration::from_secs(opts.timeout_secs);
    let runtime = tokio::runtime::Runtime::new().map_err(|e| CliErr::runtime(e.to_string()))?;

    runtime.block_on(async move {
        let calls = [
            ("eth_getTransactionByHash", json!([hash])),
            ("eth_getTransactionReceipt", json!([hash])),
        ];
        let results = json_rpc_batch(&opts.rpc, &calls, timeout)
            .await
            .map_err(|e| CliErr::runtime(format!("{} RPC: {e}", opts.rpc)))?;
        let tx = results[0]
            .as_ref()
            .map_err(|e| CliErr::runtime(format!("eth_getTransactionByHash: {e}")))?
            .clone();
        let receipt = results[1]
            .as_ref()
            .map_err(|e| CliErr::runtime(format!("eth_getTransactionReceipt: {e}")))?
            .clone();
        if tx.is_null() && receipt.is_null() {
            return Err(CliErr::runtime(format!("transaction {hash} not found")));
        }

        if opts.json {
            println!(
                "{}",
                json!({
                    "hash": hash,
                    "transaction": if tx.is_null() { Value::Null } else { tx },
                    "receipt": if receipt.is_null() { Value::Null } else { receipt },
                })
            );
        } else {
            let status = if receipt.is_null() {
                "pending"
            } else {
                match str_field(&receipt, "status") {
                    "0x1" => "success",
                    "0x0" => "reverted",
                    other => other,
                }
            };
            println!("hash:        {hash}");
            println!("status:      {status}");
            let blk = if !receipt.is_null() {
                fmt_hex_u64_field(&receipt, "blockNumber")
            } else {
                fmt_hex_u64_field(&tx, "blockNumber")
            };
            println!("road:        {blk}");
            if !tx.is_null() {
                println!("from:        {}", str_field(&tx, "from"));
                println!(
                    "to:          {}",
                    tx.get("to")
                        .and_then(Value::as_str)
                        .unwrap_or("(contract creation)")
                );
                println!("nonce:       {}", fmt_hex_u64_field(&tx, "nonce"));
                println!("value:       {}", str_field(&tx, "value"));
                println!("gas_limit:   {}", fmt_hex_u64_field(&tx, "gas"));
                println!("type:        {}", str_field(&tx, "type"));
            }
            if !receipt.is_null() {
                println!("gas_used:    {}", fmt_hex_u64_field(&receipt, "gasUsed"));
                let logs = receipt
                    .get("logs")
                    .and_then(Value::as_array)
                    .map_or(0, Vec::len);
                println!("logs:        {logs}");
            }
        }
        Ok(ExitCode::SUCCESS)
    })
}

pub(crate) struct CommitteeOpts {
    pub genesis: PathBuf,
    pub metrics: Option<String>,
    pub timeout_secs: u64,
    pub json: bool,
}

#[derive(Debug, Serialize)]
struct CommitteeMember {
    index: usize,
    validator_key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    evm_voter: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pq_root_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    commits: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    timeouts: Option<u64>,
}

pub(crate) fn run_committee(opts: CommitteeOpts) -> Result<ExitCode, CliErr> {
    if opts.timeout_secs == 0 {
        return Err(CliErr::config("timeout must be greater than 0"));
    }
    let genesis = Genesis::from_path(&opts.genesis).map_err(CliErr::config)?;
    let n = genesis.validators.len();
    let quorum = (2 * n) / 3 + 1;

    let live_metrics = if let Some(ref addr) = opts.metrics {
        let timeout = Duration::from_secs(opts.timeout_secs);
        let runtime = tokio::runtime::Runtime::new().map_err(|e| CliErr::runtime(e.to_string()))?;
        runtime.block_on(async {
            match http_get(addr, "/metrics", timeout).await {
                Ok((200, body)) => Some(PrometheusMetrics::parse(&body)),
                _ => None,
            }
        })
    } else {
        None
    };

    let epoch = live_metrics
        .as_ref()
        .and_then(|m| m.get_u64("axion_validator_epoch"));

    let mut leader_stats: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    if let Some(ref m) = live_metrics {
        for s in m.samples("axion_validator_leader_commits_total") {
            if let Some(l) = s.labels.get("leader") {
                leader_stats.entry(l.clone()).or_default().0 = s.value as u64;
            }
        }
        for s in m.samples("axion_validator_leader_timeouts_total") {
            if let Some(l) = s.labels.get("leader") {
                leader_stats.entry(l.clone()).or_default().1 = s.value as u64;
            }
        }
    }

    let members: Vec<CommitteeMember> = genesis
        .validators
        .iter()
        .enumerate()
        .map(|(index, v)| {
            let key_hex = hex::encode(v.validator_key);
            let live = leader_stats
                .iter()
                .find(|(label, _)| {
                    key_hex.starts_with(label.as_str()) || label.starts_with(&key_hex)
                })
                .map(|(_, stats)| *stats);
            CommitteeMember {
                index,
                validator_key: format!("0x{key_hex}"),
                evm_voter: v.evm_voter.map(|a| format!("{a:#x}")),
                pq_root_key: v.pq_root_key.map(|k| format!("0x{}", hex::encode(k))),
                commits: live.map(|s| s.0),
                timeouts: live.map(|s| s.1),
            }
        })
        .collect();

    if opts.json {
        println!(
            "{}",
            json!({
                "chain_id": genesis.chain_id,
                "evm_chain_id": genesis.evm_chain_id,
                "genesis_hash": format!("0x{}", hex::encode(genesis.hash())),
                "committee_size": n,
                "quorum": quorum,
                "epoch": epoch,
                "validators": members,
            })
        );
    } else {
        println!(
            "chain:     {} (evm={})",
            genesis.chain_id, genesis.evm_chain_id
        );
        println!("committee: {n} validators (quorum {quorum})");
        if let Some(ep) = epoch {
            println!("epoch:     {ep}");
        }
        println!(
            "{:<5} {:<68} {:>9} {:>9}",
            "IDX", "VALIDATOR_KEY", "COMMITS", "TIMEOUTS"
        );
        for m in &members {
            let c = m.commits.map_or_else(|| "-".into(), |v| v.to_string());
            let t = m.timeouts.map_or_else(|| "-".into(), |v| v.to_string());
            println!("{:<5} {:<68} {:>9} {:>9}", m.index, m.validator_key, c, t);
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn str_field<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("-")
}

fn parse_hex_u64(s: &str) -> Option<u64> {
    let h = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"))?;
    u64::from_str_radix(h, 16).ok()
}

fn fmt_hex_u64_field(v: &Value, key: &str) -> String {
    match v.get(key).and_then(Value::as_str) {
        Some(s) => match parse_hex_u64(s) {
            Some(n) => n.to_string(),
            None => s.to_owned(),
        },
        None => "-".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_block_tags_and_tx_hashes() {
        assert_eq!(parse_block_tag("latest").unwrap(), ("latest".into(), None));
        assert_eq!(parse_block_tag("42").unwrap(), ("0x2a".into(), Some(42)));
        assert_eq!(parse_block_tag("0x2A").unwrap(), ("0x2a".into(), Some(42)));
        assert!(parse_block_tag("notanumber").is_err());

        let h = "0x".to_owned() + &"AB".repeat(32);
        assert_eq!(
            validate_tx_hash(&h).unwrap(),
            "0x".to_owned() + &"ab".repeat(32)
        );
        assert!(validate_tx_hash("0x1234").is_err());
    }
}
