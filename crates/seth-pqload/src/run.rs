//! Drives one workload against a running network at stepped open-loop
//! rates. Each step signs its transactions first, then sends them on a
//! fixed schedule whatever the chain answers, and watches the follower's
//! blocks for them.

use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use alloy_primitives::{Address, Bytes, TxKind, B256, U256};
use jsonrpsee::core::client::ClientT;
use jsonrpsee::core::params::{ArrayParams, BatchRequestBuilder};
use jsonrpsee::http_client::{HttpClient, HttpClientBuilder};
use rayon::prelude::*;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;

use crate::{auth, flag, net, tx_hash, Account, Auth, Call};

const ERC20: &str = include_str!("../contracts/erc20.hex");
const CLOB: &str = include_str!("../contracts/clob.hex");
/// The most transactions one batch request carries: under the server's
/// 5 MiB body limit at the largest ML-DSA-87 transaction.
const BATCH: usize = 200;
/// The requests in flight at once to one validator.
const WORKERS: usize = 16;
const TICK: Duration = Duration::from_millis(20);
/// How long after a step's window its in-flight transactions may still land
/// and count as drained.
const DRAIN: Duration = Duration::from_secs(10);
/// The kernel's clock ticks a second, in which `/proc` counts CPU time.
const CLK_TCK: f64 = 100.0;

struct Node {
    name: String,
    host: String,
    metrics: u16,
    rpc: HttpClient,
}

fn client(host: &str, port: u16) -> Result<HttpClient, String> {
    HttpClientBuilder::default()
        .max_request_size(16 << 20)
        .max_response_size(64 << 20)
        .request_timeout(Duration::from_secs(30))
        .build(format!("http://{host}:{port}"))
        .map_err(|e| e.to_string())
}

async fn call(rpc: &HttpClient, method: &str, args: Vec<Value>) -> Result<Value, String> {
    let mut params = ArrayParams::new();
    for arg in args {
        params.insert(arg).map_err(|e| e.to_string())?;
    }
    let answer = rpc.request(method, params).await;
    answer.map_err(|e| format!("{method}: {e}"))
}

fn quantity(value: &Value) -> u64 {
    let digits = value.as_str().and_then(|s| s.strip_prefix("0x"));
    digits
        .and_then(|d| u64::from_str_radix(d, 16).ok())
        .unwrap_or(0)
}

/// What the harness reads off the machine at one moment.
struct Snapshot {
    at: Instant,
    /// CPU seconds of all validators, and of the follower.
    cpu: (f64, f64),
    /// Bytes the validators' consensus ports carried, if counted.
    p2p: Option<u64>,
    /// The bytes each validator has written to its peers' sockets.
    written: Vec<u64>,
    /// The validators' committee signatures: made, seconds making them,
    /// verified, seconds verifying them.
    hot: [f64; 4],
    /// The messages and payload bytes every node has sent on each kind of
    /// stream, where the nodes write them.
    wire: BTreeMap<u64, [u64; 2]>,
    /// What validators spent checking transaction signatures: the seconds
    /// their clocks counted, the classical senders they recovered and the
    /// SIP-5 signatures they verified.
    verify: [f64; 3],
    heads: (u64, u64),
}

/// CPU seconds `pid` has used.
fn cpu_seconds(pid: &str) -> f64 {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
    // The fields after the command name, which may hold spaces.
    let fields: Vec<&str> = stat
        .rsplit(')')
        .next()
        .unwrap_or_default()
        .split(' ')
        .collect();
    let ticks = |i: usize| {
        fields
            .get(i)
            .and_then(|f| f.parse::<f64>().ok())
            .unwrap_or(0.0)
    };
    (ticks(12) + ticks(13)) / CLK_TCK
}

/// The bytes the `PQRACE` chain counted: every packet to or from a
/// validator's consensus port.
fn p2p_bytes() -> Option<u64> {
    let out = Command::new("sudo")
        .args(["-n", "iptables", "-nvxL", "PQRACE"])
        .output()
        .ok()?;
    out.status.success().then(|| {
        let rows = String::from_utf8_lossy(&out.stdout);
        let bytes = |row: &str| {
            row.split_whitespace()
                .nth(1)
                .and_then(|b| b.parse::<u64>().ok())
        };
        rows.lines().skip(2).filter_map(bytes).sum()
    })
}

/// The metrics `node` serves, or nothing if it does not answer.
fn metrics(node: &Node) -> String {
    let fetch = || -> std::io::Result<String> {
        let mut stream = TcpStream::connect((node.host.as_str(), node.metrics))?;
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        stream.write_all(b"GET /metrics HTTP/1.0\r\nHost: localhost\r\n\r\n")?;
        let mut body = String::new();
        stream.read_to_string(&mut body)?;
        Ok(body)
    };
    fetch().unwrap_or_default()
}

fn value(row: &str) -> Option<f64> {
    row.rsplit(' ').next().and_then(|v| v.parse::<f64>().ok())
}

/// The sum of the rows of `body` that start with `name`.
fn metric(body: &str, name: &str) -> f64 {
    let named = |row: &&str| row.starts_with(name);
    body.lines().filter(named).filter_map(value).sum()
}

/// The seconds a node says it spent recovering senders and verifying SIP-5
/// signatures, and how many of each it did, from its metrics `body`.
fn verified(body: &str) -> [f64; 3] {
    [
        metric(body, "seth_follow_recover_seconds_total{")
            + metric(body, "seth_follow_pq_verify_seconds_total "),
        metric(body, "seth_follow_recoveries_total{"),
        metric(body, "seth_follow_pq_verifies_total "),
    ]
}

/// The messages and bytes a node has sent on each stream kind, from its
/// metrics `body`.
fn wire_of(body: &str, sent: &mut BTreeMap<u64, [u64; 2]>) {
    for (name, at) in [
        ("seth_p2p_sent_total{kind=\"", 0),
        ("seth_p2p_sent_bytes_total{kind=\"", 1),
    ] {
        for row in body.lines().filter_map(|row| row.strip_prefix(name)) {
            let kind = row.split('"').next().and_then(|k| k.parse::<u64>().ok());
            if let (Some(kind), Some(v)) = (kind, value(row)) {
                sent.entry(kind).or_default()[at] += v as u64;
            }
        }
    }
}

struct Net {
    validators: Vec<Node>,
    follower: Node,
    /// The index in `validators` of each lane owner, in committee order.
    owners: Vec<usize>,
    pids: HashMap<String, String>,
    /// What `net` measured a signature check to cost.
    calibration: Value,
}

impl Net {
    fn read(dir: &str, pids: Option<&&str>) -> Result<Self, String> {
        let nodes =
            std::fs::read_to_string(format!("{dir}/nodes.tsv")).map_err(|e| e.to_string())?;
        let mut all = Vec::new();
        for row in nodes.lines() {
            let fields: Vec<&str> = row.split('\t').collect();
            let (name, rpc, metrics, host) = match fields[..] {
                [name, _p2p, rpc, metrics] => (name, rpc, metrics, "127.0.0.1"),
                [name, _p2p, rpc, metrics, host] => (name, rpc, metrics, host),
                _ => return Err(format!("nodes.tsv: {row}")),
            };
            let port = |p: &str| p.parse::<u16>().map_err(|_| format!("nodes.tsv: {row}"));
            all.push(Node {
                name: name.into(),
                host: host.into(),
                metrics: port(metrics)?,
                rpc: client(host, port(rpc)?)?,
            });
        }
        let follower = all.pop().ok_or("nodes.tsv is empty")?;
        // A sender's lane is its hash's place among the validator keys.
        let mut owners: Vec<usize> = (0..all.len()).collect();
        owners.sort_by_key(|i| seth_p2p::ed25519::public(&net::seed(b"validator", *i as u64)));
        let pids = match pids {
            Some(path) => std::fs::read_to_string(path)
                .map_err(|e| e.to_string())?
                .lines()
                .filter_map(|row| row.split_once(' '))
                .map(|(name, pid)| (name.to_owned(), pid.to_owned()))
                .collect(),
            None => HashMap::new(),
        };
        let calibration = std::fs::read_to_string(format!("{dir}/calibration.json"));
        let calibration = serde_json::from_str(&calibration.map_err(|e| e.to_string())?);
        Ok(Self {
            calibration: calibration.map_err(|e| e.to_string())?,
            validators: all,
            follower,
            owners,
            pids,
        })
    }

    /// The validator whose lane sequences `sender`.
    fn owner(&self, sender: Address) -> usize {
        let hash = Sha256::digest(sender);
        let n = self.owners.len() as u128;
        let place = hash
            .iter()
            .fold(0u128, |r, b| ((r << 8) | u128::from(*b)) % n);
        self.owners[place as usize]
    }

    async fn snapshot(&self) -> Snapshot {
        let bodies: Vec<String> = self.validators.par_iter().map(metrics).collect();
        let follower = metrics(&self.follower);
        // A node's own count of its CPU time, unless its pid is given.
        let cpu = |node: &Node, body: &str| match self.pids.get(&node.name) {
            Some(pid) => cpu_seconds(pid),
            None => metric(body, "seth_process_cpu_seconds_total "),
        };
        let mut wire = BTreeMap::new();
        for body in bodies.iter().chain([&follower]) {
            wire_of(body, &mut wire);
        }
        let all = |i: usize| bodies.iter().map(|b| verified(b)[i]).sum();
        Snapshot {
            at: Instant::now(),
            cpu: (
                self.validators
                    .iter()
                    .zip(&bodies)
                    .map(|(v, b)| cpu(v, b))
                    .sum(),
                cpu(&self.follower, &follower),
            ),
            p2p: p2p_bytes(),
            written: bodies
                .iter()
                .map(|b| metric(b, "seth_p2p_written_bytes_total ") as u64)
                .collect(),
            wire,
            hot: [
                "seth_hot_signs_total ",
                "seth_hot_sign_seconds_total ",
                "seth_hot_verifies_total ",
                "seth_hot_verify_seconds_total ",
            ]
            .map(|name| bodies.iter().map(|b| metric(b, name)).sum()),
            verify: [all(0), all(1), all(2)],
            heads: (
                head_of(&self.validators[0]).await,
                head_of(&self.follower).await,
            ),
        }
    }

    /// Sends `raw` to its lane and waits for the follower to execute it.
    async fn deploy(
        &self,
        deployer: &Account,
        code: Vec<u8>,
        max_fee: u128,
    ) -> Result<Address, String> {
        let address = json!(format!("{:#x}", deployer.address));
        let nonce = call(
            &self.follower.rpc,
            "eth_getTransactionCount",
            vec![address, json!("latest")],
        )
        .await?;
        let nonce = quantity(&nonce);
        if nonce > 0 {
            // Another loader on this network has deployed it already.
            let shared = deployer.address.create(0);
            let code = call(
                &self.follower.rpc,
                "eth_getCode",
                vec![json!(format!("{shared:#x}")), json!("latest")],
            )
            .await?;
            return match code.as_str() {
                Some(code) if code.len() > 2 => Ok(shared),
                _ => Err(format!(
                    "the deployer has sent {nonce} transactions but made no contract"
                )),
            };
        }
        let raw = deployer.sign(&Call {
            nonce,
            to: TxKind::Create,
            value: U256::ZERO,
            data: code.into(),
            gas_limit: 12_000_000,
            max_fee,
        });
        let owner = &self.validators[self.owner(deployer.address)].rpc;
        // A validator that has only just started refuses until its view of
        // the state holds the genesis. Loaders split over one network all
        // send the same deployment, and share the contract it makes.
        let mut tries = 0;
        let hash = loop {
            let tx = json!(format!("0x{}", hex::encode(&raw)));
            match call(owner, "eth_sendRawTransaction", vec![tx]).await {
                Ok(hash) => break hash,
                Err(why) if why.contains("already known") => {
                    break json!(format!("{:#x}", tx_hash(&raw)))
                }
                Err(why) if tries == 60 => return Err(why),
                Err(_) => tokio::time::sleep(Duration::from_secs(1)).await,
            }
            tries += 1;
        };
        for _ in 0..300 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let receipt = call(
                &self.follower.rpc,
                "eth_getTransactionReceipt",
                vec![hash.clone()],
            )
            .await?;
            if receipt.is_null() {
                continue;
            }
            let created = receipt["contractAddress"]
                .as_str()
                .and_then(|a| a.parse().ok());
            return match (quantity(&receipt["status"]), created) {
                (1, Some(address)) => Ok(address),
                _ => Err(format!("the deployment failed: {receipt}")),
            };
        }
        Err("the deployment was not executed within 30 s".into())
    }
}

/// The number of `node`'s head block, or 0 if it does not answer.
async fn head_of(node: &Node) -> u64 {
    quantity(
        &call(&node.rpc, "eth_blockNumber", vec![])
            .await
            .unwrap_or_default(),
    )
}

/// What each transaction of a workload calls.
enum Workload {
    Noop,
    /// One wei to the sender's neighbour.
    Transfer,
    Erc20(Address),
    Clob(Address),
}

impl Workload {
    /// The call of `sender`, whose neighbour among the step's accounts is
    /// `next`.
    fn call(&self, sender: Address, next: Address, nonce: u64, max_fee: u128) -> Call {
        let word = |bytes: &[u8]| [&[0; 32][bytes.len()..], bytes].concat();
        let mut value = U256::ZERO;
        let (to, data, gas_limit) = match self {
            Self::Noop => (sender, Vec::new(), 21_000),
            Self::Transfer => {
                value = U256::from(1);
                (next, Vec::new(), 21_000)
            }
            Self::Erc20(token) => {
                let transfer = [
                    &[0xa9, 0x05, 0x9c, 0xbb][..],
                    &word(next.as_slice()),
                    &word(&[1]),
                ];
                (*token, transfer.concat(), 300_000)
            }
            Self::Clob(clob) => {
                let place_next = [&[0xb5, 0x73, 0x90, 0xd2][..], &word(&[])];
                (*clob, place_next.concat(), 600_000)
            }
        };
        Call {
            nonce,
            to: TxKind::Call(to),
            value,
            data: Bytes::from(data),
            gas_limit,
            max_fee,
        }
    }
}

/// `p` of the sorted `latencies`, in milliseconds.
fn percentile(latencies: &[Duration], p: f64) -> Value {
    match latencies.len() {
        0 => Value::Null,
        n => json!(latencies[((n - 1) as f64 * p) as usize].as_secs_f64() * 1e3),
    }
}

pub fn run(flags: &HashMap<&str, &str>) -> Result<(), String> {
    let runtime = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
    runtime.block_on(drive(flags))
}

async fn drive(flags: &HashMap<&str, &str>) -> Result<(), String> {
    let dir: String = flag(flags, "dir")?;
    let auth = auth(flags)?;
    let name: String = flag(flags, "workload")?;
    let rates: String = flag(flags, "rates")?;
    let rates: Vec<u64> = (rates.split(',').map(str::parse).collect::<Result<_, _>>())
        .map_err(|_| "--rates takes numbers")?;
    let first: u64 = flag(flags, "first-account")?;
    let per_step: u64 = flag(flags, "accounts")?;
    let secs: u64 = flag(flags, "step-secs")?;
    let out: String = flag(flags, "out")?;
    let net = Arc::new(Net::read(&dir, flags.get("pids"))?);

    let price = call(&net.follower.rpc, "eth_gasPrice", vec![]).await?;
    let max_fee = (u128::from(quantity(&price)) * 4).max(1_000_000_000);
    let deployer = Account::new(0, auth);
    let code = |hex_code: &str, args: &[u8]| {
        let code = hex::decode(hex_code.trim()).expect("the contract is hex");
        [&code[..], args].concat()
    };
    let workload = match name.as_str() {
        "noop" => Workload::Noop,
        "transfer" => Workload::Transfer,
        "erc20" => {
            // (string name, string symbol), both "T".
            let mut args = [0u8; 192];
            (args[31], args[63], args[95], args[96]) = (0x40, 0x80, 1, b'T');
            (args[159], args[160]) = (1, b'T');
            Workload::Erc20(net.deploy(&deployer, code(ERC20, &args), max_fee).await?)
        }
        "clob" => Workload::Clob(net.deploy(&deployer, code(CLOB, &[]), max_fee).await?),
        _ => return Err(format!("--workload {name} is not valid")),
    };

    // Signed transactions are kept by all that they sign over.
    let target = match &workload {
        Workload::Noop | Workload::Transfer => Address::ZERO,
        Workload::Erc20(target) | Workload::Clob(target) => *target,
    };
    let auth_name: String = flag(flags, "auth")?;
    let optional = |name: &str| match flags.contains_key(name) {
        true => flag::<u64>(flags, name),
        false => Ok(0),
    };
    let mix = Mix {
        maker_share: optional("maker-share")?.min(100),
        maker_rate: optional("maker-rate")?.max(1),
        batch_ms: optional("batch-ms")?,
        relay_ms: optional("relay-ms")?,
    };
    let Mix {
        maker_share,
        maker_rate,
        batch_ms,
        relay_ms,
    } = mix;
    let kept = flags.get("presigned").map(|dir| {
        format!(
            "{dir}/{auth_name}-{name}-{target:x}-{max_fee}-{maker_share}-{maker_rate}-{batch_ms}-{relay_ms}{}",
            flags.get("shape").map_or(String::new(), |s| format!("-{}", s.replace([':', ','], "_")))
        )
    });
    if let Some(dir) = flags.get("presigned") {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    let stop_on_fail = optional("stop-on-fail")? != 0;
    let drained_pass = match flags.get("pass") {
        None | Some(&"window") => false,
        Some(&"drained") => true,
        Some(other) => return Err(format!("--pass {other} is not window or drained")),
    };
    let shape = flags.get("shape").map_or(Ok(Vec::new()), |s| shape(s))?;
    let sync = match flags.get("sync") {
        Some(s) => {
            let (dir, n) = s.split_once(':').ok_or("--sync is DIR:LOADERS")?;
            Some((
                dir.to_string(),
                n.parse::<usize>().map_err(|_| "--sync is DIR:LOADERS")?,
            ))
        }
        None => None,
    };
    let mut steps = Vec::new();
    for (i, rate) in rates.iter().enumerate() {
        let accounts = first + i as u64 * per_step..first + (i as u64 + 1) * per_step;
        let load = Load {
            rate: *rate,
            secs,
            max_fee,
            kept: kept.as_deref(),
            mix,
            shape: &shape,
            sync: sync.as_ref().map(|(dir, n)| (format!("{dir}/{i}"), *n)),
        };
        let step = step(&net, &workload, auth, accounts, load).await?;
        eprintln!("{name} {rate}/s: {step}");
        let passed = passes(&step, drained_pass);
        steps.push(step);
        if stop_on_fail && !passed {
            break;
        }
    }
    let best = |step: &&Value| (step["included_per_sec"].as_f64().unwrap_or(0.0) * 1e3) as u64;
    let saturation = steps.iter().max_by_key(best).cloned();
    let (agreed, height) = agreement(&net).await?;
    let report = json!({
        "workload": name,
        "validators": net.validators.len(),
        "step_secs": secs,
        "maker_share_pct": mix.maker_share,
        "maker_rate": mix.maker_rate,
        "batch_ms": mix.batch_ms,
        "relay_ms": mix.relay_ms,
        "shape": flags.get("shape"),
        "steps": steps,
        "saturation": saturation,
        "app_hash_agreement": agreed,
        "app_hash_checked_at": height,
    });
    std::fs::write(out, format!("{report:#}\n")).map_err(|e| e.to_string())
}

/// Whether a step kept up: at least 99% of the offered rate included in the
/// window (or, with `drained`, 99% of those sent included within `DRAIN` of
/// its end), p99 finality under 2 s, one AppHash everywhere and the follower
/// keeping up.
fn passes(step: &Value, drained: bool) -> bool {
    let num = |k: &str| step[k].as_f64().unwrap_or(0.0);
    let included = if drained {
        num("drained_inclusion") >= 0.99
    } else {
        num("included_per_sec") >= 0.99 * num("offered_per_sec")
    };
    included
        && step["finality_p99_ms"]
            .as_f64()
            .is_some_and(|p99| p99 < 2000.0)
        && step["app_hash_agreement"].as_bool() == Some(true)
        && step["follower_keeps_up"].as_bool() == Some(true)
}

/// Whether every node has the same block at the highest height all have.
async fn agreement(net: &Net) -> Result<(bool, u64), String> {
    let nodes: Vec<&Node> = net.validators.iter().chain([&net.follower]).collect();
    let mut height = u64::MAX;
    for node in &nodes {
        height = height.min(quantity(&call(&node.rpc, "eth_blockNumber", vec![]).await?));
    }
    let mut blocks = Vec::new();
    for node in &nodes {
        let args = vec![json!(format!("{height:#x}")), json!(false)];
        let block = call(&node.rpc, "eth_getBlockByNumber", args).await?;
        blocks.push((block["hash"].clone(), block["stateRoot"].clone()));
    }
    let agreed = !blocks[0].0.is_null() && blocks.iter().all(|block| *block == blocks[0]);
    Ok((agreed, height))
}

/// One step's load.
struct Load<'a> {
    /// Transactions a second, for `secs` seconds.
    rate: u64,
    secs: u64,
    max_fee: u128,
    /// The start of the path signed transactions are kept at, if they are.
    kept: Option<&'a str>,
    mix: Mix,
    /// One cycle of the rate, as (seconds, multiple of `rate`) pieces that
    /// average one; empty for a flat rate.
    shape: &'a [(f64, f64)],
    /// A directory and a count of loaders that start the step together.
    sync: Option<(String, usize)>,
}

/// Waits until `loaders` loaders have marked `dir` ready, then until the
/// same wall-clock cycle boundary for all of them.
async fn start_together(dir: &str, loaders: usize, me: u64, cycle: f64) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    std::fs::write(format!("{dir}/{me}"), b"").map_err(|e| e.to_string())?;
    let last = loop {
        let marks: Vec<SystemTime> = std::fs::read_dir(dir)
            .map_err(|e| e.to_string())?
            .filter_map(|e| e.ok()?.metadata().ok()?.modified().ok())
            .collect();
        if marks.len() >= loaders {
            break marks
                .into_iter()
                .max()
                .expect("marks")
                .duration_since(UNIX_EPOCH)
                .map_err(|e| e.to_string())?;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    let cycle = if cycle > 0.0 { cycle } else { 1.0 };
    let at = ((last.as_secs_f64() + 2.0) / cycle).ceil() * cycle;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| e.to_string())?;
    tokio::time::sleep(Duration::from_secs_f64((at - now.as_secs_f64()).max(0.0))).await;
    Ok(())
}

/// The transactions sent and not yet seen in a block, every 100 ms of a
/// step: its peak, per cycle of `shape` the least and the last, and every
/// 100 ms, to add up loaders started together.
fn backlog(
    due: &[Duration],
    included: &[(Instant, Duration)],
    start: Instant,
    shape: &[(f64, f64)],
) -> Value {
    const SLOT: f64 = 0.1;
    let slot = |d: Duration| (d.as_secs_f64() / SLOT) as usize;
    let seen: Vec<Duration> = included
        .iter()
        .map(|(at, _)| at.duration_since(start))
        .collect();
    let end = due.iter().chain(&seen).map(|d| slot(*d)).max().unwrap_or(0) + 1;
    let mut delta = vec![0i64; end + 1];
    due.iter().for_each(|d| delta[slot(*d)] += 1);
    seen.iter().for_each(|d| delta[slot(*d)] -= 1);
    let mut now = 0;
    let series: Vec<i64> = delta
        .iter()
        .map(|d| {
            now += d;
            now
        })
        .collect();
    let cycle: f64 = shape.iter().map(|p| p.0).sum();
    let per = if cycle > 0.0 {
        (cycle / SLOT).round() as usize
    } else {
        series.len()
    };
    let cycles: Vec<Value> = series
        .chunks(per.max(1))
        .map(|c| json!({ "min": c.iter().min(), "last": c.last() }))
        .collect();
    json!({
        "max": series.iter().max(),
        "max_at_secs": series.iter().enumerate().max_by_key(|(_, b)| **b).map(|(i, _)| i as f64 * SLOT),
        "end": series.last(),
        "cycle_secs": cycle,
        "cycles": cycles,
        "series": series,
    })
}

/// Parses `--shape S:M,...`: a cycle of S seconds at M times the rate each.
fn shape(s: &str) -> Result<Vec<(f64, f64)>, String> {
    let bad = || format!("--shape {s} is not SECS:MULTIPLE,...");
    let pieces: Vec<(f64, f64)> = s
        .split(',')
        .map(|piece| {
            let (secs, times) = piece.split_once(':').ok_or_else(bad)?;
            Ok((
                secs.parse().map_err(|_| bad())?,
                times.parse().map_err(|_| bad())?,
            ))
        })
        .collect::<Result<_, String>>()?;
    let secs: f64 = pieces.iter().map(|p| p.0).sum();
    let carried: f64 = pieces.iter().map(|p| p.0 * p.1).sum();
    if secs <= 0.0
        || pieces.iter().any(|p| p.0 < 0.0 || p.1 < 0.0)
        || (carried / secs - 1.0).abs() > 1e-9
    {
        return Err(format!("--shape {s} must average one"));
    }
    Ok(pieces)
}

/// When transaction `k` of a step at `rate` a second is made, under `shape`.
fn made_at(k: usize, rate: u64, shape: &[(f64, f64)]) -> Duration {
    let flat = k as f64 / rate as f64;
    let cycle: f64 = shape.iter().map(|p| p.0).sum();
    if shape.is_empty() {
        return Duration::from_secs_f64(flat);
    }
    // A cycle carries `cycle` seconds of the flat rate's transactions.
    let (mut at, mut left) = ((flat / cycle).floor() * cycle, flat % cycle);
    for &(secs, times) in shape {
        if left < secs * times {
            return Duration::from_secs_f64(at + left / times);
        }
        left -= secs * times;
        at += secs;
    }
    Duration::from_secs_f64(at)
}

/// Who sends a step's transactions.
#[derive(Clone, Copy)]
struct Mix {
    /// The percentage sent by makers, the step's first accounts; the rest
    /// take turns at what is left.
    maker_share: u64,
    /// The transactions a second each maker sends.
    maker_rate: u64,
    /// How long a maker gathers transactions under one signature, if it
    /// does.
    batch_ms: u64,
    /// How long account 0 gathers the others' transactions of one lane
    /// under its one signature, if it relays them.
    relay_ms: u64,
}

/// What one `eth_sendRawTransaction` carries: a transaction, or one
/// sender's batch.
struct Unit {
    /// The validator whose lane sequences the sender.
    owner: usize,
    /// Its sender, by place among the step's accounts, or past them the
    /// relayer of a lane.
    sender: usize,
    /// When it is sent, after the step's start.
    due: Duration,
    /// Its transactions, by their place in the step.
    txs: Vec<usize>,
}

/// Sends the queued units to `owner` one request after another, each of at
/// most `BATCH` transactions' worth.
async fn send_in_order(
    net: Arc<Net>,
    units: Arc<(Vec<Unit>, Vec<Vec<u8>>)>,
    owner: usize,
    mut queued: mpsc::UnboundedReceiver<usize>,
    refused: Arc<AtomicU64>,
    refusals: Arc<Mutex<Vec<String>>>,
) {
    let txs = |i: &usize| units.0[*i].txs.len();
    let note = |why: String| {
        let mut refusals = refusals.lock().unwrap();
        if refusals.len() < 5 && !refusals.contains(&why) {
            refusals.push(why);
        }
    };
    let mut held = None;
    while let Some(first) = match held.take() {
        Some(i) => Some(i),
        None => queued.recv().await,
    } {
        let mut batch = vec![first];
        let mut size = txs(&first);
        while let Ok(i) = queued.try_recv() {
            if size + txs(&i) > BATCH {
                held = Some(i);
                break;
            }
            size += txs(&i);
            batch.push(i);
        }
        let mut request = BatchRequestBuilder::new();
        for i in &batch {
            let raw = format!("0x{}", hex::encode(&units.1[*i]));
            request
                .insert("eth_sendRawTransaction", vec![raw])
                .expect("a string is JSON");
        }
        match net.validators[owner]
            .rpc
            .batch_request::<Value>(request)
            .await
        {
            Ok(answers) => {
                for (i, answer) in batch.iter().zip(answers) {
                    if let Err(refusal) = answer {
                        refused.fetch_add(txs(i) as u64, Relaxed);
                        note(refusal.message().to_owned());
                    }
                }
            }
            Err(e) => {
                refused.fetch_add(batch.iter().map(txs).sum::<usize>() as u64, Relaxed);
                note(e.to_string());
            }
        }
    }
}

/// The transactions kept in the file at `path`, each behind its length;
/// none if there is no such file, and none from a torn tail on.
fn read_kept(path: &str) -> Vec<Vec<u8>> {
    let bytes = std::fs::read(path).unwrap_or_default();
    let (mut txs, mut rest) = (Vec::new(), &bytes[..]);
    while let Some((len, tail)) = rest.split_first_chunk::<4>() {
        let len = u32::from_be_bytes(*len) as usize;
        let Some((tx, tail)) = tail.split_at_checked(len) else {
            break;
        };
        txs.push(tx.to_vec());
        rest = tail;
    }
    txs
}

/// Appends `txs` to the file at `path`, after the whole ones it holds.
fn keep(path: &str, txs: &[Vec<u8>]) -> Result<(), String> {
    let mut all: Vec<Vec<u8>> = read_kept(path);
    all.extend_from_slice(txs);
    let mut bytes = Vec::new();
    for tx in &all {
        bytes.extend((tx.len() as u32).to_be_bytes());
        bytes.extend(tx);
    }
    std::fs::write(path, bytes).map_err(|e| e.to_string())
}

/// Sends `rate` transactions a second for `secs` seconds from `accounts`,
/// which have sent nothing yet, and measures the network meanwhile.
async fn step(
    net: &Arc<Net>,
    workload: &Workload,
    auth: Auth,
    accounts: std::ops::Range<u64>,
    load: Load<'_>,
) -> Result<Value, String> {
    let Load {
        rate,
        secs,
        max_fee,
        kept,
        mix,
        shape,
        sync,
    } = load;
    let me = accounts.start;
    let senders_from = accounts.start;
    let senders: Vec<Account> = accounts
        .into_par_iter()
        .map(|i| Account::new(i, auth))
        .collect();
    let total = (rate * secs) as usize;
    let n = senders.len();
    let makers = if mix.maker_share == 0 {
        0
    } else {
        (rate * mix.maker_share / 100)
            .div_ceil(mix.maker_rate)
            .max(1) as usize
    };
    if makers >= n {
        return Err(format!("{makers} makers leave none of {n} accounts"));
    }
    // Transaction `k` is its account's next: nonces rise in sending order.
    // Makers take their share of the places evenly, and turns among
    // themselves, as the others do at the rest.
    let (mut made, mut nonces) = (0, vec![0u64; n]);
    // The sender and nonce of each.
    let mut who = Vec::with_capacity(total);
    let mut units: Vec<Unit> = Vec::new();
    let mut open: HashMap<usize, usize> = HashMap::new();
    let mut created = Vec::with_capacity(total);
    for k in 0..total {
        let share = |k: usize| k as u64 * mix.maker_share / 100;
        let sender = if share(k + 1) > share(k) {
            made += 1;
            (made - 1) % makers
        } else {
            makers + (k - made) % (n - makers)
        };
        who.push((sender, nonces[sender]));
        nonces[sender] += 1;
        let at = made_at(k, rate, shape);
        created.push(at);
        // A maker's transactions of one window go under one signature, sent
        // when the window ends.
        let maker = sender < makers;
        let window = Duration::from_millis(if maker { mix.batch_ms } else { mix.relay_ms });
        let due = match window.is_zero() {
            false => window * (at.as_nanos() / window.as_nanos() + 1) as u32,
            true => at,
        };
        let joins = |unit: &&mut Unit| {
            unit.due == due && due != at && unit.txs.len() < usize::from(seth_sip5::MAX_BATCH)
        };
        // A relayed batch gathers the senders of one lane.
        let owner = net.owner(senders[sender].address);
        let gathers = if maker { sender } else { n + owner };
        match open.get(&gathers).map(|i| &mut units[*i]).filter(joins) {
            Some(unit) => unit.txs.push(k),
            None => {
                open.insert(gathers, units.len());
                units.push(Unit {
                    owner,
                    sender: gathers,
                    due,
                    txs: vec![k],
                });
            }
        }
    }
    let relayer = Account::new(0, auth);
    let sign = |unit: &Unit| {
        let call = |k: &usize| {
            let (i, nonce) = who[*k];
            let next = senders[(i + 1) % n].address;
            workload.call(senders[i].address, next, nonce, max_fee)
        };
        let calls: Vec<Call> = unit.txs.iter().map(call).collect();
        let first = who[unit.txs[0]].0;
        if first >= makers && unit.txs.len() > 1 {
            let of = |k: &usize| &senders[who[*k].0];
            // Its first transaction's place tells the relayer's batches apart.
            let id = (senders_from << 32) | unit.txs[0] as u64;
            return relayer.sign_relay(id, unit.txs.iter().map(of).zip(&calls));
        }
        senders[first].sign_batch(&calls).0
    };
    // A fresh network takes the transactions an earlier one of the same
    // accounts took, so those kept from it are not signed again: an
    // SLH-DSA signature takes a core half a second.
    let kept = kept.map(|prefix| format!("{prefix}-{senders_from}-{n}-{rate}.txs"));
    let mut signed = kept.as_deref().map_or_else(Vec::new, read_kept);
    signed.truncate(units.len());
    let fresh: Vec<Vec<u8>> = units[signed.len()..].par_iter().map(sign).collect();
    if let Some(path) = kept.as_deref().filter(|_| !fresh.is_empty()) {
        keep(path, &fresh)?;
    }
    signed.extend(fresh);
    let tx_bytes = signed.iter().map(Vec::len).sum::<usize>() / total.max(1);
    let signatures = units.len();
    let mut index: HashMap<B256, usize> = HashMap::with_capacity(total);
    for (unit, raw) in units.iter().zip(&signed) {
        let raws = seth_sip5::tx::decode_batch(raw).unwrap_or_else(|| vec![raw.clone()]);
        if raws.len() != unit.txs.len() {
            return Err("the kept transactions are another step's".into());
        }
        index.extend(
            raws.iter()
                .zip(&unit.txs)
                .map(|(raw, k)| (tx_hash(raw), *k)),
        );
    }
    let mut due_of = vec![Duration::ZERO; total];
    for unit in &units {
        unit.txs.iter().for_each(|k| due_of[*k] = unit.due);
    }
    let mut order: Vec<usize> = (0..units.len()).collect();
    order.sort_by_key(|i| units[*i].due);
    let units = Arc::new((units, signed));

    let refused = Arc::new(AtomicU64::new(0));
    let refusals = Arc::new(Mutex::new(Vec::<String>::new()));
    if let Some((dir, loaders)) = &sync {
        let cycle: f64 = shape.iter().map(|p| p.0).sum();
        start_together(dir, *loaders, me, cycle).await?;
    }
    let before = net.snapshot().await;
    let start = Instant::now();
    let window = Duration::from_secs(secs);
    eprintln!("sending {rate}/s for {secs} s");

    // The follower's blocks from here on, read as they appear.
    let sending = Arc::new(AtomicU64::new(1));
    let watcher = {
        let (net, sending) = (net.clone(), sending.clone());
        let mut next = before.heads.1 + 1;
        tokio::spawn(async move {
            // The hash of each transaction seen, and when.
            let mut seen: Vec<(B256, Instant)> = Vec::new();
            let mut quiet = Instant::now();
            loop {
                let args = vec![json!(format!("{next:#x}")), json!(false)];
                let block = call(&net.follower.rpc, "eth_getBlockByNumber", args).await;
                let hashes = match &block {
                    Ok(block) if !block.is_null() => block["transactions"].as_array(),
                    _ => None,
                };
                let Some(hashes) = hashes else {
                    let idle = quiet.elapsed() > Duration::from_secs(3);
                    let late = start.elapsed() > window + Duration::from_secs(30);
                    if sending.load(Relaxed) == 0 && (idle || late) {
                        return seen;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    continue;
                };
                let now = Instant::now();
                if !hashes.is_empty() {
                    quiet = now;
                }
                let hash = |h: &Value| h.as_str().and_then(|h| h.parse::<B256>().ok());
                seen.extend(hashes.iter().filter_map(hash).map(|h| (h, now)));
                next += 1;
            }
        })
    };

    // A transaction's latency runs from when its sender has it, which for
    // one of a batch is before the batch is signed and sent.
    let sent_at: Vec<Instant> = created.iter().map(|at| start + *at).collect();
    // A sender's units go out in order over one of `WORKERS` queues a lane:
    // two requests in flight at once could land a later nonce first.
    let mut queues = HashMap::new();
    let mut workers = Vec::new();
    let mut sent = 0;
    while sent < order.len() {
        tokio::time::sleep(TICK).await;
        let now = start.elapsed();
        while sent < order.len() && units.0[order[sent]].due <= now {
            let unit = &units.0[order[sent]];
            let queue = queues
                .entry((unit.owner, unit.sender % WORKERS))
                .or_insert_with(|| {
                    let (queue, queued) = mpsc::unbounded_channel();
                    let work = send_in_order(
                        net.clone(),
                        units.clone(),
                        unit.owner,
                        queued,
                        refused.clone(),
                        refusals.clone(),
                    );
                    workers.push(tokio::spawn(work));
                    queue
                });
            queue.send(order[sent]).expect("its worker runs");
            sent += 1;
        }
    }
    drop(queues);
    for worker in workers {
        worker.await.map_err(|e| e.to_string())?;
    }
    let after = net.snapshot().await;
    sending.store(0, Relaxed);
    let seen = watcher.await.map_err(|e| e.to_string())?;

    let mine = |(hash, at): &(B256, Instant)| {
        index
            .get(hash)
            .map(|k| (*at, at.duration_since(sent_at[*k])))
    };
    let included: Vec<(Instant, Duration)> = seen.iter().filter_map(mine).collect();
    let in_window = included.iter().filter(|(at, _)| *at <= after.at).count();
    // What was still in flight when the window closed: those included within
    // DRAIN of its end, and when the last of them landed.
    let drained = included
        .iter()
        .filter(|(at, _)| *at <= after.at + DRAIN)
        .count();
    let last_after_window_ms = included.iter().map(|(at, _)| *at).max().map(|at| {
        match at.checked_duration_since(after.at) {
            Some(late) => late.as_secs_f64() * 1e3,
            None => -(after.at - at).as_secs_f64() * 1e3,
        }
    });
    let mut latencies: Vec<Duration> = included.iter().map(|(_, took)| *took).collect();
    latencies.sort();
    let backlog = backlog(&due_of, &included, start, shape);

    // A sample of receipts says whether the transactions did their work.
    let mut succeeded = 0;
    let sample: Vec<&(B256, Instant)> = seen
        .iter()
        .filter(|(h, _)| index.contains_key(h))
        .step_by(seen.len() / 20 + 1)
        .collect();
    for (hash, _) in &sample {
        let receipt = call(
            &net.follower.rpc,
            "eth_getTransactionReceipt",
            vec![json!(format!("{hash:#x}"))],
        )
        .await?;
        succeeded += quantity(&receipt["status"]);
    }

    let took = (after.at - before.at).as_secs_f64();
    // The nodes time verification by the clock, which on a machine with
    // fewer cores than threads counts the time a thread waits for one. The
    // cores it takes are the signatures checked times what one costs an
    // idle core.
    let recovered = after.verify[1] - before.verify[1];
    let verified = after.verify[2] - before.verify[2];
    let cost = |name: &str| net.calibration[name].as_f64().unwrap_or(0.0) / 1e6;
    let verify_cores =
        (recovered * cost("classical_recover_micros") + verified * cost("pq_verify_micros")) / took;
    let per_sec = in_window as f64 / took;
    let cores = (after.cpu.0 - before.cpu.0) / took;
    let p2p = after
        .p2p
        .zip(before.p2p)
        .map(|(after, before)| after - before);
    let sent: serde_json::Map<String, Value> = after
        .wire
        .iter()
        .map(|(kind, now)| {
            let was = before.wire.get(kind).copied().unwrap_or_default();
            let (msgs, bytes) = (now[0] - was[0], now[1] - was[1]);
            let per_tx = (in_window > 0).then(|| bytes as f64 / in_window as f64);
            (
                kind.to_string(),
                json!({ "msgs": msgs, "bytes": bytes, "bytes_per_tx": per_tx }),
            )
        })
        .collect();
    let validators = net.validators.len() as f64;
    let written: Vec<u64> = (after.written.iter().zip(&before.written))
        .map(|(after, before)| after - before)
        .collect();
    let written_all: u64 = written.iter().sum();
    let per_tx = |bytes: u64| (in_window > 0).then(|| bytes as f64 / in_window as f64);
    let (agreed, agreed_at) = agreement(net).await?;
    let hot: Vec<f64> = (after.hot.iter().zip(before.hot))
        .map(|(after, before)| after - before)
        .collect();
    let lag = |s: &Snapshot| s.heads.0.saturating_sub(s.heads.1);
    Ok(json!({
        "offered_per_sec": rate,
        "sent": total,
        "refused_by_rpc": refused.load(Relaxed),
        "refusals": *refusals.lock().unwrap(),
        "included": included.len(),
        "included_per_sec": per_sec,
        "included_within_drain": drained,
        "drained_inclusion": drained as f64 / total.max(1) as f64,
        "last_included_after_window_ms": last_after_window_ms,
        "finality_p50_ms": percentile(&latencies, 0.50),
        "finality_p99_ms": percentile(&latencies, 0.99),
        "validator_cores": cores,
        "validator_cores_per_10k_tps": (per_sec > 0.0).then(|| cores / per_sec * 1e4),
        "follower_cores": (after.cpu.1 - before.cpu.1) / took,
        "verify_cores": verify_cores,
        "verify_wall_cores": (after.verify[0] - before.verify[0]) / took,
        "signatures_checked_per_sec": (recovered + verified) / took,
        "tx_bytes": tx_bytes,
        "makers": makers,
        "signatures": signatures,
        "txs_per_signature": total as f64 / signatures.max(1) as f64,
        "wire_bytes_per_tx": p2p.filter(|_| in_window > 0).map(|bytes| bytes as f64 / in_window as f64),
        "outbound_mb_per_sec_per_validator": p2p.map(|bytes| bytes as f64 / validators / took / 1e6),
        "sent_by_stream_kind": sent,
        "written_bytes": written_all,
        "written_bytes_per_tx": per_tx(written_all),
        "written_mb_per_sec_per_validator": [
            written_all as f64 / validators / took / 1e6,
            written.iter().min().copied().unwrap_or(0) as f64 / took / 1e6,
            written.iter().max().copied().unwrap_or(0) as f64 / took / 1e6,
        ],
        "app_hash_agreement": agreed,
        "app_hash_checked_at": agreed_at,
        "committee_signs_per_sec_per_validator": hot[0] / validators / took,
        "committee_sign_ms": (hot[0] > 0.0).then(|| hot[1] / hot[0] * 1e3),
        "committee_sign_cores_per_validator": hot[1] / validators / took,
        "committee_verifies_per_sec_per_validator": hot[2] / validators / took,
        "committee_verify_ms": (hot[2] > 0.0).then(|| hot[3] / hot[2] * 1e3),
        "committee_verify_cores_per_validator": hot[3] / validators / took,
        "roads": [before.heads.0, after.heads.0],
        "follower_lag_blocks": [lag(&before), lag(&after)],
        "follower_keeps_up": lag(&after) <= lag(&before) + 5,
        "backlog": backlog,
        "receipts_sampled": sample.len(),
        "receipts_succeeded": succeeded,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shaped_rate_follows_its_cycle() {
        let cycle = shape("1:2.5,8:0.25,3:2.5").unwrap();
        assert!(shape("1:3,8:0,3:3").is_ok());
        assert!(shape("1:2,1:1").is_err());
        // At 1,000 a second a cycle carries 12,000: 2,500 in its first
        // second, 2,000 over the next eight and 7,500 in the last three.
        let at = |k| made_at(k, 1_000, &cycle).as_secs_f64();
        assert!((at(2_499) - 0.9996).abs() < 1e-6);
        assert!((at(2_500) - 1.0).abs() < 1e-9);
        assert!((at(4_499) - 8.996).abs() < 1e-6);
        assert!((at(4_500) - 9.0).abs() < 1e-9);
        assert!((at(12_000) - 12.0).abs() < 1e-9);
        assert!((at(14_500) - 13.0).abs() < 1e-9);
        assert_eq!(made_at(1_500, 1_000, &[]), Duration::from_millis(1_500));
    }

    #[test]
    fn backlog_counts_sent_and_unseen() {
        let start = Instant::now();
        // The fourth is sent in the first cycle and never seen.
        let due = [0.0, 0.05, 0.25, 0.95].map(Duration::from_secs_f64);
        let seen =
            [0.31, 0.36, 0.41].map(|at| (start + Duration::from_secs_f64(at), Duration::ZERO));
        let b = backlog(&due, &seen, start, &[(0.5, 1.0), (0.5, 1.0)]);
        assert_eq!(b["max"], 3);
        assert_eq!(b["end"], 1);
        assert_eq!(b["cycles"][0]["min"], 0);
        assert_eq!(b["cycles"][0]["last"], 1);
        assert_eq!(b["cycles"][1]["min"], 1);
    }
}
