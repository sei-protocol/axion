//! Drives one workload against a running network at stepped target
//! rates. Each step signs its transactions first, then paces each sender
//! against the transactions already seen in the follower's blocks.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::Arc;
use std::time::{Duration, Instant};

use alloy_primitives::{Address, Bytes, TxKind, B256};
use jsonrpsee::core::client::ClientT;
use jsonrpsee::core::params::{ArrayParams, BatchRequestBuilder};
use jsonrpsee::http_client::{HttpClient, HttpClientBuilder};
use rayon::prelude::*;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::{auth, flag, net, submit, tx_hash, Account, Auth, Call};

const ERC20: &str = include_str!("../contracts/erc20.hex");
const CLOB: &str = include_str!("../contracts/clob.hex");
/// Target request size. An indivisible signed batch may be larger.
const BATCH: usize = 200;
/// The most bytes of transactions one batch request carries: their hex is
/// under the server's 5 MiB body limit.
const BATCH_BYTES: usize = 2 << 20;
const WORKERS: usize = 16;
const MAX_SENDER_PENDING: u64 = 900;
const PACING_WAIT: Duration = Duration::from_millis(20);
/// The kernel's clock ticks a second, in which `/proc` counts CPU time.
const CLK_TCK: f64 = 100.0;

struct Node {
    name: String,
    metrics: u16,
    port: u16,
    rpc: HttpClient,
}

pub(super) fn http() -> HttpClientBuilder {
    HttpClientBuilder::default()
        .max_request_size(16 << 20)
        .max_response_size(64 << 20)
        .request_timeout(Duration::from_secs(30))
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
    let stat = std::fs::read(format!("/proc/{pid}/stat")).unwrap_or_default();
    cpu_ticks(&stat).unwrap_or_default() as f64 / CLK_TCK
}

fn cpu_ticks(stat: &[u8]) -> Option<u64> {
    // The command name can contain ')' and non-UTF-8 bytes. The suffix starts
    // at field 3, so skip 11 fields to reach utime and stime (14 and 15).
    let end = stat.iter().rposition(|&b| b == b')')?;
    let mut fields = std::str::from_utf8(&stat[end + 1..])
        .ok()?
        .split_whitespace();
    let user = fields.nth(11)?.parse::<u64>().ok()?;
    let system = fields.next()?.parse::<u64>().ok()?;
    user.checked_add(system)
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

/// The seconds `node` says it spent recovering senders and verifying SIP-5
/// signatures, and how many of each it did.
fn verified(node: &Node) -> [f64; 3] {
    let fetch = || -> std::io::Result<String> {
        let mut stream = TcpStream::connect(("127.0.0.1", node.metrics))?;
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        stream.write_all(b"GET /metrics HTTP/1.0\r\nHost: localhost\r\n\r\n")?;
        let mut body = String::new();
        stream.read_to_string(&mut body)?;
        Ok(body)
    };
    let body = fetch().unwrap_or_default();
    let value = |row: &str| row.rsplit(' ').next().and_then(|v| v.parse::<f64>().ok());
    let sum = |names: [&str; 2]| {
        let named = |row: &&str| names.iter().any(|name| row.starts_with(name));
        body.lines().filter(named).filter_map(value).sum()
    };
    [
        sum([
            "axion_recover_seconds_total{",
            "axion_pq_verify_seconds_total ",
        ]),
        sum(["axion_recoveries_total{"; 2]),
        sum(["axion_pq_verifies_total "; 2]),
    ]
}

struct Net {
    dir: String,
    validators: Vec<Node>,
    follower: Node,
    /// The index in `validators` of each lane owner, in committee order.
    owners: Vec<usize>,
    pids: HashMap<String, String>,
    /// Account layout, authorization mode and measured signature check costs.
    calibration: Value,
}

impl Net {
    fn read(dir: &str, pids: Option<&&str>) -> Result<Self, String> {
        let calibration = std::fs::read_to_string(format!("{dir}/calibration.json"))
            .map_err(|e| e.to_string())?;
        let calibration: Value = serde_json::from_str(&calibration).map_err(|e| e.to_string())?;
        if calibration["seeded_accounts"].as_bool() == Some(true)
            || calibration.get("account_seed").is_some()
        {
            return Err(
                "axion-pqload run does not support seeded genesis directories; run seiload directly with settings.auth"
                    .into(),
            );
        }
        let nodes =
            std::fs::read_to_string(format!("{dir}/nodes.tsv")).map_err(|e| e.to_string())?;
        let mut all = Vec::new();
        for row in nodes.lines() {
            let fields: Vec<&str> = row.split('\t').collect();
            let [name, _p2p, rpc, metrics] = fields[..] else {
                return Err(format!("nodes.tsv: {row}"));
            };
            let port = |p: &str| p.parse::<u16>().map_err(|_| format!("nodes.tsv: {row}"));
            let rpc = port(rpc)?;
            all.push(Node {
                name: name.into(),
                metrics: port(metrics)?,
                port: rpc,
                rpc: http()
                    .build(format!("http://127.0.0.1:{rpc}"))
                    .map_err(|e| e.to_string())?,
            });
        }
        let follower = all.pop().ok_or("nodes.tsv is empty")?;
        // A sender's lane is its hash's place among the validator keys.
        let mut owners: Vec<usize> = (0..all.len()).collect();
        owners.sort_by_key(|i| axion_p2p::ed25519::public(&net::seed(b"validator", *i as u64)));
        let pids = match pids {
            Some(path) => std::fs::read_to_string(path)
                .map_err(|e| e.to_string())?
                .lines()
                .filter_map(|row| row.split_once(' '))
                .map(|(name, pid)| (name.to_owned(), pid.to_owned()))
                .collect(),
            None => HashMap::new(),
        };
        Ok(Self {
            calibration,
            dir: dir.to_owned(),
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

    /// The sum of the nodes' `wire` files: a node given `AXION_WIRE_STATS`
    /// rewrites its own each second.
    fn wire(&self) -> BTreeMap<u64, [u64; 2]> {
        let mut sent = BTreeMap::new();
        let names = self.validators.iter().chain([&self.follower]);
        for node in names {
            let rows = std::fs::read_to_string(format!("{}/{}/wire", self.dir, node.name));
            for row in rows.unwrap_or_default().lines() {
                let n: Vec<u64> = row.split(' ').filter_map(|n| n.parse().ok()).collect();
                if let [kind, msgs, bytes] = n[..] {
                    let sum: &mut [u64; 2] = sent.entry(kind).or_default();
                    *sum = [sum[0] + msgs, sum[1] + bytes];
                }
            }
        }
        sent
    }

    async fn snapshot(&self) -> Snapshot {
        let cpu = |name: &str| self.pids.get(name).map_or(0.0, |pid| cpu_seconds(pid));
        Snapshot {
            at: Instant::now(),
            cpu: (
                self.validators.iter().map(|v| cpu(&v.name)).sum(),
                cpu(&self.follower.name),
            ),
            p2p: p2p_bytes(),
            wire: self.wire(),
            verify: self
                .validators
                .iter()
                .map(verified)
                .fold([0.0; 3], |sum, v| {
                    [sum[0] + v[0], sum[1] + v[1], sum[2] + v[2]]
                }),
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
        let raw = deployer.sign(&Call {
            nonce: quantity(&nonce),
            to: TxKind::Create,
            data: code.into(),
            gas_limit: 12_000_000,
            max_fee,
        });
        let owner = &self.validators[self.owner(deployer.address)].rpc;
        // A validator that has only just started refuses until its view of
        // the state holds the genesis.
        let mut tries = 0;
        let hash = loop {
            let raw = json!(format!("0x{}", hex::encode(&raw)));
            match call(owner, "eth_sendRawTransaction", vec![raw]).await {
                Ok(hash) => break hash,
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
    Erc20(Address),
    Clob(Address),
}

impl Workload {
    /// The call of `sender`, whose neighbour among the step's accounts is
    /// `next`.
    fn call(&self, sender: Address, next: Address, nonce: u64, max_fee: u128) -> Call {
        let word = |bytes: &[u8]| [&[0; 32][bytes.len()..], bytes].concat();
        let (to, data, gas_limit) = match self {
            Self::Noop => (sender, Vec::new(), 21_000),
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
    let name: String = flag(flags, "workload")?;
    let rates: String = flag(flags, "rates")?;
    let rates: Vec<u64> = (rates.split(',').map(str::parse).collect::<Result<_, _>>())
        .map_err(|_| "--rates takes numbers")?;
    let first: u64 = flag(flags, "first-account")?;
    let per_step: u64 = flag(flags, "accounts")?;
    let secs: u64 = flag(flags, "step-secs")?;
    let out: String = flag(flags, "out")?;
    let net = Arc::new(Net::read(&dir, flags.get("pids"))?);
    let (auth, auth_name) = auth(flags, Some(&net.calibration))?;

    let price = call(&net.follower.rpc, "eth_gasPrice", vec![]).await?;
    let max_fee = (u128::from(quantity(&price)) * 4).max(1_000_000_000);
    let deployer = Account::new(0, auth);
    let code = |hex_code: &str, args: &[u8]| {
        let code = hex::decode(hex_code.trim()).expect("the contract is hex");
        [&code[..], args].concat()
    };
    let workload = match name.as_str() {
        "noop" => Workload::Noop,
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
        Workload::Noop => Address::ZERO,
        Workload::Erc20(target) | Workload::Clob(target) => *target,
    };
    let optional = |name: &str| match flags.contains_key(name) {
        true => flag::<u64>(flags, name),
        false => Ok(0),
    };
    let mix = Mix {
        maker_share: optional("maker-share")?.min(100),
        maker_rate: optional("maker-rate")?.max(1),
        batch_ms: optional("batch-ms")?,
    };
    let Mix {
        maker_share,
        maker_rate,
        batch_ms,
    } = mix;
    let kept = flags.get("presigned").map(|dir| {
        format!(
            "{dir}/{auth_name}-{name}-{target:x}-{max_fee}-{maker_share}-{maker_rate}-{batch_ms}"
        )
    });
    if let Some(dir) = flags.get("presigned") {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    let mut steps = Vec::new();
    for (i, rate) in rates.iter().enumerate() {
        let accounts = first + i as u64 * per_step..first + (i as u64 + 1) * per_step;
        let load = Load {
            rate: *rate,
            secs,
            max_fee,
            kept: kept.as_deref(),
            mix,
        };
        let step = step(&net, &workload, auth, accounts, load).await?;
        eprintln!("{name} {rate}/s: {step}");
        steps.push(step);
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
        "steps": steps,
        "saturation": saturation,
        "app_hash_agreement": agreed,
        "app_hash_checked_at": height,
    });
    std::fs::write(out, format!("{report:#}\n")).map_err(|e| e.to_string())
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
}

impl Load<'_> {
    fn kept_path(&self, first: u64, n: usize) -> Option<String> {
        let prefix = self.kept?;
        let rate = self.rate;
        // Extending a step can add transactions to a maker's last signed
        // batch. Without batching, the shorter step is always a prefix.
        Some(if self.mix.maker_share > 0 && self.mix.batch_ms > 0 {
            format!("{prefix}-{first}-{n}-{rate}-{}s.txs", self.secs)
        } else {
            format!("{prefix}-{first}-{n}-{rate}.txs")
        })
    }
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
}

/// What one `eth_sendRawTransaction` carries: a transaction, or one
/// sender's batch.
struct Unit {
    sender: usize,
    nonce: u64,
    bytes: usize,
    /// The validator whose lane sequences the sender.
    owner: usize,
    /// When it is sent, after the step's start.
    due: Duration,
    /// Its transactions, by their place in the step.
    txs: Vec<usize>,
}

#[derive(Clone)]
enum Reply {
    Accepted,
    Refused(String),
    Missing,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Attempt {
    New,
    Refused,
    Uncertain,
}

#[derive(Default)]
struct Pending {
    accepted: u64,
    retry: Option<Instant>,
    queue: VecDeque<(usize, Attempt)>,
}

impl Pending {
    // Each step starts with unused accounts. Inclusions therefore confirm
    // a prefix of this sender's nonces, even if an RPC response was lost.
    fn reconcile(&mut self, units: &[Unit], seen: u64) {
        while let Some(&(i, Attempt::Uncertain)) = self.queue.front() {
            let count = units[i].txs.len() as u64;
            if seen < units[i].nonce + count {
                break;
            }
            self.accepted += count;
            self.retry = None;
            self.queue.pop_front();
        }
    }
}

#[derive(Default)]
struct Submissions {
    unsubmitted: usize,
    uncertain: Vec<(usize, std::ops::Range<u64>)>,
    refused: usize,
    reasons: Vec<String>,
}

impl Submissions {
    fn finish_queue(&mut self, units: &[Unit], sender: usize, account: Pending) {
        let mut capped = 0;
        for (i, state) in account.queue {
            let count = units[i].txs.len();
            match state {
                Attempt::New => self.unsubmitted += count,
                Attempt::Refused => capped += count,
                Attempt::Uncertain => {
                    let first = units[i].nonce;
                    self.uncertain.push((sender, first..first + count as u64));
                }
            }
        }
        if capped > 0 {
            self.refuse(
                capped,
                "RPC refused pending work at the account limit".into(),
            );
        }
    }

    fn refuse(&mut self, count: usize, reason: String) {
        self.refused += count;
        if self.reasons.len() < 5 && !self.reasons.contains(&reason) {
            self.reasons.push(reason);
        }
    }

    fn unresolved(&self, included: &[AtomicU64]) -> u64 {
        self.uncertain
            .iter()
            .map(|(sender, range)| {
                let seen = included[*sender].load(Relaxed);
                range.end.saturating_sub(seen.max(range.start))
            })
            .sum()
    }
}

/// A sender belongs to one worker, with one RPC in flight at a time.
/// Rotate through ready senders so a full account delays only its own queue.
async fn send_in_order<F, Fut>(
    units: &[Unit],
    order: Vec<usize>,
    included: &[AtomicU64],
    start: Instant,
    deadline: Instant,
    mut send: F,
) -> Submissions
where
    F: FnMut(&[usize]) -> Fut,
    Fut: std::future::Future<Output = Vec<Reply>>,
{
    let mut due = order.into_iter().peekable();
    let mut pending = HashMap::<usize, Pending>::new();
    let mut ready = VecDeque::new();
    let mut result = Submissions::default();
    while due.peek().is_some() || !ready.is_empty() {
        let now = Instant::now();
        if now >= deadline {
            result.unsubmitted = due.map(|i| units[i].txs.len()).sum();
            for (sender, account) in pending {
                result.finish_queue(units, sender, account);
            }
            break;
        }
        while let Some(i) = due.next_if(|i| units[*i].due <= now - start) {
            let sender = units[i].sender;
            let account = pending.entry(sender).or_default();
            if account.queue.is_empty() {
                ready.push_back(sender);
            }
            account.queue.push_back((i, Attempt::New));
        }

        let mut batch = Vec::new();
        let (mut size, mut bytes) = (0, 0);
        'senders: for _ in 0..ready.len() {
            let sender = ready.pop_front().unwrap();
            let account = pending.get_mut(&sender).unwrap();
            let seen = included[sender].load(Relaxed);
            account.reconcile(units, seen);
            let mut selected = 0;
            if account.retry.is_none_or(|until| until <= now) {
                account.retry = None;
                let mut outstanding = account.accepted.saturating_sub(seen);
                for &(i, attempt) in &account.queue {
                    let unit = &units[i];
                    let count = unit.txs.len();
                    if outstanding + count as u64 > MAX_SENDER_PENDING {
                        break;
                    }
                    if size > 0 && (size + count > BATCH || bytes + unit.bytes > BATCH_BYTES) {
                        if selected == 0 {
                            ready.push_front(sender);
                            break 'senders;
                        }
                        break;
                    }
                    selected += 1;
                    outstanding += count as u64;
                    size += count;
                    bytes += unit.bytes;
                    batch.push(i);
                    // Never send new nonces past an uncertain prefix. Retry
                    // its first unit alone until acknowledged or included.
                    if attempt == Attempt::Uncertain {
                        break;
                    }
                }
            }
            if selected < account.queue.len() {
                ready.push_back(sender);
            }
            if size >= BATCH || bytes >= BATCH_BYTES {
                break;
            }
        }
        if batch.is_empty() {
            tokio::time::sleep(PACING_WAIT).await;
            continue;
        }
        let response = tokio::time::timeout(
            deadline.saturating_duration_since(Instant::now()),
            send(&batch),
        )
        .await;
        let mut answers = response.unwrap_or_default().into_iter();
        let now = Instant::now();
        let mut retry = Vec::new();
        for i in batch {
            let unit = &units[i];
            let account = pending.get_mut(&unit.sender).unwrap();
            let (_, attempt) = account.queue.pop_front().unwrap();
            let mut wait = PACING_WAIT;
            let next = match answers.next().unwrap_or(Reply::Missing) {
                Reply::Accepted => None,
                Reply::Refused(reason)
                    if attempt == Attempt::Uncertain && reason == "already known" =>
                {
                    None
                }
                Reply::Missing => Some(Attempt::Uncertain),
                Reply::Refused(reason)
                    if attempt == Attempt::Uncertain
                        && (reason.contains("bad nonce")
                            || reason.contains("account limit exceeded")) =>
                {
                    // Neither reply rules out acceptance of the first request.
                    // Allow time for inclusion before verifying the batch again.
                    wait = Duration::from_secs(1);
                    Some(Attempt::Uncertain)
                }
                Reply::Refused(reason)
                    if reason.contains("account limit exceeded")
                        || (account.retry.is_some() && reason.contains("bad nonce")) =>
                {
                    Some(Attempt::Refused)
                }
                Reply::Refused(reason) => {
                    result.refuse(unit.txs.len(), reason);
                    continue;
                }
            };
            if let Some(state) = next {
                account.retry = Some(now + wait);
                retry.push((i, state));
            } else {
                account.accepted += unit.txs.len() as u64;
            }
        }
        for (i, state) in retry.into_iter().rev() {
            let sender = units[i].sender;
            let account = pending.get_mut(&sender).unwrap();
            if account.queue.is_empty() {
                ready.push_back(sender);
            }
            account.queue.push_front((i, state));
        }
    }
    result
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

fn watcher_done(sending: &AtomicBool, available: bool, quiet: Instant, cutoff: Instant) -> bool {
    !available
        && !sending.load(Relaxed)
        && (Instant::now() >= cutoff || quiet.elapsed() > Duration::from_secs(3))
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
        mix,
        ..
    } = load;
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
        let at = Duration::from_secs_f64(k as f64 / rate as f64);
        created.push(at);
        // A maker's transactions of one window go under one signature, sent
        // when the window ends.
        let window = Duration::from_millis(mix.batch_ms);
        let due = match sender < makers && !window.is_zero() {
            true => window * (at.as_nanos() / window.as_nanos() + 1) as u32,
            false => at,
        };
        let joins = |unit: &&mut Unit| {
            unit.due == due && due != at && unit.txs.len() < usize::from(axion_pq_auth::MAX_BATCH)
        };
        match open.get(&sender).map(|i| &mut units[*i]).filter(joins) {
            Some(unit) => unit.txs.push(k),
            None => {
                open.insert(sender, units.len());
                units.push(Unit {
                    sender,
                    nonce: who[k].1,
                    bytes: 0,
                    owner: net.owner(senders[sender].address),
                    due,
                    txs: vec![k],
                });
            }
        }
    }
    let sign = |unit: &Unit| {
        let call = |k: &usize| {
            let (i, nonce) = who[*k];
            let next = senders[(i + 1) % n].address;
            workload.call(senders[i].address, next, nonce, max_fee)
        };
        let calls: Vec<Call> = unit.txs.iter().map(call).collect();
        senders[who[unit.txs[0]].0].sign_batch(&calls).0
    };
    // A fresh network takes the transactions an earlier one of the same
    // accounts took, so those kept from it are not signed again: an
    // SLH-DSA signature takes a core half a second.
    let kept = load.kept_path(senders_from, n);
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
    for (unit, raw) in units.iter_mut().zip(&signed) {
        if raw.len() > BATCH_BYTES {
            return Err("signed batch exceeds the RPC request size limit".into());
        }
        unit.bytes = raw.len();
        let batch = axion_pq_auth::tx::decode_batch(raw);
        let raws = batch.as_deref().unwrap_or(std::slice::from_ref(raw));
        if raws.len() != unit.txs.len() {
            return Err("the kept transactions are another step's".into());
        }
        index.extend(
            raws.iter()
                .zip(&unit.txs)
                .map(|(raw, k)| (tx_hash(raw), *k)),
        );
    }
    let mut order: Vec<usize> = (0..units.len()).collect();
    order.sort_by_key(|i| units[*i].due);
    let units = Arc::new((units, signed));

    let mut lanes = HashMap::<_, Vec<_>>::new();
    for i in order {
        let unit = &units.0[i];
        lanes
            .entry((unit.owner, unit.sender % WORKERS))
            .or_default()
            .push(i);
    }
    let included = Arc::new((0..n).map(|_| AtomicU64::new(0)).collect::<Vec<_>>());
    let submitters = net
        .validators
        .iter()
        .map(|v| submit::client(v.port))
        .collect::<Result<Vec<_>, _>>()?;
    let before = net.snapshot().await;
    let start = Instant::now();
    let window = Duration::from_secs(secs);
    let deadline = start + window + Duration::from_secs(30);

    // The follower's blocks from here on, read as they appear.
    let sending = Arc::new(AtomicBool::new(true));
    let watcher = {
        let (net, sending) = (net.clone(), sending.clone());
        let included = included.clone();
        let mut next = before.heads.1 + 1;
        tokio::spawn(async move {
            let mut seen = Vec::new();
            let mut quiet = Instant::now();
            let cutoff = deadline + Duration::from_secs(3);
            let mut drain_to = None;
            loop {
                if sending.load(Relaxed) {
                    quiet = Instant::now();
                }
                let args = vec![json!(format!("{next:#x}")), json!(false)];
                let block = call(&net.follower.rpc, "eth_getBlockByNumber", args).await;
                let hashes = match &block {
                    Ok(block) if !block.is_null() => block["transactions"].as_array(),
                    _ => None,
                };
                if watcher_done(&sending, hashes.is_some(), quiet, cutoff) {
                    return seen;
                }
                let Some(hashes) = hashes else {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    continue;
                };
                let now = Instant::now();
                if !hashes.is_empty() {
                    quiet = now;
                }
                let hash = |h: &Value| h.as_str().and_then(|h| h.parse::<B256>().ok());
                for h in hashes.iter().filter_map(hash) {
                    if let Some(k) = index.remove(&h) {
                        included[who[k].0].fetch_add(1, Relaxed);
                        // Measure from creation, before signing or waiting for capacity.
                        seen.push((h, now, now.duration_since(start + created[k])));
                    }
                }
                // Drain the backlog without chasing a head that advances
                // faster than the watcher can fetch blocks.
                if now >= cutoff && !sending.load(Relaxed) && drain_to.is_none() {
                    let head = head_of(&net.follower).await;
                    if head >= next {
                        drain_to = Some(head);
                    }
                }
                if drain_to == Some(next) || index.is_empty() {
                    return seen;
                }
                next += 1;
            }
        })
    };

    let mut workers = tokio::task::JoinSet::new();
    for ((owner, _), lane) in lanes {
        let (rpc, units, included) = (submitters[owner].clone(), units.clone(), included.clone());
        workers.spawn(async move {
            let rpc = &rpc;
            let send = |batch: &[usize]| {
                let mut request = BatchRequestBuilder::new();
                for &i in batch {
                    let raw = format!("0x{}", hex::encode(&units.1[i]));
                    request
                        .insert("eth_sendRawTransaction", vec![raw])
                        .expect("a string is JSON");
                }
                async move {
                    let Ok(answers) = rpc.batch_request::<Value>(request).await else {
                        return Vec::new();
                    };
                    answers
                        .into_iter()
                        .map(|answer| match answer {
                            Err(e) if e.code() == 0 && e.message().is_empty() => Reply::Missing,
                            Err(e) => Reply::Refused(e.message().to_owned()),
                            Ok(_) => Reply::Accepted,
                        })
                        .collect()
                }
            };
            send_in_order(&units.0, lane, &included, start, deadline, send).await
        });
    }
    let mut submissions = Submissions::default();
    while let Some(worker) = workers.join_next().await {
        let result = worker.map_err(|e| {
            watcher.abort();
            e.to_string()
        })?;
        submissions.refused += result.refused;
        submissions.unsubmitted += result.unsubmitted;
        submissions.uncertain.extend(result.uncertain);
        for reason in result.reasons {
            submissions.refuse(0, reason);
        }
    }
    let after = net.snapshot().await;
    sending.store(false, Relaxed);
    let seen = watcher.await.map_err(|e| e.to_string())?;
    let unresolved = submissions.unresolved(&included);

    let in_window = seen.iter().filter(|(_, at, _)| *at <= after.at).count();
    let mut latencies: Vec<Duration> = seen.iter().map(|(_, _, took)| *took).collect();
    latencies.sort();

    // A sample of receipts says whether the transactions did their work.
    let mut succeeded = 0;
    let sample = seen.iter().step_by(seen.len() / 20 + 1);
    for (hash, _, _) in sample.clone() {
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
            let per_tx = (in_window > 0).then_some(bytes as f64 / in_window as f64);
            (
                kind.to_string(),
                json!({ "msgs": msgs, "bytes": bytes, "bytes_per_tx": per_tx }),
            )
        })
        .collect();
    let validators = net.validators.len() as f64;
    let lag = |s: &Snapshot| s.heads.0.saturating_sub(s.heads.1);
    Ok(json!({
        "offered_per_sec": rate,
        "sent": total - submissions.unsubmitted,
        "unsubmitted": submissions.unsubmitted,
        "uncertain": unresolved,
        "refused_by_rpc": submissions.refused,
        "refusals": submissions.reasons,
        "included": seen.len(),
        "included_per_sec": per_sec,
        "finality_p50_ms": percentile(&latencies, 0.50),
        "finality_p99_ms": percentile(&latencies, 0.99),
        "validator_cores": cores,
        "validator_cores_per_10k_tps": (per_sec > 0.0).then_some(cores / per_sec * 1e4),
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
        "follower_lag_blocks": [lag(&before), lag(&after)],
        "follower_keeps_up": lag(&after) <= lag(&before) + 5,
        "receipts_sampled": sample.len(),
        "receipts_succeeded": succeeded,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_cpu_ticks_with_a_truncated_process_name() {
        let stat = b"42 (axion) worker\xc3) R 4 5 6 7 8 9 10 11 12 13 120 30 16";
        assert_eq!(cpu_ticks(stat), Some(150));
        assert_eq!(cpu_ticks(b"42 (axion) R 4"), None);
    }

    #[test]
    fn only_batched_maker_steps_need_a_duration_in_the_cache_key() {
        let path = |secs, maker_share, batch_ms| {
            Load {
                rate: 2,
                secs,
                max_fee: 1,
                kept: Some("cache"),
                mix: Mix {
                    maker_share,
                    maker_rate: 2,
                    batch_ms,
                },
            }
            .kept_path(1, 2)
            .unwrap()
        };
        // At two transactions per second, the first 1.5s window holds
        // two transactions in a one-second step and three in a longer one.
        let legacy = "cache-1-2-2.txs";
        assert_ne!(path(1, 100, 1500), path(2, 100, 1500));
        assert_ne!(path(1, 100, 1500), legacy);
        for secs in [1, 2] {
            assert_eq!(path(secs, 100, 0), legacy);
            assert_eq!(path(secs, 0, 1500), legacy);
        }
    }

    #[test]
    fn watcher_drains_available_blocks_even_after_the_cutoff() {
        let sending = AtomicBool::new(true);
        let now = Instant::now();
        let past = now - Duration::from_secs(4);
        let future = now + Duration::from_secs(30);
        assert!(!watcher_done(&sending, false, past, past));
        sending.store(false, Relaxed);
        assert!(!watcher_done(&sending, true, past, past));
        assert!(watcher_done(&sending, false, now, past));
        assert!(watcher_done(&sending, false, past, future));
        assert!(!watcher_done(&sending, false, now, future));
    }

    fn unit(sender: usize, count: usize) -> Unit {
        Unit {
            sender,
            nonce: 0,
            owner: 0,
            bytes: 1,
            due: Duration::ZERO,
            txs: (0..count).collect(),
        }
    }

    #[tokio::test]
    async fn paces_per_sender_below_pending_cap() {
        let mut units: Vec<_> = (0..20).map(|_| unit(0, 50)).collect();
        let other = units.len();
        units.push(unit(1, 50));
        let included = [AtomicU64::new(0), AtomicU64::new(0)];
        let start = Instant::now();
        let mut sent = 0;
        let mut sent_other = false;
        let result = send_in_order(
            &units,
            (0..units.len()).collect(),
            &included,
            start,
            start + Duration::from_secs(2),
            |batch| {
                for &i in batch {
                    if i == other {
                        sent_other = true;
                    } else {
                        sent += 50;
                        assert!(sent - included[0].load(Relaxed) <= MAX_SENDER_PENDING);
                    }
                }
                if sent == MAX_SENDER_PENDING {
                    assert!(sent_other);
                    included[0].store(sent, Relaxed);
                }
                std::future::ready(vec![Reply::Accepted; batch.len()])
            },
        )
        .await;
        assert_eq!(result.refused, 0);
        assert_eq!(sent, 1000);
    }

    #[tokio::test]
    async fn retries_pending_cap_refusal_without_nonce_cascade() {
        let units = [unit(0, 50), unit(0, 50), unit(0, 50), unit(1, 50)];
        let included = [AtomicU64::new(0), AtomicU64::new(0)];
        let mut calls = Vec::new();
        let start = Instant::now();
        let result = send_in_order(
            &units,
            (0..4).collect(),
            &included,
            start,
            start + Duration::from_secs(2),
            |batch| {
                calls.push(batch.to_vec());
                std::future::ready(if calls.len() == 1 {
                    vec![
                        Reply::Accepted,
                        Reply::Refused("account limit exceeded".into()),
                        Reply::Refused("bad nonce".into()),
                        Reply::Accepted,
                    ]
                } else {
                    vec![Reply::Accepted; batch.len()]
                })
            },
        )
        .await;
        assert_eq!(result.refused, 0);
        assert_eq!(calls, [vec![0, 1, 2, 3], vec![1, 2]]);
    }

    #[tokio::test]
    async fn retries_only_missing_answers_and_counts_permanent_refusals_once() {
        let units = [unit(0, 1), unit(1, 2), unit(2, 3)];
        let included = [const { AtomicU64::new(0) }; 3];
        let mut calls = Vec::new();
        let start = Instant::now();
        let result = send_in_order(
            &units,
            vec![0, 1, 2],
            &included,
            start,
            start + Duration::from_secs(1),
            |batch| {
                calls.push(batch.to_vec());
                let refusal = Reply::Refused("insufficient funds".into());
                std::future::ready(match calls.len() {
                    1 => vec![Reply::Accepted, refusal, Reply::Missing],
                    2 => vec![refusal],
                    _ => panic!("retried a permanent refusal"),
                })
            },
        )
        .await;
        assert_eq!(calls, [vec![0, 1, 2], vec![2]]);
        assert_eq!(result.refused, 5);
        assert_eq!(result.unresolved(&included), 0);
    }

    #[tokio::test]
    async fn capacity_refusal_does_not_disprove_a_lost_submission() {
        let units = [unit(0, 150)];
        let included = [AtomicU64::new(0)];
        let start = Instant::now();
        let mut attempts = 0;
        let result = send_in_order(
            &units,
            vec![0],
            &included,
            start,
            start + Duration::from_secs(2),
            |_| {
                attempts += 1;
                std::future::ready(match attempts {
                    1 => vec![Reply::Missing],
                    2 => {
                        included[0].store(150, Relaxed);
                        vec![Reply::Refused("account limit exceeded".into())]
                    }
                    _ => vec![Reply::Refused("bad nonce: got 0, want 150".into())],
                })
            },
        )
        .await;
        assert_eq!(result.refused, 0);
        assert_eq!(attempts, 2);
        assert_eq!(result.unresolved(&included), 0);
    }

    #[tokio::test]
    async fn backs_off_after_a_lost_batch_gets_a_nonce_error() {
        let units = [unit(0, 150), unit(0, 150)];
        let included = [AtomicU64::new(0)];
        let start = Instant::now();
        let mut attempts = 0;
        let result = send_in_order(
            &units,
            vec![0, 1],
            &included,
            start,
            start + Duration::from_millis(200),
            |batch| {
                assert_eq!(batch, [0]);
                attempts += 1;
                std::future::ready(match attempts {
                    1 => vec![],
                    2 => vec![Reply::Refused("bad nonce: got 0, want 150".into())],
                    _ => panic!("repeated signature verification while awaiting inclusion"),
                })
            },
        )
        .await;
        assert_eq!(attempts, 2);
        assert_eq!(result.unresolved(&included), 150);
        assert_eq!(result.unsubmitted, 150);
        assert_eq!(result.refused, 0);
    }

    #[tokio::test]
    async fn retries_lost_responses_before_later_nonces() {
        let units = [unit(0, 150), unit(0, 150), unit(1, 100)];
        for duplicate in [Reply::Accepted, Reply::Refused("already known".to_owned())] {
            let included = [AtomicU64::new(0), AtomicU64::new(0)];
            let start = Instant::now();
            let mut calls = Vec::new();
            let result = send_in_order(
                &units,
                vec![0, 1, 2],
                &included,
                start,
                start + Duration::from_secs(2),
                |batch| {
                    calls.push(batch.to_vec());
                    std::future::ready(match calls.len() {
                        1 => vec![],
                        3 => vec![duplicate.clone()],
                        _ => vec![Reply::Accepted; batch.len()],
                    })
                },
            )
            .await;
            assert_eq!(calls, [vec![0], vec![2], vec![0], vec![1]]);
            assert_eq!(result.refused, 0);
        }
    }

    #[tokio::test]
    async fn inclusion_resolves_an_incomplete_response_without_freeing_extra_capacity() {
        let units: Vec<_> = (0..12)
            .map(|i| Unit {
                nonce: i * 100,
                ..unit(0, 100)
            })
            .collect();
        let included = [AtomicU64::new(0)];
        let start = Instant::now();
        let mut sent = 0;
        let result = send_in_order(
            &units,
            (0..units.len()).collect(),
            &included,
            start,
            start + Duration::from_secs(2),
            |batch| {
                assert_eq!(batch[0], sent / 100);
                sent += batch.len() * 100;
                assert!(sent as u64 <= MAX_SENDER_PENDING + included[0].load(Relaxed));
                if sent == 200 {
                    included[0].store(100, Relaxed);
                    return std::future::ready(vec![Reply::Missing, Reply::Accepted]);
                }
                if sent == 1000 {
                    included[0].store(1000, Relaxed);
                }
                std::future::ready(vec![Reply::Accepted; batch.len()])
            },
        )
        .await;
        assert_eq!(sent, 1200);
        assert_eq!(result.refused, 0);
    }

    #[tokio::test]
    async fn rotates_senders_when_only_one_unit_fits() {
        let units = [unit(0, 101), unit(0, 101), unit(1, 101), unit(1, 101)];
        let included = [AtomicU64::new(0), AtomicU64::new(0)];
        let start = Instant::now();
        let mut sent = Vec::new();
        send_in_order(
            &units,
            (0..units.len()).collect(),
            &included,
            start,
            start + Duration::from_secs(2),
            |batch| {
                sent.extend_from_slice(batch);
                std::future::ready(vec![Reply::Accepted; batch.len()])
            },
        )
        .await;
        assert_eq!(sent, [0, 2, 1, 3]);
    }

    #[tokio::test]
    async fn deadline_does_not_turn_lost_or_unsent_work_into_refusals() {
        let mut units = [unit(0, 200), unit(0, 2), unit(1, 3)];
        units[2].due = Duration::from_secs(60);
        let included = [AtomicU64::new(0), AtomicU64::new(0)];
        let start = Instant::now();
        let result = send_in_order(
            &units,
            vec![0, 1, 2],
            &included,
            start,
            start + Duration::from_millis(100),
            |batch| {
                assert_eq!(batch, [0]);
                std::future::pending()
            },
        )
        .await;
        assert_eq!(result.refused, 0);
        assert_eq!(result.unsubmitted, 5);
        assert_eq!(result.unresolved(&included), 200);
        included[0].store(200, Relaxed);
        assert_eq!(result.unresolved(&included), 0);
    }

    #[tokio::test]
    async fn respects_the_request_byte_limit_and_stops_retrying() {
        let mut units = [unit(0, 2), unit(1, 1)];
        units[0].bytes = BATCH_BYTES;
        let included = [AtomicU64::new(0), AtomicU64::new(0)];
        let start = Instant::now();
        let result = send_in_order(
            &units,
            vec![0, 1],
            &included,
            start,
            start + Duration::from_millis(100),
            |batch| {
                assert_eq!(batch.len(), 1);
                std::future::ready(vec![if batch[0] == 0 {
                    Reply::Refused("account limit exceeded".into())
                } else {
                    Reply::Accepted
                }])
            },
        )
        .await;
        assert_eq!(result.refused, 2);
        assert_eq!(result.unsubmitted, 0);
    }
}
