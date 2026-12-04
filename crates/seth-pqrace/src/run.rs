//! The load: an open loop of transactions at a rate that steps up until the
//! network stops keeping up, then a sustained run at the last rate it kept
//! up with.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use alloy_primitives::{address, Address, Bytes, TxKind, B256, U256};
use jsonrpsee::core::client::ClientT;
use jsonrpsee::http_client::{HttpClient, HttpClientBuilder};
use jsonrpsee::rpc_params;
use serde_json::{json, Value};
use seth_p2p::ed25519;
use seth_p2p::verify::{Committee, Member};
use seth_pq::mac::{self, Column, Report};
use seth_pq::sip5;

use crate::account::{Account, Call};
use crate::net::{rpc_url, validator_seed, Mode};

const TOKEN: &str = include_str!("../contracts/Token.hex");
const BOOK: &str = include_str!("../contracts/Book.hex");
/// A step keeps up when this share of what it offered is final within it.
const KEPT_UP: f64 = 0.95;
const MAX_P99: Duration = Duration::from_secs(5);
/// The tasks sending transactions.
const SENDERS: usize = 256;
/// How long the network has to finish what a step sent.
const DRAIN: Duration = Duration::from_secs(15);
const MAX_STEPS: usize = 12;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Workload {
    Noop,
    Erc20,
    Clob,
}

impl Workload {
    pub fn parse(name: &str) -> Result<Self, String> {
        match name {
            "noop" => Ok(Self::Noop),
            "erc20" => Ok(Self::Erc20),
            "clob" => Ok(Self::Clob),
            _ => Err(format!("unknown workload {name}")),
        }
    }

    /// The `turn`-th transaction of the account at `index`.
    fn call(self, contracts: &[Address; 2], index: u64, turn: u64) -> Call {
        let word = |value: u64| U256::from(value).to_be_bytes::<32>();
        match self {
            Self::Noop => Call {
                to: TxKind::Call(address!("0x00000000000000000000000000000000000dead0")),
                data: Bytes::new(),
                gas: 200_000,
            },
            Self::Erc20 => {
                // transfer(address,uint256) to an account of another sender.
                let to = Account::new(index ^ 1).address;
                let data = [
                    &[0xa9, 0x05, 0x9c, 0xbb][..],
                    &[0; 12],
                    &to[..],
                    &word(1 + turn % 7),
                ];
                Call {
                    to: TxKind::Call(contracts[0]),
                    data: data.concat().into(),
                    gas: 300_000,
                }
            }
            Self::Clob => {
                // place(bool,uint64,uint64): bids and asks around a mid
                // price, so that about half of the orders cross.
                let mix = index
                    .wrapping_mul(0x9e37_79b9_7f4a_7c15)
                    .wrapping_add(turn * 31);
                let buy = mix & 1 == 0;
                let price = 28 + (mix >> 8) % 8;
                let data = [
                    &[0x2a, 0x1a, 0xd0, 0xd0][..],
                    &word(buy.into()),
                    &word(price),
                    &word(1 + (mix >> 16) % 5),
                ];
                Call {
                    to: TxKind::Call(contracts[1]),
                    data: data.concat().into(),
                    gas: 600_000,
                }
            }
        }
    }
}

pub struct Load {
    pub n: u16,
    pub base_port: u16,
    pub accounts: u64,
    pub mode: Mode,
    pub workload: Workload,
    pub rate: u64,
    pub step_secs: u64,
    pub secs: u64,
    pub pids: Vec<u32>,
}

/// The MAC parameters of the network.
#[derive(Clone)]
struct MacParams {
    committee_id: [u8; 32],
    kem: Vec<Vec<u8>>,
    accept: u16,
    tag_bits: u16,
    epoch: u64,
}

struct Net {
    validators: Vec<HttpClient>,
    follower: HttpClient,
    /// The index of the validator whose lane takes each account.
    owner: Vec<usize>,
    contracts: [Address; 2],
    mac: Option<MacParams>,
}

/// What was sent and is not yet final, and what became final.
#[derive(Default)]
struct Sent {
    waiting: Mutex<HashMap<B256, Instant>>,
    latencies: Mutex<Vec<Duration>>,
    offered: AtomicU64,
    accepted: AtomicU64,
    refused: AtomicU64,
    failed: AtomicU64,
    /// Bytes of the transactions accepted.
    bytes: AtomicU64,
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn client(url: &str) -> Result<HttpClient, String> {
    let builder = HttpClientBuilder::default().request_timeout(Duration::from_secs(30));
    builder.build(url).map_err(|e| format!("{url}: {e}"))
}

async fn ask(client: &HttpClient, method: &str, params: Vec<Value>) -> Result<Value, String> {
    let mut list = rpc_params![];
    for param in params {
        list.insert(param).map_err(|e| e.to_string())?;
    }
    let answered = client.request::<Value, _>(method, list).await;
    answered.map_err(|e| format!("{method}: {e}"))
}

fn number(value: &Value) -> u64 {
    let digits = value.as_str().unwrap_or("0x0").trim_start_matches("0x");
    u64::from_str_radix(digits, 16).unwrap_or(0)
}

fn unhex(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().unwrap_or("").trim_start_matches("0x")).unwrap_or_default()
}

fn hexed(bytes: &[u8]) -> Value {
    json!(format!("0x{}", hex::encode(bytes)))
}

async fn head(client: &HttpClient) -> Result<u64, String> {
    Ok(number(&ask(client, "eth_blockNumber", vec![]).await?))
}

impl Net {
    async fn open(load: &Load) -> Result<Self, String> {
        let urls = (0..load.n).map(|index| rpc_url(load.base_port, Some(index)));
        let validators: Vec<HttpClient> = urls.map(|url| client(&url)).collect::<Result<_, _>>()?;
        let follower = client(&rpc_url(load.base_port, None))?;
        let keys: Vec<[u8; 32]> = (0..load.n)
            .map(|index| ed25519::public(&validator_seed(index.into())))
            .collect();
        let members = keys.iter().map(|key| Member {
            key: *key,
            joined: 0,
            weight: 1,
        });
        let committee = Committee::new(members.collect()).map_err(|e| e.to_string())?;
        let owner = |index| {
            let owner = committee.evm_shard(&Account::new(index).address.into_array());
            keys.iter().position(|key| *key == owner).expect("a member")
        };
        let deployer = Account::new(load.accounts).address;
        let mac = match load.mode {
            Mode::Mac => {
                let found = ask(&validators[0], "sei_getMACParameters", vec![]).await?;
                let validators = found["validators"].as_array().ok_or("no MAC committee")?;
                Some(MacParams {
                    committee_id: unhex(&found["committeeId"])
                        .try_into()
                        .map_err(|_| "bad id")?,
                    kem: validators.iter().map(|v| unhex(&v["kem"])).collect(),
                    accept: found["accept"].as_u64().unwrap_or(0) as u16,
                    tag_bits: found["tagBits"].as_u64().unwrap_or(0) as u16,
                    epoch: number(&found["epoch"]),
                })
            }
            _ => None,
        };
        Ok(Self {
            owner: (0..=load.accounts).map(owner).collect(),
            validators,
            follower,
            contracts: [deployer.create(0), deployer.create(1)],
            mac,
        })
    }

    /// Sends `raw` from the account at `index` to the validator whose lane
    /// takes it.
    async fn send(&self, index: u64, raw: &[u8]) -> Result<Value, String> {
        let owner = &self.validators[self.owner[index as usize]];
        ask(owner, "eth_sendRawTransaction", vec![hexed(raw)]).await
    }

    async fn nonce(&self, address: Address) -> Result<u64, String> {
        let params = vec![hexed(&address[..]), json!("latest")];
        Ok(number(
            &ask(&self.follower, "eth_getTransactionCount", params).await?,
        ))
    }

    /// Waits until the follower's state gives every account in `accounts`
    /// the nonce it expects.
    async fn settled(&self, accounts: &[Account]) -> Result<(), String> {
        let started = Instant::now();
        for account in accounts {
            while self.nonce(account.address).await? < account.nonce {
                if started.elapsed() > Duration::from_secs(600) {
                    return Err(format!("{} did not reach its nonce", account.address));
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
        Ok(())
    }

    /// Sends one transaction from each account, a bounded number at a time,
    /// and waits for them to execute. Returns the bytes sent.
    async fn round(
        self: &Arc<Self>,
        accounts: &mut [Account],
        first: u64,
        make: impl Fn(&mut Account) -> Vec<u8>,
    ) -> Result<u64, String> {
        let mut bytes = 0;
        for (chunk, group) in accounts.chunks_mut(64).enumerate() {
            let mut sends = tokio::task::JoinSet::new();
            for (offset, account) in group.iter_mut().enumerate() {
                let raw = make(account);
                account.nonce += 1;
                bytes += raw.len() as u64;
                let (net, index) = (self.clone(), first + (chunk * 64 + offset) as u64);
                sends.spawn(async move {
                    let mut tries = 0;
                    // A lane that is full takes it a little later.
                    while let Err(e) = net.send(index, &raw).await {
                        tries += 1;
                        if tries > 200 {
                            return Err(e);
                        }
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                    Ok(())
                });
            }
            while let Some(sent) = sends.join_next().await {
                sent.map_err(|e| e.to_string())??;
            }
        }
        self.settled(accounts).await?;
        Ok(bytes)
    }
}

/// The CPU seconds and the bytes written to sockets by the processes `pids`
/// so far. The bytes are those of all writes less those bound for disk,
/// which is what procfs tells of sockets.
fn usage(pids: &[u32]) -> (f64, u64) {
    let (mut cpu, mut sent) = (0.0, 0u64);
    for pid in pids {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
        // The fields after the command, which may itself hold spaces.
        let fields: Vec<&str> = stat.rsplit(')').next().unwrap_or("").split(' ').collect();
        let ticks = |field: usize| fields.get(field).and_then(|f| f.parse::<f64>().ok());
        cpu += (ticks(12).unwrap_or(0.0) + ticks(13).unwrap_or(0.0)) / 100.0;
        let io = std::fs::read_to_string(format!("/proc/{pid}/io")).unwrap_or_default();
        let count = |name: &str| {
            let line = io.lines().find_map(|line| line.strip_prefix(name));
            line.and_then(|v| v.trim().parse::<u64>().ok()).unwrap_or(0)
        };
        sent += count("wchar:").saturating_sub(count("write_bytes:"));
    }
    (cpu, sent)
}

/// Marks what the follower finalised as it finalises it, until `stop`.
async fn observe(net: Arc<Net>, sent: Arc<Sent>, stop: Arc<AtomicU64>) -> Result<(), String> {
    let mut next = head(&net.follower).await? + 1;
    while stop.load(Relaxed) == 0 {
        let top = head(&net.follower).await?;
        while next <= top {
            let params = vec![json!(format!("{next:#x}"))];
            let receipts = ask(&net.follower, "eth_getBlockReceipts", params).await?;
            let now = Instant::now();
            let mut waiting = lock(&sent.waiting);
            let mut latencies = lock(&sent.latencies);
            for receipt in receipts.as_array().into_iter().flatten() {
                let hash = B256::from_slice(&unhex(&receipt["transactionHash"]));
                let Some(at) = waiting.remove(&hash) else {
                    continue;
                };
                match number(&receipt["status"]) {
                    1 => latencies.push(now.duration_since(at)),
                    _ => _ = sent.failed.fetch_add(1, Relaxed),
                }
            }
            next += 1;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    Ok(())
}

/// One sender: its accounts take turns, each sending its next transaction
/// when the schedule of the whole load reaches it.
async fn sender(
    net: Arc<Net>,
    sent: Arc<Sent>,
    load: Arc<Load>,
    mut accounts: Vec<(u64, Account)>,
    schedule: Arc<Schedule>,
    valid_until: u64,
) -> Vec<(u64, Account)> {
    let mut turn = 0usize;
    while let Some(due) = schedule.next() {
        tokio::time::sleep_until(due.into()).await;
        sent.offered.fetch_add(1, Relaxed);
        let slot = turn % accounts.len();
        let (index, account) = &mut accounts[slot];
        turn += 1;
        let call = load.workload.call(&net.contracts, *index, account.nonce);
        let (raw, hash) = match (load.mode, &net.mac) {
            (Mode::Classical, _) => account.classical(&call),
            (Mode::Mac, Some(mac)) => account.mac(&call, mac.epoch, valid_until, mac.tag_bits),
            _ => (account.pq_auth(&call), B256::ZERO),
        };
        let at = Instant::now();
        // A MAC transaction's hash is known before it is sent, and it may be
        // final before the answer comes back.
        if hash != B256::ZERO {
            lock(&sent.waiting).insert(hash, at);
        }
        match net.send(*index, &raw).await {
            Ok(answer) => {
                if hash == B256::ZERO {
                    lock(&sent.waiting).insert(B256::from_slice(&unhex(&answer)), at);
                }
                account.nonce += 1;
                sent.accepted.fetch_add(1, Relaxed);
                sent.bytes.fetch_add(raw.len() as u64, Relaxed);
            }
            Err(refusal) => {
                lock(&sent.waiting).remove(&hash);
                sent.refused.fetch_add(1, Relaxed);
                // "bad nonce: got 3, want 5" says where the account stands.
                let want = refusal.split("want ").nth(1);
                let want = want.and_then(|w| w.split(|c: char| !c.is_ascii_digit()).next());
                if let Some(want) = want.and_then(|w| w.parse().ok()) {
                    account.nonce = want;
                }
            }
        }
    }
    accounts
}

/// When each transaction of a step is due.
struct Schedule {
    started: Instant,
    rate: u64,
    total: u64,
    taken: AtomicU64,
}

impl Schedule {
    fn next(&self) -> Option<Instant> {
        let turn = self.taken.fetch_add(1, Relaxed);
        let after = Duration::from_nanos(turn.saturating_mul(1_000_000_000) / self.rate);
        (turn < self.total).then(|| self.started + after)
    }
}

fn percentile(sorted: &[Duration], percent: usize) -> f64 {
    let at = (sorted.len() * percent / 100).min(sorted.len().saturating_sub(1));
    sorted.get(at).map_or(0.0, |d| d.as_secs_f64() * 1000.0)
}

/// Offers `rate` transactions a second for `secs` and reports what became of
/// them.
async fn step(
    net: &Arc<Net>,
    load: &Arc<Load>,
    accounts: &mut Vec<Account>,
    rate: u64,
    secs: u64,
) -> Result<Value, String> {
    let sent = Arc::new(Sent::default());
    let stop = Arc::new(AtomicU64::new(0));
    let observing = tokio::spawn(observe(net.clone(), sent.clone(), stop.clone()));
    let valid_until = head(&net.follower).await? + 1_000_000;
    let mut groups: Vec<Vec<(u64, Account)>> = (0..SENDERS).map(|_| Vec::new()).collect();
    for (index, account) in accounts.drain(..).enumerate() {
        groups[index % SENDERS].push((index as u64, account));
    }
    let heads_before = head(&net.follower).await?;
    let (cpu_before, out_before) = usage(&load.pids);
    let schedule = Arc::new(Schedule {
        started: Instant::now(),
        rate,
        total: rate * secs,
        taken: AtomicU64::new(0),
    });
    let mut sending = tokio::task::JoinSet::new();
    for group in groups.into_iter().filter(|group| !group.is_empty()) {
        let (net, sent, load) = (net.clone(), sent.clone(), load.clone());
        sending.spawn(sender(
            net,
            sent,
            load,
            group,
            schedule.clone(),
            valid_until,
        ));
    }
    tokio::time::sleep_until((schedule.started + Duration::from_secs(secs)).into()).await;
    // What is final by the end of the window is what the network sustained.
    let window = schedule.started.elapsed().as_secs_f64();
    let final_in_window = lock(&sent.latencies).len() as u64;
    let (cpu_after, out_after) = usage(&load.pids);
    let follower_head = head(&net.follower).await?;
    let mut validator_head = 0;
    for validator in &net.validators {
        validator_head = validator_head.max(head(validator).await?);
    }
    let mut returned = Vec::new();
    while let Some(group) = sending.join_next().await {
        returned.extend(group.map_err(|e| e.to_string())?);
    }
    returned.sort_by_key(|(index, _)| *index);
    accounts.extend(returned.into_iter().map(|(_, account)| account));
    let draining = Instant::now();
    while !lock(&sent.waiting).is_empty() && draining.elapsed() < DRAIN {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    stop.store(1, Relaxed);
    observing.await.map_err(|e| e.to_string())??;
    // Whatever never became final leaves its account's nonce behind.
    let lost = lock(&sent.waiting).len();
    if lost > 0 {
        for account in accounts.iter_mut() {
            account.nonce = net.nonce(account.address).await?;
        }
    }
    let mut latencies = std::mem::take(&mut *lock(&sent.latencies));
    latencies.sort_unstable();
    let accepted = sent.accepted.load(Relaxed);
    let tps = final_in_window as f64 / window;
    let cores = (cpu_after - cpu_before) / window;
    Ok(json!({
        "offered_tps": rate,
        "secs": secs,
        "offered": sent.offered.load(Relaxed),
        "accepted": accepted,
        "refused": sent.refused.load(Relaxed),
        "reverted": sent.failed.load(Relaxed),
        "never_final": lost,
        "final_tps": tps,
        "p50_ms": percentile(&latencies, 50),
        "p99_ms": percentile(&latencies, 99),
        "validator_cores": cores,
        "validator_cores_per_10k_tps": if tps > 0.0 { cores * 10_000.0 / tps } else { 0.0 },
        "validator_outbound_mb_per_s": (out_after - out_before) as f64 / window / 1e6,
        "submitted_bytes_per_tx": sent.bytes.load(Relaxed) as f64 / accepted.max(1) as f64,
        "blocks": follower_head - heads_before,
        "follower_lag_blocks": validator_head.saturating_sub(follower_head),
        "kept_up": tps >= KEPT_UP * rate as f64
            && Duration::from_secs_f64(percentile(&latencies, 99) / 1000.0) < MAX_P99,
    }))
}

/// The seconds one of `work` takes on this machine, on one core.
fn timed(mut work: impl FnMut()) -> f64 {
    let started = Instant::now();
    let mut done = 0u32;
    while started.elapsed() < Duration::from_millis(300) {
        work();
        done += 1;
    }
    started.elapsed().as_secs_f64() / f64::from(done)
}

/// What a validator spends checking the authorization of one transaction,
/// in seconds of one core, and how the figure is made up.
fn verify_cost(load: &Load, net: &Net) -> (f64, Value) {
    let call = Workload::Noop.call(&net.contracts, 0, 0);
    match (load.mode, &net.mac) {
        (Mode::Classical, _) => {
            let (raw, _) = Account::new(0).classical(&call);
            let recover = timed(|| {
                use alloy_consensus::transaction::SignerRecoverable;
                use alloy_eips::eip2718::Decodable2718;
                let tx = alloy_consensus::TxEnvelope::decode_2718(&mut &raw[..]).expect("decodes");
                tx.recover_signer().expect("recovers");
            });
            (recover, json!({ "secp256k1_recover_us": recover * 1e6 }))
        }
        (Mode::Mac, Some(params)) => {
            let profile = mac::Profile {
                committee_id: params.committee_id,
                n: load.n,
                accept: params.accept,
                tag_bits: params.tag_bits,
            };
            let tr = B256::repeat_byte(7);
            let tag = timed(|| _ = mac::tag(&[9; 32], &tr, params.tag_bits));
            // A report covers a batch; a follower verifies `accept` of them
            // and a proposer up to all, so count the whole committee's over
            // a batch of 256, a quarter of the most a batch holds.
            let seed = [3; 32];
            let root = mac::batch_root([tr]);
            let report = Report::sign(&seed, 0, &profile, 0, &[1; 32], &root, Vec::new());
            let key = ed25519::public(&seed);
            let signed = timed(|| _ = report.verify(&key, &profile, 0, &[1; 32], &root));
            let column = Column {
                epoch: 0,
                entries: vec![(Address::ZERO, tr, [0; 32]); 256],
            };
            let bytes = column.encode(&profile).len() as f64 / 256.0;
            let cost = tag + signed * f64::from(load.n) / 256.0;
            let detail = json!({
                "tag_check_us": tag * 1e6,
                "report_verify_us": signed * 1e6,
                "check_bytes_per_tx_per_validator": bytes,
                "report_bytes": report.encode().len(),
            });
            (cost, detail)
        }
        _ => {
            let account = Account::new(0).with_pq();
            let message = B256::repeat_byte(7);
            let key = seth_pq::sip5::PqSigner::from_seed(&crate::net::seed("pqrace-pq", 0));
            let signature = key.sign(&message);
            drop(account);
            let verify = timed(|| assert!(sip5::verify(&key.pk, &message, &signature)));
            (verify, json!({ "ml_dsa_44_verify_us": verify * 1e6 }))
        }
    }
}

/// Whether every node has the same block at the highest height all have.
async fn agreement(net: &Net) -> Result<Value, String> {
    let nodes: Vec<&HttpClient> = net.validators.iter().chain([&net.follower]).collect();
    let mut common = u64::MAX;
    for node in &nodes {
        common = common.min(head(node).await?);
    }
    let mut roots = Vec::new();
    for node in &nodes {
        let params = vec![json!(format!("{common:#x}")), json!(false)];
        let block = ask(node, "eth_getBlockByNumber", params).await?;
        roots.push((block["stateRoot"].clone(), block["hash"].clone()));
    }
    Ok(json!({
        "height": common,
        "state_root": roots[0].0,
        "nodes": nodes.len(),
        "agree": roots.iter().all(|root| *root == roots[0]),
    }))
}

pub async fn run(load: Load) -> Result<Value, String> {
    let net = Arc::new(Net::open(&load).await?);
    let load = Arc::new(load);
    let pq = load.mode != Mode::Classical;
    let mut accounts: Vec<Account> = (0..load.accounts)
        .map(|index| match pq {
            true => Account::new(index).with_pq(),
            false => Account::new(index),
        })
        .collect();
    for account in &mut accounts {
        account.nonce = net.nonce(account.address).await?;
    }
    // The contracts, then each account's binding and MAC setup.
    let setup_started = Instant::now();
    let mut deployer = [Account::new(load.accounts)];
    deployer[0].nonce = net.nonce(deployer[0].address).await?;
    for code in [TOKEN, BOOK].iter().skip(deployer[0].nonce as usize) {
        let call = Call {
            to: TxKind::Create,
            data: hex::decode(code.trim()).map_err(|e| e.to_string())?.into(),
            gas: 3_000_000,
        };
        net.round(&mut deployer, load.accounts, |a| a.classical(&call).0)
            .await?;
    }
    let mut setup = json!({});
    if pq {
        let params = vec![hexed(&accounts[0].address[..]), json!("latest")];
        let bound = ask(&net.follower, "sei_getPQBinding", params).await?;
        if bound.is_null() {
            let started = Instant::now();
            let bytes = net.round(&mut accounts, 0, |a| a.bind()).await?;
            setup["bind_bytes_per_account"] = json!(bytes / load.accounts);
            setup["bind_secs"] = json!(started.elapsed().as_secs_f64());
        }
        if let Some(mac) = &net.mac {
            let (id, kem) = (mac.committee_id, mac.kem.clone());
            if bound["mac"].is_null() || bound.is_null() {
                let started = Instant::now();
                let bytes = net
                    .round(&mut accounts, 0, |a| a.mac_setup(id, &kem))
                    .await?;
                // What a change of committee costs every account again.
                setup["mac_setup_bytes_per_account"] = json!(bytes / load.accounts);
                setup["mac_setup_secs"] = json!(started.elapsed().as_secs_f64());
            } else {
                accounts.iter_mut().for_each(|a| _ = a.mac_setup(id, &kem));
            }
        }
    }
    setup["secs"] = json!(setup_started.elapsed().as_secs_f64());
    let (verify, verify_detail) = verify_cost(&load, &net);

    let mut steps = Vec::new();
    let (mut rate, mut best) = (load.rate, None);
    for _ in 0..MAX_STEPS {
        let result = step(&net, &load, &mut accounts, rate, load.step_secs).await?;
        let kept_up = result["kept_up"] == json!(true);
        eprintln!(
            "step {rate} tx/s: final {:.0} tx/s, p99 {:.0} ms, kept up: {kept_up}",
            result["final_tps"].as_f64().unwrap_or(0.0),
            result["p99_ms"].as_f64().unwrap_or(0.0)
        );
        steps.push(result);
        if !kept_up {
            break;
        }
        best = Some(rate);
        rate = rate * 3 / 2;
    }
    // Without a rate it kept up with, it is measured saturated at the first.
    let sustained_rate = best.unwrap_or(load.rate);
    let mut sustained = step(&net, &load, &mut accounts, sustained_rate, load.secs).await?;
    let tps = sustained["final_tps"].as_f64().unwrap_or(0.0);
    sustained["verify_cores_modelled"] = json!(tps * verify);
    sustained["follower_keeps_up"] = json!(sustained["follower_lag_blocks"].as_u64() <= Some(5));
    let saturated = steps
        .iter()
        .map(|step| step["final_tps"].as_f64().unwrap_or(0.0));
    Ok(json!({
        "n": load.n,
        "accounts": load.accounts,
        "setup": setup,
        "verify_model": verify_detail,
        "steps": steps,
        "peak_final_tps": saturated.fold(tps, f64::max),
        "sustained": sustained,
        "app_hash_agreement": agreement(&net).await?,
    }))
}
