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
use seth_pq::mac::{self, Column, KemKey, Ratchet, Report};
use seth_pq::sip5;

use crate::account::{Account, Call};
use crate::d2::{self, D2};
use crate::net::{rpc_url, validator_seed, Mode};

const TOKEN: &str = include_str!("../contracts/Token.hex");
const BOOK: &str = include_str!("../contracts/Book.hex");
/// A step keeps up when this share of what it offers is final within it.
const KEPT_UP: f64 = 0.95;
const MAX_P99: Duration = Duration::from_secs(5);
/// The tasks sending transactions.
const SENDERS: usize = 256;
/// How long the network has to finish what a step sent.
const DRAIN: Duration = Duration::from_secs(60);
/// The lowest rate, in tx/s, the climb down from the first step reaches.
const MIN_RATE: u64 = 50;
const MAX_STEPS: usize = 12;
/// What the load generator's own requests and their answers put on the
/// loopback interface, to leave out of what the validators sent.
pub(crate) static RPC_BYTES: AtomicU64 = AtomicU64::new(0);
/// About what the HTTP and JSON-RPC framing and the TCP headers of a
/// request and its answer come to.
const HTTP_OVERHEAD: usize = 500;
/// The seconds of what a step offers that may still wait to become final
/// at its end.
const BACKLOG_SECS: u64 = 1;
/// The blocks between sending the bindings and their taking effect.
const BIND_AFTER: u64 = 300;
/// The seconds of an epoch left over for the accounts' MAC setups.
const SETUP_SECS: u64 = 30;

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
    pub(crate) fn call(self, contracts: &[Address; 2], index: u64, turn: u64) -> Call {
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
                    gas: 400_000,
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
    /// Accounts bind SLH-DSA-SHA2-128s keys rather than ML-DSA-44 ones.
    pub slh: bool,
    pub workload: Workload,
    pub rate: u64,
    pub step_secs: u64,
    pub secs: u64,
    pub pids: Vec<u32>,
    /// What the wallets of a session load do.
    pub d2: Option<d2::Opts>,
}

/// The MAC parameters of the network.
#[derive(Clone)]
struct MacParams {
    committee_id: [u8; 32],
    kem: Vec<Vec<u8>>,
    accept: u16,
    tag_bits: u16,
    epoch_blocks: u64,
    ratchet_epochs: u64,
}

pub(crate) struct Net {
    pub(crate) validators: Vec<HttpClient>,
    pub(crate) follower: HttpClient,
    /// The index of the validator whose lane takes each account.
    pub(crate) owner: Vec<usize>,
    pub(crate) contracts: [Address; 2],
    mac: Option<MacParams>,
    /// When the network was first seen, and its height then.
    seen: (Instant, u64),
}

/// What was sent and is not yet final, and what became final.
#[derive(Default)]
pub(crate) struct Sent {
    pub(crate) waiting: Mutex<HashMap<B256, Instant>>,
    latencies: Mutex<Vec<Duration>>,
    offered: AtomicU64,
    pub(crate) accepted: AtomicU64,
    pub(crate) refused: AtomicU64,
    failed: AtomicU64,
    /// Bytes of the transactions accepted.
    pub(crate) bytes: AtomicU64,
    /// Of a session load: how long each commitment took to be final, and
    /// each transaction to run once revealed.
    pub(crate) commit_latencies: Mutex<Vec<Duration>>,
    pub(crate) reveal_latencies: Mutex<Vec<Duration>>,
    /// When each transaction not yet final was revealed.
    pub(crate) revealed: Mutex<HashMap<B256, Instant>>,
    pub(crate) reveals: AtomicU64,
    pub(crate) reveals_refused: AtomicU64,
    pub(crate) revealed_txs: AtomicU64,
    pub(crate) reveal_bytes: AtomicU64,
    pub(crate) checks: AtomicU64,
    pub(crate) checks_failed: AtomicU64,
    pub(crate) checked_seqs: AtomicU64,
    pub(crate) check_bytes: AtomicU64,
    pub(crate) check_nanos: AtomicU64,
    pub(crate) opens: AtomicU64,
    pub(crate) open_bytes: AtomicU64,
    pub(crate) open_nanos: AtomicU64,
    pub(crate) junk_sent: AtomicU64,
    pub(crate) junk_taken: AtomicU64,
}

pub(crate) fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn client(url: &str) -> Result<HttpClient, String> {
    let builder = HttpClientBuilder::default()
        .max_response_size(u32::MAX)
        .request_timeout(Duration::from_secs(30));
    builder.build(url).map_err(|e| format!("{url}: {e}"))
}

pub(crate) async fn ask(
    client: &HttpClient,
    method: &str,
    params: Vec<Value>,
) -> Result<Value, String> {
    let mut list = rpc_params![];
    let mut asked = 0;
    for param in params {
        asked += param.as_str().map_or(8, str::len);
        list.insert(param).map_err(|e| e.to_string())?;
    }
    let answered = client.request::<Value, _>(method, list).await;
    let answer = answered.as_ref().map_or(0, |value| value.to_string().len());
    RPC_BYTES.fetch_add((asked + answer + HTTP_OVERHEAD) as u64, Relaxed);
    answered.map_err(|e| format!("{method}: {e}"))
}

pub(crate) fn number(value: &Value) -> u64 {
    let digits = value.as_str().unwrap_or("0x0").trim_start_matches("0x");
    u64::from_str_radix(digits, 16).unwrap_or(0)
}

pub(crate) fn unhex(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().unwrap_or("").trim_start_matches("0x")).unwrap_or_default()
}

pub(crate) fn hexed(bytes: &[u8]) -> Value {
    json!(format!("0x{}", hex::encode(bytes)))
}

pub(crate) async fn head(client: &HttpClient) -> Result<u64, String> {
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
                    epoch_blocks: number(&found["epochBlocks"]),
                    ratchet_epochs: number(&found["ratchetEpochs"]),
                })
            }
            _ => None,
        };
        Ok(Self {
            owner: (0..=load.accounts).map(owner).collect(),
            validators,
            contracts: [deployer.create(0), deployer.create(1)],
            mac,
            seen: (Instant::now(), head(&follower).await?),
            follower,
        })
    }

    /// Sends `raw` from the account at `index` to the validator whose lane
    /// takes it.
    pub(crate) async fn send(&self, index: u64, raw: &[u8]) -> Result<Value, String> {
        let owner = &self.validators[self.owner[index as usize]];
        ask(owner, "eth_sendRawTransaction", vec![hexed(raw)]).await
    }

    /// The MAC epoch of the next block, once it has `secs` left to run.
    async fn epoch(&self, secs: u64) -> Result<u64, String> {
        let blocks = self.mac.as_ref().map_or(0, |mac| mac.epoch_blocks);
        if blocks == 0 {
            return Ok(0);
        }
        loop {
            let next = head(&self.follower).await? + 1;
            let made = (next - self.seen.1).max(1) as f64;
            let per_block = self.seen.0.elapsed().as_secs_f64() / made;
            if blocks as f64 * per_block < secs as f64 {
                return Err(format!("an epoch of {blocks} blocks is under {secs} s"));
            }
            if (blocks - next % blocks) as f64 * per_block >= secs as f64 {
                return Ok(next / blocks);
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }

    pub(crate) async fn nonce(&self, address: Address) -> Result<u64, String> {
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
        make: impl Fn(&mut Account) -> Vec<u8> + Sync,
    ) -> Result<u64, String> {
        let mut bytes = 0;
        // Signed on every core: an SLH-DSA signature takes most of a second.
        let threads = std::thread::available_parallelism().map_or(1, usize::from);
        let mut raws: Vec<Vec<u8>> = vec![Vec::new(); accounts.len()];
        std::thread::scope(|scope| {
            let per = accounts.len().div_ceil(threads).max(1);
            for (accounts, raws) in accounts.chunks_mut(per).zip(raws.chunks_mut(per)) {
                let make = &make;
                scope.spawn(move || {
                    for (account, raw) in accounts.iter_mut().zip(raws) {
                        *raw = make(account);
                        account.nonce += 1;
                    }
                });
            }
        });
        for (chunk, group) in raws.chunks_mut(64).enumerate() {
            let mut sends = tokio::task::JoinSet::new();
            for (offset, raw) in group.iter_mut().enumerate() {
                let raw = std::mem::take(raw);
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

/// The CPU seconds of the processes `pids` so far, and the bytes the nodes
/// sent each other: the network is alone on the loopback interface but for
/// the load generator's requests.
fn usage(pids: &[u32]) -> (f64, u64) {
    let lo = std::fs::read_to_string("/sys/class/net/lo/statistics/tx_bytes").unwrap_or_default();
    let lo = lo.trim().parse::<u64>().unwrap_or(0);
    let sent = lo.saturating_sub(RPC_BYTES.load(Relaxed));
    let mut cpu = 0.0;
    for pid in pids {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
        // The fields after the command, which may itself hold spaces.
        let fields: Vec<&str> = stat.rsplit(')').next().unwrap_or("").split(' ').collect();
        let ticks = |field: usize| fields.get(field).and_then(|f| f.parse::<f64>().ok());
        cpu += (ticks(12).unwrap_or(0.0) + ticks(13).unwrap_or(0.0)) / 100.0;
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
                if let Some(revealed) = lock(&sent.revealed).remove(&hash) {
                    lock(&sent.reveal_latencies).push(now.duration_since(revealed));
                }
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

/// A transaction signed before its step starts, so that signing takes no
/// CPU from the network under load, and its hash where the mode tells it
/// before the node does.
type Signed = (Vec<u8>, B256);

/// The next `count` transactions of `accounts`, which take turns.
fn sign(
    net: &Net,
    load: &Load,
    accounts: &mut [(u64, Account)],
    count: usize,
    (epoch, valid_until): (u64, u64),
) -> Vec<Signed> {
    let mut signed = Vec::with_capacity(count);
    for turn in 0..count {
        let (index, account) = &mut accounts[turn % accounts.len()];
        let call = load.workload.call(&net.contracts, *index, account.nonce);
        signed.push(match (load.mode, &net.mac) {
            (Mode::Classical, _) => account.classical(&call),
            (Mode::Mac, Some(mac)) => {
                let epoch = (epoch, mac.ratchet_epochs);
                account.mac(&call, epoch, valid_until, mac.tag_bits)
            }
            _ => (account.pq_auth(&call), B256::ZERO),
        });
        account.nonce += 1;
    }
    signed
}

/// One sender: sends the next of its transactions, which are those of
/// `accounts` in turn, when the schedule of the whole load reaches it.
async fn sender(
    net: Arc<Net>,
    sent: Arc<Sent>,
    accounts: Vec<u64>,
    signed: Vec<Signed>,
    schedule: Arc<Schedule>,
) {
    for (turn, (raw, hash)) in signed.into_iter().enumerate() {
        let Some(due) = schedule.next() else {
            return;
        };
        tokio::time::sleep_until(due.into()).await;
        sent.offered.fetch_add(1, Relaxed);
        let index = accounts[turn % accounts.len()];
        let at = Instant::now();
        // A MAC transaction's hash is known before it is sent, and it may be
        // final before the answer comes back.
        if hash != B256::ZERO {
            lock(&sent.waiting).insert(hash, at);
        }
        // A node that is full is asked again, as the account's later
        // transactions wait on this one.
        loop {
            match net.send(index, &raw).await {
                Ok(answer) => {
                    if hash == B256::ZERO {
                        lock(&sent.waiting).insert(B256::from_slice(&unhex(&answer)), at);
                    }
                    sent.accepted.fetch_add(1, Relaxed);
                    sent.bytes.fetch_add(raw.len() as u64, Relaxed);
                    break;
                }
                Err(refusal) => {
                    if sent.refused.fetch_add(1, Relaxed) < 3 {
                        eprintln!("refused: {refusal}");
                    }
                    if schedule.ended() {
                        lock(&sent.waiting).remove(&hash);
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
        }
    }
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
        // What is not sent within the step is not sent: the load does not
        // wait for a network that fell behind.
        (turn < self.total && !self.ended()).then(|| self.started + after)
    }

    fn ended(&self) -> bool {
        self.started.elapsed() > Duration::from_secs(self.total / self.rate)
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
    wallets: Option<&Arc<D2>>,
    rate: u64,
    secs: u64,
    epoch: u64,
) -> Result<Value, String> {
    let valid_until = head(&net.follower).await? + 1_000_000;
    let mut groups: Vec<Vec<(u64, Account)>> = (0..SENDERS).map(|_| Vec::new()).collect();
    for (index, account) in accounts.drain(..).enumerate() {
        groups[index % SENDERS].push((index as u64, account));
    }
    groups.retain(|group| !group.is_empty());
    let each = (rate * secs) as usize / groups.len().max(1) + 1;
    let threads = std::thread::available_parallelism().map_or(1, usize::from);
    let per_thread = groups.len().div_ceil(threads).max(1);
    let signed: Vec<Vec<Signed>> = std::thread::scope(|scope| {
        let signing: Vec<_> = groups
            .chunks_mut(per_thread)
            .map(|groups| {
                let sign = |group: &mut Vec<_>| sign(net, load, group, each, (epoch, valid_until));
                scope.spawn(move || groups.iter_mut().map(sign).collect::<Vec<_>>())
            })
            .collect();
        let signed = signing
            .into_iter()
            .flat_map(|thread| thread.join().expect("signs"));
        signed.collect()
    });
    let sent = Arc::new(Sent::default());
    let stop = Arc::new(AtomicU64::new(0));
    let observing = tokio::spawn(observe(net.clone(), sent.clone(), stop.clone()));
    let mut polling = None;
    if let Some(wallets) = wallets {
        wallets.begin(sent.clone());
        polling = Some(tokio::spawn(wallets.clone().poll(stop.clone())));
        tokio::spawn(wallets.clone().junk(stop.clone()));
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
    for (group, signed) in groups.iter().zip(signed) {
        let indices = group.iter().map(|(index, _)| *index).collect();
        sending.spawn(sender(
            net.clone(),
            sent.clone(),
            indices,
            signed,
            schedule.clone(),
        ));
    }
    if let Some(wallets) = wallets {
        let honest = wallets.honest() as usize;
        for first in 0..SENDERS.min(honest) {
            let (wallets, sent, schedule) = (wallets.clone(), sent.clone(), schedule.clone());
            sending.spawn(async move {
                // The accounts of this sender take turns.
                for index in (first..honest).step_by(SENDERS).cycle() {
                    let Some(due) = schedule.next() else {
                        return;
                    };
                    tokio::time::sleep_until(due.into()).await;
                    sent.offered.fetch_add(1, Relaxed);
                    wallets.tick(index, due);
                }
            });
        }
    }
    tokio::time::sleep_until((schedule.started + Duration::from_secs(secs)).into()).await;
    // What is final by the end of the window is what the network sustained.
    let window = schedule.started.elapsed().as_secs_f64();
    let final_in_window = lock(&sent.latencies).len() as u64;
    let offered_in_window = sent.offered.load(Relaxed);
    let backlog = lock(&sent.waiting).len() as u64;
    let (cpu_after, out_after) = usage(&load.pids);
    let follower_head = head(&net.follower).await?;
    let mut validator_head = 0;
    for validator in &net.validators {
        validator_head = validator_head.max(head(validator).await?);
    }
    while let Some(done) = sending.join_next().await {
        done.map_err(|e| e.to_string())?;
    }
    let mut returned: Vec<(u64, Account)> = groups.into_iter().flatten().collect();
    returned.sort_by_key(|(index, _)| *index);
    accounts.extend(returned.into_iter().map(|(_, account)| account));
    let draining = Instant::now();
    while !lock(&sent.waiting).is_empty() && draining.elapsed() < DRAIN {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    stop.store(1, Relaxed);
    observing.await.map_err(|e| e.to_string())??;
    if let Some(polling) = polling {
        polling.await.map_err(|e| e.to_string())??;
    }
    if let Some(wallets) = wallets {
        wallets.end();
    }
    // What was signed and not sent, or sent and never final, is signed
    // again in the next step.
    let lost = lock(&sent.waiting).len();
    let mut nonces = tokio::task::JoinSet::new();
    for (index, account) in accounts.iter().enumerate() {
        let (net, address) = (net.clone(), account.address);
        nonces.spawn(async move { (index, net.nonce(address).await) });
    }
    while let Some(nonce) = nonces.join_next().await {
        let (index, nonce) = nonce.map_err(|e| e.to_string())?;
        accounts[index].nonce = nonce?;
    }
    let mut latencies = std::mem::take(&mut *lock(&sent.latencies));
    latencies.sort_unstable();
    let accepted = sent.accepted.load(Relaxed);
    let tps = final_in_window as f64 / window;
    let cores = (cpu_after - cpu_before) / window;
    let session = match wallets {
        Some(wallets) => D2::report(&sent, wallets.honest(), percentile),
        None => Value::Null,
    };
    Ok(json!({
        "session": session,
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
        "validator_outbound_mb_per_s":
            out_after.saturating_sub(out_before) as f64 / window / 1e6 / f64::from(load.n),
        "network_bytes_per_tx": out_after.saturating_sub(out_before) as f64 / final_in_window.max(1) as f64,
        "backlog_at_end": backlog,
        "load_generator_kept_up": offered_in_window * 100 >= rate * secs * 97,
        "submitted_bytes_per_tx": sent.bytes.load(Relaxed) as f64 / accepted.max(1) as f64,
        "blocks": follower_head - heads_before,
        "follower_lag_blocks": validator_head.saturating_sub(follower_head),
        "kept_up": (final_in_window + rate * BACKLOG_SECS) as f64 >= KEPT_UP * (rate * secs) as f64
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
        (Mode::D2, _) => {
            // A body of this workload, and the hash the network runs.
            let body = Account::body(&load.workload.call(&net.contracts, 0, 0), 0).len();
            let detail = d2::verify_cost(body, |work| timed(work));
            let hash = match load.d2.as_ref().map(|d2| d2.hash) {
                Some(seth_pq::session::Hash::Sha3) => "sha3",
                _ => "blake3",
            };
            let cost = detail[hash]["total_us"].as_f64().unwrap_or(0.0)
                + detail["admission_tag_us"].as_f64().unwrap_or(0.0);
            (cost / 1e6, detail)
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
            // What an epoch costs a validator for each account: a ratchet
            // step, against the decapsulation of a new setup; and what the
            // setup costs the account for each validator.
            let mut ratchet = Ratchet::mix(None, &[9; 32], 0, u64::MAX);
            let mut epoch = 0;
            let step = timed(|| {
                epoch += 1;
                _ = ratchet.key(epoch, u64::MAX);
            });
            let kem = KemKey::from_validator_seed(&seed);
            let (ciphertext, _) = mac::encapsulate(&kem.public(), &[5; 32]).expect("a key");
            let decapsulate = timed(|| _ = kem.decapsulate(&ciphertext));
            let public = kem.public();
            let encapsulate = timed(|| _ = mac::encapsulate(&public, &[5; 32]));
            let detail = json!({
                "ratchet_step_us": step * 1e6,
                "kem_decapsulate_us": decapsulate * 1e6,
                "kem_encapsulate_us": encapsulate * 1e6,
                "tag_check_us": tag * 1e6,
                "report_verify_us": signed * 1e6,
                "check_bytes_per_tx_per_validator": bytes,
                "report_bytes": report.encode().len(),
            });
            (cost, detail)
        }
        _ => {
            let message = B256::repeat_byte(7);
            let seed = crate::net::seed("pqrace-pq", 0);
            let key = match load.slh {
                true => sip5::PqSigner::slh_from_seed(&seed),
                false => sip5::PqSigner::from_seed(&seed),
            };
            let started = Instant::now();
            let signature = key.sign(&message);
            let sign = started.elapsed().as_secs_f64();
            let verify = timed(|| assert!(sip5::verify(key.alg_id, &key.pk, &message, &signature)));
            let detail = json!({
                "algorithm": if load.slh { "SLH-DSA-SHA2-128s" } else { "ML-DSA-44" },
                "verify_us": verify * 1e6,
                "sign_ms": sign * 1e3,
            });
            (verify, detail)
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

/// The MAC epoch a step of `secs` runs in whole. Accounts whose ratcheting
/// tag keys are due a key exchange by then make it first, which `rekeys`
/// then tells of.
async fn rekey(
    net: &Arc<Net>,
    load: &Load,
    accounts: &mut [Account],
    secs: u64,
    rekeys: &mut Vec<Value>,
) -> Result<u64, String> {
    // A step is given half as long again, to sign and to become final.
    let epoch = net.epoch(secs + secs / 2 + SETUP_SECS).await?;
    let Some(mac) = net.mac.as_ref().filter(|mac| mac.ratchet_epochs != 0) else {
        return Ok(epoch);
    };
    if accounts[0].tag_keys[0].due(mac.ratchet_epochs) <= epoch {
        let (started, own, (theirs, _)) = (
            Instant::now(),
            usage(&[std::process::id()]).0,
            usage(&load.pids),
        );
        let (id, mixed) = (mac.committee_id, (epoch, mac.ratchet_epochs));
        let make = |a: &mut Account| a.mac_setup(id, &mac.kem, mixed);
        let bytes = net.round(accounts, 0, make).await?;
        let count = accounts.len() as f64;
        rekeys.push(json!({
            "epoch": epoch,
            "bytes_per_account": bytes / accounts.len() as u64,
            "secs": started.elapsed().as_secs_f64(),
            "client_cpu_ms_per_account": (usage(&[std::process::id()]).0 - own) * 1e3 / count,
            // All of what the validators did meanwhile, consensus included.
            "validators_cpu_ms_per_account": (usage(&load.pids).0 - theirs) * 1e3 / count,
        }));
    }
    match net.epoch(0).await? == epoch {
        true => Ok(epoch),
        false => Err("the key exchange ran into the next epoch".into()),
    }
}

pub async fn run(mut load: Load) -> Result<Value, String> {
    let net = Arc::new(Net::open(&load).await?);
    let pq = load.mode != Mode::Classical;
    let mut accounts: Vec<Account> = (0..load.accounts)
        .map(|index| match pq {
            true => Account::new(index).with_pq(load.slh),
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
    for contract in net.contracts {
        let params = vec![hexed(&contract[..]), json!("latest")];
        if unhex(&ask(&net.follower, "eth_getCode", params).await?).is_empty() {
            return Err(format!("{contract} was not deployed"));
        }
    }
    let mut setup = json!({});
    if pq {
        let params = vec![hexed(&accounts[0].address[..]), json!("latest")];
        let bound = ask(&net.follower, "sei_getPQBinding", params).await?;
        if bound.is_null() {
            let started = Instant::now();
            // SIP-5 has no "at once": a binding names a height not yet
            // reached when it executes.
            // Signing them takes blocks too, many under SLH-DSA.
            let (signing, from) = (Instant::now(), head(&net.follower).await?);
            let _ = accounts[0].pq().sign(&B256::ZERO);
            tokio::time::sleep(Duration::from_secs(1)).await;
            let threads = std::thread::available_parallelism().map_or(1, usize::from) as u64;
            let rounds = 2 * load.accounts / threads + 1;
            let blocks =
                (head(&net.follower).await? - from) as f64 / signing.elapsed().as_secs_f64();
            let signed = (signing.elapsed().as_secs_f64() - 1.0) * rounds as f64 * blocks;
            let activate = head(&net.follower).await? + BIND_AFTER + signed as u64;
            let bytes = net.round(&mut accounts, 0, |a| a.bind(activate)).await?;
            while head(&net.follower).await? <= activate {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            setup["bind_bytes_per_account"] = json!(bytes / load.accounts);
            setup["bind_secs"] = json!(started.elapsed().as_secs_f64());
        }
        if let Some(mac) = &net.mac {
            let (id, kem) = (mac.committee_id, mac.kem.clone());
            if bound["mac"].is_null() || bound.is_null() {
                let started = Instant::now();
                let epoch = (net.epoch(SETUP_SECS).await?, mac.ratchet_epochs);
                let bytes = net
                    .round(&mut accounts, 0, |a| a.mac_setup(id, &kem, epoch))
                    .await?;
                if net.epoch(0).await? != epoch.0 {
                    return Err("the setups ran into the next epoch".into());
                }
                // What a change of committee costs every account again.
                setup["mac_setup_bytes_per_account"] = json!(bytes / load.accounts);
                setup["mac_setup_secs"] = json!(started.elapsed().as_secs_f64());
            } else {
                return Err("the accounts' tag keys are from an earlier run".into());
            }
        }
    }
    let mut wallets = None;
    if let Some(opts) = load.d2.take() {
        let accounts = std::mem::take(&mut accounts);
        let opened = D2::new(net.clone(), load.workload, accounts, opts, &mut setup).await?;
        wallets = Some(opened);
    }
    setup["secs"] = json!(setup_started.elapsed().as_secs_f64());
    let (verify, verify_detail) = verify_cost(&load, &net);
    let load = Arc::new(load);
    let wallets = wallets.as_ref();

    let (mut steps, mut rekeys) = (Vec::new(), Vec::new());
    let (mut rate, mut best) = (load.rate, None);
    for _ in 0..MAX_STEPS {
        let epoch = rekey(&net, &load, &mut accounts, load.step_secs, &mut rekeys).await?;
        let result = step(
            &net,
            &load,
            &mut accounts,
            wallets,
            rate,
            load.step_secs,
            epoch,
        )
        .await?;
        let kept_up = result["kept_up"] == json!(true);
        eprintln!(
            "step {rate} tx/s: final {:.0} tx/s, p99 {:.0} ms, kept up: {kept_up}",
            result["final_tps"].as_f64().unwrap_or(0.0),
            result["p99_ms"].as_f64().unwrap_or(0.0)
        );
        steps.push(result);
        match (kept_up, best) {
            (true, None) if rate < load.rate => best = Some(rate),
            (true, _) => {
                best = Some(rate);
                rate = rate * 3 / 2;
                continue;
            }
            // Too fast from the first step: climb down instead.
            (false, None) if rate > MIN_RATE => {
                rate = (rate * 2 / 3).max(MIN_RATE);
                continue;
            }
            (false, _) => {}
        }
        break;
    }
    // Without a rate it kept up with, it is measured saturated at the lowest.
    let sustained_rate = best.unwrap_or(rate);
    let epoch = rekey(&net, &load, &mut accounts, load.secs, &mut rekeys).await?;
    let mut sustained = step(
        &net,
        &load,
        &mut accounts,
        wallets,
        sustained_rate,
        load.secs,
        epoch,
    )
    .await?;
    if net.mac.as_ref().is_some_and(|mac| mac.ratchet_epochs != 0) {
        setup["rekeys"] = json!(rekeys);
    }
    let tps = sustained["final_tps"].as_f64().unwrap_or(0.0);
    sustained["verify_cores_modelled"] = json!(tps * verify);
    sustained["follower_keeps_up"] = json!(sustained["follower_lag_blocks"].as_u64() <= Some(5));
    let saturated = steps
        .iter()
        .map(|step| step["final_tps"].as_f64().unwrap_or(0.0));
    if let Some(wallets) = wallets {
        wallets.stop();
    }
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
