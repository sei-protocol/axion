//! The wallets of a session load. A wallet commits to a transaction when it
//! is due, reveals what it committed once its validator shows the
//! commitments final, and opens a new session when the last is used up or
//! too old. Nothing is made ahead of its time: a commitment costs a wallet
//! three hashes.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use alloy_primitives::{keccak256, Bytes, B256};
use serde_json::{json, Value};
use seth_p2p::ed25519;
use seth_pq::registry::REGISTRY;
use seth_pq::session::{self, Chain, Commit, Domain, Hash, Open, Reveal};

use crate::account::Account;
use crate::net::{seed, validator_seed, CHAIN_ID};
use crate::run::{ask, head, hexed, lock, unhex, Net, Sent, Workload, RPC_BYTES};

/// How long a wallet waits for more of its commitments to be final before
/// it reveals fewer than a batch.
const FLUSH: Duration = Duration::from_millis(100);
const POLL: Duration = Duration::from_millis(20);
/// After this long a reveal is taken to have been lost.
const REVEAL_LOST: Duration = Duration::from_secs(3);
/// One reveal in this many checks its commitments as a wallet without the
/// load generator's batched view would: slot by slot.
const CHECKED: u64 = 64;
/// The wallets' checkpoints of their chains are this far apart.
const STRIDE: u32 = 16;

pub struct Opts {
    pub hash: Hash,
    /// A wallet opens a new session after this many commitments,
    pub reanchor_txs: u32,
    /// or, if not zero, this many seconds after it opened the last.
    pub reanchor_secs: u64,
    /// The fewest commitments a reveal waits for, up to [`FLUSH`].
    pub batch: u32,
    /// Commitments a second the last `junk_accounts` accounts make to
    /// nothing, in place of taking part in the load.
    pub junk_rate: u64,
    pub junk_accounts: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Live,
    /// Committing nothing more until what it committed has run, to open a
    /// new session then.
    Draining,
    /// Waiting for the session it opened.
    Opening,
}

struct Item {
    seq: u32,
    body: Bytes,
    h: [u8; 32],
    /// The hash its receipt will carry.
    hash: B256,
    due: Instant,
    accepted: bool,
    final_at: Option<Instant>,
}

struct Wallet {
    state: State,
    sid: u32,
    chain: Option<Chain>,
    /// The chain of the session it is opening.
    staged: Option<Chain>,
    /// The next sequence number to commit to.
    next: u32,
    /// The sequence number the session's anchor is at.
    applied: u32,
    nonce: u64,
    /// What it committed that has not run, in order.
    items: VecDeque<Item>,
    /// The reveal on its way: up to where, and since when.
    revealing: Option<(u32, Instant)>,
    /// When each transaction it could not yet commit to was due.
    backlog: VecDeque<Instant>,
    opened: Instant,
}

impl Wallet {
    fn item(&mut self, seq: u32) -> Option<&mut Item> {
        let first = self.items.front()?.seq;
        self.items.get_mut(seq.checked_sub(first)? as usize)
    }
}

pub struct D2 {
    net: Arc<Net>,
    opts: Opts,
    workload: Workload,
    window: u32,
    expiry: u64,
    accounts: Vec<Account>,
    /// The key of each account's admission tags at its validator.
    keys: Vec<[u8; 32]>,
    wallets: Vec<Mutex<Wallet>>,
    sent: Mutex<Arc<Sent>>,
    reveals: AtomicU64,
    stopped: AtomicU64,
}

impl D2 {
    /// Has each account's validator give it the key of its admission tags
    /// and opens each account's first session.
    pub async fn new(
        net: Arc<Net>,
        workload: Workload,
        accounts: Vec<Account>,
        opts: Opts,
        setup: &mut Value,
    ) -> Result<Arc<Self>, String> {
        let started = Instant::now();
        let mut keys = vec![[0u8; 32]; accounts.len()];
        for (chunk, group) in accounts.chunks(64).enumerate() {
            let mut hellos = tokio::task::JoinSet::new();
            for (offset, account) in group.iter().enumerate() {
                let index = chunk * 64 + offset;
                let validator = ed25519::public(&validator_seed(net.owner[index] as u64));
                let params = vec![
                    hexed(&account.address[..]),
                    hexed(&account.hello(&validator)),
                ];
                let net = net.clone();
                hellos.spawn(async move {
                    let owner = &net.validators[net.owner[index]];
                    (index, ask(owner, "sei_sessionHello", params).await)
                });
            }
            while let Some(hello) = hellos.join_next().await {
                let (index, answer) = hello.map_err(|e| e.to_string())?;
                keys[index] = unhex(&answer?["key"]).try_into().map_err(|_| "bad key")?;
            }
        }
        setup["hello_secs"] = json!(started.elapsed().as_secs_f64());
        let started = Instant::now();
        let asked: Vec<Value> = accounts
            .iter()
            .map(|a| json!([hexed(&a.address[..]), []]))
            .collect();
        let found = ask(&net.follower, "sei_getSessionPending", vec![json!(asked)]).await?;
        let now = Instant::now();
        let wallets = accounts.iter().zip(found.as_array().ok_or("no sessions")?);
        let wallets = wallets.map(|(account, found)| {
            Mutex::new(Wallet {
                state: State::Draining,
                sid: found["sid"].as_u64().unwrap_or(0) as u32,
                chain: None,
                staged: None,
                next: 1,
                applied: 0,
                nonce: account.nonce,
                items: VecDeque::new(),
                revealing: None,
                backlog: VecDeque::new(),
                opened: now,
            })
        });
        let d2 = Arc::new(Self {
            expiry: head(&net.follower).await? + 2_000_000,
            window: session::Params::default().window,
            wallets: wallets.collect(),
            net,
            opts,
            workload,
            accounts,
            keys,
            sent: Mutex::default(),
            reveals: AtomicU64::new(0),
            stopped: AtomicU64::new(0),
        });
        let live = |wallet: &Mutex<Wallet>| lock(wallet).state == State::Live;
        while !d2.wallets.iter().all(live) {
            if started.elapsed() > Duration::from_secs(900) {
                return Err("the sessions did not open".into());
            }
            for validator in 0..d2.net.validators.len() {
                d2.poll_once(validator).await?;
            }
            tokio::time::sleep(POLL).await;
        }
        let sent = d2.begin(Arc::default());
        setup["open_bytes_per_account"] =
            json!(sent.open_bytes.load(Relaxed) / d2.accounts.len() as u64);
        setup["open_secs"] = json!(started.elapsed().as_secs_f64());
        // Wallets do not all open their sessions at the same moment.
        let period = Duration::from_secs(d2.opts.reanchor_secs);
        for (index, wallet) in d2.wallets.iter().enumerate() {
            let early = period.mul_f64((index % 97) as f64 / 97.0);
            let mut wallet = lock(wallet);
            wallet.opened = wallet.opened.checked_sub(early).unwrap_or(wallet.opened);
        }
        Ok(d2)
    }

    /// The accounts that take part in the load.
    pub fn honest(&self) -> u64 {
        self.accounts.len() as u64 - self.junk_accounts()
    }

    fn junk_accounts(&self) -> u64 {
        match self.opts.junk_rate {
            0 => 0,
            _ => self.opts.junk_accounts.min(self.accounts.len() as u64 / 2),
        }
    }

    /// Counts what happens from now on in `sent`, and returns what it
    /// counted in until now.
    pub fn begin(&self, sent: Arc<Sent>) -> Arc<Sent> {
        std::mem::replace(&mut *lock(&self.sent), sent)
    }

    /// Forgets the transactions that were due and never committed to.
    pub fn end(&self) {
        for wallet in &self.wallets {
            lock(wallet).backlog.clear();
        }
    }

    /// Stops the wallets asking again for what a validator refused.
    pub fn stop(&self) {
        self.stopped.store(1, Relaxed);
    }

    fn sent(&self) -> Arc<Sent> {
        lock(&self.sent).clone()
    }

    /// The account at `index` has a transaction to make, due at `due`.
    pub fn tick(self: &Arc<Self>, index: usize, due: Instant) {
        let mut wallet = lock(&self.wallets[index]);
        wallet.backlog.push_back(due);
        self.pump(index, &mut wallet, Instant::now());
    }

    /// Reads from the validators what became of the wallets' commitments,
    /// reveals and sessions, until `stop`.
    pub async fn poll(self: Arc<Self>, stop: Arc<AtomicU64>) -> Result<(), String> {
        let polls = (0..self.net.validators.len()).map(|validator| {
            let (d2, stop) = (self.clone(), stop.clone());
            tokio::spawn(async move {
                while stop.load(Relaxed) == 0 {
                    d2.poll_once(validator).await?;
                    tokio::time::sleep(POLL).await;
                }
                Ok::<(), String>(())
            })
        });
        for poll in polls.collect::<Vec<_>>() {
            poll.await.map_err(|e| e.to_string())??;
        }
        Ok(())
    }

    /// Each wallet asks the validator that takes its transactions, so what
    /// it then sends is checked against a state at least as late.
    async fn poll_once(self: &Arc<Self>, validator: usize) -> Result<(), String> {
        let mut asked = Vec::new();
        for (index, wallet) in self.wallets.iter().enumerate() {
            if self.net.owner[index] != validator {
                continue;
            }
            let wallet = lock(wallet);
            if wallet.items.is_empty() && wallet.state == State::Live {
                continue;
            }
            let waiting = |item: &&Item| item.accepted && item.final_at.is_none();
            let seqs: Vec<u32> = wallet.items.iter().filter(waiting).map(|i| i.seq).collect();
            asked.push((index, seqs));
        }
        let validator = &self.net.validators[validator];
        for chunk in asked.chunks(400) {
            let pairs = chunk
                .iter()
                .map(|(index, seqs)| json!([hexed(&self.accounts[*index].address[..]), seqs]));
            let pairs = json!(pairs.collect::<Vec<_>>());
            RPC_BYTES.fetch_add(pairs.to_string().len() as u64, Relaxed);
            let found = ask(validator, "sei_getSessionPending", vec![pairs]).await?;
            let now = Instant::now();
            let sent = self.sent();
            for ((index, seqs), found) in chunk.iter().zip(found.as_array().into_iter().flatten()) {
                let mut wallet = lock(&self.wallets[*index]);
                Self::update(&mut wallet, seqs, found, now, &sent);
                self.pump(*index, &mut wallet, now);
            }
        }
        Ok(())
    }

    fn update(wallet: &mut Wallet, seqs: &[u32], found: &Value, now: Instant, sent: &Sent) {
        let sid = found["sid"].as_u64().unwrap_or(0) as u32;
        let index = found["index"].as_u64().unwrap_or(0) as u32;
        if wallet.state == State::Opening {
            if sid == wallet.sid + 1 {
                wallet.sid = sid;
                wallet.chain = wallet.staged.take();
                wallet.state = State::Live;
                (wallet.next, wallet.applied, wallet.opened) = (1, 0, now);
            }
            return;
        }
        if sid != wallet.sid {
            return;
        }
        if index > wallet.applied {
            wallet.applied = index;
            while wallet.items.front().is_some_and(|item| item.seq <= index) {
                wallet.items.pop_front();
            }
            if wallet.revealing.is_some_and(|(m, _)| m <= index) {
                wallet.revealing = None;
            }
        }
        let pending = found["pending"].as_array().into_iter().flatten();
        for (seq, hashes) in seqs.iter().zip(pending) {
            let Some(item) = wallet.item(*seq) else {
                continue;
            };
            let mine = hexed(&item.h);
            if item.final_at.is_none() && hashes.as_array().is_some_and(|h| h.contains(&mine)) {
                item.final_at = Some(now);
                lock(&sent.commit_latencies).push(now.duration_since(item.due));
            }
        }
    }

    /// Has the wallet do what it now can.
    fn pump(self: &Arc<Self>, index: usize, wallet: &mut Wallet, now: Instant) {
        if wallet
            .revealing
            .is_some_and(|(_, since)| now.duration_since(since) > REVEAL_LOST)
        {
            wallet.revealing = None;
        }
        let ready = wallet
            .items
            .iter()
            .take_while(|item| item.final_at.is_some())
            .count();
        if wallet.revealing.is_none() && ready > 0 {
            let waited = now.duration_since(wallet.items[0].final_at.expect("final"));
            if ready as u32 >= self.opts.batch || waited >= FLUSH || wallet.state == State::Draining
            {
                self.reveal(index, wallet, ready, now);
            }
        }
        if wallet.state == State::Live {
            let old = self.opts.reanchor_secs > 0
                && wallet.next > 1
                && now.duration_since(wallet.opened).as_secs() >= self.opts.reanchor_secs;
            if wallet.next > self.opts.reanchor_txs || old {
                wallet.state = State::Draining;
            }
        }
        match wallet.state {
            State::Live => {
                while wallet.next <= self.opts.reanchor_txs
                    && wallet.next <= wallet.applied + self.window
                {
                    let Some(due) = wallet.backlog.pop_front() else {
                        break;
                    };
                    self.commit(index, wallet, due);
                }
            }
            State::Draining if wallet.items.is_empty() => self.open(index, wallet),
            _ => {}
        }
    }

    fn commit(self: &Arc<Self>, index: usize, wallet: &mut Wallet, due: Instant) {
        let (seq, sid) = (wallet.next, wallet.sid);
        let address = self.accounts[index].address;
        let call = self
            .workload
            .call(&self.net.contracts, index as u64, wallet.nonce);
        let body = Account::body(&call, wallet.nonce);
        let commit = wallet
            .chain
            .as_ref()
            .expect("a live session")
            .commit(seq, &body);
        let mut raw = commit.encode();
        let tag = session::admission_tag(&self.keys[index], &raw);
        raw.extend_from_slice(&tag);
        let hash = session::executed_hash(address, sid, seq, &body);
        let sent = self.sent();
        lock(&sent.waiting).insert(hash, due);
        wallet.items.push_back(Item {
            seq,
            body,
            h: commit.h,
            hash,
            due,
            accepted: false,
            final_at: None,
        });
        (wallet.next, wallet.nonce) = (seq + 1, wallet.nonce + 1);
        let d2 = self.clone();
        tokio::spawn(async move {
            // A commitment no validator took would leave a gap that no
            // reveal passes, so it is offered until one takes it.
            loop {
                match d2.net.send(index as u64, &raw).await {
                    Err(refusal) if !refusal.contains("Duplicate") => {
                        if sent.refused.fetch_add(1, Relaxed) < 3 {
                            eprintln!("refused: {refusal}");
                        }
                        if d2.stopped.load(Relaxed) != 0 {
                            return;
                        }
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                    _ => break,
                }
            }
            sent.accepted.fetch_add(1, Relaxed);
            sent.bytes.fetch_add(raw.len() as u64, Relaxed);
            let mut wallet = lock(&d2.wallets[index]);
            if wallet.sid == sid {
                if let Some(item) = wallet.item(seq) {
                    item.accepted = true;
                }
            }
        });
    }

    /// Reveals the first `count` of what the wallet committed.
    fn reveal(self: &Arc<Self>, index: usize, wallet: &mut Wallet, count: usize, now: Instant) {
        let m = wallet.items[count - 1].seq;
        let sid = wallet.sid;
        let address = self.accounts[index].address;
        let reveal = Reveal {
            sender: address,
            m,
            key: wallet.chain.as_ref().expect("a session").key(m),
            bodies: wallet
                .items
                .iter()
                .take(count)
                .map(|i| (i.seq, i.body.clone()))
                .collect(),
        };
        let raw = reveal.encode();
        wallet.revealing = Some((m, now));
        let sent = self.sent();
        {
            let mut revealed = lock(&sent.revealed);
            for item in wallet.items.iter().take(count) {
                revealed.insert(item.hash, now);
            }
        }
        let checked: Vec<(u32, [u8; 32])> = match self.reveals.fetch_add(1, Relaxed) % CHECKED {
            0 => wallet
                .items
                .iter()
                .take(count)
                .map(|i| (i.seq, i.h))
                .collect(),
            _ => Vec::new(),
        };
        let d2 = self.clone();
        tokio::spawn(async move {
            if !checked.is_empty() {
                d2.check(&sent, address, sid, &checked).await;
            }
            match d2.net.send(index as u64, &raw).await {
                Ok(_) => {
                    sent.reveals.fetch_add(1, Relaxed);
                    sent.revealed_txs.fetch_add(count as u64, Relaxed);
                    sent.reveal_bytes.fetch_add(raw.len() as u64, Relaxed);
                }
                Err(refusal) => {
                    if sent.reveals_refused.fetch_add(1, Relaxed) < 3 {
                        eprintln!("reveal refused: {refusal}");
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    let mut wallet = lock(&d2.wallets[index]);
                    if wallet.sid == sid && wallet.revealing.is_some_and(|(to, _)| to == m) {
                        wallet.revealing = None;
                    }
                }
            }
        });
    }

    /// What a wallet does before it reveals: reads, for each sequence
    /// number, the first commitment in waiting, which must be its own.
    async fn check(
        &self,
        sent: &Sent,
        address: alloy_primitives::Address,
        sid: u32,
        seqs: &[(u32, [u8; 32])],
    ) {
        let started = Instant::now();
        let mut bytes = 0;
        for (seq, h) in seqs {
            let slot = session::pending_slot(address, sid, *seq, 0, false);
            let params = vec![
                hexed(&REGISTRY[..]),
                hexed(&slot.to_be_bytes::<32>()),
                json!("latest"),
            ];
            bytes += 2 * 66 + 42 + 500;
            match ask(&self.net.follower, "eth_getStorageAt", params).await {
                Ok(found) if unhex(&found) == h => {}
                _ => _ = sent.checks_failed.fetch_add(1, Relaxed),
            }
        }
        sent.checks.fetch_add(1, Relaxed);
        sent.checked_seqs.fetch_add(seqs.len() as u64, Relaxed);
        sent.check_bytes.fetch_add(bytes, Relaxed);
        sent.check_nanos
            .fetch_add(started.elapsed().as_nanos() as u64, Relaxed);
    }

    /// Opens the wallet's next session.
    fn open(self: &Arc<Self>, index: usize, wallet: &mut Wallet) {
        let started = Instant::now();
        let account = &self.accounts[index];
        let domain = Domain {
            chain_id: CHAIN_ID,
            sender: account.address,
            sid: wallet.sid + 1,
        };
        // PINNED: a wallet's seed is fresh randomness, not this.
        let fresh = seed("pqrace-chain", (index as u64) << 32 | u64::from(domain.sid));
        let chain = Chain::new(
            self.opts.hash,
            domain,
            fresh,
            self.opts.reanchor_txs,
            STRIDE,
        );
        let open = Open {
            anchor: chain.anchor(),
            length: self.opts.reanchor_txs,
            expiry: self.expiry,
            migration_nonce: 0,
        };
        wallet.staged = Some(chain);
        wallet.state = State::Opening;
        let sent = self.sent();
        sent.open_nanos
            .fetch_add(started.elapsed().as_nanos() as u64, Relaxed);
        let d2 = self.clone();
        tokio::spawn(async move {
            // Everything the wallet committed has run, so the state has
            // its nonce.
            let mut tries = 0;
            loop {
                let Ok(nonce) = d2.net.nonce(d2.accounts[index].address).await else {
                    continue;
                };
                let signing = Instant::now();
                let raw = d2.accounts[index].open(nonce, &open);
                sent.open_nanos
                    .fetch_add(signing.elapsed().as_nanos() as u64, Relaxed);
                match d2.net.send(index as u64, &raw).await {
                    Ok(_) => {
                        sent.opens.fetch_add(1, Relaxed);
                        sent.open_bytes.fetch_add(raw.len() as u64, Relaxed);
                        lock(&d2.wallets[index]).nonce = nonce + 1;
                        return;
                    }
                    Err(refusal) => {
                        tries += 1;
                        if tries % 100 == 1 {
                            eprintln!("open refused: {refusal}");
                        }
                        if d2.stopped.load(Relaxed) != 0 {
                            return;
                        }
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }
        });
    }

    /// Commits to nothing, from the accounts that take no part in the
    /// load, until `stop`: commitments the validators admit, which no
    /// reveal takes.
    pub async fn junk(self: Arc<Self>, stop: Arc<AtomicU64>) {
        let (first, accounts) = (self.honest(), self.junk_accounts());
        if accounts == 0 {
            return;
        }
        let started = Instant::now();
        let mut made = 0u64;
        while stop.load(Relaxed) == 0 {
            let due = started + Duration::from_nanos(made * 1_000_000_000 / self.opts.junk_rate);
            tokio::time::sleep_until(due.into()).await;
            let index = (first + made % accounts) as usize;
            let seq = 1 + (made / accounts % u64::from(self.window)) as u32;
            let noise = keccak256(made.to_be_bytes());
            let commit = Commit {
                sender: self.accounts[index].address,
                seq,
                h: noise.0,
                mac: noise[..16].try_into().expect("16 bytes"),
                lane: 0,
            };
            let mut raw = commit.encode();
            let tag = session::admission_tag(&self.keys[index], &raw);
            raw.extend_from_slice(&tag);
            made += 1;
            let (d2, sent) = (self.clone(), self.sent());
            sent.junk_sent.fetch_add(1, Relaxed);
            tokio::spawn(async move {
                if d2.net.send(index as u64, &raw).await.is_ok() {
                    sent.junk_taken.fetch_add(1, Relaxed);
                }
            });
        }
    }

    /// What the sessions add to a step's report.
    pub fn report(
        sent: &Sent,
        accounts: u64,
        percentile: impl Fn(&[Duration], usize) -> f64,
    ) -> Value {
        let sorted = |latencies: &Mutex<Vec<Duration>>| {
            let mut latencies = std::mem::take(&mut *lock(latencies));
            latencies.sort_unstable();
            latencies
        };
        let (commits, reveals) = (
            sorted(&sent.commit_latencies),
            sorted(&sent.reveal_latencies),
        );
        let count = |counter: &AtomicU64| counter.load(Relaxed);
        let per = |total: u64, of: u64| total as f64 / of.max(1) as f64;
        json!({
            "commit_final_p50_ms": percentile(&commits, 50),
            "commit_final_p99_ms": percentile(&commits, 99),
            "reveal_final_p50_ms": percentile(&reveals, 50),
            "reveal_final_p99_ms": percentile(&reveals, 99),
            "reveals": count(&sent.reveals),
            "reveals_refused": count(&sent.reveals_refused),
            "txs_per_reveal": per(count(&sent.revealed_txs), count(&sent.reveals)),
            "reveal_bytes_per_tx": per(count(&sent.reveal_bytes), count(&sent.revealed_txs)),
            "wallet_finality_check": {
                "sampled_reveals": count(&sent.checks),
                "failed": count(&sent.checks_failed),
                "ms_per_reveal": per(count(&sent.check_nanos), count(&sent.checks)) / 1e6,
                "ms_per_tx": per(count(&sent.check_nanos), count(&sent.checked_seqs)) / 1e6,
                "rpc_calls_per_tx": 1,
                "bytes_per_tx": per(count(&sent.check_bytes), count(&sent.checked_seqs)),
            },
            "reanchor": {
                "sessions_opened": count(&sent.opens),
                "per_account": per(count(&sent.opens), accounts),
                "bytes_per_open": per(count(&sent.open_bytes), count(&sent.opens)),
                "wallet_cpu_ms_per_open": per(count(&sent.open_nanos), count(&sent.opens)) / 1e6,
            },
            "junk": { "sent": count(&sent.junk_sent), "admitted": count(&sent.junk_taken) },
        })
    }
}

/// What a validator spends on a transaction's commitment and its share of a
/// reveal, in seconds of one core under each hash: the admission tag, the
/// step of the chain, the tag and the hash of a body of `body` bytes.
pub fn verify_cost(body: usize, timed: impl Fn(&mut dyn FnMut()) -> f64) -> Value {
    let domain = Domain {
        chain_id: CHAIN_ID,
        sender: Default::default(),
        sid: 1,
    };
    let (key, h, body) = ([7u8; 32], [9u8; 32], vec![5u8; body]);
    let commit = [3u8; session::COMMIT_LEN];
    let cost = |hash| {
        let step = timed(&mut || _ = session::step(hash, &domain, 9, std::hint::black_box(&key)));
        let mac = timed(&mut || _ = session::mac(hash, &domain, std::hint::black_box(&key), 9, &h));
        let hashed = timed(&mut || _ = session::body_hash(hash, std::hint::black_box(&body)));
        json!({ "step_us": step * 1e6, "mac_us": mac * 1e6, "body_hash_us": hashed * 1e6,
            "total_us": (step + mac + hashed) * 1e6 })
    };
    let admit = timed(&mut || _ = session::admission_tag(&key, std::hint::black_box(&commit)));
    json!({
        "admission_tag_us": admit * 1e6,
        "blake3": cost(Hash::Blake3),
        "sha3": cost(Hash::Sha3),
    })
}
