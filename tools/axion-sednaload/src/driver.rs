//! Closed-loop sender scheduling shared by plain and coded transfers.
use super::*;
use axion_sednaload::client::RoundReport;

const SIGN_WINDOW: usize = 4;
const RELOAD_HEAD: Duration = Duration::from_millis(50);
const RELOAD_PRICE: Duration = Duration::from_secs(1);
const PARTIAL_WAIT: Duration = Duration::from_millis(1);
const MAX_ADAPTIVE_WAIT: Duration = Duration::from_millis(8);
const REQUEST_WINDOW: Duration = Duration::from_millis(32);
// Allow up to 50% more scheduled traffic only to fit the first coding group.
// This bounds burst size independently of the wait for unfinished signatures.
const MAX_GROUP_WINDOW: Duration = Duration::from_millis(48);

#[derive(Clone)]
struct Signed {
    price: u128,
    raw: Vec<u8>,
}

/// Keep at most one prepared successor per account. Signing and the previous
/// receipt can complete in either order. Only their conjunction releases a key.
struct Pool {
    value: u128,
    waiting: VecDeque<(usize, u64)>,
    jobs: JoinSet<(usize, u64, Signed)>,
    signed: Vec<Option<Signed>>,
    ready: VecDeque<usize>,
    outstanding: usize,
}

impl Pool {
    fn new(senders: &[Sender], value: u128) -> Result<Self, String> {
        if senders.iter().any(|s| s.2 == u64::MAX) {
            return Err("payload nonce overflow".into());
        }
        Ok(Self {
            value,
            waiting: senders.iter().enumerate().map(|(i, s)| (i, s.2)).collect(),
            jobs: JoinSet::new(),
            signed: vec![None; senders.len()],
            ready: VecDeque::new(),
            outstanding: 0,
        })
    }

    fn fill(&mut self, senders: &[Sender], calldata: &Bytes, gas: u64, price: u128) {
        while self.jobs.len() < SIGN_WINDOW {
            let Some((id, nonce)) = self.waiting.pop_front() else {
                break;
            };
            let account = Arc::clone(&senders[id].0);
            let input = calldata.clone();
            let value = self.value;
            self.jobs.spawn_blocking(move || {
                let raw = account.sign(nonce, price, gas, Address::repeat_byte(0xab), value, input);
                (id, nonce, Signed { price, raw })
            });
        }
    }

    async fn signed_one(&mut self, senders: &[Sender]) -> Result<(), String> {
        let job = self.jobs.join_next().await.unwrap();
        self.finish_signing(senders, job)
    }

    // The biased select can otherwise dispatch a partial batch ahead of
    // completed signatures. Do not refill here, so this takes at most SIGN_WINDOW jobs.
    fn collect_signed(&mut self, senders: &[Sender]) -> Result<(), String> {
        while let Some(job) = self.jobs.try_join_next() {
            self.finish_signing(senders, job)?;
        }
        Ok(())
    }

    fn dispatch_batch(
        &mut self,
        args: &Args,
        step: Option<RampStep>,
        senders: &[Sender],
        target: usize,
    ) -> Result<(usize, Duration), String> {
        let adaptive = step.filter(|_| args.mode == Mode::Sedna && args.adaptive_batching);
        if adaptive.is_some() && self.ready.len() < target {
            self.collect_signed(senders)?;
        }
        let size = target.min(self.ready.len());
        // A speculative successor cannot be sent until its predecessor's
        // receipt. Only extend the wait if signing alone can release a key.
        Ok(match adaptive {
            Some(rate) if self.ready.len() + self.outstanding < senders.len() => {
                adaptive_batch(size, target, usize::from(args.microbatch_size), rate)
            }
            _ => (size, PARTIAL_WAIT),
        })
    }

    fn finish_signing(
        &mut self,
        senders: &[Sender],
        job: Result<(usize, u64, Signed), tokio::task::JoinError>,
    ) -> Result<(), String> {
        let (id, nonce, raw) = job.map_err(|e| format!("payload signing failed ({e})"))?;
        self.signed[id] = Some(raw);
        if nonce == senders[id].2 {
            self.ready.push_back(id);
        }
        Ok(())
    }

    /// Check at dispatch because a job can finish or a sender can become
    /// eligible after the quote changed. Only ready keys have a confirmed
    /// nonce. Leave speculative jobs alone until they become eligible.
    fn requeue_underpriced(&mut self, senders: &[Sender], size: usize, price: u128) -> bool {
        let underpriced = |id: usize| self.signed[id].as_ref().unwrap().price < price;
        if !self.ready.iter().take(size).copied().any(underpriced) {
            return false;
        }
        self.ready.retain(|&id| {
            if self.signed[id].as_ref().unwrap().price >= price {
                return true;
            }
            self.signed[id] = None;
            self.waiting.push_front((id, senders[id].2));
            false
        });
        true
    }

    fn sent(&mut self, senders: &[Sender], receipts: &mut rpc::Receipts, hash: B256, more: bool) {
        let id = self.ready.pop_front().unwrap();
        self.signed[id] = None;
        self.outstanding += 1;
        receipts.watch(hash, id);
        let next = senders[id].2 + 1;
        if more && next < u64::MAX {
            self.waiting.push_back((id, next));
        }
    }

    fn confirmed(&mut self, senders: &mut [Sender], id: usize) {
        self.outstanding -= 1;
        senders[id].2 += 1;
        if self.signed[id].is_some() {
            self.ready.push_back(id);
        }
    }
}

enum Reply {
    Plain(B256, Result<(), String>),
    Coded {
        groups: Vec<(usize, Vec<B256>)>,
        result: Result<(Vec<RoundReport>, usize), String>,
    },
}

type Observations = Vec<Vec<(LaneKey, bool)>>;

impl Reply {
    /// An RPC failure stops new work. Still drain every attempted hash.
    fn apply(
        self,
        totals: &mut Summary,
        receipts: &mut rpc::Receipts,
        mut observations: Option<&mut Observations>,
    ) -> Result<(), String> {
        match self {
            Self::Plain(hash, result) => {
                receipts.submission_finished(hash);
                if result.is_ok() {
                    totals.txs_submitted += 1;
                    totals.bundles_accepted += 1;
                } else {
                    totals.bundles_failed += 1;
                }
                result
            }
            Self::Coded { groups, result } => {
                let (reports, calls) = match result {
                    Ok(response) => response,
                    Err(err) => {
                        for hash in groups.into_iter().flat_map(|(_, hashes)| hashes) {
                            receipts.submission_finished(hash);
                        }
                        return Err(err);
                    }
                };
                totals.shard_requests += calls;
                let mut problem = None;
                for (report, (needed, hashes)) in reports.into_iter().zip(groups) {
                    totals.record_bundles(&report);
                    if let Some(rounds) = &mut observations {
                        rounds.push(report.rpc_results());
                    }
                    let accepted = report.accepted.len() >= needed;
                    if accepted {
                        totals.txs_submitted += hashes.len();
                    } else {
                        let reason = report
                            .failed
                            .first()
                            .map_or("too few symbols", |(_, e)| e.as_str());
                        problem.get_or_insert_with(|| {
                            format!("below Sedna submission threshold ({reason})")
                        });
                    }
                    for hash in hashes {
                        receipts.submission_finished(hash);
                    }
                }
                problem.map_or(Ok(()), Err)
            }
        }
    }
}

#[derive(Default)]
struct Requests {
    pending: JoinSet<(usize, Reply)>,
    ordered: BTreeMap<usize, Observations>,
    issued: usize,
    observed: usize,
}

impl Requests {
    /// Recycle senders and free request slots as replies arrive. Only
    /// consecutive lane misses depend on the order in which requests began.
    fn record(
        &mut self,
        (seq, reply): (usize, Reply),
        totals: &mut Summary,
        ratchet: Option<&mut SednaClient>,
        receipts: &mut rpc::Receipts,
    ) -> Result<(), String> {
        let Some(client) = ratchet else {
            return reply.apply(totals, receipts, None);
        };
        let mut rounds = Vec::new();
        let result = reply.apply(totals, receipts, Some(&mut rounds));
        self.observe(seq, rounds, client, totals);
        result
    }

    fn observe(
        &mut self,
        seq: usize,
        rounds: Observations,
        client: &mut SednaClient,
        totals: &mut Summary,
    ) {
        // Record even an empty response to avoid leaving a sequence gap.
        self.ordered.insert(seq, rounds);
        while let Some(rounds) = self.ordered.remove(&self.observed) {
            self.observed += 1;
            for round in rounds {
                totals.excluded_lanes += client.observe_rpc_results(&round).len();
            }
        }
    }
}

struct Dispatch<'a> {
    pool: Pool,
    senders: &'a mut [Sender],
    receipts: rpc::Receipts,
    requests: Requests,
    coding: Coding,
    refreshed: Instant,
    price: u128,
}

impl Dispatch<'_> {
    async fn send(
        &mut self,
        benchmark: &mut Benchmark<'_>,
        client: &mut SednaClient,
        size: usize,
        remaining: usize,
    ) -> Result<usize, String> {
        let args = benchmark.args;
        let ids = self.pool.ready.iter().take(size).copied();
        let speculate = remaining > self.pool.ready.len();
        if args.ramp.is_empty() {
            for id in ids.clone() {
                let price = self.pool.signed[id].as_ref().unwrap().price;
                let cost = U256::from(price) * U256::from(self.coding.gas_limit)
                    + U256::from(self.pool.value);
                let sender = &self.senders[id].0;
                if rpc::balance(&benchmark.observer, sender.address).await? < cost {
                    return Err(format!(
                        "sender {:#x} needs {cost} wei for this transaction",
                        sender.address
                    ));
                }
            }
        }
        let seq = self.requests.issued;
        // A step can span many blocks with no outstanding transactions.
        // Snapshot before dispatch so the next deadline excludes that gap.
        let idle_scan = args.block_receipts && self.receipts.is_empty();
        let refresh_expiry = args.mode == Mode::Sedna && self.refreshed.elapsed() >= RELOAD_HEAD;
        if idle_scan || refresh_expiry {
            let head = rpc::number(&benchmark.observer, "eth_blockNumber").await?;
            self.receipts.advance_idle_head(head);
            self.coding.expiry = head.saturating_add(args.expiry_window);
            self.refreshed = Instant::now();
        }
        let count = if args.mode == Mode::Plain {
            let raw = self.pool.signed[self.pool.ready[0]].take().unwrap().raw;
            let hash = keccak256(&raw);
            let rpc = benchmark.observer.clone();
            benchmark.summary.total_wire_bytes += raw.len();
            benchmark.summary.bundles_sent += 1;
            self.pool
                .sent(self.senders, &mut self.receipts, hash, speculate);
            self.requests.pending.spawn(async move {
                let result = rpc::send(&rpc, &raw, hash).await;
                (seq, Reply::Plain(hash, result))
            });
            1
        } else {
            let keys: Vec<_> = ids.clone().map(|id| &self.senders[id]).collect();
            let raws: Vec<_> = ids
                .map(|id| self.pool.signed[id].as_ref().unwrap().raw.as_slice())
                .collect();
            let coded = self.coding.code(
                client,
                &keys,
                &raws,
                usize::from(args.microbatch_size),
                usize::from(args.shard_batch_size),
            )?;
            let (rounds, groups): (Vec<_>, Vec<_>) = coded
                .into_iter()
                .map(|group| {
                    let needed = group.round.required_lanes();
                    (group.round, (needed, group.hashes))
                })
                .unzip();
            let batch = client.start_batch(rounds, args.shard_batch_size > 1)?;
            benchmark.summary.coded_payloads += groups.len();
            let count = groups.iter().map(|(_, hashes)| hashes.len()).sum();
            for &hash in groups.iter().flat_map(|(_, hashes)| hashes) {
                self.pool
                    .sent(self.senders, &mut self.receipts, hash, speculate);
            }
            self.requests.pending.spawn(async move {
                let result = batch.finish().await;
                (seq, Reply::Coded { groups, result })
            });
            count
        };
        self.requests.issued += 1;
        benchmark.summary.txs_attempted += count;
        Ok(count)
    }

    fn receive(&mut self, receipt: rpc::Receipt, summary: &mut Summary) -> Result<(), String> {
        let rpc::Receipt {
            sender,
            hash,
            status,
        } = receipt;
        match status {
            rpc::Status::Executed => {
                summary.txs_executed += 1;
                self.pool.confirmed(self.senders, sender);
                Ok(())
            }
            rpc::Status::Reverted => {
                summary.txs_reverted += 1;
                Err(format!("{hash:#x} reverted"))
            }
            rpc::Status::Timeout => {
                summary.txs_timed_out += 1;
                Err(format!("receipt timeout for {hash:#x}"))
            }
            rpc::Status::Error(err) => {
                summary.receipt_errors += 1;
                Err(format!("receipt error for {hash:#x} ({err})"))
            }
        }
    }
}

async fn wait(delay: Duration) {
    if !delay.is_zero() {
        tokio::time::sleep(delay).await;
    }
}

/// Rate limits are per loader. With 40 loaders at 750 tx/s, the normal
/// window only holds 24 transfers, even when 32 signatures are ready.
fn sedna_capacity(args: &Args, step: Option<RampStep>, width: usize) -> usize {
    let members = usize::from(args.microbatch_size);
    let batch = members * usize::from(args.shard_batch_size);
    let window = step.map_or(batch, |rate| {
        let slots = (rate.target_tps * REQUEST_WINDOW.as_secs_f64()).ceil() as usize;
        if args.adaptive_batching
            && width >= members
            && members as f64 <= rate.target_tps * MAX_GROUP_WINDOW.as_secs_f64()
        {
            slots.max(members)
        } else {
            slots.max(1)
        }
    });
    batch.min(window).min(width)
}

/// Align the target itself so a full request uses its own last scheduled
/// slot without waiting for a fragment that belongs to the next request.
fn batch_target(args: &Args, step: Option<RampStep>, capacity: usize, remaining: usize) -> usize {
    let members = usize::from(args.microbatch_size);
    if args.adaptive_batching
        && args.mode == Mode::Sedna
        && step.is_some()
        && remaining > capacity
        && capacity >= members
    {
        capacity / members * members
    } else {
        remaining.min(capacity)
    }
}

/// Keep trailing fragments for the next request even when the group's
/// scheduled slots span more than the maximum signing wait. A full request
/// or the final ready tail never waits for more signatures.
fn adaptive_batch(size: usize, target: usize, members: usize, step: RampStep) -> (usize, Duration) {
    let group_secs = members as f64 / step.target_tps;
    if members <= 1
        || target < members
        || size == target
        || group_secs > MAX_GROUP_WINDOW.as_secs_f64()
    {
        return (size, PARTIAL_WAIT);
    }
    let complete = size / members * members;
    let wait = Duration::from_secs_f64(2.0 * group_secs).clamp(PARTIAL_WAIT, MAX_ADAPTIVE_WAIT);
    (if complete > 0 { complete } else { size }, wait)
}

/// A partial batch is due at its own last slot, allowing a bounded wait to
/// collect nearby completions. With no ready keys, time the next missed slot.
fn batch_deadline(
    step: Option<RampStep>,
    attempted: usize,
    size: usize,
    target: usize,
    now: Duration,
    ready_since: &mut Option<Duration>,
    partial_wait: Duration,
) -> Duration {
    let due = step.map_or(Duration::ZERO, |s| {
        let offset = attempted + size.saturating_sub(1);
        Duration::from_secs_f64((offset as f64 / s.target_tps).min(s.hold.as_secs_f64()))
    });
    if size == 0 || size == target {
        *ready_since = None;
        return due;
    }
    let first = *ready_since.get_or_insert(now);
    due.max(first + partial_wait)
}

impl Benchmark<'_> {
    pub(super) async fn run_step(
        &mut self,
        client: &mut SednaClient,
        senders: &mut [Sender],
        calldata: &Bytes,
        gas_limit: u64,
        byz: usize,
        step: Option<RampStep>,
    ) -> Result<(), String> {
        let args = self.args;
        let count = step.map_or(args.count, RampStep::target_txs);
        let width = senders.len().min(count);
        let senders = &mut senders[..width];
        let (capacity, concurrency) = match args.mode {
            Mode::Plain => (1, width.min(128)),
            Mode::Sedna => (
                sedna_capacity(args, step, width),
                args.sedna_in_flight.get(),
            ),
        };

        // Prime a bounded prefix. Do not wait for the full sender set, and
        // never pre-code a backlog whose expiry can lapse before dispatch.
        let prep = Instant::now();
        let price = gas_price_rpc(&self.observer).await?.max(2_000_000_000);
        let mut price_time = Instant::now();
        let mut pool = Pool::new(senders, args.value)?;
        while pool.ready.len() < width.min(capacity.max(64)) {
            pool.fill(senders, calldata, gas_limit, price);
            pool.signed_one(senders).await?;
        }
        pool.ready.make_contiguous().sort_unstable();
        // Block scanning obtains its head immediately before first dispatch.
        let head = if args.mode == Mode::Sedna && !args.block_receipts {
            rpc::number(&self.observer, "eth_blockNumber").await?
        } else {
            0
        };
        let mut driver = Dispatch {
            pool,
            senders,
            price,
            refreshed: Instant::now(),
            coding: Coding {
                gas_limit,
                byz,
                expiry: head.saturating_add(args.expiry_window),
                offsets: (0..args.expiry_spread).cycle(),
            },
            receipts: rpc::Receipts::new(
                self.observer.clone(),
                self.receipt_timeout,
                args.block_receipts.then_some(head),
            ),
            requests: Requests::default(),
        };
        let mut stats = StepSummary {
            txs_scheduled: count,
            preparation_ms: prep.elapsed().as_millis(),
            ..Default::default()
        };
        let mut problem = None;
        let start = Instant::now();
        let mut last_send = Duration::ZERO;
        let mut last_ack = Duration::ZERO;
        let mut nonce_wait = Duration::ZERO;
        let mut ready_since = None;
        let submitted = self.summary.txs_submitted;
        let executed = self.summary.txs_executed;
        let reverted = self.summary.txs_reverted;
        let timed_out = self.summary.txs_timed_out;

        loop {
            let remaining = count - stats.txs_attempted;
            let feeding = remaining > 0 && problem.is_none();
            if !feeding && driver.requests.pending.is_empty() && driver.receipts.is_empty() {
                break;
            }
            let target = batch_target(args, step, capacity, remaining);
            let (size, partial_wait) = if feeding {
                let batch = match driver
                    .pool
                    .dispatch_batch(args, step, driver.senders, target)
                {
                    Ok(batch) => batch,
                    Err(err) => {
                        problem = Some(err);
                        continue;
                    }
                };
                driver
                    .pool
                    .fill(driver.senders, calldata, gas_limit, driver.price);
                batch
            } else {
                (0, PARTIAL_WAIT)
            };
            let room = feeding && driver.requests.pending.len() < concurrency;
            let now = start.elapsed();
            let due = batch_deadline(
                step,
                stats.txs_attempted,
                size,
                target,
                now,
                &mut ready_since,
                partial_wait,
            );
            let delay = due.saturating_sub(now);
            let stalled = room && driver.pool.outstanding == width;
            if room && size == 0 && driver.pool.jobs.is_empty() && driver.receipts.is_empty() {
                problem = Some("payload nonce overflow".into());
                continue;
            }

            let result = tokio::select! {
                biased;
                Some(joined) = driver.requests.pending.join_next(), if !driver.requests.pending.is_empty() => {
                    let response = joined.map_err(|e| format!("submission task failed ({e})"))?;
                    last_ack = start.elapsed();
                    let ratchet = (args.mode == Mode::Sedna && args.max_misses.is_some()).then_some(&mut *client);
                    driver.requests.record(response, &mut self.summary, ratchet, &mut driver.receipts)
                }
                receipt = driver.receipts.next(), if !driver.receipts.is_empty() => {
                    driver.receive(receipt, &mut self.summary)
                }
                _ = wait(delay), if room && size > 0 => {
                    ready_since = None;
                    // The dispatch timer can span a long quiet period even
                    // with an empty signing queue. Refresh after that wait.
                    if price_time.elapsed() >= RELOAD_PRICE {
                        match gas_price_rpc(&self.observer).await {
                            Ok(quote) => driver.price = quote.max(2_000_000_000),
                            Err(err) => {
                                problem = Some(err);
                                continue;
                            }
                        }
                        price_time = Instant::now();
                    }
                    if driver.pool.requeue_underpriced(driver.senders, size, driver.price) {
                        continue;
                    }
                    driver.send(self, client, size, remaining).await.map(|n| {
                        stats.txs_attempted += n;
                        last_send = start.elapsed();
                    })
                }
                job = driver.pool.signed_one(driver.senders), if feeding && !driver.pool.jobs.is_empty() => job,
            };
            if stalled {
                nonce_wait += start.elapsed().saturating_sub(now.max(due));
            }
            if let Err(err) = result {
                problem.get_or_insert(err);
            }
        }
        let drain = start.elapsed().saturating_sub(last_ack);
        if let Some(rate) = step.filter(|_| problem.is_none()) {
            wait(rate.hold.saturating_sub(start.elapsed())).await;
            last_send = last_send.max(rate.hold);
            last_ack = last_ack.max(rate.hold);
        }
        // Whole-run rates include setup and all preceding step drains.
        // Step rates isolate the paced interval after pre-signing.
        let prior = start.duration_since(self.started);
        if stats.txs_attempted > 0 {
            self.dispatch_time = prior + last_send;
            self.submission_time = prior + last_ack;
        }
        if let Some(rate) = step {
            let elapsed = start.elapsed();
            stats.target_tps = rate.target_tps;
            stats.hold_ms = rate.hold.as_millis();
            stats.txs_submitted = self.summary.txs_submitted - submitted;
            stats.txs_executed = self.summary.txs_executed - executed;
            stats.txs_reverted = self.summary.txs_reverted - reverted;
            stats.txs_timed_out = self.summary.txs_timed_out - timed_out;
            stats.elapsed_ms = elapsed.as_millis();
            stats.dispatch_ms = last_send.as_millis();
            stats.submission_ms = last_ack.as_millis();
            stats.nonce_wait_ms = nonce_wait.as_millis();
            stats.receipt_drain_ms = drain.as_millis();
            stats.achieved_attempt_tps =
                stats.txs_attempted as f64 / last_send.as_secs_f64().max(1e-9);
            stats.achieved_submission_tps =
                stats.txs_submitted as f64 / last_ack.as_secs_f64().max(1e-9);
            stats.achieved_execution_tps =
                stats.txs_executed as f64 / elapsed.as_secs_f64().max(1e-9);
            self.summary.ramp_steps.push(stats);
        }
        problem.map_or(Ok(()), Err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn consecutive_misses_follow_issue_order_even_when_replies_arrive_out_of_order() {
        let lane = [1; 32];
        let config = SednaPlanConfig {
            max_misses: 2,
            ..Default::default()
        };
        let mut client = SednaClient::new(
            vec![LaneEndpoint {
                lane,
                rpc_url: "http://127.0.0.1:9000".into(),
            }],
            [1; 32],
            config,
        )
        .unwrap();
        let mut requests = Requests::default();
        let mut totals = Summary::default();
        // Completion order starts with two misses. In issue order a
        // successful acknowledgement separates them.
        for (seq, accepted) in [(2, false), (0, false), (1, true)] {
            requests.observe(seq, vec![vec![(lane, accepted)]], &mut client, &mut totals);
            assert_eq!(totals.excluded_lanes, 0);
        }
        assert!(requests.ordered.is_empty());
        requests.observe(3, vec![vec![(lane, false)]], &mut client, &mut totals);
        assert_eq!(totals.excluded_lanes, 1);
    }

    #[test]
    fn paced_loaders_can_fill_one_group_without_sending_ahead() {
        let mut args = Args::parse_from(["bench", "--microbatch-size", "32"]);
        let step = Some(RampStep::parse("750:100ms").unwrap());
        assert_eq!(sedna_capacity(&args, step, 75), 24);
        args.adaptive_batching = true;
        let cap = sedna_capacity(&args, step, 75);
        assert_eq!(cap, 32);
        let mut since = None;
        for (sent, expected) in [(0, 32), (32, 32), (64, 11)] {
            let size = batch_target(&args, step, cap, 75 - sent);
            assert_eq!(size, expected);
            assert_eq!(
                batch_deadline(
                    step,
                    sent,
                    size,
                    size,
                    Duration::ZERO,
                    &mut since,
                    PARTIAL_WAIT
                ),
                Duration::from_secs_f64((sent + size - 1) as f64 / 750.0)
            );
        }
        // A small sender pool cannot fill a group. Keep the original cap.
        assert_eq!(sedna_capacity(&args, step, 30), 24);
        assert_eq!(sedna_capacity(&args, step, 7), 7);
        assert_eq!(sedna_capacity(&args, None, 2000), 1024);
    }

    #[test]
    fn adaptive_window_only_expands_for_a_reachable_first_group() {
        let args = Args::parse_from(["bench", "--adaptive-batching", "--microbatch-size", "32"]);
        let cap = |rate| sedna_capacity(&args, Some(RampStep::parse(rate).unwrap()), 4096);
        assert_eq!(cap("10:1s"), 1);
        assert_eq!(cap("500:1s"), 16);
        assert_eq!(cap("666:1s"), 22);
        assert_eq!(cap("667:1s"), 32);
        assert_eq!(cap("2000:1s"), 64);
        assert_eq!(cap("30000:1s"), 960);
        assert_eq!(cap("90000:1s"), 1024);
    }

    #[test]
    fn adaptive_full_requests_align_without_delaying_the_last_group() {
        let argv = ["bench", "--adaptive-batching", "--microbatch-size", "12"];
        let mut args = Args::parse_from(argv);
        let step = Some(RampStep::parse("2000:72ms").unwrap());
        // A 32 ms window holds 64 transactions. Use five groups of twelve
        // per full request, then send all remaining transactions together.
        let mut remaining = 144;
        for expected in [60, 60, 24] {
            let target = batch_target(&args, step, 64, remaining);
            assert_eq!(target, expected);
            remaining -= target;
        }
        assert_eq!(remaining, 0);
        assert_eq!(batch_target(&args, step, 64, 64), 64);
        assert_eq!(batch_target(&args, step, 64, 13), 13);
        assert_eq!(batch_target(&args, step, 8, 144), 8);
        assert_eq!(batch_target(&args, None, 64, 144), 64);
        args.adaptive_batching = false;
        assert_eq!(batch_target(&args, step, 64, 144), 64);
    }

    #[test]
    fn adaptive_dispatch_carries_a_fragment_across_requests() {
        let ordinary = Args::parse_from(["bench"]);
        let adaptive = Args::parse_from(["bench", "--adaptive-batching"]);
        let step = Some(RampStep::parse("2000:40ms").unwrap());
        let account = Arc::new(Account::new(1, 1328, AuthChoice::Mldsa44).unwrap());
        let senders = vec![(account, EdSigningKey::from_bytes(&[1; 32]), 0); 80];
        let mut pool = Pool::new(&senders, 1).unwrap();
        // The first 64 have been sent. Thirteen of the last sixteen
        // signatures are ready, with three still waiting to sign.
        pool.outstanding = 64;
        pool.waiting.drain(..77);
        let sign = |pool: &mut Pool, id| {
            let signed = Signed {
                price: 2,
                raw: vec![1],
            };
            pool.finish_signing(&senders, Ok((id, 0, signed))).unwrap();
        };
        for id in 64..77 {
            sign(&mut pool, id);
        }
        assert_eq!(
            pool.dispatch_batch(&ordinary, step, &senders, 16).unwrap(),
            (13, PARTIAL_WAIT)
        );
        let (size, wait) = pool.dispatch_batch(&adaptive, step, &senders, 16).unwrap();
        assert_eq!((size, wait), (8, MAX_ADAPTIVE_WAIT));
        pool.ready.drain(..size);
        pool.outstanding += size;
        while let Some((id, _)) = pool.waiting.pop_front() {
            sign(&mut pool, id);
        }
        assert_eq!(
            pool.dispatch_batch(&adaptive, step, &senders, 8).unwrap(),
            (8, PARTIAL_WAIT)
        );
        assert!(pool.ready.iter().copied().eq(72..80));
    }

    #[test]
    fn adaptive_groups_preserve_pacing_and_do_not_restart_the_wait() {
        let step = RampStep::parse("2000:1s").unwrap();
        let ms = Duration::from_millis;
        let mut since = None;
        // Start behind schedule. Another signing completion must not
        // postpone an underfilled group indefinitely.
        let (size, wait) = adaptive_batch(2, 64, 8, step);
        assert_eq!((size, wait), (2, ms(8)));
        assert_eq!(
            batch_deadline(Some(step), 64, size, 64, ms(40), &mut since, wait),
            ms(48)
        );
        let (size, wait) = adaptive_batch(13, 64, 8, step);
        assert_eq!(size, 8);
        assert_eq!(
            batch_deadline(Some(step), 64, size, 64, ms(45), &mut since, wait),
            ms(48)
        );
        // A newly available group still needs all its scheduled slots.
        let (size, wait) = adaptive_batch(47, 64, 8, step);
        assert_eq!(size, 40);
        assert_eq!(
            batch_deadline(Some(step), 64, size, 64, ms(47), &mut since, wait),
            Duration::from_micros(51_500)
        );
        // A ready final tail (including the fragment) needs no delay.
        let (size, wait) = adaptive_batch(13, 13, 8, step);
        assert_eq!(size, 13);
        assert_eq!(
            batch_deadline(Some(step), 64, size, 13, ms(47), &mut since, wait),
            ms(38)
        );
        assert_eq!(since, None);
    }

    #[test]
    fn adaptive_wait_tracks_group_rate_and_leaves_sparse_traffic_alone() {
        let sparse = RampStep::parse("125:1s").unwrap();
        let low = RampStep::parse("500:1s").unwrap();
        let distributed = RampStep::parse("750:1s").unwrap();
        let moderate = RampStep::parse("2000:1s").unwrap();
        let dense = RampStep::parse("4000:1s").unwrap();
        assert_eq!(adaptive_batch(11, 16, 8, sparse), (11, PARTIAL_WAIT));
        assert_eq!(adaptive_batch(11, 16, 32, low), (11, PARTIAL_WAIT));
        assert_eq!(adaptive_batch(11, 16, 8, low), (8, MAX_ADAPTIVE_WAIT));
        assert_eq!(
            adaptive_batch(11, 32, 32, distributed),
            (11, MAX_ADAPTIVE_WAIT)
        );
        assert_eq!(
            adaptive_batch(39, 64, 32, moderate),
            (32, MAX_ADAPTIVE_WAIT)
        );
        assert_eq!(adaptive_batch(11, 16, 8, moderate), (8, MAX_ADAPTIVE_WAIT));
        assert_eq!(adaptive_batch(9, 64, 1, dense), (9, PARTIAL_WAIT));
        assert_eq!(adaptive_batch(2, 5, 8, dense), (2, PARTIAL_WAIT));
        assert_eq!(
            adaptive_batch(19, 64, 8, dense),
            (16, Duration::from_millis(4))
        );
    }

    #[tokio::test]
    async fn collecting_completed_signatures_keeps_successors_gated_on_receipts() {
        let account = Arc::new(Account::new(1, 1328, AuthChoice::Mldsa44).unwrap());
        let mut senders = [
            (Arc::clone(&account), EdSigningKey::from_bytes(&[1; 32]), 3),
            (account, EdSigningKey::from_bytes(&[2; 32]), 4),
        ];
        let mut pool = Pool::new(&senders, 1).unwrap();
        pool.waiting.clear();
        pool.outstanding = 1;
        let signed = Signed {
            price: 2,
            raw: vec![1],
        };
        for (id, nonce) in [(0, 3), (1, 5)] {
            let result = signed.clone();
            let job = pool.jobs.spawn(async move { (id, nonce, result) });
            while !job.is_finished() {
                tokio::task::yield_now().await;
            }
        }
        pool.collect_signed(&senders).unwrap();
        assert!(pool.jobs.is_empty());
        assert_eq!(pool.ready, [0]);
        pool.confirmed(&mut senders, 1);
        assert_eq!(pool.ready, [0, 1]);
    }

    #[test]
    fn partial_batches_use_their_own_slots_and_a_fresh_coalescing_window() {
        let step = Some(RampStep::parse("2000:1s").unwrap());
        let ms = Duration::from_millis;
        let mut since = None;
        // After the first 64 slots, one available transaction is due at
        // 32 ms, not at the last slot of the next full batch (63.5 ms).
        assert_eq!(
            batch_deadline(step, 64, 1, 64, ms(30), &mut since, PARTIAL_WAIT),
            ms(32)
        );
        assert_eq!(
            batch_deadline(step, 64, 3, 64, ms(31), &mut since, PARTIAL_WAIT),
            ms(33)
        );
        assert_eq!(
            batch_deadline(step, 64, 64, 64, ms(32), &mut since, PARTIAL_WAIT),
            Duration::from_micros(63_500)
        );
        assert_eq!(since, None);
        assert_eq!(
            batch_deadline(step, 128, 1, 64, ms(70), &mut since, PARTIAL_WAIT),
            ms(71)
        );
        assert_eq!(
            batch_deadline(step, 128, 2, 64, ms(71), &mut since, PARTIAL_WAIT),
            ms(71)
        );
        assert_eq!(
            batch_deadline(step, 128, 0, 64, ms(73), &mut since, PARTIAL_WAIT),
            ms(64)
        );
        assert_eq!(since, None);
    }

    #[tokio::test]
    async fn stale_presigned_successor_is_replaced_at_the_confirmed_nonce() {
        let account = Account::new(1, 1328, AuthChoice::Mldsa44).unwrap();
        let mut senders = [(Arc::new(account), EdSigningKey::from_bytes(&[1; 32]), 3)];
        let mut pool = Pool::new(&senders, 1).unwrap();
        let old = 2_000_000_000;
        let new = 3_000_000_000;
        let gas = 200_000;
        let rpc = build_rpc_client("http://127.0.0.1:9000", Duration::from_secs(1)).unwrap();
        let mut receipts = rpc::Receipts::new(rpc, Duration::from_secs(1), None);
        pool.fill(&senders, &Bytes::new(), gas, old);
        pool.signed_one(&senders).await.unwrap();
        let hash = keccak256(&pool.signed[0].as_ref().unwrap().raw);
        pool.sent(&senders, &mut receipts, hash, true);
        pool.fill(&senders, &Bytes::new(), gas, old);
        pool.signed_one(&senders).await.unwrap();
        assert!(pool.waiting.is_empty() && pool.ready.is_empty());

        pool.confirmed(&mut senders, 0);
        assert!(pool.requeue_underpriced(&senders, 1, new));
        assert!(pool.ready.is_empty() && pool.signed[0].is_none());
        pool.fill(&senders, &Bytes::new(), gas, new);
        pool.signed_one(&senders).await.unwrap();
        assert!(!pool.requeue_underpriced(&senders, 1, new));
        assert!(!pool.requeue_underpriced(&senders, 1, old));
        assert_eq!(pool.ready.len(), 1);
        let tx = axion_evm_tx::decode(&pool.signed[0].as_ref().unwrap().raw).unwrap();
        assert_eq!(tx.nonce(), 4);
        assert_eq!(tx.max_fee_per_gas(), new);
    }
}
