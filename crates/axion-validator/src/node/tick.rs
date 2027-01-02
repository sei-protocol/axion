//! Drives proposal, lane production, and view timing for the current road.
//! Decisions use the state lock; lane-log sync finishes before a vote is sent.
use super::commits::road_of;
use super::state::State;
use super::{lane_of, other, Node};
use crate::blocks::hex;
use crate::stats::Stats;
use axion_p2p::autobahn::{self, BlockHeader, Consensus as Msg, ConsensusMsg, LaneQc};
use axion_p2p::hot;
use axion_p2p::verify::lane_range;
use axion_wal::Syncer;
use std::collections::HashMap;
use std::io::Result;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

/// As in sei-tendermint's data state: the most finalised roads without an
/// AppQC, and lane blocks in them, a member holds before it stops producing
/// lane blocks and proposing. It always takes two roads.
pub(super) const MAX_ROAD_BLOCKS: u64 = 100;

/// The roads a member may take part in back to back before
/// `road_interval` paces it.
pub(super) const PACE_BURST: u32 = 5;

/// How often at most a timed out view is logged.
const TIMEOUT_LOG_EVERY: Duration = Duration::from_secs(30);

/// Paces the roads a member takes part in as sei-chain's consensus does,
/// with `rate.NewLimiter(rate.Every(interval), PACE_BURST)`.
pub(super) struct Pace {
    pub(super) interval: Duration,
    /// When the next turn is due once the burst is spent.
    pub(super) due: Option<Instant>,
}

impl Pace {
    /// Takes a turn asked for at `now`, returning when it may start.
    pub(super) fn reserve(&mut self, now: Instant) -> Instant {
        if self.interval.is_zero() {
            return now;
        }
        let due = self.due.map_or(now, |d| d.max(now));
        self.due = Some(due + self.interval);
        due.checked_sub(self.interval * (PACE_BURST - 1))
            .map_or(now, |at| at.max(now))
    }
}

/// Whether `st` has room for another finalised road: fewer than
/// [`MAX_ROAD_BLOCKS`] roads from the first without an AppQC and at most
/// the committee's lane buffer in them, or fewer than two such roads. The
/// count starts no earlier than the road a member opens at, as it holds no
/// votes for the roads before.
pub(super) fn has_room(st: &State) -> bool {
    room(st, st.consensus.index())
}

/// Whether `st` has room for road `index`, as in [`has_room`].
pub(super) fn room(st: &State, index: u64) -> bool {
    let from = st.app.next().max(st.opened);
    let unchecked = index.saturating_sub(from);
    if !(2..MAX_ROAD_BLOCKS).contains(&unchecked) {
        return unchecked < 2;
    }
    // Each verified range counts once, even if its blocks have not arrived.
    let lane_blocks: u64 = st
        .qcs
        .iter()
        .filter(|q| road_of(q).is_some_and(|r| r >= from))
        .filter_map(|q| q.vote.as_ref()?.header.as_ref())
        .flat_map(|h| &h.lane_ranges)
        .map(|r| {
            r.next
                .unwrap_or_default()
                .saturating_sub(r.first.unwrap_or_default())
        })
        .sum();
    let c = &st.epoch.committee;
    lane_blocks <= c.members().len() as u64 * c.lane_limits().buffer()
}

/// Resource counters for a local proposal. A zero limit disables that counter.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct ProposalCost {
    pub(super) gas: u64,
    pub(super) bytes: u64,
    pub(super) ordinary: u64,
}

impl ProposalCost {
    pub(super) fn limits(st: &State, gas: u64) -> Self {
        // The extra 16 MiB can only be used by coded traffic. The road
        // being proposed has the same index as its execution height.
        #[cfg(all(feature = "pq", feature = "sedna"))]
        if st.max_road_bytes.is_none() && st.sedna_height.is_some_and(|h| st.consensus.index() >= h)
        {
            return Self {
                gas,
                bytes: 80 << 20,
                ordinary: super::DEFAULT_MAX_ROAD_BYTES,
            };
        }
        Self {
            gas,
            bytes: st.max_road_bytes.unwrap_or(super::DEFAULT_MAX_ROAD_BYTES),
            ordinary: 0,
        }
    }

    fn block(p: &autobahn::Payload, limits: Self) -> Self {
        let mut cost = Self {
            gas: p.total_gas_estimated.or(p.total_gas_wanted).unwrap_or(0),
            ..Self::default()
        };
        if limits.bytes != 0 {
            for tx in &p.txs {
                cost.bytes += tx.len() as u64;
                // Match the execution partition (axion_sedna::is_sedna_bundle).
                // No parsing or proof verification under the consensus lock.
                if limits.ordinary != 0 && tx.first() != Some(&0x7e) {
                    cost.ordinary += tx.len() as u64;
                }
            }
            let evidence = p
                .reward_evidence
                .iter()
                .map(|r| r.len() as u64)
                .sum::<u64>();
            cost.bytes += evidence;
            cost.ordinary += evidence;
        }
        cost
    }

    fn plus(self, block: Self) -> Self {
        Self {
            gas: self.gas.saturating_add(block.gas),
            bytes: self.bytes.saturating_add(block.bytes),
            ordinary: self.ordinary.saturating_add(block.ordinary),
        }
    }

    fn fits(self, limits: Self) -> bool {
        (limits.gas == 0 || self.gas <= limits.gas)
            && (limits.bytes == 0 || self.bytes <= limits.bytes)
            && (limits.ordinary == 0 || self.ordinary <= limits.ordinary)
    }
}

/// Trims or drops lane certificates from `qcs` (and corresponding tip-vote
/// `cuts` in hot mode) so the locally known gas and transaction bytes of the
/// proposed road, including evidence bytes, stay within the local limits.
/// Iterates lanes in rotating order by road index so deferred lanes
/// advance on subsequent roads without starving, keeps the longest certified
/// prefix of each lane whose blocks are held locally, and falls back to a
/// single certified oversized block only when no other lane fits.
pub(super) fn cap_proposal(
    st: &State,
    qcs: &mut HashMap<[u8; 32], LaneQc>,
    mut cuts: Option<&mut HashMap<[u8; 32], crate::tips::Cut>>,
    limits: ProposalCost,
) {
    if limits == ProposalCost::default() || qcs.is_empty() {
        return;
    }
    let members = st.epoch.committee.members();
    if members.is_empty() {
        return;
    }
    let committed = st.consensus.committed_header();
    let cap = st.epoch.committee.lane_limits().range();
    let start = (st.consensus.index() as usize) % members.len();
    let mut used = ProposalCost::default();
    let mut fallback: Option<([u8; 32], LaneQc, Option<Vec<autobahn::BlockHeader>>)> = None;
    for offset in 0..members.len() {
        let m = &members[(start + offset) % members.len()];
        let Some(qc) = qcs.get(&m.key) else {
            continue;
        };
        let Ok((_, first, _)) = lane_range(committed, (m.key, m.joined)) else {
            continue;
        };
        let Some(tip) = qc.header().and_then(|h| h.block_number) else {
            continue;
        };
        if tip < first || tip - first >= cap {
            continue;
        }
        let lane_qcs = st.tally.qcs.get(&m.key);
        let cut_len = cuts
            .as_deref()
            .and_then(|c| c.get(&m.key))
            .map(|c| c.headers.len() as u64);
        let header_at = |n: u64| -> Option<&autobahn::BlockHeader> {
            st.lanes
                .block(&m.key, n)
                .and_then(|b| b.msg.as_ref())
                .and_then(|b| b.header.as_ref())
        };
        let is_certified = |n: u64| -> bool {
            if n == tip {
                return true;
            }
            if let Some(extra) = cut_len {
                tip.saturating_add(extra).saturating_sub(n)
                    < axion_p2p::verify::MAX_TIP_CHAIN as u64
                    && (n..=tip).all(|k| header_at(k).is_some())
            } else {
                lane_qcs.is_some_and(|m| m.contains_key(&n))
            }
        };
        let trim_entry =
            |n: u64, orig_qc: &LaneQc| -> Option<(LaneQc, Option<Vec<autobahn::BlockHeader>>)> {
                if n == tip {
                    return Some((orig_qc.clone(), None));
                }
                if let Some(cut) = cuts.as_deref().and_then(|c| c.get(&m.key)) {
                    let mut trimmed = cut.qc.clone();
                    trimmed.vote.as_mut()?.header = Some(header_at(n)?.clone());
                    let mut headers: Vec<autobahn::BlockHeader> = (n + 1..=tip)
                        .map(|k| header_at(k).cloned())
                        .collect::<Option<_>>()?;
                    headers.extend(cut.headers.iter().cloned());
                    Some((trimmed, Some(headers)))
                } else {
                    Some((lane_qcs?.get(&n)?.clone(), None))
                }
            };
        let block_cost = |n: u64| -> Option<ProposalCost> {
            let p = st
                .lanes
                .block(&m.key, n)
                .and_then(|b| b.msg.as_ref())
                .and_then(|b| b.payload.as_ref())?;
            Some(ProposalCost::block(p, limits))
        };
        let mut prefix = used;
        let mut best = None;
        let mut first_oversized = false;
        for n in first..=tip {
            let Some(cost) = block_cost(n) else {
                // Defer blocks not held locally instead of under-counting them.
                break;
            };
            prefix = prefix.plus(cost);
            if !prefix.fits(limits) {
                first_oversized = n == first && !cost.fits(limits);
                break;
            }
            if is_certified(n) {
                best = Some((n, prefix));
            }
        }
        match best {
            Some((best_n, cost)) => {
                if best_n < tip {
                    if let Some((trimmed, headers)) = trim_entry(best_n, qc) {
                        qcs.insert(m.key, trimmed.clone());
                        if let (Some(cuts), Some(headers)) = (cuts.as_deref_mut(), headers) {
                            if let Some(cut) = cuts.get_mut(&m.key) {
                                cut.qc = trimmed;
                                cut.headers = headers;
                            }
                        }
                    }
                }
                used = cost;
            }
            None => {
                if first_oversized && fallback.is_none() && is_certified(first) {
                    if let Some((trimmed, headers)) = trim_entry(first, qc) {
                        fallback = Some((m.key, trimmed, headers));
                    }
                }
                qcs.remove(&m.key);
            }
        }
    }
    if used == ProposalCost::default() {
        if let Some((key, trimmed, headers)) = fallback {
            qcs.insert(key, trimmed.clone());
            if let (Some(cuts), Some(headers)) = (cuts, headers) {
                if let Some(cut) = cuts.get_mut(&key) {
                    cut.qc = trimmed;
                    cut.headers = headers;
                }
            }
        }
    }
}

/// Waits until `at`, or forever without one.
async fn sleep_until(at: Option<Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at.into()).await,
        None => std::future::pending().await,
    }
}

impl Node {
    /// Proposes, produces lane blocks and times views out until an error.
    pub async fn run(self: Arc<Self>) -> Result<()> {
        tokio::try_join!(
            self.clone().tick_loop(),
            self.clone().timer(),
            self.clone().serve_synced()
        )?;
        Ok(())
    }

    async fn tick_loop(self: Arc<Self>) -> Result<()> {
        let mut tick = tokio::time::interval(self.tick);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut views = self.view.subscribe();
        let mut available_since: Option<Instant> = None;
        #[cfg(feature = "sedna")]
        let interval = self.lock().pace.interval;
        let mut blocked_since: Option<Instant> = None;
        loop {
            // Wait for eligibility before consuming the admission permit. A
            // tick or view change cancelling this future cannot lose the
            // wakeup. Blocked lanes still resume on their normal ticks.
            #[cfg(feature = "sedna")]
            let sedna_ready = async {
                let Some(at) = available_since.and_then(|t| t.checked_add(interval)) else {
                    return std::future::pending::<()>().await;
                };
                if at > Instant::now() {
                    tokio::time::sleep_until(at.into()).await;
                }
                self.sedna_ready.notified().await;
            };
            #[cfg(not(feature = "sedna"))]
            let sedna_ready = std::future::pending::<()>();

            let (held, paced) = {
                let st = self.lock();
                (st.held, !st.pace.interval.is_zero())
            };
            // A view is proposed in as soon as it starts or its road is due.
            // Without a road interval, only the tick paces first views.
            let lane = tokio::select! {
                _ = tick.tick() => Some(true),
                _ = sedna_ready => Some(false),
                () = sleep_until(held) => None,
                r = views.changed() => {
                    r.map_err(other)?;
                    let view = *views.borrow_and_update();
                    if view.is_none_or(|v| v.number == 0 && !paced) {
                        continue;
                    }
                    None
                }
            };
            if let Some(periodic) = lane {
                if let Some(written) =
                    self.produce_lane_block(periodic, &mut available_since, &mut blocked_since)?
                {
                    self.sync_and_vote(written).await?;
                }
                // A shard arrival does not drive consensus or release a view.
                if !periodic {
                    continue;
                }
            }
            let mut st = self.lock();
            let st = &mut *st;
            self.tip_vote(st);
            if st.held.is_some_and(|at| at <= Instant::now()) {
                self.release(st)?;
            }
            if st.held.is_some() || !has_room(st) {
                continue;
            }
            if let Some(proposal) = self.proposal(st)? {
                Stats::bump(&self.stats.proposals);
                let step = st.consensus.on_proposal(proposal.clone()).map_err(other)?;
                self.apply_consensus_step(st, step)?;
                self.persister.send(ConsensusMsg {
                    t: Some(Msg::Proposal(proposal)),
                })?;
            }
        }
    }

    /// Stagger idle members by their position in the sorted committee. A
    /// missed tick can be retried later in the same window. The last window
    /// of an epoch may be shorter than the configured width.
    fn idle_due(&self, st: &State) -> bool {
        let Some(width) = self.production_window else {
            return false;
        };
        let epoch = &st.epoch;
        let road = st.consensus.index();
        if !(epoch.first_road..epoch.next_road).contains(&road) {
            return false;
        }
        let elapsed = (road - epoch.first_road) % width;
        let start = road - elapsed;
        let length = width.min(epoch.next_road - start);
        let members = epoch.committee.members();
        let Ok(rank) = members.binary_search_by_key(&self.key, |m| m.key) else {
            return false;
        };
        // A block sealed on the last road may only be certified in the
        // next window. Leave one road for inclusion whenever possible.
        let slots = (length - 1).max(1);
        if elapsed < rank as u64 % slots {
            return false;
        }

        // A signed block pending from any window can still advance this
        // lane. Both frontiers are restored from the logs on restart.
        let committed = st.tally.lanes.get(&self.key).map_or(0, |(first, _)| *first);
        if st.lanes.next(&self.key) != Some(committed) {
            return false;
        }
        if elapsed == 0 {
            return true;
        }
        // Compare the prefix at the first road's start with the current one.
        // Skip the retry if catch-up or pruning left a gap in our history.
        if elapsed > st.qcs.len() as u64 {
            return false;
        }
        let qc = &st.qcs[st.qcs.len() - elapsed as usize];
        let Some(header) = qc.vote.as_ref().and_then(|v| v.header.as_ref()) else {
            return false;
        };
        header.index == Some(start)
            && header.epoch_index == Some(epoch.index)
            && lane_range(Some(header), (self.key, members[rank].joined))
                .is_ok_and(|(first, _, _)| first == committed)
    }

    /// Seal on a regular tick or a Sedna wakeup, never on a view change.
    /// Acquire the blocks lock under the state lock to preserve append order,
    /// then release state before writing. Neither lock crosses the sync await.
    pub(super) fn produce_lane_block(
        &self,
        periodic: bool,
        available_since: &mut Option<Instant>,
        blocked_since: &mut Option<Instant>,
    ) -> Result<Option<(BlockHeader, Syncer)>> {
        if let Some(rewards) = &self.rewards {
            // Capture can sign commits and must run outside both locks.
            #[cfg(feature = "sedna")]
            if !periodic && !self.lock_mempool().has_sedna() {
                return Ok(None);
            }
            rewards.capture_commits(self);
        }
        let mut guard = self.lock();
        let st = &mut *guard;
        if periodic {
            self.send_overdue(st);
        }
        let in_committee = st.epoch.committee.member(&self.key).is_some();
        let available = st.lanes.has_capacity() && in_committee && has_room(st);
        // A regular tick or expiry can leave a stale permit. Check under
        // the lock held through sealing, before changing pacing or stats.
        // Blocked periodic ticks still do not need the mempool lock.
        let wake_pool = (!periodic).then(|| self.lock_mempool());
        #[cfg(feature = "sedna")]
        if wake_pool.as_ref().is_some_and(|pool| !pool.has_sedna()) {
            return Ok(None);
        }
        if !available {
            *available_since = None;
            // A live wake consumed the queue's only permit. Restore it for
            // the next deadline. With no available_since, the loop cannot
            // consume it again until a periodic tick sees capacity.
            #[cfg(feature = "sedna")]
            if !periodic {
                self.sedna_ready.notify_one();
            }
            if in_committee {
                blocked_since.get_or_insert_with(Instant::now);
                self.stats.lane_capacity_waiting.store(1, Relaxed);
            } else {
                *blocked_since = None;
                self.stats.lane_capacity_waiting.store(0, Relaxed);
            }
            return Ok(None);
        }
        if let Some(since) = blocked_since.take() {
            self.stats.lane_capacity_wait.observe(since.elapsed());
            self.stats.lane_capacity_waiting.store(0, Relaxed);
        }
        // Time waiting for lane capacity does not fill a partial block.
        let since = available_since.get_or_insert_with(Instant::now);
        let payload = {
            let mut pool = wake_pool.unwrap_or_else(|| self.lock_mempool());
            let buffer = st.tally.limits.buffer();
            let next = st.consensus.index();
            let mut queue = self.rewards.as_ref().map(|r| {
                (
                    r.lane_queue(st, self.key),
                    super::rewards::Budget::available(st, &self.key),
                )
            });
            let evidence = queue
                .as_ref()
                .is_some_and(|(q, space)| q.ready(next, *space));
            let payload = if pool.is_empty() && (evidence || self.idle_due(st)) {
                pool.seal_idle(buffer)
            } else {
                pool.seal_ready(evidence || since.elapsed() >= st.pace.interval, buffer)
            };
            let Some(mut payload) = payload else {
                return Ok(None);
            };
            // Admission only wakes an empty queue. Keep a permit for the
            // next paced seal if this block could not drain the queue.
            #[cfg(feature = "sedna")]
            if pool.has_sedna() {
                self.sedna_ready.notify_one();
            }
            if let Some((q, space)) = &mut queue {
                payload.reward_evidence = q.pack(next, *space);
            }
            payload
        };
        let n_txs = payload.txs.len() as u64;
        #[cfg(feature = "sedna")]
        let (sedna_bundles, sedna_bytes) = {
            let mut bundles = 0u64;
            let mut bytes = 0u64;
            for tx in &payload.txs {
                if tx.first() == Some(&0x7e) {
                    bundles += 1;
                    bytes += tx.len() as u64;
                }
            }
            (bundles, bytes)
        };
        *available_since = Some(Instant::now());
        let block = st.lanes.produce(payload, st.epoch.index).map_err(other)?;
        let header = block.msg.as_ref().and_then(|b| b.header.as_ref());
        let n = header.and_then(|h| h.block_number).unwrap_or_default();
        st.unsynced = Some(n);
        st.produced.push_back((n, Instant::now(), false));
        let mut blocks = self.lock_blocks();
        drop(guard);
        let written = self.append_lane_block(&mut blocks, &self.key, &block)?;
        Stats::bump(&self.stats.lane_blocks);
        self.stats.produced_txs.fetch_add(n_txs, Relaxed);
        #[cfg(feature = "sedna")]
        if sedna_bundles != 0 {
            self.stats
                .sedna_sealed_bundles
                .fetch_add(sedna_bundles, Relaxed);
            self.stats
                .sedna_sealed_bytes
                .fetch_add(sedna_bytes, Relaxed);
        }
        Ok(Some(written))
    }

    /// Build a proposal from the lane certificates available under the state lock.
    /// The caller handles the local vote before queuing the proposal for broadcast.
    pub(super) fn proposal(&self, st: &mut State) -> Result<Option<autobahn::FullProposal>> {
        if !st.consensus.can_propose() {
            return Ok(None);
        }
        let (mut cuts, tip_votes) = if hot::enabled() {
            let first = |lane: &[u8; 32]| st.tally.lanes.get(lane).map_or(0, |(f, _)| *f);
            st.tips.cuts(&st.epoch, &st.lanes, first)
        } else {
            Default::default()
        };
        let mut qcs = if hot::enabled() {
            cuts.iter().map(|(k, cut)| (*k, cut.qc.clone())).collect()
        } else {
            st.tally.usable()
        };
        cap_proposal(
            st,
            &mut qcs,
            hot::enabled().then_some(&mut cuts),
            ProposalCost::limits(st, self.max_road_gas),
        );
        let Some(mut p) = st
            .consensus
            .propose(SystemTime::now(), &qcs)
            .map_err(other)?
        else {
            return Ok(None);
        };
        // The tip votes and headers that certify the LaneQCs taken.
        let lanes = p.lane_qcs.iter().filter_map(|q| lane_of(q.header()?));
        let headers = lanes.filter_map(|lane| cuts.remove(&lane));
        p.tip_headers = headers.flat_map(|cut| cut.headers).collect();
        if hot::enabled() && !p.lane_qcs.is_empty() {
            p.tip_votes = tip_votes;
        }
        Ok(Some(p))
    }

    /// Whether this member, connected to a quorum, has no connection to the
    /// leader of a view it has not yet timed out. Waiting out the view timeout
    /// for a leader it cannot hear from only stalls the road.
    fn leader_unreachable(&self, st: &State) -> bool {
        let leader = st.consensus.leader();
        let connected = |key: &[u8; 32]| st.heard.get(key).is_some_and(|h| h.connections > 0);
        let committee = &st.epoch.committee;
        let reached: u64 = committee
            .members()
            .iter()
            .filter(|m| m.key == self.key || connected(&m.key))
            .map(|m| m.weight)
            .sum();
        leader != self.key
            && !st.consensus.timed_out()
            && !connected(&leader)
            && reached >= committee.quorum()
    }

    async fn timer(self: Arc<Self>) -> Result<()> {
        // Views can time out every few seconds while consensus is stuck, so
        // one line stands for those since the last.
        let mut logged: Option<Instant> = None;
        let mut unlogged = 0u64;
        let mut without_room = 0u64;
        loop {
            let mut changed = self.changed.subscribe();
            let (view, held, unreachable) = {
                let st = self.lock();
                (
                    st.consensus.view(),
                    st.held.is_some(),
                    self.leader_unreachable(&st),
                )
            };
            // A view's timer starts once consensus takes up its road.
            if held {
                changed.changed().await.map_err(other)?;
                continue;
            }
            let deadline = tokio::time::sleep(if unreachable {
                Duration::ZERO
            } else {
                self.view_timeout
            });
            tokio::pin!(deadline);
            loop {
                tokio::select! {
                    _ = &mut deadline => {
                        let mut st = self.lock();
                        if st.consensus.view() == view {
                            // Taken first: this member's vote may end the view.
                            let v = st.consensus.summary();
                            let step = st.consensus.on_view_timeout(view).map_err(other)?;
                            // Its timer runs again while the view lasts, but
                            // only the first run votes; later ones resend it.
                            if step.persist.is_some() {
                                Stats::bump(&self.stats.views_timed_out);
                                *st.leader_timeouts.entry(v.leader).or_default() += 1;
                                unlogged += 1;
                                // Room is local. A peer with room may need our timeout vote to lead.
                                if !room(&st, view.index) {
                                    Stats::bump(&self.stats.views_timed_out_without_room);
                                    without_room += 1;
                                }
                            }
                            if unlogged > 0 && logged.is_none_or(|t| t.elapsed() >= TIMEOUT_LOG_EVERY) {
                                tracing::warn!(
                                    target: "axion_validator::node",
                                    road = v.view.index,
                                    view = v.view.number,
                                    leader = hex(&v.leader),
                                    proposal = v.proposal,
                                    prepares = v.prepares,
                                    commits = v.commits,
                                    timeouts = v.timeouts,
                                    quorum = v.quorum,
                                    timed_out = unlogged,
                                    without_room,
                                    "view timed out"
                                );
                                logged = Some(Instant::now());
                                unlogged = 0;
                                without_room = 0;
                            }
                            self.apply_consensus_step(&mut st, step)?;
                        }
                        break;
                    }
                    r = changed.changed() => {
                        r.map_err(other)?;
                        let st = self.lock();
                        if st.consensus.view() != view {
                            break;
                        }
                        if self.leader_unreachable(&st) {
                            deadline.as_mut().reset(tokio::time::Instant::now());
                        }
                    }
                }
            }
        }
    }
}
