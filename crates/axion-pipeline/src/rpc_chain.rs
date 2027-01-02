//! Serves the executed head and recorded history to RPC readers. Deferred
//! reads release the chain lock; cache locks never cover store reads.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Instant;

use axion_engine::{ForkSchedule, Natives, NoNatives, StateReadError};
use axion_executor::FlatState;
#[cfg(feature = "bud-proofs")]
use axion_rpc::BudRpcError;
use axion_rpc::{Admission as _, BlockRef, Head, HistoryRead, HistoryReadError, Lookup};
use tracing::error;

use axion_admission::absent;
use axion_storage::history::Road;
use axion_storage::{self as storage, Store};
#[cfg(feature = "sedna")]
use axion_validator::mempool::SednaWire;

use crate::app_hash::KEEP;
use crate::chain::Chain;
use crate::metrics::{self, METRICS};
use crate::recorder::Recorder;

struct RewardRelay(Arc<axion_validator::node::Node>);

impl axion_rpc::RewardRelay for RewardRelay {
    fn max_record_bytes(&self) -> usize {
        axion_p2p::rewards::MAX_RECORD_BYTES
    }

    fn get(&self, road: u64) -> std::io::Result<Vec<Vec<u8>>> {
        self.0.reward_evidence(road)
    }

    fn submit(&self, bytes: Vec<u8>) -> std::io::Result<()> {
        self.0.submit_reward_evidence(bytes)
    }
}

/// The follower serves what it executed. As a committee member it puts the
/// transactions sent to it on its own lane; otherwise it takes none.
impl axion_rpc::Chain for Chain {
    fn chain_id(&self) -> u64 {
        self.network.evm.chain_id
    }

    fn forks(&self) -> ForkSchedule {
        self.network.evm.forks
    }

    fn gas_limit(&self) -> u64 {
        self.network.gas_limit
    }

    fn max_tx_gas(&self) -> u64 {
        // Admission uses the declared gas as the estimate, so both limits apply.
        let gas = self.network.gas_limit;
        self.network.epochs.as_ref().map_or(gas, |e| {
            gas.min(e.params.max_gas_wanted).min(e.params.max_gas)
        })
    }

    fn head(&self) -> Head {
        Head {
            number: self.next - 1,
            hash: self.tip.block_hash,
            timestamp: self.head.as_ref().map_or(0, |road| road.timestamp),
            time_nanos: self.head.as_ref().map_or(0, |road| road.time_nanos),
        }
    }

    fn state(&self) -> &FlatState {
        &self.state
    }

    fn block(&self, number: u64) -> Option<BlockRef<'_>> {
        match &self.head {
            Some(head) if head.number == number => Some(BlockRef::Shared(head.clone())),
            _ => self
                .recent(|recorder| recorder.road(number))
                .or_else(|| self.history(Named::Number(number))),
        }
    }

    fn earliest(&self) -> u64 {
        // Before the store, as a road leaves the queue only once it is stored.
        let queued = self.recorder.as_ref().and_then(|r| r.first());
        let recorded = match self.store.as_ref().map(|store| store.first()) {
            // Claims nothing pruned, so a filter does not skip what it failed to read.
            Some(Err(e)) => {
                log_history_error(e);
                return 0;
            }
            Some(Ok(first)) => first,
            None => None,
        };
        let head = self.next - 1;
        [recorded, queued]
            .into_iter()
            .flatten()
            .min()
            .map_or(head, |first| first.min(head))
    }

    fn lookup(&self, number: u64) -> Option<Lookup<'_>> {
        match &self.head {
            Some(head) if head.number == number => Some(BlockRef::Shared(head.clone()).into()),
            _ => self
                .recent(|recorder| recorder.road(number))
                .map(Lookup::from)
                .or_else(|| self.history_later(Named::Number(number))),
        }
    }

    fn lookup_by_hash(&self, hash: &[u8; 32]) -> Option<Lookup<'_>> {
        match &self.head {
            Some(head) if head.hash == *hash => Some(BlockRef::Shared(head.clone()).into()),
            _ => self
                .recent(|recorder| recorder.road_by_hash(hash))
                .map(Lookup::from)
                .or_else(|| self.history_later(Named::Hash(*hash))),
        }
    }

    fn block_by_hash(&self, hash: &[u8; 32]) -> Option<BlockRef<'_>> {
        match &self.head {
            Some(head) if head.hash == *hash => Some(BlockRef::Shared(head.clone())),
            _ => self
                .recent(|recorder| recorder.road_by_hash(hash))
                .or_else(|| self.history(Named::Hash(*hash))),
        }
    }

    fn transaction(&self, hash: &[u8; 32]) -> axion_rpc::Transaction<'_> {
        match axion_rpc::Chain::lookup_transaction(self, hash)? {
            Some(Lookup::Held(block, index)) => Ok(Some((block, index))),
            Some(Lookup::Stored(read)) => {
                read().map(|found| found.map(|(road, index)| (BlockRef::Shared(road), index)))
            }
            None => Ok(None),
        }
    }

    fn lookup_transaction(&self, hash: &[u8; 32]) -> HistoryRead<Lookup<'_, usize>> {
        // The head and recorder precede retained history. Visibility does not
        // require an AppQC or a state save.
        if let Some((road, index)) = self.held_transaction(hash) {
            return Ok(Some(Lookup::Held(road, index)));
        }
        let Some(stored) = self.stored() else {
            return Ok(None);
        };
        let earliest = axion_rpc::Chain::earliest(self);
        let hash = *hash;
        let read = move || stored.transaction(&hash, earliest);
        Ok(Some(Lookup::Stored(Box::new(read))))
    }

    fn submit(&self, raw: Vec<u8>) -> std::result::Result<[u8; 32], String> {
        self.gate().submit(raw, Instant::now())
    }

    fn pending_nonce(&self, sender: &[u8; 20]) -> std::result::Result<u64, StateReadError> {
        self.gate().pending_nonce(sender)
    }

    fn refusal(&self) -> Option<&'static str> {
        self.gate().refusal()
    }

    /// Behind while `/readyz` would refuse, up to the last road an AppQC
    /// checks.
    fn syncing(&self) -> Option<axion_rpc::Syncing> {
        let now = metrics::unix_now()?;
        if METRICS.ready(now, KEEP / 2) {
            return None;
        }
        let current = self.next - 1;
        let highest = self
            .hashes
            .signed
            .last_key_value()
            .map_or(current, |(road, _)| *road);
        Some(axion_rpc::Syncing {
            starting: self.started.saturating_sub(1),
            current,
            highest: highest.max(current),
        })
    }

    fn owner(&self, sender: &[u8; 20]) -> Option<String> {
        self.gate().owner(sender)
    }

    /// The committee members a member is connected with, or the validators a
    /// follower connected with to read roads.
    fn peer_count(&self) -> u64 {
        let follower = || METRICS.peers.load(Relaxed);
        self.validator.as_ref().map_or_else(follower, |node| {
            let heard = node.heard().into_iter();
            heard.filter(|(_, heard)| heard.connections > 0).count() as u64
        })
    }

    fn admission(&self) -> Option<Arc<dyn axion_rpc::Admission>> {
        self.published.reset(&self.state, self.next);
        self.published
            .set_timestamp(self.head.as_ref().map_or(0, |road| road.timestamp));
        Some(Arc::new(self.gate()))
    }

    fn reward_relay(&self) -> Option<Arc<dyn axion_rpc::RewardRelay>> {
        self.network.participation()?;
        Some(Arc::new(RewardRelay(self.validator.clone()?)))
    }

    fn absent(&self) -> axion_rpc::Absent {
        let (alloc, next) = (self.network.alloc.clone(), self.next);
        Arc::new(move |address| absent(alloc.as_deref(), next, address))
    }

    fn natives(&self) -> Arc<dyn Natives + Send> {
        match &self.network.governance {
            Some(governance) => governance.clone(),
            None => Arc::new(NoNatives),
        }
    }

    #[cfg(feature = "sedna")]
    fn submit_sedna(rpc: &axion_rpc::Rpc<Self>, raw: Vec<u8>) -> Result<[u8; 32], String> {
        Self::submit_sedna_batch(rpc, vec![Ok(raw)])
            .pop()
            .expect("one bundle")
    }

    #[cfg(feature = "sedna")]
    fn submit_sedna_batch(
        rpc: &axion_rpc::Rpc<Self>,
        wires: Vec<Result<Vec<u8>, String>>,
    ) -> Vec<Result<[u8; 32], String>> {
        // Decode and fingerprint before taking the chain and lane guards.
        // A bad item never changes the correspondence between replies and IDs.
        let decoded: Vec<_> = wires
            .into_iter()
            .map(|wire| {
                let raw = wire.map_err(|e| (crate::metrics::SednaRpcOutcome::InvalidWire, e))?;
                let bundle = axion_sedna::Bundle::decode(&raw).map_err(|e| {
                    (
                        crate::metrics::SednaRpcOutcome::InvalidWire,
                        format!("invalid bundle: {e}"),
                    )
                })?;
                Ok((SednaWire::from(raw), bundle))
            })
            .collect();

        let mut replies = Vec::with_capacity(decoded.len());
        let mut pending = Vec::new();
        {
            let chain = rpc.chain();
            let mut lane = chain.sedna_lane();
            for (index, item) in decoded.into_iter().enumerate() {
                let result = item
                    .and_then(|(raw, bundle)| {
                        let lane = lane.as_mut().map_err(|e| e.clone())?;
                        chain.sedna_candidate(&bundle, lane.key)?;
                        let pre = bundle.header.pre;
                        let known = lane
                            .check(&raw, chain.next, pre.expiry, bundle.gas_reservation())
                            .map_err(sedna_refusal)?;
                        let id = bundle.tx_id;
                        if known {
                            METRICS.record_sedna_rpc(crate::metrics::SednaRpcOutcome::Known);
                        } else {
                            pending.push((index, raw, bundle));
                        }
                        Ok(id)
                    })
                    .map_err(|(outcome, msg)| {
                        METRICS.record_sedna_rpc(outcome);
                        msg
                    });
                replies.push(result);
            }
        }
        if pending.is_empty() {
            return replies;
        }

        // Signature work can finish out of order. Queue mutations cannot:
        // the first verified wires in request order take the free slots.
        let verify_started = std::time::Instant::now();
        let checks = verify_sedna(&pending);
        METRICS.observe_sedna_rpc_verify(verify_started.elapsed());
        let mut accepted = Vec::with_capacity(pending.len());
        let cache = {
            let chain = rpc.chain();
            let mut lane = chain.sedna_lane();
            for ((index, raw, bundle), check) in pending.into_iter().zip(checks) {
                replies[index] = check
                    .map_err(|e| {
                        (
                            crate::metrics::SednaRpcOutcome::BadSignature,
                            format!("invalid bundle signature: {e}"),
                        )
                    })
                    .and_then(|verified| {
                        // Membership, expiry, lane limits and capacity may
                        // have changed while verification ran.
                        let lane = lane.as_mut().map_err(|e| e.clone())?;
                        chain.sedna_candidate(&bundle, lane.key)?;
                        lane.submit(
                            raw,
                            chain.next,
                            bundle.header.pre.expiry,
                            bundle.gas_reservation(),
                        )
                        .map_err(sedna_refusal)?;
                        accepted.push(verified);
                        METRICS.record_sedna_rpc(crate::metrics::SednaRpcOutcome::Accepted);
                        Ok(bundle.tx_id)
                    })
                    .map_err(|(outcome, msg)| {
                        METRICS.record_sedna_rpc(outcome);
                        msg
                    });
            }
            Arc::clone(&chain.sedna_ingress)
        };
        for verified in accepted {
            cache.remember(verified);
        }
        replies
    }

    #[cfg(feature = "bud-proofs")]
    fn bud_proof(
        rpc: &axion_rpc::Rpc<Self>,
        height: u64,
        key: &[u8],
    ) -> Result<Option<axion_giga::apphash::BudProof>, BudRpcError> {
        let block = load_bud_block(rpc, height)?;
        block
            .prove(key)
            .map_err(|e| BudRpcError::Internal(e.to_string()))
    }

    #[cfg(feature = "bud-proofs")]
    fn bud_state_proof(
        rpc: &axion_rpc::Rpc<Self>,
        height: u64,
        key: &[u8],
    ) -> Result<Option<axion_giga::apphash::BudStateProof>, BudRpcError> {
        let block = load_bud_block(rpc, height)?;
        block
            .state_proof(key)
            .map_err(|e| BudRpcError::Internal(e.to_string()))
    }
}

#[cfg(feature = "bud-proofs")]
fn load_bud_block(
    rpc: &axion_rpc::Rpc<Chain>,
    height: u64,
) -> Result<Arc<axion_giga::block::BudBlock>, BudRpcError> {
    let (store, cache) = {
        let chain = rpc.chain();
        let Some(store) = chain.bud_store.clone() else {
            return Err(BudRpcError::Disabled);
        };
        let head = chain.next.saturating_sub(1);
        if height > head {
            return Err(BudRpcError::Ahead { height, head });
        }
        if let Some(block) = &chain.head_bud {
            if block.app_data.height == height {
                return Ok(block.clone());
            }
        }
        if let Some(recorder) = &chain.bud_recorder {
            if let Some(block) = recorder.get_in_flight(height) {
                return Ok(block);
            }
        }
        (store, chain.bud_cache.clone())
    };
    let earliest = store.first();
    if earliest.is_some_and(|first| height < first) {
        if let Some(cache) = &cache {
            cache.evict(height);
        }
        return Err(BudRpcError::Unavailable { height, earliest });
    }
    let loaded = match cache {
        Some(cache) => cache.get_or_load(height, &store),
        None => store.load(height).map_err(|e| e.to_string()),
    }
    .map_err(BudRpcError::Internal)?;
    loaded.ok_or_else(|| BudRpcError::Unavailable {
        height,
        earliest: store.first(),
    })
}

#[cfg(feature = "sedna")]
fn sedna_refusal(
    e: axion_validator::mempool::Refused,
) -> (crate::metrics::SednaRpcOutcome, String) {
    use crate::metrics::SednaRpcOutcome;
    use axion_validator::mempool::Refused;
    let outcome = match e {
        Refused::Full => SednaRpcOutcome::MempoolFull,
        Refused::Expired => SednaRpcOutcome::Expired,
        Refused::Stale => SednaRpcOutcome::Stale,
        Refused::TooLarge => SednaRpcOutcome::TooLarge,
        Refused::NotMember => SednaRpcOutcome::NotMember,
        Refused::Known => SednaRpcOutcome::Known,
        _ => SednaRpcOutcome::BadAccounting,
    };
    (outcome, format!("mempool refused bundle: {e:?}"))
}

/// One bounded verifier pool across all RPC requests. Keep admission work
/// off the pools that recover and execute finalised roads. A single wire
/// runs inline on its existing blocking RPC worker.
#[cfg(feature = "sedna")]
fn verify_sedna(
    pending: &[(usize, SednaWire, axion_sedna::Bundle)],
) -> Vec<Result<axion_sedna::VerifiedBundle, axion_sedna::BundleError>> {
    use rayon::prelude::*;
    static POOL: OnceLock<Option<rayon::ThreadPool>> = OnceLock::new();
    if pending.len() > 1 {
        let pool = POOL.get_or_init(|| {
            let threads = axion_rpc::max_simulations().min(4);
            if threads <= 1 {
                return None;
            }
            rayon::ThreadPoolBuilder::new()
                .num_threads(threads)
                .thread_name(|i| format!("sedna-verify-{i}"))
                .start_handler(|_| crate::priority::bulk())
                .build()
                .ok()
        });
        if let Some(pool) = pool {
            return pool.install(|| {
                pending
                    .par_iter()
                    .map(|(_, _, b)| b.verify_for_admission())
                    .collect()
            });
        }
    }
    pending
        .iter()
        .map(|(_, _, b)| b.verify_for_admission())
        .collect()
}

impl Chain {
    #[cfg(feature = "sedna")]
    fn sedna_lane(
        &self,
    ) -> Result<axion_validator::node::SednaLane<'_>, (crate::metrics::SednaRpcOutcome, String)>
    {
        if !self.network.sedna_active(self.next) {
            return Err((
                crate::metrics::SednaRpcOutcome::Inactive,
                "Sedna is inactive on this road".into(),
            ));
        }
        let validator = self.validator.as_ref().ok_or_else(|| {
            (
                crate::metrics::SednaRpcOutcome::NotMember,
                "not a committee member".into(),
            )
        })?;
        validator.sedna_lane().map_err(sedna_refusal)
    }

    #[cfg(feature = "sedna")]
    fn sedna_candidate(
        &self,
        bundle: &axion_sedna::Bundle,
        lane: [u8; 32],
    ) -> Result<(), (crate::metrics::SednaRpcOutcome, String)> {
        // The signed envelope reserves the total gas of its members. Each
        // lane still enforces the proportional share in both mempool passes.
        if bundle.header.pre.gas_limit > self.network.gas_limit {
            return Err((
                crate::metrics::SednaRpcOutcome::TooLarge,
                "Sedna gas reservation exceeds road limit".into(),
            ));
        }
        bundle.check_accounting(Some(lane), self.next).map_err(|e| {
            (
                crate::metrics::SednaRpcOutcome::BadAccounting,
                format!("bundle rejected: {e}"),
            )
        })
    }

    /// A road up to the head still waiting to be recorded.
    fn recent(&self, find: impl FnOnce(&Recorder) -> Option<Arc<Road>>) -> Option<BlockRef<'_>> {
        let road = find(self.recorder.as_deref()?)?;
        (road.number < self.next).then_some(BlockRef::Shared(road))
    }

    /// The executed head takes precedence over the recorder's in-memory roads.
    fn held_transaction(&self, hash: &[u8; 32]) -> Option<(BlockRef<'_>, usize)> {
        if let Some(head) = &self.head {
            if let Some(index) = head.receipts.iter().position(|r| r.tx_hash == *hash) {
                return Some((BlockRef::Shared(head.clone()), index));
            }
        }
        let (road, index) = self
            .recorder
            .as_ref()?
            .tx_except(hash, self.head.as_deref())?;
        (road.number < self.next).then_some((BlockRef::Shared(road), index))
    }

    /// The recorded road `named`, if it is up to the head. Roads past the
    /// head were recorded before a restart that resumed from an earlier save.
    fn history(&self, named: Named) -> Option<BlockRef<'_>> {
        let road = self
            .stored()?
            .road(named, axion_rpc::Chain::earliest(self))?;
        Some(BlockRef::Shared(road))
    }

    /// As [`Chain::history`], read once the chain is let go.
    fn history_later(&self, named: Named) -> Option<Lookup<'_>> {
        let (stored, earliest) = (self.stored()?, axion_rpc::Chain::earliest(self));
        let read = move || {
            stored
                .read_road(named, earliest)
                .map(|road| road.map(|r| (r, ())))
        };
        Some(Lookup::Stored(Box::new(read)))
    }

    /// The store's history up to the head, read without the chain.
    pub(super) fn stored(&self) -> Option<Stored> {
        Some(Stored {
            store: self.store.clone()?,
            recent: self.recent_roads.clone(),
            next: self.next,
        })
    }
}

/// What a read names a recorded road by.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Named {
    Number(u64),
    Hash([u8; 32]),
}

impl Named {
    fn names(&self, road: &Road) -> bool {
        match self {
            Self::Number(number) => road.number == *number,
            Self::Hash(hash) => road.hash == *hash,
        }
    }

    fn read(&self, store: &dyn Store) -> storage::Result<Option<Road>> {
        match self {
            Self::Number(number) => store.road(*number),
            Self::Hash(hash) => store.road_by_hash(hash),
        }
    }
}

/// The recorded roads below `next`, the chain's head when this was taken.
pub(super) struct Stored {
    pub(super) store: Arc<dyn Store>,
    pub(super) recent: Arc<RecentRoads>,
    pub(super) next: u64,
}

impl Stored {
    fn transaction(&self, hash: &[u8; 32], earliest: u64) -> HistoryRead<(Arc<Road>, usize)> {
        // A road past the head may hold the transaction again by now.
        let Some((number, index)) = self
            .store
            .tx(hash, self.next)
            .map_err(history_read_failed)?
        else {
            return Ok(None);
        };
        Ok(self
            .read_road(Named::Number(number), earliest)?
            .map(|road| (road, index)))
    }

    pub(super) fn road(&self, named: Named, earliest: u64) -> Option<Arc<Road>> {
        self.read_road(named, earliest).ok().flatten()
    }

    /// The recent road `named` or else the one in the store, which readers
    /// asking for it at once read and decode together.
    fn read_road(&self, named: Named, earliest: u64) -> HistoryRead<Arc<Road>> {
        // A kept road the store has pruned since is served no longer, nor
        // is one another reader kept from above this head.
        let held = |road: &Arc<Road>| (earliest..self.next).contains(&road.number);
        if let Some(road) = self.recent.find(|road| named.names(road)) {
            let road = Some(road).filter(held);
            if road.is_some() {
                METRICS.history_reads_kept.fetch_add(1, Relaxed);
            }
            return Ok(road);
        }
        let reading = self.recent.reading(named);
        let road = reading.get_or_init(|| {
            // Read by another since this one looked.
            if let Some(road) = self.recent.find(|road| named.names(road)) {
                return Ok(Some(road));
            }
            let Some(road) = named.read(&*self.store).map_err(history_read_failed)? else {
                return Ok(None);
            };
            let road = Arc::new(road);
            METRICS.history_reads_stored.fetch_add(1, Relaxed);
            if road.number < self.next {
                self.recent.keep(road.clone());
            }
            Ok(Some(road))
        });
        self.recent.read(named, &reading);
        road.clone().map(|road| road.filter(held))
    }
}

/// Recorded roads the RPC read last, so polling the same few roads decodes
/// each once. Only RPC reads take its locks, and only to clone an `Arc`: the
/// validator and execution never read the history through the chain.
#[derive(Default)]
pub struct RecentRoads {
    pub(super) kept: Mutex<VecDeque<Arc<Road>>>,
    /// The roads being read from the store, each for all who wait for it.
    pub(super) reading: Mutex<HashMap<Named, Reading>>,
}

pub(super) type Reading = Arc<OnceLock<HistoryRead<Arc<Road>>>>;

/// The recorded roads [`RecentRoads`] keeps, the newest read.
pub(super) const RECENT_ROADS: usize = 16;

impl RecentRoads {
    pub(super) fn find(&self, find: impl Fn(&Road) -> bool) -> Option<Arc<Road>> {
        let roads = self.kept.lock().unwrap_or_else(PoisonError::into_inner);
        roads.iter().find(|road| find(road)).cloned()
    }

    pub(super) fn keep(&self, road: Arc<Road>) {
        let mut roads = self.kept.lock().unwrap_or_else(PoisonError::into_inner);
        if roads.iter().any(|kept| kept.number == road.number) {
            return;
        }
        if roads.len() == RECENT_ROADS {
            roads.pop_front();
        }
        roads.push_back(road);
    }

    /// The read of `named` in progress, or else a new one.
    pub(super) fn reading(&self, named: Named) -> Reading {
        let mut reading = self.reading.lock().unwrap_or_else(PoisonError::into_inner);
        reading.entry(named).or_default().clone()
    }

    /// Forgets `read`, the finished read of `named`, as the road is now
    /// kept. A read of `named` begun since is left for those waiting on it.
    pub(super) fn read(&self, named: Named, read: &Reading) {
        let mut reading = self.reading.lock().unwrap_or_else(PoisonError::into_inner);
        if reading
            .get(&named)
            .is_some_and(|now| Arc::ptr_eq(now, read))
        {
            reading.remove(&named);
        }
    }
}

fn log_history_error(e: impl std::fmt::Display) {
    error!(target: "axion_follow", error = %e, "reading the road history");
}

fn history_read_failed(e: impl std::fmt::Display) -> HistoryReadError {
    log_history_error(e);
    HistoryReadError
}
