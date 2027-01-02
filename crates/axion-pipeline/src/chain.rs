//! Executes, seals, and applies roads in order. Only apply advances the live
//! head under the chain write lock; saving and recording own disk durability.

use std::collections::HashSet;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::Arc;
use std::time::Instant;

use alloy_primitives::{Address, B256, U256};
use axion_admission::{absent, Accounts, Gate, Published, Routes, SenderRecovery, Senders};
use axion_engine::{Engine, EngineError};
use axion_executor::{BlockError, BlockOutput, FlatState, Rejection, StateReadError};
use axion_giga::apphash::Hash;
use axion_giga::block::{
    admission_base_fee, apply_for_follow, plan_for_follow, Block, Decoded, ExecuteError, Network,
    Plan, Seal, Tip,
};
#[cfg(not(feature = "bud-proofs"))]
use axion_giga::block::{seal, seal_and_plan};
#[cfg(feature = "bud-proofs")]
use axion_giga::block::{seal_and_plan_with_bud, seal_with_bud, BudBlock};
use axion_gov::upgrade;
use axion_p2p::follow::Epochs;
use axion_storage::history::Road;
use axion_storage::{self as storage, Computed, Store};
use rayon::ThreadPool;
use tracing::info;

use crate::app_hash::AppHashTracker;
#[cfg(feature = "bud-proofs")]
use crate::bud_cache::BudCache;
#[cfg(feature = "bud-proofs")]
use crate::bud_recorder::BudRecorder;
use crate::decoding::SavedRows;
use crate::epochs::Registry;
use crate::failure::Halt;
use crate::metrics::{Metrics, Stage, METRICS};
use crate::pools::drop_apart;
use crate::recorder::Recorder;
use crate::rpc_chain::RecentRoads;
use crate::saves::SaveState;
use crate::state_sync;

pub struct Chain {
    pub engine: Box<dyn Engine + Send>,
    pub network: Network,
    pub epochs: Registry,
    pub state: FlatState,
    pub tip: Tip,
    /// Road `next - 1` as the RPC serves it, if it executed or was recorded.
    pub head: Option<Arc<Road>>,
    /// `(sender, nonce)` pairs refused on `head` because the road hit its gas limit.
    pub head_gas_limited: HashSet<([u8; 20], u64)>,
    /// Whether the head road wrote an updated epoch registry row.
    pub head_epoch_written: bool,
    /// Execution has applied through `next - 1`. Confirmation and saves can lag.
    pub next: u64,
    /// The road this run started executing from.
    pub started: u64,
    pub hashes: AppHashTracker,
    pub store: Option<Arc<dyn Store>>,
    /// Records executed roads into the store's history.
    pub recorder: Option<Arc<Recorder>>,
    /// The recorded roads the RPC read last.
    pub recent_roads: Arc<RecentRoads>,
    pub saves: SaveState,
    /// Set from when road `next` does not execute until the follow loop has
    /// saved the chain before it halts.
    pub save_before_halt: bool,
    /// Roads of history the store keeps for the RPC, `u64::MAX` for `all` and 0
    /// for `none`.
    pub history: u64,
    /// Roads of BUD proof history kept in `bud.redb` (0 = disabled; always 0 on validators).
    #[cfg(feature = "bud-proofs")]
    pub bud_history: u64,
    /// Follower-only `bud.redb` store, opened only when `bud_history > 0`.
    #[cfg(feature = "bud-proofs")]
    pub bud_store: Option<Arc<axion_storage::bud::BudStore>>,
    /// Records executed BUD blocks into `bud.redb` off the critical path.
    #[cfg(feature = "bud-proofs")]
    pub bud_recorder: Option<Arc<BudRecorder>>,
    /// Byte-bounded LRU cache for reconstructed BUD blocks.
    #[cfg(feature = "bud-proofs")]
    pub bud_cache: Option<Arc<BudCache>>,
    /// Retained BUD block of `head`, ready for recording.
    #[cfg(feature = "bud-proofs")]
    pub head_bud: Option<Arc<BudBlock>>,
    /// The committee member app-voting for each executed road.
    pub validator: Option<Arc<axion_validator::node::Node>>,
    /// The EVM RPC of each other member, which takes the transactions of the
    /// senders in its shard.
    pub routes: Arc<Routes>,
    /// The executed state as transaction admission reads it.
    pub published: Arc<Published>,
    /// The senders of transactions this node admitted, for decoding roads.
    pub senders: Arc<Senders>,
    /// Successful signature checks for locally admitted bundles only.
    #[cfg(feature = "sedna")]
    pub sedna_ingress: Arc<axion_sedna::IngressCache>,
    /// Writes chapter 04 state-sync snapshots, with `--state-sync-dir`.
    pub state_sync: Option<state_sync::Producer>,
    /// Hashes a road while the next one executes.
    pub sealer: ThreadPool,
    /// Decodes roads ahead of execution and recovers their senders.
    pub recoverer: Arc<ThreadPool>,
    /// Submissions waiting for `recoverer` to recover their senders.
    pub recovering: Arc<SenderRecovery>,
    /// The saved rows the state reads through, for decoding to read ahead.
    pub saved_rows: SavedRows,
}

impl Chain {
    /// The span of one stage of `road`, at debug so that it is off unless
    /// `RUST_LOG` turns it on; while off, its fields are not computed.
    fn span(&self, stage: &'static str, road: u64, next: Option<u64>) -> tracing::Span {
        tracing::debug_span!(
            target: "axion_follow",
            "road",
            stage,
            road,
            epoch = self.epochs.epoch(road).map(|e| e.index),
            next
        )
    }

    /// Executes `road` on the chain without changing it, for
    /// [`Chain::hash_and_execute_next`].
    pub(super) fn execute_road(&self, road: Decoded) -> ExecutedRoad {
        let _span = self.span("execute", road.block().height, None).entered();
        ExecutedRoad::of(road, |road| {
            let started = Instant::now();
            let plan = plan_for_follow(&*self.engine, &self.state, &self.network, &self.tip, road);
            let elapsed = started.elapsed();
            Metrics::add_nanos(&METRICS.plan_nanos, elapsed);
            METRICS.observe_stage(Stage::Plan, elapsed);
            plan
        })
    }

    /// Hash the pending changes while executing `next` against those same
    /// changes. Neither road mutates the live state until [`Chain::apply_road`].
    pub(super) fn hash_and_execute_next(
        &self,
        planned: ExecutedRoad,
        next: Option<Decoded>,
    ) -> (HashedRoad, Option<ExecutedRoad>) {
        let ExecutedRoad {
            index,
            timestamp,
            time_nanos,
            prevrandao,
            hash,
            txs,
            plan,
            started,
        } = planned;
        let executing = next.as_ref().map(|next| next.block().height);
        let _span = self.span("seal", index, executing).entered();
        let sealing = Instant::now();
        // The admission view's rows build on the sealer, beside the seal.
        let (sealed, next) = match (plan, next) {
            (Ok(plan), Some(next)) => {
                let (mut sealed, mut accounts) = (None, None);
                let next = self.sealer.in_place_scope(|scope| {
                    scope.spawn(|_| accounts = Some(Accounts::of(plan.pending())));
                    ExecutedRoad::of(next, |next| {
                        #[cfg(feature = "bud-proofs")]
                        let retain_bud = self.bud_history > 0 && self.validator.is_none();
                        #[cfg(feature = "bud-proofs")]
                        let ((seal, sealing, sealed_at), (next, planning, planned_at)) =
                            seal_and_plan_with_bud(
                                &*self.engine,
                                &self.sealer,
                                &self.state,
                                &self.network,
                                &self.tip,
                                &plan,
                                next,
                                retain_bud,
                            );
                        #[cfg(not(feature = "bud-proofs"))]
                        let ((seal, sealing, sealed_at), (next, planning, planned_at)) =
                            seal_and_plan(
                                &*self.engine,
                                &self.sealer,
                                &self.state,
                                &self.network,
                                &self.tip,
                                &plan,
                                next,
                            );
                        Metrics::add_nanos(&METRICS.seal_nanos, sealing);
                        METRICS.observe_stage(Stage::Seal, sealing);
                        Metrics::add_nanos(&METRICS.plan_nanos, planning);
                        METRICS.observe_stage(Stage::Plan, planning);
                        let waited = sealed_at.abs_diff(planned_at);
                        let waiting = if sealed_at > planned_at {
                            &METRICS.plan_seal_wait_nanos
                        } else {
                            &METRICS.seal_plan_wait_nanos
                        };
                        Metrics::add_nanos(waiting, waited);
                        sealed = Some(seal);
                        next
                    })
                });
                let accounts = accounts.expect("accounts");
                let sealed = sealed.expect("sealed").map(|seal| (plan, seal, accounts));
                (sealed, Some(next))
            }
            (Ok(plan), None) => {
                #[cfg(feature = "bud-proofs")]
                let retain_bud = self.bud_history > 0 && self.validator.is_none();
                let (seal, accounts) = self.sealer.join(
                    || {
                        #[cfg(feature = "bud-proofs")]
                        {
                            seal_with_bud(&self.state, &self.network, &self.tip, &plan, retain_bud)
                        }
                        #[cfg(not(feature = "bud-proofs"))]
                        {
                            seal(&self.state, &self.network, &self.tip, &plan)
                        }
                    },
                    || Accounts::of(plan.pending()),
                );
                let elapsed = sealing.elapsed();
                Metrics::add_nanos(&METRICS.commit_nanos, elapsed);
                Metrics::add_nanos(&METRICS.seal_nanos, elapsed);
                METRICS.observe_stage(Stage::Seal, elapsed);
                (seal.map(|seal| (plan, seal, accounts)), None)
            }
            (Err(e), _) => (Err(e), None),
        };
        let sealed = ExecutedRoad {
            index,
            timestamp,
            time_nanos,
            prevrandao,
            hash,
            txs,
            plan: sealed,
            started,
        };
        (sealed, next)
    }

    /// Resumes the chain from the state `store` saved, if any, and tells
    /// whether there was one.
    pub fn resume(&mut self, store: &dyn Store) -> storage::Result<bool> {
        let Some((next, checked, tip, computed, state)) = store.load()? else {
            return Ok(false);
        };
        let app_hash = hex::encode(tip.app_hash);
        info!(target: "axion_follow", road = next, checked, %app_hash, "resuming");
        (self.next, self.hashes.checked, self.tip) = (next, checked, tip);
        (self.hashes.computed, self.state, self.saves.saved) = (computed, state, next - 1);
        self.published.reset(&self.state, next);
        self.head = store.road(next - 1)?.map(Arc::new);
        self.published
            .set_timestamp(self.head.as_ref().map_or(0, |road| road.timestamp));
        self.head_gas_limited.clear();
        self.head_epoch_written = false;
        Ok(true)
    }

    /// Apply the hashed changes and publish the new execution head to RPC.
    pub(super) fn apply_road(&mut self, sealed: HashedRoad) -> std::result::Result<(), Halt> {
        let ExecutedRoad {
            index,
            timestamp,
            time_nanos,
            prevrandao,
            hash: block_hash,
            mut txs,
            plan,
            started,
        } = sealed;
        let _span = self.span("commit", index, None).entered();
        let parent_hash = self.tip.block_hash;
        let mut accounts = Accounts::default();
        let executed = match plan.and_then(|(plan, seal, of_plan)| {
            let started = Instant::now();
            accounts = of_plan;
            let applying = Instant::now();
            let executed = apply_for_follow(&mut self.state, plan, seal);
            let applied = applying.elapsed();
            let committed = started.elapsed();
            Metrics::add_nanos(&METRICS.apply_nanos, applied);
            METRICS.observe_stage(Stage::Apply, applied);
            Metrics::add_nanos(&METRICS.commit_nanos, committed);
            METRICS.observe_stage(Stage::Commit, committed);
            executed
        }) {
            Ok(executed) => executed,
            Err(ExecuteError::Invalid(e)) => {
                // Only invalid execution requests a final save of the previous
                // head, so a restart can retry this road (e.g. after an upgrade).
                self.save_before_halt = true;
                if let BlockError::Engine(EngineError::Hook(error)) = &e {
                    if let Some(upgrade::Halt::Needed { plan, block }) = error.downcast_ref() {
                        return Err(Halt::Upgrade {
                            plan: plan.clone(),
                            block: *block,
                        });
                    }
                }
                return Err(Halt::Fatal(format!("road {index} does not execute: {e:?}")));
            }
            Err(ExecuteError::Apply(e)) => {
                return Err(Halt::Fatal(format!("road {index} does not apply: {e:?}")));
            }
        };
        let execute_elapsed = started.elapsed();
        Metrics::add_nanos(&METRICS.execute_nanos, execute_elapsed);
        METRICS.observe_stage(Stage::Execute, execute_elapsed);
        METRICS.roads.fetch_add(1, Relaxed);
        METRICS.gas.fetch_add(executed.output.gas_used, Relaxed);
        METRICS.rejected(&executed.output.rejected);
        METRICS.removed(&executed.removed);
        #[cfg(feature = "sedna")]
        if let Some(stats) = &executed.sedna_stats {
            METRICS.record_sedna_road(stats);
        }
        self.head_gas_limited.clear();
        self.head_epoch_written = executed.epoch_written;
        self.head_gas_limited.extend(
            executed
                .output
                .rejected
                .iter()
                .filter(|tx| tx.refusal.reason() == Rejection::GasLimitReached)
                .map(|tx| (tx.sender, tx.nonce)),
        );
        log_rejected(index, txs.len(), &executed.output, self.network.gas_limit);
        let (rows, deleted) = self.state.held();
        METRICS.held_rows.store(rows as u64, Relaxed);
        METRICS.held_deleted.store(deleted as u64, Relaxed);
        let mut output = executed.output;
        // Only the executed transactions are in the block.
        let n_receipts = output.receipts.len() as u64;
        METRICS.txs.fetch_add(n_receipts, Relaxed);
        let succeeded = output.receipts.iter().filter(|r| r.status).count() as u64;
        METRICS.record_tx_status(succeeded, n_receipts - succeeded);
        let txs = output.take_executed(&mut txs);
        let tx_bytes: u64 = txs.iter().map(|tx| tx.len() as u64).sum();
        METRICS.tx_bytes.fetch_add(tx_bytes, Relaxed);
        let receipts = std::mem::take(&mut output.receipts);
        let road = Road {
            number: index,
            hash: block_hash,
            parent_hash,
            timestamp,
            time_nanos,
            mix_hash: prevrandao,
            gas_limit: self.network.gas_limit,
            gas_used: output.gas_used,
            state_root: executed.state_hash,
            base_fees: executed.base_fees.to_vec(),
            txs,
            receipts,
        };
        if let Some(s) = &mut self.state_sync {
            s.executed(index, executed.app_data);
        }
        self.tip = executed.tip;
        #[cfg(feature = "bud-proofs")]
        let old_bud = std::mem::replace(&mut self.head_bud, executed.bud_block);
        #[cfg(feature = "bud-proofs")]
        drop_apart((output, self.head.replace(Arc::new(road)), old_bud));
        #[cfg(not(feature = "bud-proofs"))]
        drop_apart((output, self.head.replace(Arc::new(road))));
        self.hashes.record(
            index,
            Computed {
                app: executed.tip.app_hash,
                state: executed.state_hash,
                bud: executed.bud_hash,
                receipts: executed.receipt_hash,
            },
        );
        self.next = index + 1;
        self.published.road(accounts, self.next);
        self.published
            .set_base_fee(admission_base_fee(&executed.base_fees));
        self.published.set_timestamp(timestamp);
        METRICS.next_road.store(self.next, Relaxed);
        METRICS.head_time.store(timestamp, Relaxed);
        Ok(())
    }

    /// The last executed road to record for the RPC's history, with its
    /// recorder and the first road to keep. It is queued once the chain is
    /// released, as the recorder may wait for room.
    pub(super) fn head_record(&self) -> Option<(Arc<Recorder>, Arc<Road>, u64)> {
        let (Some(recorder), Some(road)) = (&self.recorder, &self.head) else {
            return None;
        };
        let keep_from = (road.number + 1).saturating_sub(self.history);
        Some((recorder.clone(), road.clone(), keep_from))
    }

    /// The last executed BUD block to record into `bud.redb`, with its
    /// recorder and the first road to keep.
    #[cfg(feature = "bud-proofs")]
    pub(super) fn head_bud_record(&self) -> Option<(Arc<BudRecorder>, Arc<BudBlock>, u64)> {
        let (Some(recorder), Some(block)) = (&self.bud_recorder, &self.head_bud) else {
            return None;
        };
        let keep_from = self
            .saves
            .saved
            .saturating_add(1)
            .saturating_sub(self.bud_history);
        Some((recorder.clone(), block.clone(), keep_from))
    }

    /// Registers the epochs the executed head reaches, then hands the head
    /// to this committee member, which votes for it and learns its senders'
    /// nonces. It takes only shared access, so reads go on while the member
    /// waits for its own lock.
    pub fn hand_off(&self) -> std::result::Result<(), Halt> {
        let Some(head) = &self.head else {
            return Ok(());
        };
        self.publish_epochs_through(head.number)
            .map_err(|e| Halt::Fatal(format!("registering epochs: {e}")))?;
        let Some(v) = &self.validator else {
            return Ok(());
        };
        v.app_vote(head.number, self.tip.app_hash);
        let pays = |sender: &[u8; 20], cost: &[u8; 32]| self.pays(sender, cost);
        v.try_executed_with_senders(
            head.number,
            head.receipts.iter().map(|receipt| receipt.sender),
            |sender| self.sender_state(sender),
            |sender| self.state.nonce(sender),
            pays,
            |sender, nonce| self.head_gas_limited.contains(&(*sender, nonce)),
        )
        .map_err(|error| Halt::Fatal(format!("reading state for road {}: {error}", head.number)))?;
        Ok(())
    }

    /// Votes again for the roads executed but not yet checked. A save can
    /// hold them before the member wrote their AppQCs, and nothing else
    /// votes for them after a restart, so their AppQCs would never form.
    pub fn vote_unchecked(&self) {
        let Some(v) = &self.validator else {
            return;
        };
        for (&road, computed) in self.hashes.computed.range(self.hashes.checked + 1..) {
            v.app_vote(road, computed.app);
        }
    }

    fn publish_epochs_through(&self, road: u64) -> storage::Result<()> {
        if self.head_epoch_written || self.epochs.may_write(road) {
            self.record_epochs()?;
        }
        self.reach_epochs(road)
    }

    /// Advance and prune with the same retention rule on resume and live
    /// handoff. The earliest vote in the next road is for next minus grace.
    pub fn reach_epochs(&self, road: u64) -> storage::Result<()> {
        // Even after a checkpoint is checked, the relay must still verify
        // votes from a retired committee through its last inclusive deadline.
        let mut keep_from = self.keep_from();
        if let Some(p) = self.network.participation() {
            keep_from = keep_from.min(road.saturating_add(1).saturating_sub(p.evidence_grace));
        }
        self.epochs.reach(road, keep_from)
    }

    /// Takes the committees of the state's epoch registry row into the
    /// registry. A state without the row keeps the registry as it is, as
    /// sei-chain starts from the genesis registry then.
    pub fn record_epochs(&self) -> storage::Result<()> {
        match axion_giga::epochs::read(self.state.view())? {
            Some(row) => self.epochs.record(&row),
            None => Ok(()),
        }
    }

    /// The oldest road a restart may resume checking at: the one after the
    /// checked road of the last finished save, or of now without a store.
    pub(super) fn keep_from(&self) -> u64 {
        match self.store {
            Some(_) => self.saves.checked + 1,
            None => self.hashes.checked + 1,
        }
    }
}

/// A road executed on the chain, not yet applied to it.
pub(super) struct ExecutedRoad<P = Plan> {
    index: u64,
    timestamp: u64,
    time_nanos: u64,
    prevrandao: Hash,
    hash: Hash,
    txs: Vec<Vec<u8>>,
    pub(crate) plan: std::result::Result<P, ExecuteError>,
    started: Instant,
}

/// A road executed and hashed on the chain, not yet applied to it.
pub(super) type HashedRoad = ExecutedRoad<(Plan, Seal, Accounts)>;

impl ExecutedRoad {
    /// Times `plan` executing `road`.
    fn of(
        road: Decoded,
        plan: impl FnOnce(Decoded) -> std::result::Result<Plan, ExecuteError>,
    ) -> Self {
        let Block {
            height,
            timestamp,
            time_nanos,
            prevrandao,
            hash,
            ..
        } = *road.block();
        let started = Instant::now();
        let mut plan = plan(road);
        let txs = plan
            .as_mut()
            .map(|plan| plan.take_txs())
            .unwrap_or_default();
        ExecutedRoad {
            index: height,
            timestamp,
            time_nanos,
            prevrandao,
            hash,
            txs,
            plan,
            started,
        }
    }
}

impl Chain {
    pub(crate) fn gate(&self) -> Gate {
        Gate {
            evm: self.network.evm,
            gas_limit: self.network.gas_limit,
            alloc: self.network.alloc.clone(),
            validator: self.validator.clone(),
            routes: self.routes.clone(),
            published: self.published.clone(),
            senders: self.senders.clone(),
            recovering: self.recovering.clone(),
        }
    }

    /// Whether `sender`'s balance after the executed roads covers `cost`,
    /// read as execution and admission read it.
    pub(crate) fn pays(
        &self,
        sender: &[u8; 20],
        cost: &[u8; 32],
    ) -> std::result::Result<bool, StateReadError> {
        let (_, balance) = self.sender_state(sender)?;
        Ok(balance >= U256::from_be_bytes(*cost))
    }

    fn sender_state(&self, sender: &[u8; 20]) -> std::result::Result<(u64, U256), StateReadError> {
        use axion_engine::PreState as _;

        let address = Address::from(*sender);
        let account = self
            .state
            .account(address)?
            .or_else(|| absent(self.network.alloc.as_deref(), self.next, address));
        Ok(account.map_or((0, U256::ZERO), |a| (a.nonce, a.balance)))
    }
}

/// Logs a road of `txs` transactions that rejected some without running them,
/// and each of those at debug level.
fn log_rejected(road: u64, txs: usize, output: &BlockOutput<()>, gas_limit: u64) {
    if output.rejected.is_empty() {
        return;
    }
    for tx in &output.rejected {
        tracing::debug!(
            target: "axion::rejected",
            road,
            hash = %B256::from(tx.hash),
            sender = %Address::from(tx.sender),
            nonce = tx.nonce,
            gas_limit = tx.gas_limit,
            reason = tx.refusal.reason().label(),
            error = %tx.refusal,
            "road rejected transaction"
        );
    }
    let count = |reason| {
        output
            .rejected
            .iter()
            .filter(|tx| tx.refusal.reason() == reason)
            .count()
    };
    info!(
        target: "axion::rejected",
        road,
        txs,
        rejected = output.rejected.len(),
        gas_used = output.gas_used,
        gas_limit,
        gas_limit_reached = count(Rejection::GasLimitReached),
        nonce_too_high = count(Rejection::NonceTooHigh),
        nonce_too_low = count(Rejection::NonceTooLow),
        insufficient_funds = count(Rejection::InsufficientFunds),
        other = count(Rejection::Other),
        "road rejected transactions"
    );
}
