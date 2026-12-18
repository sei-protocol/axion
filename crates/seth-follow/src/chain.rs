/// The hashes Seth computed for one road, to explain a divergence.
#[derive(Debug, Clone, PartialEq)]
pub struct Computed {
    app: Hash,
    state: Hash,
    bud: Hash,
    receipts: Hash,
}

struct Chain {
    engine: Box<dyn Engine + Send>,
    network: Network,
    epochs: Registry,
    state: FlatState,
    tip: Tip,
    /// Road `next - 1` as the RPC serves it, if it executed or was recorded.
    head: Option<Arc<Road>>,
    /// Execution has applied through `next - 1`. Confirmation and saves can lag.
    next: u64,
    /// The road this run started executing from.
    started: u64,
    hashes: AppHashTracker,
    store: Option<Arc<dyn Store>>,
    /// Records executed roads into the store's history.
    recorder: Option<Arc<Recorder>>,
    /// The recorded roads the RPC read last.
    recent_roads: Arc<RecentRoads>,
    saves: SaveState,
    /// Set from when road `next` does not execute until the follow loop has
    /// saved the chain before it halts.
    save_before_halt: bool,
    /// Roads of history the store keeps for the RPC, `u64::MAX` for `all` and 0
    /// for `none`.
    history: u64,
    /// The committee member app-voting for each executed road.
    validator: Option<Arc<seth_validator::node::Node>>,
    /// The EVM RPC of each other member, which takes the transactions of the
    /// senders in its shard.
    routes: Arc<Routes>,
    /// The executed state as transaction admission reads it.
    published: Arc<Published>,
    /// The senders of transactions this node admitted, for decoding roads.
    senders: Arc<Senders>,
    /// Writes snapshots of the state, with `--snapshots`.
    snapshots: Option<snapshot::Producer>,
    /// Writes chapter 04 state-sync snapshots, with `--state-sync-snapshots`.
    state_sync: Option<state_sync::Producer>,
    /// Hashes a road while the next one executes.
    sealer: ThreadPool,
    /// Decodes roads ahead of execution and recovers their senders.
    recoverer: Arc<ThreadPool>,
    /// Submissions waiting for `recoverer` to recover their senders.
    recovering: Arc<SenderRecovery>,
    /// The saved rows the state reads through, for decoding to read ahead.
    saved_rows: SavedRows,
}

impl Chain {
    /// The span of one stage of `road`, at debug so that it is off unless
    /// `RUST_LOG` turns it on; while off, its fields are not computed.
    fn span(&self, stage: &'static str, road: u64, next: Option<u64>) -> tracing::Span {
        tracing::debug_span!(
            "road",
            stage,
            road,
            epoch = self.epochs.epoch(road).map(|e| e.index),
            next
        )
    }

    /// Executes `road` on the chain without changing it, for
    /// [`Chain::hash_and_execute_next`].
    fn execute_road(&self, road: Decoded) -> ExecutedRoad {
        let _span = self.span("execute", road.block().height, None).entered();
        ExecutedRoad::of(road, |road| {
            let started = Instant::now();
            let plan = plan(&*self.engine, &self.state, &self.network, &self.tip, road);
            Metrics::add_nanos(&METRICS.plan_nanos, started.elapsed());
            plan
        })
    }

    /// Hash the pending changes while executing `next` against those same
    /// changes. Neither road mutates the live state until [`Chain::apply_road`].
    fn hash_and_execute_next(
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
                        Metrics::add_nanos(&METRICS.plan_nanos, planning);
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
                let (seal, accounts) = self.sealer.join(
                    || seal(&self.state, &self.network, &self.tip, &plan),
                    || Accounts::of(plan.pending()),
                );
                Metrics::add_nanos(&METRICS.commit_nanos, sealing.elapsed());
                Metrics::add_nanos(&METRICS.seal_nanos, sealing.elapsed());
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
    fn resume(&mut self, store: &dyn Store) -> storage::Result<bool> {
        let Some((next, checked, tip, computed, state)) = store.load()? else {
            return Ok(false);
        };
        let app_hash = hex::encode(tip.app_hash);
        info!(road = next, checked, %app_hash, "resuming");
        (self.next, self.hashes.checked, self.tip) = (next, checked, tip);
        (self.hashes.computed, self.state, self.saves.saved) = (computed, state, next - 1);
        self.published.reset(&self.state, next);
        self.head = store.road(next - 1)?.map(Arc::new);
        Ok(true)
    }

    /// Apply the hashed changes and publish the new execution head to RPC.
    fn apply_road(&mut self, sealed: HashedRoad) -> std::result::Result<(), Halt> {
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
            let executed = apply(&mut self.state, plan, seal);
            Metrics::add_nanos(&METRICS.apply_nanos, applying.elapsed());
            Metrics::add_nanos(&METRICS.commit_nanos, started.elapsed());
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
        Metrics::add_nanos(&METRICS.execute_nanos, started.elapsed());
        METRICS.roads.fetch_add(1, Relaxed);
        METRICS.gas.fetch_add(executed.output.gas_used, Relaxed);
        METRICS.rejected(&executed.output.rejected);
        METRICS.removed(&executed.removed);
        log_rejected(index, txs.len(), &executed.output, self.network.gas_limit);
        let (rows, deleted) = self.state.held();
        METRICS.held_rows.store(rows as u64, Relaxed);
        METRICS.held_deleted.store(deleted as u64, Relaxed);
        let mut output = executed.output;
        // Only the executed transactions are in the block.
        METRICS.txs.fetch_add(output.receipts.len() as u64, Relaxed);
        let txs = output.take_executed(&mut txs);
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
        METRICS.next_road.store(self.next, Relaxed);
        METRICS.head_time.store(timestamp, Relaxed);
        Ok(())
    }

    /// The last executed road to record for the RPC's history, with its
    /// recorder and the first road to keep. It is queued once the chain is
    /// released, as the recorder may wait for room.
    fn head_record(&self) -> Option<(Arc<Recorder>, Arc<Road>, u64)> {
        let (Some(recorder), Some(road)) = (&self.recorder, &self.head) else {
            return None;
        };
        let keep_from = (road.number + 1).saturating_sub(self.history);
        Some((recorder.clone(), road.clone(), keep_from))
    }

    /// Registers the epochs the executed head reaches, then hands the head
    /// to this committee member, which votes for it and learns its senders'
    /// nonces. It takes only shared access, so reads go on while the member
    /// waits for its own lock.
    fn hand_off(&self) -> std::result::Result<(), Halt> {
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
        v.try_executed(head.number, |sender| self.state.nonce(sender), pays)
            .map_err(|error| {
                Halt::Fatal(format!("reading state for road {}: {error}", head.number))
            })?;
        Ok(())
    }

    /// Votes again for the roads executed but not yet checked. A save can
    /// hold them before the member wrote their AppQCs, and nothing else
    /// votes for them after a restart, so their AppQCs would never form.
    fn vote_unchecked(&self) {
        let Some(v) = &self.validator else {
            return;
        };
        for (&road, computed) in self.hashes.computed.range(self.hashes.checked + 1..) {
            v.app_vote(road, computed.app);
        }
    }

    fn publish_epochs_through(&self, road: u64) -> storage::Result<()> {
        if self
            .network
            .epochs
            .as_ref()
            .is_some_and(|p| p.may_write(road))
        {
            self.record_epochs()?;
        }
        self.epochs.reach(road, self.keep_from())
    }

    /// Takes the committees of the state's epoch registry row into the
    /// registry. A state without the row keeps the registry as it is, as
    /// sei-chain starts from the genesis registry then.
    fn record_epochs(&self) -> storage::Result<()> {
        match seth_giga::epochs::read(self.state.view())? {
            Some(row) => self.epochs.record(&row),
            None => Ok(()),
        }
    }

    /// The oldest road a restart may resume checking at: the one after the
    /// checked road of the last finished save, or of now without a store.
    fn keep_from(&self) -> u64 {
        match self.store {
            Some(_) => self.saves.checked + 1,
            None => self.hashes.checked + 1,
        }
    }
}

/// A road executed on the chain, not yet applied to it.
struct ExecutedRoad<P = Plan> {
    index: u64,
    timestamp: u64,
    time_nanos: u64,
    prevrandao: Hash,
    hash: Hash,
    txs: Vec<Vec<u8>>,
    plan: std::result::Result<P, ExecuteError>,
    started: Instant,
}

/// A road executed and hashed on the chain, not yet applied to it.
type HashedRoad = ExecutedRoad<(Plan, Seal, Accounts)>;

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
            ref txs,
        } = *road.block();
        let txs = txs.clone();
        let started = Instant::now();
        let plan = plan(road);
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

/// Logs a road of `txs` transactions that rejected some without running them,
/// and each of those at debug level.
fn log_rejected(road: u64, txs: usize, output: &BlockOutput, gas_limit: u64) {
    if output.rejected.is_empty() {
        return;
    }
    for tx in &output.rejected {
        tracing::debug!(
            target: "seth::rejected",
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
        target: "seth::rejected",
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
