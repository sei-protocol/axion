//! Bounded speculative execution with one ordered publisher. Component workers
//! may install tentative versions in private block memory. Only the publisher
//! validates, repairs, accepts or replaces a run.

use std::collections::HashSet;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::Mutex;
use std::time::Instant;

use alloy_primitives::{keccak256, Address, U256};
use axion_engine::{
    Engine, EngineError, EngineOutput, Env, InterruptedBatches, Natives, Outcome, PreState, Refusal,
};
use axion_evm_tx::DecodedTx;
use rayon::prelude::*;

use crate::memory::{Entry, Fx, Location, Read};
use crate::{private, Block, BlockStm, ConflictKind, Interpreter, Run, Stop, Worker};

use crate::metrics::METRICS;
use crate::policy::Policy;

#[path = "cache.rs"]
mod cache;
#[path = "sentinel.rs"]
mod sentinel;

#[path = "components.rs"]
mod components;
#[path = "inference.rs"]
mod inference;
#[path = "lanes.rs"]
mod lanes;

// Component plans can span contracts, direct transfers and selectors.
// Here we only extend the single-destination proof to one ABI family.
fn one_selector(block: &Block<'_>) -> bool {
    if block.txs.len() > STANDARD_WINDOW {
        return false;
    }
    let Some(target) = block.txs[0].to() else {
        return false;
    };
    let selector = block.txs[0].input().get(..4);
    Address::from(target) != block.env.coinbase
        && Address::from(target) != axion_evm_tx::PQ_REGISTRY
        && !block.natives.addresses().contains(&Address::from(target))
        && block.txs.iter().all(|tx| {
            tx.to() == Some(target)
                && tx.value().is_zero()
                && tx.input().len() >= 36
                && tx.input().get(..4) == selector
                && !tx.is_registry()
                && tx.authorization_list().is_none()
        })
}

enum Trial {
    Staged(Run, Vec<(Location, Entry)>),
    Installed(Run),
}

/// Bounded ordered repair or adaptive dispatch. Timing data only chooses
/// which engine to try. All modes validate against the canonical prefix.
#[derive(Debug)]
pub struct ExactRepair {
    config: BlockStm,
    mode: usize,
    policy: Mutex<Policy>,
    history: Mutex<components::History>,
    projections: Mutex<inference::Book>,
}

/// Mutually exclusive publication paths. A sequential restart counts the
/// whole road as ordered and discards the partial publication counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RepairStats {
    pub accepted: usize,
    pub repaired: usize,
    pub retried: usize,
    pub ordered: usize,
    pub sequential: bool,
    pub compiled: usize,
    pub hits: usize,
    pub steps: usize,
    pub nodes: usize,
    pub rows: usize,
    pub residual: usize,
    pub failed: usize,
    pub polynomial: usize,
    pub invariant: usize,
    pub guards: usize,
    pub action: usize,
    pub probe: bool,
    pub mbits: u64,
    pub regret: u64,
    pub hint: u64,
    pub context: u64,
    pub estimate: usize,
    pub dependent: usize,
    pub critical: usize,
    pub admission: usize,
    pub deferred: usize,
    pub planning_ns: u64,
    pub chains: usize,
    pub linked: usize,
    pub staged: usize,
    pub diagnostics: usize,
    pub verified: usize,
    pub projection: usize,
    pub samples: usize,
    pub refit: usize,
    pub miss: usize,
    pub collision_mbits: u64,
    pub prefix_ns: u64,
    pub restores: usize,
    pub certified: usize,
    pub detached: usize,
    /// 1 for the STM bypass, 26, 29 or 32 for lanes, 50–52 for private storage, 0 for other actions.
    pub route: usize,
    /// Largest retained label, measured before scheduling the suffix.
    pub largest: usize,
    /// Fitted a sparse singleton projection by eliminating alternatives.
    pub sparse: usize,
    /// Projected ABI mask available before any execution in this road.
    pub basis: usize,
    /// Ordered call pairs with equal projected keys, excluding self.
    pub pairs: u64,
    /// Footprints sampled after STM or lane workers joined.
    pub joined: usize,
    /// Extra initial handoffs, after preserving the sender chains.
    pub parked: usize,
    /// Maximum group size in the pre-execution projection.
    pub peak: usize,
    /// Initial edges on accepted paths longer than a worker's share.
    pub priority: usize,
    /// Number of calls whose opening keys supplied a placement rule.
    pub address_fit: usize,
    /// An opening-key witness contradicted a sparse prediction.
    pub veto: usize,
    /// Calls run on a private overlay discarded before ordinary publication.
    pub discarded: usize,
}

// Shared by the selector and the window builder. No execution timers, code
// identities, post-execution statistics or benchmark metadata are inputs.
const STANDARD_WINDOW: usize = 2048;
const WIDE_WINDOW: usize = 8192;

fn choose_path(n: usize, prefix: usize, largest: usize) -> usize {
    let suffix = n - prefix;
    // A single wide window can avoid extra barriers. With a dominant
    // label, few other lanes can invalidate its reads. These are cost
    // hints only. Actual validation and detachment guards still apply.
    let wide = suffix > STANDARD_WINDOW && suffix <= WIDE_WINDOW && largest > 0;
    let concentrated = suffix >= 64 && largest >= n - n / 8;
    if wide || concentrated {
        32
    } else {
        26
    }
}

#[test]
fn route_uses_the_retained_prefix_and_rounded_up_threshold() {
    assert_eq!(choose_path(500, 20, 437), 26);
    assert_eq!(choose_path(500, 20, 438), 32);
    assert_eq!(choose_path(2112, 64, 64), 26);
    assert_eq!(choose_path(2112, 63, 64), 32);
    assert_eq!(choose_path(8200, 8, 64), 32);
    assert_eq!(choose_path(8200, 7, 64), 26);
    assert_eq!(choose_path(2304, 64, 0), 26);
}

impl Engine for ExactRepair {
    fn execute(
        &self,
        env: &Env,
        txs: &[DecodedTx],
        state: &dyn PreState,
        natives: &dyn Natives,
    ) -> Result<EngineOutput, EngineError> {
        self.execute_with_stats(env, txs, state, natives)
            .map(|(output, _)| output)
    }
}

impl ExactRepair {
    pub fn new(config: BlockStm) -> Self {
        Self::with_mode(config, 2)
    }
    /// 2 forced repair, 3 adaptive, 4 cold-probe control, 5 local only,
    /// 6 no transaction hints, 7 through 11 disable individual optimizations.
    /// 12 pools cold observations across matching code families.
    /// 13 predicts cost and samples uncertain calls, 14 forces the
    /// terminal-effect split, 15 disables the diagnostic in mode 13.
    /// 16 limits the diagnostic to a dominant argument group.
    /// 18 schedules per component. 19 is the argument-only ablation.
    /// 20 reuses diagnostics and checks completed versions in parallel.
    /// 21 reuses diagnostics with ordered validation.
    /// 22 infers slot collisions and checks informative pairs. 23 refits
    /// every road. 24 reuses without checking. 25 checks untargeted calls.
    /// 26 learns from a short canonical prefix and retains its state.
    /// 27 routes a sample with no storage edges directly to Block-STM.
    /// 28 also diversifies the cold sample for nearly constant ABI words.
    /// 29 installs writes once and builds the withdrawal index on demand.
    /// 30 also checks lane write summaries. 31 uses wider windows.
    /// 32 also keeps independent sender updates outside the version map.
    /// 33 dispatches between 26 and 32 after fitting the prefix.
    /// 34 also tries single-field elimination on sparse samples.
    /// 35 also stops cold training at a distinguishing observation.
    /// 36 estimates projected contention before committing to a prefix.
    /// 37 also learns from read and write sets of joined STM workers.
    /// 38 adds predicted handoffs on the low-contention STM path.
    /// 39 also uses predicted handoffs on dense projected partitions.
    /// 40 routes on longest projected chain instead of average contention.
    /// 41 adds direct handoffs on overfull paths to mode 39.
    /// 42 replaces eligible training prefixes in 38 with a bounded
    /// interpretation of the opening storage address.
    /// 43 checks discriminating pairs before trusting a cold STM bypass.
    /// 44 checks cold and cached STM bypasses. Only a contradiction
    /// makes a static address fit eligible to replace prefix execution.
    /// 45 keeps small repeated labels together on supported projections.
    /// 46 also tries direct publication on short mixed-selector roads.
    /// 47 checks a cached mixed-selector plan after execution on path 26.
    /// 48 installs once and defers the withdrawal index on mixed batches.
    /// 49 also detaches senders and checks only ambiguous reads individually.
    /// 50 merges worker-private storage only after proving disjointness.
    /// 51 uses the private map as the read set and tries cached partitions
    /// without an ordered prefix. Failed certificates evict cached guesses.
    /// 52 also certifies fully assigned component plans for one selector.
    pub fn with_mode(config: BlockStm, mode: usize) -> Self {
        assert!(matches!(mode, 2..=16 | 18..=52));
        Self {
            config,
            mode,
            history: Mutex::default(),
            projections: Mutex::default(),
            policy: Mutex::new(Policy::new(if mode >= 18 { 13 } else { mode })),
        }
    }
    pub fn execute_with_stats(
        &self,
        env: &Env,
        txs: &[DecodedTx],
        state: &dyn PreState,
        natives: &dyn Natives,
    ) -> Result<(EngineOutput, RepairStats), EngineError> {
        if !matches!(self.mode, 3..=6 | 12 | 13 | 15 | 16 | 18..=52) || !self.config.parallel(txs) {
            let (out, mut st) = self.sliced(env, txs, state, natives, None, None)?;
            st.action = if st.sequential { 0 } else { 2 };
            return Ok((out, st));
        }
        let start = Instant::now();
        let mut signal = inference::Signal::default();
        if self.mode >= 18 {
            let vm = if axion_engine::needs_wide_engine(env, txs) {
                Interpreter::Evm2
            } else {
                self.config.interpreter
            };
            if matches!(self.mode, 26 | 29..=52) {
                if let Some(mut screen) = inference::Prefix::new(txs, state, natives, self.mode) {
                    let dispatch =
                        screen.dispatch(&self.projections, txs, self.config.workers.get(), state);
                    let planned = start.elapsed().as_nanos() as u64;
                    if dispatch.stm {
                        let mut st = RepairStats {
                            action: 1,
                            route: 1,
                            admission: 11,
                            planning_ns: planned,
                            ..Default::default()
                        };
                        dispatch.apply(&mut st);
                        let stm = BlockStm {
                            interpreter: vm,
                            ..self.config
                        };
                        let mut mask = None;
                        let mut hot = false;
                        let mut parked = 0;
                        let mut priority = 0;
                        let attempt = stm.speculate_observing(
                            env,
                            txs,
                            state,
                            natives,
                            |block, _| {
                                let scheduler = &mut block.scheduler;
                                parked = dispatch.seed(scheduler);
                                if self.mode == 41 && parked > 0 {
                                    priority = scheduler.prioritize_paths(stm.workers.get());
                                }
                                stm.workers.get()
                            },
                            |block| {
                                hot = block.aborts.load(Relaxed) > txs.len() / 8;
                                if self.mode >= 37 {
                                    mask = screen.observe_stm(block, &mut st);
                                }
                            },
                        )?;
                        st.parked = parked;
                        st.priority = priority;
                        let expensive = hot || attempt.is_none();
                        let output = match attempt {
                            Some(out) => out,
                            None => vm.sequential().execute(env, txs, state, natives)?,
                        };
                        if self.mode >= 37 {
                            screen.remember_stm(&self.projections, mask, expensive, dispatch.mask);
                        }
                        return Ok((output, st));
                    }
                    let (out, mut st) =
                        self.sliced(env, txs, state, natives, None, Some(&screen))?;
                    dispatch.apply(&mut st);
                    st.admission = 9;
                    st.action = if st.sequential { 0 } else { 3 };
                    st.planning_ns = planned;
                    if (matches!(self.mode, 42 | 43) || (self.mode >= 44 && st.veto != 0))
                        && (st.sequential
                            || st.retried > txs.len() / 8
                            || (st.address_fit != 0 && st.miss != 0))
                    {
                        self.projections
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .require_prefix(screen.key());
                    } else if st.sequential {
                        self.projections
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .forget(screen.key());
                    } else if st.retried > txs.len() / 8
                        || (matches!(self.mode, 47 | 51 | 52)
                            && st.miss != 0
                            && st.address_fit == 0
                            && st.refit == 0)
                    {
                        self.projections
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .invalidate(&inference::Signal {
                                context: Some(screen.key()),
                                mask: st.projection as u8,
                                ..Default::default()
                            });
                    }
                    return Ok((out, st));
                }
            }
            let inferred = if matches!(self.mode, 22..=25 | 27..=28) {
                self.infer(vm, env, txs, state, natives, &mut signal)
            } else {
                None
            };
            if signal.quiet {
                let mut st = RepairStats {
                    action: 1,
                    admission: 10,
                    planning_ns: start.elapsed().as_nanos() as u64,
                    ..Default::default()
                };
                signal.apply(&mut st);
                let before = METRICS.reruns.load(Relaxed);
                let fallback = METRICS.roads[1].load(Relaxed);
                let out = self.config.execute(env, txs, state, natives)?;
                // Process-wide counters can evict a hint early. They never
                // affect the execution result.
                if METRICS.roads[1].load(Relaxed) != fallback
                    || METRICS.reruns.load(Relaxed).wrapping_sub(before) > (txs.len() / 8) as u64
                {
                    self.projections
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .invalidate(&signal);
                }
                return Ok((out, st));
            }
            let learned = inferred.is_some();
            if let Some(plan) = inferred.or_else(|| {
                components::plan(
                    vm,
                    env,
                    txs,
                    state,
                    natives,
                    self.mode == 19,
                    (self.mode >= 20).then_some(&self.history),
                )
            }) {
                let planning = start.elapsed().as_nanos() as u64;
                let (out, mut st) = if plan.serial() {
                    let out = vm.sequential().execute(env, txs, state, natives)?;
                    (
                        out,
                        RepairStats {
                            ordered: txs.len(),
                            sequential: true,
                            ..Default::default()
                        },
                    )
                } else {
                    self.sliced(env, txs, state, natives, Some(&plan), None)?
                };
                st.action = if st.sequential { 0 } else { 3 };
                signal.apply(&mut st);
                st.admission = if learned { 8 } else { 7 };
                st.planning_ns = planning;
                st.chains = plan.chains;
                st.linked = plan.linked;
                st.staged = plan.staged;
                st.diagnostics = plan.probes;
                if self.mode >= 20
                    && (st.retried > txs.len() / 8 || (st.sequential && !plan.serial()))
                {
                    if learned {
                        self.projections
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .invalidate(&signal);
                    }
                    self.history
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .reset();
                }
                return Ok((out, st));
            }
        }
        // Never hold the history lock during VM execution or across a Rayon join.
        let model = || self.policy.lock().unwrap_or_else(|e| e.into_inner());
        let (mut d, mut forecast) = {
            let mut learner = model();
            let d = learner.choose(txs, state);
            let advice = learner.forecast(d, txs, state, self.config.workers.get());
            (d, advice)
        };
        if forecast.source == 6 {
            let vm = if axion_engine::needs_wide_engine(env, txs) {
                Interpreter::Evm2
            } else {
                self.config.interpreter
            };
            let selected;
            let sample = if let Some(group) = forecast.focus {
                let n = txs.len().min(32);
                selected = (0..n)
                    .map(|i| &txs[i * txs.len() / n])
                    .filter(|tx| crate::policy::group(tx) == group && tx.input().len() <= 8192)
                    .take(8)
                    .cloned()
                    .collect::<Vec<_>>();
                &selected[..]
            } else {
                txs
            };
            if let Some(action) = sentinel::sample(vm, env, sample, state, natives) {
                forecast.action = Some(action);
                forecast.source = 3;
            }
        }
        if let Some(action) = forecast.action {
            d.action = action;
            d.probe = forecast.source == 3;
            d.regret = 0.;
            d.bits = 0.;
        }
        let planning_ns = start.elapsed().as_nanos() as u64;
        let before = METRICS.reruns.load(Relaxed);
        let fallback = METRICS.roads[1].load(Relaxed);
        let (output, mut st) = match d.action {
            0 => {
                let vm = if axion_engine::needs_wide_engine(env, txs) {
                    Interpreter::Evm2
                } else {
                    self.config.interpreter
                };
                (
                    vm.sequential().execute(env, txs, state, natives)?,
                    RepairStats {
                        ordered: txs.len(),
                        sequential: true,
                        ..Default::default()
                    },
                )
            }
            1 => (
                self.config.execute(env, txs, state, natives)?,
                RepairStats::default(),
            ),
            _ => self.sliced(env, txs, state, natives, None, None)?,
        };
        // Process counters can include overlapping roads. Only a performance hint.
        let conflicts = if d.action == 1 {
            if METRICS.roads[1].load(Relaxed) != fallback {
                txs.len()
            } else {
                txs.len()
                    .min(METRICS.reruns.load(Relaxed).wrapping_sub(before) as usize)
            }
        } else {
            st.repaired + st.retried
        };
        let mut learner = model();
        learner.observe(d, start.elapsed().as_nanos() as u64, txs.len(), conflicts);
        learner.feedback(d, forecast.source, conflicts, st.retried, txs.len());
        st.estimate = forecast.cost.total as usize;
        st.dependent = forecast.cost.affected as usize;
        st.critical = forecast.cost.critical as usize;
        signal.apply(&mut st);
        st.admission = forecast.source;
        st.planning_ns = planning_ns;
        st.action = d.action;
        st.probe = d.probe;
        st.mbits = (1000. * d.bits).round() as u64;
        st.hint = d.hint;
        st.regret = d.regret.round() as u64;
        st.context = d.context;
        Ok((output, st))
    }

    fn sliced(
        &self,
        env: &Env,
        txs: &[DecodedTx],
        state: &dyn PreState,
        natives: &dyn Natives,
        plan: Option<&components::Plan>,
        prefix: Option<&inference::Prefix>,
    ) -> Result<(EngineOutput, RepairStats), EngineError> {
        let vm = if axion_engine::needs_wide_engine(env, txs) {
            Interpreter::Evm2
        } else {
            self.config.interpreter
        };
        if self.config.parallel(txs) {
            let block = Block::new(vm, env, txs, state, natives, 0)?;
            let result =
                block.with_worker(|publisher| self.publish(&block, publisher, plan, prefix));
            block.defer_drop();
            match result {
                Ok(result) => return Ok(result),
                Err(Stop::Fatal(error)) => return Err(error),
                // No estimates are installed, so a dependency is unexpected.
                Err(Stop::Blocked(_) | Stop::Sequential) => {}
            }
        }
        let output = vm.sequential().execute(env, txs, state, natives)?;
        Ok((
            output,
            RepairStats {
                ordered: txs.len(),
                sequential: true,
                ..Default::default()
            },
        ))
    }

    fn publish(
        &self,
        block: &Block<'_>,
        publisher: &mut dyn Worker,
        plan: Option<&components::Plan>,
        prefix: Option<&inference::Prefix>,
    ) -> Result<(EngineOutput, RepairStats), Stop> {
        let mut traces = cache::Traces::default();
        let mut stats = RepairStats::default();
        let mut outcomes = Vec::with_capacity(block.txs.len());
        let mut remaining = block.env.gas_limit;
        let mut interrupted = InterruptedBatches::default();
        let workers = self.config.workers.get().min(64);
        let learned = prefix
            .map(|screen| {
                screen.train(
                    &self.projections,
                    block,
                    publisher,
                    &mut remaining,
                    &mut outcomes,
                    &mut stats,
                )
            })
            .transpose()?;
        let plan = learned.as_ref().or(plan);
        let skip = outcomes.len();
        // The component planner can identify whole chains on calls for
        // which the prefix learner has no competing fields. Keep all of
        // them in the same window so the private check covers every call.
        let whole = self.mode == 52
            && prefix.is_none()
            && matches!(block.interpreter, Interpreter::Revm)
            && plan.is_some_and(|p| p.chains >= 2 && p.linked == block.txs.len())
            && one_selector(block);
        let peel =
            skip + usize::from(skip == 0 && prefix.is_none() && !whole && block.txs.len() >= 64);
        let mut path = self.mode;
        if let Some(inferred) = &learned {
            stats.largest = inferred.largest;
            if path >= 36 && inferred.serial() {
                // All pairs in the sample conflicted. Keep the work
                // already done and publish the tail directly in order.
                outcomes.resize_with(block.txs.len(), || {
                    Outcome::Rejected(Refusal::GasLimitReached)
                });
                if !block
                    .rerun(publisher, &mut outcomes, skip, remaining, &mut interrupted)
                    .map_err(Stop::Fatal)?
                {
                    return Err(Stop::Sequential);
                }
                stats.ordered = outcomes.len();
                let changes = block.memory.changes().map_err(Stop::Fatal)?;
                return Ok((EngineOutput { outcomes, changes }, stats));
            } else if path >= 33 {
                let ordinary = choose_path(block.txs.len(), skip, stats.largest);
                path = if inferred.chains > 0 && prefix.is_some_and(inference::Prefix::mixed) {
                    match self.mode {
                        46 | 49 => 32,
                        48 if ordinary == 26 => 29,
                        _ => ordinary,
                    }
                } else {
                    ordinary
                };
            }
            stats.route = path;
        }
        let direct = prefix.is_some() && path >= 29;
        let mut final_accounts = lanes::Accounts::default();
        let width = if direct && path >= 31 {
            WIDE_WINDOW.min(block.txs.len())
        } else if block.txs.len() >= 64 {
            STANDARD_WINDOW
        } else {
            workers * 4
        };
        let mut senders = HashSet::<_, Fx>::with_capacity_and_hasher(width, Fx::default());

        // Publish the opening transaction before sharing a snapshot. This
        // often stabilizes zero/nonzero SSTORE costs for the remainder.
        for window in std::iter::once(&block.txs[skip..peel])
            .chain(block.txs[peel..].chunks(width))
            .filter(|w| !w.is_empty())
        {
            let start = outcomes.len();
            senders.clear();
            // The second nonce of a sender would normally fail on this prefix.
            let eligible: Vec<_> = window
                .iter()
                .map(|tx| {
                    tx.gas_limit() <= remaining && senders.insert(tx.sender) && window.len() > 1
                })
                .collect();
            // A private attempt covers the full suffix of a clean prefix.
            // No gas refusal, repeated sender or interrupted batch can be
            // pending here. All calls still have to pass the ordered gas check.
            if matches!(self.mode, 50..=52)
                && start == skip
                && start + window.len() == block.txs.len()
                && window.len() >= 64
                && !eligible.contains(&false)
                && matches!(block.interpreter, Interpreter::Revm)
                && (whole || prefix.is_some_and(inference::Prefix::mixed))
            {
                if let Some(plan) = plan.filter(|p| p.chains > 0) {
                    let mut homes = vec![0; window.len()];
                    plan.route(start, &eligible, workers, |j, home| homes[j] = home);
                    if let Some(changes) = private::attempt(
                        block,
                        &homes,
                        workers,
                        remaining,
                        &mut outcomes,
                        &mut stats.discarded,
                        self.mode >= 51,
                    )? {
                        stats.route = self.mode;
                        stats.verified = window.len();
                        stats.accepted = window.len();
                        return Ok((EngineOutput { outcomes, changes }, stats));
                    }
                }
            }
            // A cached private plan that could not be certified must not
            // skip training again, even if ordinary validation succeeds.
            if self.mode >= 51 && start == 0 && prefix.is_some_and(inference::Prefix::mixed) {
                stats.miss = 1;
            }
            let mut trials: Vec<Option<Trial>> = (0..window.len()).map(|_| None).collect();
            let mut proof = None;
            if let Some(plan) = plan {
                if direct {
                    (proof, final_accounts) = lanes::execute(
                        plan,
                        block,
                        start,
                        &eligible,
                        &mut trials,
                        lanes::Options {
                            workers,
                            mode: path,
                            compact: self.mode == 49,
                            remaining,
                            first_window: start == skip,
                        },
                    );
                    stats.detached += final_accounts.len();
                    stats.certified += proof.unwrap_or_default();
                } else {
                    plan.execute(block, start, &eligible, workers, &mut trials);
                }
            } else {
                let chunk = window.len().div_ceil(workers);
                trials
                    .par_chunks_mut(chunk)
                    .enumerate()
                    .for_each(|(part, batch)| {
                        let base = part * chunk;
                        if !eligible[base..base + batch.len()].contains(&true) {
                            return;
                        }
                        block.with_worker(|worker| {
                            for (offset, place) in batch.iter_mut().enumerate() {
                                let j = base + offset;
                                if eligible[j] {
                                    // Even a speculative failure can depend on a stale
                                    // prefix. Let the ordered path determine the error.

                                    let Ok(result) = worker.execute(block, start + j) else {
                                        // Do not reuse a VM that returned a fatal error.
                                        break;
                                    };
                                    *place = Some(Trial::Staged(result.0, result.1));
                                }
                            }
                        });
                    });
            }
            // A shared read can make unrelated updates look dependent
            // without ever producing retries. If no sampled trial read a
            // slot supplied by this batch, retire the address guess. The
            // evidence concerns scheduling only. A hit can also come from
            // another slot or a reset, and is never a validation proof.
            if start == 0 && stats.address_fit != 0 {
                let supported = trials.iter().take(stats.address_fit).any(|trial| {
                    matches!(trial, Some(Trial::Installed(run)) if run.reads.iter().any(|r| {
                        matches!(r, Read::Slot { from_pre: false, .. })
                    }))
                });
                stats.miss = usize::from(!supported);
            }
            // A successful check across one immutable version map remains
            // valid only while its entire prefix is unchanged. Every filled
            // trial must be installed. Any rejection or replacement invalidates
            // this shortcut for the suffix. Fall back on any read error.
            let mut unindexed = direct;
            let mut verified = if direct {
                proof.is_some()
            } else {
                (self.mode == 20 || self.mode >= 22)
                    && plan.is_some_and(|p| p.staged == 0)
                    && window.len() >= 64
                    && components::validate_window(block, start, workers, &trials)
            };
            if self.mode == 47 && start == 0 && stats.address_fit == 0 {
                if let Some(screen) = prefix {
                    debug_assert_eq!(path, 26);
                    stats.miss = usize::from(
                        !verified || screen.check_reuse(block, &trials, &mut stats) != Some(true),
                    );
                }
            }
            for (j, trial) in trials.into_iter().enumerate() {
                let tentative = matches!(trial, Some(Trial::Installed(_)));
                let mut installed = false;
                let index = start + j;
                let tx = &window[j];
                let refusal = interrupted
                    .refusal(tx)
                    .or_else(|| (tx.gas_limit() > remaining).then_some(Refusal::GasLimitReached));
                let (run, writes) = if let Some(reason) = refusal {
                    stats.ordered += 1;
                    (Run::rejected(reason), Vec::new())
                } else if let Some(Trial::Installed(run)) = trial {
                    // Records below index have already been finalized. A
                    // later speculative version cannot affect this read.
                    if verified
                        || block
                            .memory
                            .validate(index, &run.reads)
                            .map_err(|e| Stop::Fatal(EngineError::State(e)))?
                            .is_none()
                    {
                        stats.accepted += 1;
                        stats.verified += usize::from(verified);
                        installed = true;
                        (run, Vec::new())
                    } else {
                        stats.retried += 1;
                        publisher.execute(block, index)?
                    }
                } else if let Some(Trial::Staged(mut run, mut writes)) = trial {
                    let conflict = block
                        .memory
                        .validate(index, &run.reads)
                        .map_err(|e| Stop::Fatal(EngineError::State(e)))?;
                    let fixed = conflict == Some(ConflictKind::Slot)
                        && if self.mode == 11 {
                            repair(block, index, &run, &mut writes)
                        } else {
                            traces
                                .repair(block, index, &mut run, &mut writes, &mut stats, self.mode)
                                .is_some()
                        };
                    let reuse = conflict.is_none() || fixed;
                    if reuse {
                        if fixed {
                            stats.repaired += 1;
                        } else {
                            stats.accepted += 1;
                        }
                        (run, writes)
                    } else {
                        stats.retried += 1;
                        publisher.execute(block, index)?
                    }
                } else {
                    if eligible[j] {
                        stats.retried += 1;
                    } else {
                        stats.ordered += 1;
                    }
                    publisher.execute(block, index)?
                };
                if let Outcome::Executed(result) = &run.outcome {
                    remaining = remaining.saturating_sub(result.tx_gas_used());
                } else {
                    interrupted.reject(tx);
                }
                // Also replace rejected speculative versions with empty
                // writes to withdraw any account, storage and fee effects.
                if !installed {
                    verified = false;
                    if unindexed && tentative {
                        // Only an installed version can have stale writes.
                        // Workers have joined. Rebuild once for the suffix.
                        block.memory.restore_suffix(index, start + window.len());
                        stats.restores += 1;
                        unindexed = false;
                    }
                    block.memory.record(index, writes);
                }
                outcomes.push(run.outcome);
            }
            stats.deferred += traces.flush(block, start, &mut outcomes[start..], workers)?;
        }
        let changes = if final_accounts.len() == 0 {
            block.memory.changes()
        } else {
            block
                .memory
                .changes_with_accounts(final_accounts.into_infos(block))
        }
        .map_err(Stop::Fatal)?;
        Ok((EngineOutput { outcomes, changes }, stats))
    }
}

// Recognise the entire code, never just a matching prefix or a pair of observed
// values. Each group is PUSH(slot), SLOAD, PUSH(delta), ADD, PUSH(slot), SSTORE.
// All writes translate together. Equality is invariant under translation and
// the zero test is checked for the original word and EVERY intermediate store.
// No branch, call, gas observation, log, returned data or other use can escape.
fn translate(
    mut code: &[u8],
    slot: U256,
    mut old: U256,
    mut new: U256,
    written: U256,
) -> Option<U256> {
    if old.is_zero() != new.is_zero() {
        return None;
    }
    for _ in 0..16 {
        if push(&mut code)? != slot {
            return None;
        }
        code = code.strip_prefix(&[0x54])?;
        let delta = push(&mut code)?;
        code = code.strip_prefix(&[0x01])?;
        if push(&mut code)? != slot {
            return None;
        }
        code = code.strip_prefix(&[0x55])?;
        old = old.wrapping_add(delta);
        new = new.wrapping_add(delta);
        if old.is_zero() != new.is_zero() {
            return None;
        }
        if code.is_empty() || code == [0] {
            return (old == written).then_some(new);
        }
    }
    None
}

fn push(code: &mut &[u8]) -> Option<U256> {
    let (&op, tail) = code.split_first()?;
    let len = match op {
        0x5f..=0x7f => usize::from(op - 0x5f),
        _ => return None,
    };
    let (word, rest) = tail.split_at_checked(len)?;
    *code = rest;
    Some(U256::from_be_slice(word))
}

fn repair(block: &Block<'_>, index: usize, run: &Run, writes: &mut [(Location, Entry)]) -> bool {
    let Some((pos, translated)) = candidate(block, index, run, writes) else {
        return false;
    };
    writes[pos].1 = Entry::Slot(translated);
    true
}

fn candidate(
    block: &Block<'_>,
    index: usize,
    run: &Run,
    writes: &[(Location, Entry)],
) -> Option<(usize, U256)> {
    let tx = &block.txs[index];
    let to = Address::from(tx.to()?);
    if !matches!(&run.outcome, Outcome::Executed(result) if result.is_success())
        || tx.authorization_list().is_some()
        || tx.is_registry()
        || to == axion_evm_tx::PQ_REGISTRY
        || block.natives.addresses().contains(&to)
        || to.as_slice()[..18] == [0; 18]
    {
        return None;
    }

    // Only the single changed storage observation may be relaxed. Validate
    // both sides of it, including authorization reads after the first mismatch.
    let mut slot_read = None;
    let mut target_hash = None;
    for (i, read) in run.reads.iter().enumerate() {
        match read {
            Read::Account {
                address,
                seen: Some((_, _, hash)),
                ..
            } if *address == to => target_hash = Some(*hash),
            Read::Slot {
                address,
                slot,
                value,
                ..
            } if *address == to && slot_read.is_none() => slot_read = Some((i, *slot, *value)),
            Read::Slot { .. } => return None,
            _ => {}
        }
    }
    let (i, slot, old) = slot_read?;
    for reads in [&run.reads[..i], &run.reads[i + 1..]] {
        if block.memory.validate(index, reads).ok()?.is_some() {
            return None;
        }
    }
    let (current, _) = block.memory.storage(to, slot, index).ok()?;
    if current == old {
        return None;
    }
    let mut store = None;
    for (pos, (location, entry)) in writes.iter().enumerate() {
        match (location, entry) {
            (Location::Slot(a, k), Entry::Slot(value))
                if *a == to && *k == slot && store.is_none() =>
            {
                store = Some((pos, *value))
            }
            (Location::Account(_), _) => {}
            _ => return None,
        }
    }
    let (pos, written) = store?;
    let hash = target_hash?;
    let account = block.memory.account(to, index).ok()?.0?;
    if account.code_hash != hash {
        return None;
    }
    let code = account
        .code
        .or_else(|| block.memory.code_by_hash(hash).ok())?;
    let bytes = code.original_byte_slice();
    if bytes.len() > 16 * 102 + 1 || keccak256(bytes) != hash {
        return None;
    }
    Some((pos, translate(bytes, slot, old, current, written)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::hex;

    #[test]
    fn checks_intermediate_zero_even_when_both_final_words_are_nonzero() {
        let code = hex!("5f546001015f555f546001015f5500");
        let u = U256::from;
        assert_eq!(translate(&code, u(0), u(1), u(9), u(3)), Some(u(11)));
        assert_eq!(translate(&code, u(0), u(1), U256::MAX, u(3)), None);
        assert_eq!(translate(&code, u(0), u(1), u(9), u(4)), None);
        assert_eq!(translate(&code, u(1), u(1), u(9), u(3)), None);
    }

    #[test]
    fn rejects_truncation_and_untracked_effects() {
        let u = U256::from;
        for code in [
            &hex!("5f546001015f555f5ffd")[..],
            &hex!("5f546001015f55a0"),
            &hex!("5f547f01"),
        ] {
            assert_eq!(translate(code, u(0), u(1), u(2), u(2)), None);
        }
    }
}
