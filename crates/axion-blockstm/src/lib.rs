//! A Block-STM engine (Gelashvili et al., 2022) for Axion.
//!
//! Native payments from independent senders can run against the parent
//! state, including repeated credits to a recipient that never spends.
//! Calls from distinct senders can use private queues. Shared balances
//! require checked boundaries, all other writes require exclusive slots.
//! For other parallel work, each transaction runs against multi-version
//! memory and records its reads. Workers validate those reads in block
//! order and rerun transactions whose inputs changed. Fee credits
//! to `COINBASE` are kept as commutative credits, so they conflict only with
//! transactions that read the coinbase account. The result equals the
//! [`Sequential`] engine's.

mod codes;
mod contention;
#[cfg(feature = "exact-repair")]
mod estimate;
mod evm2_vm;
#[cfg(feature = "exact-repair")]
mod exact_repair;
#[cfg(feature = "exact-repair")]
mod graph;
#[cfg(feature = "exact-repair")]
mod policy;
mod private;
#[cfg(feature = "exact-repair")]
mod trace;
#[cfg(feature = "exact-repair")]
pub use exact_repair::{ExactRepair, RepairStats};
mod memory;
pub mod metrics;
mod scheduler;
mod transfers;

use rayon::prelude::*;
use std::collections::HashMap;
use std::fmt;
use std::num::NonZeroUsize;
use std::sync::atomic::{
    AtomicBool, AtomicUsize,
    Ordering::{Relaxed, SeqCst},
};
use std::sync::Mutex;
use std::thread;

use alloy_primitives::{Address, B256, U256};
use axion_engine::{
    check_balances_conserved, tx_env, Engine, EngineError, EngineOutput, Env, Evm2Sequential,
    Natives, Outcome, PreState, PrefixRun, Refusal, Sequential, StateReadError, TxHandler,
};
use axion_evm_tx::DecodedTx;
use revm::{
    context::{
        result::{EVMError, InvalidTransaction},
        ContextSetters, JournalTr,
    },
    handler::Handler,
    primitives::{StorageKey, StorageValue, KECCAK_EMPTY},
    state::{AccountInfo, Bytecode, EvmState},
    Database, ExecuteEvm,
};

use codes::Codes;
use memory::{account_fields, seen, Entry, Fx, Location, Memory, Read};
use metrics::{ConflictKind, RoadOutcome, METRICS};
use scheduler::{Scheduler, Task};

/// Completed executions before considering a contention fallback.
const CONTENTION_SAMPLE: usize = 64;

fn too_much_replay(sample: usize, executions: usize, aborts: usize, blocked: usize) -> bool {
    // Blocked VM calls end before producing a write set. The normal abort
    // ratio misses this work. Require sustained validation failures too,
    // so one temporary estimate with many readers cannot force a fallback.
    executions >= sample
        && (aborts * 2 > executions || (aborts * 2 >= sample && blocked > executions))
}

/// The Block-STM engine.
#[derive(Debug, Clone, Copy)]
pub struct BlockStm {
    /// Worker threads, by default one per thread of the rayon pool
    /// [`BlockStm::default`] is called on.
    pub workers: NonZeroUsize,
    /// Blocks with fewer transactions run on [`Sequential`].
    pub min_txs: usize,
    /// Minimum declared gas for parallel work. The ordinary scheduler
    /// excludes the intrinsic 21,000 per transaction. Independent native
    /// payments count it because they avoid shared scheduling and validation.
    pub min_gas: u64,
    /// The interpreter transactions run on.
    pub interpreter: Interpreter,
}

/// The EVM implementation a [`BlockStm`] runs transactions on.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Interpreter {
    /// revm, falling back to [`Sequential`].
    #[default]
    Revm,
    /// `evm2`, falling back to [`Evm2Sequential`].
    Evm2,
}

impl Interpreter {
    /// The engine blocks run on when Block-STM does not pay off.
    fn sequential(self) -> &'static dyn Engine {
        match self {
            Interpreter::Revm => &Sequential,
            Interpreter::Evm2 => &Evm2Sequential,
        }
    }
}

impl Default for BlockStm {
    fn default() -> Self {
        Self {
            workers: NonZeroUsize::new(rayon::current_num_threads()).unwrap_or(NonZeroUsize::MIN),
            min_txs: 64,
            min_gas: 4_000_000,
            interpreter: Interpreter::Revm,
        }
    }
}

impl Engine for BlockStm {
    fn execute(
        &self,
        env: &Env,
        txs: &[DecodedTx],
        state: &dyn PreState,
        natives: &dyn Natives,
    ) -> Result<EngineOutput, EngineError> {
        if self.interpreter == Interpreter::Revm && axion_engine::needs_wide_engine(env, txs) {
            return Self {
                interpreter: Interpreter::Evm2,
                ..*self
            }
            .execute(env, txs, state, natives);
        }
        match self.speculate(env, txs, state, natives)? {
            Some(output) => Ok(output),
            None => self
                .interpreter
                .sequential()
                .execute(env, txs, state, natives),
        }
    }
}

impl BlockStm {
    fn parallel(&self, txs: &[DecodedTx]) -> bool {
        self.enough_work(txs, 21_000)
    }

    fn enough_work(&self, txs: &[DecodedTx], discount_per_tx: u64) -> bool {
        if self.workers.get() < 2 || txs.len() < self.min_txs.max(2) {
            return false;
        }
        let gas = txs
            .iter()
            .map(|tx| tx.gas_limit().saturating_sub(discount_per_tx))
            .fold(0u64, u64::saturating_add);
        gas >= self.min_gas
    }

    /// Try the specialised schedules and ordinary STM. A missing output
    /// requests a fresh sequential run against the original pre-state.
    fn speculate(
        &self,
        env: &Env,
        txs: &[DecodedTx],
        state: &dyn PreState,
        natives: &dyn Natives,
    ) -> Result<Option<EngineOutput>, EngineError> {
        if self.interpreter == Interpreter::Revm
            && txs.first().is_some_and(|tx| tx.input().is_empty())
            && self.enough_work(txs, 0)
        {
            if let Some(output) = self.independent_transfers(env, txs, state, natives)? {
                METRICS.record_attempted(RoadOutcome::Parallel, 0, [0; ConflictKind::ALL.len()]);
                return Ok(Some(output));
            }
        }
        let mut calls = contention::Calls::find(self, txs, natives);
        if let Some(plan) = &mut calls {
            match plan.run_prefix(env, txs, state, natives)? {
                PrefixRun::Complete(output) => {
                    METRICS.record_sequential();
                    return Ok(Some(output));
                }
                PrefixRun::Stopped(prefix) => {
                    let opening = prefix.outcomes.len();
                    if let Some(output) =
                        self.independent_calls(env, txs, state, natives, prefix, plan)?
                    {
                        METRICS
                            .verified_private
                            .fetch_add((txs.len() - opening) as u64, Relaxed);
                        METRICS.record_attempted(
                            RoadOutcome::Parallel,
                            0,
                            [0; ConflictKind::ALL.len()],
                        );
                        return Ok(Some(output));
                    }
                    METRICS.discarded_prefix.fetch_add(opening as u64, Relaxed);
                    if plan.retry_serially() {
                        // A failed balance prediction or recipient assignment
                        // may hide dependencies the STM seed would also miss.
                        METRICS.record_attempted(
                            RoadOutcome::Fallback,
                            0,
                            [0; ConflictKind::ALL.len()],
                        );
                        return Ok(None);
                    }
                }
                PrefixRun::Unavailable => {}
            }
        }
        self.speculate_observing(
            env,
            txs,
            state,
            natives,
            |block, distinct| {
                let workers = self.workers.get();
                match calls {
                    Some(plan) if distinct => plan.seed(block, workers),
                    _ => workers,
                }
            },
            |_| {},
        )
    }

    // Preparation gets the distinct-sender flag and returns the worker count.
    // A research observer sees one joined attempt with local counters. It runs
    // before finish can consume the read sets or repair a gas-limited suffix.
    fn speculate_observing(
        &self,
        env: &Env,
        txs: &[DecodedTx],
        state: &dyn PreState,
        natives: &dyn Natives,
        prepare: impl FnOnce(&mut Block<'_>, bool) -> usize,
        observe: impl FnOnce(&Block<'_>),
    ) -> Result<Option<EngineOutput>, EngineError> {
        if !self.parallel(txs) {
            METRICS.record_sequential();
            return Ok(None);
        }
        let mut block = Block::new(self.interpreter, env, txs, state, natives, txs.len())?;
        // A sender's next transaction reads the nonce its previous one writes.
        let mut last: HashMap<[u8; 20], usize, Fx> =
            HashMap::with_capacity_and_hasher(txs.len(), Fx::default());
        // Park successors before workers enter the VM. Keep the estimates
        // for other senders that may read the same account.
        let scheduler = &mut block.scheduler;
        block
            .memory
            .expect_writes(txs.iter().enumerate().filter_map(|(index, tx)| {
                let previous = last.insert(tx.sender, index)?;
                scheduler.park_sender(previous, index);
                Some((previous, Location::Account(Address::from(tx.sender))))
            }));
        // Optional hints have lower priority than all real sender edges.
        let workers = prepare(&mut block, last.len() == txs.len());
        rayon::scope(|scope| {
            for _ in 1..workers {
                scope.spawn(|_| block.work());
            }
            block.work();
        });
        let error = block.error.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(error) = error {
            block.defer_drop();
            return Err(error);
        }
        // Count locally in the hot loop and report once after all workers join.
        METRICS
            .stm_executions
            .fetch_add(block.executions.load(Relaxed) as u64, Relaxed);
        METRICS
            .stm_blocked
            .fetch_add(block.blocked.load(Relaxed) as u64, Relaxed);
        observe(&block);
        let aborts = block.aborts.load(Relaxed);
        let conflicts = block.conflicts.each_ref().map(|c| c.load(Relaxed));
        if block.contended.load(SeqCst) {
            block.defer_drop();
            METRICS.record_attempted(RoadOutcome::Fallback, aborts, conflicts);
            return Ok(None);
        }
        let output = block.finish()?;
        let outcome = if output.is_some() {
            RoadOutcome::Parallel
        } else {
            RoadOutcome::Fallback
        };
        METRICS.record_attempted(outcome, aborts, conflicts);
        Ok(output)
    }
}

/// One execution of one transaction.
struct Run {
    outcome: Outcome,
    reads: Vec<Read>,
}

impl Run {
    fn rejected(refusal: Refusal) -> Self {
        Run {
            outcome: Outcome::Rejected(refusal),
            reads: Vec::new(),
        }
    }
}

enum Stop {
    /// It read a location an unfinished lower transaction is rewriting.
    Blocked(usize),
    /// The block needs the sequential engine.
    Sequential,
    Fatal(EngineError),
}

/// Runs transactions of a [`Block`] against its memory.
trait Worker {
    /// Runs `tx` against the memory as seen from its position.
    fn execute(
        &mut self,
        block: &Block<'_>,
        tx: usize,
    ) -> Result<(Run, Vec<(Location, Entry)>), Stop>;
}

impl Worker for WorkerEvm<'_> {
    fn execute(
        &mut self,
        block: &Block<'_>,
        tx: usize,
    ) -> Result<(Run, Vec<(Location, Entry)>), Stop> {
        block.execute(self, tx)
    }
}

struct Block<'a> {
    interpreter: Interpreter,
    env: &'a Env,
    natives: &'a dyn Natives,
    txs: &'a [DecodedTx],
    pq_active: bool,
    memory: Memory<'a>,
    scheduler: Scheduler,
    runs: Vec<Mutex<Option<Run>>>,
    error: Mutex<Option<EngineError>>,
    executions: AtomicUsize,
    blocked: AtomicUsize,
    aborts: AtomicUsize,
    conflicts: [AtomicUsize; ConflictKind::ALL.len()],
    /// Conflicts exhausted the retry budget, or execution reached a case
    /// only the sequential engine handles.
    contended: AtomicBool,
}

impl<'a> Block<'a> {
    // The ordered publisher uses the same VM and memory without scheduling STM jobs.
    fn new(
        interpreter: Interpreter,
        env: &'a Env,
        txs: &'a [DecodedTx],
        state: &'a dyn PreState,
        natives: &'a dyn Natives,
        stm_jobs: usize,
    ) -> Result<Self, EngineError> {
        let pq_active =
            axion_evm_tx::pq_active(|slot| state.storage(axion_evm_tx::PQ_REGISTRY, slot))
                .map_err(EngineError::State)?;
        Ok(Self {
            interpreter,
            env,
            natives,
            txs,
            pq_active,
            memory: Memory::new(state, txs.len(), env.coinbase),
            scheduler: Scheduler::new(stm_jobs),
            runs: (0..stm_jobs).map(|_| Mutex::new(None)).collect(),
            error: Mutex::new(None),
            executions: AtomicUsize::new(0),
            blocked: AtomicUsize::new(0),
            aborts: AtomicUsize::new(0),
            conflicts: [const { AtomicUsize::new(0) }; ConflictKind::ALL.len()],
            contended: AtomicBool::new(false),
        })
    }

    fn with_worker<R>(&self, f: impl FnOnce(&mut dyn Worker) -> R) -> R {
        match self.interpreter {
            Interpreter::Revm => f(&mut self.evm()),
            Interpreter::Evm2 => evm2_vm::with_worker(self, f),
        }
    }

    fn work(&self) {
        self.with_worker(|worker| self.run(worker));
    }

    fn run(&self, worker: &mut dyn Worker) {
        let mut task = None;
        let mut idle = 0u32;
        while !self.scheduler.done() {
            task = match task {
                Some(Task::Execute(tx, incarnation)) => self.try_execute(worker, tx, incarnation),
                Some(Task::Validate(tx, incarnation)) => self.validate(tx, incarnation),
                None => {
                    let next = self.scheduler.next_task();
                    if next.is_some() {
                        idle = 0;
                    } else if idle < 128 {
                        idle += 1;
                        std::hint::spin_loop();
                    } else {
                        thread::yield_now();
                    }
                    next
                }
            };
        }
    }

    fn fail(&self, error: EngineError) {
        self.error
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get_or_insert(error);
        self.scheduler.halt();
    }

    fn try_execute(&self, worker: &mut dyn Worker, tx: usize, incarnation: usize) -> Option<Task> {
        loop {
            match worker.execute(self, tx) {
                Ok((run, writes)) => {
                    self.executions.fetch_add(1, SeqCst);
                    let wrote_new = self.memory.record(tx, writes);
                    *self.runs[tx].lock().unwrap_or_else(|e| e.into_inner()) = Some(run);
                    return self.scheduler.finish_execution(tx, incarnation, wrote_new);
                }
                Err(Stop::Blocked(blocking)) => {
                    self.blocked.fetch_add(1, Relaxed);
                    if self.scheduler.add_dependency(tx, blocking) {
                        return None;
                    }
                }
                Err(Stop::Sequential) => {
                    self.contended.store(true, SeqCst);
                    self.scheduler.halt();
                    return None;
                }
                Err(Stop::Fatal(error)) => {
                    self.fail(error);
                    return None;
                }
            }
        }
    }

    fn validate(&self, tx: usize, incarnation: usize) -> Option<Task> {
        let check = self.runs[tx]
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map_or(Ok(Some(None)), |run| {
                self.memory
                    .validate(tx, &run.reads)
                    .map(|conflict| conflict.map(Some))
            });
        let conflict = match check {
            Ok(conflict) => conflict,
            Err(error) => {
                self.fail(EngineError::State(error));
                return None;
            }
        };
        let aborted = conflict.is_some() && self.scheduler.try_validation_abort(tx, incarnation);
        if aborted {
            if let Some(Some(kind)) = conflict {
                self.conflicts[kind as usize].fetch_add(1, Relaxed);
            }
            self.memory.estimate(tx);
            let aborts = self.aborts.fetch_add(1, SeqCst) + 1;
            let executions = self.executions.load(SeqCst);
            if too_much_replay(
                CONTENTION_SAMPLE.min(self.txs.len()),
                executions,
                aborts,
                self.blocked.load(Relaxed),
            ) {
                self.contended.store(true, SeqCst);
                self.scheduler.halt();
            }
        }
        self.scheduler.finish_validation(tx, aborted)
    }

    /// A revm worker.
    fn evm(&self) -> WorkerEvm<'_> {
        self.evm_with_slots(())
    }

    fn evm_with_slots<S: SlotView>(&self, slots: S) -> WorkerEvm<'_, S> {
        let db = MemoryDb {
            slots,
            memory: &self.memory,
            env: self.env,
            tx: 0,
            reads: Vec::new(),
            codes: Codes::default(),
            cached_parent: None,
        };
        axion_engine::evm(self.env, db, self.natives)
    }

    pub(crate) fn check_live_authorization(
        &self,
        tx: usize,
        reads: &mut Vec<Read>,
    ) -> Result<Result<(), &'static str>, Stop> {
        if !self.pq_active {
            return Ok(Ok(()));
        }
        if !self.memory.registry_written_before(tx) {
            reads.push(Read::RegistryUnwritten);
            return Ok(Ok(()));
        }
        axion_evm_tx::live_authorization(
            &self.txs[tx],
            self.env.number,
            |slot, need_value| {
                if !need_value {
                    let written = self
                        .memory
                        .written_slot(axion_evm_tx::PQ_REGISTRY, slot, tx)?;
                    if written.is_none() {
                        reads.push(Read::UnwrittenSlot {
                            address: axion_evm_tx::PQ_REGISTRY,
                            slot,
                        });
                    }
                    Ok(written)
                } else {
                    let (value, from_pre) =
                        self.memory.storage(axion_evm_tx::PQ_REGISTRY, slot, tx)?;
                    reads.push(Read::Slot {
                        address: axion_evm_tx::PQ_REGISTRY,
                        slot,
                        value,
                        from_pre,
                    });
                    Ok(Some(value))
                }
            },
            |slot| {
                self.memory
                    .pre_storage(axion_evm_tx::PQ_REGISTRY, slot)
                    .map_err(MemoryError::State)
            },
        )
        .map_err(|error| match error {
            MemoryError::Blocked(blocking) => Stop::Blocked(blocking),
            MemoryError::State(error) => Stop::Fatal(EngineError::State(error)),
            MemoryError::BalanceOverflow => Stop::Sequential,
        })
    }

    fn execute<S: SlotView>(
        &self,
        evm: &mut WorkerEvm<'_, S>,
        tx: usize,
    ) -> Result<(Run, Vec<(Location, Entry)>), Stop> {
        let mut writes = Vec::new();
        let run = self.execute_into(evm, tx, &mut writes)?;
        Ok((run, writes))
    }

    /// Keep a private queue's write capacity across calls. Only a
    /// successful return makes the current transaction's writes usable.
    fn execute_into<S: SlotView>(
        &self,
        evm: &mut WorkerEvm<'_, S>,
        tx: usize,
        writes: &mut Vec<(Location, Entry)>,
    ) -> Result<Run, Stop> {
        writes.clear();
        let decoded = &self.txs[tx];
        if decoded.gas_limit() > self.env.gas_limit {
            return Ok(Run::rejected(Refusal::GasLimitReached));
        }
        let db = evm.ctx.journaled_state.db_mut();
        db.tx = tx;
        db.reads.clear();
        if let Err(reason) = self.check_live_authorization(tx, &mut db.reads)? {
            let reads = std::mem::take(&mut db.reads);
            return Ok(Run {
                outcome: Outcome::Rejected(Refusal::Unauthorized(reason)),
                reads,
            });
        }
        evm.precompiles.begin_tx(decoded);
        evm.ctx.set_tx(tx_env(decoded));
        // [`Block::writes`] credits the coinbase its tip.
        let mut handler = TxHandler::<_, EVMError<MemoryError, InvalidTransaction>, _>::new(
            decoded.surcharge(),
            false,
        );
        let result = handler.run(evm);
        let mut state = evm.finalize();
        evm.precompiles.restore_originals(&mut state);
        let reads = std::mem::take(&mut evm.ctx.journaled_state.db_mut().reads);
        match result {
            Ok(result) => {
                if matches!(
                    result,
                    revm::context::result::ExecutionResult::Halt {
                        reason: revm::context::result::HaltReason::OverflowPayment,
                        ..
                    }
                ) {
                    // A speculative read can observe a double-counted balance;
                    // let the sequential engine confirm whether it is real.
                    return Err(Stop::Sequential);
                }
                let fee = self.env.fee(decoded, result.tx_gas_used());
                if check_balances_conserved(
                    state.values().filter(|a| a.is_touched()).map(|a| {
                        let after = if a.is_selfdestructed() {
                            U256::ZERO
                        } else {
                            a.info.balance
                        };
                        (a.original_info().balance, after)
                    }),
                    fee,
                )
                .is_err()
                {
                    return Err(Stop::Sequential);
                }
                self.writes(state, fee, writes)?;
                let run = Run {
                    outcome: Outcome::Executed(result),
                    reads,
                };
                Ok(run)
            }
            Err(EVMError::Database(MemoryError::Blocked(blocking))) => Err(Stop::Blocked(blocking)),
            Err(EVMError::Database(MemoryError::State(error))) => {
                Err(Stop::Fatal(EngineError::State(error)))
            }
            Err(EVMError::Database(MemoryError::BalanceOverflow)) => Err(Stop::Sequential),
            Err(EVMError::Transaction(error)) => {
                let run = Run {
                    outcome: Outcome::Rejected(Refusal::Invalid(error)),
                    reads,
                };
                Ok(run)
            }
            Err(EVMError::Header(error)) => Err(Stop::Fatal(EVMError::Header(error).into())),
            Err(EVMError::Custom(error)) => {
                let error: EngineError = EVMError::Custom(error).into();
                if matches!(error, EngineError::BalanceOverflow) {
                    Err(Stop::Sequential)
                } else {
                    Err(Stop::Fatal(error))
                }
            }
            Err(EVMError::CustomAny(error)) => Err(Stop::Fatal(EVMError::CustomAny(error).into())),
        }
    }

    /// The writes of one transaction, with its `fee` credited to the coinbase.
    fn writes(
        &self,
        state: EvmState,
        fee: U256,
        writes: &mut Vec<(Location, Entry)>,
    ) -> Result<(), Stop> {
        let coinbase = self.env.coinbase;
        let mut credited = fee.is_zero();
        for (address, account) in state {
            if !account.is_touched() {
                continue;
            }
            if account.is_selfdestructed() {
                if address == coinbase && !credited {
                    // The sequential engine pays the tip into the destroyed
                    // account before it is cleared; let it decide.
                    return Err(Stop::Sequential);
                }
                writes.push((Location::Account(address), Entry::Account(None)));
                writes.push((Location::Reset(address), Entry::Reset));
                continue;
            }
            let created = account.is_created();
            if created {
                writes.push((Location::Reset(address), Entry::Reset));
            }
            let original = account.original_info();
            let mut info = account.info;
            if address == coinbase {
                info.balance = info.balance.checked_add(fee).ok_or(Stop::Sequential)?;
                credited = true;
            }
            if let Some(code) = new_code(&original, &info) {
                self.memory.add_code(info.code_hash, code.clone());
            }
            if created || address == coinbase || account_fields(&info) != account_fields(&original)
            {
                let info = (!info.is_empty()).then_some(info);
                writes.push((Location::Account(address), Entry::Account(info)));
            }
            for (slot, value) in account.storage {
                if created || value.is_changed() {
                    writes.push((
                        Location::Slot(address, slot),
                        Entry::Slot(value.present_value()),
                    ));
                }
            }
        }
        if !credited {
            writes.push((Location::Account(coinbase), Entry::Credit(fee)));
        }
        Ok(())
    }

    /// Applies the block gas pool in order. Transactions from the first one
    /// that no longer fits are re-run in order on the final prefix. `None`
    /// if the block needs the sequential engine.
    fn finish(mut self) -> Result<Option<EngineOutput>, EngineError> {
        let mut runs = std::mem::take(&mut self.runs)
            .into_par_iter()
            .map(|run| {
                let run = run.into_inner().unwrap_or_else(|e| e.into_inner());
                run.map(|run| run.outcome)
            })
            .collect::<Option<Vec<_>>>()
            .ok_or(EngineError::Invariant("a transaction never ran"))?;
        let mut remaining = self.env.gas_limit;
        let mut cut = None;
        let mut interrupted = axion_engine::InterruptedBatches::default();
        for (index, outcome) in runs.iter_mut().enumerate() {
            if let Some(reason) = interrupted.refusal(&self.txs[index]) {
                if matches!(outcome, Outcome::Executed(_)) {
                    cut = Some(index);
                    break;
                }
                *outcome = Outcome::Rejected(reason);
                continue;
            }
            let fits = self.txs[index].gas_limit() <= remaining;
            match outcome {
                Outcome::Executed(_) if !fits => {
                    cut = Some(index);
                    break;
                }
                Outcome::Executed(result) => {
                    remaining = remaining.saturating_sub(result.tx_gas_used());
                }
                // The sequential engine checks the block gas before the nonce
                // and the balance.
                Outcome::Rejected(refusal) => {
                    interrupted.reject(&self.txs[index]);
                    if !fits {
                        *refusal = Refusal::GasLimitReached;
                    }
                }
            }
        }
        if let Some(cut) = cut {
            for tx in cut..self.txs.len() {
                self.memory.record(tx, Vec::new());
            }
            let rerun = self.with_worker(|worker| {
                self.rerun(worker, &mut runs, cut, remaining, &mut interrupted)
            })?;
            if !rerun {
                return Ok(None);
            }
        }
        let changes = self.memory.changes()?;
        self.defer_drop();
        Ok(Some(EngineOutput {
            outcomes: runs,
            changes,
        }))
    }

    /// Moves owned multi-version memory and run buffers onto a bounded
    /// background drop thread so freeing them does not stall the next road.
    fn defer_drop(mut self) {
        let garbage = (
            self.memory.take_garbage(),
            std::mem::take(&mut self.runs),
            self.scheduler,
        );
        drop_apart(garbage);
    }
}

/// Drops `value` on a bounded background thread so freeing one road's
/// multi-version state does not hold up the next road. Drops in place while
/// that thread is behind.
fn drop_apart<T: Send + 'static>(value: T) {
    const DROPS_AHEAD: usize = 1;
    static DROPS: std::sync::OnceLock<std::sync::mpsc::SyncSender<Box<dyn Send>>> =
        std::sync::OnceLock::new();
    let drops = DROPS.get_or_init(|| {
        let (drops, dropped) = std::sync::mpsc::sync_channel(DROPS_AHEAD);
        let _ = thread::Builder::new()
            .name("blockstm-drop".into())
            .spawn(move || dropped.into_iter().for_each(drop));
        drops
    });
    let _ = drops.try_send(Box::new(value));
}

impl Block<'_> {
    /// Re-runs the transactions from `cut` in order, with `remaining` block
    /// gas. False if the block needs the sequential engine.
    fn rerun(
        &self,
        worker: &mut dyn Worker,
        runs: &mut [Outcome],
        cut: usize,
        mut remaining: u64,
        interrupted: &mut axion_engine::InterruptedBatches,
    ) -> Result<bool, EngineError> {
        for (tx, outcome) in runs.iter_mut().enumerate().skip(cut) {
            let run = if let Some(reason) = interrupted.refusal(&self.txs[tx]) {
                Ok((Run::rejected(reason), Vec::new()))
            } else if self.txs[tx].gas_limit() > remaining {
                Ok((Run::rejected(Refusal::GasLimitReached), Vec::new()))
            } else {
                worker.execute(self, tx)
            };
            let (run, writes) = match run {
                Ok(executed) => executed,
                Err(Stop::Sequential) => return Ok(false),
                Err(Stop::Blocked(_)) => {
                    return Err(EngineError::Invariant("blocked after scheduling"))
                }
                Err(Stop::Fatal(error)) => return Err(error),
            };
            self.memory.record(tx, writes);
            if let Outcome::Executed(result) = &run.outcome {
                remaining = remaining.saturating_sub(result.tx_gas_used());
            } else {
                interrupted.reject(&self.txs[tx]);
            }
            *outcome = run.outcome;
        }
        Ok(true)
    }
}

/// The code `info` holds when it differs from `original`'s, as after a
/// creation or an EIP-7702 delegation. Other code is already readable.
fn new_code<'a>(original: &AccountInfo, info: &'a AccountInfo) -> Option<&'a Bytecode> {
    info.code
        .as_ref()
        .filter(|code| info.code_hash != original.code_hash && !code.is_empty())
}

#[derive(Debug)]
enum MemoryError {
    Blocked(usize),
    State(StateReadError),
    BalanceOverflow,
}

impl fmt::Display for MemoryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Blocked(tx) => write!(f, "blocked on transaction {tx}"),
            Self::State(error) => error.fmt(f),
            Self::BalanceOverflow => f.write_str("balance credit exceeds 2^256 - 1 wei"),
        }
    }
}

impl std::error::Error for MemoryError {}

impl revm::database_interface::DBErrorMarker for MemoryError {}

type WorkerEvm<'a, S = ()> = axion_engine::NativeEvm<'a, MemoryDb<'a, S>>;

/// The normal worker always uses shared multi-version storage. A private
/// worker can substitute its own slot view without changing VM semantics.
trait SlotView {
    // The usual worker must log every slot. A private implementation
    // may already have an exact record of a read in its ownership map.
    fn tracks(&self, _address: Address) -> bool {
        false
    }

    fn load(
        &mut self,
        memory: &Memory<'_>,
        tx: usize,
        address: Address,
        slot: U256,
    ) -> Result<(U256, bool), MemoryError>;
}

impl SlotView for () {
    fn load(
        &mut self,
        memory: &Memory<'_>,
        tx: usize,
        address: Address,
        slot: U256,
    ) -> Result<(U256, bool), MemoryError> {
        memory.storage(address, slot, tx)
    }
}

/// The view of one transaction: memory below its index, plus its reads.
struct MemoryDb<'a, S> {
    slots: S,
    memory: &'a Memory<'a>,
    env: &'a Env,
    tx: usize,
    reads: Vec<Read>,
    /// This worker's code, for the whole block.
    codes: Codes,
    /// One contract or payment target from the immutable parent. Preserve
    /// absence separately from an account whose balance is zero.
    cached_parent: Option<(Address, Option<AccountInfo>)>,
}

impl<S: SlotView> Database for MemoryDb<'_, S> {
    type Error = MemoryError;

    fn basic(&mut self, address: Address) -> Result<Option<AccountInfo>, MemoryError> {
        if let Some((key, info)) = &self.cached_parent {
            if *key == address && self.memory.reads_parent(address, self.tx)? {
                self.reads.push(Read::Account {
                    address,
                    seen: seen(info),
                    from_pre: true,
                });
                return Ok(info.clone());
            }
        }
        let (mut info, from_pre) = self.memory.account(address, self.tx)?;
        self.reads.push(Read::Account {
            address,
            seen: seen(&info),
            from_pre,
        });
        if let Some(info) = info.as_mut().filter(|info| info.code_hash != KECCAK_EMPTY) {
            let (memory, hash, code) = (self.memory, info.code_hash, info.code.take());
            info.code = Some(
                self.codes
                    .get(hash, || code.map_or_else(|| memory.code_by_hash(hash), Ok))
                    .map_err(MemoryError::State)?,
            );
            if from_pre {
                self.cached_parent = Some((address, Some(info.clone())));
            }
        }
        Ok(info)
    }

    fn code_by_hash(&mut self, code_hash: B256) -> Result<Bytecode, MemoryError> {
        let memory = self.memory;
        self.codes
            .get(code_hash, || memory.code_by_hash(code_hash))
            .map_err(MemoryError::State)
    }

    fn storage(
        &mut self,
        address: Address,
        index: StorageKey,
    ) -> Result<StorageValue, MemoryError> {
        let (value, from_pre) = self.slots.load(self.memory, self.tx, address, index)?;
        if !self.slots.tracks(address) {
            self.reads.push(Read::Slot {
                address,
                slot: index,
                value,
                from_pre,
            });
        }
        Ok(value)
    }

    fn block_hash(&mut self, number: u64) -> Result<B256, MemoryError> {
        let env = self.env;
        env.block_hash(number, |slot| {
            self.storage(axion_engine::HISTORY_STORAGE_ADDRESS, slot)
        })
    }
}

#[cfg(test)]
mod tests {
    mod contention;
    use super::*;
    use alloy_consensus::{SignableTransaction, TxEip1559, TxEnvelope};
    use alloy_eips::eip2718::Encodable2718;
    use alloy_primitives::{keccak256, Bytes, Signature, TxKind, B256};
    use axion_engine::NoNatives;
    use axion_executor::{decode_block, ChainSpec, FlatState, ForkSchedule};
    use axion_state_layout::{balance_key, code_hash_key, code_key, flat, nonce_key};
    use k256::ecdsa::SigningKey;

    #[test]
    fn independent_transfers_run_in_parallel_on_both_interpreters() {
        check_transfers(&[(0, true)]);
    }

    #[test]
    fn interleaved_senders_continue_after_a_stale_nonce() {
        check_transfers(&[(0, true), (0, false), (1, true), (2, true)]);
    }

    fn transfer_fixture(
        senders: usize,
        nonces: &[u64],
        customize: impl Fn(usize, &mut TxEip1559),
    ) -> (Env, Vec<DecodedTx>, FlatState) {
        let chain = ChainSpec {
            chain_id: 713_715,
            forks: ForkSchedule::AMSTERDAM_AT_GENESIS,
            h_batch: Some(0),
        };
        let keys = (1..=senders as u8).map(|i| SigningKey::from_slice(&[i; 32]).expect("key"));
        let mut writes = Vec::new();
        let mut rounds = vec![Vec::new(); nonces.len()];
        for (i, key) in keys.enumerate() {
            let point = key.verifying_key().to_encoded_point(false);
            let sender = Address::from_slice(&keccak256(&point.as_bytes()[1..])[12..]);
            writes.push(flat::Write {
                key: balance_key(&sender.into()).to_vec(),
                value: Some(U256::from(10u64.pow(18)).to_be_bytes::<32>().to_vec()),
            });
            for (round, &nonce) in rounds.iter_mut().zip(nonces) {
                let mut tx = TxEip1559 {
                    chain_id: chain.chain_id,
                    nonce,
                    max_priority_fee_per_gas: 1,
                    max_fee_per_gas: 8,
                    gas_limit: 21_000,
                    to: TxKind::Call(Address::repeat_byte(0x90u8.wrapping_add(i as u8))),
                    value: U256::from(1),
                    ..Default::default()
                };
                customize(i, &mut tx);
                let (sig, recid) = key
                    .sign_prehash_recoverable(tx.signature_hash().as_slice())
                    .expect("signature");
                let signature = Signature::from_bytes_and_parity(&sig.to_bytes(), recid.is_y_odd());
                let mut encoded = Vec::new();
                TxEnvelope::Eip1559(tx.into_signed(signature)).encode_2718(&mut encoded);
                round.push(encoded);
            }
        }
        let raw: Vec<_> = rounds.into_iter().flatten().collect();
        let mut state = FlatState::new();
        state.apply(0, &writes).expect("pre-state");
        let txs = decode_block(&raw, &chain).txs;
        let env = Env {
            chain_id: chain.chain_id,
            spec: chain.spec_at(0),
            number: 5,
            timestamp: 1_700_000_000,
            time_nanos: 1_700_000_000_000_000_000,
            gas_limit: 30_000_000,
            coinbase: Address::repeat_byte(0xcb),
            base_fee: U256::from(7),
            prevrandao: B256::repeat_byte(1),
            parent_hash: B256::repeat_byte(2),
            epoch: None,
            closing_epoch: None,
        };
        assert_eq!(txs.len(), senders * nonces.len());
        (env, txs, state)
    }

    #[test]
    fn reusing_worker_writes_clears_the_previous_call_even_on_refusal() {
        let (mut env, txs, state) = transfer_fixture(3, &[0], |i, tx| {
            if i == 1 {
                tx.gas_limit = 100_000;
            }
        });
        env.gas_limit = 80_000;
        let block = Block::new(Interpreter::Revm, &env, &txs, &state, &NoNatives, 0).unwrap();
        let mut evm = block.evm();
        let mut writes = Vec::new();
        let first = block.execute_into(&mut evm, 0, &mut writes).ok().unwrap();
        assert!(matches!(first.outcome, Outcome::Executed(_)));
        assert!(!writes.is_empty());
        let capacity = writes.capacity();

        // Leave the first call's writes in the buffer deliberately.
        let refused = block.execute_into(&mut evm, 1, &mut writes).ok().unwrap();
        assert!(matches!(
            refused.outcome,
            Outcome::Rejected(Refusal::GasLimitReached)
        ));
        assert!(writes.is_empty());
        assert_eq!(writes.capacity(), capacity);

        let last = block.execute_into(&mut evm, 2, &mut writes).ok().unwrap();
        assert!(matches!(last.outcome, Outcome::Executed(_)));
        assert_eq!(writes.capacity(), capacity);
        let owns = |sender| {
            writes
                .iter()
                .any(|(key, _)| matches!(key, Location::Account(a) if *a == Address::from(sender)))
        };
        assert!(owns(txs[2].sender));
        assert!(!owns(txs[0].sender));
    }

    /// Each round gives the submitted nonce and whether it should succeed.
    fn check_transfers(cases: &[(u64, bool)]) {
        const SENDERS: usize = 8;
        let nonces: Vec<_> = cases.iter().map(|&(nonce, _)| nonce).collect();
        let (env, txs, state) = transfer_fixture(SENDERS, &nonces, |_, _| {});
        for interpreter in [Interpreter::Revm, Interpreter::Evm2] {
            let engine = BlockStm {
                workers: NonZeroUsize::new(4).expect("workers"),
                min_txs: 0,
                min_gas: 0,
                interpreter,
            };
            // Exercise the scheduler even when every payment is independent.
            let parallel = engine
                .speculate_observing(
                    &env,
                    &txs,
                    &state,
                    &NoNatives,
                    |_, _| engine.workers.get(),
                    |_| {},
                )
                .expect("execute")
                .unwrap_or_else(|| panic!("{interpreter:?} fell back to sequential"));
            let sequential = interpreter
                .sequential()
                .execute(&env, &txs, &state, &NoNatives)
                .expect("sequential");
            assert_eq!(parallel.outcomes, sequential.outcomes, "{interpreter:?}");
            assert_eq!(parallel.outcomes.len(), cases.len() * SENDERS);
            let (rounds, _) = parallel.outcomes.as_chunks::<SENDERS>();
            for (round, &(_, succeeds)) in rounds.iter().zip(cases) {
                for outcome in round {
                    match outcome {
                        Outcome::Executed(result) => assert!(succeeds && result.is_success()),
                        Outcome::Rejected(reason) => {
                            assert!(!succeeds);
                            assert_eq!(reason.reason(), axion_engine::Rejection::NonceTooLow);
                        }
                    }
                }
            }
            for tx in &txs[..SENDERS] {
                let sender = Address::from(tx.sender);
                assert_eq!(parallel.changes[&sender], sequential.changes[&sender]);
            }
        }
    }

    #[test]
    fn replay_budget_requires_a_sample_and_sustained_aborts() {
        let n = CONTENTION_SAMPLE;
        // Even a long stall on an estimate is insufficient by itself.
        assert!(!too_much_replay(n, n - 1, n / 2, n * 10));
        assert!(!too_much_replay(n, n, 0, n * 10));
        assert!(!too_much_replay(n, n, n / 2 - 1, n * 10));
        // A majority of blocked attempts can bring the fallback forward.
        assert!(!too_much_replay(n, 2 * n, n / 2, 2 * n));
        assert!(too_much_replay(n, 2 * n, n / 2, 2 * n + 1));
        // Keep the original strict majority rule without any blocked calls.
        assert!(!too_much_replay(n, n, n / 2, 0));
        assert!(too_much_replay(n, n, n / 2 + 1, 0));
    }

    #[test]
    fn independent_payments_count_intrinsic_gas_only_for_independent_senders() {
        let (env, txs, state) = transfer_fixture(191, &[0], |i, tx| {
            tx.to = TxKind::Call(Address::repeat_byte(1 + i as u8));
        });
        let engine = BlockStm {
            workers: NonZeroUsize::new(4).expect("workers"),
            ..BlockStm::default()
        };
        let run = |engine: BlockStm, txs: &[DecodedTx]| {
            engine
                .speculate(&env, txs, &state, &NoNatives)
                .expect("execute")
        };
        // 190 payments declare 3,990,000 gas and 191 declare 4,011,000.
        assert!(!engine.parallel(&txs));
        assert!(run(engine, &txs[..190]).is_none());
        let paid = run(engine, &txs).expect("independent payments");
        let expected = Sequential
            .execute(&env, &txs, &state, &NoNatives)
            .expect("sequential");
        assert_eq!(paid.outcomes, expected.outcomes);
        assert_eq!(paid.changes, expected.changes);
        for limited in [
            BlockStm {
                workers: NonZeroUsize::MIN,
                ..engine
            },
            BlockStm {
                min_txs: 192,
                ..engine
            },
            BlockStm {
                min_gas: 4_011_001,
                ..engine
            },
            BlockStm {
                interpreter: Interpreter::Evm2,
                ..engine
            },
        ] {
            assert!(run(limited, &txs).is_none());
        }
        let mut linked = txs;
        linked[190] = linked[0].clone();
        assert!(run(engine, &linked).is_none());
    }

    #[test]
    fn independent_payments_match_stm_at_the_last_gas_limit() {
        // Two full chunks and a final transaction with exactly its declared
        // gas left. Earlier payments consume less than their declared caps.
        let (mut env, txs, state) = transfer_fixture(65, &[0], |i, tx| {
            tx.gas_limit = 200_000;
            tx.value = U256::from(i % 2);
            tx.max_priority_fee_per_gas = (i % 3) as u128 + 1;
            tx.max_fee_per_gas = 10;
        });
        // The default coinbase is itself one of this fixture's 65 payees.
        env.coinbase = Address::repeat_byte(0x71);
        env.gas_limit = 64 * 21_000 + 200_000;
        let engine = BlockStm {
            workers: NonZeroUsize::new(4).expect("workers"),
            ..BlockStm::default()
        };
        let direct = engine
            .independent_transfers(&env, &txs, &state, &NoNatives)
            .expect("execute")
            .expect("disjoint payments");
        let stm = |env: &Env| {
            engine
                .speculate_observing(
                    env,
                    &txs,
                    &state,
                    &NoNatives,
                    |_, _| engine.workers.get(),
                    |_| {},
                )
                .expect("execute")
                .expect("parallel STM")
        };
        assert_eq!(direct, stm(&env));
        let mut fees = U256::ZERO;
        for (i, tx) in txs.iter().enumerate() {
            let fee = U256::from(21_000 * (8 + i % 3));
            fees += fee;
            let sender = direct.changes[&Address::from(tx.sender)]
                .info
                .as_ref()
                .unwrap();
            assert_eq!(sender.nonce, 1);
            assert_eq!(sender.balance, U256::from(10u64.pow(18)) - fee - tx.value());
            let recipient = direct.changes.get(&Address::from(tx.to().unwrap()));
            let credited = recipient
                .and_then(|c| c.info.as_ref())
                .map_or(U256::ZERO, |info| info.balance);
            assert_eq!(credited, tx.value());
        }
        assert_eq!(
            direct.changes[&env.coinbase].info.as_ref().unwrap().balance,
            fees
        );

        env.gas_limit -= 1;
        assert!(engine
            .independent_transfers(&env, &txs, &state, &NoNatives)
            .expect("execute")
            .is_none());
        let fallback = engine
            .execute(&env, &txs, &state, &NoNatives)
            .expect("fallback");
        assert_eq!(
            fallback.outcomes.last(),
            Some(&Outcome::Rejected(Refusal::GasLimitReached))
        );
        assert_eq!(fallback, stm(&env));
    }

    #[test]
    fn independent_payments_check_accumulated_coinbase_credit() {
        let (env, txs, mut state) = transfer_fixture(2, &[0], |_, _| {});
        let balance = U256::MAX - env.fee(&txs[0], 21_000);
        state
            .apply(
                1,
                &[flat::Write {
                    key: balance_key(&env.coinbase.into_array()).to_vec(),
                    value: Some(balance.to_be_bytes::<32>().to_vec()),
                }],
            )
            .expect("fund coinbase");
        let engine = BlockStm::default();
        let first = engine
            .independent_transfers(&env, &txs[..1], &state, &NoNatives)
            .expect("exact fit")
            .expect("independent");
        assert_eq!(
            first.changes[&env.coinbase].info.as_ref().unwrap().balance,
            U256::MAX
        );
        assert!(matches!(
            engine.independent_transfers(&env, &txs, &state, &NoNatives),
            Err(EngineError::BalanceOverflow)
        ));
        // A fee from a suffix that cannot fit must not cause an overflow.
        let limited = Env {
            gas_limit: 21_000,
            ..env
        };
        assert!(engine
            .independent_transfers(&limited, &txs, &state, &NoNatives)
            .expect("discard the speculative credit")
            .is_none());
    }

    #[test]
    fn independent_payments_preserve_fee_collector_code() {
        let (env, txs, mut state) = transfer_fixture(2, &[0], |_, _| {});
        let payee = env.coinbase.into_array();
        let code = [0x60, 0x00, 0x00];
        state
            .apply(
                1,
                &[
                    flat::Write {
                        key: code_key(&payee).to_vec(),
                        value: Some(code.to_vec()),
                    },
                    flat::Write {
                        key: code_hash_key(&payee).to_vec(),
                        value: Some(keccak256(code).to_vec()),
                    },
                ],
            )
            .expect("collector code");
        let paid = BlockStm::default()
            .independent_transfers(&env, &txs, &state, &NoNatives)
            .expect("execute")
            .expect("independent");
        let info = paid.changes[&env.coinbase].info.as_ref().unwrap();
        assert_eq!(info.code_hash, keccak256(code));
        assert_eq!(info.code.as_ref().unwrap().original_bytes().as_ref(), code);
    }

    #[test]
    fn independent_payments_do_not_retry_an_execution_read_error() {
        struct Flaky {
            state: FlatState,
            address: Address,
            fail: AtomicBool,
        }
        impl PreState for Flaky {
            fn account(&self, address: Address) -> Result<Option<AccountInfo>, StateReadError> {
                if address == self.address && self.fail.swap(false, Relaxed) {
                    return Err(StateReadError::new("one-shot read failure"));
                }
                self.state.account(address)
            }
            fn storage(&self, address: Address, slot: U256) -> Result<U256, StateReadError> {
                PreState::storage(&self.state, address, slot)
            }
            fn code_by_hash(&self, hash: B256) -> Result<Bytecode, StateReadError> {
                PreState::code_by_hash(&self.state, hash)
            }
        }
        let (env, txs, state) = transfer_fixture(2, &[0], |_, _| {});
        let flaky = Flaky {
            state,
            address: Address::from(txs[1].sender),
            fail: AtomicBool::new(true),
        };
        let engine = BlockStm {
            min_gas: 0,
            min_txs: 2,
            workers: NonZeroUsize::new(2).unwrap(),
            ..BlockStm::default()
        };
        assert!(matches!(
            engine.execute(&env, &txs, &flaky, &NoNatives),
            Err(EngineError::State(_))
        ));
        assert!(!flaky.fail.load(Relaxed));
    }

    #[test]
    fn independent_payments_combine_shared_recipients_across_chunks() {
        let fresh = Address::repeat_byte(0x90);
        let funded = Address::repeat_byte(0x91);
        // Both recipients appear in all three chunks. The first call to
        // the new account sends nothing and the last call credits it.
        let (env, txs, mut state) = transfer_fixture(66, &[0], |i, tx| {
            let (to, amount) = match i % 3 {
                0 => (fresh, 0u64),
                1 => (fresh, 1),
                _ => (funded, 7),
            };
            tx.to = TxKind::Call(to);
            tx.value = U256::from(amount);
        });
        state
            .apply(
                1,
                &[
                    flat::Write {
                        key: balance_key(&funded.into_array()).to_vec(),
                        value: Some(U256::from(41).to_be_bytes::<32>().to_vec()),
                    },
                    flat::Write {
                        key: nonce_key(&funded.into_array()).to_vec(),
                        value: Some(5u64.to_be_bytes().to_vec()),
                    },
                ],
            )
            .expect("fund recipient");
        let engine = BlockStm {
            workers: NonZeroUsize::new(4).unwrap(),
            ..BlockStm::default()
        };
        let paid = engine
            .independent_transfers(&env, &txs, &state, &NoNatives)
            .expect("execute")
            .expect("shared recipients");
        let expected = Sequential
            .execute(&env, &txs, &state, &NoNatives)
            .expect("sequential");
        assert_eq!(paid, expected);
        let new_account = paid.changes[&fresh].info.as_ref().unwrap();
        assert_eq!(new_account.balance, U256::from(22));
        assert_eq!(new_account.nonce, 0);
        let existing = paid.changes[&funded].info.as_ref().unwrap();
        assert_eq!(existing.balance, U256::from(41 + 22 * 7));
        assert_eq!(existing.nonce, 5);
    }

    #[test]
    fn independent_payments_defer_shared_recipient_overflow() {
        let to = Address::repeat_byte(0x90);
        let (env, txs, mut state) = transfer_fixture(33, &[0], |_, tx| {
            tx.to = TxKind::Call(to);
        });
        // Each payment fits against the parent. Only the combined credit
        // from the second chunk crosses the limit.
        let balance = U256::MAX - U256::from(32);
        state
            .apply(
                1,
                &[flat::Write {
                    key: balance_key(&to.into_array()).to_vec(),
                    value: Some(balance.to_be_bytes::<32>().to_vec()),
                }],
            )
            .expect("fund recipient");
        let engine = BlockStm {
            workers: NonZeroUsize::new(4).unwrap(),
            min_txs: 2,
            min_gas: 0,
            ..BlockStm::default()
        };
        let run = |txs: &[DecodedTx]| {
            engine
                .independent_transfers(&env, txs, &state, &NoNatives)
                .expect("execute")
        };
        let exact = run(&txs[..32]).expect("exact fit");
        assert_eq!(exact.changes[&to].info.as_ref().unwrap().balance, U256::MAX);
        assert!(run(&txs).is_none());
        for result in [
            engine.execute(&env, &txs, &state, &NoNatives),
            Sequential.execute(&env, &txs, &state, &NoNatives),
        ] {
            assert!(matches!(result, Err(EngineError::BalanceOverflow)));
        }
    }

    #[test]
    fn independent_payments_decline_ambiguous_endpoints_and_rejections() {
        let engine = BlockStm::default();
        let decline = |env: &Env, txs: &[DecodedTx], state: &FlatState| {
            assert!(engine
                .independent_transfers(env, txs, state, &NoNatives)
                .expect("execute")
                .is_none());
        };
        let (env, txs, state) = transfer_fixture(2, &[1], |_, _| {});
        decline(&env, &txs, &state);
        // A payee who also spends in this road invalidates independence,
        // whichever of those two transactions comes first.
        for i in [0, 1] {
            let other = Address::from(txs[1 - i].sender);
            let (env, linked, state) = transfer_fixture(2, &[0], |j, tx| {
                if i == j {
                    tx.to = TxKind::Call(other);
                }
            });
            decline(&env, &linked, &state);
        }
        let (env, repeated, state) = transfer_fixture(1, &[0, 1], |_, tx| {
            tx.to = TxKind::Call(Address::repeat_byte(0x80 + tx.nonce as u8));
        });
        decline(&env, &repeated, &state);
        let (env, txs, mut state) = transfer_fixture(2, &[0], |_, _| {});
        let to = txs[1].to().unwrap();
        for coinbase in [txs[1].sender, to] {
            decline(
                &Env {
                    coinbase: Address::from(coinbase),
                    ..env
                },
                &txs,
                &state,
            );
        }
        // The shared address is eligible until it has code, even STOP.
        let (_, shared, _) = transfer_fixture(2, &[0], |_, tx| {
            tx.to = TxKind::Call(Address::from(to));
        });
        let paid = engine
            .independent_transfers(&env, &shared, &state, &NoNatives)
            .expect("execute")
            .expect("shared recipient");
        assert_eq!(
            paid,
            Sequential
                .execute(&env, &shared, &state, &NoNatives)
                .unwrap()
        );
        let code = [0x00];
        state
            .apply(
                1,
                &[flat::Write {
                    key: code_key(&to).to_vec(),
                    value: Some(code.to_vec()),
                }],
            )
            .expect("code without an account hash");
        decline(&env, &txs, &state);
        decline(&env, &shared, &state);
        state
            .apply(
                2,
                &[flat::Write {
                    key: code_hash_key(&to).to_vec(),
                    value: Some(keccak256(code).to_vec()),
                }],
            )
            .expect("callee code");
        decline(&env, &txs, &state);
        decline(&env, &shared, &state);
    }

    #[test]
    fn shared_payee_loads_once_per_worker_chunk_even_when_absent() {
        struct Count<'a>(&'a FlatState, Address, AtomicUsize);
        impl PreState for Count<'_> {
            fn account(&self, address: Address) -> Result<Option<AccountInfo>, StateReadError> {
                if address == self.1 {
                    self.2.fetch_add(1, Relaxed);
                }
                self.0.account(address)
            }
            fn storage(&self, address: Address, slot: U256) -> Result<U256, StateReadError> {
                PreState::storage(self.0, address, slot)
            }
            fn code_by_hash(&self, hash: B256) -> Result<Bytecode, StateReadError> {
                PreState::code_by_hash(self.0, hash)
            }
        }
        let to = Address::repeat_byte(0x90);
        let (env, txs, state) = transfer_fixture(65, &[0], |_, tx| tx.to = TxKind::Call(to));
        let parent = Count(&state, to, AtomicUsize::new(0));
        let engine = BlockStm {
            workers: NonZeroUsize::new(4).unwrap(),
            ..BlockStm::default()
        };
        let paid = engine
            .independent_transfers(&env, &txs, &parent, &NoNatives)
            .unwrap()
            .unwrap();
        assert_eq!(parent.2.load(Relaxed), 3);
        assert_eq!(
            paid,
            Sequential.execute(&env, &txs, &state, &NoNatives).unwrap()
        );
    }

    #[test]
    fn worker_reuses_parent_contract_only_while_its_read_is_valid() {
        struct Parent {
            reads: AtomicUsize,
            code: Bytecode,
        }
        impl PreState for Parent {
            fn account(&self, _: Address) -> Result<Option<AccountInfo>, StateReadError> {
                self.reads.fetch_add(1, Relaxed);
                Ok(Some(AccountInfo::default().with_code(self.code.clone())))
            }
            fn storage(&self, _: Address, _: U256) -> Result<U256, StateReadError> {
                Ok(U256::ZERO)
            }
            fn code_by_hash(&self, hash: B256) -> Result<Bytecode, StateReadError> {
                assert_eq!(hash, self.code.hash_slow());
                Ok(self.code.clone())
            }
        }
        let parent = Parent {
            reads: AtomicUsize::new(0),
            code: Bytecode::new_legacy(Bytes::from_static(&[0x60, 0x00, 0x00])),
        };
        let (env, txs, _) = transfer_fixture(3, &[0], |_, _| {});
        let block = Block::new(Interpreter::Revm, &env, &txs, &parent, &NoNatives, 0).unwrap();
        let mut evm = block.evm();
        let db = evm.ctx.journaled_state.db_mut();
        let address = Address::repeat_byte(0x90);
        db.tx = 1;
        let first = db.basic(address).unwrap().unwrap();
        db.tx = 2;
        db.reads.clear();
        let cached = db.basic(address).unwrap().unwrap();
        assert_eq!(parent.reads.load(Relaxed), 1);
        assert_eq!(cached.code.as_ref(), Some(&parent.code));
        assert_eq!(
            db.reads,
            [Read::Account {
                address,
                seen: Some(account_fields(&first)),
                from_pre: true,
            }]
        );
        assert_eq!(block.memory.validate(2, &db.reads).unwrap(), None);

        // A lower transaction publishes after the cache hit. Validation
        // must fail and the retry must see the writer, then its estimate.
        let updated = AccountInfo {
            balance: U256::from(9),
            ..first.clone()
        };
        block.memory.record(
            1,
            vec![(
                Location::Account(address),
                Entry::Account(Some(updated.clone())),
            )],
        );
        assert_eq!(
            block.memory.validate(2, &db.reads).unwrap(),
            Some(ConflictKind::Account)
        );
        db.reads.clear();
        assert_eq!(db.basic(address).unwrap(), Some(updated));
        assert!(matches!(
            db.reads.as_slice(),
            [Read::Account {
                from_pre: false,
                ..
            }]
        ));
        block.memory.estimate(1);
        assert!(matches!(db.basic(address), Err(MemoryError::Blocked(1))));
        db.tx = 1;
        assert_eq!(db.basic(address).unwrap(), Some(first));
        assert_eq!(parent.reads.load(Relaxed), 1);

        // The coinbase also has code, but its balance includes pending fees.
        db.tx = 2;
        let coinbase = env.coinbase;
        assert_eq!(db.basic(coinbase).unwrap().unwrap().balance, U256::ZERO);
        block.memory.record(
            0,
            vec![(Location::Account(coinbase), Entry::Credit(U256::ONE))],
        );
        assert_eq!(db.basic(coinbase).unwrap().unwrap().balance, U256::ONE);
        assert_eq!(parent.reads.load(Relaxed), 3);
        assert!(db
            .cached_parent
            .as_ref()
            .is_none_or(|(key, _)| *key != coinbase));
    }

    #[test]
    fn new_code_only_when_code_hash_changes() {
        let contract = Bytecode::new_legacy(Bytes::from_static(&[0x60, 0x00, 0x00]));
        let created = AccountInfo::default().with_code(contract.clone());
        let eoa = AccountInfo {
            nonce: 1,
            ..AccountInfo::default()
        };
        let delegation = Bytecode::new_eip7702(Address::repeat_byte(0x11));
        let delegated = eoa.clone().with_code(delegation.clone());
        assert_eq!(new_code(&AccountInfo::default(), &created), Some(&contract));
        assert_eq!(new_code(&eoa, &delegated), Some(&delegation));
        let called = AccountInfo {
            balance: U256::from(1),
            ..created.clone()
        };
        assert_eq!(new_code(&created, &called), None);
        assert_eq!(new_code(&delegated, &delegated), None);
        assert_eq!(new_code(&eoa, &eoa), None);
    }
}
