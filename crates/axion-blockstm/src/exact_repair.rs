//! A bounded speculative window with one ordered publisher. No worker publishes
//! tentative writes. Only the publisher can validate, repair or replace a run.

use std::collections::HashSet;
use std::hash::BuildHasher;
use std::sync::Mutex;
use std::time::Instant;

use alloy_primitives::{keccak256, Address, U256};
use axion_engine::{
    Engine, EngineError, EngineOutput, Env, InterruptedBatches, Natives, Outcome, PreState, Refusal,
};
use axion_evm_tx::DecodedTx;
use rayon::prelude::*;

use crate::memory::{Entry, Fx, Location, Read};
use crate::{Block, BlockStm, ConflictKind, Interpreter, Run, Stop, Worker};

type Trial = (Run, Vec<(Location, Entry)>);

// Collisions only affect placement. A sample estimates the ordered time saved
// by reuse, less validation and an equal share of the worker time. This is a
// scheduling heuristic, not a measurement of end-to-end speedup.
#[derive(Clone, Copy, Debug, Default)]
struct Estimate {
    gain_ns: i64,
    samples: u8,
    skipped: u8,
}

impl Estimate {
    fn admit(&mut self) -> bool {
        if self.samples < 8 || self.gain_ns >= 0 {
            return true;
        }
        // Keep probing after a change in traffic.
        self.skipped = (self.skipped + 1) % 8;
        self.skipped == 0
    }

    fn observe(&mut self, work: i64, check: i64, workers: usize, reused: bool) {
        let saved = if reused { work } else { 0 };
        let gain = saved - check - work / workers as i64;
        self.samples = (self.samples + 1).min(8);
        self.gain_ns += (gain - self.gain_ns) / i64::from(self.samples);
    }
}

fn family(tx: &DecodedTx) -> usize {
    let selector = tx.input().get(..4).unwrap_or_default();
    Fx::default().hash_one((tx.to(), selector)) as usize % 256
}

fn elapsed_ns(start: Instant) -> i64 {
    start.elapsed().as_nanos().min(1_000_000_000) as i64
}

/// Experimental engine. The configuration supplies the same VM, worker limit
/// and small-road thresholds as the baseline. Its STM scheduler is not used.
#[derive(Debug)]
pub struct ExactRepair {
    config: BlockStm,
    history: Mutex<[Estimate; 256]>,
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
        Self {
            config,
            history: Mutex::new([Estimate::default(); 256]),
        }
    }

    /// The same path as Engine::execute, with per-road diagnostics for replay.
    pub fn execute_with_stats(
        &self,
        env: &Env,
        txs: &[DecodedTx],
        state: &dyn PreState,
        natives: &dyn Natives,
    ) -> Result<(EngineOutput, RepairStats), EngineError> {
        let vm = if axion_engine::needs_wide_engine(env, txs) {
            Interpreter::Evm2
        } else {
            self.config.interpreter
        };
        if self.config.parallel(txs) {
            let block = Block::new(vm, env, txs, state, natives, 0)?;
            let result = block.with_worker(|publisher| self.publish(&block, publisher));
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
    ) -> Result<(EngineOutput, RepairStats), Stop> {
        // Never hold the history lock across a VM call or a Rayon join.
        // Overlapping roads may overwrite each other's hints, never their state.
        let mut history = *self.history.lock().unwrap_or_else(|e| e.into_inner());
        let mut stats = RepairStats::default();
        let mut outcomes = Vec::with_capacity(block.txs.len());
        let mut remaining = block.env.gas_limit;
        let mut interrupted = InterruptedBatches::default();
        let workers = self.config.workers.get().min(64);
        let width = workers * 4;
        let mut senders = HashSet::<_, Fx>::with_capacity_and_hasher(width, Fx::default());

        for window in block.txs.chunks(width) {
            let start = outcomes.len();
            senders.clear();
            // The second nonce of a sender would normally fail on this prefix.
            let eligible: Vec<_> = window
                .iter()
                .map(|tx| {
                    tx.gas_limit() <= remaining
                        && senders.insert(tx.sender)
                        && history[family(tx)].admit()
                })
                .collect();
            let mut trials: Vec<Option<(Trial, i64)>> = (0..window.len()).map(|_| None).collect();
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
                                let clock = Instant::now();
                                let Ok(result) = worker.execute(block, start + j) else {
                                    // Do not reuse a VM that returned a fatal error.
                                    break;
                                };
                                *place = Some((result, elapsed_ns(clock)));
                            }
                        }
                    });
                });
            for (j, trial) in trials.into_iter().enumerate() {
                let index = start + j;
                let tx = &window[j];
                let refusal = interrupted
                    .refusal(tx)
                    .or_else(|| (tx.gas_limit() > remaining).then_some(Refusal::GasLimitReached));
                let (run, writes) = if let Some(reason) = refusal {
                    stats.ordered += 1;
                    (Run::rejected(reason), Vec::new())
                } else if let Some(((run, mut writes), work)) = trial {
                    let clock = Instant::now();
                    let conflict = block
                        .memory
                        .validate(index, &run.reads)
                        .map_err(|e| Stop::Fatal(EngineError::State(e)))?;
                    let fixed = conflict == Some(ConflictKind::Slot)
                        && repair(block, index, &run, &mut writes);
                    let reuse = conflict.is_none() || fixed;
                    history[family(tx)].observe(work, elapsed_ns(clock), workers, reuse);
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
                block.memory.record(index, writes);
                outcomes.push(run.outcome);
            }
        }
        let changes = block.memory.changes().map_err(Stop::Fatal)?;
        *self.history.lock().unwrap_or_else(|e| e.into_inner()) = history;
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
    fn admission_weights_costs_and_probes_for_recovery() {
        let mut e = Estimate::default();
        for _ in 0..7 {
            assert!(e.admit());
            e.observe(100, 10, 4, true);
        }
        // A single costly miss outweighs seven cheap successes.
        e.observe(4000, 100, 4, false);
        for _ in 0..7 {
            assert!(!e.admit());
        }
        assert!(e.admit());
        e.observe(8000, 10, 4, true);
        assert!(e.admit());
    }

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
