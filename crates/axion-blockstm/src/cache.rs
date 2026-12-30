//! A small per-block, multi-path cache. A hit always rebinds the transaction
//! and checks its own path and resources. A miss can learn another path.
use super::*;
use crate::{graph::Graph, trace};
use alloy_primitives::B256;
use std::sync::Arc;

struct Piece {
    hash: B256,
    target: Address,
    value: U256,
    data: Vec<u8>,
    graph: Graph,
    observer: Option<Arc<Graph>>,
}

#[derive(Default)]
pub(super) struct Traces {
    pieces: Vec<Piece>,
    jobs: Vec<Job>,
    splits: usize,
    code: Option<(B256, Vec<u8>)>,
}

struct Job {
    index: usize,
    to: Address,
    full: Arc<Graph>,
    values: Vec<(U256, U256)>,
    current: Vec<U256>,
    observed: Vec<U256>,
}

impl Traces {
    // At most eight split programs per road, one short binding per repaired
    // transaction in the active window. Outcomes stay private until all jobs
    // succeed. Discard the whole speculative block if a late check fails.
    pub(super) fn flush(
        &mut self,
        block: &Block<'_>,
        start: usize,
        outcomes: &mut [Outcome],
        workers: usize,
    ) -> Result<usize, Stop> {
        if self.jobs.is_empty() {
            return Ok(0);
        }
        let width = outcomes.len().div_ceil(workers);
        let jobs = &self.jobs;
        outcomes
            .par_chunks_mut(width)
            .enumerate()
            .try_for_each(|(part, rows)| {
                let first = start + part * width;
                let mut last = None;
                let mut local = Graph::default();
                let begin = jobs.partition_point(|j| j.index < first);
                for job in &jobs[begin..] {
                    if job.index >= first + rows.len() {
                        break;
                    }
                    let tx = &block.txs[job.index];
                    let key = Arc::as_ptr(&job.full);
                    if last != Some(key) {
                        local = (*job.full).clone();
                        last = Some(key);
                    }
                    if local.evaluate(
                        tx.sender,
                        tx.input(),
                        &job.values,
                        &job.current,
                        &job.observed,
                    ) != Some(true)
                    {
                        return Err(Stop::Sequential);
                    }
                    local
                        .patch_effects(job.to, &mut rows[job.index - first])
                        .ok_or(Stop::Sequential)?;
                }
                Ok(())
            })?;
        let count = self.jobs.len();
        self.jobs.clear();
        Ok(count)
    }

    pub(super) fn repair(
        &mut self,
        block: &Block<'_>,
        index: usize,
        run: &mut Run,
        writes: &mut [(Location, Entry)],
        s: &mut RepairStats,
        mode: usize,
    ) -> Option<()> {
        let tx = &block.txs[index];
        let to = Address::from(tx.to()?);
        if !matches!(&run.outcome,Outcome::Executed(result) if result.is_success())
            || tx.authorization_list().is_some()
            || tx.is_registry()
            || to == axion_evm_tx::PQ_REGISTRY
            || block.natives.addresses().contains(&to)
            || revm::precompile::Precompiles::new(block.env.spec.into()).contains(&to)
            || tx.input().len() > 8192
        {
            return None;
        }
        let mut target_hash = None;
        let mut values = Vec::new();
        let mut current = Vec::new();
        let mut observed = Vec::new();
        for read in &run.reads {
            match read {
                Read::Slot {
                    address,
                    slot,
                    value,
                    ..
                } if *address == to => {
                    if values.len() >= 64 || values.iter().any(|&(k, _)| k == *slot) {
                        return None;
                    }
                    values.push((*slot, *value));
                    current.push(block.memory.storage(to, *slot, index).ok()?.0);
                    observed.push(*value);
                    continue;
                }
                Read::Slot { .. } => return None,
                Read::Account {
                    address,
                    seen: Some((_, _, h)),
                    ..
                } if *address == to => target_hash = Some(*h),
                _ => (),
            }
            if block
                .memory
                .validate(index, std::slice::from_ref(read))
                .ok()?
                .is_some()
            {
                return None;
            }
        }
        let hash = target_hash?;
        if current == observed {
            return None;
        }
        // Only actual final writes are available as witnesses. For a slot omitted
        // from the diff its final speculative value equals its opening value.
        let mut seen = 0_u64;
        for (location, entry) in writes.iter() {
            match (location, entry) {
                (Location::Account(_), _) => (),
                (Location::Slot(addr, key), Entry::Slot(value)) if *addr == to => {
                    let j = values.iter().position(|&(k, _)| k == *key)?;
                    if seen & (1 << j) != 0 {
                        return None;
                    }
                    seen |= 1 << j;
                    observed[j] = *value;
                }
                _ => return None,
            }
        }
        if mode != 7 {
            for t in self.pieces.iter_mut().rev() {
                if t.hash != hash
                    || t.target != to
                    || t.value != tx.value()
                    || t.data.len() != tx.input().len()
                    || (t.graph.pin_input && t.data != tx.input())
                {
                    continue;
                }
                let Some(reusable) =
                    t.graph
                        .evaluate(tx.sender, tx.input(), &values, &current, &observed)
                else {
                    continue;
                };
                s.hits += 1;
                if !reusable {
                    return None;
                }
                if let Some(full) = &t.observer {
                    t.graph.patch_stores(to, &values, writes)?;
                    self.jobs.push(Job {
                        index,
                        to,
                        full: full.clone(),
                        values,
                        current,
                        observed,
                    });
                    return Some(());
                }
                return t.graph.patch(to, &values, writes, &mut run.outcome);
            }
        }
        if self.code.as_ref().map(|t| t.0) != Some(hash) {
            let a = block.memory.account(to, index).ok()?.0?;
            if a.code_hash != hash {
                return None;
            }
            let code = a.code.or_else(|| block.memory.code_by_hash(hash).ok())?;
            let bytes = code.original_byte_slice();
            if bytes.is_empty() || bytes.len() > 65536 || keccak256(bytes) != hash {
                return None;
            }
            self.code = Some((hash, bytes.to_vec()));
        }
        let mut graph = Graph::new(&values, mode)?;
        let decoded = trace::trace(&mut graph, &self.code.as_ref()?.1, tx);
        s.steps += graph.steps;
        if decoded.is_none() {
            s.failed += 1;
            return None;
        }
        graph.finish();
        let observer = if mode >= 13 && self.splits < 8 {
            graph.split().map(|full| {
                self.splits += 1;
                Arc::new(full)
            })
        } else {
            None
        };
        s.compiled += 1;
        s.nodes += graph.nodes();
        s.rows += graph.rows;
        s.polynomial += graph.polynomial;
        s.residual += graph.residual;
        s.invariant += graph.invariant;
        s.guards += graph.guards();
        let reusable = graph.evaluate(tx.sender, tx.input(), &values, &current, &observed)?;
        let result = if reusable {
            if let Some(full) = &observer {
                graph.patch_stores(to, &values, writes)?;
                self.jobs.push(Job {
                    index,
                    to,
                    full: full.clone(),
                    values,
                    current,
                    observed,
                });
                Some(())
            } else {
                graph.patch(to, &values, writes, &mut run.outcome)
            }
        } else {
            None
        };
        if mode != 7 {
            if self.pieces.len() >= 12 {
                self.pieces.remove(0);
            }
            self.pieces.push(Piece {
                hash,
                target: to,
                value: tx.value(),
                data: tx.input().to_vec(),
                graph,
                observer,
            });
        }
        result
    }
}
