//! A lane owns the last value of each destination slot it accesses.
//! Shared slots can cross contiguous lanes if every balance boundary
//! matches. All other written slots must be absent from every other
//! lane, including its read-only set. Nothing is published on failure.
use super::*;
use axion_engine::{AccountChange, Overlay};
use std::collections::{BTreeMap, HashSet};

struct Cell {
    value: U256,
    written: bool,
}

struct Slots {
    lean: bool,
    empty_prefix: bool,
    target: Address,
    sender: Address,
    cells: HashMap<U256, Cell, Fx>,
}

impl SlotView for Slots {
    fn accepts_account(&self, address: Address) -> bool {
        // Distinct senders may only change themselves. The target's
        // account fields must stay fixed. All other reads must veto.
        self.lean && (address == self.target || address == self.sender)
    }

    fn tracks(&self, address: Address) -> bool {
        // Every load has a cell, including reverted and read-only accesses.
        // Other contracts must remain in the rejection check.
        self.lean && address == self.target
    }

    fn load(
        &mut self,
        memory: &Memory<'_>,
        tx: usize,
        address: Address,
        slot: U256,
    ) -> Result<(U256, bool), MemoryError> {
        if address != self.target {
            // The caller rejects any run reading an outside slot.
            return memory.storage(address, slot, tx);
        }
        let cell = match self.cells.entry(slot) {
            std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
            std::collections::hash_map::Entry::Vacant(e) => {
                let (value, from_pre) = if self.empty_prefix {
                    // Only the lane owns suffix writes until certification.
                    (
                        memory
                            .pre_storage(address, slot)
                            .map_err(MemoryError::State)?,
                        true,
                    )
                } else {
                    memory.storage(address, slot, tx)?
                };
                e.insert(Cell {
                    value,
                    written: false,
                });
                return Ok((value, from_pre));
            }
        };
        // Conservatively treat forwarded values as local, never pre-state.
        Ok((cell.value, false))
    }
}

struct Boundary {
    key: U256,
    opening: U256,
    closing: U256,
}

#[derive(Default)]
struct Lane {
    accounts: Vec<(Address, AccountInfo)>,
    fee: U256,
    cells: HashMap<U256, Cell, Fx>,
    attempted: usize,
    boundaries: Vec<Boundary>,
}

impl Lane {
    fn empty(count: usize) -> Vec<Self> {
        (0..count).map(|_| Self::default()).collect()
    }

    /// Partition the suffix into consecutive ranges. The first opening
    /// comes from the real prefix. Each later opening is exactly the
    /// closing value the preceding lane must prove, including when
    /// amounts vary. The last lane also has to prove its final value.
    fn predict(
        lanes: &mut [Self],
        txs: &[DecodedTx],
        start: usize,
        width: usize,
        positions: &[usize],
        key: U256,
        mut value: U256,
    ) -> Option<()> {
        assert_eq!(lanes.len(), (txs.len() - start).div_ceil(width));
        // The opening already includes all matches before the suffix.
        // Visit just this argument's positions, but emit every boundary,
        // even across lanes that only read the balance.
        let first = positions.partition_point(|&i| i < start);
        let mut pending = positions[first..].iter().copied().peekable();
        for (index, lane) in lanes.iter_mut().enumerate() {
            let opening = value;
            let end = start + (index + 1) * width;
            while let Some(i) = pending.next_if(|&i| i < end) {
                let amount = txs[i].input().get(36..)?.try_into().ok()?;
                value = value.checked_add(U256::from_be_bytes::<32>(amount))?;
            }
            lane.boundaries.push(Boundary {
                key,
                opening,
                closing: value,
            });
        }
        Some(())
    }

    fn run(
        &mut self,
        block: &Block<'_>,
        target: Address,
        queue: Vec<(usize, &mut Outcome)>,
        lean: bool,
        empty_prefix: bool,
    ) -> Result<bool, EngineError> {
        if queue.is_empty() {
            // All calls in this range may have moved to independent
            // queues. An empty range can only carry balances through.
            return Ok(self.boundaries.iter().all(|b| b.opening == b.closing));
        }
        // A predicted lane already knows its shared keys. Reserve those
        // plus one private slot per call. Any other accesses grow the
        // map normally and undergo the same ownership checks.
        let capacity = if !self.boundaries.is_empty() {
            queue.len() + self.boundaries.len()
        } else if lean {
            queue.len() * 8
        } else {
            queue.len()
        };
        let mut evm = block.evm_with_slots(Slots {
            target,
            sender: Address::ZERO,
            lean,
            empty_prefix,
            cells: HashMap::with_capacity_and_hasher(capacity, Fx::default()),
        });
        for b in &self.boundaries {
            // Seed only the lane's backing store. The VM still does every
            // load, gas charge, refund, branch and write in transaction order.
            evm.ctx.journaled_state.db_mut().slots.cells.insert(
                b.key,
                Cell {
                    value: b.opening,
                    written: false,
                },
            );
        }
        self.accounts.reserve(queue.len());
        let mut single_log = false;
        for (i, outcome) in queue {
            let from = Address::from(block.txs[i].sender);
            if from == target || from == block.env.coinbase {
                return Ok(false);
            }
            evm.ctx.journaled_state.db_mut().slots.sender = from;
            self.attempted += 1;
            // revm moves the log buffer into each outcome. If the preceding
            // call emitted one log, start with room for one instead of four.
            if single_log {
                evm.ctx.journaled_state.inner.logs.reserve_exact(1);
            }
            // Forward directly into this lane. Nothing here is shared or
            // published if a later write, read or boundary check rejects it.
            let result = block.execute_into(&mut evm, i, |slots, key, entry| {
                match (key, entry) {
                    (Location::Account(a), Entry::Account(Some(info))) if a == from => {
                        self.accounts.push((a, info));
                    }
                    (Location::Account(a), Entry::Credit(amount)) if a == block.env.coinbase => {
                        self.fee = self.fee.checked_add(amount).ok_or(Stop::Sequential)?;
                    }
                    (Location::Slot(a, key), Entry::Slot(value)) if a == target => {
                        slots.cells.insert(
                            key,
                            Cell {
                                value,
                                written: true,
                            },
                        );
                    }
                    // Including account deletion, creation and storage resets.
                    _ => return Err(Stop::Sequential),
                }
                Ok(())
            });
            let run = match result {
                Ok(done) => done,
                Err(Stop::Fatal(error)) => return Err(error),
                Err(Stop::Sequential | Stop::Blocked(_)) => return Ok(false),
            };
            let Outcome::Executed(result) = &run.outcome else {
                return Ok(false);
            };
            if !run.reads.iter().all(|read| match read {
                Read::Account { address, .. } => *address == from || *address == target,
                Read::Slot { address, .. } => *address == target,
                // The prefix is fixed. No suffix write can touch the registry.
                Read::RegistryUnwritten => true,
                Read::UnwrittenSlot { .. } => false,
            }) {
                return Ok(false);
            }
            let db = evm.ctx.journaled_state.db_mut();
            if lean {
                // execute clears this buffer before its next use.
                db.reads = run.reads;
            }
            single_log = result.logs().len() == 1;
            *outcome = run.outcome;
        }
        self.cells = std::mem::take(&mut evm.ctx.journaled_state.db_mut().slots.cells);
        for b in &self.boundaries {
            // A lane with no calls for this argument must also pass the
            // correct balance on. Even an unrelated call can read or
            // change this slot. A missing write is safe only when the
            // seeded value already equals the expected closing value.
            if !self
                .cells
                .remove(&b.key)
                .is_some_and(|c| c.value == b.closing)
            {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

// Borrow the lanes until certification finishes. A reader still participates
// in the conflict check, but has no value to publish. A write of zero is Some.
fn exclusive(mut cells: Vec<(&U256, Option<&U256>)>) -> Option<BTreeMap<U256, U256>> {
    // At most one entry per (lane, key). Adjacent equal keys are distinct
    // lanes, so only a group consisting entirely of readers may repeat.
    if cells.len() <= 8192 {
        cells.sort_unstable_by_key(|&(key, _)| key);
    } else {
        cells.par_sort_unstable_by_key(|&(key, _)| key);
    }
    if cells
        .windows(2)
        .any(|p| p[0].0 == p[1].0 && (p[0].1.is_some() || p[1].1.is_some()))
    {
        return None;
    }
    Some(
        cells
            .into_iter()
            .filter_map(|(k, value)| value.map(|v| (*k, *v)))
            .collect(),
    )
}

struct Certified {
    target: Address,
    lanes: Vec<Lane>,
    storage: BTreeMap<U256, U256>,
    fee: U256,
}

// A private trial only accepts executed calls. Every position must be
// overwritten before it can pass the ordered gas check below.
fn append_outcomes(outcomes: &mut Vec<Outcome>, n: usize) -> &mut [Outcome] {
    let start = outcomes.len();
    outcomes.resize_with(start + n, || Outcome::Rejected(Refusal::GasLimitReached));
    &mut outcomes[start..]
}

/// Every sender in the suffix is distinct. Each worker forwards writes only
/// within its queue. Delay publication until all cross-queue reads are checked.
fn certify(
    block: &Block<'_>,
    results: &mut [Outcome],
    homes: &[usize],
    mut lanes: Vec<Lane>,
    mut gas: u64,
    discarded: &mut usize,
    lean: bool,
) -> Result<Option<Certified>, EngineError> {
    let start = block.txs.len() - results.len();
    let Some(target) = block.txs[0].to().map(Address::from) else {
        return Ok(None);
    };
    if target == block.env.coinbase || target == axion_evm_tx::PQ_REGISTRY {
        return Ok(None);
    }
    let mut queues: Vec<Vec<_>> = (0..lanes.len()).map(|_| Vec::new()).collect();
    assert_eq!(homes.len(), results.len());
    for (j, out) in results.iter_mut().enumerate() {
        queues[homes[j]].push((start + j, out));
    }
    let ok = lanes
        .par_iter_mut()
        .zip(queues)
        .map(|(lane, queue)| lane.run(block, target, queue, lean, lean && start == 0))
        .try_reduce(|| true, |a, b| Ok(a && b));
    *discarded = lanes.iter().map(|lane| lane.attempted).sum();
    if !ok? {
        return Ok(None);
    }
    for (tx, outcome) in block.txs[start..].iter().zip(results) {
        let Outcome::Executed(result) = outcome else {
            return Ok(None);
        };
        if tx.gas_limit() > gas {
            return Ok(None);
        }
        gas = gas.saturating_sub(result.tx_gas_used());
    }
    // The ordered ranges proved every intermediate boundary and
    // removed the corresponding cells. Represent them as one writer
    // per balance so even a read in an independent queue rejects the
    // trial. Its observed balance could have been out of order.
    let closing = lanes
        .iter()
        .rfind(|l| !l.boundaries.is_empty())
        .map_or(&[][..], |lane| lane.boundaries.as_slice());
    let mut cells =
        Vec::with_capacity(closing.len() + lanes.iter().map(|l| l.cells.len()).sum::<usize>());
    cells.extend(closing.iter().map(|b| (&b.key, Some(&b.closing))));
    let mut fee = U256::ZERO;
    for lane in &lanes {
        cells.extend(
            lane.cells
                .iter()
                .map(|(key, cell)| (key, cell.written.then_some(&cell.value))),
        );
        let Some(total) = fee.checked_add(lane.fee) else {
            return Ok(None);
        };
        fee = total;
    }
    Ok(exclusive(cells).map(|storage| Certified {
        target,
        lanes,
        storage,
        fee,
    }))
}

/// The research publisher can have a nonempty prefix in versioned memory.
#[cfg(feature = "exact-repair")]
pub(super) fn attempt(
    block: &Block<'_>,
    homes: &[usize],
    workers: usize,
    gas: u64,
    outcomes: &mut Vec<Outcome>,
    discarded: &mut usize,
    lean: bool,
) -> Result<Option<BTreeMap<Address, AccountChange>>, Stop> {
    let start = outcomes.len();
    // A failed research trial retries through the publisher, which
    // must keep its own prefix unchanged throughout the attempt.
    let mut results = Vec::new();
    let Ok(Some(Certified {
        target,
        lanes,
        storage: mut updates,
        fee,
    })) = certify(
        block,
        append_outcomes(&mut results, block.txs.len() - start),
        homes,
        Lane::empty(workers),
        gas,
        discarded,
        lean,
    )
    else {
        return Ok(None);
    };
    let destination = if updates.is_empty() {
        None
    } else {
        let Ok((Some(info), _)) = block.memory.account(target, start) else {
            return Ok(None);
        };
        Some((target, info))
    };
    // Only now publish. All reads and writes involving the miner other
    // than ordinary credits were excluded. No suffix lookup can follow.
    if !fee.is_zero() {
        block.memory.install_first(
            start,
            vec![(Location::Account(block.env.coinbase), Entry::Credit(fee))],
        );
    }
    let mut changes = block
        .memory
        .changes_with_accounts(
            lanes
                .into_iter()
                .flat_map(|lane| lane.accounts)
                .chain(destination),
        )
        .map_err(Stop::Fatal)?;
    if !updates.is_empty() {
        changes
            .entry(target)
            .or_default()
            .storage
            .append(&mut updates);
    }
    outcomes.extend(results);
    *discarded = 0;
    Ok(Some(changes))
}

impl BlockStm {
    /// Resume a stopped, non-rejected prefix without changing the GASLIMIT
    /// opcode. Anchor the first lane at that exact prefix.
    pub(super) fn independent_calls(
        &self,
        env: &Env,
        txs: &[DecodedTx],
        state: &dyn PreState,
        natives: &dyn Natives,
        mut prefix: EngineOutput,
        plan: &contention::Calls,
    ) -> Result<Option<EngineOutput>, EngineError> {
        let first = &txs[0];
        let Some(target) = first.to() else {
            return Ok(None);
        };
        let mut seen = HashSet::<_, Fx>::with_capacity_and_hasher(txs.len(), Fx::default());
        // The admission screen has already excluded registry transactions,
        // authorization lists, different callees and native destinations.
        if prefix.changes.contains_key(&axion_evm_tx::PQ_REGISTRY)
            || !txs.iter().all(|tx| {
                tx.value().is_zero()
                    && tx.sender != target
                    && Address::from(tx.sender) != env.coinbase
                    && seen.insert(tx.sender)
            })
        {
            return Ok(None);
        }
        let suffix = &txs[prefix.outcomes.len()..];
        let mut gas = env.gas_limit;
        for outcome in &prefix.outcomes {
            let Outcome::Executed(result) = outcome else {
                return Ok(None);
            };
            gas = gas.saturating_sub(result.tx_gas_used());
        }
        // A predicted range builds its own VM and must prove a closing
        // balance for each shared recipient. Keep two ranges per worker
        // for load balancing. Leave independent queues at their usual width.
        let per_worker = if plan.credits.is_empty() { 4 } else { 2 };
        let queues = self
            .workers
            .get()
            .saturating_mul(per_worker)
            .min(suffix.len().div_ceil(16));
        let width = suffix.len().div_ceil(queues);
        let (homes, count) = plan.homes(prefix.outcomes.len(), suffix.len(), width);
        let mut lanes = Lane::empty(count);
        for &(head, key) in &plan.credits {
            let Some(()) = prefix
                .changes
                .get(&target)
                .and_then(|a| a.storage.get(&key))
                .and_then(|&v| {
                    Lane::predict(
                        lanes.get_mut(..suffix.len().div_ceil(width))?,
                        txs,
                        prefix.outcomes.len(),
                        width,
                        plan.credit_positions(head)?,
                        key,
                        v,
                    )
                })
            else {
                return Ok(None);
            };
        }
        let overlay = Overlay {
            base: state,
            changes: &prefix.changes,
        };
        let block = Block::private(env, suffix, &overlay, natives)?;
        let mut discarded = 0;
        // The sequential prefix reserved room for the entire road.
        // Each queue owns disjoint positions. Failure drops the whole
        // tentative prefix, including any partially filled suffix.
        let results = append_outcomes(&mut prefix.outcomes, suffix.len());
        let result = certify(&block, results, &homes, lanes, gas, &mut discarded, true);
        drop(block);
        // A bad opening or two recipients sharing one slot can lead the
        // VM down a path the serial execution never visits. Confirm any
        // error on the real state before exposing it to the caller.
        let result = match result {
            Err(_) if plan.retry_serially() => None,
            other => other?,
        };
        let Some(Certified {
            target,
            lanes,
            mut storage,
            fee,
        }) = result
        else {
            METRICS
                .discarded_private
                .fetch_add(discarded as u64, Relaxed);
            return Ok(None);
        };
        // The opening calls touched the destination. Its account is
        // already present and no suffix call changed its fields.
        let Some(destination) = prefix.changes.get_mut(&target) else {
            return Ok(None);
        };
        for (slot, value) in std::mem::take(&mut destination.storage) {
            storage.entry(slot).or_insert(value);
        }
        destination.storage = storage;
        for (address, mut info) in lanes.into_iter().flat_map(|lane| lane.accounts) {
            if info.code.is_none() && info.code_hash != KECCAK_EMPTY {
                info.code = Some(
                    state
                        .code_by_hash(info.code_hash)
                        .map_err(EngineError::State)?,
                );
            }
            prefix.changes.entry(address).or_default().info = Some(info);
        }
        if !fee.is_zero() {
            let miner = match prefix.changes.entry(env.coinbase) {
                std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
                std::collections::btree_map::Entry::Vacant(e) => e.insert(AccountChange {
                    info: state.account(env.coinbase).map_err(EngineError::State)?,
                    ..Default::default()
                }),
            };
            let info = miner.info.get_or_insert_default();
            if info.code.is_none() && info.code_hash != KECCAK_EMPTY {
                info.code = Some(
                    state
                        .code_by_hash(info.code_hash)
                        .map_err(EngineError::State)?,
                );
            }
            info.balance = info
                .balance
                .checked_add(fee)
                .ok_or(EngineError::BalanceOverflow)?;
        }
        Ok(Some(prefix))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn certify_readers_and_zero_writes_in_both_sorts() {
        for n in [8, 8200] {
            let keys: Vec<_> = (0..n).rev().map(U256::from).collect();
            let mut cells: Vec<_> = keys.iter().map(|k| (k, None)).collect();
            // The same key can be read by many lanes. A single writer
            // among them invalidates the trial, even for a zero write.
            let shared = keys[n / 2];
            let zero = U256::ZERO;
            cells.extend([(&shared, None), (&shared, None)]);
            let private = U256::MAX;
            cells.push((&private, Some(&zero)));
            assert_eq!(
                exclusive(cells.clone()),
                Some(BTreeMap::from([(private, zero)]))
            );
            let alias = shared;
            cells.push((&alias, Some(&zero)));
            assert!(exclusive(cells.clone()).is_none());
            cells.pop();
            let other = U256::MAX;
            cells.push((&other, Some(&zero)));
            assert!(exclusive(cells).is_none());
        }
    }
}
