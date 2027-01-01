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
    cells: HashMap<U256, Cell, Fx>,
}

impl SlotView for Slots {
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
        suffix: &[DecodedTx],
        width: usize,
        word: &[u8],
        key: U256,
        mut value: U256,
    ) -> Option<U256> {
        let chunks = suffix.chunks(width);
        assert_eq!(lanes.len(), chunks.len());
        for (lane, chunk) in lanes.iter_mut().zip(chunks) {
            let opening = value;
            for tx in chunk {
                if contention::key(tx) != word {
                    continue;
                }
                let amount = tx.input().get(36..)?.try_into().ok()?;
                value = value.checked_add(U256::from_be_bytes::<32>(amount))?;
            }
            lane.boundaries.push(Boundary {
                key,
                opening,
                closing: value,
            });
        }
        Some(value)
    }

    fn run<'a>(
        &mut self,
        block: &Block<'_>,
        evm: &mut WorkerEvm<'_, Slots>,
        queue: impl ExactSizeIterator<Item = (usize, &'a mut Option<Outcome>)>,
    ) -> Result<bool, EngineError> {
        let slots = &mut evm.ctx.journaled_state.db_mut().slots;
        let (target, lean) = (slots.target, slots.lean);
        // Only the VM is reusable. The preceding lane took its entire map.
        debug_assert!(slots.cells.is_empty());
        // A transfer usually touches two balances. This is only an allocation
        // hint. Read-only and additional slots still enter certification.
        let capacity = if lean { queue.len() * 2 } else { queue.len() };
        slots.cells.reserve(capacity.max(self.boundaries.len()));
        for b in &self.boundaries {
            // Seed only the lane's backing store. The VM still does every
            // load, gas charge, refund, branch and write in transaction order.
            slots.cells.insert(
                b.key,
                Cell {
                    value: b.opening,
                    written: false,
                },
            );
        }
        self.accounts.reserve(queue.len());
        for (i, outcome) in queue {
            let from = Address::from(block.txs[i].sender);
            if from == target || from == block.env.coinbase {
                return Ok(false);
            }
            self.attempted += 1;
            let (run, writes) = match block.execute(evm, i) {
                Ok(done) => done,
                Err(Stop::Fatal(error)) => return Err(error),
                Err(Stop::Sequential | Stop::Blocked(_)) => return Ok(false),
            };
            if !matches!(run.outcome, Outcome::Executed(_))
                || !run.reads.iter().all(|read| match read {
                    Read::Account { address, .. } => *address == from || *address == target,
                    Read::Slot { address, .. } => *address == target,
                    // The prefix is fixed. No suffix write can touch the registry.
                    Read::RegistryUnwritten => true,
                    Read::UnwrittenSlot { .. } => false,
                })
            {
                return Ok(false);
            }
            let db = evm.ctx.journaled_state.db_mut();
            if lean {
                // execute clears this buffer before its next use.
                db.reads = run.reads;
            }
            let slots = &mut db.slots.cells;
            for (key, entry) in writes {
                match (key, entry) {
                    (Location::Account(a), Entry::Account(Some(info))) if a == from => {
                        self.accounts.push((a, info));
                    }
                    (Location::Account(a), Entry::Credit(amount)) if a == block.env.coinbase => {
                        let Some(fee) = self.fee.checked_add(amount) else {
                            return Ok(false);
                        };
                        self.fee = fee;
                    }
                    (Location::Slot(a, key), Entry::Slot(value)) if a == target => {
                        slots.insert(
                            key,
                            Cell {
                                value,
                                written: true,
                            },
                        );
                    }
                    // Including account deletion, creation and storage resets.
                    _ => return Ok(false),
                }
            }
            *outcome = Some(run.outcome);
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

fn exclusive(mut cells: Vec<(U256, Cell)>) -> Option<BTreeMap<U256, U256>> {
    // At most one entry per (lane, key). Adjacent equal keys are distinct
    // lanes, so only a group consisting entirely of readers may repeat.
    if cells.len() <= 8192 {
        cells.sort_unstable_by_key(|(key, _)| *key);
    } else {
        cells.par_sort_unstable_by_key(|(key, _)| *key);
    }
    if cells
        .windows(2)
        .any(|p| p[0].0 == p[1].0 && (p[0].1.written || p[1].1.written))
    {
        return None;
    }
    Some(
        cells
            .into_iter()
            .filter_map(|(k, c)| c.written.then_some((k, c.value)))
            .collect(),
    )
}

struct Certified {
    target: Address,
    lanes: Vec<Lane>,
    storage: BTreeMap<U256, U256>,
    fee: U256,
    results: Vec<Option<Outcome>>,
}

enum Queues<'a> {
    Consecutive { width: usize },
    Indexed(&'a [usize]),
}

/// Every sender in the suffix is distinct. Each worker forwards writes only
/// within its queue. Delay publication until all cross-queue reads are checked.
fn certify(
    block: &Block<'_>,
    start: usize,
    queues: Queues<'_>,
    mut lanes: Vec<Lane>,
    mut gas: u64,
    discarded: &mut usize,
    lean: bool,
) -> Result<Option<Certified>, EngineError> {
    let n = block.txs.len() - start;
    let Some(target) = block.txs[0].to().map(Address::from) else {
        return Ok(None);
    };
    if target == block.env.coinbase || target == axion_evm_tx::PQ_REGISTRY {
        return Ok(None);
    }
    let mut results: Vec<_> = (0..n).map(|_| None).collect();
    let make_vm = || {
        block.evm_with_slots(Slots {
            target,
            lean,
            empty_prefix: lean && start == 0,
            cells: HashMap::default(),
        })
    };
    let ok = match queues {
        Queues::Consecutive { width } => {
            // Pair lanes only when there is enough work to fill the pool.
            // Keep each lane's openings, writes and checks separate.
            let min_len = if lanes.len() >= 2 * rayon::current_num_threads() {
                2
            } else {
                1
            };
            lanes
                .par_iter_mut()
                .zip_eq(results.par_chunks_mut(width))
                .enumerate()
                .with_min_len(min_len)
                .map_init(
                    || None,
                    |cached, (index, (lane, outputs))| {
                        let first = start + index * width;
                        let jobs = outputs
                            .iter_mut()
                            .enumerate()
                            .map(|(i, out)| (first + i, out));
                        let ok = lane.run(block, cached.get_or_insert_with(make_vm), jobs)?;
                        if !ok {
                            // Early rejection may have left unverified cells behind.
                            *cached = None;
                        }
                        Ok::<_, EngineError>(ok)
                    },
                )
                .try_reduce(|| true, |a, b| Ok(a && b))
        }
        Queues::Indexed(homes) => {
            assert_eq!(homes.len(), n);
            let mut queues: Vec<Vec<_>> = (0..lanes.len()).map(|_| Vec::new()).collect();
            for (j, out) in results.iter_mut().enumerate() {
                queues[homes[j]].push((start + j, out));
            }
            lanes
                .par_iter_mut()
                .zip_eq(queues)
                .map(|(lane, queue)| {
                    if queue.is_empty() {
                        return Ok(lane.boundaries.is_empty());
                    }
                    lane.run(block, &mut make_vm(), queue.into_iter())
                })
                .try_reduce(|| true, |a, b| Ok(a && b))
        }
    };
    *discarded = lanes.iter().map(|lane| lane.attempted).sum();
    if !ok? {
        return Ok(None);
    }
    for (tx, outcome) in block.txs[start..].iter().zip(&results) {
        let Some(Outcome::Executed(result)) = outcome else {
            return Ok(None);
        };
        if tx.gas_limit() > gas {
            return Ok(None);
        }
        gas = gas.saturating_sub(result.tx_gas_used());
    }
    let mut cells = Vec::with_capacity(lanes.iter().map(|l| l.cells.len()).sum());
    let mut fee = U256::ZERO;
    for lane in &mut lanes {
        cells.extend(lane.cells.drain());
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
        results,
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
    // As before, a failed research trial retries through the publisher.
    let Ok(Some(Certified {
        target,
        lanes,
        storage: mut updates,
        fee,
        results,
    })) = certify(
        block,
        start,
        Queues::Indexed(homes),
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
    outcomes.extend(results.into_iter().flatten());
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
        // Keep several short queues per worker so that a slow call does not
        // strand the other workers. The proof treats each queue separately.
        let queues = self
            .workers
            .get()
            .saturating_mul(4)
            .min(suffix.len().div_ceil(16));
        let width = suffix.len().div_ceil(queues);
        let (homes, count) = plan.homes(prefix.outcomes.len(), suffix.len(), width);
        let mut lanes = Lane::empty(count);
        let mut closing = Vec::with_capacity(plan.credits.len());
        for &(head, key) in &plan.credits {
            let Some(value) = prefix
                .changes
                .get(&target)
                .and_then(|a| a.storage.get(&key))
                .and_then(|&v| {
                    Lane::predict(
                        &mut lanes,
                        suffix,
                        width,
                        contention::key(&txs[head]),
                        key,
                        v,
                    )
                })
            else {
                return Ok(None);
            };
            closing.push((key, value));
        }
        let overlay = Overlay {
            base: state,
            changes: &prefix.changes,
        };
        let block = Block::private(env, suffix, &overlay, natives)?;
        let mut discarded = 0;
        let queues = match homes.as_deref() {
            Some(homes) => Queues::Indexed(homes),
            None => Queues::Consecutive { width },
        };
        let result = certify(&block, 0, queues, lanes, gas, &mut discarded, true);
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
            results,
        }) = result
        else {
            METRICS
                .discarded_private
                .fetch_add(discarded as u64, Relaxed);
            return Ok(None);
        };
        storage.extend(closing);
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
        prefix.outcomes.extend(results.into_iter().flatten());
        Ok(Some(prefix))
    }
}
