//! A lane owns the last value of each destination slot it accesses.
//! Commit only when every slot written by one lane is absent from every
//! other lane, including their read-only sets. A failed attempt leaves
//! the prefix intact so the ordinary publisher can execute the suffix.
use super::*;
use crate::{memory::Memory, MemoryError, SlotView};
use axion_engine::AccountChange;
use revm::{context::JournalTr, state::AccountInfo};
use std::collections::{BTreeMap, HashMap};

// Component plans can span contracts, direct transfers and selectors.
// Here we only extend the single-destination proof to one ABI family.
pub(super) fn one_selector(block: &Block<'_>) -> bool {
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
        // Every load inserts a cell, including reverted and read-only
        // accesses. Other contracts must remain in the rejection check.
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

#[derive(Default)]
struct Lane {
    accounts: Vec<(Address, AccountInfo)>,
    fee: U256,
    cells: HashMap<U256, Cell, Fx>,
    attempted: usize,
}

impl Lane {
    fn run(
        &mut self,
        block: &Block<'_>,
        target: Address,
        queue: Vec<(usize, &mut Option<Outcome>)>,
        lean: bool,
        empty_prefix: bool,
    ) -> Option<()> {
        if queue.is_empty() {
            return Some(());
        }
        let mut evm = block.evm_with_slots(Slots {
            target,
            lean,
            empty_prefix,
            cells: HashMap::with_capacity_and_hasher(
                if lean { queue.len() * 8 } else { queue.len() },
                Fx::default(),
            ),
        });
        self.accounts.reserve(queue.len());
        for (i, outcome) in queue {
            let from = Address::from(block.txs[i].sender);
            if from == target || from == block.env.coinbase {
                return None;
            }
            self.attempted += 1;
            let (run, writes) = block.execute(&mut evm, i).ok()?;
            if !matches!(run.outcome, Outcome::Executed(_))
                || !run.reads.iter().all(|read| match read {
                    Read::Account { address, .. } => *address == from || *address == target,
                    Read::Slot { address, .. } => *address == target,
                    // The prefix is fixed. No suffix write can touch the registry.
                    Read::RegistryUnwritten => true,
                    Read::UnwrittenSlot { .. } => false,
                })
            {
                return None;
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
                        self.fee = self.fee.checked_add(amount)?;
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
                    _ => return None,
                }
            }
            *outcome = Some(run.outcome);
        }
        self.cells = std::mem::take(&mut evm.ctx.journaled_state.db_mut().slots.cells);
        Some(())
    }
}

fn exclusive(mut cells: Vec<(U256, Cell)>) -> Option<BTreeMap<U256, U256>> {
    // At most one entry per (lane, key). Adjacent equal keys are distinct
    // lanes, so only a group consisting entirely of readers may repeat.
    cells.par_sort_unstable_by_key(|(key, _)| *key);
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

pub(super) fn attempt(
    block: &Block<'_>,
    plan: &components::Plan,
    workers: usize,
    mut gas: u64,
    outcomes: &mut Vec<Outcome>,
    discarded: &mut usize,
    lean: bool,
) -> Result<Option<BTreeMap<Address, AccountChange>>, Stop> {
    let start = outcomes.len();
    let n = block.txs.len() - start;
    let Some(target) = block.txs[0].to().map(Address::from) else {
        return Ok(None);
    };
    if target == block.env.coinbase || target == axion_evm_tx::PQ_REGISTRY {
        return Ok(None);
    }
    let mut results: Vec<_> = (0..n).map(|_| None).collect();
    let mut queues: Vec<Vec<_>> = (0..workers).map(|_| Vec::new()).collect();
    let mut homes = vec![0; n];
    plan.route(start, &vec![true; n], workers, |j, home| homes[j] = home);
    for (j, out) in results.iter_mut().enumerate() {
        queues[homes[j]].push((start + j, out));
    }
    let mut lanes: Vec<_> = (0..workers).map(|_| Lane::default()).collect();
    let ok: Option<()> = lanes
        .par_iter_mut()
        .zip(queues)
        .try_for_each(|(lane, queue)| lane.run(block, target, queue, lean, lean && start == 0));
    *discarded = lanes.iter().map(|lane| lane.attempted).sum();
    if ok.is_none() {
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
    let Some(mut updates) = exclusive(cells) else {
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
