//! Each lane executes in increasing index order. All earlier writes from
//! that lane and the immutable prefix are already visible to a reader.
//! Only a different lane can install an unseen earlier version. Summarize
//! actual writes after execution, independently of the predicted partition.
//! The publisher invalidates the shortcut at the first replacement.
use super::*;
use revm::state::AccountInfo;
use std::hash::BuildHasher;

const WORDS: usize = 256;
#[derive(Clone)]
struct Writes {
    bits: [u64; WORDS],
    reset: bool,
    accounts: Accounts,
    foreign: bool,
}

impl Writes {
    fn empty() -> Self {
        Self {
            bits: [0; WORDS],
            reset: false,
            accounts: Accounts::default(),
            foreign: false,
        }
    }

    fn bit(location: &Location) -> (usize, u64) {
        let hash = Fx::default().hash_one(location);
        ((hash >> 32) as usize % WORDS, 1 << (hash >> 58))
    }

    fn add(&mut self, location: &Location) {
        if matches!(location, Location::Reset(_)) {
            self.reset = true;
        } else {
            let (word, bit) = Self::bit(location);
            self.bits[word] |= bit;
        }
    }
}

// One union and the bits present in multiple lanes suffice for every
// complement. A collision can only cause an unnecessary full validation.
struct Summary {
    union: Writes,
    shared: [u64; WORDS],
}

impl Summary {
    fn new(lanes: &[Writes]) -> Self {
        let mut union = Writes::empty();
        let mut shared = [0; WORDS];
        for lane in lanes {
            union.reset |= lane.reset;
            for ((any, common), bits) in union.bits.iter_mut().zip(&mut shared).zip(&lane.bits) {
                *common |= *any & bits;
                *any |= bits;
            }
        }
        Self { union, shared }
    }

    fn local(&self, own: &Writes, key: &Location) -> bool {
        let (word, bit) = Writes::bit(key);
        ((self.union.bits[word] & !own.bits[word]) | self.shared[word]) & bit == 0
    }

    fn independent(&self, own: &Writes, block: &Block<'_>, tx: usize, reads: &[Read]) -> bool {
        reads.iter().all(|read| match read {
            Read::Account { address, .. } if *address != block.env.coinbase => {
                self.local(own, &Location::Account(*address))
            }
            Read::Slot { address, slot, .. } if !self.union.reset => {
                self.local(own, &Location::Slot(*address, *slot))
            }
            Read::RegistryUnwritten => !block.memory.registry_written_before(tx),
            // Retain full checks for fee credits, live authorization slots
            // and storage in any window containing a wipe.
            _ => false,
        })
    }
}

/// A sender version may bypass the shared map only in the last window.
/// All senders are distinct by the eligibility check. Every participating
/// transaction must read only its own account and the common destination,
/// and write only its own account, storage and ordinary fee credits. Never
/// detach a destination or miner. A failure in any lane restores *all*
/// detached accounts at their original indices before ordinary validation.
#[derive(Default, Clone)]
pub(super) struct Accounts(Vec<(usize, AccountInfo)>);

impl Accounts {
    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub fn into_infos<'a>(
        self,
        block: &Block<'a>,
    ) -> impl Iterator<Item = (Address, AccountInfo)> + 'a {
        let txs = block.txs;
        self.0
            .into_iter()
            .map(move |(i, info)| (Address::from(txs[i].sender), info))
    }
    fn restore(&mut self, block: &Block<'_>) {
        for (i, info) in self.0.drain(..) {
            let from = Address::from(block.txs[i].sender);
            block.memory.install_first(
                i,
                vec![(Location::Account(from), Entry::Account(Some(info)))],
            );
        }
    }
    fn take(
        &mut self,
        block: &Block<'_>,
        i: usize,
        run: &Run,
        writes: &mut Vec<(Location, Entry)>,
    ) -> bool {
        let from = Address::from(block.txs[i].sender);
        let Some(target) = block.txs[0].to().map(Address::from) else {
            return false;
        };
        if from == target || from == block.env.coinbase || run.reads.iter().any(|r| {
            matches!(r, Read::Account{address,..} if *address != from && *address != target)
        }) {
            return false;
        }
        let mut own = None;
        for (j, (key, entry)) in writes.iter().enumerate() {
            match (key, entry) {
                (Location::Account(a), Entry::Account(Some(_))) if *a == from && own.is_none() => {
                    own = Some(j)
                }
                (Location::Account(a), Entry::Credit(_)) if *a == block.env.coinbase => {}
                (Location::Slot(..), Entry::Slot(_)) => {}
                _ => return false,
            }
        }
        let Some(j) = own else {
            return false;
        };
        let (_, Entry::Account(Some(info))) = writes.swap_remove(j) else {
            unreachable!()
        };
        self.0.push((i, info));
        true
    }
}

pub(super) struct Options {
    pub workers: usize,
    pub mode: usize,
    pub compact: bool,
    pub remaining: u64,
    pub first_window: bool,
}

// Check the same gas and rejection conditions as the publisher. A clean
// prefix has no interrupted batches. Only fully executed suffixes qualify.
fn complete(block: &Block<'_>, start: usize, trials: &[Option<Trial>], mut gas: u64) -> bool {
    trials.iter().enumerate().all(|(j, trial)| {
        let Some(Trial::Installed(Run {
            outcome: Outcome::Executed(result),
            ..
        })) = trial
        else {
            return false;
        };
        if block.txs[start + j].gas_limit() > gas {
            return false;
        }
        gas = gas.saturating_sub(result.tx_gas_used());
        true
    })
}

/// None means no whole-window proof. All installed trials must still be
/// validated by the publisher in this case, even after a worker error.
pub(super) fn execute(
    plan: &components::Plan,
    block: &Block<'_>,
    start: usize,
    eligible: &[bool],
    trials: &mut [Option<Trial>],
    options: Options,
) -> (Option<usize>, Accounts) {
    let Options {
        workers,
        mode,
        compact,
        remaining,
        first_window,
    } = options;
    debug_assert_eq!(plan.staged, 0);
    // Hand out disjoint output slots in canonical order. The worker writes
    // directly into the publisher's array without a serial gather.
    let mut homes = vec![workers; trials.len()];
    plan.route(start, eligible, workers, |j, home| homes[j] = home);
    let mut lanes: Vec<Vec<_>> = (0..workers).map(|_| Vec::new()).collect();
    for (j, slot) in trials.iter_mut().enumerate() {
        if homes[j] != workers {
            lanes[homes[j]].push((j, slot));
        }
    }
    let track = mode >= 30 && eligible.len() >= 64 && !eligible.contains(&false);
    let detach = track && mode >= 32 && first_window && start + eligible.len() == block.txs.len();
    let mut marks = vec![Writes::empty(); if track { workers } else { 0 }];
    let run_lane = |lane: Vec<(usize, &mut Option<Trial>)>, mut marks: Option<&mut Writes>| {
        if lane.is_empty() {
            return;
        }
        block.with_worker(|worker| {
            for (j, slot) in lane {
                let i = start + j;
                let Ok((run, mut writes)) = worker.execute(block, i) else {
                    break;
                };
                if let Some(mark) = marks.as_deref_mut() {
                    if detach && !mark.foreign && !mark.accounts.take(block, i, &run, &mut writes) {
                        mark.foreign = true;
                    }
                    for (location, _) in &writes {
                        mark.add(location);
                    }
                }
                if compact {
                    block.memory.install_compact(i, writes);
                } else {
                    block.memory.install_first(i, writes);
                }
                *slot = Some(Trial::Installed(run));
            }
        });
    };
    if track {
        lanes
            .into_par_iter()
            .zip(&mut marks)
            .for_each(|(lane, mark)| run_lane(lane, Some(mark)));
    } else {
        lanes.into_par_iter().for_each(|lane| run_lane(lane, None));
        let valid =
            trials.len() >= 64 && components::validate_window(block, start, workers, trials);
        return (valid.then_some(0), Accounts::default());
    }
    let mut accounts = Accounts::default();
    if detach {
        accounts.0.reserve(trials.len());
        for mark in &mut marks {
            accounts.0.append(&mut mark.accounts.0);
        }
        if accounts.len() != trials.len() || !complete(block, start, trials, remaining) {
            accounts.restore(block);
            let valid = components::validate_window(block, start, workers, trials);
            return (valid.then_some(0), accounts);
        }
    }
    let summary = Summary::new(&marks);
    let width = trials.len().div_ceil(workers);
    let proof: Option<usize> = trials
        .par_chunks(width)
        .enumerate()
        .map(|(part, batch)| {
            let mut skipped = 0;
            for (offset, trial) in batch.iter().enumerate() {
                let j = part * width + offset;
                let tx = start + j;
                let Trial::Installed(run) = trial.as_ref()? else {
                    return None;
                };
                let own = &marks[homes[j]];
                if compact {
                    // A filter hit says nothing about the other reads. Check
                    // each ambiguous location against the final version map.
                    let mut local = true;
                    for read in &run.reads {
                        let one = std::slice::from_ref(read);
                        if !summary.independent(own, block, tx, one) {
                            local = false;
                            if !matches!(block.memory.validate(tx, one), Ok(None)) {
                                return None;
                            }
                        }
                    }
                    skipped += usize::from(local);
                } else if summary.independent(own, block, tx, &run.reads) {
                    skipped += 1;
                } else if !matches!(block.memory.validate(tx, &run.reads), Ok(None)) {
                    return None;
                }
            }
            Some(skipped)
        })
        .sum();
    if proof.is_none() {
        accounts.restore(block);
    }
    (proof, accounts)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn membership_excludes_only_own_lane_and_never_ignores_aliases() {
        let key = Location::Slot(Address::ZERO, U256::ONE);
        let mut lanes = vec![Writes::empty(); 3];
        lanes[0].add(&key);
        let s = Summary::new(&lanes);
        assert!(s.local(&lanes[0], &key));
        assert!(!s.local(&lanes[1], &key));
        lanes[2].add(&key);
        lanes[2].add(&Location::Reset(Address::ZERO));
        let s = Summary::new(&lanes);
        assert!(s.union.reset);
        for lane in &lanes {
            assert!(!s.local(lane, &key));
        }
    }
}
