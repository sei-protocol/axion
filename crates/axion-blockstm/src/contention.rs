//! Use calldata to order short queues and observed writes to select
//! long ones. Neither the key nor a sample can validate a result.
use super::*;
use axion_engine::PrefixAction;

const SAMPLE: usize = 4;
const MAX_PREFIX: usize = 12;
const MAX_SAMPLED_GROUPS: usize = 8;
const MAX_WRITES: usize = 64;
const MAX_BALANCES: usize = 16;
const MAX_CREDIT_PREFIX: usize = 128;

/// Different methods can address the same object. Use the first ABI word
/// when present and the complete input for shorter calls.
fn key(tx: &DecodedTx) -> &[u8] {
    tx.input().get(4..36).unwrap_or(tx.input())
}

/// A two-word method whose second argument matches both a debit and a
/// credit. This only predicts a good partition. No token ABI is trusted.
fn credit_slot(account: &revm::state::Account, tx: &DecodedTx) -> Option<U256> {
    if tx.input().len() != 68 || !tx.value().is_zero() {
        return None;
    }
    let amount = U256::from_be_slice(&tx.input()[36..]);
    let mut changes = account.changed_storage_slots();
    let mut debit = changes.next()?;
    let mut credit = changes.next()?;
    if changes.next().is_some() {
        return None;
    }
    if debit.1.present_value() > debit.1.original_value() {
        std::mem::swap(&mut debit, &mut credit);
    }
    (debit.1.original_value().checked_sub(amount) == Some(debit.1.present_value())
        && credit.1.original_value().checked_add(amount) == Some(credit.1.present_value()))
    .then_some(*credit.0)
}

pub(super) struct Calls {
    workers: usize,
    target: Address,
    long: Vec<Vec<usize>>,
    short: Vec<Vec<usize>>,
    distinct_keys: bool,
    /// First transaction for each repeated argument and its observed
    /// credit slot. Used only with a retained, sequential prefix.
    pub(super) credits: Vec<(usize, U256)>,
}

impl Calls {
    pub(super) fn find(stm: &BlockStm, txs: &[DecodedTx], natives: &dyn Natives) -> Option<Self> {
        if stm.interpreter != Interpreter::Revm || txs.len() < CONTENTION_SAMPLE {
            return None;
        }
        let first = &txs[0];
        let target = first.to()?;
        if !(4..=256).contains(&first.input().len())
            || natives.addresses().contains(&Address::from(target))
        {
            return None;
        }
        if !txs.iter().all(|tx| {
            tx.to() == Some(target)
                && (4..=256).contains(&tx.input().len())
                && tx.value() == first.value()
                && tx.gas_limit() <= 2_000_000
                && tx.authorization_list().is_none()
                && !tx.is_registry()
        }) || !stm.parallel(txs)
        {
            return None;
        }
        let whole = |distinct_keys| Self {
            workers: stm.workers.get(),
            target: target.into(),
            long: vec![(0..txs.len()).collect()],
            short: Vec::new(),
            distinct_keys,
            credits: Vec::new(),
        };
        if txs.iter().all(|tx| key(tx) == key(first)) {
            return Some(whole(false));
        }
        // A repeated key can first recur well beyond the opening calls.
        // Allocate a queue only on the second occurrence.
        let mut by_input = HashMap::<&[u8], (usize, Vec<usize>)>::with_capacity(txs.len());
        for (i, tx) in txs.iter().enumerate() {
            by_input
                .entry(key(tx))
                .and_modify(|(first, group)| {
                    if group.is_empty() {
                        group.push(*first);
                    }
                    group.push(i);
                })
                .or_insert((i, Vec::new()));
        }
        if by_input.len() == txs.len() {
            // A single method called on distinct objects, e.g. token
            // recipients. Probe the actual writes before choosing a schedule.
            // Unique arguments alone say nothing about storage aliases.
            let input = first.input();
            return (input.len() >= 36
                && first.value().is_zero()
                && txs
                    .iter()
                    .all(|tx| tx.input().len() == input.len() && tx.input()[..4] == input[..4]))
            .then(|| whole(true));
        }
        // A short queue fits within one worker's share by transaction
        // count. Skip serial sampling on it. A pair or triple would
        // have at most one unclaimed job after sampling anyway.
        let share = txs.len().div_ceil(stm.workers.get()).max(SAMPLE - 1);
        let (short, mut groups): (Vec<_>, Vec<_>) = by_input
            .into_values()
            .filter_map(|(_, g)| (!g.is_empty()).then_some(g))
            .partition(|g| g.len() <= share);
        groups.sort_unstable_by_key(|g| (std::cmp::Reverse(g.len()), g[0]));
        Some(Self {
            workers: stm.workers.get(),
            target: target.into(),
            long: groups,
            short,
            distinct_keys: false,
            credits: Vec::new(),
        })
    }

    /// Select mixed calls and the first occurrences needed for prediction.
    /// Bound both serial discovery and the number of slots per lane.
    fn mixed_heads(&self, txs: &[DecodedTx]) -> Option<Vec<usize>> {
        let first = &txs[0];
        if self.distinct_keys
            || self.long.first().is_some_and(|g| g.len() == txs.len())
            || self.long.len() + self.short.len() > MAX_BALANCES
            || first.input().len() != 68
            || !first.value().is_zero()
        {
            return None;
        }
        let groups = self.long.iter().chain(&self.short);
        if !groups.clone().any(|g| g.len() >= SAMPLE) {
            return None;
        }
        if !txs
            .iter()
            .all(|tx| tx.input().len() == 68 && tx.input()[..4] == first.input()[..4])
        {
            return None;
        }
        // If each group fits one worker's share, keep it together.
        // No balance needs a predicted opening, even for a late group.
        if self.by_argument() {
            return Some(Vec::new());
        }
        // Waiting for the last small group can serialize most of a
        // skewed road. Once all long groups are known, keep short groups
        // separate if discovery would take another probe window.
        let mut heads: Vec<_> = self.long.iter().map(|g| g[0]).collect();
        let last_long = *heads.iter().max()?;
        if self.short.iter().all(|g| g[0] < last_long + MAX_PREFIX) {
            heads.extend(self.short.iter().map(|g| g[0]));
        }
        heads.sort_unstable();
        let prefix = *heads.last()? + 1;
        if prefix > MAX_CREDIT_PREFIX.min(txs.len() / 4) {
            return None;
        }
        // When each group can have its own worker, compare the cost
        // of the largest queue (plus two opening calls) with the best
        // possible split after discovery. This assumes equal call cost.
        // Exclude singletons that would need additional queues.
        if self.short.is_empty()
            && self.long.len() <= self.workers
            && self.long[0].len() + 2 <= prefix + (txs.len() - prefix).div_ceil(self.workers)
            && self.long.iter().map(Vec::len).sum::<usize>() == txs.len()
        {
            heads.clear();
        }
        Some(heads)
    }

    fn mixed_prefix(
        &mut self,
        env: &Env,
        txs: &[DecodedTx],
        state: &dyn PreState,
        natives: &dyn Natives,
        heads: &[usize],
    ) -> Result<PrefixRun, EngineError> {
        let prefix = heads.last().map_or(2, |i| (i + 1).max(2));
        let mut completed = 0;
        let mut credits: Vec<(usize, U256)> = Vec::with_capacity(heads.len());
        let run = Sequential.run_until(env, txs, state, natives, prefix, |index, writes| {
            completed += 1;
            let Some(slot) = writes
                .get(&self.target)
                .filter(|a| {
                    a.is_touched() && !a.is_selfdestructed() && a.storage.len() <= MAX_WRITES
                })
                .and_then(|a| credit_slot(a, &txs[index]))
            else {
                return PrefixAction::Discard;
            };
            // Decline if the sample contradicts an earlier mapping in
            // either direction. A singleton may also alias a tracked slot.
            if credits
                .iter()
                .any(|&(i, k)| (key(&txs[i]) == key(&txs[index])) != (k == slot))
            {
                return PrefixAction::Discard;
            }
            if heads.get(credits.len()) == Some(&index) {
                credits.push((index, slot));
            }
            if completed == prefix {
                PrefixAction::StopAfter
            } else {
                PrefixAction::Continue
            }
        })?;
        if matches!(run, PrefixRun::Stopped(_)) {
            if heads.is_empty() {
                // Commit to per-argument queues only after the trial
                // starts. A declined probe can still use the STM groups.
                self.short.append(&mut self.long);
            }
            self.credits = credits;
        } else {
            METRICS
                .discarded_prefix
                .fetch_add(completed as u64, Relaxed);
        }
        Ok(run)
    }

    /// Try a mixed schedule first. Otherwise, when sampling a dominant
    /// group, include intervening calls but inspect only the four members.
    pub(super) fn run_prefix(
        &mut self,
        env: &Env,
        txs: &[DecodedTx],
        state: &dyn PreState,
        natives: &dyn Natives,
    ) -> Result<PrefixRun, EngineError> {
        if let Some(heads) = self.mixed_heads(txs) {
            return self.mixed_prefix(env, txs, state, natives, &heads);
        }
        let Some(group) = self.long.first() else {
            return Ok(PrefixRun::Unavailable);
        };
        let prefix = group[SAMPLE - 1] + 1;
        if group.len() * 5 < txs.len() * 3 || prefix > MAX_PREFIX {
            return Ok(PrefixRun::Unavailable);
        }
        let mut shared = Vec::new();
        let mut credit = None;
        let mut completed = 0;
        let output = Sequential.run_until(env, txs, state, natives, prefix, |index, writes| {
            completed += 1;
            if !group[..SAMPLE].contains(&index) {
                return PrefixAction::Continue;
            }
            let Some(account) = writes.get(&self.target) else {
                return PrefixAction::Discard;
            };
            if !account.is_touched()
                || account.is_selfdestructed()
                || account.storage.len() > MAX_WRITES
            {
                return PrefixAction::Discard;
            }
            if index == group[0] {
                shared.extend(account.changed_storage_slots().map(|(key, _)| *key));
                if group.len() == txs.len() && !self.distinct_keys {
                    credit = credit_slot(account, &txs[index]);
                }
            } else {
                shared.retain(|key| {
                    account
                        .storage
                        .get(key)
                        .is_some_and(|slot| slot.is_changed())
                });
                if credit.is_some() && credit != credit_slot(account, &txs[index]) {
                    credit = None;
                }
            }
            // The single-group case requires all four samples to agree.
            if index + 1 == SAMPLE && shared.len() == 1 {
                if let Some(slot) = credit.filter(|_| {
                    txs.iter()
                        .all(|tx| tx.input().len() == 68 && tx.input()[..4] == txs[0].input()[..4])
                }) {
                    self.credits.push((0, slot));
                    return PrefixAction::StopAfter;
                }
            }
            if !shared.is_empty() {
                PrefixAction::Continue
            } else if self.distinct_keys && index < 2 && !account.storage.is_empty() {
                // A zero-value token transfer can read both balances without
                // changing either. Keep the two calls and certify the suffix
                // even when one or both write sets are empty.
                if index == 0 {
                    PrefixAction::Continue
                } else {
                    PrefixAction::StopAfter
                }
            } else if group.len() == txs.len()
                && index == 1
                && account.changed_storage_slots().next().is_some()
                && txs.iter().all(|tx| tx.input() == txs[0].input())
            {
                // Two disjoint nonempty write sets suggest private storage.
                // Keep both calls while the suffix is checked.
                PrefixAction::StopAfter
            } else {
                PrefixAction::Discard
            }
        })?;
        // Keep the ordered positions for a shared balance. On a miss
        // remove this group so that STM will not sample it again.
        if self.credits.is_empty() {
            self.long.remove(0);
        }
        if matches!(output, PrefixRun::Unavailable) {
            METRICS.discarded_prefix.fetch_add(completed, Relaxed);
        }
        Ok(output)
    }

    /// Each repeated argument has one unique first position. Its group
    /// already lists every matching transaction in block order.
    pub(super) fn credit_positions(&self, head: usize) -> Option<&[usize]> {
        self.long
            .iter()
            .chain(&self.short)
            .find(|group| group[0] == head)
            .map(Vec::as_slice)
    }

    fn by_argument(&self) -> bool {
        self.long.is_empty() && !self.short.is_empty() && self.credits.is_empty()
    }

    pub(super) fn retry_serially(&self) -> bool {
        self.by_argument() || !self.credits.is_empty()
    }

    /// Predicted calls retain their original range, even if some
    /// positions move to independent queues. Only whole short groups
    /// without predicted balances can leave those ranges.
    pub(super) fn homes(&self, start: usize, n: usize, width: usize) -> (Vec<usize>, usize) {
        let (mut homes, ranges) = if self.by_argument() {
            (vec![usize::MAX; n], 0)
        } else {
            let homes = (0..n).map(|i| i / width).collect();
            let ranges = n.div_ceil(width);
            // The mixed prefix predicted either all repeated arguments
            // or just the long ones. In the latter case the short ones
            // still need their own queues after the ordered ranges.
            if self.credits.is_empty() || self.credits.len() != self.long.len() {
                return (homes, ranges);
            }
            (homes, ranges)
        };
        for (lane, group) in self.short.iter().enumerate() {
            for &i in group {
                if i >= start {
                    homes[i - start] = ranges + lane;
                }
            }
        }
        if ranges != 0 {
            return (homes, ranges + self.short.len());
        }
        let mut singles = 0usize;
        for lane in &mut homes {
            if *lane == usize::MAX {
                *lane = self.short.len() + singles / width;
                singles += 1;
            }
        }
        (homes, self.short.len() + singles.div_ceil(width))
    }

    /// Only called before workers start, with distinct senders and no edges.
    /// Groups are disjoint. The two sampled jobs enter ordinary validation
    /// even if earlier calls outside their group have not yet executed.
    pub(super) fn seed(self, block: &mut Block<'_>, workers: usize) -> usize {
        let mut limit = workers;
        // When many short queues can fill the pool alongside one long
        // queue, keep the workers and hand off the long chain directly.
        // As with the worker cap, require a shared write first.
        let skew = self.long.len() == 1 && self.short.len() >= workers;
        for group in self.long.into_iter().take(MAX_SAMPLED_GROUPS) {
            for &i in &group[..2] {
                block.scheduler.claim_sample(i);
                // There are no waiters or outstanding validations to hand off.
                let next = block.try_execute(&mut block.evm(), i, 0);
                debug_assert!(next.is_none());
                if block.scheduler.done() {
                    return 1;
                }
            }
            let Some(a) = block.memory.sample_slots(group[0], MAX_WRITES) else {
                continue;
            };
            let Some(b) = block.memory.sample_slots(group[1], MAX_WRITES) else {
                continue;
            };
            if a.iter().any(|key| b.contains(key)) {
                // The first two have finished. Only chain unclaimed jobs.
                for pair in group[2..].windows(2) {
                    block.scheduler.park_sender(pair[0], pair[1]);
                }
                // Estimate useful execution parallelism from the longest
                // predicted chain, leaving one extra worker for validation.
                limit = limit.min(1 + block.txs.len().div_ceil(group.len()));
            }
        }
        for group in self.short {
            for pair in group.windows(2) {
                block.scheduler.park_sender(pair[0], pair[1]);
            }
        }
        if skew && limit < workers {
            block.scheduler.prioritize_paths(workers);
            return workers;
        }
        limit
    }
}
