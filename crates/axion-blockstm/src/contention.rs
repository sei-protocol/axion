//! Schedule repeated contract calls from observed storage changes. Calldata
//! only proposes groups. Neither it nor the sample can validate a result.
use super::*;
use axion_engine::PrefixAction;

const SAMPLE: usize = 4;
const MAX_PREFIX: usize = 12;
const MAX_GROUPS: usize = 8;
const MAX_WRITES: usize = 64;

/// Different methods can address the same object. Use the first ABI word
/// when present and the complete input for shorter calls.
fn key(tx: &DecodedTx) -> &[u8] {
    tx.input().get(4..36).unwrap_or(tx.input())
}

pub(super) struct Calls {
    target: Address,
    groups: Vec<Vec<usize>>,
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
        // Avoid allocating one bucket per call for diffuse inputs.
        let sample = txs.first_chunk::<32>()?;
        if !sample
            .iter()
            .enumerate()
            .any(|(i, tx)| sample[..i].iter().any(|prev| key(prev) == key(tx)))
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
        if txs.iter().all(|tx| key(tx) == key(first)) {
            return Some(Self {
                target: target.into(),
                groups: vec![(0..txs.len()).collect()],
            });
        }
        let mut by_input = HashMap::<&[u8], Vec<usize>>::new();
        for (i, tx) in txs.iter().enumerate() {
            by_input.entry(key(tx)).or_default().push(i);
        }
        // A collection of short queues rarely repays the serial sampling
        // cost. Require a tenth of the road in one group. This still
        // leaves room for private calls alongside eight shared groups.
        let min_size = txs.len().div_ceil(2 * MAX_GROUPS).max(16);
        let mut groups: Vec<_> = by_input
            .into_values()
            .filter(|g| g.len() >= min_size)
            .collect();
        groups.sort_unstable_by_key(|g| (std::cmp::Reverse(g.len()), g[0]));
        if groups.first()?.len() < txs.len().div_ceil(10) {
            return None;
        }
        groups.truncate(MAX_GROUPS);
        Some(Self {
            target: target.into(),
            groups,
        })
    }

    /// For a dominant group, begin a real sequential run. Include intervening
    /// calls in their original order but test only the four group members.
    pub(super) fn run_prefix(
        &mut self,
        env: &Env,
        txs: &[DecodedTx],
        state: &dyn PreState,
        natives: &dyn Natives,
    ) -> Result<PrefixRun, EngineError> {
        let group = &self.groups[0];
        let prefix = group[SAMPLE - 1] + 1;
        if group.len() * 5 < txs.len() * 3 || prefix > MAX_PREFIX {
            return Ok(PrefixRun::Unavailable);
        }
        // Do not sample this group again on a miss. Identical inputs may
        // select sender-private storage. Common reads alone are insufficient.
        let group = self.groups.remove(0);
        let mut shared = Vec::new();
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
            } else {
                shared.retain(|key| {
                    account
                        .storage
                        .get(key)
                        .is_some_and(|slot| slot.is_changed())
                });
            }
            if !shared.is_empty() {
                PrefixAction::Continue
            } else if group.len() == txs.len()
                && index == 1
                && account.changed_storage_slots().next().is_some()
            {
                // Two disjoint nonempty write sets suggest private storage.
                // Keep both calls while the suffix is checked.
                PrefixAction::StopAfter
            } else {
                PrefixAction::Discard
            }
        })?;
        if matches!(output, PrefixRun::Unavailable) {
            METRICS.discarded_prefix.fetch_add(completed, Relaxed);
        }
        Ok(output)
    }

    /// Only called before workers start, with distinct senders and no edges.
    /// Groups are disjoint. The two sampled jobs enter ordinary validation
    /// even if earlier calls outside their group have not yet executed.
    pub(super) fn seed(self, block: &mut Block<'_>, workers: usize) -> usize {
        let mut limit = workers;
        for group in self.groups {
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
        limit
    }
}
