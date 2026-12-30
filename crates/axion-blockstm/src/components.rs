//! Component assignments affect speculative order only. All workers use
//! original indices and the publisher still validates every read.
use super::*;
use crate::{estimate::analyze, policy::group};
use std::collections::HashMap;

const MAX_GROUPS: usize = 16;
// Inferred labels need no per-group VM diagnostics. A larger table can
// preserve independent chains across a long road without more workers.
const MAX_LABELS: usize = 256;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Role {
    Free,
    Repair,
    Chain(usize),
}

// A diagnostic contains no state or outputs. Reuse just the placement
// decision for seven more visits to this group and code version. Group IDs
// are assigned afresh on every road, never taken from the cache.
type Tag = (u64, alloy_primitives::B256, usize, u32);
#[derive(Default, Debug)]
pub(super) struct History(HashMap<Tag, (usize, u8), Fx>);
impl History {
    fn lookup(&mut self, key: Tag) -> Option<usize> {
        let (decision, left) = self.0.get_mut(&key)?;
        if *left == 0 {
            return None;
        }
        *left -= 1;
        Some(*decision)
    }
    fn remember(&mut self, key: Tag, decision: usize) {
        if self.0.len() >= 256 && !self.0.contains_key(&key) {
            self.0.clear();
        }
        self.0.insert(key, (decision, 7));
    }
    pub fn reset(&mut self) {
        self.0.clear();
    }
}

pub(super) struct Plan {
    roles: Vec<Role>,
    pub chains: usize,
    pub linked: usize,
    pub largest: usize,
    pub staged: usize,
    pub probes: usize,
}

// Coalesce two serial chains when a resolved key links their samples.
// Neither a missing edge nor a matching key constitutes a proof.
type Footprint = ([u8; 20], U256);
fn coalesce(roles: &mut [Role], keys: &[Vec<Footprint>]) {
    let mut ids: Vec<_> = (0..keys.len()).collect();
    for (i, slots) in keys.iter().enumerate() {
        for j in 0..i {
            if ids[i] != ids[j] && slots.iter().any(|slot| keys[j].contains(slot)) {
                let (replace, with) = (ids[i], ids[j]);
                for id in &mut ids {
                    if *id == replace {
                        *id = with;
                    }
                }
            }
        }
    }
    for role in roles {
        if let Role::Chain(id) = role {
            *id = ids[*id];
        }
    }
}

pub(super) fn plan(
    vm: Interpreter,
    env: &Env,
    txs: &[DecodedTx],
    state: &dyn PreState,
    natives: &dyn Natives,
    blind: bool,
    history: Option<&Mutex<History>>,
) -> Option<Plan> {
    if txs.len() < 96 || txs.len() > 65536 {
        return None;
    }
    // Bounded screen for diffuse or homogeneous roads.
    let mut sample = [0; 48];
    for (i, key) in sample.iter_mut().enumerate() {
        let start = i * txs.len() / 48;
        let width = (i + 1) * txs.len() / 48 - start;
        *key = group(&txs[start + i.wrapping_mul(2654435761) % width]);
    }
    sample.sort_unstable();
    if sample[0] == sample[47] || !sample.windows(3).any(|k| k[0] == k[2]) {
        return None;
    }
    let mut counts = HashMap::<u64, usize, Fx>::default();
    let mut groups = Vec::with_capacity(txs.len());
    for tx in txs {
        if tx.is_registry() || tx.authorization_list().is_some() {
            return None;
        }
        let key = group(tx);
        groups.push(key);
        *counts.entry(key).or_default() += 1;
    }
    let floor = txs.len().div_ceil(64).max(6);
    let mut heavy: Vec<_> = counts
        .into_iter()
        .filter(|(_, count)| *count >= floor)
        .collect();
    heavy.sort_unstable_by_key(|&(key, count)| (std::cmp::Reverse(count), key));
    heavy.truncate(MAX_GROUPS);
    if heavy.iter().map(|&(_, n)| n).sum::<usize>() * 8 < txs.len() {
        return None;
    }
    let mut roles = vec![Role::Free; txs.len()];
    let mut footprints = Vec::new();
    let mut probes = 0;
    for (id, (key, _)) in heavy.iter().enumerate() {
        let mut slots = Vec::new();
        let indices = || {
            groups
                .iter()
                .enumerate()
                .filter_map(|(i, k)| (k == key).then_some(i))
        };
        let tx = &txs[indices().next()?];
        let target = tx.to()?;
        let info = if blind {
            None
        } else {
            state
                .account_without_code(Address::from(target))
                .ok()
                .flatten()
                .filter(|a| !a.is_code_hash_empty_or_zero())
        };
        let tag = info.as_ref().map(|info| {
            (
                *key,
                info.code_hash,
                tx.input().len(),
                tx.gas_limit().max(1).ilog2(),
            )
        });
        let cached = history
            .zip(tag)
            .and_then(|(h, tag)| h.lock().unwrap_or_else(|e| e.into_inner()).lookup(tag));
        let estimate = || {
            let bytes = state.code_by_hash(info.as_ref()?.code_hash).ok()?;
            analyze(bytes.original_byte_slice(), tx.input())
                .filter(|e| !e.uncertain && e.key.is_some())
        };
        let placement = |action| match action {
            0 => Role::Chain(id),
            2 => Role::Repair,
            _ => Role::Free,
        };
        let role = if blind {
            Role::Chain(id)
        } else if let Some(action) = cached {
            placement(action)
        } else if let Some(e) = estimate() {
            slots.extend([e.key, e.other].into_iter().flatten().map(|s| (target, s)));
            if e.total > 8000 && 2 * e.critical > e.total {
                Role::Chain(id)
            } else {
                Role::Repair
            }
        } else if probes < 8 {
            let selected: Vec<_> = indices()
                .take(8)
                .map(|i| &txs[i])
                .filter(|t| t.input().len() <= 8192)
                .cloned()
                .collect();
            probes += 1;
            let action = sentinel::sample(vm, env, &selected, state, natives);
            if let Some(((h, tag), decision)) = history.zip(tag).zip(action) {
                h.lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remember(tag, decision);
            }
            placement(action.unwrap_or(1))
        } else {
            Role::Free
        };
        if !matches!(role, Role::Chain(_)) {
            slots.clear();
        }
        footprints.push(slots);
        for i in indices() {
            roles[i] = role;
        }
    }
    coalesce(&mut roles, &footprints);
    let mut used = [false; MAX_GROUPS];
    let (mut linked, mut staged) = (0, 0);
    for role in &roles {
        match *role {
            Role::Chain(k) => {
                linked += 1;
                used[k] = true;
            }
            Role::Repair => staged += 1,
            Role::Free => (),
        }
    }
    if linked == 0 && (staged * 4 < txs.len() || staged == txs.len()) {
        return None;
    }
    Some(Plan {
        roles,
        chains: used.into_iter().filter(|v| *v).count(),
        linked,
        largest: 0,
        staged,
        probes,
    })
}

// Called only after joining every worker. No writes may change between
// the check and the publisher accepting the corresponding prefix.
pub(super) fn validate_window(
    block: &Block<'_>,
    start: usize,
    workers: usize,
    trials: &[Option<Trial>],
) -> bool {
    let width = trials.len().div_ceil(workers);
    trials.par_chunks(width).enumerate().all(|(part, batch)| {
        let base = start + part * width;
        batch.iter().enumerate().all(|(offset, trial)| {
            let Some(Trial::Installed(run)) = trial else {
                return false;
            };
            matches!(block.memory.validate(base + offset, &run.reads), Ok(None))
        })
    })
}

impl Plan {
    pub(super) fn free(n: usize) -> Self {
        Self {
            roles: vec![Role::Free; n],
            chains: 0,
            linked: 0,
            largest: 0,
            staged: 0,
            probes: 0,
        }
    }
    pub(super) fn one_chain(n: usize) -> Self {
        Self {
            roles: vec![Role::Chain(0); n],
            chains: 1,
            linked: n,
            largest: n,
            staged: 0,
            probes: 0,
        }
    }

    pub(super) fn from_labels(labels: Vec<Option<u64>>, include_small: bool) -> Option<Self> {
        let n = labels.len();
        let mut counts = HashMap::<u64, usize, Fx>::default();
        for key in labels.iter().flatten() {
            *counts.entry(*key).or_default() += 1;
        }
        let floor = n.div_ceil(MAX_LABELS).max(4);
        // The support floor decides whether to trust the projection.
        // Once it passes, splitting even a pair across workers can lose
        // prevalidation for a whole window. Fit the smaller groups if
        // they all fit within the existing label cap.
        let cutoff = if include_small
            && counts.values().filter(|&&n| n >= 2).count() <= MAX_LABELS
            && counts.values().filter(|&&n| n >= floor).sum::<usize>() * 8 >= n
        {
            2
        } else {
            floor
        };
        counts.retain(|_, v| *v >= cutoff);
        if counts.is_empty() || counts.len() > MAX_LABELS {
            return None;
        }
        let linked = counts.values().sum::<usize>();
        if linked * 8 < n || linked == n && counts.len() == 1 {
            return None;
        }
        let largest = counts.values().copied().max().unwrap_or_default();
        for (i, v) in counts.values_mut().enumerate() {
            *v = i;
        }
        let roles = labels
            .into_iter()
            .map(|label| match label.and_then(|k| counts.get(&k)) {
                Some(&i) => Role::Chain(i),
                None => Role::Free,
            })
            .collect();
        Some(Self {
            roles,
            chains: counts.len(),
            linked,
            largest,
            staged: 0,
            probes: 0,
        })
    }

    pub fn serial(&self) -> bool {
        self.chains == 1 && self.linked == self.roles.len()
    }
    // Pack long chains first, then fill unused capacity with independent
    // calls. Emit each queue in index order even if it owns several keys.
    fn lanes(&self, start: usize, eligible: &[bool], workers: usize) -> Vec<Vec<usize>> {
        let mut lanes = vec![Vec::new(); workers];
        self.route(start, eligible, workers, |j, home| lanes[home].push(j));
        lanes
    }

    pub(super) fn route(
        &self,
        start: usize,
        eligible: &[bool],
        workers: usize,
        assign: impl FnMut(usize, usize),
    ) {
        if self.chains > MAX_GROUPS {
            self.pack::<MAX_LABELS>(start, eligible, workers, assign)
        } else {
            self.pack::<MAX_GROUPS>(start, eligible, workers, assign)
        }
    }

    fn pack<const LIMIT: usize>(
        &self,
        start: usize,
        eligible: &[bool],
        workers: usize,
        mut assign: impl FnMut(usize, usize),
    ) {
        let roles = &self.roles[start..start + eligible.len()];
        let mut lengths = [0; LIMIT];
        for role in roles {
            if let Role::Chain(k) = *role {
                lengths[k] += 1;
            }
        }
        let mut order = std::array::from_fn::<_, LIMIT, _>(|i| i);
        order.sort_unstable_by_key(|&k| std::cmp::Reverse(lengths[k]));
        let mut homes = [0; LIMIT];
        let mut sizes = vec![0; workers];
        let lightest = |sizes: &[usize]| sizes.iter().enumerate().min_by_key(|p| p.1).unwrap().0;
        for k in order {
            if lengths[k] == 0 {
                break;
            }
            homes[k] = lightest(&sizes);
            sizes[homes[k]] += lengths[k];
        }
        for (j, role) in roles.iter().enumerate() {
            if !eligible[j] {
                continue;
            }
            let home = if let Role::Chain(k) = *role {
                homes[k]
            } else {
                let h = lightest(&sizes);
                sizes[h] += 1;
                h
            };
            assign(j, home);
        }
    }

    pub fn execute(
        &self,
        block: &Block<'_>,
        start: usize,
        eligible: &[bool],
        workers: usize,
        trials: &mut [Option<Trial>],
    ) {
        let lanes = self.lanes(start, eligible, workers);
        let results: Vec<_> = lanes
            .into_par_iter()
            .map(|lane| {
                let mut rows = Vec::with_capacity(lane.len());
                if !lane.is_empty() {
                    block.with_worker(|worker| {
                        for j in lane {
                            let i = start + j;
                            let Ok((run, writes)) = worker.execute(block, i) else {
                                break;
                            };
                            let trial = if self.roles[i] == Role::Repair {
                                Trial::Staged(run, writes)
                            } else {
                                // Tentative versions are visible only inside this
                                // block and only to larger transaction indices.
                                block.memory.record(i, writes);
                                Trial::Installed(run)
                            };
                            rows.push((j, trial));
                        }
                    });
                }
                rows
            })
            .collect();
        for (j, trial) in results.into_iter().flatten() {
            trials[j] = Some(trial);
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use Role::*;

    #[test]
    fn history_expires_and_changes_of_code_cannot_reuse_it() {
        use alloy_primitives::B256;
        let mut h = History::default();
        let k = (1, B256::ZERO, 68, 17);
        h.remember(k, 2);
        assert!(h.lookup((1, B256::repeat_byte(7), 68, 17)).is_none());
        for _ in 0..7 {
            assert_eq!(h.lookup(k), Some(2));
        }
        assert!(h.lookup(k).is_none());
        for i in 0..300 {
            h.remember((i, B256::ZERO, 68, 17), 0);
        }
        assert!(h.0.len() <= 256);
        h.reset();
        assert!(h.0.is_empty());
    }

    #[test]
    fn merging_is_transitive_and_scoped_to_the_address() {
        let a = ([1; 20], U256::ZERO);
        let b = ([1; 20], U256::ONE);
        let c = ([2; 20], U256::ONE);
        let mut roles = [Chain(0), Chain(1), Chain(2), Chain(3), Free, Repair];
        coalesce(&mut roles, &[vec![a], vec![b], vec![a, b], vec![c]]);
        assert_eq!(roles[0], roles[1]);
        assert_eq!(roles[0], roles[2]);
        assert_eq!(&roles[3..], &[Chain(3), Free, Repair]);
    }

    #[test]
    fn small_groups_cannot_create_support_or_evict_established_queues() {
        let pairs = |n| (1..=n).flat_map(|i| [Some(i), Some(i)]);
        assert!(Plan::from_labels(pairs(64).collect(), true).is_none());
        let masks = |n| {
            std::iter::repeat_n(Some(0), 128)
                .chain(pairs(n))
                .chain([None, Some(n + 1)])
                .collect::<Vec<_>>()
        };
        let full = Plan::from_labels(masks(255), true).unwrap();
        assert_eq!((full.chains, full.linked, full.largest), (256, 638, 128));
        let base = Plan::from_labels(masks(255), false).unwrap();
        let capped = Plan::from_labels(masks(256), true).unwrap();
        for plan in [base, capped] {
            assert_eq!((plan.chains, plan.linked, plan.largest), (1, 128, 128));
        }
    }

    #[test]
    fn inferred_chains_can_outnumber_diagnostic_groups() {
        for k in [17, 36, 68, 256] {
            let labels = (0..k * 64).map(|i| Some((i % k) as u64)).collect();
            let plan = Plan::from_labels(labels, false).unwrap();
            assert_eq!(plan.chains, k);
            assert_eq!(plan.largest, 64);
            for start in [20, 2068] {
                if start >= k * 64 {
                    continue;
                }
                let n = 2048.min(k * 64 - start);
                let lanes = plan.lanes(start, &vec![true; n], 8);
                let mut owners = vec![None; k];
                for (id, lane) in lanes.iter().enumerate() {
                    assert!(lane.windows(2).all(|w| w[0] < w[1]));
                    for &j in lane {
                        assert_eq!(*owners[(start + j) % k].get_or_insert(id), id);
                    }
                }
                assert_eq!(lanes.iter().map(Vec::len).sum::<usize>(), n);
            }
        }
    }

    #[test]
    fn lanes_preserve_component_order_across_windows_and_skips() {
        let roles = vec![
            Chain(0),
            Free,
            Chain(1),
            Chain(0),
            Free,
            Chain(1),
            Chain(0),
            Repair,
            Chain(0),
        ];
        let plan = Plan {
            roles,
            chains: 2,
            linked: 6,
            largest: 0,
            staged: 1,
            probes: 0,
        };
        let eligible = [true, true, true, true, true, false, true, true];
        let queues = plan.lanes(1, &eligible, 3);
        assert!(queues.iter().all(|q| q.windows(2).all(|p| p[0] < p[1])));
        for (i, j) in [(1, 4), (2, 7)] {
            assert!(queues.iter().any(|q| q.contains(&i) && q.contains(&j)));
        }
        let mut all: Vec<_> = queues.into_iter().flatten().collect();
        all.sort_unstable();
        assert_eq!(all, vec![0, 1, 2, 3, 4, 6, 7]);
    }
}
