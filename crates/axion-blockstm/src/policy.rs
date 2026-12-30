//! Local scheduling from bandit feedback. One decision per road before execution.
//! The policy never certifies a read. Only observe() receives timing and conflicts.
//! Mode 3 pools related contexts. Mode 4 is the earlier forced-exploration RD
//! control. Mode 5 disables pooling. Mode 6 suppresses transaction hints
//! beyond the call identity. Mode 12 also learns across first visits to
//! previously unseen contracts in the same code family. Code identity is a scheduling hint only.
use alloy_primitives::{Address, B256};
use axion_engine::PreState;
use axion_evm_tx::DecodedTx;
use std::collections::{hash_map::DefaultHasher, BTreeMap};
use std::hash::{Hash, Hasher};

#[path = "admission.rs"]
mod admission;
const SERIAL: usize = 0;
const STM: usize = 1;
const SLICE: usize = 2;
const ARMS: [usize; 3] = [STM, SLICE, SERIAL];
const CAP: usize = 256;
const SAMPLE: usize = 32;
type Row = [f64; 3];

#[derive(Debug, Clone, Copy)]
pub(crate) struct Decision {
    pub action: usize,
    // IDS reports estimated information about the fastest arm in a binary
    // feedback observation. Mode 4 reports the fitted channel rate instead.
    pub bits: f64,
    pub regret: f64, // predicted opportunity cost per transaction in ns
    pub context: u64,
    pub hint: u64,
    pub probe: bool,
}

fn hash<T: Hash>(x: T) -> u64 {
    let mut h = DefaultHasher::new();
    x.hash(&mut h);
    h.finish()
}

#[derive(Debug, Default, Copy, Clone)]
struct Features {
    x: u64,
    y: u64,
    shape: u64,
    target: Option<[u8; 20]>,
    selector: Option<u64>,
    code: Option<B256>,
    family: Option<u64>,
    focus: Option<u64>,
}
impl Features {
    fn key(self) -> (u64, u64) {
        // Distinguish upgrades at the same target without perturbing draws.
        (self.code.map_or(self.x, |h| hash((self.x, h))), self.y)
    }
}
// Compare the first 1024 instructions, retaining PUSH widths but skipping
// immediates. Length limits accidental merges of unrelated long programs.
// Neither a bytecode match nor this lossy signature certifies execution.
fn code_family(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() {
        return None;
    }
    let mut h = DefaultHasher::new();
    bytes.len().hash(&mut h);
    let mut pc = 0;
    for _ in 0..1024 {
        let Some(&op) = bytes.get(pc) else { break };
        h.write_u8(op);
        pc += 1;
        if (0x60..=0x7f).contains(&op) {
            pc += usize::from(op - 0x5f);
            if pc > bytes.len() {
                return None;
            }
        }
    }
    Some(h.finish())
}
fn repeats(xs: &mut [u64]) -> usize {
    xs.sort_unstable();
    xs.windows(2).filter(|p| p[0] == p[1]).count()
}
fn dominant<T: Ord + Copy>(xs: &mut [T]) -> Option<T> {
    xs.sort_unstable();
    let candidate = xs[xs.len() / 2];
    (xs.iter().filter(|&&v| v == candidate).count() * 2 > xs.len()).then_some(candidate)
}
// Group by destination, selector and first argument. Only the scheduler
// uses this grouping. It does not imply a common storage footprint.
pub(crate) fn group(tx: &DecodedTx) -> u64 {
    let data = tx.input();
    hash((tx.to(), &data[..data.len().min(36)]))
}
fn focus(txs: &[DecodedTx]) -> Option<u64> {
    let n = txs.len().min(SAMPLE);
    if n == 0 {
        return None;
    }
    let mut keys = [0; SAMPLE];
    for (i, key) in keys[..n].iter_mut().enumerate() {
        *key = group(&txs[i * txs.len() / n]);
    }
    let key = dominant(&mut keys[..n])?;
    (keys[..n].iter().filter(|&&k| k == key).count() * 3 >= n * 2).then_some(key)
}

fn features(txs: &[DecodedTx], mode: usize) -> Features {
    let n = SAMPLE.min(txs.len());
    if n == 0 {
        return Features::default();
    }
    let mut families = [0; SAMPLE];
    let mut selectors = families;
    let mut targets = [None; SAMPLE];
    let mut senders = families;
    let mut args = families;
    let mut arg2 = families;
    let mut gas = families;
    let mut sizes = families;
    let mut listed = [0; 4 * SAMPLE];
    let mut lists = 0;
    let mut nonzero = 0;
    let mut args2 = 0;
    for i in 0..n {
        let tx = &txs[i * txs.len() / n];
        let input = tx.input();
        let to = tx.to();
        let selector = input.get(..4).unwrap_or_default();
        selectors[i] = hash(selector);
        let call = (!input.is_empty()).then_some(to);
        targets[i] = call.flatten();
        families[i] = hash((selectors[i], hash(call)));
        if mode == 6 {
            continue;
        }
        let arg = input.get(4..36).unwrap_or_default();
        nonzero += usize::from(arg.iter().any(|b| *b != 0));
        args[i] = hash((to, arg));
        if let Some(word) = input.get(36..68) {
            arg2[args2] = hash((to, word));
            args2 += 1;
        }
        gas[i] = tx.gas_limit().max(1).ilog2() as u64;
        sizes[i] = input.len().saturating_add(1).ilog2() as u64;
        senders[i] = hash(tx.sender);
        if let Some(al) = tx.access_list() {
            for item in al.iter().take(2) {
                if item.storage_keys.is_empty() {
                    listed[lists] = hash(item.address);
                    lists += 1
                }
                for key in item.storage_keys.iter().take(2) {
                    listed[lists] = hash((item.address, key));
                    lists += 1;
                }
            }
        }
    }
    let majority = dominant(&mut families[..n]);
    let size = txs.len().ilog2();
    let mut f = Features {
        x: hash((size, majority)),
        selector: dominant(&mut selectors[..n]),
        target: dominant(&mut targets[..n]).flatten(),
        ..Default::default()
    };
    if mode != 6 {
        let hits = repeats(&mut args[..n]);
        f.y = u64::from(hits * 4 > n)
            | (u64::from(repeats(&mut senders[..n]) * 4 > n) << 1)
            | (u64::from(nonzero * 2 > n) << 2)
            | (u64::from(lists != 0) << 3)
            | (u64::from(repeats(&mut listed[..lists]) * 4 > lists) << 4);
        if mode != 4 {
            gas[..n].sort_unstable();
            sizes[..n].sort_unstable();
            f.y |= (u64::from(repeats(&mut arg2[..args2]) * 4 > n) << 5)
                | (u64::from(hits * 4 >= n * 3) << 6)
                | (gas[n / 2] << 7)
                | (sizes[n / 2] << 13);
        }
    }
    if mode == 16 {
        f.focus = focus(txs);
        f.x = hash((f.x, f.focus));
    }
    f.shape = hash((size, majority.is_some(), f.y));
    f
}

#[derive(Clone, Copy, Debug, Default)]
struct Cost {
    n: u64,
    ns: f64,
    variance: f64,
    conflicts: f64,
    last: u64,
    spikes: u8,
}
impl Cost {
    fn observe(&mut self, ns: f64, conflicts: f64, visit: u64, old: bool) {
        let weight = 1. / ((self.n + 1).min(if old { 6 } else { 10 }) as f64);
        let diff = ns - self.ns;
        self.variance = (1. - weight) * (self.variance + weight * diff * diff);
        self.ns += weight * diff;
        self.conflicts += weight * (conflicts - self.conflicts);
        self.n += 1;
        self.last = visit;
    }
    fn noise(&self) -> f64 {
        if self.n <= 1 {
            0.12
        } else {
            (self.variance.sqrt() / self.ns).clamp(0.06, 0.35)
        }
    }
}

#[derive(Debug, Default)]
struct Leaf {
    f: Features,
    last: u64,
    visits: u64,
    last_probe: u64,
    mass: f64,
    arms: [Cost; 3],
    reset_at: Option<u64>,
    diagnostic: Option<(usize, u64)>,
}
impl Leaf {
    fn update(&mut self, d: Decision, ns: f64, conflicts: f64, old: bool) {
        self.visits += 1;
        let a = &mut self.arms[d.action];
        let spike = a.n != 0 && (ns > a.ns * 1.50 || ns < a.ns * 0.60);
        a.spikes = if spike { a.spikes.saturating_add(1) } else { 0 };
        // Abrupt changes in conflict behavior are stronger evidence than a single
        // wall-clock outlier. Relearn this context only and quarantine its priors.
        let conflict_jump = (conflicts - a.conflicts).abs();
        let drift = if old {
            !d.probe && a.n >= 2 && (ns > 1.5 * a.ns || conflict_jump > 0.5)
        } else {
            a.spikes >= 2
                || (a.n != 0
                    && (conflict_jump > 0.5
                        || (d.action == STM
                            && ((conflicts > 0.02) != (a.conflicts > 0.02))
                            && spike)))
        };
        if drift {
            self.arms = [Cost::default(); 3];
            self.reset_at = Some(self.visits);
        }
        self.arms[d.action].observe(ns, conflicts, self.visits, old);
        if d.probe {
            self.last_probe = self.visits;
        }
    }
}

#[derive(Debug, Default, Clone, Copy)]
struct Prior {
    weight: f64,
    total: f64,
    sq: f64,
    examples: u32,
}
impl Prior {
    fn add(&mut self, w: f64, ratio: f64) {
        self.weight += w;
        self.total += w * ratio;
        self.sq += w * ratio * ratio;
        self.examples += 1;
    }
    fn mean(self) -> f64 {
        self.total / self.weight.max(1e-12)
    }
    fn spread(self) -> f64 {
        (self.sq / self.weight.max(1e-12) - self.mean().powi(2))
            .max(0.)
            .sqrt()
    }
}

#[derive(Debug)]
pub(crate) struct Policy {
    mode: usize,
    clock: u64,
    leaves: BTreeMap<(u64, u64), Leaf>,
    families: BTreeMap<B256, (u64, Option<u64>)>,
    pools: BTreeMap<(u64, u64), Leaf>,
}
impl Policy {
    pub(crate) fn new(mode: usize) -> Self {
        Self {
            mode,
            clock: 0,
            leaves: BTreeMap::new(),
            families: BTreeMap::new(),
            pools: BTreeMap::new(),
        }
    }
    pub(crate) fn choose(&mut self, txs: &[DecodedTx], state: &dyn PreState) -> Decision {
        let mut f = features(txs, self.mode);
        if self.mode != 4 {
            self.describe(&mut f, state);
        }
        self.select(f)
    }
    fn describe(&mut self, f: &mut Features, state: &dyn PreState) {
        // No read for transfers, creations or fragmented destinations. Refresh
        // the hash every road, caching by content, never by mutable address.
        let Some(target) = f.target else { return };
        let Ok(Some(info)) = state.account_without_code(Address::from(target)) else {
            return;
        };
        if info.is_code_hash_empty_or_zero() {
            return;
        }
        let key = info.code_hash;
        f.code = Some(key);
        if let Some((last, family)) = self.families.get_mut(&key) {
            *last = self.clock;
            f.family = *family;
            return;
        }
        // Missing optional code should not fail execution or poison the cache.
        let Ok(code) = state.code_by_hash(key) else {
            return;
        };
        f.family = code_family(code.original_byte_slice());
        if self.families.len() == CAP {
            if let Some((&oldest, _)) = self.families.iter().min_by_key(|(_, entry)| entry.0) {
                self.families.remove(&oldest);
            }
        }
        self.families.insert(key, (self.clock, f.family));
    }
    fn select(&mut self, f: Features) -> Decision {
        self.clock += 1;
        let key = f.key();
        if self.leaves.len() >= CAP && !self.leaves.contains_key(&key) {
            if let Some((&k, _)) = self.leaves.iter().min_by_key(|(_, leaf)| leaf.last) {
                self.leaves.remove(&k);
            }
        }
        let leaf = self.leaves.entry(key).or_default();
        leaf.f = f;
        leaf.last = self.clock;
        let d = Decision {
            action: STM,
            bits: 0.,
            regret: 0.,
            context: key.0,
            hint: f.y,
            probe: false,
        };
        // Sampling depends only on the past, never on a hidden execution result.
        let u = (hash((self.clock, (f.x, f.y))) >> 11) as f64 / ((1u64 << 53) as f64);
        if self.mode == 4 {
            return self.cold_control(d, u);
        }
        let leaf = &self.leaves[&key];
        // Ordinary transfer needs observations of *two* engines at the same
        // destination. If every contract is new this never happens. A pool
        // tracks comparisons across cold destinations. Use it only until the
        // first local observation, then local history takes precedence.
        if matches!(self.mode, 12 | 13 | 15 | 16) && leaf.visits == 0 {
            if let Some(pool) = f.family.and_then(|code| self.pools.get(&(code, f.shape))) {
                if self.clock - pool.last <= 64 {
                    return route(pool, [Prior::default(); 3], d, u);
                }
            }
        }
        let priors = self.priors(leaf);
        route(leaf, priors, d, u)
    }
    // Form leave-one-leaf-out priors on *relative* speed. Each sibling
    // contributes once at its most specific level. No selected action is
    // counted as a win absent both baseline and challenger observations.
    fn priors(&self, local: &Leaf) -> [Prior; 3] {
        let mut out = [Prior::default(); 3];
        let f = local.f;
        if self.mode == 5 || local.reset_at.is_some_and(|t| local.visits - t < 4) {
            return out;
        }
        let local_key = f.key();
        for (&key, remote) in &self.leaves {
            if remote.f.shape != f.shape || key == local_key {
                continue;
            }
            let baseline = remote.arms[STM];
            if baseline.n == 0 {
                continue;
            }
            let affinity = if f.code.is_some() && remote.f.code == f.code {
                1.25
            } else if f.selector.is_some() && remote.f.selector == f.selector {
                1.0
            } else if f.family.is_some() && remote.f.family == f.family {
                0.85
            } else if f.target.is_some() && remote.f.target == f.target {
                0.65
            } else {
                0.15
            };
            let age = self.clock - remote.last;
            if age > 512 {
                continue;
            }
            let relevance = affinity / (1. + age as f64 / 64.);
            let local_base = local.arms[STM];
            if local_base.n != 0 && (local_base.conflicts - baseline.conflicts).abs() > 0.25 {
                continue;
            }
            for a in [SERIAL, SLICE] {
                let trial = remote.arms[a];
                if trial.n == 0 {
                    continue;
                }
                // Effective number of matched observations under equal relative
                // noise. Repeated cheap wins help even before the next STM audit.
                let paired = (2. / (1. / trial.n as f64 + 1. / baseline.n as f64)).min(3.);
                out[a].add(relevance * paired, (trial.ns / baseline.ns).clamp(0.1, 4.0));
            }
        }
        out
    }
    pub(crate) fn observe(&mut self, d: Decision, elapsed_ns: u64, txs: usize, conflicts: usize) {
        debug_assert!(d.bits.is_finite() && d.regret.is_finite());
        let key = (d.context, d.hint);
        if self.mode == 4 {
            for row in self.leaves.values_mut().filter(|row| row.f.x == d.context) {
                row.mass *= 0.97;
            }
        }
        // An overlapping road can evict this row while the engine is running.
        if let Some(leaf) = self.leaves.get_mut(&key) {
            let n = txs.max(1) as f64;
            leaf.mass += 1.;
            let cost = (elapsed_ns as f64 / n).max(1.);
            let crowd = conflicts.min(txs) as f64 / n;
            leaf.update(d, cost, crowd, self.mode == 4);
            if matches!(self.mode, 12 | 13 | 15 | 16) {
                if let Some(code) = leaf.f.family {
                    let family = (code, leaf.f.shape);
                    if self.pools.len() >= CAP && !self.pools.contains_key(&family) {
                        if let Some((&oldest, _)) = self.pools.iter().min_by_key(|(_, p)| p.last) {
                            self.pools.remove(&oldest);
                        }
                    }
                    let pool = self.pools.entry(family).or_default();
                    if self.clock - pool.last > 64 {
                        *pool = Leaf::default();
                    }
                    pool.last = self.clock;
                    pool.update(d, cost, crowd, false);
                }
            }
        }
    }
}

// A three-point approximation to each arm's predictive distribution.
// An observation is quantized to above/below the predicted mean. Estimate
// information about the identity of the cheapest arm, not about timing noise.
#[derive(Default)]
struct Model {
    gain: Row,
    regret: Row,
    downside: Row,
}
fn entropy(p: f64) -> f64 {
    if p <= 0. || p >= 1. {
        0.
    } else {
        -p * p.log2() - (1. - p) * (1. - p).log2()
    }
}
fn predict(mean: Row, sigma: Row, noise: Row) -> Model {
    let mut m = Model::default();
    let z = [-3f64.sqrt(), 0., 3f64.sqrt()];
    let weight = [1. / 6., 2. / 3., 1. / 6.];
    let mut cost = [[0.; 3]; 3];
    let mut high = [[0.; 3]; 3];
    for a in ARMS {
        for (i, &sample) in z.iter().enumerate() {
            cost[a][i] = (mean[a] + sigma[a] * sample).max(0.03);
            high[a][i] = 1. / (1. + (-1.7 * sigma[a] * sample / noise[a]).exp());
        }
    }
    let mut winner = [0.; 3];
    let mut joint = [[0.; 3]; 3];
    for i in 0..3 {
        for j in 0..3 {
            for k in 0..3 {
                let p = weight[i] * weight[j] * weight[k];
                let idx = [i, j, k];
                let c = [cost[0][i], cost[1][j], cost[2][k]];
                let best = argmin(c);
                winner[best] += p;
                for a in ARMS {
                    joint[best][a] += p * high[a][idx[a]];
                    m.regret[a] += p * (c[a] - c[best]);
                    m.downside[a] += p * (c[a] - c[STM]).max(0.);
                }
            }
        }
    }
    for a in ARMS {
        // Marginal observation has entropy one by symmetry.
        let mut conditional = 0.;
        for w in ARMS {
            if winner[w] > 0. {
                conditional += winner[w] * entropy(joint[w][a] / winner[w]);
            }
        }
        m.gain[a] = (1. - conditional).max(0.);
    }
    m
}
fn argmin(v: Row) -> usize {
    let mut best = STM;
    for a in ARMS {
        if v[a] < v[best] {
            best = a;
        }
    }
    best
}
fn route(leaf: &Leaf, prior: [Prior; 3], mut d: Decision, u: f64) -> Decision {
    let b = leaf.arms[STM];
    if b.n == 0 {
        // At most one first-touch probe from strong sibling evidence.
        if leaf.visits == 0 {
            let mut cutoff = 0.78;
            for a in [SLICE, SERIAL] {
                let p = prior[a];
                let upper = p.mean() + p.spread();
                if p.examples > 0 && p.weight >= 1. && upper < cutoff {
                    cutoff = upper;
                    d.action = a;
                    d.probe = true;
                }
            }
        }
        return d;
    }
    let crowded = b.conflicts > 0.;
    let concentrated = d.hint & 0x11 != 0 && d.hint >> 13 != 0;
    let expensive = (d.hint >> 7) & 63 >= 17 || b.ns > 8_000.;
    // Nominal ratios are weak cold-start assumptions, not counterfactual
    // measurements. STM supplies the observed local timescale.
    let mut mean = [
        if b.conflicts >= 0.95 {
            0.90
        } else if crowded {
            1.05
        } else {
            1.85
        },
        1.,
        if crowded && (expensive || concentrated) {
            0.80
        } else if crowded || concentrated {
            0.95
        } else {
            1.21
        },
    ];
    let mut sigma = [if crowded { 0.23 } else { 0.38 }, 0., 0.30];
    let mut noise = [0.13; 3];
    let mut incumbent = STM;
    let mut threshold = 0.98;
    for a in ARMS {
        let local = leaf.arms[a];
        let p = prior[a];
        let w = p.weight.min(if local.n == 0 { 2. } else { 0.5 });
        let n = local.n.min(10) as f64;
        if local.n != 0 {
            let actual = (local.ns / b.ns).clamp(0.05, 10.);
            mean[a] = (actual * n + p.mean() * w) / (n + w);
            noise[a] = actual * local.noise();
            sigma[a] = (noise[a] / n.sqrt()).max(0.025);
            // Require a margin on both local and pooled estimates. Expensive
            // underestimates cost more than passing up a marginal win.
            let upper = actual.max(mean[a]) + 0.35 * sigma[a];
            if a != STM && upper < threshold {
                threshold = upper;
                incumbent = a;
            }
        } else if w > 0. {
            mean[a] = (mean[a] + p.mean() * w) / (1. + w);
            sigma[a] = ((sigma[a] * sigma[a] + w * p.spread().powi(2)) / (1. + w))
                .sqrt()
                .max(0.10);
        }
    }
    let m = predict(mean, sigma, noise);
    let loss = |a: usize| m.regret[a] + 0.75 * m.downside[a];
    let mut chosen = incumbent;
    let stale = leaf.visits - b.last >= 16;
    let pause = leaf.visits - leaf.last_probe;
    let urgent = crowded && leaf.arms[SLICE].n == 0;
    // Keep probes sparse on roads where STM already exhibits no contention.
    let interval = if crowded {
        8
    } else if concentrated && expensive {
        4
    } else {
        48
    };
    if stale {
        chosen = STM;
    } else if urgent
        || pause >= interval
        || (crowded && leaf.arms[SERIAL].n == 0 && incumbent == STM)
    {
        // Minimize the information ratio of a randomized two-arm policy.
        // Each candidate is mixed with the conservatively admitted incumbent.
        let mut best = loss(incumbent).powi(2) / (m.gain[incumbent] + 1e-10);
        let mut mix = 0.;
        let mut alternate = incumbent;
        for a in ARMS {
            if a == incumbent {
                continue;
            }
            if leaf.arms[a].n != 0 && mean[a] > 1.20 && leaf.visits - leaf.arms[a].last < 32 {
                continue;
            }
            for step in 1..=8 {
                let p = step as f64 / 8.;
                let risk = loss(incumbent) * (1. - p) + loss(a) * p;
                let gain = m.gain[incumbent] * (1. - p) + m.gain[a] * p;
                let ratio = risk * risk / (gain + 1e-10);
                if ratio < best {
                    best = ratio;
                    alternate = a;
                    mix = p;
                }
            }
        }
        if u < mix {
            chosen = alternate;
        }
        // Periodic refresh prevents a low-variance posterior from locking
        // out a previously bad arm indefinitely following a regime change.
        if pause >= 48 && chosen == incumbent {
            if let Some(a) = ARMS
                .into_iter()
                .filter(|a| *a != incumbent)
                .min_by_key(|&a| (leaf.arms[a].last, a != SLICE))
            {
                if leaf.visits - leaf.arms[a].last >= 48 {
                    chosen = a;
                }
            }
        }
    }
    d.action = chosen;
    d.probe = chosen != incumbent;
    d.regret = m.regret[chosen] * b.ns;
    d.bits = m.gain[chosen];
    d
}

// Control policy. Estimate a source distribution over hint buckets within
// the same road family. Blahut-Arimoto minimizes the expected extra time at
// a 0.5-bit average mutual-information budget, with forced probes separate.
#[derive(Clone, Copy, Debug, Default)]
struct Channel {
    current: Row,
    bits: f64,
    regret: f64,
}
fn fit(rows: &[(f64, Row)], current: usize, budget: f64) -> Channel {
    let mass: f64 = rows.iter().map(|r| r.0).sum();
    let mut constant = [0.; 3];
    let mut worst = 0f64;
    for &(n, loss) in rows {
        for a in ARMS {
            constant[a] += n * loss[a] / mass;
            worst = worst.max(loss[a]);
        }
    }
    let always = argmin(constant);
    let mut best = Channel {
        regret: constant[always],
        ..Channel::default()
    };
    best.current[always] = 1.;
    if budget <= 0. || best.regret == 0. {
        return best;
    }
    let mut likelihood = vec![[0.; 3]; rows.len()];
    let mut at = |slope: f64| {
        for (v, (_, loss)) in likelihood.iter_mut().zip(rows) {
            for a in ARMS {
                v[a] = if loss[a] == 0. {
                    1.
                } else {
                    (-slope * loss[a]).exp2().max(1e-150)
                };
            }
        }
        let conditional = |i: usize, q: Row| {
            let mut k = likelihood[i];
            for a in ARMS {
                k[a] *= q[a];
            }
            let denominator = k.iter().sum::<f64>();
            k.map(|v| v / denominator)
        };
        let mut q = [1. / 3.; 3];
        let mut channel = Channel::default();
        for _ in 0..64 {
            let mut next = [0.; 3];
            for (i, &(n, _)) in rows.iter().enumerate() {
                let k = conditional(i, q);
                for a in ARMS {
                    next[a] += n / mass * k[a];
                }
            }
            let converged = ARMS.iter().all(|&a| (q[a] - next[a]).abs() < 1e-10);
            q = next.map(|v| v.max(1e-120));
            if converged {
                break;
            }
        }
        let mut marginal = [0.; 3];
        for (i, &(n, loss)) in rows.iter().enumerate() {
            let k = conditional(i, q);
            if i == current {
                channel.current = k;
            }
            for a in ARMS {
                let p = n / mass * k[a];
                marginal[a] += p;
                channel.regret += p * loss[a];
                if k[a] > 0. {
                    channel.bits += p * k[a].log2();
                }
            }
        }
        for p in marginal {
            if p > 0. {
                channel.bits -= p * p.log2();
            }
        }
        channel.bits = channel.bits.max(0.);
        channel
    };
    let perfect = at(f64::INFINITY);
    if perfect.bits <= budget {
        return perfect;
    }
    let mut lower = 0.;
    let mut upper = 1. / worst;
    for _ in 0..32 {
        let c = at(upper);
        if c.bits > budget {
            break;
        }
        if c.regret < best.regret {
            best = c;
        }
        lower = upper;
        upper *= 2.;
    }
    for _ in 0..18 {
        let mid = (lower + upper) / 2.;
        let c = at(mid);
        if c.bits > budget {
            upper = mid;
        } else {
            lower = mid;
            if c.regret < best.regret {
                best = c;
            }
        }
    }
    best
}
impl Policy {
    fn cold_control(&self, mut d: Decision, u: f64) -> Decision {
        let leaf = &self.leaves[&(d.context, d.hint)];
        for a in [STM, SERIAL, SLICE] {
            if leaf.arms[a].n == 0 || leaf.visits - leaf.arms[a].last >= 16 {
                d.action = a;
                d.probe = true;
                return d;
            }
        }
        let mut rows = Vec::new();
        let mut current = 0;
        for l in self.leaves.values() {
            if l.f.x != d.context || l.arms.iter().any(|a| a.n == 0) {
                continue;
            }
            if l.f.y == d.hint {
                current = rows.len();
            }
            let costs = l.arms.map(|a| a.ns);
            let min = costs[argmin(costs)];
            rows.push((l.mass, costs.map(|v| v - min)));
        }
        let c = fit(&rows, current, 0.5);
        d.action = if u < c.current[0] {
            SERIAL
        } else if u < c.current[0] + c.current[1] {
            STM
        } else {
            SLICE
        };
        d.bits = c.bits;
        d.regret = c.regret;
        d
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::U256;
    use axion_engine::StateReadError;
    use revm::state::{AccountInfo, Bytecode};
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

    #[derive(Default)]
    struct State {
        reads: AtomicUsize,
        loads: AtomicUsize,
        code: Bytecode,
    }
    impl PreState for State {
        fn account(&self, _: Address) -> Result<Option<AccountInfo>, StateReadError> {
            panic!("expected metadata lookup")
        }
        fn account_without_code(&self, _: Address) -> Result<Option<AccountInfo>, StateReadError> {
            self.reads.fetch_add(1, Relaxed);
            Ok(Some(
                AccountInfo::default().with_code_hash(self.code.hash_slow()),
            ))
        }
        fn storage(&self, _: Address, _: U256) -> Result<U256, StateReadError> {
            panic!("routing must not read storage")
        }
        fn code_by_hash(&self, key: B256) -> Result<Bytecode, StateReadError> {
            assert_eq!(key, self.code.hash_slow());
            self.loads.fetch_add(1, Relaxed);
            Ok(self.code.clone())
        }
    }
    fn call(target: u8, input: &[u8]) -> DecodedTx {
        let mut raw = vec![0xe0 + input.len() as u8, 0x80, 1, 0x83, 1, 0x86, 0xa0, 0x94];
        raw.extend([target; 20]);
        raw.extend([0x80, 0x80 + input.len() as u8]);
        raw.extend(input);
        raw.extend([27, 1, 1]);
        axion_evm_tx::decode(&raw).unwrap()
    }
    #[test]
    fn diagnostic_needs_two_thirds_matching_arguments() {
        assert!(focus(&[]).is_none());
        let mut txs = (0..32)
            .map(|i| call(2, &[1, 2, 3, 4, i]))
            .collect::<Vec<_>>();
        assert!(focus(&txs).is_none());
        for tx in &mut txs[..21] {
            *tx = call(2, &[1, 2, 3, 4, 0]);
        }
        assert!(focus(&txs).is_none());
        txs[21] = call(2, &[1, 2, 3, 4, 0]);
        assert_eq!(focus(&txs), Some(group(&txs[0])));
        txs[21] = call(3, &[1, 2, 3, 4, 0]);
        assert!(focus(&txs).is_none());
    }
    fn family(target: u64, selector: u64) -> Features {
        Features {
            x: hash((target, selector)),
            y: (7 << 13) | (18 << 7) | 1,
            shape: 15,
            target: Some([target as u8; 20]),
            selector: Some(selector),
            ..Features::default()
        }
    }
    fn feed(p: &mut Policy, f: Features, ns: [u64; 3], conflicts: usize) -> Decision {
        let d = p.select(f);
        p.observe(d, ns[d.action] * 100, 100, conflicts);
        d
    }
    #[test]
    fn quiet_road_avoids_cold_probes() {
        let mut p = Policy::new(3);
        let state = State::default();
        for _ in 0..32 {
            let d = p.choose(&[], &state);
            assert_eq!(d.action, STM);
            assert!(!d.probe);
            p.observe(d, 1200, 1, 0);
        }
    }
    #[test]
    fn one_majority_lookup_and_content_addressed_cache() {
        let mut state = State {
            code: Bytecode::new_raw(vec![0x60, 0x54, 0x00].into()),
            ..State::default()
        };
        let mut p = Policy::new(3);
        let a = call(1, &[1, 2, 3, 4]);
        let b = call(2, &[1, 2, 3, 4]);
        p.choose(&[call(1, &[])], &state);
        p.choose(&[a.clone(), b.clone()], &state);
        Policy::new(4).choose(std::slice::from_ref(&a), &state);
        assert_eq!(state.reads.load(Relaxed), 0);
        let road = [a.clone(), a, b.clone()];
        let first = p.choose(&road, &state);
        p.choose(&[b], &state);
        assert_eq!(state.reads.load(Relaxed), 2);
        assert_eq!(state.loads.load(Relaxed), 1);
        state.code = Bytecode::new_raw(vec![0x60, 0x55, 0x00].into());
        let second = p.choose(&road, &state);
        assert_ne!(first.context, second.context);
        assert_eq!(state.loads.load(Relaxed), 2);
    }
    #[test]
    fn related_code_transfers_across_both_new_target_and_new_selector() {
        let bytes = [0x63, 0x00, 0x55, 0x7f, 0x60, 0x54, 0x00];
        let other = [0x63, 0x01, 0x44, 0x00, 0x00, 0x54, 0x00];
        let unrelated = [0x63, 0x01, 0x44, 0x00, 0x00, 0x50, 0x00];
        assert_eq!(code_family(&bytes), code_family(&other));
        assert_ne!(code_family(&bytes), code_family(&unrelated));
        assert!(code_family(&[0x61, 0x60]).is_none());
        for mode in [3, 5, 6] {
            let mut p = Policy::new(mode);
            let mut state = State {
                code: Bytecode::new_raw(bytes.to_vec().into()),
                ..State::default()
            };
            let source = [call(1, &bytes[1..5])];
            for _ in 0..10 {
                let d = p.choose(&source, &state);
                p.observe(d, [12_000, 20_000, 4_000][d.action], 1, 1);
            }
            for (i, program) in [bytes, other, unrelated].iter().enumerate() {
                state.code = Bytecode::new_raw(program.to_vec().into());
                let d = p.choose(&[call(2 + i as u8, &other[1..5])], &state);
                assert_eq!(
                    d.action,
                    if mode == 5 || i == 2 { STM } else { SLICE },
                    "mode {mode}, case {i}"
                );
            }
        }
    }
    #[test]
    fn one_shot_contracts_can_learn_together() {
        for mode in [3, 12] {
            let mut p = Policy::new(mode);
            let mut repairs = 0;
            for k in 0..40 {
                let f = Features {
                    family: Some(50),
                    ..family(k, k)
                };
                repairs += usize::from(feed(&mut p, f, [1650, 2000, 350], 100).action == SLICE);
            }
            if mode == 12 {
                assert!(repairs > 24);
            } else {
                assert_eq!(repairs, 0);
            }
            let unrelated = Features {
                family: Some(60),
                ..family(100, 100)
            };
            assert_eq!(p.select(unrelated).action, STM);
        }
    }
    #[test]
    fn gain_is_about_winner() {
        let m = predict([1.; 3], [0., 0., 0.2], [0.12; 3]);
        assert!(m.gain[STM] < 1e-10);
        assert!(m.gain[SLICE] > 0.10 && m.gain[SLICE] <= 1.);
        assert!(m.downside[SLICE] > 0. && m.downside[STM] == 0.);
    }
    #[test]
    fn control_rate_budget() {
        let rows = [(1., [0., 100., 200.]), (1., [100., 0., 200.])];
        let c = fit(&rows, 0, 0.5);
        assert!(c.bits > 0.499 && c.bits <= 0.5);
        assert!((c.regret - 11.).abs() < 0.1);
        assert!((fit(&rows, 0, 0.).regret - 50.).abs() < 1e-9);
        let mut p = Policy::new(4);
        for a in [STM, SERIAL, SLICE, SLICE] {
            let d = feed(&mut p, family(1, 2), [800, 500, 300], 0);
            assert_eq!(d.action, a);
        }
    }
    #[test]
    fn relative_cost_transfers_both_directions() {
        for mode in [3, 5] {
            let mut p = Policy::new(mode);
            for _ in 0..9 {
                feed(&mut p, family(1, 2), [12_000, 20_000, 4_000], 80);
            }
            for unseen in [family(1, 3), family(3, 2)] {
                let d = p.select(unseen);
                assert_eq!(d.action, if mode == 3 { SLICE } else { STM });
                p.observe(d, 1000, 1, 0);
                assert_eq!(p.select(unseen).action, STM);
            }
        }
    }
    #[test]
    fn learns_and_restarts_after_drift() {
        let mut p = Policy::new(3);
        let f = family(1, 2);
        let wins = (0..16)
            .filter(|_| feed(&mut p, f, [12_000, 20_000, 4_000], 80).action == SLICE)
            .count();
        assert!(wins >= 12, "wins {wins}");
        feed(&mut p, f, [10_000, 1_000, 20_000], 0);
        assert!(p.leaves[&f.key()].reset_at.is_some());
        let safe = (0..16)
            .filter(|_| feed(&mut p, f, [10_000, 1_000, 20_000], 0).action == STM)
            .count();
        assert!(safe >= 13, "safe {safe}");
    }
    #[test]
    fn serial_can_win_after_bad_slice_probe() {
        let mut p = Policy::new(3);
        let mut counts = [0; 3];
        for _ in 0..24 {
            let d = feed(&mut p, family(1, 2), [4_000, 20_000, 45_000], 100);
            counts[d.action] += 1;
        }
        assert!(counts[SERIAL] >= 18, "{counts:?}");
        assert!(counts[SLICE] <= 2);
    }
    #[test]
    fn bounded_state() {
        let mut p = Policy::new(6);
        for i in 0..(2 * CAP) {
            feed(&mut p, family(i as u64, 1), [1, 2, 3], 0);
        }
        assert_eq!(p.leaves.len(), CAP);
    }
}
