//! Infer a partition of current calls, rather than a table of literal slots.
//! A trial in a disposable block can provide evidence for scheduling only.
//! Every installed version still goes through the normal prefix checks.
use super::*;
use alloy_primitives::B256;
use std::collections::HashMap;
use std::hash::BuildHasher;

const N: usize = 20;
const LIMIT: usize = 64;
const SELECTOR: u8 = 16;
const OMIT_ZERO: u8 = 32;
// Separate a measured absence of edges from a failed fit (mask 0).
const QUIET: u8 = 128;
const MAX_CONTEXTS: usize = 128;
type Context = ([u8; 20], B256);

#[derive(Default, Debug)]
pub(super) struct Book {
    rules: HashMap<Context, (u8, u8), Fx>,
    cooldown: HashMap<Context, u8, Fx>,
}

#[derive(Default)]
pub(super) struct Signal {
    pub mask: u8,
    pub quiet: bool,
    pub calls: usize,
    pub refresh: bool,
    pub changed: bool,
    pub info: u64,
    pub context: Option<Context>,
}

impl Signal {
    pub fn apply(&self, st: &mut RepairStats) {
        st.projection = self.mask as usize;
        st.samples = self.calls;
        st.refit = usize::from(self.refresh);
        st.miss = usize::from(self.changed);
        st.collision_mbits = self.info;
    }
}

impl Book {
    pub fn forget(&mut self, key: Context) {
        self.rules.remove(&key);
    }

    // A plausible first read can be unrelated to the actual conflict.
    // Preserve feedback across refits instead of trusting it again on
    // every other visit. Only eligible address probes consume this budget.
    pub fn require_prefix(&mut self, key: Context) {
        self.save(key, 0);
        if self.cooldown.len() >= MAX_CONTEXTS && !self.cooldown.contains_key(&key) {
            self.cooldown.clear();
        }
        self.cooldown.insert(key, 8);
    }

    fn allow_addresses(&mut self, key: Context) -> bool {
        let Some(left) = self.cooldown.get_mut(&key) else {
            return true;
        };
        *left -= 1;
        if *left == 0 {
            self.cooldown.remove(&key);
        }
        false
    }

    pub fn invalidate(&mut self, signal: &Signal) {
        if let Some(key) = signal.context {
            if self
                .rules
                .get(&key)
                .is_some_and(|(mask, _)| *mask == if signal.quiet { QUIET } else { signal.mask })
            {
                self.rules.remove(&key);
            }
        }
    }

    fn peek(&self, key: Context) -> Option<u8> {
        self.rules
            .get(&key)
            .filter(|(_, ttl)| *ttl > 0)
            .map(|p| p.0)
    }

    fn cached(&mut self, key: Context) -> Option<u8> {
        let v = self.rules.get_mut(&key)?;
        if v.1 == 0 {
            return None;
        }
        v.1 -= 1;
        Some(v.0)
    }
    fn expired(&self, key: Context) -> Option<u8> {
        match self.rules.get(&key).copied() {
            Some((0 | QUIET, _)) => None,
            Some((mask, 0)) => Some(mask),
            _ => None,
        }
    }

    fn save(&mut self, key: Context, mask: u8) {
        if self.rules.len() >= MAX_CONTEXTS && !self.rules.contains_key(&key) {
            self.rules.clear();
        }
        self.rules.insert(key, (mask, 7));
    }
}

// One or two of the first four ABI words. Optionally require the same
// selector. An extra hypothesis treats an all-zero word as a private key.
#[derive(Clone, Copy, Debug, Default)]
struct Fields([u64; 5]);

impl Fields {
    fn new(input: &[u8]) -> Self {
        let mut f = Self::default();
        if let Some(selector) = input.get(..4) {
            f.0[4] = u32::from_be_bytes(selector.try_into().unwrap()) as u64;
            for (dst, word) in
                f.0.iter_mut()
                    .zip(input[4..].as_chunks::<32>().0.iter().take(4))
            {
                if word.iter().any(|b| *b != 0) {
                    *dst = Fx::default().hash_one(word.as_slice()).max(1);
                }
            }
        }
        f
    }
    fn key(self, mask: u8) -> Option<u64> {
        let mut selected = [0; 3];
        let mut k = 0;
        for (i, w) in self.0.into_iter().enumerate() {
            if mask & (1 << i) != 0 {
                if i < 4 && w == 0 && mask & OMIT_ZERO != 0 {
                    return None;
                }
                selected[k] = w;
                k += 1;
            }
        }
        Some(Fx::default().hash_one(selected))
    }
}

// Row j stores edges from earlier calls i to j. A slot read by both
// transactions but written by neither produces no evidence.
type Edges<const K: usize = N> = [u64; K];
#[derive(Clone, Copy)]
struct Rule<const K: usize = N> {
    mask: u8,
    edges: Edges<K>,
}

fn predict<const K: usize>(fields: &[Fields; K], mask: u8) -> Edges<K> {
    let keys = fields.map(|f| f.key(mask));
    let mut edges = [0; K];
    for j in 1..K {
        if keys[j].is_some() {
            for i in 0..j {
                if keys[i] == keys[j] {
                    edges[j] |= 1 << i;
                }
            }
        }
    }
    edges
}

fn rules<const K: usize>(fields: &[Fields; K]) -> Vec<Rule<K>> {
    candidate_rules(fields, false)
}

fn candidate_rules<const K: usize>(fields: &[Fields; K], allow_first: bool) -> Vec<Rule<K>> {
    let mut choices = Vec::<Rule<K>>::new();
    let mixed = fields.iter().any(|f| f.0[4] != fields[0].0[4]);
    let mut varying = 0u8;
    for i in 0..4 {
        if fields.iter().any(|f| f.0[i] != fields[0].0[i]) {
            varying |= 1 << i;
        }
    }
    // The historical filter ignores a repeated first word when all
    // other words are private or constant. Keep that case eligible for
    // a challenge only if there are competing varying fields.
    let start = usize::from(!allow_first || varying.count_ones() < 2);
    if varying == 0
        || (!mixed
            && (start..4).all(|i| {
                let mut w = fields.map(|f| f.0[i]);
                w.sort_unstable();
                w[0] == w[K - 1] || !w.windows(2).any(|p| p[0] == p[1])
            }))
    {
        return choices;
    }
    for width in [1, 2] {
        for mask in 1u8..16 {
            if mask.count_ones() != width || mask & varying != mask {
                continue;
            }
            for extra in [0, SELECTOR, OMIT_ZERO, SELECTOR | OMIT_ZERO] {
                if extra & SELECTOR != 0 && !mixed {
                    continue;
                }
                let mask = mask | extra;
                let edges = predict(fields, mask);
                if count(&edges) < 4 || choices.iter().any(|r| r.edges == edges) {
                    continue;
                }
                choices.push(Rule { mask, edges });
            }
        }
    }
    choices
}

fn count<const K: usize>(edges: &Edges<K>) -> u32 {
    edges.iter().map(|x| x.count_ones()).sum()
}
fn entropy(x: u32, n: u32) -> f64 {
    if x == 0 || x == n {
        return 0.;
    }
    let p = f64::from(x) / f64::from(n);
    -p * p.log2() - (1. - p) * (1. - p).log2()
}

// Maximize sample I(collision; same projected key) subject to positive
// association and explicit precision/recall guards. Pairs share calls,
// so this is a score, not a significance test or an entropy lower bound.
fn fit<const K: usize>(h: &[Rule<K>], truth: &Edges<K>) -> (u8, u64) {
    let n = (K * (K - 1) / 2) as u32;
    let positives = count(truth);
    if positives < 4 || positives == n {
        return (0, 0);
    }
    let mut best = (0, 0.);
    for r in h {
        let hits: u32 = r
            .edges
            .iter()
            .zip(truth)
            .map(|(x, y)| (x & y).count_ones())
            .sum();
        let same = count(&r.edges);
        if hits * 10 < 9 * same || hits * 10 < 9 * positives || hits * n <= positives * same {
            continue;
        }
        let p = f64::from(same) / f64::from(n);
        let info = entropy(positives, n)
            - p * entropy(hits, same)
            - (1. - p) * entropy(positives - hits, n - same);
        if info > best.1 + 1e-10 {
            best = (r.mask, info);
        }
    }
    (best.0, (1000. * best.1).round() as u64)
}

// A two-question experiment. Put half the prior mass on the incumbent
// and divide the rest among its distinct competing partitions. Conditional
// on agreement so far, maximum disagreement maximizes binary entropy.
// Prefer a positive edge to an uninformative negative on ties.
fn witnesses(h: &[Rule], old: &Edges) -> u32 {
    questions(h, old, false)
}

fn questions(h: &[Rule], old: &Edges, apart_only: bool) -> u32 {
    let mut live: Vec<_> = h.iter().filter(|r| &r.edges != old).collect();
    let mut chosen = 0;
    for _ in 0..2 {
        let mut best = (0, false, 0, 0);
        for j in 1..N {
            for i in 0..j {
                let edge = (1 << i) | (1 << j);
                if chosen & edge == edge {
                    continue;
                }
                let positive = old[j] & (1 << i) != 0;
                // An address challenge can only refute separation.
                if positive && apart_only {
                    continue;
                }
                let diff = live
                    .iter()
                    .filter(|r| (r.edges[j] ^ old[j]) & (1 << i) != 0)
                    .count();
                if (diff, positive) > (best.0, best.1) {
                    best = (diff, positive, i, j);
                }
            }
        }
        let (_, _, i, j) = best;
        if j == 0 {
            break;
        }
        chosen |= (1 << i) | (1 << j);
        live.retain(|r| (r.edges[j] ^ old[j]) & (1 << i) == 0);
    }
    chosen
}

// Footprints are ephemeral. Slot addresses and input labels never enter
// the inter-road model. Bound read and write counts as well as call count.
#[derive(Default)]
struct Footprint {
    read: Vec<Location>,
    written: Vec<Location>,
}

impl Footprint {
    fn capture(&mut self, run: &Run, writes: &[(Location, Entry)]) -> bool {
        if run.reads.len() > LIMIT * 2 || writes.len() > LIMIT {
            return false;
        }
        for r in &run.reads {
            if let Read::Slot { address, slot, .. } = r {
                self.read.push(Location::Slot(*address, *slot));
            }
        }
        for (location, _) in writes {
            if matches!(location, Location::Slot(..)) {
                self.written.push(*location);
            }
        }
        true
    }
}

fn measure(block: &Block<'_>, select: u32, workers: usize, out: &mut [Footprint; N]) -> Option<()> {
    let width = N.div_ceil(workers);
    out.par_chunks_mut(width)
        .enumerate()
        .try_for_each(|(batch, rows)| {
            let start = batch * width;
            if (select >> start) & ((1 << rows.len()) - 1) == 0 {
                return Some(());
            }
            block.with_worker(|worker| {
                for (offset, slot) in rows.iter_mut().enumerate() {
                    let i = start + offset;
                    if select & (1 << i) == 0 {
                        continue;
                    }
                    let (run, writes) = worker.execute(block, i).ok()?;
                    if !matches!(&run.outcome, Outcome::Executed(result) if result.is_success())
                        || !slot.capture(&run, &writes)
                    {
                        return None;
                    }
                }
                Some(())
            })
        })
}

fn observed<const K: usize>(out: &[Footprint; K]) -> Edges<K> {
    let mut writers = HashMap::<Location, u64, Fx>::default();
    let mut edges = [0; K];
    for (i, s) in out.iter().enumerate() {
        for k in &s.read {
            edges[i] |= writers.get(k).copied().unwrap_or_default();
        }
        for &k in &s.written {
            *writers.entry(k).or_default() |= 1 << i;
        }
    }
    edges
}

// Use only the calldata to derive a candidate stopping point, then
// demand exact agreement with every observed edge up to that point.
// Only a single low-support partition qualifies. A dense alternative
// still consistent with the shorter prefix would be indistinguishable.
fn distinguish<const K: usize>(fields: &[Fields; K]) -> Option<(usize, u8)> {
    if K != N || fields.iter().any(|f| f.0[4] != fields[0].0[4]) {
        return None;
    }
    let mut masks = (0..4)
        .filter(|&i| fields.iter().any(|f| f.0[i] != fields[0].0[i]))
        .map(|i| (1 << i, predict(fields, 1 << i)))
        .collect::<Vec<_>>();
    if masks.len() < 2 {
        return None;
    }
    let idx = masks.iter().position(|(_, e)| count(e) < 4)?;
    let (mask, candidate) = masks.swap_remove(idx);
    let mut end = 4;
    for (_, other) in masks {
        if count(&other) < 4 {
            return None;
        }
        let j = (1..K).find(|&j| candidate[j] != other[j])?;
        end = end.max(j + 1);
    }
    (end < K).then_some((end, mask))
}

// A private prefix carries information even when its edge entropy is
// zero. A repeated value with no matching storage edge falsifies a
// single-word hypothesis for a read/modify/write kernel. Restrict this
// experiment to one selector and one observed slot update per call.
// The surviving hypothesis need not explain future calls or hidden inputs.
// It is used solely for queue assignment and is subject to normal eviction.
fn by_elimination<const K: usize>(
    fields: &[Fields; K],
    footprints: &[Footprint; K],
    actual: &Edges<K>,
    end: usize,
) -> Option<u8> {
    if count(actual) >= 4
        || fields.iter().any(|f| f.0[4] != fields[0].0[4])
        || footprints[..end]
            .iter()
            .any(|f| f.written.len() != 1 || !f.read.contains(&f.written[0]))
    {
        return None;
    }
    let mut survivor = None;
    let mut rejected = false;
    for i in 0..4 {
        if fields.iter().all(|f| f.0[i] == fields[0].0[i]) {
            continue;
        }
        let mask = 1 << i;
        if predict(fields, mask)[..end] != actual[..end] {
            rejected = true;
        } else if survivor.replace(mask).is_some() {
            return None;
        }
    }
    survivor.filter(|_| rejected)
}

fn agrees<const K: usize>(indices: u32, expected: &Edges<K>, actual: &Edges<K>) -> bool {
    let indices = u64::from(indices);
    (0..K).all(|i| indices & (1 << i) == 0 || (expected[i] ^ actual[i]) & indices == 0)
}

impl ExactRepair {
    pub(super) fn infer(
        &self,
        vm: Interpreter,
        env: &Env,
        txs: &[DecodedTx],
        state: &dyn PreState,
        natives: &dyn Natives,
        signal: &mut Signal,
    ) -> Option<components::Plan> {
        let Screen {
            mut indices,
            mut fields,
            mut choices,
            key,
            ..
        } = Screen::<N>::new(txs, state, natives, None)?;
        signal.context = Some(key);
        let book = || self.projections.lock().unwrap_or_else(|e| e.into_inner());
        let prior = if self.mode == 23 {
            None
        } else {
            book().cached(key)
        };
        let build = |mask| labels(mask, txs, false);
        if let Some(mask) = prior {
            if mask == QUIET {
                signal.quiet = true;
                return None;
            }
            signal.mask = mask;
            if mask == 0 || self.mode == 24 {
                return if mask == 0 { None } else { build(mask) };
            }
        }
        if self.mode == 28
            && prior.is_none()
            && diversify(&mut indices, &mut fields, txs.len(), |i| {
                Fields::new(txs[i].input())
            })
        {
            choices = rules(&fields);
            if choices.is_empty() {
                return None;
            }
        }
        if indices.iter().any(|&i| {
            let t = &txs[i];
            t.gas_limit() > 8_000_000
                || t.input().len() > 8192
                || t.access_list().is_some_and(|l| {
                    l.len() > 8 || l.iter().any(|item| item.storage_keys.len() > 16)
                })
        }) {
            return None;
        }
        let sample = indices.map(|i| txs[i].clone());
        let block = Block::new(vm, env, &sample, state, natives, 0).ok()?;
        let mut footprints = std::array::from_fn(|_| Footprint::default());
        let mut done = 0;
        let workers = self.config.workers.get().min(N);
        if let Some(mask) = prior {
            let expected = predict(&fields, mask);
            done = witnesses(&choices, &expected);
            if self.mode == 25 {
                done = (1 << done.count_ones()) - 1;
            }
            if done != 0 {
                signal.calls += done.count_ones() as usize;
                measure(&block, done, workers, &mut footprints)?;
                if agrees(done, &expected, &observed(&footprints)) {
                    return build(mask);
                }
            }
            signal.changed = true;
        }
        signal.refresh = true;
        let remaining = ((1 << N) - 1) ^ done;
        signal.calls += remaining.count_ones() as usize;
        measure(&block, remaining, workers, &mut footprints)?;
        let actual = observed(&footprints);
        if self.mode >= 27 && count(&actual) == 0 {
            signal.quiet = true;
            book().save(key, QUIET);
            return None;
        }
        let (mask, info) = fit(&choices, &actual);
        signal.info = info;
        signal.mask = mask;
        book().save(key, mask);
        if mask == 0 {
            return None;
        }
        build(mask)
    }
}

// A constant column cannot distinguish one shared key from a hidden
// dependency. Seek two counterexamples to a near-constant column, without
// increasing the EVM budget. Restore order for directed storage edges.
fn diversify(
    indices: &mut [usize; N],
    fields: &mut [Fields; N],
    len: usize,
    extract: impl Fn(usize) -> Fields,
) -> bool {
    let mut dominant = [0; 4];
    let mut need = [0; 4];
    for (col, value) in dominant.iter_mut().enumerate() {
        let mut words = fields.map(|f| f.0[col]);
        words.sort_unstable();
        *value = words[N / 2];
        let outside = words.iter().filter(|&&w| w != *value).count();
        need[col] = 2usize.saturating_sub(outside);
    }
    let mut changed = false;
    let mut replaced = [false; N];
    for i in 0..len.min(128) {
        if need == [0; 4] {
            break;
        }
        if indices.contains(&i) {
            continue;
        }
        let row = extract(i);
        if !(0..4).any(|k| need[k] > 0 && row.0[k] != dominant[k]) {
            continue;
        }
        let Some(j) = (0..N).find(|&j| {
            !replaced[j] && (0..4).all(|k| need[k] == 0 || fields[j].0[k] == dominant[k])
        }) else {
            break;
        };
        for k in 0..4 {
            if row.0[k] != dominant[k] {
                need[k] = need[k].saturating_sub(1);
            }
        }
        indices[j] = i;
        replaced[j] = true;
        changed = true;
    }
    if changed {
        indices.sort_unstable();
        *fields = indices.map(extract);
    }
    changed
}

pub(super) struct Screen<const K: usize> {
    indices: [usize; K],
    fields: [Fields; K],
    choices: Vec<Rule<K>>,
    pub key: Context,
    mode: usize,
    challenged: bool,
}

// At low collision rates a short sample can carry too few edges even
// when the road contains many long chains. Bound the extended cold prefix
// to one 64-bit row per call, and use it only on multi-window roads.
pub(super) enum Prefix {
    Short(Box<Screen<N>>),
    Extended(Box<Screen<64>>),
}

/// Ordered pairs sharing a projected key, including every repeated
/// label. Dividing by n gives the mean number of competitors per call.
/// Unassigned calls contribute zero. This is a cost estimate only.
#[derive(Default)]
pub(super) struct Dispatch {
    pub mask: u8,
    pub pairs: u64,
    pub peak: usize,
    pub stm: bool,
    veto: bool,
    edges: Vec<(usize, usize)>,
}

impl Dispatch {
    pub fn apply(&self, stats: &mut RepairStats) {
        stats.basis = self.mask as usize;
        stats.pairs = self.pairs;
        stats.peak = self.peak;
        stats.veto = usize::from(self.veto);
    }

    fn measure(&mut self, keys: impl Iterator<Item = Option<u64>>, link: bool) {
        let mut groups = HashMap::<u64, (u64, usize), Fx>::default();
        for (i, key) in keys.enumerate() {
            let Some(key) = key else { continue };
            let (seen, last) = groups.entry(key).or_default();
            if link && *seen != 0 {
                self.edges.push((*last, i));
            }
            self.pairs += 2 * *seen;
            *seen += 1;
            self.peak = self.peak.max(*seen as usize);
            *last = i;
        }
    }

    pub fn seed(&self, scheduler: &mut crate::scheduler::Scheduler) -> usize {
        self.edges
            .iter()
            .filter(|&&(a, b)| scheduler.try_park_hint(a, b))
            .count()
    }
}

impl Prefix {
    pub fn new(
        txs: &[DecodedTx],
        state: &dyn PreState,
        natives: &dyn Natives,
        mode: usize,
    ) -> Option<Self> {
        if txs.len() > 2048 {
            let s = Screen::<64>::new(txs, state, natives, Some(mode))?;
            Some(Self::Extended(Box::new(s)))
        } else {
            let s = Screen::<N>::new(txs, state, natives, Some(mode))?;
            Some(Self::Short(Box::new(s)))
        }
    }
    pub fn mixed(&self) -> bool {
        matches!(self, Self::Short(s) if s.fields.iter().any(|f| f.0[4] != s.fields[0].0[4]))
    }

    pub fn key(&self) -> Context {
        match self {
            Self::Short(s) => s.key,
            Self::Extended(s) => s.key,
        }
    }
    pub fn dispatch(
        &mut self,
        book: &Mutex<Book>,
        txs: &[DecodedTx],
        workers: usize,
        state: &dyn PreState,
    ) -> Dispatch {
        // Large windows and multiple selectors keep the normal fit.
        let Self::Short(s) = self else {
            return Dispatch::default();
        };
        if s.mode < 36 || s.fields.iter().any(|f| f.0[4] != s.fields[0].0[4]) {
            return Dispatch::default();
        }
        let lock = || book.lock().unwrap_or_else(|e| e.into_inner());
        let prior = lock().peek(s.key);
        let mask = prior.or_else(|| distinguish(&s.fields).map(|(_, m)| m));
        let Some(mask) = mask.filter(|&m| m != 0 && m != QUIET) else {
            return Dispatch::default();
        };
        let selector = txs[0].input().get(..4);
        if txs.iter().any(|t| t.input().get(..4) != selector) {
            return Dispatch::default();
        }
        let mut decision = Dispatch {
            mask,
            ..Default::default()
        };
        decision.measure(
            txs.iter().map(|t| Fields::new(t.input()).key(mask)),
            s.mode >= 38,
        );
        // Fewer than one projected predecessor per other worker on
        // average. Keep the crossover exposed as an experimental rule.
        let workers = workers.clamp(1, 64);
        decision.stm = match s.mode {
            39 | 41 => true,
            // A group of this size can occupy a whole worker under
            // the equal-cost model, even if the remaining keys are private.
            40 => decision.peak < txs.len().div_ceil(workers),
            _ => decision.pairs < 2 * txs.len() as u64 * (workers - 1) as u64,
        };
        // A sparse prediction can hide a hot key. Mode 43 challenges
        // cold guesses. Mode 44 also checks cached guesses after a
        // phase change, but uses the ordinary prefix on dense batches.
        // Consume a cooldown visit once, before interpreting any keys.
        let challenge = decision.stm
            && match s.mode {
                43 => prior.is_none(),
                44.. => lock().allow_addresses(s.key),
                _ => false,
            };
        if challenge && s.contradiction(txs, state, mask) {
            decision.stm = false;
            decision.veto = true;
            s.challenged = true;
        }
        if decision.stm && prior.is_some() {
            // Normal training consumes a visit only on the other path.
            let mut hints = lock();
            if hints.peek(s.key) == prior {
                hints.cached(s.key);
            }
        }
        decision
    }

    // Training on a bypass is observational. Failed, partial and
    // subsequently discarded attempts may be misleading. A sample can
    // change only a future scheduling hint, never a read or a write.
    pub fn observe_stm(&self, block: &Block<'_>, stats: &mut RepairStats) -> Option<u8> {
        let Self::Short(s) = self else { return None };
        let mut rows: [Footprint; N] = std::array::from_fn(|_| Footprint::default());
        for (i, row) in rows.iter_mut().enumerate() {
            let guard = block.runs.get(i)?.lock().unwrap_or_else(|e| e.into_inner());
            let run = guard.as_ref()?;
            if !matches!(&run.outcome, Outcome::Executed(result) if result.is_success())
                || !row.capture(run, &[])
            {
                return None;
            }
            row.written = block.memory.sample_slots(i, LIMIT)?;
        }
        let actual = observed(&rows);
        let (mut mask, info) = fit(&s.choices, &actual);
        if mask == 0 {
            if let Some(unique) = by_elimination(&s.fields, &rows, &actual, N) {
                mask = unique;
                stats.sparse = 1;
            }
        }
        stats.joined = N;
        stats.collision_mbits = info;
        stats.projection = mask as usize;
        Some(mask)
    }

    // A cached projection can be checked after the workers join. This is
    // feedback only, never permission to publish. Path 26 records the full
    // write index. Any incomplete observation forces an ordinary refit.
    pub fn check_reuse(
        &self,
        block: &Block<'_>,
        trials: &[Option<Trial>],
        stats: &mut RepairStats,
    ) -> Option<bool> {
        let Self::Short(s) = self else { return None };
        let mut rows: [Footprint; N] = std::array::from_fn(|_| Footprint::default());
        for (i, row) in rows.iter_mut().enumerate() {
            let Trial::Installed(run) = trials.get(i)?.as_ref()? else {
                return None;
            };
            if !matches!(&run.outcome, Outcome::Executed(result) if result.is_success())
                || !row.capture(run, &[])
            {
                return None;
            }
            row.written = block.memory.sample_slots(i, LIMIT)?;
        }
        stats.joined = N;
        Some(observed(&rows) == predict(&s.fields, stats.projection as u8))
    }

    pub fn remember_stm(&self, book: &Mutex<Book>, mask: Option<u8>, expensive: bool, basis: u8) {
        let mut hints = book.lock().unwrap_or_else(|e| e.into_inner());
        // An expensive attempt that rediscovers the same misleading
        // rule should not keep renewing it indefinitely.
        if let Some(mask) = mask.filter(|&m| m != 0 && (!expensive || m != basis)) {
            hints.save(self.key(), mask);
        } else if expensive {
            // A failed fit after contention makes us pay for a fresh
            // prefix on the next visit, even with no previous model.
            hints.save(self.key(), 0);
        }
    }

    pub fn train(
        &self,
        book: &Mutex<Book>,
        block: &Block<'_>,
        worker: &mut dyn Worker,
        remaining: &mut u64,
        outcomes: &mut Vec<Outcome>,
        stats: &mut RepairStats,
    ) -> Result<components::Plan, Stop> {
        match self {
            Self::Short(s) => s.train(book, block, worker, remaining, outcomes, stats),
            Self::Extended(s) => s.train(book, block, worker, remaining, outcomes, stats),
        }
    }
}

fn labels(mask: u8, txs: &[DecodedTx], include_small: bool) -> Option<components::Plan> {
    if mask == 0 {
        return None;
    }
    components::Plan::from_labels(
        txs.iter()
            .map(|t| Fields::new(t.input()).key(mask))
            .collect(),
        include_small,
    )
}

// A small prefix of actual transactions can distinguish two candidate rules
// at the earliest index where their induced equivalence relations differ.
fn boundary<const K: usize>(h: &[Rule<K>], old: &Edges<K>) -> usize {
    let mut end = old.iter().position(|v| *v != 0).map_or(6, |j| j + 1);
    for r in h {
        if let Some(j) = (0..K).find(|&j| r.edges[j] != old[j]) {
            end = end.max(j + 1);
        }
    }
    end.clamp(2, 8)
}

impl Screen<N> {
    /// Ask about the two most discriminating pairs. If calls predicted
    /// apart open the same slot, the premise of sparse scheduling may
    /// have failed. A shared read alone cannot establish a conflict.
    fn contradiction(&self, txs: &[DecodedTx], state: &dyn PreState, mask: u8) -> bool {
        let expected = predict(&self.fields, mask);
        let sample = questions(&self.choices, &expected, true);
        if sample == 0 {
            return false;
        }
        let Ok(code) = state.code_by_hash(self.key.1) else {
            return false;
        };
        let mut keys = [None; N];
        for j in 0..N {
            if sample & (1 << j) == 0 {
                continue;
            }
            let Some(key) =
                crate::estimate::opening_key(code.original_byte_slice(), txs[j].input())
            else {
                continue;
            };
            if keys[..j]
                .iter()
                .enumerate()
                .any(|(i, other)| expected[j] & (1 << i) == 0 && *other == Some(key))
            {
                return true;
            }
            keys[j] = Some(key);
        }
        false
    }
}

impl<const K: usize> Screen<K> {
    pub fn new(
        txs: &[DecodedTx],
        state: &dyn PreState,
        natives: &dyn Natives,
        prefix_mode: Option<usize>,
    ) -> Option<Self> {
        if !(96..=65536).contains(&txs.len()) {
            return None;
        }
        let target = txs[0].to()?;
        if txs[0].input().len() < 36 || natives.addresses().contains(&Address::from(target)) {
            return None;
        }
        // One observation per stratum, chosen without workload labels.
        let indices: [usize; K] = std::array::from_fn(|i| {
            if prefix_mode.is_some() {
                return i;
            }
            let start = i * txs.len() / K;
            let size = (i + 1) * txs.len() / K - start;
            start + usize::from(txs[start].hash[0]) % size
        });
        let fields = indices.map(|i| Fields::new(txs[i].input()));
        let mode = prefix_mode.unwrap_or_default();
        let choices = candidate_rules(&fields, mode >= 43 && K == N);
        if choices.is_empty()
            || txs.iter().any(|t| {
                t.to() != Some(target)
                    || t.is_registry()
                    || t.authorization_list().is_some()
                    || t.input().len() < 36
            })
        {
            return None;
        }
        let account = state.account_without_code(Address::from(target)).ok()??;
        if account.is_code_hash_empty_or_zero() {
            return None;
        }
        let key = (target, account.code_hash);

        Some(Self {
            indices,
            fields,
            choices,
            key,
            mode,
            challenged: false,
        })
    }

    // Match the equality relation of the opening storage keys to a
    // calldata projection. Equal reads by themselves are NOT dependency
    // edges. Never enter this sample in the observed edge statistics.
    // Accept only an exact, nonconstant match with repeat support.
    fn address_mask(&self, block: &Block<'_>) -> Option<u8> {
        let selector = block.txs[0].input().get(..4);
        if K != N || block.txs.iter().any(|t| t.input().get(..4) != selector) {
            return None;
        }
        let code = block.memory.code_by_hash(self.key.1).ok()?;
        let mut keys = [U256::ZERO; K];
        let mut pairs = [0; K];
        for i in 0..K {
            keys[i] =
                crate::estimate::opening_key(code.original_byte_slice(), block.txs[i].input())?;
            for j in 0..i {
                if keys[i] == keys[j] {
                    pairs[i] |= 1 << j;
                }
            }
        }
        self.choices
            .iter()
            .find(|r| r.edges == pairs)
            .map(|r| r.mask)
    }

    // Consume an ordinary canonical prefix. Its outcomes and writes stay
    // in the actual road. No diagnostic transactions are executed twice.
    pub fn train(
        &self,
        book: &Mutex<Book>,
        block: &Block<'_>,
        worker: &mut dyn Worker,
        remaining: &mut u64,
        outcomes: &mut Vec<Outcome>,
        stats: &mut RepairStats,
    ) -> Result<components::Plan, Stop> {
        let start = Instant::now();
        let lock = || book.lock().unwrap_or_else(|e| e.into_inner());
        let (cached, address) = {
            let mut hints = lock();
            (
                hints.cached(self.key),
                match self.mode {
                    42 | 43 => hints.allow_addresses(self.key),
                    44.. => self.challenged,
                    _ => false,
                },
            )
        };
        // A zero entry forces one ordinary training prefix after a
        // costly guess. A successful fit can skip serial VM training.
        if address && cached != Some(0) {
            if let Some((mask, plan)) = self
                .address_mask(block)
                .and_then(|mask| labels(mask, block.txs, self.mode >= 45).map(|p| (mask, p)))
            {
                lock().save(self.key, mask);
                stats.address_fit = K;
                stats.projection = mask as usize;
                stats.chains = plan.chains;
                stats.linked = plan.linked;
                stats.prefix_ns = start.elapsed().as_nanos() as u64;
                return Ok(plan);
            }
        }
        let prior = cached.filter(|&m| self.mode < 36 || m != 0);
        // A mixed-selector batch cannot use the address probe. Move
        // the cached check off the serial path for supported partitions,
        // keeping the visit limit. Concentrated partitions retain path 32.
        if (self.mode == 47 || (self.mode >= 51 && matches!(block.interpreter, Interpreter::Revm)))
            && K == N
            && self.fields.iter().any(|f| f.0[4] != self.fields[0].0[4])
        {
            if let Some(mask) = prior {
                let n = block.txs.len();
                if let Some(plan) = labels(mask, block.txs, true).filter(|p| p.largest < n - n / 8)
                {
                    stats.projection = mask as usize;
                    stats.chains = plan.chains;
                    stats.linked = plan.linked;
                    stats.prefix_ns = start.elapsed().as_nanos() as u64;
                    return Ok(plan);
                }
            }
        }
        let early = if self.mode == 35 && prior.is_none() {
            distinguish(&self.fields)
        } else {
            None
        };
        let expected = prior
            .filter(|&m| m != 0)
            .map_or([0; K], |mask| predict(&self.fields, mask));
        let end = if prior.is_some() {
            boundary(&self.choices, &expected)
        } else {
            K
        };
        let mut footprints = std::array::from_fn(|_| Footprint::default());
        let mut signal = Signal {
            context: Some(self.key),
            ..Signal::default()
        };
        let mut valid = true;
        for i in 0..K {
            if block.txs[i].gas_limit() > *remaining {
                return Err(Stop::Sequential);
            }
            let (run, writes) = worker.execute(block, i)?;
            let Outcome::Executed(ref result) = run.outcome else {
                return Err(Stop::Sequential);
            };
            *remaining = remaining.saturating_sub(result.tx_gas_used());
            valid &= result.is_success() && footprints[i].capture(&run, &writes);
            block.memory.record(i, writes);
            outcomes.push(run.outcome);
            stats.ordered += 1;
            if let Some((stop, mask)) = early {
                if valid && i + 1 == stop {
                    let actual = observed(&footprints);
                    if by_elimination(&self.fields, &footprints, &actual, stop) == Some(mask) {
                        signal.mask = mask;
                        signal.refresh = true;
                        stats.sparse = 1;
                        lock().save(self.key, mask);
                        break;
                    }
                }
            }
            if i + 1 == end && prior.is_some() && valid {
                if agrees((1 << end) - 1, &expected, &observed(&footprints)) {
                    signal.mask = prior.unwrap_or_default();
                    break;
                }
                signal.changed = true;
            }
        }
        let mut clique = false;
        let mut split = None;
        if outcomes.len() == K && valid {
            let actual = observed(&footprints);
            signal.refresh = true;
            (signal.mask, signal.info) = fit(&self.choices, &actual);
            clique = self.mode >= 36 && count(&actual) as usize == K * (K - 1) / 2;
            if self.mode >= 34 && signal.mask == 0 {
                if let Some(mask) = by_elimination(&self.fields, &footprints, &actual, K) {
                    signal.mask = mask;
                    stats.sparse = 1;
                }
            }
            // A prefix in which every pair conflicts says nothing about
            // calls with unseen labels. At expiry, require a full observed
            // prefix and exact agreement before trying the old partition
            // on this suffix. Never renew a rule on a constant sample.
            if matches!(self.mode, 47 | 51 | 52) && K == N && clique {
                let expired = lock().expired(self.key);
                if let Some(mask) = expired.filter(|&m| predict(&self.fields, m) == actual) {
                    split = labels(mask, block.txs, true).map(|p| (mask, p));
                }
            }
            lock().save(self.key, signal.mask);
        }
        signal.apply(stats);
        let plan = if let Some((mask, plan)) = split {
            stats.projection = mask as usize;
            plan
        } else if clique {
            components::Plan::one_chain(block.txs.len())
        } else {
            labels(signal.mask, block.txs, self.mode >= 45)
                .unwrap_or_else(|| components::Plan::free(block.txs.len()))
        };
        stats.chains = plan.chains;
        stats.linked = plan.linked;
        stats.prefix_ns = start.elapsed().as_nanos() as u64;
        Ok(plan)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn crossed() -> [Fields; N] {
        std::array::from_fn(|i| {
            let i = i as u64;
            Fields([1 + i % 4, 1 + i / 4 % 2, 1 + i / 8 % 2, 0, 1])
        })
    }

    #[test]
    fn expensive_address_guess_yields_to_observed_keys() {
        let mut book = Book::default();
        let k = ([0; 20], B256::ZERO);
        book.require_prefix(k);
        assert_eq!(book.peek(k), Some(0));
        for _ in 0..8 {
            assert!(!book.allow_addresses(k));
            book.save(k, 2);
            assert!(book.allow_addresses(([1; 20], B256::ZERO)));
        }
        assert!(book.allow_addresses(k));
        assert_eq!(book.peek(k), Some(2));
    }

    #[test]
    fn peers_measure_frequency_and_omit_private_keys() {
        let mut decision = Dispatch::default();
        decision.measure([None, None, Some(1), Some(2)].into_iter(), true);
        assert_eq!(decision.pairs, 0);
        let mut decision = Dispatch::default();
        decision.measure(
            [Some(5), None, Some(5), Some(7), Some(7), Some(5)].into_iter(),
            true,
        );
        assert_eq!(decision.pairs, 8);
        assert_eq!(decision.peak, 3);
        assert_eq!(decision.edges, vec![(0, 2), (3, 4), (2, 5)]);
        let mut decision = Dispatch::default();
        decision.measure((0..256).map(|i| Some(i % 8)), false);
        assert_eq!(decision.pairs, 256 * 31);
        assert!(decision.edges.is_empty());
    }

    #[test]
    fn early_stop_waits_for_the_last_distinguishing_pair() {
        let mut f: [Fields; N] = std::array::from_fn(|i| {
            Fields([1 + i as u64, 1 + (i % 7) as u64, 1 + (i % 3) as u64, 0, 0])
        });
        assert_eq!(distinguish(&f), Some((8, 1)));
        for row in &mut f {
            row.0[2] = row.0[0] + 1;
        }
        assert_eq!(distinguish(&f), None);
    }

    #[test]
    fn sparse_rule_needs_a_unique_survivor_and_actual_slot_updates() {
        let mut f = crossed();
        let mut rows: [Footprint; N] = std::array::from_fn(|i| {
            let key = Location::Slot(Address::ZERO, U256::from(i));
            f[i].0[1] = 100 + i as u64;
            Footprint {
                read: vec![key],
                written: vec![key],
            }
        });
        let sparse = |f: &[Fields; N], r: &[Footprint; N]| by_elimination(f, r, &observed(r), N);
        assert_eq!(fit(&rules(&f), &observed(&rows)), (0, 0));
        assert_eq!(sparse(&f, &rows), Some(2));
        for row in &mut f {
            row.0[2] = row.0[1] + 1;
        }
        assert_eq!(sparse(&f, &rows), None);
        let key = rows[0].written[0];
        rows[1] = Footprint {
            read: vec![key],
            written: vec![key],
        };
        assert_eq!(sparse(&f, &rows), None);
        f[1].0[1] = f[0].0[1];
        assert_eq!(sparse(&f, &rows), Some(2));
        f[1].0[4] = 2;
        assert_eq!(sparse(&f, &rows), None);
        rows[2].written.clear();
        f[1].0[4] = f[0].0[4];
        assert_eq!(sparse(&f, &rows), None);
    }

    #[test]
    fn fit_recovers_joint_field_and_checks_the_change() {
        let f = crossed();
        let h = rules(&f);
        let old = predict(&f, 1);
        let new = predict(&f, 6);
        assert_eq!(fit(&h, &new).0, 6);
        assert_eq!(fit(&h, &[0; N]), (0, 0));
        let selected = witnesses(&h, &old);
        assert!((2..=4).contains(&selected.count_ones()));
        assert!(agrees(selected, &old, &old));
        assert!(!agrees(selected, &old, &new));
        let end = boundary(&h, &old);
        assert!((2..=8).contains(&end));
        assert!(!agrees((1 << end) - 1, &old, &new));
    }

    #[test]
    fn long_prefix_uses_high_edges_and_limits_warm_checks_to_selected_calls() {
        let f: [Fields; 64] = std::array::from_fn(|i| Fields([1, 1 + i as u64 % 7, 0, 0, 1]));
        let edges = predict(&f, 2);
        assert!(edges[63] & (1 << 56) != 0);
        assert_eq!(fit(&rules(&f), &edges).0, 2);
        let mut partial = edges;
        partial[32..].fill(0);
        assert!(agrees(255, &edges, &partial));
        partial[7] = 0;
        assert!(!agrees(255, &edges, &partial));
    }

    #[test]
    fn only_earlier_writes_link_to_later_reads() {
        let k = Location::Slot(Address::ZERO, U256::from(1));
        let mut rows: [Footprint; N] = std::array::from_fn(|_| Footprint::default());
        for r in &mut rows[..4] {
            r.read.push(k);
        }
        rows[1].written.push(k);
        rows[2].written.push(k);
        let edges = observed(&rows);
        assert_eq!(&edges[..4], &[0, 0, 2, 6]);
        assert_eq!(count(&edges), 3);
    }

    #[test]
    fn diversity_resolves_a_hidden_private_class_for_the_same_budget() {
        let mut idx = std::array::from_fn(|i| 5 * i);
        let extract = |i: usize| Fields([u64::from(i != 1 && i != 6), 0, 0, 0, 1 + i as u64 % 2]);
        let mut f = idx.map(extract);
        assert_eq!(fit(&rules(&f), &predict(&f, 1 | OMIT_ZERO)).0, 0);
        assert!(diversify(&mut idx, &mut f, 100, extract));
        assert!(idx.windows(2).all(|p| p[0] < p[1]));
        assert_eq!(f.iter().filter(|v| v.0[0] == 0).count(), 2);
        let edges = predict(&f, 1 | OMIT_ZERO);
        assert_eq!(fit(&rules(&f), &edges).0, 1 | OMIT_ZERO);
    }

    #[test]
    fn cached_decisions_expire_and_can_be_evicted_early() {
        let key = ([1; 20], B256::ZERO);
        let mut book = Book::default();
        for mask in [0, 6, QUIET] {
            book.save(key, mask);
            for _ in 0..7 {
                assert_eq!(book.cached(key), Some(mask));
            }
            assert_eq!(book.cached(key), None);
        }
        book.save(key, QUIET);
        book.invalidate(&Signal {
            context: Some(key),
            quiet: true,
            ..Default::default()
        });
        assert_eq!(book.cached(key), None);
    }
}
