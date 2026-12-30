//! A guarded straight-line program for one dynamic EVM path.
//! Paths bind input bytes and transaction senders again on each use. Dynamic
//! keys must match the speculative read order, including the alias pattern.
//! Linear and small polynomial regions are composed over Z / 2^256.
use crate::memory::{Entry, Location};
use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use axion_engine::Outcome;
use revm::context::result::{ExecutionResult, Output};
use revm::interpreter::instructions::i256::{i256_cmp, i256_div, i256_mod};

const K: usize = usize::MAX;
const ONE: U256 = U256::from_limbs([1, 0, 0, 0]);
const ZERO: U256 = U256::ZERO;
const DEGREE: usize = 4;
const MAX_TERMS: usize = 20;
const MAX_NODES: usize = 8192;

#[derive(Clone, Copy, Debug)]
pub(crate) struct Word {
    pub id: usize,
    pub v: U256,
}
impl Word {
    fn lit(v: U256) -> Self {
        Self { id: K, v }
    }
    fn get(self, values: &[U256]) -> U256 {
        if self.id == K {
            self.v
        } else {
            values[self.id]
        }
    }
    fn same_source(self, b: Self) -> bool {
        self.id == b.id && self.v == b.v
    }
}
fn apply(op: u8, a: U256, b: U256, c: U256) -> Option<U256> {
    let n = || a.saturating_to::<usize>();
    Some(match op {
        1 => a.wrapping_add(b),
        2 => a.wrapping_mul(b),
        3 => a.wrapping_sub(b),
        4 => {
            if b == ZERO {
                ZERO
            } else {
                a / b
            }
        }
        5 => i256_div(a, b),
        6 => {
            if b == ZERO {
                ZERO
            } else {
                a % b
            }
        }
        7 => i256_mod(a, b),
        8 => a.add_mod(b, c),
        9 => a.mul_mod(b, c),
        10 => a.wrapping_pow(b),
        11 => {
            if n() >= 31 {
                b
            } else {
                let bit = n() * 8 + 7;
                let mask = (ONE << bit) - ONE;
                if b.bit(bit) {
                    b | !mask
                } else {
                    b & mask
                }
            }
        }
        0x10 => U256::from(a < b),
        0x11 => U256::from(a > b),
        0x12 => U256::from(i256_cmp(&a, &b).is_lt()),
        0x13 => U256::from(i256_cmp(&a, &b).is_gt()),
        0x14 => U256::from(a == b),
        0x15 => U256::from(a.is_zero()),
        0x16 => a & b,
        0x17 => a | b,
        0x18 => a ^ b,
        0x19 => !a,
        0x1a => {
            if n() < 32 {
                U256::from(b.byte(31 - n()))
            } else {
                ZERO
            }
        }
        0x1b => {
            if n() < 256 {
                b << n()
            } else {
                ZERO
            }
        }
        0x1c => {
            if n() < 256 {
                b >> n()
            } else {
                ZERO
            }
        }
        0x1d => b.arithmetic_shr(n().min(255)),
        0x1e => U256::from(a.leading_zeros()),
        _ => return None,
    })
}

#[derive(Default, Clone)]
pub(crate) struct Span {
    pub(crate) data: Vec<u8>,
    // output offset, byte offset in source, size, source word
    pub(crate) parts: Vec<(usize, usize, usize, Word)>,
}
impl Span {
    fn fill(&self, b: &mut [u8], v: &[U256]) {
        for &(at, from, n, w) in &self.parts {
            b[at..at + n].copy_from_slice(&w.get(v).to_be_bytes::<32>()[from..from + n]);
        }
    }
    fn equal(&self, u: &[U256], v: &[U256]) -> bool {
        self.parts.iter().all(|&(_, _, _, w)| w.get(u) == w.get(v))
    }
    fn hash(&self, v: &[U256]) -> U256 {
        let h = if self.data.len() <= 256 {
            let mut b = [0u8; 256];
            let b = &mut b[..self.data.len()];
            b.copy_from_slice(&self.data);
            self.fill(b, v);
            keccak256(b)
        } else {
            let mut b = self.data.clone();
            self.fill(&mut b, v);
            keccak256(&b)
        };
        U256::from_be_bytes(h.0)
    }
}

#[derive(Clone, Copy, Debug)]
struct Term {
    coeff: U256,
    factors: [usize; DEGREE],
    count: usize,
    // Includes a storage-dependent factor. Immutable terms cancel exactly
    // when the original result is observable in the speculative write set.
    affected: bool,
}
impl Term {
    fn atom(i: usize, affected: bool) -> Self {
        let mut factors = [K; DEGREE];
        factors[0] = i;
        Self {
            coeff: ONE,
            factors,
            count: 1,
            affected,
        }
    }
    fn ids(&self) -> &[usize] {
        &self.factors[..self.count]
    }
    fn mul(self, b: &Self) -> Option<Self> {
        let mut t = self;
        let end = t.count + b.count;
        if end > DEGREE {
            return None;
        }
        t.factors[t.count..end].copy_from_slice(b.ids());
        t.factors[..end].sort_unstable();
        t.count = end;
        t.affected |= b.affected;
        t.coeff = t.coeff.wrapping_mul(b.coeff);
        Some(t)
    }
    fn value(&self, vals: &[U256]) -> U256 {
        let mut x = vals[self.factors[0]];
        for &i in &self.ids()[1..] {
            x = x.wrapping_mul(vals[i]);
        }
        if self.coeff == ONE {
            x
        } else if self.coeff == U256::MAX {
            ZERO.wrapping_sub(x)
        } else {
            x.wrapping_mul(self.coeff)
        }
    }
}
#[derive(Default, Clone)]
struct Poly {
    offset: U256,
    terms: Vec<Term>,
}
impl Poly {
    fn add(&mut self, mut t: Term, m: U256) -> Option<()> {
        t.coeff = t.coeff.wrapping_mul(m);
        if t.coeff == ZERO {
            return Some(());
        }
        if let Some(i) = self.terms.iter().position(|u| u.factors == t.factors) {
            self.terms[i].coeff = self.terms[i].coeff.wrapping_add(t.coeff);
            if self.terms[i].coeff == ZERO {
                self.terms.swap_remove(i);
            }
        } else if self.terms.len() < MAX_TERMS {
            self.terms.push(t)
        } else {
            return None;
        }
        Some(())
    }
    fn plus(&mut self, b: &Self, m: U256) -> Option<()> {
        if m != ZERO {
            self.offset = self.offset.wrapping_add(b.offset.wrapping_mul(m));
            for &t in &b.terms {
                self.add(t, m)?;
            }
        }
        Some(())
    }
    fn mul(a: &Self, b: &Self) -> Option<Self> {
        if a.terms.len() * b.terms.len() > 36 {
            return None;
        }
        let mut p = Self::default();
        p.plus(a, b.offset)?;
        p.plus(b, a.offset)?;
        p.offset = a.offset.wrapping_mul(b.offset);
        for x in &a.terms {
            for y in &b.terms {
                p.add(x.mul(y)?, ONE)?;
            }
        }
        Some(p)
    }
    fn is_poly(&self) -> bool {
        self.terms.iter().any(|t| t.count > 1)
    }
}

#[derive(Clone)]
enum Node {
    Source,
    Algebra(Poly),
    Exact(u8, [Word; 3]),
    // In this variant each word stores its last speculative argument.
    // self.old[i] holds the corresponding result.
    Power([Word; 2]),
    Hash(Span),
}
#[derive(Clone, Copy)]
struct Slot {
    key: U256,
    opening: Word,
    last: Word,
    stored: bool,
}
#[derive(Clone, Copy)]
enum Guard {
    Equal,
    Truth,
    Exponent,
}
#[derive(Default, Clone)]
pub(crate) struct Graph {
    nodes: Vec<Node>,
    affected: Vec<bool>,
    slots: Vec<Slot>,
    live: Vec<usize>,
    witnesses: Vec<Option<usize>>,
    stores: Vec<(Word, Word, Word)>,
    guards: Vec<(Word, Guard)>,
    logs: Vec<(Vec<Word>, Span)>,
    output: Span,
    caller: Option<Word>,
    args: Vec<(U256, usize)>,
    keys: Vec<(Word, usize)>,
    pub(crate) pin_input: bool,
    pub(crate) steps: usize,
    mode: usize,
    pub(crate) rows: usize,
    pub(crate) polynomial: usize,
    pub(crate) residual: usize,
    pub(crate) invariant: usize,
    old: Vec<U256>,
    new: Vec<U256>,
}
fn mark(bits: &mut [bool], w: Word) {
    if w.id != K {
        bits[w.id] = true
    }
}
pub(crate) fn calldata(bytes: &[u8], at: U256) -> U256 {
    let src = bytes.get(at.saturating_to::<usize>()..).unwrap_or_default();
    let n = src.len().min(32);
    let mut b = [0; 32];
    b[..n].copy_from_slice(&src[..n]);
    U256::from_be_bytes(b)
}

impl Graph {
    pub(crate) fn new(values: &[(U256, U256)], mode: usize) -> Option<Self> {
        let mut g = Graph {
            mode,
            pin_input: mode == 10,
            ..Self::default()
        };
        if values.len() > 64 {
            return None;
        }
        for &(key, v) in values {
            if g.slots.iter().any(|s| s.key == key) {
                return None;
            }
            let opening = g.node(Node::Source, v, true)?;
            g.slots.push(Slot {
                key,
                opening,
                last: opening,
                stored: false,
            });
        }
        Some(g)
    }
    pub(crate) fn constant(&self, x: U256) -> Word {
        Word::lit(x)
    }
    pub(crate) fn caller(&mut self, address: [u8; 20]) -> Option<Word> {
        if self.caller.is_none() {
            self.caller = Some(self.node(Node::Source, U256::from_be_slice(&address), false)?)
        }
        self.caller
    }
    pub(crate) fn input(&mut self, bytes: &[u8], at: U256) -> Option<Word> {
        let v = calldata(bytes, at);
        if self.pin_input {
            return Some(Word::lit(v));
        }
        if let Some(&(_, id)) = self.args.iter().find(|p| p.0 == at) {
            return Some(Word { id, v });
        }
        if self.args.len() >= 256 {
            return None;
        }
        let w = self.node(Node::Source, v, false)?;
        self.args.push((at, w.id));
        Some(w)
    }
    fn changes(&self, w: Word) -> bool {
        w.id != K && self.affected[w.id]
    }
    pub(crate) fn hash(&mut self, span: Span) -> Option<Word> {
        let v = U256::from_be_bytes(keccak256(&span.data).0);
        if span.parts.is_empty() {
            return Some(self.constant(v));
        }
        let affected = span.parts.iter().any(|p| self.changes(p.3));
        self.node(Node::Hash(span), v, affected)
    }
    fn node(&mut self, n: Node, v: U256, affected: bool) -> Option<Word> {
        if self.nodes.len() >= MAX_NODES {
            return None;
        }
        let id = self.nodes.len();
        self.nodes.push(n);
        self.affected.push(affected);
        self.old.push(v);
        self.new.push(v);
        Some(Word { id, v })
    }
    fn poly(&self, w: Word) -> Poly {
        if w.id == K {
            return Poly {
                offset: w.v,
                terms: Vec::new(),
            };
        }
        match &self.nodes[w.id] {
            Node::Algebra(p) => p.clone(),
            _ => Poly {
                offset: ZERO,
                terms: vec![Term::atom(w.id, self.affected[w.id])],
            },
        }
    }
    fn algebra(&self, op: u8, a: Word, b: Word) -> Option<Poly> {
        if self.mode == 9 {
            return None;
        }
        match op {
            1 | 3 => {
                let mut p = self.poly(a);
                p.plus(&self.poly(b), if op == 1 { ONE } else { U256::MAX })?;
                Some(p)
            }
            2 if self.mode != 8 || a.id == K || b.id == K => {
                Poly::mul(&self.poly(a), &self.poly(b))
            }
            0x19 => {
                let mut p = Poly {
                    offset: U256::MAX,
                    ..Default::default()
                };
                p.plus(&self.poly(a), U256::MAX)?;
                Some(p)
            }
            0x1b if a.id == K => {
                let mut p = Poly::default();
                if a.v < U256::from(256) {
                    p.plus(&self.poly(b), ONE << a.v.to::<usize>())?;
                }
                Some(p)
            }
            _ => None,
        }
    }
    pub(crate) fn op(&mut self, op: u8, a: Word, b: Word, c: Word) -> Option<Word> {
        let v = apply(op, a.v, b.v, c.v)?;
        if a.id == K && b.id == K && c.id == K {
            return Some(Word::lit(v));
        }
        if op == 10 && self.changes(b) {
            self.guards.push((b, Guard::Exponent));
        }
        if self.mode != 9 && a.same_source(b) {
            match op {
                3 | 0x10..=0x14 | 0x18 => {
                    self.invariant += 1;
                    return Some(Word::lit(v));
                }
                0x16 | 0x17 => {
                    self.invariant += 1;
                    return Some(a);
                }
                _ => {}
            }
        }
        if let Some(p) = self.algebra(op, a, b) {
            if p.terms.is_empty() {
                self.invariant += 1;
                return Some(Word::lit(v));
            }
            if p.terms.len() == 1
                && p.offset == ZERO
                && p.terms[0].coeff == ONE
                && p.terms[0].count == 1
            {
                self.invariant += 1;
                return Some(Word {
                    id: p.terms[0].factors[0],
                    v,
                });
            }
            let affected = p.terms.iter().any(|t| t.affected);
            if !affected && (self.changes(a) || self.changes(b)) {
                self.invariant += 1;
            }
            return self.node(Node::Algebra(p), v, affected);
        }
        self.node(
            if op == 10 {
                Node::Power([a, b])
            } else {
                Node::Exact(op, [a, b, c])
            },
            v,
            self.changes(a) || self.changes(b) || self.changes(c),
        )
    }
    pub(crate) fn load(&mut self, key: Word) -> Option<Word> {
        let pos = self.slots.iter().position(|s| s.key == key.v)?;
        self.keys.push((key, pos));
        Some(self.slots[pos].last)
    }
    pub(crate) fn store(&mut self, key: Word, w: Word) -> Option<()> {
        let pos = self.slots.iter().position(|s| s.key == key.v)?;
        self.keys.push((key, pos));
        let s = &mut self.slots[pos];
        self.stores.push((s.opening, s.last, w));
        s.last = w;
        s.stored = true;
        Some(())
    }
    pub(crate) fn same(&mut self, w: Word) {
        if w.id != K {
            self.guards.push((w, Guard::Equal))
        }
    }
    pub(crate) fn truth(&mut self, w: Word) {
        if w.id != K {
            self.guards.push((w, Guard::Truth))
        }
    }
    pub(crate) fn log(&mut self, t: Vec<Word>, data: Span) {
        self.logs.push((t, data))
    }
    pub(crate) fn output(&mut self, data: Span) {
        self.output = data
    }
    pub(crate) fn guards(&self) -> usize {
        self.guards.len() + self.stores.len() + self.keys.len()
    }
    pub(crate) fn nodes(&self) -> usize {
        self.nodes.len() - self.slots.len()
    }
    // A root used for control or addressing must never be reconstructed from
    // its own speculative output. Compute its full dependency closure first.
    fn backward(&self, live: &mut [bool]) {
        for (i, node) in self.nodes.iter().enumerate().rev() {
            if !live[i] {
                continue;
            }
            match node {
                Node::Power(args) => {
                    for &w in args {
                        mark(live, w)
                    }
                }
                Node::Exact(_, args) => {
                    for &w in args {
                        mark(live, w)
                    }
                }
                Node::Algebra(p) => {
                    for t in &p.terms {
                        if !t.affected && self.witnesses[i].is_some() {
                            continue;
                        }
                        for &j in t.ids() {
                            live[j] = true;
                        }
                    }
                }
                Node::Hash(span) => {
                    for &(_, _, _, w) in &span.parts {
                        mark(live, w)
                    }
                }
                Node::Source => (),
            }
        }
    }
    pub(crate) fn finish(&mut self) {
        let mut needed = vec![false; self.nodes.len()];
        self.witnesses = vec![None; self.nodes.len()];
        for &(k, _) in &self.keys {
            mark(&mut needed, k)
        }
        for &(w, _) in &self.guards {
            mark(&mut needed, w)
        }
        self.backward(&mut needed);
        // A final store reveals the old result of f. For such a root a constant
        // term (including a calldata-dependent computation) cancels from the exact
        // finite difference f(w)-f(u). This saves entire immutable subgraphs.
        for (pos, s) in self.slots.iter().enumerate() {
            if s.stored && s.last.id != K && !needed[s.last.id] {
                if let Node::Algebra(p) = &self.nodes[s.last.id] {
                    if p.terms.iter().any(|t| !t.affected) {
                        self.witnesses[s.last.id] = Some(pos);
                        self.invariant += 1;
                    }
                }
            }
        }
        for &(a, b, c) in &self.stores {
            mark(&mut needed, a);
            mark(&mut needed, b);
            mark(&mut needed, c)
        }
        let mut effect = |w: Word| {
            if self.changes(w) {
                mark(&mut needed, w)
            }
        };
        for (topics, data) in &self.logs {
            for &w in topics {
                effect(w)
            }
            for &(_, _, _, w) in &data.parts {
                effect(w)
            }
        }
        for &(_, _, _, w) in &self.output.parts {
            effect(w)
        }
        self.backward(&mut needed);
        for (i, node) in self.nodes.iter().enumerate() {
            if !needed[i] {
                continue;
            }
            match node {
                Node::Source => continue,
                Node::Algebra(p) if p.is_poly() => self.polynomial += 1,
                Node::Algebra(_) => self.rows += 1,
                _ => self.residual += 1,
            }
            self.live.push(i)
        }
    }
    /// Cut only terminal effects. Every predicate, read address, store,
    /// intermediate SSTORE comparison and variable gas charge remains in
    /// the ordered dependency closure. Workers may evaluate the full graph
    /// against immutable snapshots after publication to this private block.
    pub(crate) fn split(&mut self) -> Option<Self> {
        let mut critical = vec![false; self.nodes.len()];
        for &(key, _) in &self.keys {
            mark(&mut critical, key);
        }
        for &(word, _) in &self.guards {
            mark(&mut critical, word);
        }
        for &(a, b, c) in &self.stores {
            for w in [a, b, c] {
                mark(&mut critical, w);
            }
        }
        self.backward(&mut critical);
        let mut saving = 0usize;
        let mut extra = 0usize;
        for &i in &self.live {
            let weight = match &self.nodes[i] {
                Node::Power(_) => 10,
                Node::Hash(_) => 1,
                _ => 0,
            };
            if critical[i] {
                extra += weight;
            } else {
                saving += weight;
            }
        }
        if saving < 16 || extra > saving / 4 {
            return None;
        }
        let full = self.clone();
        self.live.retain(|&i| critical[i]);
        Some(full)
    }
    /// Check and correct the observed path. A mismatch in the speculative
    /// path allows the caller to look for another cached piece. Once any
    /// tentative output is modified, a failure must discard the whole trial.
    pub(crate) fn evaluate(
        &mut self,
        caller: [u8; 20],
        input: &[u8],
        values: &[(U256, U256)],
        current: &[U256],
        observed: &[U256],
    ) -> Option<bool> {
        if values.len() != self.slots.len()
            || values.len() != current.len()
            || observed.len() != values.len()
        {
            return None;
        }
        if let Some(w) = self.caller {
            let u = U256::from_be_slice(&caller);
            self.old[w.id] = u;
            self.new[w.id] = u;
        }
        for &(offset, j) in &self.args {
            let u = calldata(input, offset);
            self.old[j] = u;
            self.new[j] = u;
        }
        for (i, (&(_, v), &w)) in values.iter().zip(current).enumerate() {
            self.old[i] = v;
            self.new[i] = w;
        }
        for &i in &self.live {
            let (u, w) = match &mut self.nodes[i] {
                Node::Source => unreachable!(),
                Node::Hash(span) => {
                    let u = span.hash(&self.old);
                    let w = if !self.affected[i] || span.equal(&self.old, &self.new) {
                        u
                    } else {
                        span.hash(&self.new)
                    };
                    (u, w)
                }
                Node::Algebra(p) => {
                    let witness = self.witnesses[i];
                    let mut u = p.offset;
                    let mut w = p.offset;
                    for t in &p.terms {
                        if !t.affected && witness.is_some() {
                            continue;
                        }
                        let a = t.value(&self.old);
                        let b = if t.affected { t.value(&self.new) } else { a };
                        u = u.wrapping_add(a);
                        w = w.wrapping_add(b);
                    }
                    if let Some(pos) = witness {
                        (observed[pos], observed[pos].wrapping_add(w.wrapping_sub(u)))
                    } else {
                        (u, w)
                    }
                }
                Node::Power(args) => {
                    // Many speculative runs read the same opening even with
                    // unique calldata. Reuse an EXP only after checking BOTH
                    // operands. A changed input invalidates its descendants
                    // naturally via their own operand checks.
                    let old = args.map(|arg| arg.get(&self.old));
                    let u = if old == args.map(|arg| arg.v) {
                        self.old[i]
                    } else {
                        args[0].v = old[0];
                        args[1].v = old[1];
                        old[0].wrapping_pow(old[1])
                    };
                    let new = args.map(|arg| arg.get(&self.new));
                    (
                        u,
                        if old == new {
                            u
                        } else {
                            new[0].wrapping_pow(new[1])
                        },
                    )
                }
                Node::Exact(op, args) => {
                    let eval =
                        |v: &[U256]| apply(*op, args[0].get(v), args[1].get(v), args[2].get(v));
                    let u = eval(&self.old)?;
                    let w = if !self.affected[i]
                        || args.iter().all(|w| w.get(&self.old) == w.get(&self.new))
                    {
                        u
                    } else {
                        eval(&self.new)?
                    };
                    (u, w)
                }
            };
            self.old[i] = u;
            self.new[i] = w;
        }
        let mut reusable = true;
        for &(word, j) in &self.keys {
            if word.get(&self.old) != values[j].0 {
                return None;
            }
            reusable &= word.get(&self.new) == values[j].0;
        }
        for &(w, guard) in &self.guards {
            let a = w.get(&self.old);
            let b = w.get(&self.new);
            match guard {
                Guard::Equal => {
                    if a != w.v {
                        return None;
                    }
                    reusable &= a == b;
                }
                Guard::Truth => {
                    if a.is_zero() != w.v.is_zero() {
                        return None;
                    }
                    reusable &= a.is_zero() == b.is_zero();
                }
                Guard::Exponent => {
                    reusable &= a.bit_len().div_ceil(8) == b.bit_len().div_ceil(8);
                }
            }
        }
        // Resource tests cover the opening, current and proposed word, even if a
        // later store erases the difference. Compare this trial with the true prefix.
        for &(a, b, c) in &self.stores {
            let tests = |v: &[U256]| {
                let (x, y, z) = (a.get(v), b.get(v), c.get(v));
                (x == ZERO, y == ZERO, z == ZERO, x == y, x == z, y == z)
            };
            reusable &= tests(&self.old) == tests(&self.new);
        }
        Some(reusable)
    }
    fn patch_data(&self, span: &Span, data: &mut Bytes) -> Option<()> {
        if data.len() != span.data.len() {
            return None;
        }
        let mut changed = None;
        for &(at, from, n, w) in &span.parts {
            // Calldata-only regions are already correct in this trial.
            if !self.changes(w) {
                continue;
            }
            let a = w.get(&self.old);
            let b = w.get(&self.new);
            if data[at..at + n] != a.to_be_bytes::<32>()[from..from + n] {
                return None;
            }
            if a != b {
                let buf = changed.get_or_insert_with(|| data.to_vec());
                buf[at..at + n].copy_from_slice(&b.to_be_bytes::<32>()[from..from + n]);
            }
        }
        if let Some(buf) = changed {
            *data = Bytes::from(buf)
        }
        Some(())
    }
    pub(crate) fn patch(
        &self,
        to: Address,
        values: &[(U256, U256)],
        writes: &mut [(Location, Entry)],
        out: &mut Outcome,
    ) -> Option<()> {
        self.patch_stores(to, values, writes)?;
        self.patch_effects(to, out)
    }
    pub(crate) fn patch_stores(
        &self,
        to: Address,
        values: &[(U256, U256)],
        writes: &mut [(Location, Entry)],
    ) -> Option<()> {
        let mut found = 0;
        for (k, v) in writes {
            match (k, v) {
                (Location::Account(_), _) => (),
                (Location::Slot(addr, key), Entry::Slot(value)) if *addr == to => {
                    let s = &self.slots[values.iter().position(|&(k, _)| k == *key)?];
                    if !s.stored
                        || s.last.get(&self.old) != *value
                        || s.opening.get(&self.old) == *value
                    {
                        return None;
                    }
                    *value = s.last.get(&self.new);
                    found += 1;
                }
                _ => return None,
            }
        }
        if found
            != self
                .slots
                .iter()
                .filter(|s| s.stored && s.opening.get(&self.old) != s.last.get(&self.old))
                .count()
        {
            return None;
        }
        Some(())
    }
    pub(crate) fn patch_effects(&self, to: Address, out: &mut Outcome) -> Option<()> {
        let Outcome::Executed(ExecutionResult::Success {
            logs,
            output: Output::Call(returned),
            ..
        }) = out
        else {
            return None;
        };
        if logs.len() != self.logs.len() {
            return None;
        }
        for (log, (topics, data)) in logs.iter_mut().zip(&self.logs) {
            if log.address != to || log.data.topics().len() != topics.len() {
                return None;
            }
            for (topic, &w) in log.data.topics_mut().iter_mut().zip(topics) {
                if !self.changes(w) {
                    continue;
                }
                if *topic != B256::from(w.get(&self.old)) {
                    return None;
                }
                *topic = B256::from(w.get(&self.new));
            }
            self.patch_data(data, &mut log.data.data)?;
        }
        self.patch_data(&self.output, returned)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn word(x: u64) -> U256 {
        U256::from(x)
    }
    const Z: Word = Word { id: K, v: ZERO };
    fn root(g: &Graph) -> U256 {
        g.slots[0].last.get(&g.new)
    }

    #[test]
    fn polynomial_drops_independent_subgraph_but_preserves_this_calls_bytes() {
        let slots = [(ZERO, word(3))];
        let mut g = Graph::new(&slots, 2).unwrap();
        let x = g.load(Z).unwrap();
        let square = g.op(2, x, x, Z).unwrap();
        let d = g.input(&word(5).to_be_bytes::<32>(), ZERO).unwrap();
        let heavy = g.op(10, d, Word::lit(word(19)), Z).unwrap();
        let value = g.op(1, square, heavy, Z).unwrap();
        g.store(Z, value).unwrap();
        g.output(Span {
            data: vec![0; 64],
            parts: vec![(0, 0, 32, heavy), (32, 0, 32, x)],
        });
        g.finish();
        assert_eq!((g.polynomial, g.residual), (1, 0));
        let input = word(7).to_be_bytes::<32>();
        let invariant = word(7).wrapping_pow(word(19));
        assert_eq!(
            g.evaluate([0; 20], &input, &slots, &[word(9)], &[invariant + word(9)]),
            Some(true)
        );
        assert_eq!(root(&g), invariant + word(81));
        let mut buf =
            Bytes::from([invariant.to_be_bytes::<32>(), word(3).to_be_bytes::<32>()].concat());
        g.patch_data(&g.output, &mut buf).unwrap();
        assert_eq!(buf[..32], invariant.to_be_bytes::<32>());
        assert_eq!(buf[32..], word(9).to_be_bytes::<32>());
    }

    #[test]
    fn sparse_slot_polynomial_wraps_and_checks_dynamic_keys() {
        let mut g = Graph::new(&[(word(9), word(3)), (ZERO, word(4))], 2).unwrap();
        let k = g.input(&word(9).to_be_bytes::<32>(), ZERO).unwrap();
        let x = g.load(k).unwrap();
        let y = g.load(Z).unwrap();
        let sum = g.op(1, x, y, Z).unwrap();
        let diff = g.op(3, x, y, Z).unwrap();
        let product = g.op(2, sum, diff, Z).unwrap();
        g.store(k, product).unwrap();
        g.finish();
        let slots = [(word(7), word(3)), (ZERO, word(4))];
        let mut evaluate = |key: U256| {
            g.evaluate(
                [0; 20],
                &key.to_be_bytes::<32>(),
                &slots,
                &[U256::MAX, word(9)],
                &[ZERO.wrapping_sub(word(7)), word(4)],
            )
        };
        assert_eq!(evaluate(ZERO), None);
        assert_eq!(evaluate(word(7)), Some(true));
        assert_eq!(root(&g), ONE.wrapping_sub(word(81)));
    }

    #[test]
    fn power_rebinds_base_and_exponent_and_checks_byte_cost() {
        let mut g = Graph::new(&[(ZERO, word(3))], 2).unwrap();
        let x = g.load(Z).unwrap();
        let base = g.input(&word(5).to_be_bytes::<32>(), ZERO).unwrap();
        let raised = g.op(10, base, x, Z).unwrap();
        g.store(Z, raised).unwrap();
        g.finish();
        for (a, b) in [(5, 3), (5, 3), (7, 3), (7, 4), (5, 4)] {
            let v = word(a).wrapping_pow(word(b));
            let input = word(a).to_be_bytes::<32>();
            let openings = [(ZERO, word(b))];
            assert_eq!(
                g.evaluate([0; 20], &input, &openings, &[word(11)], &[v]),
                Some(true)
            );
            assert_eq!(root(&g), word(a).wrapping_pow(word(11)));
            assert_eq!(g.slots[0].last.get(&g.old), v);
            assert_eq!(
                g.evaluate([0; 20], &input, &openings, &[word(256)], &[v]),
                Some(false)
            );
        }
    }

    #[test]
    fn guard_cannot_use_an_output_witness() {
        let mut g = Graph::new(&[(ZERO, word(3))], 2).unwrap();
        let x = g.load(Z).unwrap();
        let arg = g.input(&word(2).to_be_bytes::<32>(), ZERO).unwrap();
        let v = g.op(3, x, arg, Z).unwrap();
        g.truth(v);
        g.store(Z, v).unwrap();
        g.finish();
        assert_eq!(g.witnesses[v.id], None);
        // Speculative path mismatch allows a different piece.
        assert_eq!(
            g.evaluate(
                [0; 20],
                &word(3).to_be_bytes::<32>(),
                &[(ZERO, word(3))],
                &[word(4)],
                &[ZERO]
            ),
            None
        );
        // True prefix path mismatch forces a retry.
        assert_eq!(
            g.evaluate(
                [0; 20],
                &word(2).to_be_bytes::<32>(),
                &[(ZERO, word(3))],
                &[word(2)],
                &[ONE]
            ),
            Some(false)
        );
    }
    #[test]
    fn only_observer_work_can_leave_the_ordered_path() {
        let slots = [(ZERO, word(3))];
        for use_site in 0..5 {
            let mut g = Graph::new(&slots, 14).unwrap();
            let x = g.load(Z).unwrap();
            let e = Word::lit(word(3));
            let x3 = g.op(10, x, e, Z).unwrap();
            let x9 = g.op(10, x3, e, Z).unwrap();
            let ordinary = g.op(1, x, Word::lit(ONE), Z).unwrap();
            match use_site {
                0 => g.store(Z, ordinary).unwrap(),
                1 => g.store(Z, x9).unwrap(),
                2 => g.truth(x9),
                3 => {
                    g.op(10, e, x9, Z).unwrap();
                }
                _ => {
                    g.store(Z, x9).unwrap();
                    g.store(Z, ordinary).unwrap();
                }
            }
            g.output(Span {
                data: vec![0; 32],
                parts: vec![(0, 0, 32, x9)],
            });
            g.finish();
            let full = g.split();
            if use_site != 0 {
                assert!(full.is_none(), "cannot detach site {use_site}");
                continue;
            }
            assert!(!g.live.contains(&x9.id));
            let mut observer = full.unwrap();
            for state in [word(5), word(11), word(7)] {
                for plan in [&mut g, &mut observer] {
                    assert_eq!(
                        plan.evaluate([0; 20], &[], &slots, &[state], &[word(4)]),
                        Some(true)
                    );
                    assert_eq!(root(plan), state + ONE);
                }
                let mut invalid = Bytes::from(vec![0; 32]);
                assert!(observer
                    .patch_data(&observer.output, &mut invalid)
                    .is_none());
                let mut data = Bytes::from(word(19683).to_be_bytes::<32>().to_vec());
                observer.patch_data(&observer.output, &mut data).unwrap();
                assert_eq!(U256::from_be_slice(&data), state.wrapping_pow(word(9)));
            }
        }
    }
}
