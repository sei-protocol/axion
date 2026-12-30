//! Recover a dependency graph from a successful, top-level ordinary call.
//! The VM decides validity. This decoder only recognizes paths whose entire
//! effect and variable resource cost can be guarded. Unknown paths decline.
use crate::graph::{Graph, Span, Word};
use alloy_primitives::U256;
use axion_evm_tx::DecodedTx;
use std::ops::Range;

#[derive(Default)]
struct Memory {
    bytes: Vec<u8>,
    cells: Vec<(Range<usize>, Word)>,
    traffic: usize,
    emitted: usize,
}

impl Memory {
    fn region(&mut self, g: &mut Graph, offset: Word, size: usize) -> Option<Range<usize>> {
        if size == 0 {
            return Some(0..0);
        }
        g.same(offset);
        let start = usize::try_from(offset.v).ok()?;
        let end = start.checked_add(size)?;
        self.traffic = self.traffic.checked_add(size)?;
        if self.traffic > 262144 || end > 65536 {
            return None;
        }
        if self.bytes.len() < end {
            self.bytes.resize(end.next_multiple_of(32), 0);
        }
        Some(start..end)
    }
    fn region_word(&mut self, g: &mut Graph, offset: Word, size: Word) -> Option<Range<usize>> {
        g.same(size);
        self.region(g, offset, usize::try_from(size.v).ok()?)
    }
    // A partly overwritten word can leave concrete bytes behind. Pin it to its
    // traced value before losing its provenance. Exact reads stay symbolic.
    fn overlap(&mut self, g: &mut Graph, r: &Range<usize>, write: bool) {
        if r.is_empty() {
            return;
        }
        self.cells.retain(|(c, w)| {
            if c.start >= r.end || r.start >= c.end {
                return true;
            }
            if !write || c.start < r.start || c.end > r.end {
                g.same(*w);
            }
            !write
        });
    }
    fn load(&mut self, g: &mut Graph, r: Range<usize>) -> Word {
        if let Some((_, w)) = self.cells.iter().find(|(c, _)| *c == r) {
            return *w;
        }
        self.overlap(g, &r, false);
        g.constant(U256::from_be_slice(&self.bytes[r]))
    }
    fn store(&mut self, g: &mut Graph, r: Range<usize>, x: Word) -> Option<()> {
        self.overlap(g, &r, true);
        self.bytes[r.clone()].copy_from_slice(&x.v.to_be_bytes::<32>()[32 - r.len()..]);
        if x.id != usize::MAX {
            if self.cells.len() >= 256 {
                return None;
            }
            self.cells.push((r, x))
        }
        Some(())
    }
    fn span(&mut self, r: Range<usize>) -> Option<Span> {
        self.emitted += r.len();
        if self.emitted > 65536 {
            return None;
        }
        let mut parts = Vec::new();
        for (c, w) in &self.cells {
            let lo = c.start.max(r.start);
            let hi = c.end.min(r.end);
            if lo < hi {
                parts.push((lo - r.start, 32 - c.len() + lo - c.start, hi - lo, *w));
            }
        }
        Some(Span {
            data: self.bytes[r].to_vec(),
            parts,
        })
    }
}

pub(crate) fn trace(g: &mut Graph, code: &[u8], tx: &DecodedTx) -> Option<()> {
    let mut pc = 0;
    let mut stack = Vec::<Word>::with_capacity(32);
    let mut mem = Memory::default();
    let zero = g.constant(U256::ZERO);
    for _ in 0..32768 {
        if stack.len() > 1024 {
            return None;
        }
        g.steps += 1;
        let op = code.get(pc).copied().unwrap_or(0);
        pc += 1;
        match op {
            0 => {
                g.output(Span::default());
                return Some(());
            }
            1..=0x0b | 0x10..=0x1e => {
                let a = stack.pop()?;
                let b = if matches!(op, 0x15 | 0x19 | 0x1e) {
                    zero
                } else {
                    stack.pop()?
                };
                let c = if matches!(op, 8 | 9) {
                    stack.pop()?
                } else {
                    zero
                };
                stack.push(g.op(op, a, b, c)?);
            }
            0x20 => {
                let r = mem.region_word(g, stack.pop()?, stack.pop()?)?;
                stack.push(g.hash(mem.span(r)?)?);
            }
            0x30 => stack.push(g.constant(U256::from_be_slice(&tx.to()?))),
            0x32 | 0x33 => stack.push(g.caller(tx.sender)?),
            0x34 => stack.push(g.constant(tx.value())),
            0x35 => {
                let at = stack.pop()?;
                g.same(at);
                stack.push(g.input(tx.input(), at.v)?)
            }
            0x36 => stack.push(g.constant(U256::from(tx.input().len()))),
            0x37 | 0x39 => {
                let dest = stack.pop()?;
                let from = stack.pop()?;
                let r = mem.region_word(g, dest, stack.pop()?)?;
                if r.is_empty() {
                    continue;
                }
                g.same(from);
                let source = if op == 0x37 {
                    g.pin_input = true;
                    tx.input()
                } else {
                    code
                };
                let src = source
                    .get(from.v.saturating_to::<usize>()..)
                    .unwrap_or_default();
                let n = src.len().min(r.len());
                mem.overlap(g, &r, true);
                let buf = &mut mem.bytes[r];
                buf[..n].copy_from_slice(&src[..n]);
                buf[n..].fill(0);
            }
            0x38 => stack.push(g.constant(U256::from(code.len()))),
            0x3d => stack.push(zero),
            0x50 => {
                stack.pop()?;
            }
            0x51 => {
                let r = mem.region(g, stack.pop()?, 32)?;
                stack.push(mem.load(g, r))
            }
            0x52 | 0x53 => {
                let r = mem.region(g, stack.pop()?, if op == 0x52 { 32 } else { 1 })?;
                mem.store(g, r, stack.pop()?)?;
            }
            0x54 => {
                let slot = stack.pop()?;
                stack.push(g.load(slot)?)
            }
            0x55 => g.store(stack.pop()?, stack.pop()?)?,
            0x56 | 0x57 => {
                let dest = stack.pop()?;
                if op == 0x57 {
                    let flag = stack.pop()?;
                    g.truth(flag);
                    if flag.v.is_zero() {
                        continue;
                    }
                }
                g.same(dest);
                pc = usize::try_from(dest.v).ok()?;
                if code.get(pc) != Some(&0x5b) {
                    return None;
                }
            }
            0x58 => stack.push(g.constant(U256::from(pc - 1))),
            0x59 => stack.push(g.constant(U256::from(mem.bytes.len()))),
            0x5b => (),
            0x5e => {
                let dst = stack.pop()?;
                let src = stack.pop()?;
                let n = stack.pop()?;
                let a = mem.region_word(g, src, n)?;
                let b = mem.region(g, dst, a.len())?;
                mem.overlap(g, &a, false);
                mem.overlap(g, &b, true);
                mem.bytes.copy_within(a, b.start);
            }
            0x5f => stack.push(zero),
            0x60..=0x7f => {
                let n = usize::from(op - 0x5f);
                let bytes = code.get(pc..pc + n)?;
                stack.push(g.constant(U256::from_be_slice(bytes)));
                pc += n;
            }
            0x80..=0x8f => {
                let j = stack.len().checked_sub(usize::from(op - 0x7f))?;
                stack.push(stack[j])
            }
            0x90..=0x9f => {
                let j = stack.len().checked_sub(1)?;
                let k = j.checked_sub(usize::from(op - 0x8f))?;
                stack.swap(j, k)
            }
            0xa0..=0xa4 => {
                let r = mem.region_word(g, stack.pop()?, stack.pop()?)?;
                let mut topics = Vec::new();
                for _ in 0xa0..op {
                    topics.push(stack.pop()?)
                }
                g.log(topics, mem.span(r)?);
            }
            0xf3 => {
                let r = mem.region_word(g, stack.pop()?, stack.pop()?)?;
                g.output(mem.span(r)?);
                return Some(());
            }
            _ => return None,
        }
    }
    None
}
