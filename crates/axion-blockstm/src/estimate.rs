//! Abstract interpretation for scheduling sampled direct calls. This only
//! estimates work, never approves an effect. Neither pass reads storage.
//! Only the bounded address pass evaluates concrete hash inputs. Numbers
//! in the cost pass are rough compute costs in nanoseconds.
use alloy_primitives::U256;

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Estimate {
    pub total: u64,
    pub affected: u64,
    /// Storage-dependent work ending in stores, control or resource checks.
    pub critical: u64,
    /// First storage key, when that access can be resolved.
    pub key: Option<U256>,
    /// Second distinct resolved key for detecting shared state across groups.
    pub other: Option<U256>,
    pub uncertain: bool,
}
impl Estimate {
    fn charge(&mut self, cost: u64, affected: bool) {
        self.total += cost;
        if affected {
            self.affected += cost;
        }
    }
    fn finish(mut self) -> Self {
        // Several effects may share a chain of arithmetic work.
        self.critical = self.critical.min(self.affected);
        self
    }
    fn unknown(mut self) -> Self {
        self.uncertain = true;
        self.finish()
    }
}

// Opaque values depend only on immutable inputs. Storage carries the
// accumulated cost of the storage-dependent part of this word's expression.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Word {
    Known(U256),
    Opaque,
    Storage(u64),
}
use Word::{Known, Opaque, Storage};
impl Word {
    fn weight(self) -> u64 {
        if let Storage(w) = self {
            w
        } else {
            0
        }
    }
    fn add_cost(self, cost: u64) -> Self {
        if let Storage(w) = self {
            Storage(w.saturating_add(cost))
        } else {
            self
        }
    }
}
fn combined(a: Word, b: Word) -> Word {
    let weight = a.weight().saturating_add(b.weight());
    if weight > 0 {
        Storage(weight)
    } else {
        Opaque
    }
}
fn binary(op: u8, a: Word, b: Word) -> Word {
    const ZERO: Word = Known(U256::ZERO);
    if matches!(op, 2 | 0x16) && (a == ZERO || b == ZERO) {
        return ZERO;
    }
    let (Known(x), Known(y)) = (a, b) else {
        return combined(a, b);
    };
    let shift = || x.saturating_to::<usize>();
    let sign = U256::from_limbs([0, 0, 0, 1 << 63]);
    Known(match op {
        1 => x.wrapping_add(y),
        2 => x.wrapping_mul(y),
        3 => x.wrapping_sub(y),
        4 => {
            if y.is_zero() {
                U256::ZERO
            } else {
                x / y
            }
        }
        6 => {
            if y.is_zero() {
                U256::ZERO
            } else {
                x % y
            }
        }
        0x10 => U256::from(x < y),
        0x11 => U256::from(x > y),
        0x12 => U256::from((x ^ sign) < (y ^ sign)),
        0x13 => U256::from((x ^ sign) > (y ^ sign)),
        0x14 => U256::from(x == y),
        0x16 => x & y,
        0x17 => x | y,
        0x18 => x ^ y,
        0x1a if shift() < 32 => U256::from(y.byte(31 - shift())),
        0x1b if shift() < 256 => y << shift(),
        0x1c if shift() < 256 => y >> shift(),
        0x1a..=0x1c => U256::ZERO,
        0x1d => y.arithmetic_shr(shift().min(255)),
        _ => return Opaque,
    })
}
fn load(data: &[u8], offset: U256) -> U256 {
    let Some(tail) = data.get(offset.saturating_to::<usize>()..) else {
        return U256::ZERO;
    };
    if tail.len() >= 32 {
        return U256::from_be_slice(&tail[..32]);
    }
    let mut pad = [0; 32];
    pad[..tail.len()].copy_from_slice(tail);
    U256::from_be_bytes(pad)
}

// Byte provenance survives partial stores and unaligned reads. Values
// 0..255 are concrete, 256 is immutable but opaque. Larger values carry
// a storage chain's cost. Bound the total bytes scanned as well as size.
#[derive(Default)]
struct Memory {
    bytes: Vec<u64>,
    traffic: usize,
}
const UNKNOWN: u64 = 256;
impl Memory {
    fn region(&mut self, base: Word, len: Word) -> Option<&mut [u64]> {
        let Known(len) = len else { return None };
        if len.is_zero() {
            return Some(&mut []);
        }
        let Known(base) = base else { return None };
        let n = usize::try_from(len).ok()?;
        let i = usize::try_from(base).ok()?;
        let end = i.checked_add(n)?;
        if end > 4096 {
            return None;
        }
        self.traffic += n;
        if self.traffic > 131072 {
            return None;
        }
        if self.bytes.len() < end {
            self.bytes.resize(end.next_multiple_of(32), 0);
        }
        Some(&mut self.bytes[i..end])
    }
    fn store(bytes: &mut [u64], w: Word) {
        match w {
            Known(v) => {
                let data = v.to_be_bytes::<32>();
                let tail = &data[32 - bytes.len()..];
                for (b, &x) in bytes.iter_mut().zip(tail) {
                    *b = u64::from(x);
                }
            }
            Opaque => bytes.fill(UNKNOWN),
            Storage(weight) => bytes.fill(weight.saturating_add(UNKNOWN)),
        }
    }
    fn weight(bytes: &[u64]) -> u64 {
        let mut last = 0;
        let mut work = 0u64;
        for &x in bytes {
            if x != last && x > UNKNOWN {
                work = work.saturating_add(x - UNKNOWN);
            }
            last = x;
        }
        work
    }
    fn read(bytes: &[u64]) -> Word {
        let weight = Self::weight(bytes);
        if weight > 0 {
            return Storage(weight);
        }
        if bytes.contains(&UNKNOWN) {
            return Opaque;
        }
        let mut data = [0u8; 32];
        for (d, b) in data.iter_mut().zip(bytes) {
            *d = *b as u8;
        }
        Known(U256::from_be_bytes(data))
    }
}

/// Follow a concrete control path until completion or the first unresolved
/// condition. A budget violation or an unsupported operation declines.
pub(crate) fn analyze(code: &[u8], input: &[u8]) -> Option<Estimate> {
    interpret::<false>(code, input)
}

/// Stop at the first storage load. Its key is evidence about a possible
/// partition only. A matching read need not imply a subsequent write.
pub(crate) fn opening_key(code: &[u8], input: &[u8]) -> Option<U256> {
    interpret::<true>(code, input)?.key
}

fn interpret<const ADDRESS: bool>(code: &[u8], input: &[u8]) -> Option<Estimate> {
    let mut e = Estimate::default();
    let mut hashes = 0;
    let mut pc = 0;
    let mut stack = Vec::<Word>::with_capacity(16);
    let mut mem = Memory::default();
    for _ in 0..if ADDRESS { 96 } else { 16384 } {
        if stack.len() > 128 {
            return None;
        }
        let op = code.get(pc).copied().unwrap_or(0);
        pc += 1;
        let mut cost = 4;
        let mut affected = false;
        match op {
            0 => return Some(e.finish()),
            1..=0x0b | 0x10..=0x1e => {
                let a = stack.pop()?;
                let result = if matches!(op, 0x15 | 0x19 | 0x1e) {
                    match a {
                        Known(x) => Known(match op {
                            0x15 => U256::from(x.is_zero()),
                            0x19 => !x,
                            _ => U256::from(x.leading_zeros()),
                        }),
                        _ => a,
                    }
                } else {
                    let b = stack.pop()?;
                    match op {
                        8 | 9 => combined(combined(a, b), stack.pop()?),
                        10 => {
                            // Exponent length drives both work and a gas guard.
                            e.critical = e.critical.saturating_add(b.weight());
                            let bits = match b {
                                Known(w) => w.bit_len() as u64,
                                _ => 256,
                            };
                            cost = 16 + bits * 12;
                            if bits == 0 {
                                Known(U256::from(1))
                            } else {
                                combined(a, b)
                            }
                        }
                        _ => binary(op, a, b),
                    }
                };
                affected = result.weight() != 0;
                stack.push(result.add_cost(cost));
            }
            0x20 | 0xa0..=0xa4 | 0xf3 => {
                let bytes = mem.region(stack.pop()?, stack.pop()?)?;
                let work = Memory::weight(bytes);
                affected = work != 0;
                let width = bytes.len().div_ceil(32) as u64;
                match op {
                    0x20 => {
                        cost = 350 * ((bytes.len() / 136 + 1) as u64);
                        stack.push(if ADDRESS {
                            hashes += 1;
                            if hashes > 2 || bytes.len() > 128 {
                                return None;
                            }
                            let mut data = [0u8; 128];
                            for (v, &b) in data.iter_mut().zip(bytes.iter()) {
                                *v = u8::try_from(b).ok()?;
                            }
                            Known(U256::from_be_bytes(
                                alloy_primitives::keccak256(&data[..bytes.len()]).0,
                            ))
                        } else if affected {
                            Storage(work.saturating_add(cost))
                        } else {
                            Opaque
                        });
                    }
                    0xf3 => {
                        e.charge(4 + width * 2, affected);
                        return Some(e.finish());
                    }
                    _ => {
                        cost = 30 + width * 2;
                        for _ in 0xa0..op {
                            affected |= stack.pop()?.weight() != 0;
                        }
                    }
                }
            }
            0x30 | 0x32..=0x34 => stack.push(Opaque),
            0x35 => {
                let at = stack.pop()?;
                affected = at.weight() != 0;
                e.critical = e.critical.saturating_add(at.weight());
                stack.push(if let Known(index) = at {
                    Known(load(input, index))
                } else {
                    at.add_cost(cost)
                });
            }
            0x36 => stack.push(Known(U256::from(input.len()))),
            0x37 | 0x39 => {
                let dst = stack.pop()?;
                let src = stack.pop()?;
                let bytes = mem.region(dst, stack.pop()?)?;
                affected = src.weight() != 0;
                e.critical = e.critical.saturating_add(src.weight());
                match src {
                    Known(offset) => {
                        let data = if op == 0x37 { input } else { code };
                        let tail = data
                            .get(offset.saturating_to::<usize>()..)
                            .unwrap_or_default();
                        for (i, b) in bytes.iter_mut().enumerate() {
                            *b = u64::from(*tail.get(i).unwrap_or(&0));
                        }
                    }
                    _ => Memory::store(bytes, src),
                }
                cost += bytes.len().div_ceil(32) as u64;
            }
            0x38 => stack.push(Known(U256::from(code.len()))),
            0x3d | 0x5f => stack.push(Known(U256::ZERO)),
            0x50 => {
                stack.pop()?;
            }
            0x51..=0x53 => {
                let n = if op == 0x53 { 1 } else { 32 };
                let bytes = mem.region(stack.pop()?, Known(U256::from(n)))?;
                if op == 0x51 {
                    let w = Memory::read(bytes);
                    affected = w.weight() != 0;
                    stack.push(w.add_cost(cost));
                } else {
                    let w = stack.pop()?;
                    affected = w.weight() != 0;
                    Memory::store(bytes, w.add_cost(cost));
                }
            }
            0x54 | 0x55 => {
                let slot = stack.pop()?;
                let Known(key) = slot else {
                    e.critical = e.critical.saturating_add(slot.weight());
                    return Some(e.unknown());
                };
                if ADDRESS {
                    if op == 0x55 {
                        return None;
                    }
                    e.key = Some(key);
                    return Some(e);
                }
                e.key.get_or_insert(key);
                if e.key != Some(key) {
                    e.other.get_or_insert(key);
                }
                if op == 0x54 {
                    cost = 100;
                    stack.push(Storage(cost));
                } else {
                    // Storage transition checks are necessary even if the
                    // proposed new value itself depends only on calldata.
                    cost = 150;
                    e.critical = e
                        .critical
                        .saturating_add(stack.pop()?.weight())
                        .saturating_add(cost);
                }
                affected = true;
            }
            0x56 | 0x57 => {
                let dest = stack.pop()?;
                let taken = if op == 0x56 {
                    true
                } else {
                    let flag = stack.pop()?;
                    let Known(cond) = flag else {
                        e.critical = e.critical.saturating_add(flag.weight());
                        return Some(e.unknown());
                    };
                    !cond.is_zero()
                };
                if taken {
                    let Known(dest) = dest else {
                        e.critical = e.critical.saturating_add(dest.weight());
                        return Some(e.unknown());
                    };
                    pc = usize::try_from(dest).ok()?;
                    if code.get(pc) != Some(&0x5b) {
                        return None;
                    }
                }
            }
            0x58 => stack.push(Known(U256::from(pc - 1))),
            0x59 => stack.push(Known(U256::from(mem.bytes.len()))),
            0x5b => (),
            0x60..=0x7f => {
                let n = usize::from(op - 0x5f);
                let bytes = code.get(pc..pc + n)?;
                stack.push(Known(U256::from_be_slice(bytes)));
                pc += n;
            }
            0x80..=0x8f => {
                let i = stack.len().checked_sub(usize::from(op - 0x7f))?;
                stack.push(stack[i]);
            }
            0x90..=0x9f => {
                let i = stack.len().checked_sub(1)?;
                stack.swap(i, i.checked_sub(usize::from(op - 0x8f))?);
            }
            _ => return None,
        }
        e.charge(cost, affected);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::hex;
    fn estimate(code: &str, data: &[u8]) -> Estimate {
        let e = analyze(&hex::decode(code).unwrap(), data).unwrap();
        assert!(e.critical <= e.affected && e.affected <= e.total);
        e
    }

    fn chain(seed: &str, n: usize, offset: u8) -> String {
        format!(
            "7f{}fd{seed}600117{}905060{offset:02x}52",
            "ef".repeat(31),
            "81900a".repeat(n)
        )
    }
    #[test]
    fn affected_fraction_is_separate_from_storage_feedback() {
        let mut d = [0u8; 68];
        d[35] = 22;
        d[67] = 7;
        for n in [16, 128, 3076] {
            let mut first = None;
            for k in [0, n / 4, n / 2, n] {
                let base = format!("{}{}", chain("602435", n - k, 0), chain("60043554", k, 32));
                let e = estimate(
                    &format!("{base}60043554602435600202016004355560406000f3"),
                    &d,
                );
                assert!(!e.uncertain);
                assert_eq!(e.key, Some(U256::from(22)));
                assert_eq!(e.total, *first.get_or_insert(e.total));
                assert!(e.critical < 500);
                let error = (e.affected as f64 / e.total as f64) - (k as f64 / n as f64);
                assert!(error.abs() < 0.015, "{e:?}, n={n}, k={k}");
                let feedback =
                    estimate(&format!("{base}602051602435600202016004355560406000f3"), &d);
                assert!(feedback.critical >= 3000 * k as u64);
                assert!(feedback.affected - feedback.critical < 500);
            }
        }
    }
    #[test]
    fn calldata_keys_and_bounded_hash_loops() {
        let mut d = [0u8; 36];
        d[35] = 91;
        let work = "60043560005260805b6020600020600052600190038060085750";
        let result = "808002600202016004356002020160005160020201";
        for private in 0..=1 {
            let key = format!("60043560{private:02x}02");
            let e = estimate(
                &format!("{work}{key}54{result}8060205280{key}5560406000a160206020f3"),
                &d,
            );
            assert!(!e.uncertain);
            assert_eq!(e.key, Some(U256::from(private * 91)));
            assert!(e.total >= 128 * 350 && e.affected < 1000);
        }
    }
    #[test]
    fn memory_provenance_and_control_guards() {
        let fresh = estimate("5f545f525f5f5260205f205f55", &[]);
        let partial = estimate("5f545f525f5f5360205f205f55", &[]);
        assert!(partial.critical >= fresh.critical + 350);
        let branch = estimate("5f54600557005b", &[]);
        assert!(branch.uncertain && branch.critical >= 100);
        let unknown = estimate("5f5454", &[]);
        assert!(unknown.uncertain);
        let dynamic_exponent = estimate("5f5460070a00", &[]);
        assert!(dynamic_exponent.critical >= 100);
    }
    #[test]
    fn opening_storage_address_is_bounded_and_abstains_on_unknown_inputs() {
        let mut d = [0u8; 68];
        d[35] = 1;
        d[67] = 7;
        let key = |prog: &str| opening_key(&hex::decode(prog).unwrap(), &d);
        assert_eq!(key("60243554fe"), Some(U256::from(7)));
        let hash = alloy_primitives::keccak256(&d[4..]);
        assert_eq!(
            key("60406004600037604060002054"),
            Some(U256::from_be_bytes(hash.0))
        );
        assert_eq!(key("33600052602060002054"), None);
        assert_eq!(key("608160002054"), None);
        assert_eq!(key("5b600056"), None);
        assert_eq!(key("6000600055600054"), None);
        assert_eq!(key("5f5f20505f5f20505f5f2054"), None);
    }

    #[test]
    fn bounded_on_invalid_and_unsupported_paths() {
        for code in ["ff", "90", "7f010203", "5b5f56", "61ffff5100", "f1"] {
            assert!(analyze(&hex::decode(code).unwrap(), &[]).is_none());
        }
    }
}
