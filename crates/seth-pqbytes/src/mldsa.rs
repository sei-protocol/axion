//! A lossless, shorter encoding of an ML-DSA-44 signature. FIPS 204 packs
//! the hint as 80 position bytes and 4 counts whatever the number of hints;
//! this codes the gaps between hints with a Golomb-Rice code instead. The
//! challenge and `z` are kept as they are: `z` is uniform over all but 157
//! of its 2^18 values, so it has under one bit in 1024 coefficients to give.

/// The length of an ML-DSA-44 signature.
pub const SIG: usize = 2420;
/// The length of the challenge and `z` before the hint.
pub const BODY: usize = 32 + 4 * 256 * 18 / 8;
const OMEGA: usize = 80;
const K: usize = 4;
/// Marks a hint kept as FIPS 204 packs it, as it is not one a signer makes.
const RAW: u8 = 0xff;

/// The positions, among the 1024 coefficients, of the hints of `packed`, if
/// it is packed as FIPS 204 Algorithm 21 unpacks.
pub fn hints(packed: &[u8; OMEGA + K]) -> Option<Vec<u16>> {
    let (mut at, mut out) = (0, Vec::new());
    for i in 0..K {
        let end = packed[OMEGA + i] as usize;
        if end < at || end > OMEGA {
            return None;
        }
        for j in at..end {
            if j > at && packed[j - 1] >= packed[j] {
                return None;
            }
            out.push((i * 256) as u16 + packed[j] as u16);
        }
        at = end;
    }
    packed[at..OMEGA].iter().all(|b| *b == 0).then_some(out)
}

struct Bits(Vec<u8>, usize);

impl Bits {
    fn put(&mut self, bit: bool) {
        if self.1.is_multiple_of(8) {
            self.0.push(0);
        }
        if bit {
            *self.0.last_mut().expect("pushed") |= 0x80 >> (self.1 % 8);
        }
        self.1 += 1;
    }
}

fn rice(gaps: &[u16], k: u32) -> Vec<u8> {
    let mut bits = Bits(Vec::new(), 0);
    for gap in gaps {
        for _ in 0..gap >> k {
            bits.put(true);
        }
        bits.put(false);
        for b in (0..k).rev() {
            bits.put(gap >> b & 1 == 1);
        }
    }
    bits.0
}

/// The shorter encoding of signature `sig`.
pub fn encode(sig: &[u8; SIG]) -> Vec<u8> {
    let mut out = sig[..BODY].to_vec();
    let packed: &[u8; OMEGA + K] = sig[BODY..].try_into().expect("the hint");
    let Some(hints) = hints(packed) else {
        out.push(RAW);
        out.extend_from_slice(packed);
        return out;
    };
    let mut last = 0;
    let gaps: Vec<u16> = hints
        .iter()
        .map(|h| {
            let gap = h - last;
            last = h + 1;
            gap
        })
        .collect();
    let (k, coded) = (0..8)
        .map(|k| (k, rice(&gaps, k)))
        .min_by_key(|(_, coded)| coded.len())
        .expect("eight codes");
    out.push(hints.len() as u8);
    out.push(k as u8);
    out.extend(coded);
    out
}

/// The signature `coded` encodes, if it is an encoding.
pub fn decode(coded: &[u8]) -> Option<[u8; SIG]> {
    let mut sig = [0; SIG];
    let (body, rest) = coded.split_at_checked(BODY)?;
    sig[..BODY].copy_from_slice(body);
    let (count, rest) = rest.split_first()?;
    if *count == RAW {
        if rest.len() != SIG - BODY {
            return None;
        }
        sig[BODY..].copy_from_slice(rest);
        return Some(sig);
    }
    let (k, rest) = rest.split_first()?;
    if *count as usize > OMEGA || *k > 7 {
        return None;
    }
    let mut at = 0;
    let mut bit = || {
        let b = rest.get(at / 8).map(|b| b << (at % 8) & 0x80 != 0);
        at += 1;
        b
    };
    let (mut next, mut poly) = (0usize, 0);
    for j in 0..*count as usize {
        let mut gap = 0usize;
        while bit()? {
            gap += 1 << k;
            if gap >= 1024 {
                return None;
            }
        }
        for b in (0..*k).rev() {
            gap |= (bit()? as usize) << b;
        }
        let h = next + gap;
        if h >= 1024 {
            return None;
        }
        while poly < h / 256 {
            sig[BODY + OMEGA + poly] = j as u8;
            poly += 1;
        }
        sig[BODY + j] = (h % 256) as u8;
        next = h + 1;
    }
    for p in poly..K {
        sig[BODY + OMEGA + p] = *count;
    }
    // One encoding a signature: the padding is zero and no byte follows it.
    (at.div_ceil(8) == rest.len() && encode(&sig) == coded).then_some(sig)
}

/// The 18-bit values `z` is packed as: 1024 of them.
pub fn z(sig: &[u8; SIG]) -> impl Iterator<Item = u32> + '_ {
    sig[32..BODY].as_chunks::<9>().0.iter().flat_map(|c| {
        let v = c.iter().rev().fold(0u128, |v, b| v << 8 | *b as u128);
        (0..4).map(move |i| (v >> (18 * i)) as u32 & 0x3ffff)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use fips204::ml_dsa_44;
    use fips204::traits::{KeyGen as _, Signer as _, Verifier as _};

    #[test]
    fn a_decoded_signature_is_the_one_encoded_and_verifies() {
        let (pk, sk) = ml_dsa_44::KG::keygen_from_seed(&[7; 32]);
        for i in 0..64u8 {
            let sig = sk.try_sign_with_seed(&[i; 32], &[i], b"ctx").unwrap();
            let coded = encode(&sig);
            assert!(coded.len() < SIG);
            let back = decode(&coded).unwrap();
            assert_eq!(back, sig);
            assert!(pk.verify(&[i], &back, b"ctx"));
            assert_eq!(decode(&coded[..coded.len() - 1]), None);
            let mut long = coded.clone();
            long.push(0);
            assert_eq!(decode(&long), None);
        }
    }

    #[test]
    fn a_hint_no_signer_makes_is_kept_as_it_is() {
        let mut sig = [0; SIG];
        sig[BODY..BODY + 2].copy_from_slice(&[9, 3]);
        sig[SIG - 4..].copy_from_slice(&[2; 4]);
        let coded = encode(&sig);
        assert_eq!(coded.len(), SIG + 1);
        assert_eq!(decode(&coded), Some(sig));
    }
}
