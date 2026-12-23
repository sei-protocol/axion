//! Blake3 XOF output of an input of at most one chunk, with its output
//! blocks compressed four to a NEON vector, [`GROUPS`] vectors at a time.
//! The output blocks of an XOF differ only in their counter, but the blake3
//! crate vectorises across them only with AVX-512, and on aarch64
//! compresses them one at a time.

use core::arch::aarch64::*;

/// The longest input [`fill`] takes: one Blake3 chunk.
pub const CHUNK_LEN: usize = 1024;

const BLOCK_LEN: usize = 64;
/// Groups of four output blocks compressed together.
const GROUPS: usize = 2;
const IV: [u32; 8] = [
    0x6A09_E667,
    0xBB67_AE85,
    0x3C6E_F372,
    0xA54F_F53A,
    0x510E_527F,
    0x9B05_688C,
    0x1F83_D9AB,
    0x5BE0_CD19,
];
const PERMUTATION: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
const CHUNK_START: u32 = 1;
const CHUNK_END: u32 = 2;
const ROOT: u32 = 8;

/// Fills `out` with the first 2048 bytes of Blake3 XOF over `input`, read
/// as little-endian u16s. `input` is 1 to [`CHUNK_LEN`] bytes long.
#[target_feature(enable = "neon")]
pub fn fill(input: &[u8], out: &mut [u16; 1024]) {
    debug_assert!(!input.is_empty() && input.len() <= CHUNK_LEN);
    let (mut cv, mut flags) = (IV, CHUNK_START);
    let mut blocks = input.chunks(BLOCK_LEN);
    let mut block = blocks.next().unwrap_or_default();
    for next in blocks {
        cv = chain(&cv, &words(block), flags);
        (block, flags) = (next, 0);
    }
    let (m, len, flags) = (words(block), block.len() as u32, flags | CHUNK_END | ROOT);
    for (group, out) in out.as_chunks_mut::<128>().0.chunks_mut(GROUPS).enumerate() {
        output::<GROUPS>(&cv, &m, (4 * GROUPS * group) as u32, len, flags, out);
    }
}

fn words(block: &[u8]) -> [u32; 16] {
    let mut bytes = [0; BLOCK_LEN];
    bytes[..block.len()].copy_from_slice(block);
    let (words, _) = bytes.as_chunks::<4>();
    std::array::from_fn(|i| u32::from_le_bytes(words[i]))
}

/// The chaining value after a full, non-final block of the first chunk.
fn chain(cv: &[u32; 8], m: &[u32; 16], flags: u32) -> [u32; 8] {
    let mut v = [0; 16];
    v[..8].copy_from_slice(cv);
    v[8..12].copy_from_slice(&IV[..4]);
    (v[14], v[15]) = (BLOCK_LEN as u32, flags);
    rounds(m, |[a, b, c, d], x, y| {
        v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
        v[d] = (v[d] ^ v[a]).rotate_right(16);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(12);
        v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
        v[d] = (v[d] ^ v[a]).rotate_right(8);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(7);
    });
    std::array::from_fn(|i| v[i] ^ v[i + 8])
}

/// The output blocks `first..first + 4 * G` of the root block `m`,
/// compressed side by side, four to a vector.
#[target_feature(enable = "neon")]
fn output<const G: usize>(
    cv: &[u32; 8],
    m: &[u32; 16],
    first: u32,
    len: u32,
    flags: u32,
    out: &mut [[u16; 128]],
) {
    let mut v = [[vdupq_n_u32(0); G]; 16];
    // The lane offsets 0, 1, 2, 3.
    let lanes = vcombine_u32(vcreate_u32(1 << 32), vcreate_u32(3 << 32 | 2));
    for k in 0..G {
        for i in 0..8 {
            v[i][k] = vdupq_n_u32(cv[i]);
        }
        for i in 0..4 {
            v[8 + i][k] = vdupq_n_u32(IV[i]);
        }
        v[12][k] = vaddq_u32(vdupq_n_u32(first + 4 * k as u32), lanes);
        (v[14][k], v[15][k]) = (vdupq_n_u32(len), vdupq_n_u32(flags));
    }
    rounds(m, |[a, b, c, d], x, y| {
        let (x, y) = (vdupq_n_u32(x), vdupq_n_u32(y));
        for k in 0..G {
            v[a][k] = vaddq_u32(vaddq_u32(v[a][k], v[b][k]), x);
            v[d][k] = rotr::<16, 16>(veorq_u32(v[d][k], v[a][k]));
            v[c][k] = vaddq_u32(v[c][k], v[d][k]);
            v[b][k] = rotr::<12, 20>(veorq_u32(v[b][k], v[c][k]));
            v[a][k] = vaddq_u32(vaddq_u32(v[a][k], v[b][k]), y);
            v[d][k] = rotr::<8, 24>(veorq_u32(v[d][k], v[a][k]));
            v[c][k] = vaddq_u32(v[c][k], v[d][k]);
            v[b][k] = rotr::<7, 25>(veorq_u32(v[b][k], v[c][k]));
        }
    });
    for (k, out) in out.iter_mut().enumerate().take(G) {
        let mut w = [vdupq_n_u32(0); 16];
        for i in 0..8 {
            w[i] = veorq_u32(v[i][k], v[i + 8][k]);
            w[i + 8] = veorq_u32(v[i + 8][k], vdupq_n_u32(cv[i]));
        }
        store(&w, out);
    }
}

/// Stores the 16 words of four blocks, one word of all four per vector, as
/// the blocks' limbs.
#[target_feature(enable = "neon")]
fn store(v: &[uint32x4_t; 16], out: &mut [u16; 128]) {
    for w in (0..16).step_by(4) {
        let t0 = vreinterpretq_u64_u32(vtrn1q_u32(v[w], v[w + 1]));
        let t1 = vreinterpretq_u64_u32(vtrn2q_u32(v[w], v[w + 1]));
        let t2 = vreinterpretq_u64_u32(vtrn1q_u32(v[w + 2], v[w + 3]));
        let t3 = vreinterpretq_u64_u32(vtrn2q_u32(v[w + 2], v[w + 3]));
        let blocks = [
            vtrn1q_u64(t0, t2),
            vtrn1q_u64(t1, t3),
            vtrn2q_u64(t0, t2),
            vtrn2q_u64(t1, t3),
        ];
        for (lane, words) in blocks.into_iter().enumerate() {
            let out: &mut [u16; 8] = (&mut out[32 * lane + 2 * w..][..8]).try_into().unwrap();
            #[expect(unsafe_code, reason = "NEON stores eight limbs into the output slice")]
            // SAFETY: `out` is 8 writable u16s, the 16 bytes stored.
            unsafe {
                vst1q_u16(out.as_mut_ptr(), vreinterpretq_u16_u64(words))
            };
        }
    }
}

/// `x` rotated right by `R` bits; `L` is `32 - R`.
#[target_feature(enable = "neon")]
fn rotr<const R: i32, const L: i32>(x: uint32x4_t) -> uint32x4_t {
    vsriq_n_u32::<R>(vshlq_n_u32::<L>(x), x)
}

/// Runs Blake3's seven rounds over the message `m`, calling `g` for each of
/// the eight G functions of a round with its four state indices and two
/// message words.
#[inline(always)]
fn rounds(m: &[u32; 16], mut g: impl FnMut([usize; 4], u32, u32)) {
    let mut m = *m;
    for round in 0..7 {
        g([0, 4, 8, 12], m[0], m[1]);
        g([1, 5, 9, 13], m[2], m[3]);
        g([2, 6, 10, 14], m[4], m[5]);
        g([3, 7, 11, 15], m[6], m[7]);
        g([0, 5, 10, 15], m[8], m[9]);
        g([1, 6, 11, 12], m[10], m[11]);
        g([2, 7, 8, 13], m[12], m[13]);
        g([3, 4, 9, 14], m[14], m[15]);
        if round < 6 {
            m = std::array::from_fn(|i| m[PERMUTATION[i]]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_blake3_at_every_chunk_length() {
        let input: Vec<u8> = (0..CHUNK_LEN as u32).map(|i| (i * 31 + 7) as u8).collect();
        for len in 1..=CHUNK_LEN {
            let mut want = [0u8; 2048];
            blake3::Hasher::new()
                .update(&input[..len])
                .finalize_xof()
                .fill(&mut want);
            let mut got = [0u16; 1024];
            #[expect(unsafe_code, reason = "this build enables NEON")]
            // SAFETY: this target has NEON.
            unsafe {
                fill(&input[..len], &mut got)
            };
            let got: Vec<u8> = got.iter().flat_map(|l| l.to_le_bytes()).collect();
            assert_eq!(got, want, "input of {len} bytes");
        }
    }
}
