//! Vector operations on complete 32-byte blocks. The caller handles the tail.
use std::arch::x86_64::*;

use super::multiples;

type Block = [u8; 32];

#[inline]
#[target_feature(enable = "avx2")]
fn update<const XOR_FIRST: bool>(
    dst: &mut [Block],
    src: &[Block],
    product: impl Fn(__m256i) -> __m256i,
) {
    for (out, input) in dst.iter_mut().zip(src) {
        #[expect(
            unsafe_code,
            reason = "unaligned AVX2 loads and store on complete blocks"
        )]
        // SAFETY: Each reference covers exactly 32 bytes. Neither load nor
        // the store requires alignment, and out is exclusively borrowed.
        unsafe {
            let a = _mm256_loadu_si256(out.as_ptr().cast());
            let b = _mm256_loadu_si256(input.as_ptr().cast());
            let result = if XOR_FIRST {
                product(_mm256_xor_si256(a, b))
            } else {
                _mm256_xor_si256(a, product(b))
            };
            _mm256_storeu_si256(out.as_mut_ptr().cast(), result);
        }
    }
}

// GFNI uses the same reduction polynomial (0x11b) as Sedna.
#[target_feature(enable = "avx2,gfni")]
pub(super) fn gfni<const XOR_FIRST: bool>(dst: &mut [Block], src: &[Block], factor: u8) {
    let factor = _mm256_set1_epi8(factor as i8);
    update::<XOR_FIRST>(dst, src, |x| _mm256_gf2p8mul_epi8(x, factor));
}

#[target_feature(enable = "avx2")]
fn table(factor: u8) -> __m256i {
    let row = multiples(factor);
    #[expect(
        unsafe_code,
        reason = "load the first 16 products for both shuffle lanes"
    )]
    // SAFETY: row has 256 bytes. This unaligned load reads its first 16.
    let first = unsafe { _mm_loadu_si128(row.as_ptr().cast()) };
    _mm256_broadcastsi128_si256(first)
}

#[target_feature(enable = "avx2")]
pub(super) fn shuffle<const XOR_FIRST: bool>(dst: &mut [Block], src: &[Block], factor: u8) {
    // Multiplication distributes over XOR. Split each byte into nibbles
    // and fold the high nibble's shift into its multiplication table.
    let lo = table(factor);
    let hi = table(multiples(factor)[16]);
    let mask = _mm256_set1_epi8(15);
    update::<XOR_FIRST>(dst, src, |x| {
        let low = _mm256_and_si256(x, mask);
        let high = _mm256_and_si256(_mm256_srli_epi16::<4>(x), mask);
        _mm256_xor_si256(_mm256_shuffle_epi8(lo, low), _mm256_shuffle_epi8(hi, high))
    });
}

// Exercise the shuffle fallback even on hosts where dispatch prefers GFNI.
#[test]
fn avx2_shuffle_matches_scalar() {
    if !is_x86_feature_detected!("avx2") {
        return;
    }
    let src: [u8; 256] = std::array::from_fn(|i| i as u8);
    let (blocks, _) = src.as_chunks::<32>();
    for factor in 0..=u8::MAX {
        let mut sum = [0x5a; 256];
        let mut difference = sum;
        #[expect(unsafe_code, reason = "exercise the AVX2 fallback directly")]
        // SAFETY: The feature check above guards both calls.
        unsafe {
            shuffle::<false>(sum.as_chunks_mut::<32>().0, blocks, factor);
            shuffle::<true>(difference.as_chunks_mut::<32>().0, blocks, factor);
        }
        assert_eq!(sum, src.map(|x| 0x5a ^ super::mul(factor, x)));
        assert_eq!(difference, src.map(|x| super::mul(factor, 0x5a ^ x)));
    }
}
