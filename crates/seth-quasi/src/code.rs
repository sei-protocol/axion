//! The Reed–Solomon evaluation code over GF(2^8): coordinate `x` of a
//! stripe's codeword is the stripe, read as the coefficients of a
//! polynomial, evaluated at the field element `x`. A polynomial of degree
//! below `k` is fixed by any `k` of its values, so two codewords of one
//! dimension-`k` stripe agree on at most `k - 1` coordinates.

use crate::gf256;

/// The most coordinates a codeword has: one per field element.
pub const MAX_LEN: usize = 256;

pub fn coordinate(stripe: &[u8], x: u8) -> u8 {
    stripe
        .iter()
        .rev()
        .fold(0, |acc, &c| gf256::mul(acc, x) ^ c)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinct_stripes_agree_on_fewer_coordinates_than_their_length() {
        let mut seed = 1u64;
        let mut byte = || {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (seed >> 56) as u8
        };
        for k in [1, 4, 11, 14, 32] {
            for _ in 0..200 {
                let a: Vec<u8> = (0..k).map(|_| byte()).collect();
                let mut b = a.clone();
                b[usize::from(byte()) % k] ^= byte() | 1;
                let agree = (0..=255u8)
                    .filter(|&x| coordinate(&a, x) == coordinate(&b, x))
                    .count();
                assert!(agree < k, "k={k}: {agree} agreeing coordinates");
            }
        }
    }
}
