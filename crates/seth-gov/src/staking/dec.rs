//! Decimals held as integers scaled by 1e18, rounded as the Cosmos SDK's
//! `sdk.Dec` rounds them.

use alloy_primitives::{Uint, U256};

/// Wide enough for the product of two `uint256` values scaled by 1e36, so
/// these never overflow where sei-chain's `big.Int` arithmetic would not.
pub type Wide = Uint<1024, 16>;

pub const ONE: U256 = U256::from_limbs([1_000_000_000_000_000_000, 0, 0, 0]);

/// `a / b` for non-negative decimals, as `sdk.Dec`'s `Quo`: truncated to 36
/// places, then rounded half to even to 18. `b` must be nonzero and `a` below
/// 2^512.
pub fn quo(a: Wide, b: Wide) -> Wide {
    let one = Wide::from(ONE);
    round(a * one * one / b)
}

/// `x / 1e18`, rounded half to even.
fn round(x: Wide) -> Wide {
    let one = Wide::from(ONE);
    let (mut q, r) = (x / one, x % one);
    let twice = r << 1;
    if twice > one || (twice == one && q.bit(0)) {
        q += Wide::from(1);
    }
    q
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quo_rounds_half_to_even() {
        let w = |n: u64| Wide::from(n);
        let one = Wide::from(ONE);
        assert_eq!(quo(one / w(2), one * w(2)), one / w(4));
        assert_eq!(quo(one, w(3) * one), w(333_333_333_333_333_333));
        assert_eq!(quo(w(2) * one, w(3) * one), w(666_666_666_666_666_667));
        // Half of 1e-18 rounds to the even 0, half of 3e-18 to 2e-18.
        assert_eq!(quo(w(1), w(2) * one), w(0));
        assert_eq!(quo(w(3), w(2) * one), w(2));
        let max = Wide::from(U256::MAX);
        assert_eq!(quo(max * max, one), max * max);
    }
}
