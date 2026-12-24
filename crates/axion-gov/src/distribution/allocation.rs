//! One final floor per validator, with the entire source stake as denominator.

use alloy_primitives::U256;

use crate::staking::dec::Wide;

/// Until participation evidence is available, every validator has score one.
pub(super) fn share(pool: U256, stake: U256, total: U256) -> U256 {
    scaled_share(pool, stake, total, U256::ONE, U256::ONE)
}

fn scaled_share(pool: U256, stake: U256, total: U256, num: U256, den: U256) -> U256 {
    debug_assert!(!total.is_zero() && stake <= total);
    debug_assert!(!den.is_zero() && num <= den);
    // Three 256-bit factors fit in Wide. The quotient cannot exceed the pool.
    let numerator = Wide::from(pool) * Wide::from(stake) * Wide::from(num);
    (numerator / (Wide::from(total) * Wide::from(den))).to()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sip_mixed_and_full_participation() {
        let pool = U256::from(101);
        let total = U256::from(10);
        let mixed = [(5, 1, 1), (3, 7, 10), (2, 1, 6)].map(|(stake, num, den)| {
            scaled_share(
                pool,
                U256::from(stake),
                total,
                U256::from(num),
                U256::from(den),
            )
        });
        let full = [5, 3, 2].map(|stake| share(pool, U256::from(stake), total));
        assert_eq!(mixed, [50, 21, 3].map(U256::from));
        assert_eq!(full, [50, 30, 20].map(U256::from));
        assert_eq!(pool - mixed.into_iter().sum::<U256>(), U256::from(27));
        assert_eq!(pool - full.into_iter().sum::<U256>(), U256::ONE);
    }

    #[test]
    fn no_intermediate_floor_or_word_overflow() {
        // Flooring 3/2 before multiplying by 2/3 would lose the only wei.
        let (one, two, three) = (U256::ONE, U256::from(2), U256::from(3));
        assert_eq!(scaled_share(three, one, two, two, three), one);
        let max = U256::MAX;
        assert_eq!(scaled_share(max, max, max, max, max), max);
    }
}
