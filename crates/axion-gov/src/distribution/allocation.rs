//! One final floor per validator, with the entire source stake as denominator.

use alloy_primitives::U256;

use crate::staking::dec::Wide;

/// Networks without participation evidence award full credit.
pub(super) fn share(pool: U256, stake: U256, total: U256) -> U256 {
    scaled_share(pool, stake, total, U256::ONE, U256::ONE)
}

/// Apply the score before the only downward rounding. Three u64 denominators
/// and the sum of three u32 weights need fewer than 226 bits. Each term is
/// bounded by its contribution to that denominator.
pub(super) fn weighted_share(
    pool: U256,
    stake: U256,
    total: U256,
    weights: [u32; 3],
    completed: [u64; 3],
    opportunities: [u64; 3],
) -> Result<U256, String> {
    let mut numerator = U256::ZERO;
    let mut denominator = U256::ZERO;
    let common = opportunities
        .map(|n| U256::from(n.max(1)))
        .into_iter()
        .product::<U256>();
    for ((weight, done), count) in weights.into_iter().zip(completed).zip(opportunities) {
        if weight == 0 || done > count {
            return Err("invalid participation score".into());
        }
        let term = common * U256::from(weight);
        let earned = if count == 0 { 1 } else { done };
        numerator += (term / U256::from(count.max(1))) * U256::from(earned);
        denominator += term;
    }
    Ok(scaled_share(pool, stake, total, numerator, denominator))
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
        let mixed = [(5, [4, 10, 5]), (3, [2, 8, 4]), (2, [0, 5, 0])].map(|(stake, completed)| {
            weighted_share(
                pool,
                U256::from(stake),
                total,
                [1; 3],
                completed,
                [4, 10, 5],
            )
            .unwrap()
        });
        let full = [5, 3, 2].map(|stake| {
            weighted_share(
                pool,
                U256::from(stake),
                total,
                [1; 3],
                [4, 10, 5],
                [4, 10, 5],
            )
            .unwrap()
        });
        assert_eq!(mixed, [50, 21, 3].map(U256::from));
        assert_eq!(full, [50, 30, 20].map(U256::from));
        assert_eq!(pool - mixed.into_iter().sum::<U256>(), U256::from(27));
        assert_eq!(pool - full.into_iter().sum::<U256>(), U256::ONE);
        assert_eq!(
            pool - mixed.into_iter().sum::<U256>() + U256::from(120),
            U256::from(147)
        );
    }

    #[test]
    fn an_empty_activity_gets_full_credit_but_a_missed_activity_does_not() {
        let pay = |completed| {
            weighted_share(
                U256::from(60),
                U256::ONE,
                U256::ONE,
                [3, 2, 1],
                completed,
                [1, 4, 0],
            )
        };
        assert_eq!(pay([0, 0, 0]).unwrap(), U256::from(10));
        assert_eq!(pay([1, 1, 0]).unwrap(), U256::from(45));
        assert!(pay([1, 4, 1]).is_err());
    }

    #[test]
    fn no_intermediate_floor_or_word_overflow() {
        // Flooring 3/2 before multiplying by 2/3 would lose the only wei.
        let (one, two, three) = (U256::ONE, U256::from(2), U256::from(3));
        assert_eq!(scaled_share(three, one, two, two, three), one);
        let max = U256::MAX;
        assert_eq!(scaled_share(max, max, max, max, max), max);
        assert_eq!(
            weighted_share(max, max, max, [u32::MAX; 3], [u64::MAX; 3], [u64::MAX; 3]).unwrap(),
            max
        );
        assert_eq!(
            weighted_share(three, one, two, [1; 3], [1, 1, 0], [1; 3]).unwrap(),
            one
        );
    }
}
