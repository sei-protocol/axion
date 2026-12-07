//! The stake-weighted assignment of codeword coordinates.
//!
//! The statement is cut into stripes of at most `h` bytes, each encoded as a
//! Reed–Solomon codeword. Validator `i` holds `c_i` coordinates of every
//! codeword and signs those bytes: its word is `d_i = c_i * stripes` bytes.
//! A QC needs stake `quorum = total - (total - 1) / 3`, of which at least
//! `quorum - faulty` is honest. If every honest set of that stake holds at
//! least `h` coordinates, the honest signers of a QC fix every stripe, and
//! so the statement, and no forger knowing at most `faulty` stake's keys can
//! make a QC for another statement.
//!
//! The paper's striped construction is the equal-weight case with
//! `c_i = 1`, where `h = f + 1`. With stake, the honest set holding the
//! fewest coordinates is a few heavy validators, so `h` falls and `d`
//! rises unless heavy validators hold more coordinates.

use std::ops::Range;

use crate::{code, wots, Error, STATEMENT_LEN};

#[derive(Debug, Clone)]
pub struct Layout {
    weights: Vec<u64>,
    total: u64,
    /// The coordinates validator `i` holds in every stripe.
    coordinates: Vec<Range<usize>>,
    stripes: Vec<Range<usize>>,
    /// The fewest coordinates any honest share of a QC holds.
    honest_coordinates: usize,
}

impl Layout {
    /// The layout giving validator `i` `multiplicity[i]` coordinates.
    pub fn new(weights: &[u64], multiplicity: &[usize]) -> Result<Self, Error> {
        if weights.is_empty() || weights.len() != multiplicity.len() {
            return Err(Error::Layout("a weight and multiplicity per validator"));
        }
        if weights.len() > usize::from(u16::MAX) {
            return Err(Error::Layout("validator indices are 16 bits"));
        }
        if weights.contains(&0) || multiplicity.contains(&0) {
            return Err(Error::Layout("every validator has stake and a coordinate"));
        }
        let total = weights
            .iter()
            .try_fold(0u64, |sum, &w| sum.checked_add(w))
            .ok_or(Error::Layout("total stake overflows"))?;
        let code_len: usize = multiplicity.iter().sum();
        if code_len > code::MAX_LEN {
            return Err(Error::Layout("a codeword has at most 256 coordinates"));
        }
        let honest_coordinates = fewest_coordinates(weights, multiplicity, honest_stake(total));
        let stripes = stripes(honest_coordinates);
        if multiplicity
            .iter()
            .any(|&c| c * stripes.len() > wots::MAX_WORD)
        {
            return Err(Error::Layout("a word would outgrow the statement"));
        }
        let coordinates = multiplicity
            .iter()
            .scan(0, |next, &c| {
                let range = *next..*next + c;
                *next += c;
                Some(range)
            })
            .collect();
        Ok(Self {
            weights: weights.to_vec(),
            total,
            coordinates,
            stripes,
            honest_coordinates,
        })
    }

    /// The paper's layout: one coordinate per validator, whatever its stake.
    pub fn one_each(weights: &[u64]) -> Result<Self, Error> {
        Self::new(weights, &vec![1; weights.len()])
    }

    /// Coordinates in proportion to stake, about `target` in all, at least
    /// one each.
    pub fn proportional(weights: &[u64], target: usize) -> Result<Self, Error> {
        let total: u128 = weights.iter().map(|&w| u128::from(w)).sum();
        let multiplicity: Vec<usize> = weights
            .iter()
            .map(|&w| {
                let share = (u128::from(w) * target as u128 + total / 2) / total.max(1);
                usize::try_from(share).unwrap_or(usize::MAX).max(1)
            })
            .collect();
        Self::new(weights, &multiplicity)
    }

    /// Of the paper's layout and every proportional one, the one `cost`
    /// ranks lowest. Deterministic in the weights, so every validator
    /// derives the same layout for an epoch.
    pub fn cheapest(weights: &[u64], cost: impl Fn(&Self) -> usize) -> Result<Self, Error> {
        let proportional = (weights.len()..=code::MAX_LEN).map(|t| Self::proportional(weights, t));
        std::iter::once(Self::one_each(weights))
            .chain(proportional)
            .filter_map(Result::ok)
            .min_by_key(|layout| cost(layout))
            .ok_or(Error::Layout("no layout fits"))
    }

    pub fn validators(&self) -> usize {
        self.weights.len()
    }

    pub fn weight(&self, validator: usize) -> u64 {
        self.weights[validator]
    }

    pub fn quorum(&self) -> u64 {
        self.total - (self.total - 1) / 3
    }

    pub fn faulty(&self) -> u64 {
        (self.total - 1) / 3
    }

    /// `h`: the fewest coordinates the honest shares of a QC hold.
    pub fn honest_coordinates(&self) -> usize {
        self.honest_coordinates
    }

    pub fn stripes(&self) -> usize {
        self.stripes.len()
    }

    pub fn multiplicity(&self, validator: usize) -> usize {
        self.coordinates[validator].len()
    }

    /// `d_i`: the bytes validator `i` signs.
    pub fn word_len(&self, validator: usize) -> usize {
        self.multiplicity(validator) * self.stripes.len()
    }

    /// The bytes of the statement's codewords that validator `i` signs.
    pub fn word(&self, validator: usize, statement: &[u8; STATEMENT_LEN]) -> Vec<u8> {
        let coordinates = &self.coordinates[validator];
        self.stripes
            .iter()
            .flat_map(|stripe| {
                let stripe = &statement[stripe.clone()];
                coordinates
                    .clone()
                    .map(move |x| code::coordinate(stripe, x as u8))
            })
            .collect()
    }

    /// The validators of the quorum with the most signers: lightest first.
    pub fn lightest_quorum(&self) -> Vec<usize> {
        self.quorum_in_order(|a, b| self.weights[a].cmp(&self.weights[b]))
    }

    /// The validators of the quorum with the fewest signers: heaviest first.
    pub fn heaviest_quorum(&self) -> Vec<usize> {
        self.quorum_in_order(|a, b| self.weights[b].cmp(&self.weights[a]))
    }

    fn quorum_in_order(&self, order: impl Fn(usize, usize) -> std::cmp::Ordering) -> Vec<usize> {
        let mut validators: Vec<usize> = (0..self.validators()).collect();
        validators.sort_by(|&a, &b| order(a, b).then(a.cmp(&b)));
        let mut weight = 0;
        let quorum = self.quorum();
        let mut signers: Vec<usize> = validators
            .into_iter()
            .take_while(|&v| {
                let short = weight < quorum;
                weight += self.weights[v];
                short
            })
            .collect();
        signers.sort_unstable();
        signers
    }

    /// The most validators whose words can be equal for two statements:
    /// those holding together fewer coordinates than the longest stripe.
    /// One honest validator in an equivocating pair of QCs is exposed only
    /// if its two words differ.
    pub fn most_agreeing_validators(&self) -> usize {
        let longest = self.stripes.iter().map(|s| s.len()).max().unwrap_or(0);
        let mut multiplicity: Vec<usize> = (0..self.validators())
            .map(|v| self.multiplicity(v))
            .collect();
        multiplicity.sort_unstable();
        let mut held = 0;
        multiplicity
            .into_iter()
            .take_while(|&c| {
                held += c;
                held < longest
            })
            .count()
    }
}

/// The least stake the honest signers of a QC hold.
fn honest_stake(total: u64) -> u64 {
    let faulty = (total - 1) / 3;
    total - faulty - faulty
}

/// The fewest coordinates held by any set of validators weighing at least
/// `stake`: a 0/1 knapsack over at most 256 coordinates.
fn fewest_coordinates(weights: &[u64], multiplicity: &[usize], stake: u64) -> usize {
    let code_len: usize = multiplicity.iter().sum();
    // heaviest[c]: the most stake any set holding at most c coordinates has.
    let mut heaviest = vec![0u64; code_len + 1];
    for (&w, &m) in weights.iter().zip(multiplicity) {
        for c in (m..=code_len).rev() {
            heaviest[c] = heaviest[c].max(heaviest[c - m] + w);
        }
    }
    heaviest
        .iter()
        .position(|&s| s >= stake)
        .expect("all validators together are a quorum")
}

/// The statement cut into as few stripes of at most `h` bytes as possible,
/// of near-equal length.
fn stripes(h: usize) -> Vec<Range<usize>> {
    let count = STATEMENT_LEN.div_ceil(h);
    let (short, long) = (STATEMENT_LEN / count, STATEMENT_LEN % count);
    (0..count)
        .scan(0, |start, i| {
            let len = short + usize::from(i < long);
            let range = *start..*start + len;
            *start += len;
            Some(range)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stake;

    #[test]
    fn equal_stake_matches_the_paper() {
        for (n, h, d) in [(4, 2, 16), (25, 9, 4), (40, 14, 3)] {
            let layout = Layout::one_each(&stake::equal(n)).unwrap();
            assert_eq!(layout.honest_coordinates(), h, "n={n}");
            assert_eq!(layout.word_len(0), d, "n={n}");
        }
    }

    #[test]
    fn a_heavy_validator_shrinks_the_honest_coordinates() {
        let mut weights = stake::equal(40);
        weights[0] = 17;
        let layout = Layout::one_each(&weights).unwrap();
        assert!(layout.honest_coordinates() < 14);
    }

    #[test]
    fn stripes_cover_the_statement_within_the_honest_coordinates() {
        for h in 1..=40 {
            let stripes = stripes(h);
            assert_eq!(stripes[0].start, 0);
            assert_eq!(stripes[stripes.len() - 1].end, STATEMENT_LEN);
            assert!(stripes.windows(2).all(|w| w[0].end == w[1].start));
            assert!(stripes.iter().all(|s| !s.is_empty() && s.len() <= h));
        }
    }

    #[test]
    fn quorums_reach_the_quorum_and_need_every_member() {
        let layout = Layout::one_each(&stake::mainnet()).unwrap();
        for signers in [layout.lightest_quorum(), layout.heaviest_quorum()] {
            let weight: u64 = signers.iter().map(|&v| layout.weight(v)).sum();
            assert!(weight >= layout.quorum());
            let lightest = signers.iter().map(|&v| layout.weight(v)).min().unwrap();
            assert!(weight - lightest < layout.quorum());
        }
    }
}
