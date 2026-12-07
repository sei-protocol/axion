//! Stake distributions for the benchmarks and the report.

/// `n` validators of equal stake.
pub fn equal(n: usize) -> Vec<u64> {
    vec![1; n]
}

/// The bonded tokens of the 40 validators of pacific-1, largest first.
pub fn mainnet() -> Vec<u64> {
    include_str!("../data/mainnet-tokens.txt")
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| l.parse().expect("token counts are integers"))
        .collect()
}

/// The `n` largest of mainnet's validators.
pub fn mainnet_top(n: usize) -> Vec<u64> {
    let mut weights = mainnet();
    weights.truncate(n);
    weights
}

/// Stake falling as one over rank.
pub fn zipf(n: usize) -> Vec<u64> {
    (1..=n as u64).map(|rank| 1_000_000 / rank).collect()
}

/// One validator holding `percent` of the stake, the rest sharing the
/// remainder equally.
pub fn whale(n: usize, percent: u64) -> Vec<u64> {
    let unit = 1_000_000 * (n as u64 - 1);
    let mut weights = vec![(100 - percent) * unit / (n as u64 - 1); n];
    weights[0] = percent * unit;
    weights
}
