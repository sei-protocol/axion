//! Inclusive affine scan for one fixed pair of EVM storage slots.
//! Timings cover arithmetic, scheduling and output allocation only.
use alloy_primitives::U256;
use rayon::prelude::*;
use std::hint::black_box;
use std::time::Instant;

type Pair = [U256; 2];
const ZERO: Pair = [U256::ZERO; 2];

// U256 addition and multiplication wrap modulo 2^256. Both RHSs use old x and y.
#[inline(always)]
fn step([x, y]: Pair, d: U256) -> Pair {
    let a = y + d;
    let b = x + a;
    let c = b + a;
    [x + (b + b), y + (c + c)]
}

fn sequential(ds: &[U256], mut state: Pair) -> Vec<Pair> {
    ds.iter()
        .map(|&d| {
            state = step(state, d);
            state
        })
        .collect()
}

// Every power of M = [[3,2],[2,5]] has the form [[a,b],[b,a+b]].
// Compute the common full-chunk linear part once by repeated squaring.
const fn power(mut width: usize) -> Pair {
    let mut a = U256::from_limbs([3, 0, 0, 0]);
    let mut b = U256::from_limbs([2, 0, 0, 0]);
    assert!(width.is_power_of_two());
    while width > 1 {
        let next_a = a.wrapping_mul(a).wrapping_add(b.wrapping_mul(b));
        b = b.wrapping_mul(a.wrapping_add(a).wrapping_add(b));
        a = next_a;
        width >>= 1;
    }
    [a, b]
}

fn threaded<const WIDTH: usize>(ds: &[U256], initial: Pair) -> Vec<Pair> {
    if ds.is_empty() {
        return Vec::new();
    }
    // A full chunk maps s to M^WIDTH s + t. Evaluate each t independently
    // from zero, skipping the final (possibly partial) chunk.
    let count = ds.len().div_ceil(WIDTH);
    let mut seeds: Vec<Pair> = (0..count)
        .into_par_iter()
        .map(|i| {
            if i == 0 {
                return initial;
            }
            ds[(i - 1) * WIDTH..i * WIDTH]
                .iter()
                .copied()
                .fold(ZERO, step)
        })
        .collect();
    // Ordered scan over chunk summaries only. Replace each translation by
    // the incoming state of the following chunk.
    let [a, b] = const { power(WIDTH) };
    let mut state = initial;
    for trans in &mut seeds[1..] {
        let [x, y] = state;
        let [u, v] = *trans;
        state = [a * x + b * y + u, b * x + (a + b) * y + v];
        *trans = state;
    }
    // Materialize all inclusive outputs concurrently in their original
    // order. Flattening the fixed-size chunks reuses the allocation.
    let mut out: Vec<_> = ds
        .par_chunks(WIDTH)
        .zip(seeds)
        .map(|(src, mut state)| {
            let mut chunk = [ZERO; WIDTH];
            for (slot, &d) in chunk.iter_mut().zip(src) {
                state = step(state, d);
                *slot = state;
            }
            chunk
        })
        .collect::<Vec<_>>()
        .into_flattened();
    out.truncate(ds.len());
    out
}

/// Return the post-state of both slots after each transaction, in block order.
pub fn scan(ds: &[U256], initial: [U256; 2]) -> Vec<[U256; 2]> {
    if ds.len() <= 512 {
        threaded::<32>(ds, initial)
    } else {
        threaded::<128>(ds, initial)
    }
}

fn fixture(n: usize) -> Vec<U256> {
    let mut seed = 0x7e57d47a2865a9cd_u64;
    (0..n)
        .map(|_| {
            U256::from_limbs(std::array::from_fn(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                seed
            }))
        })
        .collect()
}

fn direct(ds: &[U256], mut state: Pair) -> Vec<Pair> {
    ds.iter()
        .map(|&d| {
            let [x, y] = state;
            state = [
                x * U256::from(3) + y * U256::from(2) + d * U256::from(2),
                x * U256::from(2) + y * U256::from(5) + d * U256::from(4),
            ];
            state
        })
        .collect()
}

/// Median latency of all-prefix computation, including output allocation.
/// The sequential baseline uses the same optimized recurrence. An independent
/// evaluation of the literal equations verifies each output outside the timer.
pub fn bench() {
    const RUNS: usize = 31;
    let workers = rayon::current_num_threads();
    let init = [U256::MAX, U256::from(19)];
    println!("kernel,n,workers,runs,sequential_ns,prefix_ns,prefix_speedup,verified_states");
    for n in [128, 2000, 20000] {
        let ds = fixture(n);
        let reference = direct(&ds, init);
        let mut ns = [[0u128; RUNS]; 2];
        for round in 0..RUNS + 3 {
            for offset in 0..2 {
                let mode = (round + offset) % 2;
                let start = Instant::now();
                let got = if mode == 0 {
                    sequential(black_box(&ds), init)
                } else {
                    scan(black_box(&ds), init)
                };
                let elapsed = start.elapsed().as_nanos();
                assert_eq!(got, reference, "kernel mode {mode} at n={n}");
                if round >= 3 {
                    ns[mode][round - 3] = elapsed;
                }
            }
        }
        let [seq, par] = ns.map(|mut times| {
            times.sort_unstable();
            times[RUNS / 2]
        });
        println!(
            "affine_pair,{n},{workers},{RUNS},{seq},{par},{:.3},{n}",
            seq as f64 / par as f64
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_coordinates_and_wraparound() {
        let one = U256::from(1);
        assert_eq!(
            scan(&[one], [one, one + one]),
            [[U256::from(9), U256::from(16)]]
        );
        let ds = [U256::MAX, U256::ZERO, one, U256::MAX];
        assert_eq!(scan(&ds, [U256::MAX; 2]), direct(&ds, [U256::MAX; 2]));
    }

    #[test]
    fn every_prefix_matches_under_different_pools() {
        let input = fixture(20000);
        for workers in [1, 2, 3, 5, 8] {
            let pool = rayon::ThreadPoolBuilder::new()
                .num_threads(workers)
                .build()
                .unwrap();
            pool.install(|| {
                for n in [
                    0, 1, 2, 3, 31, 32, 33, 128, 511, 512, 513, 1023, 1024, 1025, 2000, 19999,
                    20000,
                ] {
                    let ds = &input[..n];
                    let init = [U256::MAX, U256::from(0xdead_beef_u64)];
                    let expected = direct(ds, init);
                    assert_eq!(scan(ds, init), expected);
                }
            });
        }
    }
}
