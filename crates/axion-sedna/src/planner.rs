//! Hypergeometric submission planner from arXiv:2512.17045v2 §6.2
//! (Theorems 3–5) and adversarial early-decode probability (Lemma 7).

use crate::bundle::{
    check_reservation, fits_decode_budget, proportional_gas, solve_work, BUNDLE_HEADER_OVERHEAD,
    MAX_BUNDLE_LEN, MAX_DECODE_OVERHEAD, MAX_GAS_PER_BYTE, MAX_PAYLOAD_LEN, MAX_SYMBOLS_PER_BUNDLE,
    MIN_SYMBOL_LEN, SIGMA_LEN, SYMBOL_META_OVERHEAD,
};
use crate::codec::{self, Variant, MDS_SYMBOLS};

/// Optimal naive-replication plan (Theorem 3).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct NaivePlan {
    pub lanes: usize,
    pub total_bytes: usize,
    pub failure_prob: f64,
    pub early_decode_prob: f64,
}

/// Optimal fixed-rate MDS plan (Theorem 4).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MdsPlan {
    pub lanes: usize,
    pub threshold: usize,
    pub share_bytes: usize,
    pub total_bytes: usize,
    pub failure_prob: f64,
    pub early_decode_prob: f64,
}

/// Certified first-round rateless configuration.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RatelessPlan {
    pub lanes: usize,
    pub symbols_per_lane: usize,
    pub symbol_len: usize,
    pub decode_threshold: usize,
    pub total_bytes: usize,
    /// Probability of missing the inclusion threshold when every sampled
    /// honest lane publishes and the remaining lanes withhold.
    pub failure_prob: f64,
    /// Probability that the sampled controlled lanes can reconstruct the
    /// complete coded message, irrespective of the inclusion threshold.
    pub early_decode_prob: f64,
}

/// `Pr[X < threshold]` for `X ~ Hypergeom(n, good, m)` computed in log-space.
pub fn hypergeom_lt(n: usize, good: usize, m: usize, threshold: usize) -> f64 {
    if threshold == 0 {
        return 0.0;
    }
    if m > n || good > n {
        return 1.0;
    }
    let bad = n - good;
    let lo = m.saturating_sub(bad);
    let hi = m.min(good);
    if threshold <= lo {
        return 0.0;
    }
    if threshold > hi {
        return 1.0;
    }
    let log_denom = log_choose(n, m);
    let mut sum = 0.0;
    for k in lo..threshold {
        let log_p = log_choose(good, k) + log_choose(bad, m - k) - log_denom;
        sum += log_p.exp();
    }
    // The event has nonempty support here. Underflow must not make a
    // positive risk pass a zero failure budget.
    sum.clamp(f64::from_bits(1), 1.0)
}

/// `Pr[A >= threshold]` for `A ~ Hypergeom(n, c_e, m)` (Lemma 7).
pub fn early_decode_prob(n: usize, c_e: usize, m: usize, threshold: usize) -> f64 {
    if threshold == 0 {
        return 1.0;
    }
    if threshold > m || threshold > c_e {
        return 0.0;
    }
    // Count honest lanes directly to avoid losing tiny upper tails to
    // cancellation when the lower tail rounds to one.
    if c_e > n || m > n {
        return 0.0;
    }
    hypergeom_lt(n, n - c_e, m, m - threshold + 1)
}

fn log_choose(n: usize, k: usize) -> f64 {
    if k > n {
        return f64::NEG_INFINITY;
    }
    if k == 0 || k == n {
        return 0.0;
    }
    lgamma(n as f64 + 1.0) - lgamma(k as f64 + 1.0) - lgamma((n - k) as f64 + 1.0)
}

/// Lanczos approximation of `ln(Gamma(x))` for `x > 0`.
fn lgamma(x: f64) -> f64 {
    const COEFFS: [f64; 9] = [
        0.9999999999998099,
        676.5203681218851,
        -1259.1392167224028,
        771.3234287776531,
        -176.6150291621406,
        12.507343278686905,
        -0.13857109526572012,
        9.984369578019572e-6,
        1.5056327351493116e-7,
    ];
    let z = x - 1.0;
    let mut sum = COEFFS[0];
    for (i, &c) in COEFFS.iter().enumerate().skip(1) {
        sum += c / (z + i as f64);
    }
    let t = z + 7.5;
    0.5 * (2.0 * std::f64::consts::PI).ln() + (z + 0.5) * t.ln() - t + sum.ln()
}

/// Minimum-bandwidth naive replication plan (Theorem 3).
pub fn plan_naive(n: usize, c_e: usize, delta: f64, payload_len: usize) -> Option<NaivePlan> {
    if c_e >= n || !(0.0..1.0).contains(&delta) || payload_len == 0 {
        return None;
    }
    let honest = n - c_e;
    for m in 1..=n {
        let p_fail = hypergeom_lt(n, honest, m, 1);
        if p_fail <= delta {
            return Some(NaivePlan {
                lanes: m,
                total_bytes: m.checked_mul(payload_len)?,
                failure_prob: p_fail,
                early_decode_prob: early_decode_prob(n, c_e, m, 1),
            });
        }
    }
    None
}

/// Fixed-rate MDS plan for a 21,000-gas transfer. For other transactions
/// use [`plan_mds_with_gas`] with the full signed gas limit.
pub fn plan_mds(n: usize, c_e: usize, delta: f64, payload_len: usize) -> Option<MdsPlan> {
    plan_mds_with_gas(n, c_e, delta, payload_len, 21_000)
}

/// Minimum-bandwidth fixed-rate MDS plan (Theorem 4) subject to the
/// reservation limit on each addressed bundle.
pub fn plan_mds_with_gas(
    n: usize,
    c_e: usize,
    delta: f64,
    payload_len: usize,
    gas_limit: u64,
) -> Option<MdsPlan> {
    if gas_limit == 0
        || c_e >= n
        || !(0.0..1.0).contains(&delta)
        || !(1..=MAX_PAYLOAD_LEN as usize).contains(&payload_len)
    {
        return None;
    }
    let honest = n - c_e;
    let msg_len = SIGMA_LEN + payload_len;
    let mut best: Option<MdsPlan> = None;
    for k in 1..=honest.min(MDS_SYMBOLS) {
        let bundle_gas = proportional_gas(gas_limit, 1, k as u16);
        if check_reservation(bundle_gas, MAX_BUNDLE_LEN).is_err() {
            continue;
        }
        // A fixed-rate bundle has one share, so widen that share if needed.
        let min_share = (bundle_gas.div_ceil(MAX_GAS_PER_BYTE) as usize)
            .saturating_sub(BUNDLE_HEADER_OVERHEAD + SYMBOL_META_OVERHEAD)
            .max(usize::from(MIN_SYMBOL_LEN));
        let share_bytes = msg_len.div_ceil(k).max(min_share);
        // Padding can make several candidate k values describe the same
        // symbol size. Use the source count the wire codec will actually see.
        if share_bytes > u16::MAX as usize
            || msg_len.div_ceil(share_bytes) != k
            || !fits_decode_budget(k, share_bytes, k)
        {
            continue;
        }
        let per_lane = BUNDLE_HEADER_OVERHEAD + SYMBOL_META_OVERHEAD + share_bytes;
        if per_lane > MAX_BUNDLE_LEN || check_reservation(bundle_gas, per_lane).is_err() {
            continue;
        }
        for m in k..=n.min(MDS_SYMBOLS) {
            let p_fail = hypergeom_lt(n, honest, m, k);
            if p_fail <= delta {
                let total_bytes = m * per_lane;
                if best.is_none_or(|b| total_bytes < b.total_bytes) {
                    best = Some(MdsPlan {
                        lanes: m,
                        threshold: k,
                        share_bytes,
                        total_bytes,
                        failure_prob: p_fail,
                        early_decode_prob: early_decode_prob(n, c_e, m, k),
                    });
                }
                break;
            }
        }
    }
    best
}

/// Rateless plan for a 21,000-gas transfer. For other transactions use
/// [`plan_rateless_with_gas`] with the full signed gas limit.
pub fn plan_rateless(
    n: usize,
    c_e: usize,
    delta: f64,
    delta_code: f64,
    epsilon: f64,
    payload_len: usize,
    symbol_lens: &[usize],
) -> Option<RatelessPlan> {
    plan_rateless_with_gas(
        n,
        c_e,
        delta,
        delta_code,
        epsilon,
        payload_len,
        21_000,
        symbol_lens,
    )
}

/// Plan the first submission to distinct, uniformly sampled lanes (Theorem 5).
///
/// Only sequential indices 1 through `m * s` within the Vandermonde prefix
/// are certified. Any `k_src` such rows suffice for reconstruction, although
/// the accumulator waits for `K`. We reserve `delta_code` of the caller's
/// budget but the actual residual coding failure in this prefix is zero.
/// Returns `None` if no supported configuration fits. Further repair symbols
/// are available to the sender without any claimed random-matrix guarantee.
#[allow(clippy::too_many_arguments)]
pub fn plan_rateless_with_gas(
    n: usize,
    c_e: usize,
    delta: f64,
    delta_code: f64,
    epsilon: f64,
    payload_len: usize,
    gas_limit: u64,
    symbol_lens: &[usize],
) -> Option<RatelessPlan> {
    let budget = delta - delta_code;
    if gas_limit == 0
        || c_e >= n
        || !(0.0..1.0).contains(&delta)
        || !(0.0..=delta).contains(&delta_code)
        || !epsilon.is_finite()
        || epsilon < 0.0
        || !(1..=MAX_PAYLOAD_LEN as usize).contains(&payload_len)
    {
        return None;
    }
    let honest = n - c_e;
    let msg_len = SIGMA_LEN + payload_len;
    let mut best: Option<RatelessPlan> = None;

    for &sym_len in symbol_lens {
        if sym_len < usize::from(MIN_SYMBOL_LEN) || sym_len > u16::MAX as usize {
            continue;
        }
        let Ok(k_src) = codec::source_blocks(Variant::Rateless, msg_len, sym_len) else {
            continue;
        };
        // Apply the overhead to message bytes before rounding to symbols.
        let k_req = ((1.0 + epsilon) * msg_len as f64 / sym_len as f64).ceil() as usize;
        if k_req > MDS_SYMBOLS
            || k_req > k_src + MAX_DECODE_OVERHEAD
            || !fits_decode_budget(k_src, sym_len, k_req)
        {
            continue;
        }
        for s in 1..=MAX_SYMBOLS_PER_BUNDLE.min(MDS_SYMBOLS) {
            let lanes_needed = k_req.div_ceil(s);
            if lanes_needed > honest {
                continue;
            }
            let per_lane = BUNDLE_HEADER_OVERHEAD + s * (SYMBOL_META_OVERHEAD + sym_len);
            if per_lane > MAX_BUNDLE_LEN {
                break;
            }
            let bundle_gas = proportional_gas(gas_limit, s, k_req as u16);
            if check_reservation(bundle_gas, per_lane).is_err() {
                continue;
            }
            for m in lanes_needed..=n.min(MDS_SYMBOLS / s) {
                let p_fail = hypergeom_lt(n, honest, m, lanes_needed);
                if p_fail <= budget {
                    let total_bytes = m * per_lane;
                    if best.is_none_or(|b| total_bytes < b.total_bytes) {
                        best = Some(RatelessPlan {
                            lanes: m,
                            symbols_per_lane: s,
                            symbol_len: sym_len,
                            decode_threshold: k_req,
                            total_bytes,
                            failure_prob: p_fail,
                            early_decode_prob: early_decode_prob(n, c_e, m, k_src.div_ceil(s)),
                        });
                    }
                    break;
                }
            }
            if s >= k_req {
                break;
            }
        }
    }
    best
}

/// Plan for senders that can use arbitrary symbol widths. Start with the
/// certified grid plan, then try one wider symbol per contacted lane. Keep
/// both the number of lanes needed to reconstruct and the number needed for
/// inclusion. This preserves both probabilities and reduces the number of
/// rows competing for space at the same expiry.
///
/// Choose the plan before signing. For a fixed set of allowed
/// widths or a particular PIVOT-K payout granularity use [`plan_rateless_with_gas`].
#[allow(clippy::too_many_arguments)]
pub fn plan_rateless_compact(
    n: usize,
    c_e: usize,
    delta: f64,
    delta_code: f64,
    epsilon: f64,
    payload_len: usize,
    gas_limit: u64,
    seed_widths: &[usize],
) -> Option<RatelessPlan> {
    let plan = plan_rateless_with_gas(
        n,
        c_e,
        delta,
        delta_code,
        epsilon,
        payload_len,
        gas_limit,
        seed_widths,
    )?;
    let s = plan.symbols_per_lane;
    if s == 1 {
        return Some(plan);
    }

    let msg_len = SIGMA_LEN + payload_len;
    let sources = msg_len.div_ceil(plan.symbol_len).div_ceil(s);
    let threshold = plan.decode_threshold.div_ceil(s);
    let padded = (1.0 + epsilon) * msg_len as f64;
    let width = ((padded / threshold as f64).ceil() as usize)
        .max(msg_len.div_ceil(sources))
        .max(usize::from(MIN_SYMBOL_LEN));
    let per_lane = BUNDLE_HEADER_OVERHEAD + SYMBOL_META_OVERHEAD + width;
    let gas = proportional_gas(gas_limit, 1, threshold as u16);
    // The original plan already fits the bundle and Vandermonde limits.
    // A shorter bundle can still lose enough gas headroom to be inadmissible.
    if width > s * plan.symbol_len
        || width > u16::MAX as usize
        || msg_len.div_ceil(width) != sources
        || (padded / width as f64).ceil() as usize != threshold
        || !fits_decode_budget(sources, width, threshold)
        || check_reservation(gas, per_lane).is_err()
    {
        return Some(plan);
    }
    Some(RatelessPlan {
        symbols_per_lane: 1,
        symbol_len: width,
        decode_threshold: threshold,
        total_bytes: plan.lanes * per_lane,
        ..plan
    })
}

/// Default first-round plan for a sender with flexible symbol widths and
/// no bounty. Seed the search with the historical 5% overhead. Once the
/// source and inclusion thresholds are known, certified rows need no
/// trailing padding beyond what preserves those counts and the gas bound.
/// Then trade up to 3% more wire bytes for fewer decode operations.
/// Never increase fan-out or either probability.
/// Use [`plan_rateless_compact`] for an explicit coding overhead.
pub fn plan_rateless_first_round(
    n: usize,
    c_e: usize,
    delta: f64,
    payload_len: usize,
    gas_limit: u64,
    seed_widths: &[usize],
) -> Option<RatelessPlan> {
    plan_rateless_first_round_with_wire_budget(
        n,
        c_e,
        delta,
        payload_len,
        gas_limit,
        seed_widths,
        DEFAULT_EXTRA_WIRE_PERCENT,
    )
}

/// Default additional first-round wire bytes as a percentage of the trimmed seed.
pub const DEFAULT_EXTRA_WIRE_PERCENT: u8 = 3;
/// Maximum sender allowance for reducing reconstruction work.
pub const MAX_EXTRA_WIRE_PERCENT: u8 = 16;

/// Search eligible one-row plans within a sender's extra wire budget.
/// Measure extra bytes against the trimmed seed. Each bundle must fit its
/// gas reservation. Aggregate lane gas breaks ties without vetoing a plan.
/// Raising the allowance above the default preserves both probability bounds.
pub fn plan_rateless_first_round_with_wire_budget(
    n: usize,
    c_e: usize,
    delta: f64,
    payload_len: usize,
    gas_limit: u64,
    seed_widths: &[usize],
    extra_wire_percent: u8,
) -> Option<RatelessPlan> {
    if extra_wire_percent > MAX_EXTRA_WIRE_PERCENT {
        return None;
    }
    let mut plan = first_round_seed(n, c_e, delta, payload_len, gas_limit, seed_widths)?;
    let msg = SIGMA_LEN + payload_len;
    let seed_bytes = plan.total_bytes;
    let search = |start, percent: u8| {
        let max_bytes = seed_bytes * (100 + usize::from(percent)) / 100;
        prefer_lower_work(start, n, c_e, msg, gas_limit, max_bytes)
    };
    // A probabilistic default may already improve on the seed's risks.
    // Preserve those gains without compounding the wire allowance.
    if extra_wire_percent > DEFAULT_EXTRA_WIRE_PERCENT
        && (plan.failure_prob > 0.0 || plan.early_decode_prob > 0.0)
    {
        plan = search(plan, DEFAULT_EXTRA_WIRE_PERCENT);
    }
    Some(search(plan, extra_wire_percent))
}

// Measure extra wire after removing any redundant padding.
fn first_round_seed(
    n: usize,
    c_e: usize,
    delta: f64,
    payload_len: usize,
    gas_limit: u64,
    seed_widths: &[usize],
) -> Option<RatelessPlan> {
    let mut plan = plan_rateless_compact(
        n,
        c_e,
        delta,
        0.0,
        0.05,
        payload_len,
        gas_limit,
        seed_widths,
    )?;
    if plan.symbols_per_lane == 1 {
        let msg = SIGMA_LEN + payload_len;
        let sources = msg.div_ceil(plan.symbol_len);
        let width = msg.div_ceil(sources).max(usize::from(MIN_SYMBOL_LEN));
        let per_lane = BUNDLE_HEADER_OVERHEAD + SYMBOL_META_OVERHEAD + width;
        let gas = proportional_gas(gas_limit, 1, plan.decode_threshold as u16);
        // Narrowing may violate the proportional gas cap or the per-byte
        // decode bound. Keep the known-good plan in that case.
        if fits_decode_budget(sources, width, plan.decode_threshold)
            && check_reservation(gas, per_lane).is_ok()
        {
            plan.symbol_len = width;
            plan.total_bytes = plan.lanes * per_lane;
        }
    }
    Some(plan)
}

// Field order is the tie-breaking order for feasible plans.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct FirstRoundCost {
    ops: u64,
    lanes: usize,
    bytes: usize,
    gas: u128,
}

fn first_round_cost(plan: RatelessPlan, msg: usize, gas_limit: u64) -> FirstRoundCost {
    // All addressed lanes publish together. The accumulator truncates at
    // K + MAX_REPAIR_ROWS. A partial road can retain higher repair indices.
    let rows = (plan.lanes * plan.symbols_per_lane)
        .min(plan.decode_threshold + crate::accumulator::MAX_REPAIR_ROWS);
    let sources = msg.div_ceil(plan.symbol_len);
    let ops = solve_work(
        sources as u64,
        plan.symbol_len as u64,
        rows,
        (plan.lanes * plan.symbols_per_lane) as u32,
    );
    let gas = proportional_gas(
        gas_limit,
        plan.symbols_per_lane,
        plan.decode_threshold as u16,
    );
    FirstRoundCost {
        ops,
        lanes: plan.lanes,
        bytes: plan.total_bytes,
        gas: u128::from(gas) * plan.lanes as u128,
    }
}

fn prefer_lower_work(
    seed: RatelessPlan,
    n: usize,
    c_e: usize,
    msg: usize,
    gas_limit: u64,
    max_bytes: usize,
) -> RatelessPlan {
    let honest = n - c_e;
    let mut best = seed;
    let mut cost = first_round_cost(seed, msg, gas_limit);

    // One certified row per lane. At most 255 lanes, as for the seed.
    // For fixed k only the smallest feasible fan-out can improve the score.
    for k in 1..=honest.min(seed.lanes) {
        let width = msg.div_ceil(k).max(usize::from(MIN_SYMBOL_LEN));
        if width > u16::MAX as usize || msg.div_ceil(width) != k || !fits_decode_budget(k, width, k)
        {
            continue;
        }
        let bytes = BUNDLE_HEADER_OVERHEAD + SYMBOL_META_OVERHEAD + width;
        let gas = proportional_gas(gas_limit, 1, k as u16);
        if bytes > MAX_BUNDLE_LEN || check_reservation(gas, bytes).is_err() {
            continue;
        }
        let limit = seed.lanes.min(max_bytes / bytes).min(k + c_e);
        // Zero risk requires all k honest lanes even if every withholding
        // lane is sampled. Otherwise the failure tail decreases with m.
        let min = if seed.failure_prob == 0.0 { k + c_e } else { k };
        if min > limit {
            continue;
        }
        if hypergeom_lt(n, honest, limit, k) > seed.failure_prob {
            continue;
        }
        let (mut lo, mut hi) = (min, limit);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if hypergeom_lt(n, honest, mid, k) <= seed.failure_prob {
                hi = mid;
            } else {
                lo = mid + 1;
            }
        }
        let lanes = lo;
        let early = early_decode_prob(n, c_e, lanes, k);
        if early > seed.early_decode_prob {
            continue;
        }
        let candidate = RatelessPlan {
            lanes,
            symbols_per_lane: 1,
            symbol_len: width,
            decode_threshold: k,
            total_bytes: bytes * lanes,
            failure_prob: hypergeom_lt(n, honest, lanes, k),
            early_decode_prob: early,
        };
        let next = first_round_cost(candidate, msg, gas_limit);
        if next < cost {
            best = candidate;
            cost = next;
        }
    }
    best
}

#[cfg(test)]
mod tests {
    use crate::bundle::{build_bundles, Bundle, LaneKey, SendParams};
    use ed25519_dalek::SigningKey;

    use super::*;

    const SYMBOL_LENS: &[usize] = &[64, 128, 256, 512, 1024, 2048];

    #[test]
    fn wire_budget_selects_a_threshold_for_the_eligible_committee() {
        let grid = &[64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768];
        let (len, gas) = (35_374, 2_000_000);
        let standard =
            |n, faults, bytes| plan_rateless_first_round(n, faults, 1e-4, bytes, gas, grid);
        let opt_in = |n, faults, bytes| {
            plan_rateless_first_round_with_wire_budget(n, faults, 1e-4, bytes, gas, grid, 6)
        };
        let base = standard(5, 1, len).unwrap();
        let plan = opt_in(5, 1, len).unwrap();
        let padded = plan_rateless_compact(5, 1, 1e-4, 0.0, 0.05, len, gas, grid).unwrap();
        let seed = first_round_seed(5, 1, 1e-4, len, gas, grid).unwrap();
        assert_eq!(seed.total_bytes, 45_820);
        assert!(seed.total_bytes < padded.total_bytes);
        // The cheaper solve fits a 5% allowance only if padding is counted.
        assert!(100 * plan.total_bytes <= 105 * padded.total_bytes);
        assert!(100 * plan.total_bytes > 105 * seed.total_bytes);
        let before = first_round_cost(base, SIGMA_LEN + len, gas);
        let after = first_round_cost(plan, SIGMA_LEN + len, gas);
        assert_eq!((base.decode_threshold, base.lanes), (4, 5));
        assert_eq!((plan.decode_threshold, plan.lanes), (3, 4));
        assert_eq!((plan.failure_prob, plan.early_decode_prob), (0.0, 0.0));
        assert_eq!((before.bytes, after.bytes), (45_820, 48_456));
        assert!(100 * after.bytes <= 106 * before.bytes);
        assert_eq!((before.gas, after.gas), (2_500_000, 2_666_668));
        assert!(after.ops < before.ops);

        // The extra share bytes exceed a 6% allowance for a 128 KiB payload.
        let max = MAX_PAYLOAD_LEN as usize;
        assert_eq!(standard(5, 1, max).unwrap().lanes, 5);
        assert_eq!(opt_in(5, 1, max), standard(5, 1, max));
        for (n, faults, original, expanded) in [
            (6, 1, (5, 6), (4, 5)),
            (7, 2, (5, 7), (5, 7)),
            (8, 2, (6, 8), (5, 7)),
            (10, 3, (7, 10), (6, 9)),
            (40, 13, (19, 32), (17, 30)),
        ] {
            let a = standard(n, faults, len).unwrap();
            let b = opt_in(n, faults, len).unwrap();
            assert_eq!((a.decode_threshold, a.lanes), original);
            assert_eq!((b.decode_threshold, b.lanes), expanded);
            assert!(b.failure_prob <= a.failure_prob);
            assert!(b.early_decode_prob <= a.early_decode_prob);
        }
        let budget =
            |pct| plan_rateless_first_round_with_wire_budget(5, 1, 1e-4, len, gas, grid, pct);
        assert_eq!(budget(0), Some(base));
        assert_eq!(budget(5), Some(base));
        assert!(budget(MAX_EXTRA_WIRE_PERCENT).is_some());
        assert!(budget(MAX_EXTRA_WIRE_PERCENT + 1).is_none());
    }

    #[test]
    fn forty_lane_singletons_fit_the_v9_reconstruction_budget() {
        let grid = &[64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768];
        let (len, gas) = (3383, 160_000);
        for extra in [DEFAULT_EXTRA_WIRE_PERCENT, MAX_EXTRA_WIRE_PERCENT] {
            let plan =
                plan_rateless_first_round_with_wire_budget(40, 13, 1e-4, len, gas, grid, extra)
                    .unwrap();
            assert_eq!(
                (plan.decode_threshold, plan.lanes, plan.symbol_len),
                (9, 21, 380)
            );
            assert_eq!(plan.symbols_per_lane, 1);
            let cost = first_round_cost(plan, SIGMA_LEN + len, gas);
            assert_eq!(cost.ops, 32_805);
            assert_eq!(crate::MAX_ROAD_DECODE_OPS / cost.ops, 4572);
            // Even the largest retained prefix fits at 4,512 payloads.
            let rows = plan.decode_threshold + crate::accumulator::MAX_REPAIR_ROWS;
            assert!(4512 * solve_work(9, 380, rows, 255) <= crate::MAX_ROAD_DECODE_OPS);
            assert_eq!(solve_work(9, 380, 21, 256), 73_521);
        }
    }

    #[test]
    fn forty_lane_groups_can_trade_proposal_gas_for_less_decode_work() {
        let grid = &[64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768];
        // 32 individually signed ML-DSA-65 transfers plus group framing.
        let (len, gas) = (108_646, 5_120_000);
        let seed = first_round_seed(40, 13, 1e-4, len, gas, grid).unwrap();
        let cost = |p| first_round_cost(p, SIGMA_LEN + len, gas);
        for (pct, k, lanes, groups) in [
            (3, 19, 32, 143),
            (6, 18, 31, 151),
            (7, 17, 30, 160),
            (9, 16, 29, 171),
            (12, 15, 28, 182),
            (16, 14, 27, 195),
        ] {
            let plan =
                plan_rateless_first_round_with_wire_budget(40, 13, 1e-4, len, gas, grid, pct)
                    .unwrap();
            assert_eq!(
                (plan.decode_threshold, plan.lanes, plan.symbols_per_lane),
                (k, lanes, 1)
            );
            assert_eq!((plan.failure_prob, plan.early_decode_prob), (0.0, 0.0));
            assert_eq!(crate::MAX_ROAD_DECODE_OPS / cost(plan).ops, groups);
            assert!(100 * plan.total_bytes <= (100 + usize::from(pct)) * seed.total_bytes);
            if pct >= 7 {
                // These plans were excluded by the former aggregate gas limit.
                assert!(100 * cost(plan).gas > 111 * cost(seed).gas);
            }
            if pct == MAX_EXTRA_WIRE_PERCENT {
                check_forty_lane_recovery(plan, len, gas, true);
            }
        }
    }

    #[test]
    fn extra_wire_cannot_spend_probability_gains_or_compound_budgets() {
        let grid = &[64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768];
        let gas = 250_000;
        for (n, faults, delta, len) in [
            (24, 7, 0.1, 51_201),
            (40, 13, 1e-4, 131_072),
            (80, 26, 1e-4, 131_072),
        ] {
            let default = plan_rateless_first_round(n, faults, delta, len, gas, grid).unwrap();
            let seed = first_round_seed(n, faults, delta, len, gas, grid).unwrap();
            let cost = |p| first_round_cost(p, SIGMA_LEN + len, gas);
            for pct in DEFAULT_EXTRA_WIRE_PERCENT + 1..=MAX_EXTRA_WIRE_PERCENT {
                let expanded = plan_rateless_first_round_with_wire_budget(
                    n, faults, delta, len, gas, grid, pct,
                )
                .unwrap();
                assert!(expanded.failure_prob <= default.failure_prob);
                assert!(expanded.early_decode_prob <= default.early_decode_prob);
                assert!(expanded.lanes <= seed.lanes);
                assert!(cost(expanded) <= cost(default));
                assert!(100 * expanded.total_bytes <= (100 + usize::from(pct)) * seed.total_bytes);
                let reserved = proportional_gas(
                    gas,
                    expanded.symbols_per_lane,
                    expanded.decode_threshold as u16,
                );
                assert!(check_reservation(reserved, expanded.total_bytes / expanded.lanes).is_ok());
            }
        }
    }

    #[test]
    fn first_round_avoids_the_forty_lane_road_budget_cliff() {
        let grid = &[64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768];
        let (len, gas) = (35_374, 2_000_000);
        let seed = plan_rateless_compact(40, 13, 1e-4, 0.0, 0.05, len, gas, grid).unwrap();
        let plan = plan_rateless_first_round(40, 13, 1e-4, len, gas, grid).unwrap();
        assert_eq!((seed.decode_threshold, seed.lanes), (25, 38));
        assert_eq!((plan.decode_threshold, plan.lanes), (19, 32));
        assert_eq!((plan.failure_prob, plan.early_decode_prob), (0.0, 0.0));
        let before = first_round_cost(seed, SIGMA_LEN + len, gas);
        let after = first_round_cost(plan, SIGMA_LEN + len, gas);
        assert!(400 * before.ops > crate::MAX_ROAD_DECODE_OPS);
        assert!(400 * after.ops <= crate::MAX_ROAD_DECODE_OPS);
        assert_eq!(after.bytes, 69_632);
        assert_eq!(after.gas, 3_368_448);
        assert_eq!(after.ops, 348_004);
        check_forty_lane_recovery(plan, len, gas, false);
    }

    fn check_forty_lane_recovery(plan: RatelessPlan, len: usize, gas: u64, round_proofs: bool) {
        let lanes: Vec<_> = (0..plan.lanes).map(|i| [i as u8; 32]).collect();
        let params = SendParams {
            variant: Variant::Rateless,
            nonce: 0,
            expiry: 10,
            fee_per_byte: 0,
            gas_limit: gas,
            bounty: 0,
            symbol_len: plan.symbol_len as u16,
            decode_threshold: plan.decode_threshold as u16,
            symbols_per_lane: plan.symbols_per_lane,
            lanes: &lanes,
            sigma: [3; SIGMA_LEN],
        };
        let payload = vec![0x42; len];
        let key = SigningKey::from_bytes(&[7; 32]);
        let (_, bundles) = if round_proofs {
            crate::build_round_bundles_from(&key, &params, &payload, 1).unwrap()
        } else {
            let direct = build_bundles(&key, &params, &payload).unwrap();
            assert_eq!(direct.1[0].header.pre.decode_ops(plan.lanes), 1_144_864);
            direct
        };
        let raw: Vec<_> = bundles.iter().map(Bundle::encode).collect();
        let input: Vec<_> = lanes
            .iter()
            .zip(&raw)
            .skip(13)
            .map(|(lane, wire)| (*lane, wire.as_slice()))
            .collect();
        let result = crate::Accumulator::new().ingest_road(1, &input);
        assert_eq!(result.decoded[0].payload, payload);
        assert_eq!(result.dropped_invalid + result.dropped_capacity, 0);
    }

    #[test]
    fn balanced_plans_bound_cost_and_preserve_both_probability_budgets() {
        let grid = &[64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768];
        let gas = 250_000;
        for (n, faults, delta) in [(5, 1, 0.0), (16, 5, 0.1), (40, 13, 1e-4), (100, 33, 1e-4)] {
            for len in [4408, 8192, 35_374, 65_536, MAX_PAYLOAD_LEN as usize] {
                let plan = plan_rateless_first_round(n, faults, delta, len, gas, grid).unwrap();
                let seed = first_round_seed(n, faults, delta, len, gas, grid).unwrap();
                let before = first_round_cost(seed, SIGMA_LEN + len, gas);
                let after = first_round_cost(plan, SIGMA_LEN + len, gas);
                assert!(after.ops <= before.ops && after.lanes <= before.lanes);
                let reserved =
                    proportional_gas(gas, plan.symbols_per_lane, plan.decode_threshold as u16);
                assert!(check_reservation(reserved, plan.total_bytes / plan.lanes).is_ok());
                assert!(100 * after.bytes <= 103 * before.bytes);
                let s = plan.symbols_per_lane;
                assert!(plan.lanes * s <= MDS_SYMBOLS);
                let sources = (SIGMA_LEN + len).div_ceil(plan.symbol_len);
                assert_eq!(
                    plan.failure_prob,
                    hypergeom_lt(n, n - faults, plan.lanes, plan.decode_threshold.div_ceil(s))
                );
                assert_eq!(
                    plan.early_decode_prob,
                    early_decode_prob(n, faults, plan.lanes, sources.div_ceil(s))
                );
                assert!(plan.failure_prob <= seed.failure_prob);
                assert!(plan.early_decode_prob <= seed.early_decode_prob);
            }
        }
        assert!(plan_rateless_first_round(5, 1, 0.0, 44, 0, grid).is_none());
    }

    #[test]
    fn exact_first_round_widths_recover_with_any_one_lane_missing() {
        let grid = &[64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768];
        let sk = SigningKey::from_bytes(&[17; 32]);
        let lanes = [[0; 32], [1; 32], [2; 32], [3; 32], [4; 32]];
        for (len, gas, width) in [(28_262, 1_600_000, 7074), (35_374, 2_000_000, 8852)] {
            let plan = plan_rateless_first_round(5, 1, 1e-4, len, gas, grid).unwrap();
            let padded = plan_rateless_compact(5, 1, 1e-4, 0.0, 0.05, len, gas, grid).unwrap();
            assert_eq!(
                (plan.lanes, plan.decode_threshold, plan.symbols_per_lane),
                (5, 4, 1)
            );
            assert_eq!(plan.symbol_len, width);
            assert!(plan.total_bytes < padded.total_bytes);
            assert_eq!(
                (plan.failure_prob, plan.early_decode_prob),
                (padded.failure_prob, padded.early_decode_prob)
            );
            let payload: Vec<_> = (0..len).map(|i| (i % 251) as u8).collect();
            let params = SendParams {
                variant: Variant::Rateless,
                nonce: 0,
                expiry: 10,
                fee_per_byte: 0,
                gas_limit: gas,
                bounty: 0,
                symbol_len: width as u16,
                decode_threshold: plan.decode_threshold as u16,
                symbols_per_lane: 1,
                lanes: &lanes,
                sigma: [3; SIGMA_LEN],
            };
            let (_, bundles) = build_bundles(&sk, &params, &payload).unwrap();
            let raw: Vec<_> = bundles.iter().map(Bundle::encode).collect();
            assert_eq!(raw.iter().map(Vec::len).sum::<usize>(), plan.total_bytes);
            for missing in 0..lanes.len() {
                let input: Vec<_> = (0..lanes.len())
                    .filter(|&i| i != missing)
                    .map(|i| (lanes[i], raw[i].as_slice()))
                    .collect();
                let out = crate::Accumulator::new().ingest_road(1, &input);
                assert_eq!(out.decoded.len(), 1);
                assert_eq!(out.decoded[0].payload, payload);
            }
        }
    }

    #[test]
    fn exact_width_keeps_padding_when_needed_for_lane_gas() {
        // At three lanes needed, 565k gas needs at least 1472 bytes per lane.
        let gas = 565_000;
        let grid = &[64, 128, 256, 512, 1024];
        let padded = plan_rateless_compact(5, 1, 1e-4, 0.0, 0.05, 3382, gas, grid).unwrap();
        let plan = plan_rateless_first_round(5, 1, 1e-4, 3382, gas, grid).unwrap();
        assert_eq!(plan, padded);
        assert_eq!(plan.symbol_len, 1195);
    }

    #[test]
    fn compact_pq_plans_preserve_three_of_four_and_fit_one_expiry() {
        for (len, gas, width, total, ops) in [
            (2493, 200_000, 884, 4784, 10_644),
            (3382, 250_000, 1195, 6028, 14_376),
        ] {
            let plan = plan_rateless_compact(5, 1, 1e-4, 0.0, 0.05, len, gas, SYMBOL_LENS).unwrap();
            assert_eq!((plan.lanes, plan.symbols_per_lane), (4, 1));
            assert_eq!((plan.symbol_len, plan.decode_threshold), (width, 3));
            assert_eq!(plan.total_bytes, total);
            assert!(300 * (1 + plan.lanes) <= crate::accumulator::MAX_EXPIRY_ROWS);
            let payload = vec![0x42; len];
            let params = SendParams {
                variant: Variant::Rateless,
                nonce: 0,
                expiry: 10,
                fee_per_byte: 1,
                gas_limit: gas,
                bounty: 0,
                symbol_len: plan.symbol_len as u16,
                decode_threshold: plan.decode_threshold as u16,
                symbols_per_lane: plan.symbols_per_lane,
                lanes: &[[1; 32], [2; 32], [3; 32], [4; 32]],
                sigma: [9; SIGMA_LEN],
            };
            let sk = SigningKey::from_bytes(&[7; 32]);
            let (_, bundles) = build_bundles(&sk, &params, &payload).unwrap();
            assert_eq!(bundles[0].header.pre.decode_ops(plan.lanes), ops);
            let raw: Vec<_> = bundles.iter().map(Bundle::encode).collect();
            assert_eq!(raw.iter().map(Vec::len).sum::<usize>(), total);
            for missing in 0..plan.lanes {
                let input: Vec<_> = (0..plan.lanes)
                    .filter(|&i| i != missing)
                    .map(|i| (params.lanes[i], raw[i].as_slice()))
                    .collect();
                let mut acc = crate::Accumulator::new();
                assert!(acc.ingest_road(1, &input[..2]).decoded.is_empty());
                let out = acc.ingest_road(2, &input[2..]);
                assert_eq!(out.decoded.len(), 1);
                assert_eq!(out.decoded[0].payload, payload);
            }
        }
    }

    #[test]
    fn compact_plan_falls_back_when_smaller_wire_loses_gas_headroom() {
        let grid = &[64, 128, 256, 512, 1024];
        let old = plan_rateless_with_gas(5, 1, 1e-4, 0.0, 0.05, 2493, 470_000, grid).unwrap();
        assert_eq!(old.symbols_per_lane, 7);
        assert_eq!(
            plan_rateless_compact(5, 1, 1e-4, 0.0, 0.05, 2493, 470_000, grid),
            Some(old)
        );
    }

    #[test]
    fn planners_find_encodable_alternatives_for_larger_reservations() {
        let payload = [0xab; 224];
        let gas_limit = 250_000;
        let mds = |gas| plan_mds_with_gas(16, 5, 1e-6, payload.len(), gas);
        let rtl = |gas| plan_rateless_with_gas(16, 5, 1e-6, 1e-7, 0.05, payload.len(), gas, &[128]);
        for gas in [0, 50_000_000, u64::MAX] {
            assert!(mds(gas).is_none());
            assert!(rtl(gas).is_none());
        }
        // Moderate gas fits the compact MDS share size under proportional reservation.
        assert_eq!(
            mds(70_000).unwrap().share_bytes,
            mds(21_000).unwrap().share_bytes
        );
        let fixed = mds(gas_limit).unwrap();
        let coded = rtl(gas_limit).unwrap();
        assert!(fixed.share_bytes > mds(21_000).unwrap().share_bytes);
        assert!(coded.symbols_per_lane > rtl(21_000).unwrap().symbols_per_lane);
        for (variant, count, width, rows, threshold, bytes) in [
            (
                Variant::Mds,
                fixed.lanes,
                fixed.share_bytes,
                1,
                fixed.threshold,
                fixed.total_bytes,
            ),
            (
                Variant::Rateless,
                coded.lanes,
                coded.symbol_len,
                coded.symbols_per_lane,
                coded.decode_threshold,
                coded.total_bytes,
            ),
        ] {
            let lanes: Vec<_> = (0..count).map(|i| [i as u8; 32]).collect();
            let params = SendParams {
                variant,
                nonce: 0,
                expiry: 1,
                fee_per_byte: 1,
                gas_limit,
                bounty: 0,
                symbol_len: width.try_into().unwrap(),
                decode_threshold: threshold.try_into().unwrap(),
                symbols_per_lane: rows,
                lanes: &lanes,
                sigma: [1; SIGMA_LEN],
            };
            let (_, bundles) =
                build_bundles(&SigningKey::from_bytes(&[2; 32]), &params, &payload).unwrap();
            assert_eq!(bundles.len(), count);
            for b in bundles {
                assert_eq!(b.encode().len() * count, bytes);
                b.check_accounting(Some(b.lane), 1).unwrap();
            }
        }
    }

    #[test]
    fn tiny_mds_payload_round_trips_with_minimum_symbol_padding() {
        let payload = [0xab];
        let plan = plan_mds(4, 1, 1e-6, payload.len()).unwrap();
        assert_eq!(plan.share_bytes, usize::from(MIN_SYMBOL_LEN));
        assert_eq!((plan.threshold, plan.lanes), (1, 2));
        let params = SendParams {
            variant: Variant::Mds,
            nonce: 0,
            expiry: 10,
            fee_per_byte: 1,
            gas_limit: 21_000,
            bounty: 0,
            symbol_len: plan.share_bytes.try_into().unwrap(),
            decode_threshold: plan.threshold.try_into().unwrap(),
            symbols_per_lane: 1,
            lanes: &[[1; 32], [2; 32]],
            sigma: [3; SIGMA_LEN],
        };
        let (_, bundles) =
            build_bundles(&SigningKey::from_bytes(&[4; 32]), &params, &payload).unwrap();
        let raw = bundles[1].encode();
        assert_eq!(plan.total_bytes, raw.len() * plan.lanes);
        let outcome = crate::Accumulator::new().ingest_road(1, &[(bundles[1].lane, &raw)]);
        assert_eq!(outcome.decoded.len(), 1);
        assert_eq!(outcome.decoded[0].payload, payload);
    }

    #[test]
    fn first_round_decodes_previously_rank_deficient_subset() {
        let plan = plan_rateless(19, 6, 1e-6, 1e-7, 0.05, 12_000, SYMBOL_LENS).unwrap();
        assert_eq!(
            (
                plan.lanes,
                plan.symbols_per_lane,
                plan.symbol_len,
                plan.decode_threshold
            ),
            (19, 1, 1024, 13)
        );
        assert_eq!(plan.failure_prob, 0.0);
        assert_eq!(plan.total_bytes, 19 * (308 + 4 + 1024));
        // These 13 rows had rank 11 for 12 source blocks before the MDS prefix.
        let indices = [1, 2, 3, 6, 9, 10, 11, 12, 13, 14, 16, 17, 18];
        let msg: Vec<u8> = (0..12_000 + SIGMA_LEN).map(|i| (i % 251) as u8).collect();
        let symbols = indices
            .map(|j| codec::encode_symbol(Variant::Rateless, &msg, plan.symbol_len, j).unwrap());
        let pairs: Vec<_> = indices
            .into_iter()
            .zip(symbols.iter().map(Vec::as_slice))
            .collect();
        assert_eq!(
            codec::decode(Variant::Rateless, msg.len(), plan.symbol_len, &pairs).unwrap(),
            msg
        );
    }

    #[test]
    fn reconstruction_can_precede_inclusion() {
        let plan = plan_rateless(16, 5, 1e-6, 1e-7, 0.05, 224, SYMBOL_LENS).unwrap();
        assert_eq!(
            (
                plan.lanes,
                plan.symbols_per_lane,
                plan.symbol_len,
                plan.decode_threshold
            ),
            (8, 1, 128, 3)
        );
        // Two symbols suffice, although validators wait for three.
        assert!((plan.early_decode_prob - 0.8589743589743589).abs() < 1e-12);
        assert!(early_decode_prob(100, 20, 20, 20) > 0.0);
    }

    #[test]
    fn threshold_rounds_once_after_applying_overhead() {
        // S = 288 bytes, so ceil(1.05 * S / 128) = 3.
        let plan = plan_rateless(16, 5, 1e-6, 1e-7, 0.05, 256, &[128]).unwrap();
        assert_eq!(plan.decode_threshold, 3);
    }

    #[test]
    fn planner_skips_unencodable_candidates_and_builds_the_selected_plan() {
        let payload = vec![0xab; 65_536];
        let plan = plan_rateless(100, 33, 1e-6, 1e-7, 0.05, payload.len(), SYMBOL_LENS).unwrap();
        // The old 128-byte choice requires 513 source blocks including sigma.
        assert!(plan.symbol_len > 128);
        let lanes: Vec<LaneKey> = (0..plan.lanes).map(|i| [i as u8; 32]).collect();
        let params = SendParams {
            variant: Variant::Rateless,
            nonce: 0,
            expiry: 1,
            fee_per_byte: 1,
            gas_limit: 21_000,
            bounty: 0,
            symbol_len: plan.symbol_len.try_into().unwrap(),
            decode_threshold: plan.decode_threshold.try_into().unwrap(),
            symbols_per_lane: plan.symbols_per_lane,
            lanes: &lanes,
            sigma: [1; SIGMA_LEN],
        };
        let (_, bundles) =
            build_bundles(&SigningKey::from_bytes(&[2; 32]), &params, &payload).unwrap();
        assert_eq!(bundles.len(), plan.lanes);
        let raw = bundles[0].encode();
        assert!(raw.len() <= MAX_BUNDLE_LEN);
        assert_eq!(raw.len() * plan.lanes, plan.total_bytes);
        assert_eq!(Bundle::decode(&raw).unwrap(), bundles[0]);
    }

    #[test]
    fn unsupported_plans_are_declined() {
        // The codec supports 256 blocks, but its MDS guarantee ends at 255.
        assert!(plan_rateless(40, 13, 1e-6, 1e-7, 0.0, 256 * 128 - SIGMA_LEN, &[128]).is_none());
        assert!(plan_rateless(40, 13, 1e-6, 1e-7, 0.0, 1, &[0, 65536]).is_none());
        assert!(plan_rateless(40, 13, 1e-6, 1e-7, 1.0, 100 * 128 - SIGMA_LEN, &[128]).is_none());
        assert!(plan_mds(1, 0, 1e-6, 65536).is_none());
        assert!(plan_mds(40, 13, 1e-6, MAX_PAYLOAD_LEN as usize + 1).is_none());
    }

    #[test]
    fn expensive_plans_require_wider_symbols() {
        let payload = MAX_PAYLOAD_LEN as usize;
        // The source count fits in the MDS prefix at 1024 bytes but the
        // worst-case solve exceeds the entry limit.
        assert!(plan_rateless(40, 13, 1e-6, 1e-7, 0.05, payload, &[1024]).is_none());
        let plan = plan_rateless(40, 13, 1e-6, 1e-7, 0.05, payload, &[1024, 2048]).unwrap();
        assert_eq!(plan.symbol_len, 2048);
        let mds = plan_mds(255, 0, 1e-6, payload).unwrap();
        assert!(fits_decode_budget(
            mds.threshold,
            mds.share_bytes,
            mds.threshold
        ));
    }

    #[test]
    fn all_benchmark_cases_and_max_payload_have_certified_plans() {
        for (n, c_e) in [(40, 13), (100, 33)] {
            for payload in [256, 1024, 4096, 16_384, MAX_PAYLOAD_LEN as usize] {
                let plan = plan_rateless(n, c_e, 1e-6, 1e-7, 0.05, payload, SYMBOL_LENS).unwrap();
                assert!(plan.lanes * plan.symbols_per_lane <= MDS_SYMBOLS);
                assert!(plan.failure_prob <= 1e-6);
            }
        }
    }

    #[test]
    fn coded_plans_beat_naive_for_4kib_payload() {
        let n = 40;
        let c_e = 5;
        let delta = 1e-6;
        let payload = 4096;
        let naive = plan_naive(n, c_e, delta, payload).unwrap();
        let mds = plan_mds(n, c_e, delta, payload).unwrap();
        let rtl = plan_rateless(n, c_e, delta, 1e-7, 0.05, payload, &[64, 128, 256, 512]).unwrap();
        assert!(mds.total_bytes < naive.total_bytes);
        assert!(rtl.total_bytes < naive.total_bytes);
        assert!(rtl.early_decode_prob < naive.early_decode_prob);
    }

    #[test]
    fn rateless_planner_allows_symbols_per_lane_above_threshold_for_gas_reservation() {
        // For payload=64, sym_len=64, k_req=2, a 2-symbol bundle is 444 B
        // (max 56,832 gas), so 100,000 gas requires s > k_req within the
        // certified Vandermonde prefix.
        let plan = plan_rateless_with_gas(20, 4, 1e-3, 1e-5, 0.05, 64, 100_000, &[64]).unwrap();
        assert!(plan.symbols_per_lane > plan.decode_threshold);
        assert!(plan.lanes * plan.symbols_per_lane <= MDS_SYMBOLS);
        let lanes: Vec<_> = (0..plan.lanes).map(|i| [i as u8; 32]).collect();
        let params = SendParams {
            variant: Variant::Rateless,
            nonce: 1,
            expiry: 5,
            fee_per_byte: 1,
            gas_limit: 100_000,
            bounty: 0,
            symbol_len: plan.symbol_len.try_into().unwrap(),
            decode_threshold: plan.decode_threshold.try_into().unwrap(),
            symbols_per_lane: plan.symbols_per_lane,
            lanes: &lanes,
            sigma: [5; SIGMA_LEN],
        };
        let (_, bundles) =
            build_bundles(&SigningKey::from_bytes(&[3; 32]), &params, &[0xaa; 64]).unwrap();
        assert_eq!(bundles.len(), plan.lanes);
        for b in bundles {
            b.check_accounting(Some(b.lane), 1).unwrap();
        }
    }
}
