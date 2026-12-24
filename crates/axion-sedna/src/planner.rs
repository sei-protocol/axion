//! Hypergeometric submission planner from arXiv:2512.17045v2 §6.2
//! (Theorems 3–5) and adversarial early-decode probability (Lemma 7).

use crate::bundle::{
    BUNDLE_HEADER_OVERHEAD, MAX_DECODE_OVERHEAD, MIN_SYMBOL_LEN, SIGMA_LEN, SYMBOL_META_OVERHEAD,
};
use crate::codec::MAX_SOURCE_BLOCKS;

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

/// Optimal rateless plan (Theorem 5).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RatelessPlan {
    pub lanes: usize,
    pub symbols_per_lane: usize,
    pub symbol_len: usize,
    pub decode_threshold: usize,
    pub total_bytes: usize,
    pub failure_prob: f64,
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
    sum.clamp(0.0, 1.0)
}

/// `Pr[A >= threshold]` for `A ~ Hypergeom(n, c_e, m)` (Lemma 7).
pub fn early_decode_prob(n: usize, c_e: usize, m: usize, threshold: usize) -> f64 {
    if threshold == 0 {
        return 1.0;
    }
    if threshold > m || threshold > c_e {
        return 0.0;
    }
    (1.0 - hypergeom_lt(n, c_e, m, threshold)).clamp(0.0, 1.0)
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
    if n == 0 || c_e >= n || delta <= 0.0 {
        return None;
    }
    let honest = n - c_e;
    for m in 1..=n {
        let p_fail = hypergeom_lt(n, honest, m, 1);
        if p_fail <= delta {
            return Some(NaivePlan {
                lanes: m,
                total_bytes: m * payload_len,
                failure_prob: p_fail,
                early_decode_prob: early_decode_prob(n, c_e, m, 1),
            });
        }
    }
    None
}

/// Minimum-bandwidth fixed-rate MDS plan (Theorem 4).
pub fn plan_mds(n: usize, c_e: usize, delta: f64, payload_len: usize) -> Option<MdsPlan> {
    if n == 0 || c_e >= n || delta <= 0.0 {
        return None;
    }
    let honest = n - c_e;
    let msg_len = SIGMA_LEN + payload_len;
    let mut best: Option<MdsPlan> = None;
    for k in 1..=honest.min(255) {
        let share_bytes = msg_len.div_ceil(k);
        if share_bytes < usize::from(MIN_SYMBOL_LEN) {
            continue;
        }
        let per_lane = BUNDLE_HEADER_OVERHEAD + SYMBOL_META_OVERHEAD + share_bytes;
        for m in k..=n.min(255) {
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

/// Minimum-bandwidth rateless plan (Theorem 5).
pub fn plan_rateless(
    n: usize,
    c_e: usize,
    delta: f64,
    delta_code: f64,
    epsilon: f64,
    payload_len: usize,
    symbol_lens: &[usize],
) -> Option<RatelessPlan> {
    let budget = delta - delta_code;
    if n == 0 || c_e >= n || budget <= 0.0 {
        return None;
    }
    let honest = n - c_e;
    let msg_len = SIGMA_LEN + payload_len;
    let mut best: Option<RatelessPlan> = None;

    for &sym_len in symbol_lens {
        if sym_len < usize::from(MIN_SYMBOL_LEN) {
            continue;
        }
        let k_src = msg_len.div_ceil(sym_len);
        if k_src > MAX_SOURCE_BLOCKS {
            continue;
        }
        let k_req = (((1.0 + epsilon) * (k_src as f64)).ceil() as usize).max(k_src);
        if k_req > k_src.saturating_add(MAX_DECODE_OVERHEAD) {
            continue;
        }
        for s in 1..=k_req {
            let lanes_needed = k_req.div_ceil(s);
            if lanes_needed > honest {
                continue;
            }
            let per_lane = BUNDLE_HEADER_OVERHEAD + s * (SYMBOL_META_OVERHEAD + sym_len);
            for m in lanes_needed..=n {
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
                            failure_prob: p_fail + delta_code,
                            early_decode_prob: early_decode_prob(n, c_e, m, lanes_needed),
                        });
                    }
                    break;
                }
            }
        }
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
