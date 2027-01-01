//! Adaptive sender ratchet for multi-slot withholding mitigation (arXiv:2603.17614v1 §7).
//!
//! After each finalized slot, the sender observes which contacted lanes
//! redeemed their lane-bound bundles on-chain and removes non-responsive lanes
//! from its eligible set `E_t`. Every withheld bundle therefore burns a cartel
//! lane's cover permanently (or after `max_misses` consecutive misses under
//! Appendix D network jitter tolerance).

use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha256};

use crate::bundle::{build_bundles_from, Bundle, BundleError, LaneKey, SendParams};

/// Client-side adaptive lane selector implementing the Section 7 ratchet.
#[derive(Debug, Clone)]
pub struct SenderRatchet {
    eligible: Vec<LaneKey>,
    excluded: BTreeSet<LaneKey>,
    misses: BTreeMap<LaneKey, u32>,
    max_misses: u32,
    seed: [u8; 32],
    round: u64,
    next_symbol_index: u32,
}

impl SenderRatchet {
    /// Creates a strict Section 7 ratchet (`max_misses = 1`: any contacted lane
    /// that fails to finalize its bundle is immediately excluded from `E_{t+1}`).
    pub fn new(committee: &[LaneKey], seed: [u8; 32]) -> Self {
        Self::with_jitter_tolerance(committee, seed, 1)
    }

    /// Creates a ratchet that tolerates `max_misses - 1` consecutive missed
    /// redemptions before excluding a lane (Appendix D network jitter model).
    pub fn with_jitter_tolerance(committee: &[LaneKey], seed: [u8; 32], max_misses: u32) -> Self {
        let mut eligible: Vec<LaneKey> = committee.to_vec();
        eligible.sort_unstable();
        eligible.dedup();
        Self {
            eligible,
            excluded: BTreeSet::new(),
            misses: BTreeMap::new(),
            max_misses: max_misses.max(1),
            seed,
            round: 0,
            next_symbol_index: 1,
        }
    }

    pub fn eligible(&self) -> &[LaneKey] {
        &self.eligible
    }

    pub fn excluded(&self) -> &BTreeSet<LaneKey> {
        &self.excluded
    }

    pub fn round(&self) -> u64 {
        self.round
    }

    pub fn next_symbol_index(&self) -> u32 {
        self.next_symbol_index
    }

    /// Uniformly samples up to `count` distinct lanes without replacement from
    /// the current eligible set `E_t` using a deterministic SHA-256 stream.
    pub fn sample_lanes(&mut self, count: usize) -> Vec<LaneKey> {
        let take = count.min(self.eligible.len());
        let mut pool = self.eligible.clone();
        let round = self.round;
        self.round = self.round.saturating_add(1);
        for i in 0..take {
            let rem = pool.len() - i;
            let pick = i + (stream_u64(&self.seed, round, i as u64) % rem as u64) as usize;
            pool.swap(i, pick);
        }
        pool.truncate(take);
        pool
    }

    /// Samples `lane_count` eligible lanes and encodes fresh repair/initial
    /// bundles for `payload` starting at `next_symbol_index`.
    /// Preserve the original signed header across all repair rounds.
    pub fn build_round(
        &mut self,
        sk: &SigningKey,
        base: &SendParams<'_>,
        payload: &[u8],
        lane_count: usize,
    ) -> Result<([u8; 32], Vec<Bundle>), BundleError> {
        let lanes = self.sample_lanes(lane_count);
        let params = SendParams {
            lanes: &lanes,
            ..*base
        };
        let first_j = self.next_symbol_index;
        let (tx_id, bundles) = build_bundles_from(sk, &params, payload, first_j)?;
        let produced =
            u32::try_from(lanes.len().saturating_mul(base.symbols_per_lane)).unwrap_or(u32::MAX);
        self.next_symbol_index = self.next_symbol_index.saturating_add(produced);
        Ok((tx_id, bundles))
    }

    /// Updates `E_{t+1}` after slot `t` finalizes and returns newly excluded lanes.
    ///
    /// Call once per slot with the tickets actually sent from [`Self::build_round`]
    /// and the (proposing lane, wire bytes) pairs accepted on-chain for that slot.
    /// A lane may receive fresh symbols for the same transaction in multiple
    /// rounds. Only the exact signed bundle issued this round counts as redeemed.
    pub fn observe_finalized(
        &mut self,
        issued: &[Bundle],
        finalized: &[(LaneKey, &[u8])],
    ) -> Vec<LaneKey> {
        let redeemed: BTreeSet<_> = finalized.iter().copied().collect();
        self.record_round(issued.iter().map(|ticket| {
            let lane = ticket.lane;
            (lane, redeemed.contains(&(lane, ticket.encode().as_slice())))
        }))
    }

    /// Sender-side liveness fallback for a round with only RPC results.
    /// Each pair identifies a contacted lane and whether it acknowledged
    /// that round's ticket. These observations cannot establish finality.
    pub fn observe_rpc_results(&mut self, results: &[(LaneKey, bool)]) -> Vec<LaneKey> {
        self.record_round(results.iter().copied())
    }

    fn record_round(&mut self, results: impl Iterator<Item = (LaneKey, bool)>) -> Vec<LaneKey> {
        let mut seen = BTreeSet::new();
        let mut newly_excluded = Vec::new();
        for (lane, accepted) in results {
            if !seen.insert(lane) {
                continue;
            }
            if accepted {
                self.misses.remove(&lane);
                continue;
            }
            let count = self.misses.entry(lane).or_insert(0);
            *count = count.saturating_add(1);
            if *count >= self.max_misses && self.excluded.insert(lane) {
                newly_excluded.push(lane);
            }
        }
        if !newly_excluded.is_empty() {
            self.eligible.retain(|lane| !self.excluded.contains(lane));
        }
        newly_excluded
    }
}

/// Effective cartel fraction after `flagged` cartel lanes are excluded
/// (arXiv:2603.17614v1 §7.2 Eq. 11): `beta_t = (cartel - flagged) / (n - flagged)`.
pub fn effective_cartel_fraction(n: usize, cartel: usize, flagged: usize) -> f64 {
    if n == 0 || flagged >= n {
        return 0.0;
    }
    let rem_cartel = cartel.saturating_sub(flagged);
    rem_cartel as f64 / (n - flagged) as f64
}

/// First-slot ratchet delay probability `q_rat = P[A_1 > delta_rec]` where
/// `A_1 ~ Hypergeom(n, cartel, m)` (arXiv:2603.17614v1 §7.1 Eq. 10).
pub fn ratchet_delay_prob(n: usize, cartel: usize, m: usize, delta_rec: usize) -> f64 {
    if m == 0 || cartel == 0 || n == 0 || m > n || cartel > n {
        return 0.0;
    }
    let min_a = m.saturating_sub(n - cartel);
    let max_a = m.min(cartel);
    if delta_rec >= max_a {
        return 0.0;
    }
    let start = delta_rec.saturating_add(1).max(min_a);
    let mut prob = 0.0;
    for a in start..=max_a {
        prob += hypergeom_pmf(n, cartel, m, a);
    }
    prob.clamp(0.0, 1.0)
}

fn stream_u64(seed: &[u8; 32], round: u64, step: u64) -> u64 {
    let mut h = Sha256::new();
    h.update(b"sedna/v1/ratchet");
    h.update(seed);
    h.update(round.to_be_bytes());
    h.update(step.to_be_bytes());
    let digest = h.finalize();
    u64::from_be_bytes(digest[..8].try_into().unwrap())
}

fn hypergeom_pmf(n: usize, k_pop: usize, m: usize, x: usize) -> f64 {
    let log_num = ln_choose(k_pop, x) + ln_choose(n - k_pop, m - x);
    let log_den = ln_choose(n, m);
    (log_num - log_den).exp()
}

fn ln_choose(n: usize, k: usize) -> f64 {
    if k == 0 || k == n {
        return 0.0;
    }
    let k = k.min(n - k);
    let mut acc = 0.0;
    for i in 1..=k {
        acc += ((n - k + i) as f64).ln() - (i as f64).ln();
    }
    acc
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::accumulator::Accumulator;
    use crate::bundle::SIGMA_LEN;
    use crate::codec::Variant;

    fn committee(n: usize) -> Vec<LaneKey> {
        (0..n).map(|i| [i as u8; 32]).collect()
    }

    fn issue(ratchet: &mut SenderRatchet, count: usize) -> ([u8; 32], Vec<Bundle>) {
        let sk = SigningKey::from_bytes(&[55u8; 32]);
        let base = SendParams {
            variant: Variant::Rateless,
            nonce: 1,
            expiry: 20,
            fee_per_byte: 1,
            gas_limit: 21_000,
            bounty: 1_200,
            symbol_len: 64,
            decode_threshold: 12,
            symbols_per_lane: 2,
            lanes: &[],
            sigma: [9u8; SIGMA_LEN],
        };
        ratchet
            .build_round(&sk, &base, &[0xcd; 512], count)
            .unwrap()
    }

    #[test]
    fn strict_ratchet_excludes_non_redeeming_lanes_permanently() {
        let lanes = committee(10);
        let mut ratchet = SenderRatchet::new(&lanes, [0x42; 32]);
        let (_, issued) = issue(&mut ratchet, 4);
        let contacted: Vec<_> = issued.iter().map(|b| b.lane).collect();
        // Keep the same sample on 32-bit and 64-bit senders.
        assert_eq!(contacted, [lanes[5], lanes[2], lanes[8], lanes[4]]);

        // First two redeem, last two withhold.
        let first = issued[0].encode();
        let second = issued[1].encode();
        let finalized = [
            (contacted[0], first.as_slice()),
            (contacted[1], second.as_slice()),
        ];
        let excluded = ratchet.observe_finalized(&issued, &finalized);
        assert_eq!(excluded, contacted[2..]);
        assert_eq!(ratchet.eligible().len(), 8);
        assert!(ratchet.excluded().contains(&contacted[2]));
        assert!(ratchet.excluded().contains(&contacted[3]));

        // Future rounds never contact excluded lanes again.
        for _ in 0..20 {
            let next = ratchet.sample_lanes(4);
            assert!(next.iter().all(|l| !ratchet.excluded().contains(l)));
        }
    }

    #[test]
    fn jitter_tolerance_requires_consecutive_misses() {
        let lanes = committee(1);
        let mut ratchet = SenderRatchet::with_jitter_tolerance(&lanes, [7; 32], 2);
        let target = lanes[0];

        // Duplicate contacts in a single slot count as at most one miss.
        let (_, mut issued) = issue(&mut ratchet, 1);
        issued.push(issued[0].clone());
        assert!(ratchet.observe_finalized(&issued, &[]).is_empty());
        assert_eq!(ratchet.eligible(), lanes);

        // Only a successful redemption resets the miss counter.
        let (_, issued) = issue(&mut ratchet, 1);
        let raw = issued[0].encode();
        let finalized = [(target, raw.as_slice())];
        assert!(ratchet.observe_finalized(&issued, &finalized).is_empty());
        let (_, issued) = issue(&mut ratchet, 1);
        assert!(ratchet.observe_finalized(&issued, &[]).is_empty());
        assert_eq!(ratchet.eligible(), lanes);

        let (_, issued) = issue(&mut ratchet, 1);
        assert_eq!(ratchet.observe_finalized(&issued, &[]), vec![target]);
        assert!(ratchet.eligible().is_empty());
    }

    #[test]
    fn stale_corrupt_or_misplaced_tickets_do_not_reset_misses() {
        let lanes = committee(1);
        let mut ratchet = SenderRatchet::with_jitter_tolerance(&lanes, [7; 32], 2);
        let (id, previous) = issue(&mut ratchet, 1);
        assert!(ratchet.observe_finalized(&previous, &[]).is_empty());

        let (next_id, issued) = issue(&mut ratchet, 1);
        assert_eq!(id, next_id);
        assert_eq!(previous[0].lane, issued[0].lane);
        assert_ne!(previous[0].symbols[0].0, issued[0].symbols[0].0);

        let stale = previous[0].encode();
        let mut corrupt = issued[0].clone();
        let crate::BundleAuth::Signature(sig) = &mut corrupt.auth else {
            unreachable!()
        };
        sig[0] ^= 1;
        let invalid = corrupt.encode();
        let current = issued[0].encode();
        let finalized = [
            (lanes[0], stale.as_slice()),
            (lanes[0], invalid.as_slice()),
            ([1; 32], current.as_slice()),
        ];
        assert_eq!(ratchet.observe_finalized(&issued, &finalized), lanes);
    }

    #[test]
    fn multi_slot_ratchet_burns_cartel_cover_and_decodes_with_pivot_k() {
        let lanes = committee(40);
        // 13 cartel lanes (beta = 13/40 < 1/3) withhold every bundle addressed to them.
        let cartel: BTreeSet<LaneKey> = lanes[..13].iter().copied().collect();

        let mut ratchet = SenderRatchet::new(&lanes, [0xaa; 32]);
        let mut acc = Accumulator::new();
        let mut decoded = None;

        for slot in 1u64..=4 {
            let (tx_id, bundles) = issue(&mut ratchet, 6);
            let mut finalized: Vec<(LaneKey, Vec<u8>)> = bundles
                .iter()
                .filter(|b| !cartel.contains(&b.lane))
                .map(|b| (b.lane, b.encode()))
                .collect();
            finalized.sort_unstable_by_key(|(lane, _)| *lane);
            let refs: Vec<(LaneKey, &[u8])> =
                finalized.iter().map(|(l, r)| (*l, r.as_slice())).collect();
            let out = acc.ingest_road(slot, &refs);
            assert_eq!(out.verified_bundles, refs.len());
            ratchet.observe_finalized(&bundles, &refs);
            if let Some(d) = out.decoded.into_iter().next() {
                assert_eq!(d.tx_id, tx_id);
                decoded = Some(d);
                break;
            }
        }

        let dec = decoded.expect("ratchet must decode within 4 slots");
        assert_eq!(dec.payload, [0xcd; 512]);
        // Every PIVOT-K bounty recipient is an honest lane and total payout == bounty.
        assert!(dec.pivotal_payouts.iter().all(|(l, _)| !cartel.contains(l)));
        let total_paid: u64 = dec.pivotal_payouts.iter().map(|(_, p)| *p).sum();
        assert_eq!(total_paid, 1_200);
        // Every excluded lane must be a cartel lane (perfect detection with eps=0).
        assert!(ratchet.excluded().iter().all(|l| cartel.contains(l)));
    }

    #[test]
    fn analytical_ratchet_bounds_match_section_7() {
        // Eq. (11): effective cartel fraction strictly shrinks as cartel lanes are flagged.
        let b0 = effective_cartel_fraction(40, 13, 0);
        let b3 = effective_cartel_fraction(40, 13, 3);
        let b13 = effective_cartel_fraction(40, 13, 13);
        assert!((b0 - 13.0 / 40.0).abs() < 1e-12);
        assert!(b3 < b0);
        assert_eq!(b13, 0.0);

        // Eq. (10): P[A_1 > delta_rec] shrinks sharply with recovery slack delta_rec.
        let q0 = ratchet_delay_prob(40, 13, 10, 0);
        let q5 = ratchet_delay_prob(40, 13, 10, 5);
        assert!(q0 > 0.9);
        assert!(q5 < 0.05);
        assert_eq!(ratchet_delay_prob(40, 13, 10, 10), 0.0);
        assert_eq!(ratchet_delay_prob(40, 13, 10, usize::MAX), 0.0);
    }
}
