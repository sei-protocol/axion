//! SIP-6 canonical transaction ordering of one cut.

use alloy_primitives::map::HashMap;
use alloy_primitives::U256;

pub type Address = [u8; 20];
pub type TxHash = [u8; 32];

/// The ordering metadata of one transaction occurrence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxMeta {
    pub hash: TxHash,
    pub sender: Address,
    pub nonce: u64,
    /// `min(max_priority_fee_per_gas, max_fee_per_gas - base_fee)`, or `None`
    /// when the fee cap is below the base fee.
    pub tip: Option<U256>,
}

/// Greater tip first, then lower hash: the smaller key goes first. It holds
/// the inverted tip and then the hash as big-endian words, which compare
/// faster than a `(Reverse<U256>, TxHash)`.
type Key = [u64; 8];

fn key(tip: U256, hash: &TxHash) -> Key {
    let mut key = [0; 8];
    for (k, limb) in key.iter_mut().zip(tip.as_limbs().iter().rev()) {
        *k = !limb;
    }
    for (k, word) in key[4..].iter_mut().zip(hash.as_chunks::<8>().0) {
        *k = u64::from_be_bytes(*word);
    }
    key
}

/// Why the ordering leaves an occurrence out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Removal {
    /// Its fee cap is below the base fee.
    InvalidFee,
    /// An earlier occurrence has its hash.
    Duplicate,
    /// It lost a nonce conflict.
    NonceConflict,
    /// Its nonce is below its sender's parent-state nonce.
    NonceTooLow,
    /// A nonce of its sender before it is missing.
    NonceGap,
}

impl Removal {
    pub const ALL: [Self; 5] = [
        Self::InvalidFee,
        Self::Duplicate,
        Self::NonceConflict,
        Self::NonceTooLow,
        Self::NonceGap,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::InvalidFee => "invalid_fee",
            Self::Duplicate => "duplicate",
            Self::NonceConflict => "nonce_conflict",
            Self::NonceTooLow => "nonce_too_low",
            Self::NonceGap => "nonce_gap",
        }
    }
}

/// How many occurrences the ordering left out, by [`Removal`] as index.
pub type Removed = [u64; Removal::ALL.len()];

/// The canonical sequence of a cut.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ordered {
    /// The indices into the ordered `txs`, in canonical order.
    pub txs: Vec<usize>,
    /// How many occurrences it left out, by reason.
    pub removed: Removed,
}

/// Orders `txs` canonically.
///
/// `next_nonce(i)` gives the parent-state nonce of the sender of `txs[i]`, 0
/// for one with no account. An occurrence whose fee cap is below the base
/// fee, a repeated hash, the loser of a nonce conflict, a stale nonce and
/// every nonce after a gap are left out.
pub fn order<E>(
    txs: &[TxMeta],
    next_nonce: impl FnMut(usize) -> Result<u64, E>,
) -> Result<Ordered, E> {
    order_reporting(txs, next_nonce, None)
}

/// As [`order`], optionally reporting the input index of each
/// [`Removal::NonceGap`]. Ignore reports if a state read fails.
pub fn order_reporting<E>(
    txs: &[TxMeta],
    next_nonce: impl FnMut(usize) -> Result<u64, E>,
    on_gap: Option<&mut dyn FnMut(usize)>,
) -> Result<Ordered, E> {
    let mut valid = txs.iter().filter(|tx| tx.tip.is_some());
    if let Some(first) = valid.next() {
        if valid.all(|tx| tx.nonce == first.nonce) {
            return order_one_nonce(txs, first, next_nonce, on_gap);
        }
    }
    order_chains(txs, next_nonce, on_gap)
}

/// With one candidate nonce, no winner can unlock a successor. Filtering
/// in priority order therefore gives the final order in a single pass.
fn order_one_nonce<E>(
    txs: &[TxMeta],
    first: &TxMeta,
    mut next_nonce: impl FnMut(usize) -> Result<u64, E>,
    mut on_gap: Option<&mut dyn FnMut(usize)>,
) -> Result<Ordered, E> {
    use alloy_primitives::map::Entry;
    use rayon::prelude::*;

    let mut ranked = Vec::with_capacity(txs.len());
    let mut equal_tips = true;
    for (i, tx) in txs.iter().enumerate() {
        if tx.tip.is_some() {
            equal_tips &= tx.tip == first.tip;
            ranked.push(i);
        }
    }
    // Sort only indices. Input position breaks ties between duplicates.
    let by_hash = |&i: &usize, &j: &usize| txs[i].hash.cmp(&txs[j].hash).then(i.cmp(&j));
    if equal_tips && ranked.len() >= 64 {
        // Put the leading hash bytes beside each input position. The
        // common sort works on one word without chasing random metadata.
        // Equal prefixes still require the complete hash and input order.
        let index_mask = txs.len().next_power_of_two() - 1;
        for item in &mut ranked {
            let prefix = usize::from_be_bytes(txs[*item].hash.as_chunks().0[0]);
            *item |= prefix & !index_mask;
        }
        ranked.par_sort_unstable();
        for group in ranked.chunk_by_mut(|a, b| (*a & !index_mask) == (*b & !index_mask)) {
            for item in &mut *group {
                *item &= index_mask;
            }
            if group.len() > 1 {
                group.sort_unstable_by(by_hash);
            }
        }
    } else if equal_tips {
        ranked.par_sort_unstable_by(by_hash);
    } else {
        ranked
            .par_sort_unstable_by(|i, j| txs[*j].tip.cmp(&txs[*i].tip).then_with(|| by_hash(i, j)));
    }
    let mut removed = Removed::default();
    removed[Removal::InvalidFee as usize] = (txs.len() - ranked.len()) as u64;
    let mut winners: HashMap<Address, ()> =
        HashMap::with_capacity_and_hasher(ranked.len(), Default::default());
    let mut previous = None;
    // The output cursor never overtakes the input cursor.
    let mut kept = 0;
    for pos in 0..ranked.len() {
        let i = ranked[pos];
        let tx = &txs[i];
        if previous.replace(tx.hash) == Some(tx.hash) {
            removed[Removal::Duplicate as usize] += 1;
            continue;
        }
        let Entry::Vacant(slot) = winners.entry(tx.sender) else {
            removed[Removal::NonceConflict as usize] += 1;
            continue;
        };
        // Only a winner claims the sender. A stale or gapped bid leaves
        // the next occurrence eligible for its own parent read.
        match tx.nonce.cmp(&next_nonce(i)?) {
            std::cmp::Ordering::Less => removed[Removal::NonceTooLow as usize] += 1,
            std::cmp::Ordering::Greater => {
                if let Some(report) = &mut on_gap {
                    report(i);
                }
                removed[Removal::NonceGap as usize] += 1;
            }
            std::cmp::Ordering::Equal => {
                slot.insert(());
                ranked[kept] = i;
                kept += 1;
            }
        }
    }
    ranked.truncate(kept);
    Ok(Ordered {
        txs: ranked,
        removed,
    })
}

fn order_chains<E>(
    txs: &[TxMeta],
    mut next_nonce: impl FnMut(usize) -> Result<u64, E>,
    mut on_gap: Option<&mut dyn FnMut(usize)>,
) -> Result<Ordered, E> {
    use rayon::prelude::*;

    // By nonce, then by key: each sender's nonces come in order, the winner of
    // a nonce conflict first, and occurrences of one hash next to each other.
    let mut candidates: Vec<(u64, Key, usize)> = txs
        .par_iter()
        .enumerate()
        .filter_map(|(i, tx)| Some((tx.nonce, key(tx.tip?, &tx.hash), i)))
        .collect();
    let mut removed = Removed::default();
    removed[Removal::InvalidFee as usize] = (txs.len() - candidates.len()) as u64;
    candidates.par_sort_unstable();
    let mut last: HashMap<Address, (u64, Key)> =
        HashMap::with_capacity_and_hasher(candidates.len(), Default::default());
    let mut previous = None;
    let mut kept: Vec<(Key, u64, usize)> = Vec::with_capacity(candidates.len());
    for (nonce, mut key, i) in candidates {
        let tx = &txs[i];
        if previous.replace(tx.hash) == Some(tx.hash) {
            removed[Removal::Duplicate as usize] += 1;
            continue;
        }
        match last.get(&tx.sender) {
            Some(&(before, before_key)) => {
                if before.wrapping_add(1) != nonce {
                    let removal = if before == nonce {
                        Removal::NonceConflict
                    } else {
                        if let Some(report) = &mut on_gap {
                            report(i);
                        }
                        Removal::NonceGap
                    };
                    removed[removal as usize] += 1;
                    continue;
                }
                // A transaction never goes before the one it follows.
                key = key.max(before_key);
            }
            None => {
                let next = next_nonce(i)?;
                if next != nonce {
                    let removal = if nonce < next {
                        Removal::NonceTooLow
                    } else {
                        if let Some(report) = &mut on_gap {
                            report(i);
                        }
                        Removal::NonceGap
                    };
                    removed[removal as usize] += 1;
                    continue;
                }
            }
        }
        last.insert(tx.sender, (nonce, key));
        kept.push((key, nonce, i));
    }
    kept.par_sort_unstable();
    Ok(Ordered {
        txs: kept.into_iter().map(|(_, _, i)| i).collect(),
        removed,
    })
}

/// Order a subsequence of the SIP-5 candidate list. Its hashes must already
/// be distinct and its fees valid, with higher tips first and ties in
/// increasing hash order. Filtering refusals preserves that order. The
/// returned indices refer to this subsequence, as in [`order`].
///
/// Each sender with k bids can reach at most k consecutive nonces starting
/// at the parent nonce. Give it k slots in a flat array, independent of the
/// size of any nonce gap. Work is expected linear, space is linear.
pub fn order_ranked<E: Send>(
    ranked: impl ExactSizeIterator<Item = (Address, u64)>,
    next_nonce: impl Fn(&Address) -> Result<u64, E> + Sync,
) -> Result<Ordered, E> {
    order_ranked_reporting(ranked, next_nonce, None)
}

/// As [`order_ranked`], optionally reporting the rank of each bid beyond
/// a nonce gap. Bids at an unreached slot are all gaps under SIP-6.
pub fn order_ranked_reporting<E: Send>(
    ranked: impl ExactSizeIterator<Item = (Address, u64)>,
    next_nonce: impl Fn(&Address) -> Result<u64, E> + Sync,
    on_gap: Option<&mut dyn FnMut(usize)>,
) -> Result<Ordered, E> {
    use rayon::prelude::*;

    struct Chain {
        sender: Address,
        first: u64,
        slots: std::ops::Range<usize>,
    }

    let mut ids: HashMap<Address, usize> =
        HashMap::with_capacity_and_hasher(ranked.len(), Default::default());
    let mut chains = Vec::new();
    let mut bids = Vec::with_capacity(ranked.len());
    for (sender, nonce) in ranked {
        let id = *ids.entry(sender).or_insert_with(|| {
            chains.push(Chain {
                sender,
                first: 0,
                slots: 0..0,
            });
            chains.len() - 1
        });
        chains[id].slots.end += 1;
        bids.push((id, nonce));
    }
    drop(ids);
    let mut start = 0;
    for chain in &mut chains {
        chain.slots.start = start;
        chain.slots.end += start;
        start = chain.slots.end;
    }
    chains.par_iter_mut().try_for_each(|chain| {
        chain.first = next_nonce(&chain.sender)?;
        Ok::<_, E>(())
    })?;

    // The first bid wins its slot. Only count the others as conflicts
    // when the slot is reached. All bids beyond a hole are gaps.
    let mut slots = vec![(usize::MAX, 0u64); bids.len()];
    let mut removed = Removed::default();
    for (rank, &(id, nonce)) in bids.iter().enumerate() {
        let chain = &chains[id];
        let Some(offset) = nonce.checked_sub(chain.first) else {
            removed[Removal::NonceTooLow as usize] += 1;
            continue;
        };
        if offset < chain.slots.len() as u64 {
            let (winner, count) = &mut slots[chain.slots.start + offset as usize];
            *winner = (*winner).min(rank);
            *count += 1;
        }
    }

    // A winner's effective rank is the maximum rank in its nonce prefix.
    // Only the current sender can acquire a new prefix at this rank. Drain
    // all winners it unlocks in nonce order, stopping at a gap or later bid.
    let mut txs = Vec::with_capacity(bids.len());
    for (rank, &(id, _)) in bids.iter().enumerate() {
        let pending = &mut chains[id].slots;
        while pending.start < pending.end {
            let (winner, count) = slots[pending.start];
            if winner > rank {
                break;
            }
            txs.push(winner);
            removed[Removal::NonceConflict as usize] += count - 1;
            pending.start += 1;
        }
    }
    removed[Removal::NonceGap as usize] = (bids.len() - txs.len()) as u64
        - removed[Removal::NonceTooLow as usize]
        - removed[Removal::NonceConflict as usize];
    if let Some(report) = on_gap.filter(|_| removed[Removal::NonceGap as usize] != 0) {
        // The winners of each sender form a contiguous nonce prefix. Reuse
        // first for its last reached nonce. For an empty prefix the sender's
        // parent nonce was absent, so the same strict comparison works.
        for &winner in &txs {
            let (id, nonce) = bids[winner];
            chains[id].first = nonce;
        }
        for (rank, &(id, nonce)) in bids.iter().enumerate() {
            if nonce > chains[id].first {
                report(rank);
            }
        }
    }
    Ok(Ordered { txs, removed })
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::cmp::Reverse;
    use std::collections::{BTreeMap, BinaryHeap};
    use std::convert::Infallible;

    fn tx(sender: u8, nonce: u64, tip: u64, hash: u8) -> TxMeta {
        TxMeta {
            hash: [hash; 32],
            sender: [sender; 20],
            nonce,
            tip: Some(U256::from(tip)),
        }
    }

    fn at(txs: &[TxMeta], next: u64) -> Vec<usize> {
        order(txs, |_| Ok::<_, Infallible>(next)).unwrap().txs
    }

    fn tips(txs: &[TxMeta], next: u64) -> Vec<U256> {
        at(txs, next)
            .into_iter()
            .map(|i| txs[i].tip.unwrap())
            .collect()
    }

    /// The ready-set reading of SIP-6.
    fn ready_set(txs: &[TxMeta], next: u64) -> Vec<TxHash> {
        let mut slots = BTreeMap::<(Address, u64), &TxMeta>::new();
        for tx in txs.iter().filter(|tx| tx.tip.is_some()) {
            let slot = slots.entry((tx.sender, tx.nonce)).or_insert(tx);
            if (tx.tip, Reverse(tx.hash)) > (slot.tip, Reverse(slot.hash)) {
                *slot = tx;
            }
        }
        let mut chains = BTreeMap::<Address, Vec<&TxMeta>>::new();
        for ((sender, nonce), tx) in slots {
            let chain = chains.entry(sender).or_default();
            if nonce == next + chain.len() as u64 {
                chain.push(tx);
            }
        }
        let mut chains: Vec<_> = chains
            .into_values()
            .map(|c| c.into_iter().rev().collect::<Vec<_>>())
            .collect();
        let mut ready: BinaryHeap<_> = (0..chains.len())
            .filter_map(|c| chains[c].last().map(|t| ((t.tip, Reverse(t.hash)), c)))
            .collect();
        let mut out = Vec::new();
        while let Some((_, c)) = ready.pop() {
            out.push(chains[c].pop().unwrap().hash);
            if let Some(t) = chains[c].last() {
                ready.push(((t.tip, Reverse(t.hash)), c));
            }
        }
        out
    }

    #[test]
    fn unlocked_successor_outranks_ready_tx() {
        let txs = [
            tx(1, 0, 5, 1),
            tx(1, 1, 1, 2),
            tx(2, 0, 4, 3),
            tx(2, 1, 10, 4),
        ];
        assert_eq!(tips(&txs, 0), [5, 4, 10, 1].map(U256::from));
    }

    #[test]
    fn duplicates_conflicts_stale_and_gaps() {
        let txs = [
            tx(1, 0, 3, 1),
            tx(1, 0, 3, 1), // duplicate
            tx(1, 1, 7, 2), // wins the slot on the lower hash
            tx(1, 1, 7, 3),
            tx(1, 3, 9, 4), // after a gap
            tx(2, 0, 50, 5),
        ];
        assert_eq!(at(&txs, 0), [5, 0, 2]);
        // Next nonce 1: nonce 0 is stale.
        assert_eq!(tips(&txs, 1), [U256::from(7)]);
        let removed = |next| order(&txs, |_| Ok::<_, Infallible>(next)).unwrap().removed;
        assert_eq!(removed(0), [0, 1, 1, 0, 1]);
        assert_eq!(removed(1), [0, 1, 1, 2, 1]);
    }

    #[test]
    fn fee_cap_below_base_fee_is_left_out_first() {
        let mut failed = tx(1, 0, 0, 1);
        failed.tip = None;
        // The failed occurrence neither wins nonce 0 nor fills it for nonce 1.
        assert_eq!(at(&[failed, tx(1, 0, 1, 2)], 0), [1]);
        assert!(at(&[failed, tx(1, 1, 9, 2)], 0).is_empty());
        let ordered = order(&[failed, tx(1, 1, 9, 2)], |_| Ok::<_, Infallible>(0)).unwrap();
        assert_eq!(ordered.removed, [1, 0, 0, 0, 1]);
    }

    #[test]
    fn passes_read_errors() {
        assert_eq!(order(&[tx(1, 0, 1, 1)], |_| Err("read")), Err("read"));
    }

    #[test]
    fn compares_full_width_tips() {
        let mut low = tx(1, 0, 0, 1);
        low.tip = Some(U256::from(u128::MAX));
        let mut high = tx(2, 0, 0, 2);
        high.tip = Some(U256::from(u128::MAX) + U256::from(1));
        assert_eq!(at(&[low, high], 0), [1, 0]);
    }

    #[test]
    fn nonce_at_max_ends_chain() {
        let txs = [tx(1, u64::MAX, 1, 1), tx(1, u64::MAX, 2, 2)];
        assert_eq!(at(&txs, u64::MAX), [1]);
    }

    #[test]
    fn one_nonce_keeps_first_duplicate_and_reads_only_until_a_winner() {
        let mut invalid = tx(1, 0, 0, 1);
        invalid.tip = None;
        let txs = [
            invalid,
            tx(1, 7, 5, 3),
            tx(2, 7, 5, 1),
            tx(2, 7, 5, 1),
            tx(2, 7, 5, 2),
            tx(1, 7, 5, 4),
            tx(3, 7, 5, 5),
            tx(3, 7, 5, 6),
        ];
        let mut reads = Vec::new();
        let out = order(&txs, |i| {
            reads.push(i);
            Ok::<_, Infallible>(match i {
                1 => 8,
                6 | 7 => 6,
                _ => 7,
            })
        })
        .unwrap();
        assert_eq!(reads, [2, 1, 5, 6, 7]);
        assert_eq!(out.txs, [2, 5]);
        assert_eq!(out.removed, [1, 1, 1, 1, 2]);
    }

    #[test]
    fn ranked_bids_unlock_a_prefix_and_read_each_parent_once() {
        use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

        let a = [1; 20];
        let b = [2; 20];
        let bids = [
            (a, 6),
            (b, u64::MAX),
            (a, 5),
            (b, u64::MAX - 1),
            (a, 4),
            (a, 5),        // conflict
            (a, 3),        // stale
            (a, 8),        // gap at 7
            (a, 8),        // still a gap
            (a, u64::MAX), // unreachable
            (b, 0),        // stale, no wraparound
        ];
        let reads = AtomicUsize::new(0);
        let got = order_ranked(bids.into_iter(), |sender| {
            reads.fetch_add(1, Relaxed);
            Ok::<_, Infallible>(if *sender == a { 4 } else { u64::MAX - 1 })
        })
        .unwrap();
        assert_eq!(reads.load(Relaxed), 2);
        assert_eq!(got.txs, [3, 1, 4, 2, 0]);
        assert_eq!(got.removed, [0, 0, 1, 2, 3]);
        assert_eq!(order_ranked(bids.into_iter(), |_| Err("read")), Err("read"));
    }

    proptest! {
        #[test]
        fn one_nonce_matches_both_sorts_including_reads_and_errors(
            raw in prop::collection::vec((0u8..8, 0u8..8, 0u64..5, any::<bool>()), 0..96),
            same_tip in any::<bool>(),
            fail_at in 0usize..96,
        ) {
            let txs: Vec<_> = raw.iter().map(|&(s, h, t, paid)| {
                let mut bid = tx(s, 4, if same_tip { 1 } else { t }, 8 * s + h);
                if !paid {
                    bid.tip = None;
                    bid.nonce = 9;
                }
                bid
            }).collect();
            let run = |fast| {
                let mut reads = Vec::new();
                let lookup = |i: usize| {
                    reads.push(i);
                    if i == fail_at { Err(i) } else { Ok(3 + (i % 3) as u64) }
                };
                let mut gaps = Vec::new();
                let mut report = |i| gaps.push(i);
                let result = if fast {
                    order_reporting(&txs, lookup, Some(&mut report))
                } else {
                    order_chains(&txs, lookup, Some(&mut report))
                };
                (result, reads, gaps)
            };
            prop_assert_eq!(run(true), run(false));
        }

        #[test]
        fn ranked_matches_both_sorts_including_removals(
            raw in prop::collection::vec((0u8..4, 0u64..16, 0u64..5), 0..128),
            parent in prop::array::uniform4(0u64..5),
        ) {
            let mut candidates: Vec<_> = raw.into_iter().enumerate()
                .map(|(i, (s, n, tip))| tx(s, n, tip, i as u8))
                .collect();
            candidates.sort_unstable_by_key(|t| (Reverse(t.tip), t.hash));
            let nonce = |s: &Address| Ok::<_, Infallible>(parent[s[0] as usize]);
            let expected = order(&candidates, |i| nonce(&candidates[i].sender)).unwrap();
            let ranked = candidates.iter().map(|t| (t.sender, t.nonce));
            let mut gaps = Vec::new();
            let plain = order_reporting(
                &candidates, |i| nonce(&candidates[i].sender), Some(&mut |i| gaps.push(i)),
            ).unwrap();
            let mut ranked_gaps = Vec::new();
            let reported = order_ranked_reporting(
                ranked.clone(), nonce, Some(&mut |i| ranked_gaps.push(i)),
            ).unwrap();
            gaps.sort_unstable();
            prop_assert_eq!(gaps.len() as u64, expected.removed[Removal::NonceGap as usize]);
            prop_assert_eq!(gaps, ranked_gaps);
            prop_assert_eq!(&plain, &expected);
            prop_assert_eq!(&reported, &expected);
            prop_assert_eq!(order_ranked(ranked, nonce).unwrap(), expected);
        }

        #[test]
        fn matches_the_ready_set_and_ignores_input_order(
            raw in prop::collection::vec((0u8..4, 0u64..5, 0u64..4, any::<bool>()), 0..32),
            next in 0u64..2,
            seed in any::<u64>(),
        ) {
            let txs: Vec<_> = raw
                .iter()
                .map(|&(s, n, t, paid)| {
                    let mut tx = tx(s, n, t, s.wrapping_mul(40).wrapping_add(n as u8 * 8 + t as u8 * 2 + paid as u8));
                    tx.tip = tx.tip.filter(|_| paid);
                    tx
                })
                .collect();
            let mut shuffled = txs.clone();
            let mut state = seed;
            for i in (1..shuffled.len()).rev() {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                shuffled.swap(i, (state >> 33) as usize % (i + 1));
            }
            let hashes = |t: &[TxMeta]| -> Vec<TxHash> {
                at(t, next).into_iter().map(|i| t[i].hash).collect()
            };
            prop_assert_eq!(hashes(&txs), ready_set(&txs, next));
            prop_assert_eq!(hashes(&txs), hashes(&shuffled));
        }
    }
}
