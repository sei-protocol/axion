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
    mut next_nonce: impl FnMut(usize) -> Result<u64, E>,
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

    proptest! {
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
