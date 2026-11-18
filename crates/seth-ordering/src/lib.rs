//! SIP-6 canonical transaction ordering of one cut.

use alloy_primitives::U256;
use std::cmp::Reverse;
use std::collections::{btree_map::Entry, BTreeMap, BinaryHeap};

pub type Address = [u8; 20];
pub type TxHash = [u8; 32];

/// The ordering metadata of one transaction occurrence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxMeta {
    pub hash: TxHash,
    pub sender: Address,
    pub nonce: u64,
    /// `min(max_priority_fee_per_gas, max_fee_per_gas - base_fee)`, checked upstream.
    pub tip: U256,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OrderError {
    /// Two occurrences share a hash but not metadata.
    InconsistentDuplicate(TxHash),
    /// The parent-state next nonce of a sender is missing.
    MissingNonce(Address),
}

/// Returns the indices into `txs` of the canonical sequence.
///
/// `next_nonce` gives the parent-state next executable nonce of a sender.
pub fn order(
    txs: &[TxMeta],
    mut next_nonce: impl FnMut(&Address) -> Option<u64>,
) -> Result<Vec<usize>, OrderError> {
    let mut by_hash = BTreeMap::new();
    for (index, tx) in txs.iter().enumerate() {
        match by_hash.entry(tx.hash) {
            Entry::Vacant(entry) => {
                entry.insert(index);
            }
            Entry::Occupied(entry) if txs[*entry.get()] != *tx => {
                return Err(OrderError::InconsistentDuplicate(tx.hash));
            }
            Entry::Occupied(_) => {}
        }
    }

    let mut slots: BTreeMap<(Address, u64), usize> = BTreeMap::new();
    for &index in by_hash.values() {
        let tx = &txs[index];
        match slots.entry((tx.sender, tx.nonce)) {
            Entry::Vacant(entry) => {
                entry.insert(index);
            }
            Entry::Occupied(mut entry) => {
                if priority(tx) > priority(&txs[*entry.get()]) {
                    entry.insert(index);
                }
            }
        }
    }

    let mut chains: Vec<Vec<usize>> = Vec::new();
    let mut slots = slots.into_iter().peekable();
    while let Some(&((sender, _), _)) = slots.peek() {
        // `None` once the prefix ends at a gap or at nonce `u64::MAX`.
        let mut next = Some(next_nonce(&sender).ok_or(OrderError::MissingNonce(sender))?);
        let mut chain = Vec::new();
        while let Some(((_, nonce), index)) = slots.next_if(|((s, _), _)| *s == sender) {
            match next {
                Some(n) if nonce == n => {
                    chain.push(index);
                    next = n.checked_add(1);
                }
                Some(n) if nonce > n => next = None,
                _ => {}
            }
        }
        if !chain.is_empty() {
            chain.reverse();
            chains.push(chain);
        }
    }

    let mut out = Vec::with_capacity(chains.iter().map(Vec::len).sum());
    let mut ready: BinaryHeap<_> = chains
        .iter()
        .enumerate()
        .map(|(chain, txs_of)| (priority(&txs[txs_of[txs_of.len() - 1]]), chain))
        .collect();
    while let Some((_, chain)) = ready.pop() {
        let index = chains[chain].pop().expect("ready chain is non-empty");
        out.push(index);
        if let Some(&next) = chains[chain].last() {
            ready.push((priority(&txs[next]), chain));
        }
    }
    Ok(out)
}

/// Greater tip first, then lower hash.
fn priority(tx: &TxMeta) -> (U256, Reverse<TxHash>) {
    (tx.tip, Reverse(tx.hash))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn tx(sender: u8, nonce: u64, tip: u64, hash: u8) -> TxMeta {
        TxMeta {
            hash: [hash; 32],
            sender: [sender; 20],
            nonce,
            tip: U256::from(tip),
        }
    }

    fn tips(txs: &[TxMeta], next: u64) -> Vec<U256> {
        order(txs, |_| Some(next))
            .unwrap()
            .into_iter()
            .map(|i| txs[i].tip)
            .collect()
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
        assert_eq!(order(&txs, |_| Some(0)).unwrap(), [5, 0, 2]);
        // Next nonce 1: nonce 0 is stale.
        assert_eq!(tips(&txs, 1), [U256::from(7)]);
    }

    #[test]
    fn rejects_bad_input() {
        let mut copy = tx(1, 0, 1, 1);
        copy.tip = U256::from(2);
        assert_eq!(
            order(&[tx(1, 0, 1, 1), copy], |_| Some(0)),
            Err(OrderError::InconsistentDuplicate([1; 32]))
        );
        assert_eq!(
            order(&[tx(1, 0, 1, 1)], |_| None),
            Err(OrderError::MissingNonce([1; 20]))
        );
    }

    #[test]
    fn compares_full_width_tips() {
        let mut low = tx(1, 0, 0, 1);
        low.tip = U256::from(u128::MAX);
        let mut high = tx(2, 0, 0, 2);
        high.tip = U256::from(u128::MAX) + U256::from(1);
        assert_eq!(order(&[low, high], |_| Some(0)).unwrap(), [1, 0]);
    }

    #[test]
    fn nonce_at_max_ends_chain() {
        let txs = [tx(1, u64::MAX, 1, 1)];
        assert_eq!(order(&txs, |_| Some(u64::MAX)).unwrap(), [0]);
    }

    proptest! {
        #[test]
        fn permutation_invariant(
            raw in prop::collection::vec((0u8..4, 0u64..4, 0u64..4), 0..24),
            seed in any::<u64>(),
        ) {
            let txs: Vec<_> = raw
                .iter()
                .map(|&(s, n, t)| tx(s, n, t, s.wrapping_mul(16).wrapping_add(n as u8 * 4 + t as u8)))
                .collect();
            let mut shuffled = txs.clone();
            let mut state = seed;
            for i in (1..shuffled.len()).rev() {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                shuffled.swap(i, (state >> 33) as usize % (i + 1));
            }
            let hashes = |t: &[TxMeta]| -> Vec<TxHash> {
                order(t, |_| Some(0)).unwrap().into_iter().map(|i| t[i].hash).collect()
            };
            prop_assert_eq!(hashes(&txs), hashes(&shuffled));
        }
    }
}
