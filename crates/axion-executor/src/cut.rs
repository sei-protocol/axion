//! SIP-6 ordering for a finalized cut. Positions always refer to the original
//! cut, even when authorization leaves transactions out.

use alloy_primitives::U256;
use axion_ordering::{order, Removed, TxMeta};
use rayon::prelude::*;

use super::{Authorization, BlockError, DecodedTx, View};

pub(super) struct Cut {
    pub txs: Vec<DecodedTx>,
    pub positions: Vec<usize>,
    pub removed: Removed,
    #[cfg(feature = "pq")]
    pub prepared: Option<Candidates>,
}

fn meta(tx: &DecodedTx, base_fee: U256) -> TxMeta {
    let cap = tx.fee_cap();
    let tip = tx.tip_cap().unwrap_or(cap);
    TxMeta {
        hash: tx.hash,
        sender: tx.sender,
        nonce: tx.nonce(),
        tip: cap.checked_sub(base_fee).map(|room| room.min(tip)),
    }
}

/// Keep the permutation separate until activation has checked the original cut.
#[cfg(feature = "pq")]
pub(super) struct Candidates {
    base_fee: U256,
    positions: Vec<usize>,
    removed: Removed,
}

#[cfg(feature = "pq")]
impl Candidates {
    pub fn rank(txs: &[DecodedTx], base_fee: U256) -> Self {
        let mut keys: Vec<_> = txs
            .par_iter()
            .enumerate()
            .filter_map(|(i, tx)| {
                let m = meta(tx, base_fee);
                Some((std::cmp::Reverse(m.tip?), m.hash, i))
            })
            .collect();
        let mut removed = Removed::default();
        removed[axion_ordering::Removal::InvalidFee as usize] = (txs.len() - keys.len()) as u64;
        keys.par_sort_unstable();
        let before = keys.len();
        keys.dedup_by_key(|k| k.1);
        removed[axion_ordering::Removal::Duplicate as usize] = (before - keys.len()) as u64;
        Self {
            base_fee,
            positions: keys.into_iter().map(|(_, _, i)| i).collect(),
            removed,
        }
    }
}

impl Cut {
    pub fn new(txs: Vec<DecodedTx>) -> Self {
        Self {
            txs,
            positions: Vec::new(),
            removed: Removed::default(),
            #[cfg(feature = "pq")]
            prepared: None,
        }
    }

    /// On a SIP-5 chain spend the budget in decreasing tip, then increasing
    /// hash order. Neither lane order nor a repeated hash can change it.
    #[cfg(feature = "pq")]
    pub fn candidates(&mut self, base_fee: U256) {
        let ranked = self
            .prepared
            .take()
            .filter(|order| order.base_fee == base_fee)
            .unwrap_or_else(|| Candidates::rank(&self.txs, base_fee));
        self.positions = ranked.positions;
        self.removed = ranked.removed;
        arrange(&mut self.txs, &self.positions);
    }

    pub fn order(
        &mut self,
        state: View<'_>,
        base_fee: U256,
        auth: &mut Authorization,
    ) -> Result<(), BlockError> {
        let refused = &auth.refused;
        let allowed: Vec<_> = if refused.is_empty() {
            Vec::new()
        } else {
            (0..self.txs.len())
                .filter(|&i| refused[i].is_none())
                .collect()
        };
        let candidate = |i: usize| if refused.is_empty() { i } else { allowed[i] };
        let n = if refused.is_empty() {
            self.txs.len()
        } else {
            allowed.len()
        };
        // Only candidates() fills positions before ordering. Its priority
        // order survives the removal of unauthorized entries.
        let mut ordered = if self.positions.is_empty() {
            // Fill both indexed arrays in one parallel pass. Even a bid
            // that ordering will discard must surface a parent read error.
            let (mut metas, mut nonces) = (Vec::new(), Vec::new());
            let failure = std::sync::OnceLock::new();
            (0..n)
                .into_par_iter()
                // A nonce lookup is small. Split ranges of candidates so
                // the scheduler does not have to distribute individual reads.
                .with_min_len(64)
                .map(|i| {
                    let m = meta(&self.txs[candidate(i)], base_fee);
                    let nonce = state.nonce(&m.sender).unwrap_or_else(|e| {
                        let _ = failure.set(e);
                        0 // Never observed. A failed read aborts the entire cut.
                    });
                    (m, nonce)
                })
                .unzip_into_vecs(&mut metas, &mut nonces);
            if let Some(e) = failure.into_inner() {
                return Err(BlockError::Internal(e.to_string()));
            }
            order(&metas, |i| Ok::<_, BlockError>(nonces[i]))?
        } else {
            let ranked = (0..n).map(|i| {
                let tx = &self.txs[candidate(i)];
                (tx.sender, tx.nonce())
            });
            axion_ordering::order_ranked(ranked, |sender| state.nonce(sender))
                .map_err(|e| BlockError::Internal(e.to_string()))?
        };
        for (total, count) in self.removed.iter_mut().zip(ordered.removed) {
            *total += count;
        }
        for i in &mut ordered.txs {
            *i = candidate(*i);
        }
        auth.refused.clear();
        if !auth.whole.is_empty() {
            // An authorized replacement may win a nonce. Only a batch
            // whose entire signed set survives can run.
            let mut kept = vec![false; self.txs.len()];
            for &i in &ordered.txs {
                kept[i] = true;
            }
            let mut whole = vec![false; self.txs.len()];
            for unit in auth.whole.drain(..) {
                if unit.iter().all(|&i| kept[i]) {
                    for i in unit {
                        whole[i] = true;
                    }
                }
            }
            auth.refused.extend(ordered.txs.iter().map(|&i| {
                (!whole[i] && axion_evm_tx::batch_of(&self.txs[i]).is_some())
                    .then_some("batched transaction outside its whole batch")
            }));
        }
        arrange(&mut self.txs, &ordered.txs);
        if !self.positions.is_empty() {
            for i in &mut ordered.txs {
                *i = self.positions[*i];
            }
        }
        self.positions = ordered.txs;
        Ok(())
    }
}

/// Move `txs[order[k]]` to position `k` in place. Each index occurs at most once.
fn arrange(txs: &mut Vec<DecodedTx>, order: &[usize]) {
    if order.iter().enumerate().all(|(k, &i)| k == i) {
        txs.truncate(order.len());
        return;
    }
    let mut to = vec![usize::MAX; txs.len()];
    for (k, &i) in order.iter().enumerate() {
        to[i] = k;
    }
    for i in 0..txs.len() {
        while to[i] < order.len() && to[i] != i {
            let j = to[i];
            txs.swap(i, j);
            to.swap(i, j);
        }
    }
    txs.truncate(order.len());
}

#[test]
fn a_bid_below_base_fee_still_propagates_a_parent_read_error() {
    use crate::{FlatState, Row, Rows, StateReadError};
    use alloy_consensus::{SignableTransaction, TxEip1559, TxEnvelope};
    use alloy_primitives::Signature;
    use std::sync::Arc;

    struct Unavailable;
    impl Rows for Unavailable {
        fn get(&self, _: &[u8]) -> Result<Option<Row>, StateReadError> {
            Err(StateReadError::new("missing parent"))
        }

        fn prefixed(&self, _: &[u8]) -> Result<Vec<(Vec<u8>, Row)>, StateReadError> {
            unreachable!()
        }
    }

    let signed = TxEip1559::default().into_signed(Signature::new(U256::ONE, U256::ONE, false));
    let tx = DecodedTx::classical([1; 32], [2; 20], TxEnvelope::Eip1559(signed));
    let mut state = FlatState::new();
    let mut cut = Cut::new(vec![tx.clone()]);
    cut.order(state.view(), U256::ONE, &mut Authorization::default())
        .unwrap();
    assert!(cut.txs.is_empty());

    state.rebase(Arc::new(Unavailable));
    let mut cut = Cut::new(vec![tx]);
    let error = cut
        .order(state.view(), U256::ONE, &mut Authorization::default())
        .unwrap_err();
    assert!(matches!(error, BlockError::Internal(message) if message == "missing parent"));
    assert_eq!(cut.txs.len(), 1);
}
