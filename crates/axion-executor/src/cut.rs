//! SIP-6 ordering for a finalized cut. Positions always refer to the original
//! cut, even when authorization leaves transactions out.

use std::collections::HashSet;

use alloy_primitives::U256;
use axion_ordering::{order_ranked_reporting, order_reporting, Removed, TxMeta};
use rayon::prelude::*;

use super::{Authorization, BlockError, DecodedTx, NonceGap, View};

pub(super) struct Cut {
    pub txs: Vec<DecodedTx>,
    pub positions: Vec<usize>,
    pub removed: Removed,
    pub gaps: Option<Vec<NonceGap>>,
    pub gas_priority: Option<GasPriority>,
    pub local_nonces: bool,
    #[cfg(feature = "pq")]
    pub prepared: Option<Candidates>,
}

/// A mixed cut on a reserved road. Match by hash because duplicate removal
/// can keep the ordinary occurrence of an identical signed transaction.
pub(super) struct GasPriority {
    limit: u64,
    hashes: HashSet<[u8; 32]>,
}

impl GasPriority {
    pub fn new(txs: &[DecodedTx], first: usize, limit: u64) -> Option<Self> {
        if first == 0
            || first >= txs.len()
            || txs
                .iter()
                .try_fold(limit, |gas, tx| gas.checked_sub(tx.gas_limit()))
                .is_some()
        {
            return None;
        }
        Some(Self {
            limit,
            hashes: txs[first..].iter().map(|tx| tx.hash).collect(),
        })
    }

    pub fn contains(&self, hash: &[u8; 32]) -> bool {
        self.hashes.contains(hash)
    }

    /// Remove excess bids from the back of SIP-6 order, preserving each
    /// protected sender's nonce prefix. Run the overflow at the end so actual
    /// gas savings and failed executions immediately benefit ordinary traffic.
    fn apply(&self, txs: &[DecodedTx], order: &mut [usize]) {
        let mut gas: u128 = order.iter().map(|&i| u128::from(txs[i].gas_limit())).sum();
        let limit = u128::from(self.limit);
        if gas <= limit {
            return;
        }
        let mut needed = HashSet::new();
        let mut tier = vec![0u8; txs.len()];
        for &i in order.iter().rev() {
            if gas <= limit {
                break;
            }
            let tx = &txs[i];
            if self.contains(&tx.hash) {
                needed.insert(tx.sender);
            } else if !needed.contains(&tx.sender) {
                tier[i] = 2;
                gas -= u128::from(tx.gas_limit());
            }
        }
        if needed.is_empty() {
            return;
        }
        if gas > limit {
            // Even the protected prefixes together exceed the limit. Give
            // independently runnable chains (including due retries) room
            // before chains that need additional ordinary predecessors.
            let mut mixed = HashSet::new();
            for &i in order.iter() {
                let tx = &txs[i];
                if !self.contains(&tx.hash) {
                    mixed.insert(tx.sender);
                }
                if tier[i] == 0 && mixed.contains(&tx.sender) {
                    tier[i] = 1;
                }
            }
        }
        order.sort_by_key(|&i| tier[i]);
    }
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
        let key = |(i, tx): (usize, &DecodedTx)| {
            let m = meta(tx, base_fee);
            Some((std::cmp::Reverse(m.tip?), m.hash, i))
        };
        // At a few thousand candidates, dispatching two short jobs competes
        // with recovery of the next cut. Keep both passes on the caller.
        let mut keys = if txs.len() <= 8_192 {
            let mut keys = Vec::with_capacity(txs.len());
            keys.extend(txs.iter().enumerate().filter_map(key));
            keys.sort_unstable();
            keys
        } else {
            let mut keys: Vec<_> = txs.par_iter().enumerate().filter_map(key).collect();
            keys.par_sort_unstable();
            keys
        };
        let mut removed = Removed::default();
        removed[axion_ordering::Removal::InvalidFee as usize] = (txs.len() - keys.len()) as u64;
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
            gaps: None,
            gas_priority: None,
            local_nonces: false,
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
        // Capture the original position before the in-place permutation
        // drops the gaps. Both ordering paths see only authorized candidates.
        let mut report = self.gaps.as_mut().map(|gaps| {
            let txs = &self.txs;
            let positions = &self.positions;
            move |i: usize| {
                let at = candidate(i);
                let tx = &txs[at];
                if axion_evm_tx::batch_of(tx).is_none() {
                    gaps.push(NonceGap {
                        index: positions.get(at).copied().unwrap_or(at),
                        sender: tx.sender,
                        nonce: tx.nonce(),
                        hash: tx.hash,
                        gas_limit: tx.gas_limit(),
                    });
                }
            }
        });
        let on_gap = report.as_mut().map(|f| f as &mut dyn FnMut(usize));
        // Only candidates() fills positions before ordering. Its priority
        // order survives the removal of unauthorized entries.
        let mut ordered = if self.positions.is_empty() {
            // Fill both indexed arrays in one parallel pass. Even a bid
            // that ordering will discard must surface a parent read error.
            let (mut metas, mut nonces) = (Vec::new(), Vec::new());
            let failure = std::sync::OnceLock::new();
            // While another pool seals the parent, keep a small resident
            // scan on this worker. Larger cuts still share the work.
            const LOCAL_LIMIT: usize = 512;
            let min_len = if self.local_nonces && n <= LOCAL_LIMIT {
                LOCAL_LIMIT
            } else {
                64
            };
            (0..n)
                .into_par_iter()
                .with_min_len(min_len)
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
            order_reporting(&metas, |i| Ok::<_, BlockError>(nonces[i]), on_gap)?
        } else {
            let ranked = (0..n).map(|i| {
                let tx = &self.txs[candidate(i)];
                (tx.sender, tx.nonce())
            });
            order_ranked_reporting(ranked, |sender| state.nonce(sender), on_gap)
                .map_err(|e| BlockError::Internal(e.to_string()))?
        };
        for (total, count) in self.removed.iter_mut().zip(ordered.removed) {
            *total += count;
        }
        for i in &mut ordered.txs {
            *i = candidate(*i);
        }
        if let Some(priority) = &self.gas_priority {
            priority.apply(&self.txs, &mut ordered.txs);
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
