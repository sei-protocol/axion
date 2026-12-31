use alloy_primitives::U256;
use axion_executor::DecodedTx;
use axion_ordering::TxMeta;

/// Chapter 07 section 7.9.1 budgets the ordinary cut before SIP-5 authorization.
/// This calculation only needs transaction metadata and applied parent nonces.
pub struct RoadGas {
    pub limit: u64,
    pub base_fee: U256,
    pub pq_active: bool,
}

impl RoadGas {
    /// An excluded transaction cannot win a nonce conflict or fill a gap.
    pub fn tip(&self, ty: u8, gas: u64, cap: U256, tip_cap: Option<U256>) -> Option<U256> {
        let eligible = if self.pq_active {
            matches!(ty, 0x70 | 0x71 | 0x72 | 0x74 | 0x76)
        } else {
            matches!(ty, 0 | 1 | 2 | 4)
        };
        if !eligible || gas > self.limit {
            return None;
        }
        cap.checked_sub(self.base_fee)
            .map(|room| room.min(tip_cap.unwrap_or(cap)))
    }

    /// Subtract only the gas limits kept by SIP-6, reading each sender once.
    pub fn remaining(
        &self,
        metas: &[TxMeta],
        gas_limit: impl Fn(usize) -> u64,
        parent_nonce: impl Fn([u8; 20]) -> std::result::Result<u64, String>,
    ) -> std::result::Result<u64, String> {
        use std::collections::hash_map::Entry;

        let mut nonces = std::collections::HashMap::new();
        let cut = axion_ordering::order(metas, |i| {
            let sender = metas[i].sender;
            match nonces.entry(sender) {
                Entry::Occupied(e) => Ok::<_, String>(*e.get()),
                Entry::Vacant(e) => {
                    let nonce = parent_nonce(sender)?;
                    e.insert(nonce);
                    Ok(nonce)
                }
            }
        })?;
        Ok(cut
            .txs
            .into_iter()
            .fold(self.limit, |gas, i| gas.saturating_sub(gas_limit(i))))
    }

    /// Reserve the ordinary cut identically for fresh solves and nonce retries.
    pub fn after_plain(
        &self,
        txs: &[DecodedTx],
        parent_nonce: impl Fn([u8; 20]) -> Result<u64, String>,
    ) -> Result<u64, String> {
        if txs.is_empty() {
            return Ok(self.limit);
        }
        let metas: Vec<_> = txs
            .iter()
            .map(|tx| TxMeta {
                hash: tx.hash,
                sender: tx.sender,
                nonce: tx.nonce(),
                tip: self.tip(tx.tx_type(), tx.gas_limit(), tx.fee_cap(), tx.tip_cap()),
            })
            .collect();
        self.remaining(&metas, |i| txs[i].gas_limit(), parent_nonce)
    }
}
