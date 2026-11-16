//! Admits transactions and reads the head state's nonces and balances from
//! a view published after each road, so none of them waits for the chain
//! while it extends or saves.

use std::collections::HashMap;
use std::sync::{Arc, PoisonError, RwLock};

use alloy_primitives::{Address, U256};
use seth_executor::{ChainSpec, FlatState, Layer, Pending, Rows};
use seth_giga::autobahn::Alloc;
use seth_state_layout::flat::{self, AccountRow};
use seth_state_layout::{code_key, NONCE_PREFIX};
use seth_validator::mempool::{Refused, Tx};
use seth_validator::node::Node;

use crate::{Routes, REFUSAL};

/// Layers a view keeps before it merges them into one.
const LAYERS: usize = 16;

/// The physical key of an account row, before its address.
const ACCOUNT: [u8; 5] = [b'e', b'v', b'm', b'/', NONCE_PREFIX];

/// Account rows by address, `None` for a deleted one.
pub type Accounts = HashMap<[u8; 20], Option<AccountRow>>;

/// The accounts of the executed state, as one road left them.
#[derive(Default)]
struct View {
    /// The roads below this one have executed.
    next: u64,
    base: Option<Arc<dyn Rows>>,
    /// The account rows changed since `base`, oldest first.
    layers: Vec<Arc<Accounts>>,
}

impl View {
    fn account(&self, address: &[u8; 20]) -> Option<AccountRow> {
        if let Some(row) = self.layers.iter().rev().find_map(|l| l.get(address)) {
            return *row;
        }
        let key = [&ACCOUNT[..], address].concat();
        AccountRow::parse(&self.base.as_ref()?.get(&key)?.1)
    }

    /// Whether `address` has code in `base` that no layer has touched, which
    /// makes it an account even without an account row.
    fn has_code(&self, address: &[u8; 20]) -> bool {
        let key = flat::physical_key("evm", &code_key(address)).1;
        !self.layers.iter().any(|l| l.contains_key(address))
            && self
                .base
                .as_ref()
                .and_then(|base| base.get(&key))
                .is_some_and(|row| row.1.len() > 9)
    }

    fn nonce(&self, address: &[u8; 20]) -> u64 {
        self.account(address)
            .map_or(0, |row| u64::from_be_bytes(row.nonce))
    }
}

/// The latest [`View`], which the chain replaces under its write lock.
#[derive(Default)]
pub struct Published(RwLock<Arc<View>>);

impl Published {
    fn load(&self) -> Arc<View> {
        self.0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn store(&self, view: View) {
        *self.0.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(view);
    }

    /// Publishes `state`, which executed the roads below `next`, copying the
    /// account rows it holds in memory.
    pub fn reset(&self, state: &FlatState, next: u64) {
        let rows = state.changes().filter_map(|(key, row)| {
            let address = account_address(key)?;
            Some((address, row.and_then(|row| AccountRow::parse(&row.1))))
        });
        self.store(View {
            next,
            base: state.base().cloned(),
            layers: vec![Arc::new(rows.collect())],
        });
    }

    /// Publishes the state that executed the roads below `next`, the last of
    /// which changed `accounts`.
    pub fn road(&self, accounts: Accounts, next: u64) {
        let view = self.load();
        let mut layers = view.layers.clone();
        layers.push(Arc::new(accounts));
        if layers.len() > LAYERS {
            let mut merged = Accounts::new();
            for layer in &layers {
                merged.extend(layer.iter().map(|(a, row)| (*a, *row)));
            }
            layers = vec![Arc::new(merged)];
        }
        self.store(View {
            next,
            base: view.base.clone(),
            layers,
        });
    }

    /// Reads through `base`, which holds every row `layer` does, instead of
    /// `layer`, if the view still does.
    pub fn unfreeze(&self, layer: &Arc<Layer>, base: Arc<dyn Rows>) {
        let view = self.load();
        let frozen = Arc::as_ptr(layer).cast::<()>();
        if view.base.as_ref().map(|b| Arc::as_ptr(b).cast::<()>()) != Some(frozen) {
            return;
        }
        self.store(View {
            next: view.next,
            base: Some(base),
            layers: view.layers.clone(),
        });
    }
}

/// The account rows `pending` changes.
pub fn accounts(pending: &Pending) -> Accounts {
    let rows = pending.changes().iter().filter_map(|(key, _, row)| {
        let address = account_address(key)?;
        Some((
            address,
            row.as_ref().and_then(|row| AccountRow::parse(&row.1)),
        ))
    });
    rows.collect()
}

fn account_address(key: &[u8]) -> Option<[u8; 20]> {
    key.strip_prefix(&ACCOUNT[..])?.try_into().ok()
}

/// The chain's [`seth_rpc::Admission`].
pub struct Gate {
    pub evm: ChainSpec,
    pub missing_account_balance: Option<U256>,
    pub alloc: Option<Arc<Alloc>>,
    pub validator: Option<Arc<Node>>,
    pub routes: Arc<Routes>,
    pub published: Arc<Published>,
}

impl seth_rpc::Admission for Gate {
    fn refusal(&self) -> Option<&'static str> {
        self.validator.is_none().then_some(REFUSAL)
    }

    fn owner(&self, sender: &[u8; 20]) -> Option<String> {
        let owner = self.validator.as_ref()?.evm_shard(sender)?;
        self.routes.get(&owner).cloned()
    }

    fn submit(&self, raw: Vec<u8>) -> Result<[u8; 32], String> {
        let node = self.validator.as_ref().ok_or(REFUSAL)?;
        // Giga roads execute at a zero base fee.
        let tx = seth_executor::admit(&raw, &self.evm, 0).map_err(|e| format!("{e:?}"))?;
        let gas = tx.gas_limit();
        // A view read before a road that the pool has since seen execute is
        // read again.
        let refused = loop {
            let view = self.published.load();
            let pending = Tx {
                raw: raw.clone(),
                sender: tx.sender,
                nonce: tx.nonce(),
                gas_wanted: gas,
                gas_estimated: gas,
            };
            match node.submit(pending, view.nonce(&tx.sender), view.next) {
                Ok(()) => return Ok(tx.hash),
                Err(Refused::Stale) => {}
                Err(refused) => break refused,
            }
        };
        Err(match refused {
            Refused::Full => "the lane's mempool cannot take it".into(),
            Refused::TooLarge => "no lane block can hold it".into(),
            Refused::Nonce { want } => format!("bad nonce: got {}, want {want}", tx.nonce()),
            Refused::Stale => unreachable!("stale views are read again"),
        })
    }

    fn nonce(&self, sender: &[u8; 20]) -> u64 {
        self.published.load().nonce(sender)
    }

    fn pending_nonce(&self, sender: &[u8; 20]) -> u64 {
        loop {
            let view = self.published.load();
            let executed = view.nonce(sender);
            let Some(node) = &self.validator else {
                return executed;
            };
            if let Some(nonce) = node.pending_nonce(sender, executed, view.next) {
                return nonce;
            }
        }
    }

    fn balance(&self, address: Address) -> U256 {
        let view = self.published.load();
        if let Some(row) = view.account(address.as_ref()) {
            return U256::from_be_bytes(row.balance);
        }
        if view.has_code(address.as_ref()) {
            return U256::ZERO;
        }
        let absent = match &self.alloc {
            Some(alloc) if view.next <= alloc.height => alloc.balance(address),
            _ => self.missing_account_balance,
        };
        absent.unwrap_or(U256::ZERO)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use seth_state_layout::flat::Write;
    use seth_state_layout::nonce_key;

    fn row(nonce: u64) -> Option<AccountRow> {
        Some(AccountRow {
            nonce: nonce.to_be_bytes(),
            ..AccountRow::default()
        })
    }

    fn with_nonce(nonce: u64) -> FlatState {
        let mut state = FlatState::new();
        let write = Write {
            key: nonce_key(&[1; 20]).to_vec(),
            value: Some(nonce.to_be_bytes().to_vec()),
        };
        state.apply(1, &[write]).unwrap();
        state
    }

    #[test]
    fn reads_the_rows_the_last_road_left() {
        let published = Published::default();
        let mut state = with_nonce(1);
        published.reset(&state, 2);
        assert_eq!(published.load().nonce(&[1; 20]), 1);
        for nonce in 2..2 + 2 * LAYERS as u64 {
            published.road(Accounts::from([([1; 20], row(nonce))]), nonce + 1);
        }
        let view = published.load();
        assert_eq!((view.nonce(&[1; 20]), view.next), (33, 34));
        assert!(view.layers.len() <= LAYERS);
        published.road(Accounts::from([([1; 20], None)]), 35);
        assert_eq!(published.load().nonce(&[1; 20]), 0);

        // A saved layer is read through until the store holds it.
        let layer = state.freeze();
        published.reset(&state, 35);
        assert_eq!(published.load().nonce(&[1; 20]), 1);
        let saved: Arc<dyn Rows> = with_nonce(5).freeze();
        published.unfreeze(&with_nonce(6).freeze(), saved.clone());
        assert_eq!(published.load().nonce(&[1; 20]), 1);
        published.unfreeze(&layer, saved);
        assert_eq!(published.load().nonce(&[1; 20]), 5);
    }
}
