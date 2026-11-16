//! Admits transactions and reads the head state's nonces and balances from
//! a view published after each road, so none of them waits for the chain
//! while it extends or saves.

use std::collections::HashMap;
use std::sync::{Arc, PoisonError, RwLock};

use alloy_primitives::{Address, U256};
use seth_executor::{ChainSpec, DecodedTx, FlatState, Layer, Pending, Rows};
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
        let cost = cost(&tx)?;
        // A view read before a road that the pool has since seen execute is
        // read again.
        let refused = loop {
            let view = self.published.load();
            self.check_pays(&view, tx.sender.into(), cost)?;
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
        self.balance_in(&self.published.load(), address)
    }
}

impl Gate {
    /// The balance of `address` in `view`, or what an absent account holds:
    /// its `evm_alloc` balance until the alloc's road has executed.
    fn balance_in(&self, view: &View, address: Address) -> U256 {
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

    /// Refuses a sender whose balance in `view` is below `cost`.
    fn check_pays(&self, view: &View, sender: Address, cost: U256) -> Result<(), String> {
        let balance = self.balance_in(view, sender);
        if balance < cost {
            return Err(format!(
                "insufficient funds for gas * price + value: address {} have {balance} want {cost}",
                sender.to_checksum(None)
            ));
        }
        Ok(())
    }
}

/// The most `tx` can spend: its gas limit times its fee cap, plus its value.
fn cost(tx: &DecodedTx) -> Result<U256, String> {
    (U256::from(tx.gas_limit()) * U256::from(tx.max_fee_per_gas()))
        .checked_add(tx.value())
        .ok_or_else(|| "ethereum transaction cost exceeds 256 bits".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_consensus::{SignableTransaction, TxEip1559, TxEnvelope};
    use alloy_primitives::{Signature, TxKind};
    use seth_giga::block::Network;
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

    const SENDER: Address = Address::repeat_byte(0xaa);

    fn admission(alloc: Option<Alloc>, missing_account_balance: Option<U256>) -> Gate {
        Gate {
            evm: Network::giga_testnet_0(1).evm,
            missing_account_balance,
            alloc: alloc.map(Arc::new),
            validator: None,
            routes: Arc::default(),
            published: Arc::default(),
        }
    }

    fn view(next: u64, balance: Option<u64>) -> View {
        let row = balance.map(|balance| AccountRow {
            balance: U256::from(balance).to_be_bytes(),
            nonce: [0; 8],
            code_hash: [0; 32],
        });
        View {
            next,
            base: None,
            layers: vec![Arc::new(Accounts::from([(SENDER.into_array(), row)]))],
        }
    }

    fn tx(gas_limit: u64, max_fee_per_gas: u128, value: U256) -> DecodedTx {
        let tx = TxEip1559 {
            gas_limit,
            max_fee_per_gas,
            to: TxKind::Call(Address::ZERO),
            value,
            ..Default::default()
        };
        DecodedTx {
            hash: [0; 32],
            sender: SENDER.into_array(),
            tx: TxEnvelope::Eip1559(tx.into_signed(Signature::test_signature())),
        }
    }

    #[test]
    fn costs_gas_times_fee_cap_plus_value() {
        assert_eq!(cost(&tx(21_000, 3, U256::from(5))), Ok(U256::from(63_005)));
        assert_eq!(
            cost(&tx(u64::MAX, u128::MAX, U256::MAX)),
            Err("ethereum transaction cost exceeds 256 bits".into())
        );
    }

    #[test]
    fn refuses_a_sender_who_cannot_pay() {
        let gate = admission(None, None);
        let cost = cost(&tx(21_000, 3, U256::from(5))).unwrap();
        assert_eq!(
            gate.check_pays(&view(9, Some(63_005)), SENDER, cost),
            Ok(())
        );
        assert_eq!(
            gate.check_pays(&view(9, Some(63_004)), SENDER, cost),
            Err(format!(
                "insufficient funds for gas * price + value: address {} have 63004 want 63005",
                SENDER.to_checksum(None)
            ))
        );
        assert!(gate.check_pays(&view(9, None), SENDER, cost).is_err());
        let funded = admission(None, Some(U256::from(1) << 200));
        assert_eq!(funded.check_pays(&view(9, None), SENDER, cost), Ok(()));
    }

    #[test]
    fn pays_from_the_alloc_until_its_road_executes() {
        let alloc = Alloc {
            height: 3,
            balances: vec![(SENDER, U256::from(100))],
        };
        let gate = admission(Some(alloc), Some(U256::from(1) << 200));
        let absent = |next| view(next, None);
        assert_eq!(gate.check_pays(&absent(3), SENDER, U256::from(100)), Ok(()));
        assert!(gate
            .check_pays(&absent(3), SENDER, U256::from(101))
            .is_err());
        assert!(gate
            .check_pays(&absent(3), Address::ZERO, U256::from(1))
            .is_err());
        assert!(gate.check_pays(&absent(4), SENDER, U256::from(1)).is_ok());
        assert!(gate
            .check_pays(&view(4, Some(0)), SENDER, U256::from(1))
            .is_err());
    }
}
