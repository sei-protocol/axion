use std::collections::HashMap;

use alloy_primitives::{Address, Bytes, Log, U256};
use axion_engine::NativeState;

/// A write's previous value, kept so a snapshot can undo it.
#[derive(Clone)]
enum Undo {
    Storage((Address, U256), Option<U256>),
    Balance(Address, Option<U256>),
}

#[derive(Clone)]
struct Saved {
    undo: usize,
    logs: usize,
}

#[derive(Default, Clone)]
pub struct MemState {
    pub storage: HashMap<(Address, U256), U256>,
    pub balances: HashMap<Address, U256>,
    pub logs: Vec<Log>,
    /// The call's gas meter, none for an unmetered state.
    pub gas: Option<u64>,
    snapshots: Vec<Saved>,
    undo: Vec<Undo>,
}

impl MemState {
    fn save_balance(&mut self, address: Address) {
        if !self.snapshots.is_empty() {
            let old = self.balances.get(&address).copied();
            self.undo.push(Undo::Balance(address, old));
        }
    }

    /// A state whose calls have unlimited gas.
    #[allow(dead_code)]
    pub fn metered() -> Self {
        Self {
            gas: Some(u64::MAX),
            ..Self::default()
        }
    }
}

impl NativeState for MemState {
    fn balance(&mut self, address: Address) -> U256 {
        self.balances.get(&address).copied().unwrap_or_default()
    }
    fn add_balance(&mut self, address: Address, amount: U256) {
        self.save_balance(address);
        *self.balances.entry(address).or_default() += amount;
    }
    fn sub_balance(&mut self, address: Address, amount: U256) -> bool {
        self.save_balance(address);
        let balance = self.balances.entry(address).or_default();
        match balance.checked_sub(amount) {
            Some(left) => {
                *balance = left;
                true
            }
            None => false,
        }
    }
    fn nonce(&mut self, _: Address) -> u64 {
        0
    }
    fn set_nonce(&mut self, _: Address, _: u64) {}
    fn set_code(&mut self, _: Address, _: Bytes) {}
    fn code(&mut self, _: Address) -> Bytes {
        Bytes::new()
    }
    fn storage(&mut self, address: Address, slot: U256) -> U256 {
        self.storage
            .get(&(address, slot))
            .copied()
            .unwrap_or_default()
    }
    fn set_storage(&mut self, address: Address, slot: U256, value: U256) {
        let old = self.storage.insert((address, slot), value);
        if !self.snapshots.is_empty() {
            self.undo.push(Undo::Storage((address, slot), old));
        }
    }
    fn log(&mut self, log: Log) {
        self.logs.push(log);
    }
    fn failed(&self) -> bool {
        false
    }
    fn use_gas(&mut self, gas: u64) -> Option<bool> {
        let left = self.gas.as_mut()?;
        let ok = *left >= gas;
        *left = left.saturating_sub(gas);
        Some(ok)
    }
    fn snapshot(&mut self) -> usize {
        let at = Saved {
            undo: self.undo.len(),
            logs: self.logs.len(),
        };
        self.snapshots.push(at);
        self.snapshots.len() - 1
    }
    fn revert_to(&mut self, snapshot: usize) {
        if snapshot < self.snapshots.len() {
            let saved = self.snapshots[snapshot].clone();
            self.snapshots.truncate(snapshot);
            for undo in self.undo.drain(saved.undo..).rev() {
                match undo {
                    Undo::Storage(key, Some(v)) => self.storage.insert(key, v),
                    Undo::Storage(key, None) => self.storage.remove(&key),
                    Undo::Balance(a, Some(v)) => self.balances.insert(a, v),
                    Undo::Balance(a, None) => self.balances.remove(&a),
                };
            }
            self.logs.truncate(saved.logs);
        }
    }
}
