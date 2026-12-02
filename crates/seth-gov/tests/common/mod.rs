use std::collections::HashMap;

use alloy_primitives::{Address, Bytes, Log, U256};
use seth_engine::NativeState;

#[derive(Default, Clone)]
struct Saved {
    storage: HashMap<(Address, U256), U256>,
    balances: HashMap<Address, U256>,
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
}

impl MemState {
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
        *self.balances.entry(address).or_default() += amount;
    }
    fn sub_balance(&mut self, address: Address, amount: U256) -> bool {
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
        self.storage.insert((address, slot), value);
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
            storage: self.storage.clone(),
            balances: self.balances.clone(),
            logs: self.logs.len(),
        };
        self.snapshots.push(at);
        self.snapshots.len() - 1
    }
    fn revert_to(&mut self, snapshot: usize) {
        if snapshot < self.snapshots.len() {
            let saved = self.snapshots[snapshot].clone();
            self.snapshots.truncate(snapshot);
            self.storage = saved.storage;
            self.balances = saved.balances;
            self.logs.truncate(saved.logs);
        }
    }
}
