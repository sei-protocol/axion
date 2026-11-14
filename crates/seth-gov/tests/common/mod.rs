use std::collections::HashMap;

use alloy_primitives::{Address, Bytes, Log, U256};
use seth_engine::NativeState;

#[derive(Default)]
pub struct MemState {
    pub storage: HashMap<(Address, U256), U256>,
}

impl NativeState for MemState {
    fn balance(&mut self, _: Address) -> U256 {
        U256::ZERO
    }
    fn add_balance(&mut self, _: Address, _: U256) {}
    fn sub_balance(&mut self, _: Address, _: U256) -> bool {
        false
    }
    fn nonce(&mut self, _: Address) -> u64 {
        0
    }
    fn set_nonce(&mut self, _: Address, _: u64) {}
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
    fn log(&mut self, _: Log) {}
    fn failed(&self) -> bool {
        false
    }
    fn snapshot(&mut self) -> usize {
        0
    }
    fn revert_to(&mut self, _: usize) {}
}
