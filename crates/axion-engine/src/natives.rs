//! Native contracts: precompiles a network adds beside Ethereum's, run with
//! the calling transaction's state so every engine tracks what they touch.

use alloy_primitives::{Address, Bytes, Log, U256};

use crate::Env;

/// The largest input a native contract accepts, unless it says otherwise.
pub const MAX_INPUT: usize = 20 << 10;

/// One call to a native contract.
#[derive(Debug, Clone, Copy)]
pub struct NativeCall<'a> {
    pub caller: Address,
    pub address: Address,
    pub value: U256,
    pub read_only: bool,
    pub delegate_call: bool,
    pub call_code: bool,
    pub input: &'a [u8],
    /// Whether this is the outermost call of a SIP-5 transaction addressed to
    /// the registry, whose bytes are `input`.
    pub registry_tx: bool,
    pub env: &'a Env,
}

/// How a native call ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NativeOutcome {
    Return(Bytes),
    /// Reverts with this data, refunding the unused gas.
    Revert(Bytes),
    /// Fails, using all the gas.
    Halt(String),
}

/// The state a native contract reads and writes. Storage and log access is
/// charged as the EVM charges `SLOAD`, `SSTORE` and `LOG`; once an access
/// fails, the call has failed and later reads return zero.
pub trait NativeState {
    fn balance(&mut self, address: Address) -> U256;
    fn add_balance(&mut self, address: Address, amount: U256);
    fn sub_balance(&mut self, address: Address, amount: U256) -> bool;
    fn nonce(&mut self, address: Address) -> u64;
    fn set_nonce(&mut self, address: Address, nonce: u64);
    fn set_code(&mut self, address: Address, code: Bytes);
    fn code(&mut self, address: Address) -> Bytes;
    fn storage(&mut self, address: Address, slot: U256) -> U256;
    fn set_storage(&mut self, address: Address, slot: U256, value: U256);
    /// Writes a storage word as go-ethereum's `StateDB.SetState` does: free,
    /// and leaving the nonce of the account as it is.
    fn put_storage(&mut self, address: Address, slot: U256, value: U256) {
        self.set_storage(address, slot, value);
    }
    fn log(&mut self, log: Log);
    fn failed(&self) -> bool;
    /// Spends `gas` of the call's gas, or returns none when the state has no
    /// gas meter, as outside a call. Running out fails the state, and a
    /// failed state pays nothing more.
    fn use_gas(&mut self, gas: u64) -> Option<bool> {
        let _ = gas;
        None
    }
    fn snapshot(&mut self) -> usize;
    fn revert_to(&mut self, snapshot: usize);
}

/// Final charges for one executed block, including charged reverts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BlockFees {
    /// Cumulative receipt gas after refunds. The base charge is this times
    /// the block's base fee.
    pub gas_used: u64,
    /// Collected tips in wei. Absent when the network does not request the
    /// sum, and zero on an empty block when it does.
    pub tips: Option<U256>,
}

/// The native contracts of a network, and what they run around each block.
pub trait Natives: Sync {
    /// The addresses, in ascending order.
    fn addresses(&self) -> &[Address];
    /// The flat cost of a call, before its storage and log access.
    fn required_gas(&self, address: Address, input: &[u8]) -> u64;
    fn run(&self, call: &NativeCall<'_>, state: &mut dyn NativeState) -> NativeOutcome;
    /// The largest input the contract at `address` accepts.
    fn max_input(&self, _address: Address) -> usize {
        MAX_INPUT
    }
    /// Runs at block start before the EIP-2935 parent hash is stored, free of
    /// gas. An error fails the block.
    fn set_up(&self, _env: &Env, _state: &mut dyn NativeState) -> Result<(), HookError> {
        Ok(())
    }
    /// Runs before the block's transactions, which see its writes, free of
    /// gas. An error fails the block.
    fn begin_block(&self, _env: &Env, _state: &mut dyn NativeState) -> Result<(), HookError> {
        Ok(())
    }
    /// Whether to total the block's tips for the end-block hook.
    fn needs_tip_total(&self) -> bool {
        false
    }
    /// Runs after the block's transactions, free of gas.
    fn end_block(
        &self,
        _env: &Env,
        _state: &mut dyn NativeState,
        _fees: BlockFees,
    ) -> Result<(), HookError> {
        Ok(())
    }
}

/// An error returned by a native block hook.
pub type HookError = Box<dyn std::error::Error + Send + Sync>;

/// No native contracts, as the specification defines.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoNatives;

impl Natives for NoNatives {
    fn addresses(&self) -> &[Address] {
        &[]
    }
    fn required_gas(&self, _: Address, _: &[u8]) -> u64 {
        0
    }
    fn run(&self, _: &NativeCall<'_>, _: &mut dyn NativeState) -> NativeOutcome {
        NativeOutcome::Halt("no native contract".to_owned())
    }
}
