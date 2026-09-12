//! Codecs for the protocol encodings defined in the `specs` repository.
//!
//! * [`keccak256`] and [`rlp`] cover transaction envelopes.
//! * [`proto`] holds the generated protobuf message types.
//! * [`receipt`] renders a stored receipt as the JSON object `eth_getTransactionReceipt` returns.

pub mod proto;
pub mod receipt;
pub mod rlp;

pub use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
