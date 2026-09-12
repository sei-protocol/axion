//! Canonical codecs for Sei EVM-only data.
//!
//! * [`keccak256`] and [`rlp`] cover the Ethereum wire formats.
//! * [`proto`] holds the prost types generated from the sei-chain IDL that the
//!   `specs` repository designates as the canonical binary encodings
//!   (`proto/eth/tx.proto`, `proto/evm/receipt.proto`, `sei-db/proto/changeset.proto`).
//! * [`receipt`] renders a stored receipt as the JSON object `eth_getTransactionReceipt` returns.

pub mod proto;
pub mod receipt;
pub mod rlp;

pub use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
