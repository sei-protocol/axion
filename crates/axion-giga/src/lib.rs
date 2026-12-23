//! Behaviour of the live giga-testnet-0 network that differs from the
//! specification. Nothing here is used unless the compatibility mode is
//! selected.
//!
//! Every deviation Axion makes to follow giga-testnet-0, so moving back to the
//! specification as sei-chain catches up means deleting entries:
//!
//! - App hash in sei-chain's `apphash_spec.md` format with app chain ID 0, a
//!   BUD hash and a receipt hash without rejected transactions (spec 2.6 OPEN).
//! - The `evmonly/cursor` row with its SHA-256 hash chain and base fee
//!   schedule, written every block.
//! - [`block::Network::giga_testnet_0`] reads accounts with no state as
//!   2^200 wei, to replay giga-testnet-0, which started without `evm_alloc`.
//!   `axion-follow` refuses to start without one.
//! - The genesis committee with weight 1 in every epoch (`axion-follow`).
//! - With `evm_governance`, sei-chain's gov, params and upgrade contracts
//!   ([`governance`], `axion-gov`): a genesis electorate of each validator's
//!   `evm_voter` at power 1, and sei-chain's release names as upgrades that
//!   change no state.
//! - Snapshots in `seidb dump-flatkv` format, trusted through `--app-hash`
//!   until the next AppQC (`axion-follow`).
//! - The road header hash as block hash (spec 2.6 OPEN).
//! - sei-tendermint's wire format for P2P (`axion-p2p`; no spec chapter yet).

pub mod apphash;
pub mod autobahn;
pub mod autobahn_json;
pub mod autobahn_params;
pub mod base_fee;
pub mod block;
pub mod cursor;
pub mod epochs;
pub mod genesis;
pub mod governance;
