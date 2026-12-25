//! Road execution and following pipeline for Axion.
//!
//! Owns peer road syncing ([`following`]), bounded decoding and sender
//! recovery ([`decoding`], [`pools`]), block execution, sealing, and
//! application ([`chain`]), AppQC confirmation ([`app_hash`]), asynchronous
//! history recording ([`recorder`]), durable checkpointing ([`saves`]),
//! snapshot and chapter-04 state-sync export/restore ([`snapshot`],
//! [`state_sync`]), RPC serving ([`rpc_chain`]), epoch registry ([`epochs`]),
//! genesis/key helpers ([`genesis`], [`keys`]), and Prometheus metrics
//! ([`metrics`], [`threads`], [`profile`]).
//!
//! Invariants: only [`chain::Chain`] advances the live head under the chain
//! write lock; stop-and-save waits for disk writes without holding the chain
//! lock; bulk worker threads run at Linux nice 19 so consensus and networking
//! take priority.

pub mod app_hash;
#[cfg(test)]
mod bench;
#[cfg(feature = "bud-proofs")]
pub mod bud_cache;
#[cfg(feature = "bud-proofs")]
pub mod bud_recorder;
pub mod chain;
pub mod cpus;
pub mod decoding;
pub mod epochs;
pub mod failure;
pub mod following;
pub mod genesis;
pub mod hosts;
pub mod keys;
pub mod metrics;
pub mod mirror;
pub mod pools;
pub mod priority;
#[cfg(target_os = "linux")]
pub mod profile;
pub mod recorder;
pub mod road_buffer;
pub mod rpc_chain;
pub mod saves;
pub mod state_sync;
mod threads;

pub use axion_admission::Routes;
pub use axion_storage::{Backend, Computed, Retention, Store};

/// Roads of history kept without `--history`: sei-chain's default
/// `LookbackWindow` in `sei-db/config/gc_config.go`, 12 hours at 100 blocks/s.
pub const HISTORY: u64 = 12 * 60 * 60 * 100;
/// The roads of history a validator keeps without `--history`.
pub const VALIDATOR_HISTORY: u64 = 1_024;

#[cfg(test)]
mod tests;
