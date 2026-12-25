//! Durable node state and block history storage behind the [`State`],
//! [`History`], and [`Store`] interfaces.
//!
//! Owns the redb state and history databases ([`store::RedbStore`]), the
//! sharded append-only changelog backend ([`changelog`]), FlatKV dump import
//! ([`import`]), block history encoding ([`history`]), and disk-usage
//! accounting ([`disk`]).
//!
//! Durability invariants: every [`State::write`] commits state rows, tip,
//! lattice hash, and unchecked road hashes atomically so a crash leaves the
//! previous save whole; history indexing and index-table merges are crash-safe
//! and resume on open.

#[cfg(feature = "bud-proofs")]
pub mod bud;
pub mod changelog;
pub mod disk;
pub mod history;
pub mod import;
pub mod metrics;
pub mod storage;
pub mod store;

pub use metrics::METRICS;
pub use storage::{
    crash, valid_row_length, Backend, Computed, History, Result, Retention, Saved, Split, State,
    Store, OTHER_NETWORK,
};
