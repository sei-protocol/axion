//! Crash-safe records a validator keeps on disk before it signs or sends:
//! what a crash must never let it forget, such as the votes it cast.

pub mod log;
pub mod slot;

pub use log::{Log, Syncer};
pub use slot::Slot;
