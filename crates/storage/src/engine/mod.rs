//! Storage engine adapters. Everything above this module works on the [`KvReader`](crate::KvReader)
//! trait or on the table readers in this module and does not depend on an engine.

pub mod litt;
#[cfg(feature = "pebble")]
pub mod pebble;
