//! Read-only access to the on-disk state an EVM-only `seid` validator writes.
//!
//! * [`KvReader`] is the engine-neutral point-lookup trait. [`pebble::PebbleDb`] implements it on
//!   top of a Go/cgo shim around `cockroachdb/pebble` (the engine FlatKV uses); [`MemKv`] is an
//!   in-memory implementation for tests. Nothing above this trait knows which engine is in use.
//! * [`flatkv`] opens the `account/`, `code/`, `storage/`, `misc/` sub-databases of one FlatKV
//!   snapshot and decodes account, code and storage rows.
//! * [`litt`] reads sealed and in-progress LittDB segments directly from their `.keys`/`.values`
//!   files; [`receipt`] and [`blockdb`] build the receipt store and Autobahn block store on it.

pub mod blockdb;
pub mod flatkv;
pub mod keys;
pub mod litt;
#[cfg(feature = "pebble")]
pub mod pebble;
pub mod receipt;

use std::collections::HashMap;
use std::sync::RwLock;

/// Errors surfaced by every storage reader.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("storage engine: {0}")]
    Engine(String),
    #[error("corrupt {what}: {detail}")]
    Corrupt { what: &'static str, detail: String },
    #[error("unsupported {what}: {detail}")]
    Unsupported { what: &'static str, detail: String },
}

pub type Result<T> = std::result::Result<T, Error>;

/// Engine-neutral read-only key/value point lookups.
pub trait KvReader: Send + Sync {
    /// Returns the value stored under `key`, or `None` when absent.
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>>;
}

impl<T: KvReader + ?Sized> KvReader for Box<T> {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        (**self).get(key)
    }
}

impl<T: KvReader + ?Sized> KvReader for std::sync::Arc<T> {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        (**self).get(key)
    }
}

/// In-memory [`KvReader`] for tests and fixtures.
#[derive(Default, Debug)]
pub struct MemKv(RwLock<HashMap<Vec<u8>, Vec<u8>>>);

impl MemKv {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&self, key: impl Into<Vec<u8>>, value: impl Into<Vec<u8>>) {
        self.0.write().unwrap().insert(key.into(), value.into());
    }
}

impl KvReader for MemKv {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        Ok(self.0.read().unwrap().get(key).cloned())
    }
}
