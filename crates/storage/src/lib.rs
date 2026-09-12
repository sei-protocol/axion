//! Read-only access to the state records defined in `specs/encoding/README.md`.
//!
//! * [`KvReader`] is the engine-neutral point-lookup trait; [`MemKv`] is an in-memory
//!   implementation for tests. Nothing above this trait knows which engine is in use.
//! * [`state`] reads the `account`, `code`, `storage` and `misc` tables at one snapshot height
//!   and decodes account, code and storage rows. [`keys`] builds their physical keys.
//! * [`receipts`] and [`blocks`] read the receipt and block tables.
//! * [`engine`] holds the adapters for the concrete engines a data directory may use.
//! * [`layout`] maps a node data directory onto the tables above.

pub mod blocks;
pub mod engine;
pub mod keys;
pub mod layout;
pub mod receipts;
pub mod state;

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
