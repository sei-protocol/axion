//! Filters installed by `eth_newFilter` and `eth_newBlockFilter`, polled by
//! `eth_getFilterChanges`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use jsonrpsee::core::traits::IdProvider;
use jsonrpsee::server::RandomStringIdProvider;
use jsonrpsee::types::SubscriptionId;
use serde_json::Value;

/// How long a filter stays installed without a poll, as in sei-chain.
pub const FILTER_TIMEOUT: Duration = Duration::from_secs(120);
/// The most filters installed at once, as in sei-chain.
pub const MAX_FILTERS: usize = 1000;
/// The most blocks a block filter may fall behind before it is removed.
pub const MAX_BLOCK_FILTER_HASHES: u64 = 1000;
/// The most blocks one poll of a log filter scans.
pub const MAX_POLL_BLOCKS: u64 = 2000;
/// The largest serialized log filter retained by the node.
pub const MAX_FILTER_BYTES: usize = 1 << 20;

/// An installed filter: a log filter's criteria, or none for a block filter,
/// and the first block its next poll scans.
pub(crate) struct Filter {
    logs: Option<Box<[u8]>>,
    pub cursor: Mutex<u64>,
}

impl Filter {
    pub fn criteria(&self) -> Result<Option<Value>, serde_json::Error> {
        self.logs.as_deref().map(serde_json::from_slice).transpose()
    }

    pub fn cursor(&self) -> MutexGuard<'_, u64> {
        self.cursor.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

struct Installed {
    filter: Arc<Filter>,
    polled: Instant,
}

impl Installed {
    fn expired(&self, now: Instant) -> bool {
        now.duration_since(self.polled) > FILTER_TIMEOUT
    }
}

#[derive(Default)]
pub(crate) struct Filters {
    installed: Mutex<HashMap<String, Installed>>,
}

impl Filters {
    fn installed(&self) -> MutexGuard<'_, HashMap<String, Installed>> {
        self.installed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Installs a filter and returns its ID.
    pub fn add(&self, logs: Option<Value>, cursor: u64) -> Result<String, String> {
        let logs = logs
            .as_ref()
            .map(serde_json::to_vec)
            .transpose()
            .map_err(|error| error.to_string())?;
        if logs
            .as_ref()
            .is_some_and(|bytes| bytes.len() > MAX_FILTER_BYTES)
        {
            return Err(format!(
                "filter is too large: maximum is {MAX_FILTER_BYTES} bytes"
            ));
        }
        let now = Instant::now();
        let mut installed = self.installed();
        installed.retain(|_, filter| !filter.expired(now));
        if installed.len() >= MAX_FILTERS {
            return Err(format!(
                "too many filters: maximum allowed is {MAX_FILTERS}"
            ));
        }
        let id = loop {
            let id = match RandomStringIdProvider::new(16).next_id() {
                SubscriptionId::Str(id) => format!("0x{}", hex::encode(id.as_bytes())),
                SubscriptionId::Num(id) => format!("0x{id:x}"),
            };
            if !installed.contains_key(&id) {
                break id;
            }
        };
        let filter = Arc::new(Filter {
            logs: logs.map(Vec::into_boxed_slice),
            cursor: Mutex::new(cursor),
        });
        installed.insert(
            id.clone(),
            Installed {
                filter,
                polled: now,
            },
        );
        Ok(id)
    }

    /// The filter installed as `id`, restarting its timeout.
    pub fn get(&self, id: &str) -> Option<Arc<Filter>> {
        let now = Instant::now();
        let mut installed = self.installed();
        let entry = installed.get_mut(id)?;
        if entry.expired(now) {
            installed.remove(id);
            return None;
        }
        entry.polled = now;
        Some(entry.filter.clone())
    }

    /// Removes the filter installed as `id`, reporting whether it was installed.
    pub fn remove(&self, id: &str) -> bool {
        self.installed()
            .remove(id)
            .is_some_and(|entry| !entry.expired(Instant::now()))
    }
}
