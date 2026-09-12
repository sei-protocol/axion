//! The Autobahn block store (sei-chain `sei-db/ledger_db/block/littblock`).
//!
//! Records are keyed `'b' || number(8)` (blocks), `'q'`/`'a'`/`'p'` (QCs, app QCs, proposals) and
//! `'h' || headerHash(32)` — a secondary key aliasing the block value. Because the alias shares
//! the block's address, the header hash of block `n` is recovered by joining the two key sets,
//! without decoding or re-hashing the block itself.
//!
//! Blocks are retained only for a short window (`block_db.retention`), after which their segments
//! are deleted; a lookup then yields `None`, matching `ErrPruned` in the Go reader.

use std::collections::HashMap;
use std::path::Path;
use std::sync::RwLock;

use crate::litt::{Address, LittTable};
use crate::Result;

pub const KIND_BLOCK: u8 = b'b';
pub const KIND_BLOCK_HASH: u8 = b'h';

/// `numberKey(kindBlock, n)`.
pub fn block_key(n: u64) -> [u8; 9] {
    let mut k = [0u8; 9];
    k[0] = KIND_BLOCK;
    k[1..].copy_from_slice(&n.to_be_bytes());
    k
}

/// Read-only Autobahn block metadata.
pub struct BlockDb {
    table: LittTable,
    hashes: RwLock<HashMap<Address, [u8; 32]>>,
}

impl BlockDb {
    /// Opens `dir`, the `blockdb` directory under Autobahn's persistent state.
    pub fn open(dir: &Path) -> Result<Self> {
        let table = LittTable::open(&dir.join("blocks"))?;
        let db = Self {
            table,
            hashes: RwLock::new(HashMap::new()),
        };
        db.rebuild_hashes();
        Ok(db)
    }

    fn rebuild_hashes(&self) {
        let mut map = HashMap::new();
        for (key, addr) in self.table.entries() {
            if key.len() == 33 && key[0] == KIND_BLOCK_HASH {
                map.insert(addr, key[1..].try_into().unwrap());
            }
        }
        *self.hashes.write().unwrap() = map;
    }

    /// The header hash of block `n`, or `None` when the block is not (or no longer) stored.
    pub fn hash_by_number(&self, n: u64) -> Result<Option<[u8; 32]>> {
        let Some(addr) = self.table.address_of(&block_key(n))? else {
            return Ok(None);
        };
        if let Some(h) = self.hashes.read().unwrap().get(&addr) {
            return Ok(Some(*h));
        }
        self.rebuild_hashes();
        Ok(self.hashes.read().unwrap().get(&addr).copied())
    }

    /// The highest block number currently stored, after re-scanning for fresh records.
    pub fn latest_number(&self) -> Result<Option<u64>> {
        self.table.refresh()?;
        Ok(self
            .table
            .entries()
            .into_iter()
            .filter(|(k, _)| k.len() == 9 && k[0] == KIND_BLOCK)
            .map(|(k, _)| u64::from_be_bytes(k[1..].try_into().unwrap()))
            .max())
    }

    /// The encoded block record for `n`.
    pub fn block_by_number(&self, n: u64) -> Result<Option<Vec<u8>>> {
        self.table.get(&block_key(n))
    }
}
