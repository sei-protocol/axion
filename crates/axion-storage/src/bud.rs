//! Durable storage for per-road BUD blocks (`bud.redb`) behind the
//! `bud-proofs` feature.
//!
//! Kept in its own redb database beside `history.redb` so validators and
//! followers with `--bud-history 0` never open or touch it. Each road stores
//! its 177-byte `AppHashData` and sorted budlets compressed with zstd; inner
//! Merkle nodes are omitted on disk and rebuilt in parallel on cache miss.

use std::io::Read;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

use axion_bud::{AppHashData, BudProof, BudStateProof, BudTree, OwnedBudlet, APPHASH_DATA_LEN};
use axion_giga::block::BudBlock;
use redb::{Durability, ReadableDatabase, ReadableTable, TableDefinition, TableError};

use crate::Result;

pub const FILE: &str = "bud.redb";

const BUD_BLOCKS: TableDefinition<u64, &[u8]> = TableDefinition::new("bud_blocks");
const BUD_META: TableDefinition<&str, u64> = TableDefinition::new("bud_meta");
const LAYOUT_KEY: &str = "layout";
const LAYOUT: u64 = 1;

/// Roads before `keep_from` each recorded road drops at most, matching
/// `history.redb`'s bounded per-road pruning budget.
const PRUNE_PER_ROAD: u64 = 4;

/// Zstandard compression level for stored BUD blocks.
const ZSTD_LEVEL: i32 = 3;

/// Page cache for `bud.redb` (64 MiB; hot proofs are served from memory).
const BUD_CACHE: usize = 64 << 20;

/// Upper bound on a single decompressed BUD block payload (256 MiB).
const MAX_DECOMPRESSED_BYTES: usize = 256 << 20;

/// Follower-only redb store for per-road `AppHashData` + sorted budlets.
pub struct BudStore {
    db: redb::Database,
    first: Mutex<Option<u64>>,
    last: Mutex<Option<u64>>,
    recording: Mutex<()>,
}

impl BudStore {
    /// Opens or creates `bud.redb` inside `dir`.
    pub fn open(dir: &Path) -> Result<Self> {
        let path = dir.join(FILE);
        let db = redb::Builder::new()
            .set_cache_size(BUD_CACHE)
            .create(&path)?;
        check_layout(&db)?;
        let (first, last) = read_bounds(&db)?;
        Ok(Self {
            db,
            first: Mutex::new(first),
            last: Mutex::new(last),
            recording: Mutex::default(),
        })
    }

    /// Records `blocks` and prunes up to `PRUNE_PER_ROAD * blocks.len().max(1)`
    /// roads strictly below `keep_from`. Uses `Durability::None`; call
    /// [`BudStore::sync`] to make recorded blocks durable.
    pub fn record(&self, blocks: &[Arc<BudBlock>], keep_from: u64) -> Result<()> {
        let _guard = self
            .recording
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut encoded = Vec::with_capacity(blocks.len());
        for block in blocks {
            match encode_block(block) {
                Ok(bytes) => encoded.push((block.app_data.height, bytes)),
                Err(e) => {
                    tracing::warn!(
                        road = block.app_data.height,
                        error = %e,
                        "skipping unencodable BUD block"
                    );
                }
            }
        }
        if encoded.is_empty() && keep_from == 0 {
            return Ok(());
        }
        let mut txn = begin_write(&self.db)?;
        txn.set_durability(Durability::None)?;
        {
            let mut table = txn.open_table(BUD_BLOCKS)?;
            for (height, bytes) in &encoded {
                table.insert(*height, bytes.as_slice())?;
            }
            let budget = PRUNE_PER_ROAD.saturating_mul(blocks.len().max(1) as u64);
            let mut pruned = 0u64;
            while pruned < budget {
                let oldest = table.first()?.map(|(k, _)| k.value());
                match oldest {
                    Some(road) if road < keep_from => {
                        table.remove(road)?;
                        pruned += 1;
                    }
                    _ => break,
                }
            }
        }
        let (first, last) = {
            let table = txn.open_table(BUD_BLOCKS)?;
            let first = table.first()?.map(|(k, _)| k.value());
            let last = table.last()?.map(|(k, _)| k.value());
            (first, last)
        };
        txn.commit()?;
        *self.first.lock().unwrap_or_else(PoisonError::into_inner) = first;
        *self.last.lock().unwrap_or_else(PoisonError::into_inner) = last;
        Ok(())
    }

    /// Removes any stored roads strictly above `max_road` (for example,
    /// unsaved tail roads left in `bud.redb` after an unclean shutdown).
    pub fn truncate_after(&self, max_road: u64) -> Result<usize> {
        let _guard = self
            .recording
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let txn = begin_write(&self.db)?;
        let mut removed = 0usize;
        {
            let mut table = txn.open_table(BUD_BLOCKS)?;
            loop {
                let newest = table.last()?.map(|(k, _)| k.value());
                match newest {
                    Some(road) if road > max_road => {
                        table.remove(road)?;
                        removed += 1;
                    }
                    _ => break,
                }
            }
        }
        let (first, last) = {
            let table = txn.open_table(BUD_BLOCKS)?;
            let first = table.first()?.map(|(k, _)| k.value());
            let last = table.last()?.map(|(k, _)| k.value());
            (first, last)
        };
        txn.commit()?;
        *self.first.lock().unwrap_or_else(PoisonError::into_inner) = first;
        *self.last.lock().unwrap_or_else(PoisonError::into_inner) = last;
        Ok(removed)
    }

    /// Makes every previously recorded BUD block durable on disk.
    pub fn sync(&self) -> Result<()> {
        let txn = begin_write(&self.db)?;
        txn.commit()?;
        Ok(())
    }

    /// Earliest road height currently stored in `bud.redb`.
    pub fn first(&self) -> Option<u64> {
        *self.first.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Latest road height currently stored in `bud.redb`.
    pub fn last(&self) -> Option<u64> {
        *self.last.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Loads `AppHashData` and sorted budlets for `road` without building the
    /// Merkle tree.
    pub fn load_raw(&self, road: u64) -> Result<Option<(AppHashData, Vec<OwnedBudlet>)>> {
        let txn = self.db.begin_read()?;
        let table = match txn.open_table(BUD_BLOCKS) {
            Ok(t) => t,
            Err(TableError::TableDoesNotExist(_)) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let Some(guard) = table.get(road)? else {
            return Ok(None);
        };
        decode_block(guard.value()).map(Some)
    }

    /// Loads `road` from `bud.redb`, rebuilds its `BudTree` in parallel, and
    /// verifies that the rebuilt tree matches `app_data.bud_hash`.
    pub fn load(&self, road: u64) -> Result<Option<Arc<BudBlock>>> {
        let Some((app_data, budlets)) = self.load_raw(road)? else {
            return Ok(None);
        };
        let tree = BudTree::from_owned(&budlets)
            .map_err(|e| format!("corrupt BUD block at road {road}: {e}"))?;
        if tree.bud_hash() != app_data.bud_hash {
            return Err(format!("BUD hash mismatch when loading road {road}").into());
        }
        Ok(Some(Arc::new(BudBlock {
            app_data,
            budlets,
            tree,
        })))
    }

    /// Builds a BUD inclusion proof for `key` at `road` directly from disk.
    pub fn prove(&self, road: u64, key: &[u8]) -> Result<Option<BudProof>> {
        let Some(block) = self.load(road)? else {
            return Ok(None);
        };
        block.prove(key).map_err(Into::into)
    }

    /// Builds a BUD state proof for `key` at `road` directly from disk.
    pub fn state_proof(&self, road: u64, key: &[u8]) -> Result<Option<BudStateProof>> {
        let Some(block) = self.load(road)? else {
            return Ok(None);
        };
        block.state_proof(key).map_err(Into::into)
    }
}

fn begin_write(db: &redb::Database) -> Result<redb::WriteTransaction> {
    let mut txn = db.begin_write()?;
    txn.set_quick_repair(true);
    Ok(txn)
}

fn check_layout(db: &redb::Database) -> Result<()> {
    let read = db.begin_read()?;
    match read.open_table(BUD_META) {
        Ok(table) => {
            if let Some(found) = table.get(LAYOUT_KEY)? {
                let version = found.value();
                if version != LAYOUT {
                    return Err(format!(
                        "unsupported bud.redb layout {version} (expected {LAYOUT})"
                    )
                    .into());
                }
                return Ok(());
            }
        }
        Err(TableError::TableDoesNotExist(_)) => {}
        Err(e) => return Err(e.into()),
    }
    drop(read);
    let txn = begin_write(db)?;
    {
        let mut meta = txn.open_table(BUD_META)?;
        meta.insert(LAYOUT_KEY, LAYOUT)?;
        let _ = txn.open_table(BUD_BLOCKS)?;
    }
    txn.commit()?;
    Ok(())
}

fn read_bounds(db: &redb::Database) -> Result<(Option<u64>, Option<u64>)> {
    let txn = db.begin_read()?;
    let table = match txn.open_table(BUD_BLOCKS) {
        Ok(t) => t,
        Err(TableError::TableDoesNotExist(_)) => return Ok((None, None)),
        Err(e) => return Err(e.into()),
    };
    let first = table.first()?.map(|(k, _)| k.value());
    let last = table.last()?.map(|(k, _)| k.value());
    Ok((first, last))
}

fn encode_block(block: &BudBlock) -> Result<Vec<u8>> {
    let count = u32::try_from(block.budlets.len()).map_err(|_| "budlet count exceeds u32::MAX")?;
    let mut raw = Vec::with_capacity(APPHASH_DATA_LEN + 4 + block.budlets.len() * 64);
    raw.extend_from_slice(&block.app_data.encode());
    raw.extend_from_slice(&count.to_be_bytes());
    for budlet in &block.budlets {
        let encoded = budlet
            .serialize()
            .map_err(|e| format!("serializing budlet: {e}"))?;
        if raw.len().saturating_add(encoded.len()) > MAX_DECOMPRESSED_BYTES {
            return Err("BUD block payload exceeds maximum allowed size".into());
        }
        raw.extend_from_slice(&encoded);
    }
    let compressed = zstd::bulk::compress(&raw, ZSTD_LEVEL)?;
    Ok(compressed)
}

fn decode_block(compressed: &[u8]) -> Result<(AppHashData, Vec<OwnedBudlet>)> {
    let decoder = zstd::stream::read::Decoder::new(compressed)?;
    let mut raw = Vec::new();
    decoder
        .take((MAX_DECOMPRESSED_BYTES as u64) + 1)
        .read_to_end(&mut raw)?;
    if raw.len() > MAX_DECOMPRESSED_BYTES {
        return Err("decompressed BUD block exceeds maximum allowed size".into());
    }
    if raw.len() < APPHASH_DATA_LEN + 4 {
        return Err("truncated BUD block payload".into());
    }
    let header: &[u8; APPHASH_DATA_LEN] = raw[..APPHASH_DATA_LEN]
        .try_into()
        .expect("APPHASH_DATA_LEN bytes");
    let app_data =
        AppHashData::decode(header).map_err(|e| format!("invalid AppHashData in bud.redb: {e}"))?;
    let count = u32::from_be_bytes(
        raw[APPHASH_DATA_LEN..APPHASH_DATA_LEN + 4]
            .try_into()
            .expect("4 bytes"),
    ) as usize;
    let mut rest = &raw[APPHASH_DATA_LEN + 4..];
    // Cap initial preallocation by remaining bytes (each budlet is at least 21 bytes).
    let mut budlets = Vec::with_capacity(count.min(rest.len() / 21));
    for _ in 0..count {
        let (budlet, next) = OwnedBudlet::decode_prefix(rest)
            .map_err(|e| format!("invalid budlet in bud.redb: {e}"))?;
        budlets.push(budlet);
        rest = next;
    }
    if !rest.is_empty() {
        return Err("trailing bytes in BUD block payload".into());
    }
    Ok((app_data, budlets))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axion_bud::Budlet;

    fn sample_block(height: u64, keys: &[(&[u8], &[u8])]) -> Arc<BudBlock> {
        let budlets: Vec<OwnedBudlet> = keys
            .iter()
            .map(|(k, v)| OwnedBudlet {
                key: k.to_vec(),
                value: v.to_vec(),
                previous: Vec::new(),
                not_modified_since: 0,
            })
            .collect();
        let tree = BudTree::from_owned(&budlets).unwrap();
        let app_data = AppHashData {
            chain_id: 713715,
            height,
            block_hash: [height as u8; 32],
            state_hash: [0x22; 32],
            bud_hash: tree.bud_hash(),
            receipt_hash: [0x44; 32],
            previous: [0x55; 32],
        };
        Arc::new(BudBlock {
            app_data,
            budlets,
            tree,
        })
    }

    #[test]
    fn round_trip_and_proof_verification_across_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let block1 = sample_block(1, &[(b"a", &[0, 1]), (b"b", &[0, 2]), (b"c", &[])]);
        let block2 = sample_block(2, &[]);

        {
            let store = BudStore::open(dir.path()).unwrap();
            assert_eq!(store.first(), None);
            assert_eq!(store.last(), None);
            store.record(&[block1.clone(), block2.clone()], 1).unwrap();
            store.sync().unwrap();
            assert_eq!(store.first(), Some(1));
            assert_eq!(store.last(), Some(2));
        }

        let reopened = BudStore::open(dir.path()).unwrap();
        assert_eq!(reopened.first(), Some(1));
        assert_eq!(reopened.last(), Some(2));

        let loaded1 = reopened.load(1).unwrap().unwrap();
        assert_eq!(loaded1.app_data, block1.app_data);
        assert_eq!(loaded1.budlets, block1.budlets);
        assert_eq!(loaded1.tree.bud_hash(), block1.tree.bud_hash());

        let sp = reopened.state_proof(1, b"b").unwrap().unwrap();
        assert!(sp.verify(&block1.app_data.hash(), 713715));
        assert_eq!(sp.value_at(1), Some(&[0, 2][..]));
        assert_eq!(reopened.state_proof(1, b"missing").unwrap(), None);

        let loaded2 = reopened.load(2).unwrap().unwrap();
        assert!(loaded2.budlets.is_empty());
        assert_eq!(
            loaded2.tree.bud_hash(),
            axion_bud::bud_hash(&[] as &[Budlet<'_>]).unwrap()
        );
        assert!(reopened.load(99).unwrap().is_none());
    }

    #[test]
    fn bounded_pruning_drops_at_most_prune_per_road() {
        let dir = tempfile::tempdir().unwrap();
        let store = BudStore::open(dir.path()).unwrap();

        let initial: Vec<_> = (1..=10)
            .map(|h| sample_block(h, &[(b"k", &[0, h as u8])]))
            .collect();
        store.record(&initial, 1).unwrap();
        assert_eq!(store.first(), Some(1));
        assert_eq!(store.last(), Some(10));

        // Recording 1 road with keep_from = 9 drops at most PRUNE_PER_ROAD (4) roads: 1..=4.
        store
            .record(&[sample_block(11, &[(b"k", &[0, 11])])], 9)
            .unwrap();
        assert_eq!(store.first(), Some(1 + PRUNE_PER_ROAD));
        assert_eq!(store.last(), Some(11));
        assert!(store.load(1).unwrap().is_none());
        assert!(store.load(1 + PRUNE_PER_ROAD).unwrap().is_some());

        // Recording 1 more road with keep_from = 9 drops roads 5..=8.
        store
            .record(&[sample_block(12, &[(b"k", &[0, 12])])], 9)
            .unwrap();
        assert_eq!(store.first(), Some(9));
        assert_eq!(store.last(), Some(12));
    }

    #[test]
    fn detects_bud_hash_mismatch_on_load() {
        let dir = tempfile::tempdir().unwrap();
        let store = BudStore::open(dir.path()).unwrap();
        let mut block = (*sample_block(5, &[(b"k", &[0, 1])])).clone();
        block.app_data.bud_hash[0] ^= 0xff;
        store.record(&[Arc::new(block)], 1).unwrap();
        let err = store.load(5).unwrap_err();
        assert!(err.to_string().contains("BUD hash mismatch"));
    }
}
