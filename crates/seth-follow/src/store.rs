//! The follower's state on disk, in a redb database: the FlatKV rows, their
//! lattice hash, the tip and the hashes of executed roads no AppQC has
//! checked yet. A save writes only the rows changed since the previous one,
//! in one transaction, so a crash leaves the previous save whole. Between
//! saves the state reads its rows from the last one and keeps only the
//! changed rows in memory.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use redb::{
    ReadOnlyTable, ReadTransaction, ReadableDatabase, ReadableTable, ReadableTableMetadata,
    TableDefinition, TableError,
};
use seth_executor::{FlatState, Row, Rows};
use seth_giga::block::Tip;
use seth_lthash::LtHash;
use seth_state_layout::flat::Database;

use crate::Computed;

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// Physical key to the database byte followed by the stored value.
const ROWS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("rows");
const META: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");
/// Road to its app, state, BUD and receipt hashes.
const UNCHECKED: TableDefinition<u64, &[u8]> = TableDefinition::new("unchecked");

/// A saved follower: the next road, the last checked road, the tip, the
/// unchecked roads' hashes and the state.
pub type Saved = (u64, u64, Tip, BTreeMap<u64, Computed>, FlatState);

pub struct Store(redb::Database);

impl Store {
    pub fn open(dir: &Path) -> Result<Self> {
        Ok(Self(redb::Database::create(dir.join("state.redb"))?))
    }

    /// Writes the rows `state` changed, replaces the tip and the unchecked
    /// roads, and moves `state` onto what it saved.
    pub fn save<'a>(
        &self,
        (next, checked, tip): (u64, u64, &Tip),
        unchecked: impl Iterator<Item = (&'a u64, &'a Computed)>,
        state: &mut FlatState,
    ) -> Result<()> {
        let txn = self.0.begin_write()?;
        {
            let mut rows = txn.open_table(ROWS)?;
            let mut row = Vec::new();
            for (key, stored) in state.changes() {
                match stored {
                    Some((database, value)) => {
                        row.clear();
                        row.push(database_byte(*database));
                        row.extend_from_slice(value);
                        rows.insert(key, row.as_slice())?;
                    }
                    None => {
                        rows.remove(key)?;
                    }
                }
            }
            txn.delete_table(UNCHECKED)?;
            let mut table = txn.open_table(UNCHECKED)?;
            for (road, c) in unchecked {
                table.insert(
                    road,
                    [c.app, c.state, c.bud, c.receipts].concat().as_slice(),
                )?;
            }
            let mut meta = txn.open_table(META)?;
            put_tip(&mut meta, (next, checked, tip), state.lattice())?;
        }
        txn.commit()?;
        state.rebase(snapshot(&self.0.begin_read()?)?);
        Ok(())
    }

    /// Replaces every row with `rows`, in a transaction per batch. The store
    /// holds no state until [`Store::start_at`] saves a tip over them.
    pub fn import(&self, rows: impl Iterator<Item = Result<(Vec<u8>, Row)>>) -> Result<()> {
        let txn = self.0.begin_write()?;
        txn.delete_table(META)?;
        txn.delete_table(UNCHECKED)?;
        txn.delete_table(ROWS)?;
        txn.commit()?;
        let mut rows = rows.peekable();
        while rows.peek().is_some() {
            let txn = self.0.begin_write()?;
            {
                let mut table = txn.open_table(ROWS)?;
                let mut row = Vec::new();
                for item in rows.by_ref().take(IMPORT_BATCH) {
                    let (key, (database, value)) = item?;
                    row.clear();
                    row.push(database_byte(database));
                    row.extend_from_slice(&value);
                    table.insert(key.as_slice(), row.as_slice())?;
                }
            }
            txn.commit()?;
        }
        Ok(())
    }

    /// Saves the rows as they are as the checked state of `road`.
    pub fn start_at(&self, road: u64, tip: &Tip, lattice: &LtHash) -> Result<()> {
        let next = road.checked_add(1).ok_or("road out of range")?;
        let txn = self.0.begin_write()?;
        {
            txn.open_table(UNCHECKED)?;
            put_tip(&mut txn.open_table(META)?, (next, road, tip), lattice)?;
        }
        Ok(txn.commit()?)
    }

    /// Whether a tip was saved, even one that no longer loads. Rows without
    /// one are an import that did not finish.
    pub fn has_tip(&self) -> Result<bool> {
        match self.0.begin_read()?.open_table(META) {
            Ok(_) => Ok(true),
            Err(TableError::TableDoesNotExist(_)) => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    /// The last save, or `None` if nothing was saved yet.
    pub fn load(&self) -> Result<Option<Saved>> {
        let txn = self.0.begin_read()?;
        let meta = match txn.open_table(META) {
            Ok(meta) => meta,
            Err(TableError::TableDoesNotExist(_)) => {
                return match txn.open_table(ROWS) {
                    Ok(rows) if !rows.is_empty()? => {
                        Err("rows without a tip: an import did not finish".into())
                    }
                    Ok(_) | Err(TableError::TableDoesNotExist(_)) => Ok(None),
                    Err(e) => Err(e.into()),
                };
            }
            Err(e) => return Err(e.into()),
        };
        let get = |name: &str| -> Result<Vec<u8>> {
            let value = meta.get(name)?.ok_or(format!("no {name} saved"))?;
            Ok(value.value().to_vec())
        };
        let next = u64::from_be_bytes(array(&get("next")?)?);
        let checked = u64::from_be_bytes(array(&get("checked")?)?);
        if checked >= next {
            return Err(format!("checked road {checked} not below road {next}").into());
        }
        let [app_hash, legacy_hash, block_hash] = hashes(&get("tip")?)?;
        let tip = Tip {
            app_hash,
            legacy_hash,
            block_hash,
        };
        let mut computed = BTreeMap::new();
        for row in txn.open_table(UNCHECKED)?.iter()? {
            let (road, value) = row?;
            let road = road.value();
            if road <= checked || road >= next {
                return Err(format!("unchecked road {road} out of range").into());
            }
            let [app, state, bud, receipts] = hashes(value.value())?;
            computed.insert(
                road,
                Computed {
                    app,
                    state,
                    bud,
                    receipts,
                },
            );
        }
        let lattice = LtHash::from_bytes(&array(&get("lattice")?)?);
        let state = FlatState::over(snapshot(&txn)?, lattice);
        Ok(Some((next, checked, tip, computed, state)))
    }
}

/// Rows imported per transaction.
const IMPORT_BATCH: usize = 100_000;

fn put_tip(
    meta: &mut redb::Table<&str, &[u8]>,
    (next, checked, tip): (u64, u64, &Tip),
    lattice: &LtHash,
) -> Result<()> {
    meta.insert("next", next.to_be_bytes().as_slice())?;
    meta.insert("checked", checked.to_be_bytes().as_slice())?;
    let tip = [tip.app_hash, tip.legacy_hash, tip.block_hash].concat();
    meta.insert("tip", tip.as_slice())?;
    meta.insert("lattice", lattice.to_bytes().as_slice())?;
    Ok(())
}

const READ: &str = "reading the state database";

/// The rows as of one save. A read that fails panics: execution cannot go
/// on without the row, and the save it would build on stays whole.
struct Snapshot(ReadOnlyTable<&'static [u8], &'static [u8]>);

fn snapshot(txn: &ReadTransaction) -> Result<Arc<dyn Rows>> {
    Ok(Arc::new(Snapshot(txn.open_table(ROWS)?)))
}

impl Rows for Snapshot {
    fn get(&self, key: &[u8]) -> Option<Row> {
        let row = self.0.get(key).expect(READ)?;
        Some(decode(row.value()).expect(READ))
    }

    fn prefixed(&self, prefix: &[u8]) -> Vec<(Vec<u8>, Row)> {
        let rows = self.0.range(prefix..).expect(READ).map(|r| r.expect(READ));
        rows.take_while(|(key, _)| key.value().starts_with(prefix))
            .map(|(key, row)| (key.value().to_vec(), decode(row.value()).expect(READ)))
            .collect()
    }
}

fn decode(row: &[u8]) -> Result<Row> {
    let (&database, value) = row.split_first().ok_or("empty row")?;
    let database = match database {
        0 => Database::Account,
        1 => Database::Code,
        2 => Database::Storage,
        3 => Database::Misc,
        _ => return Err("unknown database".into()),
    };
    Ok((database, value.to_vec()))
}

fn database_byte(database: Database) -> u8 {
    match database {
        Database::Account => 0,
        Database::Code => 1,
        Database::Storage => 2,
        Database::Misc => 3,
    }
}

fn array<const N: usize>(bytes: &[u8]) -> Result<[u8; N]> {
    Ok(bytes
        .try_into()
        .map_err(|_| format!("{} bytes, want {N}", bytes.len()))?)
}

fn hashes<const N: usize>(bytes: &[u8]) -> Result<[[u8; 32]; N]> {
    if bytes.len() != 32 * N {
        return Err(format!("{} bytes, want {}", bytes.len(), 32 * N).into());
    }
    Ok(std::array::from_fn(|i| {
        bytes[32 * i..][..32].try_into().unwrap()
    }))
}
