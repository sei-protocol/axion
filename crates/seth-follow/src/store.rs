//! The follower's state on disk, in a redb database: the FlatKV rows, the tip
//! and the hashes of executed roads no AppQC has checked yet. A save writes
//! only the rows changed since the previous one, in one transaction, so a
//! crash leaves the previous save whole.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use redb::{ReadableDatabase, ReadableTable, TableDefinition, TableError};
use seth_executor::FlatState;
use seth_giga::block::Tip;
use seth_state_layout::flat::{Database, Entries};

use crate::Computed;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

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

    /// Writes the rows in `dirty` as they are in `entries`, and replaces the
    /// tip and the unchecked roads.
    pub fn save<'a>(
        &self,
        (next, checked, tip): (u64, u64, &Tip),
        unchecked: impl Iterator<Item = (&'a u64, &'a Computed)>,
        entries: &Entries,
        dirty: &BTreeSet<Vec<u8>>,
    ) -> Result<()> {
        let txn = self.0.begin_write()?;
        {
            let mut rows = txn.open_table(ROWS)?;
            let mut row = Vec::new();
            for key in dirty {
                match entries.get(key) {
                    Some((database, value)) => {
                        row.clear();
                        row.push(database_byte(*database));
                        row.extend_from_slice(value);
                        rows.insert(key.as_slice(), row.as_slice())?;
                    }
                    None => {
                        rows.remove(key.as_slice())?;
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
            meta.insert("next", next.to_be_bytes().as_slice())?;
            meta.insert("checked", checked.to_be_bytes().as_slice())?;
            let tip = [tip.app_hash, tip.legacy_hash, tip.block_hash].concat();
            meta.insert("tip", tip.as_slice())?;
        }
        Ok(txn.commit()?)
    }

    /// The last save, or `None` if nothing was saved yet.
    pub fn load(&self) -> Result<Option<Saved>> {
        let txn = self.0.begin_read()?;
        let meta = match txn.open_table(META) {
            Ok(meta) => meta,
            Err(TableError::TableDoesNotExist(_)) => return Ok(None),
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
        let mut entries = Entries::new();
        for row in txn.open_table(ROWS)?.iter()? {
            let (key, value) = row?;
            let (&database, value) = value.value().split_first().ok_or("empty row")?;
            let database = match database {
                0 => Database::Account,
                1 => Database::Code,
                2 => Database::Storage,
                3 => Database::Misc,
                _ => return Err("unknown database".into()),
            };
            entries.insert(key.value().to_vec(), (database, value.to_vec()));
        }
        let state = FlatState::from_entries(entries);
        Ok(Some((next, checked, tip, computed, state)))
    }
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
