//! The follower's state on disk, in a redb database: the FlatKV rows, their
//! lattice hash, the tip and the hashes of executed roads no AppQC has
//! checked yet. A save writes only the rows changed since the previous one,
//! in one transaction, so a crash leaves the previous save whole. Between
//! saves the state reads its rows from the last one and keeps only the
//! changed rows in memory. An import builds a database of its own and
//! replaces the empty one only once it is whole.
//!
//! The roads recorded for the RPC live in a second database, so recording
//! one never waits for a save to finish.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::path::Path;
use std::sync::Arc;

use redb::{
    Durability, ReadOnlyTable, ReadTransaction, ReadableDatabase, ReadableTable,
    ReadableTableMetadata, TableDefinition, TableError, TableHandle, UntypedTableHandle,
};
use seth_executor::{FlatState, Row, Rows};
use seth_giga::apphash::Hash;
use seth_giga::block::Tip;
use seth_lthash::LtHash;
use seth_state_layout::flat::Database;

use crate::history::{self, Road};
use crate::storage::{crash, History, Result, Retention, Saved, Split, State};
use crate::Computed;

/// Physical key to the database byte followed by the stored value.
const ROWS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("rows");
const META: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");
/// Road to its app, state, BUD and receipt hashes.
const UNCHECKED: TableDefinition<u64, &[u8]> = TableDefinition::new("unchecked");
/// Road to its encoded [`Road`].
const ROADS: TableDefinition<u64, &[u8]> = TableDefinition::new("roads");
/// Block hash to its road.
const BLOCK_HASHES: TableDefinition<&[u8], u64> = TableDefinition::new("block_hashes");
/// Transaction hash to its road and its index there, as an earlier
/// follower indexed them.
const TXS: TableDefinition<&[u8], (u64, u32)> = TableDefinition::new("txs");
/// Road number to the hashes of its transactions, in order.
const ROAD_TXS: TableDefinition<u64, &[u8]> = TableDefinition::new("road_txs");
/// Index tables are named this and the first road they hold. Each maps the
/// first 8 bytes of a transaction hash and a road holding a transaction
/// with that prefix; `ROAD_TXS` tells which of the road's transactions it is.
const TX_INDEX: &str = "tx_index_";
/// Index tables a pruned history spans: a lookup probes each, and pruning
/// drops a table once all its roads are pruned rather than deleting keys.
const INDEX_TABLES: u64 = 8;
/// The road below which every recorded road's transactions are indexed.
const TX_INDEXED: TableDefinition<(), u64> = TableDefinition::new("tx_indexed");
/// Index keys written per transaction when indexing roads on opening.
const INDEX_BATCH: usize = 1 << 20;

pub(crate) const FILE: &str = "state.redb";
const HISTORY: &str = "history.redb";
const IMPORTING: &str = "importing.redb";
const IMPORTING_HISTORY: &str = "importing-history.redb";

/// The rows, tip and unchecked roads.
pub struct RedbState(redb::Database);

/// The roads recorded for the RPC, with their transactions indexed by hash.
pub struct RedbHistory {
    db: redb::Database,
    /// Roads an index table holds.
    span: u64,
}

pub type RedbStore = Split<RedbState, RedbHistory>;

impl RedbHistory {
    pub fn open(dir: &Path, keep: Retention) -> Result<Self> {
        Self::new(create_history(&dir.join(HISTORY))?, keep)
    }

    fn new(db: redb::Database, keep: Retention) -> Result<Self> {
        index_old_roads(&db)?;
        retain(&db, keep)?;
        let span = keep.roads.div_ceil(INDEX_TABLES);
        index_txs(&db, span, INDEX_BATCH)?;
        Ok(Self { db, span })
    }
}

/// The history's page cache. It serves only RPC lookups of old roads, so it
/// needs far less than redb's 1 GiB default.
const HISTORY_CACHE: usize = 256 << 20;

fn create_history(path: &Path) -> Result<redb::Database> {
    Ok(redb::Builder::new()
        .set_cache_size(HISTORY_CACHE)
        .create(path)?)
}

/// Whether `dir` holds an import that did not finish.
pub(crate) fn importing(dir: &Path) -> bool {
    [IMPORTING, IMPORTING_HISTORY]
        .iter()
        .any(|name| dir.join(name).exists())
}

impl RedbStore {
    pub fn open(dir: &Path, keep: Retention) -> Result<Self> {
        let state = redb::Database::create(dir.join(FILE))?;
        let history = create_history(&dir.join(HISTORY))?;
        move_old_history(&state, &history)?;
        Ok(Split(RedbState(state), RedbHistory::new(history, keep)?))
    }

    /// Builds a store for `dir` with `build`, in a file of its own, and
    /// moves it into place only if `build` succeeds. Whatever was there is
    /// replaced, so the caller checks first that it holds nothing.
    pub fn build(dir: &Path, build: impl FnOnce(&dyn State) -> Result<()>) -> Result<()> {
        let (path, history) = (dir.join(IMPORTING), dir.join(IMPORTING_HISTORY));
        for path in [&path, &history] {
            match fs::remove_file(path) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
                _ => {}
            }
        }
        let built = Split(
            RedbState(redb::Database::create(&path)?),
            RedbHistory::new(create_history(&history)?, Retention::ALL)?,
        );
        if let Err(e) = build(&built) {
            drop(built);
            let _ = fs::remove_file(&path);
            let _ = fs::remove_file(&history);
            return Err(e);
        }
        drop(built);
        crash::point("built");
        // The state goes last, and only once the history move is durable:
        // until it is in place, `importing` holds.
        fs::rename(&history, dir.join(HISTORY))?;
        File::open(dir)?.sync_all()?;
        crash::point("history");
        fs::rename(&path, dir.join(FILE))?;
        crash::point("moved");
        Ok(File::open(dir)?.sync_all()?)
    }
}

impl State for RedbState {
    fn load(&self) -> Result<Option<Saved>> {
        let txn = self.0.begin_read()?;
        let meta = match txn.open_table(META) {
            Ok(meta) if meta.get("next")?.is_some() => meta,
            Ok(_) | Err(TableError::TableDoesNotExist(_)) => {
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

    fn has_tip(&self) -> Result<bool> {
        match self.0.begin_read()?.open_table(META) {
            Ok(meta) => Ok(meta.get("next")?.is_some()),
            Err(TableError::TableDoesNotExist(_)) => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    fn check_committee(&self, committee: &[u8], fresh: bool) -> Result<()> {
        let txn = self.0.begin_write()?;
        {
            let mut meta = txn.open_table(META)?;
            if let Some(saved) = meta.get("committee")? {
                if saved.value() != committee {
                    return Err(
                        "the network's committee, first road, chain ID or gas limit \
                         differs from the one this state followed"
                            .into(),
                    );
                }
                return Ok(());
            }
            if !fresh {
                return Err("the state was saved without the committee it followed; \
                            import it again or start from an empty directory"
                    .into());
            }
            meta.insert("committee", committee)?;
        }
        Ok(txn.commit()?)
    }

    fn import(&self, rows: &mut dyn Iterator<Item = Result<(Vec<u8>, Row)>>) -> Result<()> {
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

    fn start_at(&self, road: u64, tip: &Tip, lattice: &LtHash) -> Result<()> {
        let next = road.checked_add(1).ok_or("road out of range")?;
        let txn = self.0.begin_write()?;
        {
            txn.open_table(UNCHECKED)?;
            let mut meta = txn.open_table(META)?;
            put_tip(&mut meta, (next, road, tip), lattice)?;
            meta.insert("imported", &tip.app_hash[..])?;
        }
        Ok(txn.commit()?)
    }

    fn imported(&self) -> Result<Option<Hash>> {
        let txn = self.0.begin_read()?;
        let meta = match txn.open_table(META) {
            Ok(meta) => meta,
            Err(TableError::TableDoesNotExist(_)) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let Some(hash) = meta.get("imported")? else {
            return Ok(None);
        };
        Ok(Some(
            hash.value()
                .try_into()
                .map_err(|_| "bad imported app hash")?,
        ))
    }

    fn write<'a>(
        &self,
        (next, checked, tip): (u64, u64, &Tip),
        unchecked: &mut dyn Iterator<Item = (&'a u64, &'a Computed)>,
        changes: &mut dyn Iterator<Item = (&'a [u8], Option<&'a Row>)>,
        lattice: &LtHash,
    ) -> Result<Arc<dyn Rows>> {
        let txn = self.0.begin_write()?;
        {
            let mut rows = txn.open_table(ROWS)?;
            let mut row = Vec::new();
            for (key, stored) in changes {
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
            put_tip(&mut meta, (next, checked, tip), lattice)?;
        }
        txn.commit()?;
        snapshot(&self.0.begin_read()?)
    }
}

impl History for RedbHistory {
    fn record(&self, roads: &[Road], keep_from: u64) -> Result<()> {
        let mut txn = self.db.begin_write()?;
        txn.set_durability(Durability::None)?;
        {
            let mut table = txn.open_table(ROADS)?;
            let mut hashes = txn.open_table(BLOCK_HASHES)?;
            let mut road_txs = txn.open_table(ROAD_TXS)?;
            let mut starts = index_starts(txn.list_tables()?);
            let mut keys = Vec::new();
            for road in roads {
                table.insert(road.number, history::encode(road).as_slice())?;
                hashes.insert(road.hash.as_slice(), road.number)?;
                let txs: Vec<u8> = road.receipts.iter().flat_map(|r| r.tx_hash).collect();
                road_txs.insert(road.number, txs.as_slice())?;
                let start = index_start(&mut starts, road.number, self.span);
                keys.extend(
                    road.receipts
                        .iter()
                        .map(|r| (start, prefix(&r.tx_hash), road.number)),
                );
            }
            write_index(&txn, keys)?;
            if let Some(last) = roads.iter().map(|road| road.number).max() {
                let mut indexed = txn.open_table(TX_INDEXED)?;
                let next = indexed.get(())?.map_or(0, |n| n.value()).max(last + 1);
                indexed.insert((), next)?;
            }
        }
        prune(&txn, keep_from)?;
        Ok(txn.commit()?)
    }

    fn road(&self, number: u64) -> Result<Option<Road>> {
        let txn = self.db.begin_read()?;
        let Some(roads) = open(&txn, ROADS)? else {
            return Ok(None);
        };
        let road = roads.get(number)?;
        road.map(|road| history::decode(road.value())).transpose()
    }

    fn road_by_hash(&self, hash: &[u8; 32]) -> Result<Option<Road>> {
        let txn = self.db.begin_read()?;
        let Some(hashes) = open(&txn, BLOCK_HASHES)? else {
            return Ok(None);
        };
        let Some(number) = hashes.get(hash.as_slice())? else {
            return Ok(None);
        };
        self.road(number.value())
    }

    fn first(&self) -> Result<Option<u64>> {
        let txn = self.db.begin_read()?;
        let Some(roads) = open(&txn, ROADS)? else {
            return Ok(None);
        };
        let first = roads.first()?.map(|(number, _)| number.value());
        Ok(first)
    }

    fn tx(&self, hash: &[u8; 32]) -> Result<Option<(Road, usize)>> {
        let txn = self.db.begin_read()?;
        let Some(road_txs) = open(&txn, ROAD_TXS)? else {
            return Ok(None);
        };
        let prefix = prefix(hash);
        // The latest road holding the transaction, as a later one replaces it.
        for start in index_starts(txn.list_tables()?).into_iter().rev() {
            let Some(index) = open(&txn, index_table(&index_name(start)))? else {
                continue;
            };
            for key in index.range((prefix, 0)..=(prefix, u64::MAX))?.rev() {
                let number = key?.0.value().1;
                // A pruned road keeps its keys until its whole table goes.
                let Some(hashes) = road_txs.get(number)? else {
                    continue;
                };
                let hashes = hashes.value();
                let Some(at) = hashes.as_chunks::<32>().0.iter().rposition(|h| h == hash) else {
                    continue;
                };
                let road = open(&txn, ROADS)?
                    .and_then(|roads| roads.get(number).transpose())
                    .transpose()?
                    .ok_or("indexed transaction without its road")?;
                return Ok(Some((history::decode(road.value())?, at)));
            }
        }
        Ok(None)
    }

    fn sync(&self) -> Result<()> {
        Ok(self.db.begin_write()?.commit()?)
    }
}

fn open<K: redb::Key + 'static, V: redb::Value + 'static>(
    txn: &ReadTransaction,
    table: TableDefinition<K, V>,
) -> Result<Option<ReadOnlyTable<K, V>>> {
    match txn.open_table(table) {
        Ok(table) => Ok(Some(table)),
        Err(TableError::TableDoesNotExist(_)) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Drops the recorded roads below `from`, their block hashes and their
/// transactions' index.
fn prune(txn: &redb::WriteTransaction, from: u64) -> Result<()> {
    let mut roads = txn.open_table(ROADS)?;
    let mut hashes = txn.open_table(BLOCK_HASHES)?;
    let mut road_txs = txn.open_table(ROAD_TXS)?;
    let old = roads
        .range(..from)?
        .map(|r| r.map(|(number, _)| number.value()));
    for number in old.collect::<std::result::Result<Vec<_>, _>>()? {
        let road = roads.remove(number)?.ok_or("road vanished while pruning")?;
        hashes.remove(history::hash_of(road.value())?.as_slice())?;
        road_txs.remove(number)?;
    }
    // A table goes once the next one starts at or below `from`.
    for pair in index_starts(txn.list_tables()?).windows(2) {
        if pair[1] <= from {
            txn.delete_table(index_table(&index_name(pair[0])))?;
        }
    }
    Ok(())
}

/// The key of a transaction hash in an index table.
fn prefix(hash: &[u8; 32]) -> u64 {
    u64::from_be_bytes(*hash.first_chunk().expect("a hash has 8 bytes"))
}

fn index_name(start: u64) -> String {
    format!("{TX_INDEX}{start}")
}

fn index_table(name: &str) -> TableDefinition<'_, (u64, u64), ()> {
    TableDefinition::new(name)
}

/// The first roads of the index tables, in order.
fn index_starts(tables: impl IntoIterator<Item = UntypedTableHandle>) -> Vec<u64> {
    let mut starts: Vec<u64> = tables
        .into_iter()
        .filter_map(|table| table.name().strip_prefix(TX_INDEX)?.parse().ok())
        .collect();
    starts.sort_unstable();
    starts
}

/// The first road of the index table for road `number`, adding a table once
/// the latest holds `span` roads.
fn index_start(starts: &mut Vec<u64>, number: u64, span: u64) -> u64 {
    let at = starts.partition_point(|&start| start <= number);
    match at.checked_sub(1).map(|i| starts[i]) {
        Some(start) if at < starts.len() || number - start < span => start,
        _ => {
            starts.insert(at, number);
            number
        }
    }
}

/// Writes index keys of (table start, prefix, road).
fn write_index(txn: &redb::WriteTransaction, mut keys: Vec<(u64, u64, u64)>) -> Result<()> {
    // In key order, so neighbouring keys share the pages they dirty.
    keys.sort_unstable();
    for table in keys.chunk_by(|a, b| a.0 == b.0) {
        let mut index = txn.open_table(index_table(&index_name(table[0].0)))?;
        for &(_, prefix, number) in table {
            index.insert((prefix, number), ())?;
        }
    }
    Ok(())
}

/// Indexes the transactions of roads recorded without index keys, as by a
/// follower without the index tables, committing about `batch` keys at a time.
fn index_txs(db: &redb::Database, span: u64, batch: usize) -> Result<()> {
    loop {
        let txn = db.begin_write()?;
        let from = txn
            .open_table(TX_INDEXED)?
            .get(())?
            .map_or(0, |n| n.value());
        let mut starts = index_starts(txn.list_tables()?);
        let mut keys = Vec::new();
        let mut next = None;
        for row in txn.open_table(ROAD_TXS)?.range(from..)? {
            let (number, hashes) = row?;
            let number = number.value();
            let start = index_start(&mut starts, number, span);
            let hashes = hashes.value();
            let hashes = hashes.as_chunks::<32>().0.iter();
            keys.extend(hashes.map(|hash| (start, prefix(hash), number)));
            next = Some(number + 1);
            if keys.len() >= batch {
                break;
            }
        }
        let Some(next) = next else {
            return Ok(());
        };
        write_index(&txn, keys)?;
        txn.open_table(TX_INDEXED)?.insert((), next)?;
        txn.commit()?;
    }
}

/// Drops the roads `keep` doesn't keep, or refuses them unless it prunes.
fn retain(db: &redb::Database, keep: Retention) -> Result<()> {
    let txn = db.begin_write()?;
    let span = {
        let roads = txn.open_table(ROADS)?;
        let first = roads.first()?.map(|(n, _)| n.value());
        let last = roads.last()?.map(|(n, _)| n.value());
        first.zip(last)
    };
    let Some((first, last)) = span else {
        return Ok(());
    };
    let from = (last + 1).saturating_sub(keep.roads);
    if first < from {
        if !keep.prune {
            return Err(format!(
                "the history holds roads {first} to {last}, more than the {} kept by \
                 default; pass --history ROADS|all to choose how many to keep",
                keep.roads
            )
            .into());
        }
        prune(&txn, from)?;
    }
    Ok(txn.commit()?)
}

/// Indexes the transactions of roads recorded with an index on disk by
/// road, and drops that index.
fn index_old_roads(db: &redb::Database) -> Result<()> {
    let txn = db.begin_write()?;
    let indexed_on_disk = txn.delete_table(TXS)?;
    if indexed_on_disk {
        txn.delete_table(ROAD_TXS)?;
        let roads = txn.open_table(ROADS)?;
        let mut road_txs = txn.open_table(ROAD_TXS)?;
        for row in roads.iter()? {
            let (number, road) = row?;
            let road = history::decode(road.value())?;
            let txs: Vec<u8> = road.receipts.iter().flat_map(|r| r.tx_hash).collect();
            road_txs.insert(number.value(), txs.as_slice())?;
        }
    }
    Ok(txn.commit()?)
}

/// Drops the roads that saves before the history had its own database
/// recorded beside the state.
/// Moves the roads an older follower recorded beside the state into
/// `history`. A crash partway leaves them in the state, to move again.
fn move_old_history(state: &redb::Database, history: &redb::Database) -> Result<()> {
    let read = state.begin_read()?;
    if open(&read, ROADS)?.is_none() {
        return Ok(());
    }
    let txn = history.begin_write()?;
    copy(&read, &txn, ROADS)?;
    copy(&read, &txn, BLOCK_HASHES)?;
    copy(&read, &txn, TXS)?;
    txn.commit()?;
    drop(read);
    let txn = state.begin_write()?;
    txn.delete_table(ROADS)?;
    txn.delete_table(BLOCK_HASHES)?;
    txn.delete_table(TXS)?;
    Ok(txn.commit()?)
}

fn copy<K: redb::Key + 'static, V: redb::Value + 'static>(
    from: &ReadTransaction,
    to: &redb::WriteTransaction,
    table: TableDefinition<K, V>,
) -> Result<()> {
    let Some(rows) = open(from, table)? else {
        return Ok(());
    };
    let mut out = to.open_table(table)?;
    for row in rows.iter()? {
        let (key, value) = row?;
        out.insert(key.value(), value.value())?;
    }
    Ok(())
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

    fn each(&self, f: seth_executor::Visit<'_>) -> std::result::Result<(), String> {
        for entry in self.0.iter().map_err(|e| e.to_string())? {
            let (key, row) = entry.map_err(|e| e.to_string())?;
            f(
                key.value(),
                &decode(row.value()).map_err(|e| e.to_string())?,
            )?;
        }
        Ok(())
    }
}

fn decode(row: &[u8]) -> Result<Row> {
    let (&database, value) = row.split_first().ok_or("empty row")?;
    Ok((database_of(database)?, value.to_vec()))
}

pub(crate) fn database_of(byte: u8) -> Result<Database> {
    Ok(match byte {
        0 => Database::Account,
        1 => Database::Code,
        2 => Database::Storage,
        3 => Database::Misc,
        _ => return Err("unknown database".into()),
    })
}

pub(crate) fn database_byte(database: Database) -> u8 {
    match database {
        Database::Account => 0,
        Database::Code => 1,
        Database::Storage => 2,
        Database::Misc => 3,
    }
}

pub(crate) fn array<const N: usize>(bytes: &[u8]) -> Result<[u8; N]> {
    Ok(bytes
        .try_into()
        .map_err(|_| format!("{} bytes, want {N}", bytes.len()))?)
}

pub(crate) fn hashes<const N: usize>(bytes: &[u8]) -> Result<[[u8; 32]; N]> {
    if bytes.len() != 32 * N {
        return Err(format!("{} bytes, want {}", bytes.len(), 32 * N).into());
    }
    Ok(std::array::from_fn(|i| {
        bytes[32 * i..][..32].try_into().unwrap()
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::history::tests::road;

    #[test]
    fn keeps_only_the_retained_roads_on_opening() {
        let dir = std::env::temp_dir().join(format!("seth-retain-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let roads: Vec<_> = (2..=5).map(road).collect();
        let history = RedbHistory::open(&dir, Retention::ALL).unwrap();
        history.record(&roads, 0).unwrap();
        drop(history);
        let keep = |prune| Retention { roads: 2, prune };
        let err = RedbHistory::open(&dir, keep(false)).err().unwrap();
        assert!(err.to_string().contains("roads 2 to 5"), "{err}");
        let history = RedbHistory::open(&dir, keep(true)).unwrap();
        for road in &roads {
            assert_eq!(
                history.road(road.number).unwrap().is_some(),
                road.number >= 4
            );
        }
        assert!(history.tx(&roads[1].receipts[0].tx_hash).unwrap().is_none());
        // Road 4's first transaction hash is road 5's second one.
        let (road, index) = history.tx(&roads[2].receipts[0].tx_hash).unwrap().unwrap();
        assert_eq!((road.number, index), (5, 1));
        drop(history);
        RedbHistory::open(&dir, keep(false)).unwrap();
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn indexes_transactions_on_disk_and_prunes_them_with_their_road() {
        let dir = std::env::temp_dir().join(format!("seth-tx-index-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mut roads: Vec<_> = (2..=4).map(road).collect();
        // Road 3's first transaction shares its index key with road 4's.
        roads[1].receipts[0].tx_hash[8..].fill(0xee);
        roads[2].receipts[0].tx_hash = roads[1].receipts[0].tx_hash;
        roads[2].receipts[0].tx_hash[31] = 0;
        // Two roads to a table.
        let keep = Retention {
            roads: 2 * INDEX_TABLES,
            prune: true,
        };
        let history = RedbHistory::open(&dir, keep).unwrap();
        history.record(&roads, 0).unwrap();
        for road in &roads[1..] {
            let (found, index) = history.tx(&road.receipts[0].tx_hash).unwrap().unwrap();
            assert_eq!((found.number, index), (road.number, 0));
        }
        let starts = || index_starts(history.db.begin_read().unwrap().list_tables().unwrap());
        assert_eq!(starts(), [2, 4]);
        // Road 2's keys stay in its table with road 3's, but no longer match.
        history.record(&[], 3).unwrap();
        assert!(history.tx(&roads[0].receipts[1].tx_hash).unwrap().is_none());
        assert_eq!(starts(), [2, 4]);
        history.record(&[], 4).unwrap();
        assert!(history.tx(&roads[1].receipts[0].tx_hash).unwrap().is_none());
        let (found, _) = history.tx(&roads[2].receipts[0].tx_hash).unwrap().unwrap();
        assert_eq!(found.number, 4);
        assert_eq!(starts(), [4]);
        let txn = history.db.begin_read().unwrap();
        let index = txn.open_table(index_table(&index_name(4))).unwrap();
        let keys: Vec<_> = index
            .iter()
            .unwrap()
            .map(|r| r.unwrap().0.value())
            .collect();
        let hashes = &roads[2].receipts;
        let mut expected: Vec<_> = hashes.iter().map(|r| (prefix(&r.tx_hash), 4)).collect();
        expected.sort_unstable();
        assert_eq!(keys, expected);
        drop((index, txn));
        // Roads recorded without index keys, as by an older follower, are
        // indexed on opening, here one road per commit.
        let record_unindexed = |db: &redb::Database, road: &Road| {
            let txn = db.begin_write().unwrap();
            let txs: Vec<u8> = road.receipts.iter().flat_map(|r| r.tx_hash).collect();
            let encoded = history::encode(road);
            txn.open_table(ROADS)
                .unwrap()
                .insert(road.number, encoded.as_slice())
                .unwrap();
            txn.open_table(ROAD_TXS)
                .unwrap()
                .insert(road.number, txs.as_slice())
                .unwrap();
            txn.commit().unwrap();
        };
        let txn = history.db.begin_write().unwrap();
        txn.delete_table(index_table(&index_name(4))).unwrap();
        txn.delete_table(TX_INDEXED).unwrap();
        txn.commit().unwrap();
        let (later, last) = (road(5), road(6));
        record_unindexed(&history.db, &later);
        index_txs(&history.db, keep.roads / INDEX_TABLES, 1).unwrap();
        for road in [&roads[2], &later] {
            let (found, _) = history.tx(&road.receipts[0].tx_hash).unwrap().unwrap();
            assert_eq!(found.number, road.number);
        }
        record_unindexed(&history.db, &last);
        drop(history);
        let history = RedbHistory::open(&dir, keep).unwrap();
        let (found, _) = history.tx(&last.receipts[0].tx_hash).unwrap().unwrap();
        assert_eq!(found.number, 6);
        drop(history);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn moves_roads_recorded_beside_the_state() {
        let dir = std::env::temp_dir().join(format!("seth-old-history-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let (state, history) = (dir.join(FILE), dir.join(HISTORY));
        let (state, history) = (
            redb::Database::create(state).unwrap(),
            redb::Database::create(history).unwrap(),
        );
        {
            let txn = state.begin_write().unwrap();
            txn.open_table(ROADS)
                .unwrap()
                .insert(7, b"road".as_slice())
                .unwrap();
            txn.open_table(BLOCK_HASHES)
                .unwrap()
                .insert([1; 32].as_slice(), 7)
                .unwrap();
            txn.open_table(TXS)
                .unwrap()
                .insert([2; 32].as_slice(), (7, 0))
                .unwrap();
            txn.commit().unwrap();
        }
        move_old_history(&state, &history).unwrap();
        let (state, history) = (state.begin_read().unwrap(), history.begin_read().unwrap());
        assert!(open(&state, ROADS).unwrap().is_none());
        let roads = open(&history, ROADS).unwrap().unwrap();
        assert_eq!(roads.get(7).unwrap().unwrap().value(), b"road");
        let hashes = open(&history, BLOCK_HASHES).unwrap().unwrap();
        assert_eq!(hashes.get([1; 32].as_slice()).unwrap().unwrap().value(), 7);
        let txs = open(&history, TXS).unwrap().unwrap();
        assert_eq!(
            txs.get([2; 32].as_slice()).unwrap().unwrap().value(),
            (7, 0)
        );
        drop((state, history));
        fs::remove_dir_all(&dir).unwrap();
    }
}
