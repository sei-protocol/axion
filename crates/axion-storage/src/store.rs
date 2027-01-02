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

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::hash::{BuildHasher, RandomState};
use std::io::{Error, ErrorKind};
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex, PoisonError, RwLock, Weak};
use std::time::{Duration, Instant};

use axion_engine::StateReadError;
use axion_flat_state::{FlatState, Layer, Row, Rows, SharedRow, Visit, VisitError};
use axion_giga::apphash::Hash;
use axion_giga::block::Tip;
use axion_lthash::LtHash;
use axion_state_layout::flat::Database;
use redb::{
    Durability, ReadOnlyTable, ReadTransaction, ReadableDatabase, ReadableTable,
    ReadableTableMetadata, TableDefinition, TableError, TableHandle, UntypedTableHandle,
};

use crate::history::{self, Road};
use crate::metrics::METRICS;
use crate::storage::{
    crash, valid_row_length, History, Result, Retention, SaveValue, Saved, Split, State, OLD_TIP,
    OTHER_NETWORK,
};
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
/// Index tables are named this, the first road they hold and, unless an
/// older follower made them, the road they end before. Each maps the first
/// 8 bytes of a transaction hash and a road holding a transaction with that
/// prefix; `ROAD_TXS` tells which of the road's transactions it is.
const TX_INDEX: &str = "tx_index_";
/// Index tables a pruned history spans at least: pruning drops a table once
/// all its roads are pruned rather than deleting keys, so no table holds more
/// than this share of the kept roads.
const INDEX_TABLES: u64 = 8;
/// Roads a new index table holds at most. A commit's keys land at random in
/// its table, so a small table keeps the pages a commit rewrites few.
const TABLE_ROADS: u64 = 16;
/// Index tables of one tier merged into one table of the next, in key order,
/// once all their roads are recorded: two tiers keep the tables a lookup
/// probes few.
const FANOUT: u64 = 64;

/// The most roads a history keeps without merging: its largest tier,
/// `INDEX_TABLES` times smaller, stays below the first merged one.
pub const UNMERGED_ROADS: u64 = (TABLE_ROADS * FANOUT - 1) * INDEX_TABLES;

/// Index keys each merge in progress copies at least per step, a few
/// milliseconds' work.
const MERGE_STEP: u64 = 1 << 12;
/// Index keys of the tables finished merges hold that each step drops, past
/// its first table: dropping a table frees all its pages, so dropping a large
/// tier's at once stalls recording for seconds.
const MERGED_DROP: u64 = 1 << 21;
/// A merge paces itself to finish this part of its tier's roads before the
/// next of its tier is due, copying no more per road than that needs, so
/// idle steps' copying is not done again on busy ones.
const MERGE_SLACK: u64 = 4;
/// Times its keys over the roads of its tier a merge copies per road at most,
/// however late, so a step's work has a ceiling: what a merge started on
/// time needs to finish within half its tier.
const MERGE_PACE: u64 = 2;
/// How often a merge finishing late is warned of at most.
const LATE_WARN_EVERY: Duration = Duration::from_secs(60);
/// Tier to the first and end road of the index table its merge in progress
/// builds. The merge fills that table in key order across commits, so its
/// last key is how far it got; lookups skip it and read the tables it merges
/// until it is done.
const TX_MERGES: TableDefinition<u64, (u64, u64)> = TableDefinition::new("tx_merges");
/// The road below which every recorded road's transactions are indexed.
const TX_INDEXED: TableDefinition<(), u64> = TableDefinition::new("tx_indexed");
/// The layout of the history's tables, under the key `layout`.
const HISTORY_META: TableDefinition<&str, u64> = TableDefinition::new("history_meta");
/// The history layout this follower writes and reads. A follower refuses a
/// history of a layout it does not know rather than misread it.
const LAYOUT: u64 = 1;
/// Index keys written per transaction when indexing roads on opening.
const INDEX_BATCH: usize = 1 << 20;
/// Roads before the kept ones each recorded road drops at most, so a history
/// found holding more roads than kept shrinks over the next roads rather than
/// in one long commit when it opens.
const PRUNE_PER_ROAD: u64 = 4;
/// How often a repair of a database left open by a crash is logged at most.
const REPAIR_LOG_EVERY: Duration = Duration::from_secs(10);

pub(crate) const FILE: &str = "state.redb";
pub(crate) const HISTORY: &str = "history.redb";
pub(crate) const HISTORY_INDEX: &str = "history-index.redb";
pub(crate) const IMPORTING: &str = "importing.redb";
pub(crate) const IMPORTING_HISTORY: &str = "importing-history.redb";
pub(crate) const IMPORTING_HISTORY_INDEX: &str = "importing-history-index.redb";

/// The rows, tip and unchecked roads, and the latest snapshot of the rows.
pub struct RedbState(redb::Database, Mutex<Weak<Cached>>);

/// The roads recorded for the RPC, with their transactions indexed by hash.
pub struct RedbHistory {
    db: redb::Database,
    /// The index of the roads' transactions by hash, written apart from the
    /// roads so indexing and merging never hold up recording.
    index: redb::Database,
    /// Roads a new index table holds.
    span: u64,
    /// Roads an index table of each tier merges.
    tiers: Vec<u64>,
    /// Index keys each merge in progress copies at least per step.
    step: u64,
    /// Index keys of finished merges' tables each step drops past its first.
    drop_keys: u64,
    /// The first road the history held when it last made its roads durable,
    /// the furthest pruning the index may go: a crash brings back roads
    /// pruned since.
    durable_first: Mutex<Option<u64>>,
    /// The first road the history holds, kept as its commits change it:
    /// reading it from the roads loads the whole of that road.
    first: Mutex<Option<u64>>,
    /// Held to record, so that `first` follows the commits in their order.
    recording: Mutex<()>,
}

pub type RedbStore = Split<RedbState, RedbHistory>;

#[cfg(feature = "fuzzing")]
fn memory_database() -> Result<redb::Database> {
    Ok(redb::Builder::new().create_with_backend(redb::backends::InMemoryBackend::new())?)
}

impl RedbHistory {
    pub fn open(dir: &Path, keep: Retention) -> Result<Self> {
        let db = create_history(&dir.join(HISTORY), keep)?;
        Self::new(db, create_history(&dir.join(HISTORY_INDEX), keep)?, keep)
    }

    fn new(db: redb::Database, index: redb::Database, keep: Retention) -> Result<Self> {
        index_old_roads(&db)?;
        retain(&db, keep)?;
        drop_merge_leftovers(&db)?;
        move_index(&db, &index)?;
        let largest = keep.roads.div_ceil(INDEX_TABLES);
        let span = largest.clamp(1, TABLE_ROADS);
        let tiers = tiers(span, largest);
        let first_tier = tiers.first().copied().unwrap_or(span);
        index_txs(&db, &index, span, first_tier, INDEX_BATCH)?;
        let first = first_road(&db.begin_read()?)?;
        Ok(Self {
            db,
            index,
            span,
            tiers,
            step: MERGE_STEP,
            drop_keys: MERGED_DROP,
            durable_first: Mutex::new(first),
            first: Mutex::new(first),
            recording: Mutex::default(),
        })
    }
}

/// Roads an index table of each tier merges, `FANOUT` times the last up to
/// the `largest`, so no tier holds more than about `FANOUT` tables.
fn tiers(span: u64, largest: u64) -> Vec<u64> {
    std::iter::successors(span.checked_mul(FANOUT), |t| t.checked_mul(FANOUT))
        .take_while(|&tier| tier <= largest)
        .collect()
}

/// The history's page cache, a quarter of redb's default: only RPC lookups
/// of old roads read the history.
const HISTORY_CACHE: usize = 256 << 20;

/// Opens the history at `path`, first deleting it for `--history none`,
/// which keeps none of it: that takes no time however long it is.
fn create_history(path: &Path, keep: Retention) -> Result<redb::Database> {
    if keep.keeps_none() {
        match fs::remove_file(path) {
            Ok(()) => {
                tracing::info!(path = %path.display(), "deleted the history, as --history none keeps none")
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    let db = create_db(path, Some(HISTORY_CACHE))?;
    // Before anything writes to it, so a refusal changes nothing.
    check_layout(&db)?;
    Ok(db)
}

/// Opens or creates the database at `path`, with a page cache of `cache`
/// bytes or redb's default, logging how long that took and how far a repair
/// after a crash has got.
fn create_db(path: &Path, cache: Option<usize>) -> Result<redb::Database> {
    let started = Instant::now();
    let mut builder = redb::Builder::new();
    if let Some(bytes) = cache {
        builder.set_cache_size(bytes);
    }
    if let Some(log) = repair_log(path) {
        builder.set_repair_callback(log);
    }
    let db = builder.create(path)?;
    // Saves the allocator state at once, so a crash before the next durable
    // commit, or after one by an older binary, needs no full repair either.
    begin_write(&db)?.commit()?;
    let took = started.elapsed();
    tracing::info!(path = %path.display(), ?took, "opened the database");
    Ok(db)
}

/// Begins a write whose commit, when durable, also saves redb's allocator
/// state, so reopening after a crash loads it rather than walking the whole
/// file to rebuild it. A durable commit without it drops the saved state.
fn begin_write(db: &redb::Database) -> Result<redb::WriteTransaction> {
    let mut txn = db.begin_write()?;
    txn.set_quick_repair(true);
    Ok(txn)
}

/// Logs how far a repair of the database at `path` has got, if it holds
/// one. redb also runs its repair over a file it has just created, which
/// is no repair worth logging.
fn repair_log(path: &Path) -> Option<impl Fn(&mut redb::RepairSession) + 'static> {
    if !fs::metadata(path).is_ok_and(|file| file.len() > 0) {
        return None;
    }
    let shown = path.display().to_string();
    let logged = Mutex::new(None::<Instant>);
    Some(move |session: &mut redb::RepairSession| {
        let mut logged = logged.lock().unwrap_or_else(PoisonError::into_inner);
        if logged.is_none() {
            METRICS.repairs.fetch_add(1, Relaxed);
        }
        if logged.is_none_or(|at| at.elapsed() >= REPAIR_LOG_EVERY) {
            let done = format!("{:.0}%", session.progress() * 100.0);
            tracing::info!(path = %shown, done, "repairing the database after a crash");
            *logged = Some(Instant::now());
        }
    })
}

/// Whether `dir` holds an import that did not finish.
pub(crate) fn importing(dir: &Path) -> bool {
    [IMPORTING, IMPORTING_HISTORY, IMPORTING_HISTORY_INDEX]
        .iter()
        .any(|name| dir.join(name).exists())
}

impl RedbStore {
    #[cfg(feature = "fuzzing")]
    pub(crate) fn open_memory(keep: Retention) -> Result<Self> {
        Ok(Split(
            RedbState::new(memory_database()?),
            RedbHistory::new(memory_database()?, memory_database()?, keep)?,
        ))
    }

    pub fn open(dir: &Path, keep: Retention) -> Result<Self> {
        let state = create_db(&dir.join(FILE), None)?;
        let history = create_history(&dir.join(HISTORY), keep)?;
        move_old_history(&state, &history, keep)?;
        let index = create_history(&dir.join(HISTORY_INDEX), keep)?;
        Ok(Split(
            RedbState::new(state),
            RedbHistory::new(history, index, keep)?,
        ))
    }

    /// Builds a store for `dir` with `build`, in a file of its own, and
    /// moves it into place only if `build` succeeds. Whatever was there is
    /// replaced, so the caller checks first that it holds nothing.
    pub fn build(dir: &Path, build: impl FnOnce(&dyn State) -> Result<()>) -> Result<()> {
        let (path, history) = (dir.join(IMPORTING), dir.join(IMPORTING_HISTORY));
        let index = dir.join(IMPORTING_HISTORY_INDEX);
        for path in [&path, &history, &index] {
            match fs::remove_file(path) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
                _ => {}
            }
        }
        let built = Split(
            RedbState::new(redb::Database::create(&path)?),
            RedbHistory::new(
                create_history(&history, Retention::ALL)?,
                create_history(&index, Retention::ALL)?,
                Retention::ALL,
            )?,
        );
        if let Err(e) = build(&built) {
            drop(built);
            let _ = fs::remove_file(&path);
            let _ = fs::remove_file(&history);
            let _ = fs::remove_file(&index);
            return Err(e);
        }
        drop(built);
        crash::point("built");
        // The state goes last, and only once the history move is durable:
        // until it is in place, `importing` holds.
        fs::rename(&index, dir.join(HISTORY_INDEX))?;
        fs::rename(&history, dir.join(HISTORY))?;
        File::open(dir)?.sync_all()?;
        crash::point("history");
        fs::rename(&path, dir.join(FILE))?;
        crash::point("moved");
        Ok(File::open(dir)?.sync_all()?)
    }
}

impl RedbState {
    fn new(db: redb::Database) -> Self {
        Self(db, Mutex::default())
    }

    /// Snapshots the rows `txn` reads. A state reads only through the latest
    /// snapshot, so the one before it stops keeping rows.
    fn snapshot(&self, txn: &ReadTransaction) -> Result<Arc<dyn Rows>> {
        Ok(self.cache(Snapshot(txn.open_table(ROWS)?)))
    }

    fn cache(&self, rows: Snapshot) -> Arc<Cached> {
        let cached = Arc::new(Cached::new(rows, CACHED_BYTES));
        let mut latest = self.1.lock().unwrap_or_else(PoisonError::into_inner);
        let before = std::mem::replace(&mut *latest, Arc::downgrade(&cached));
        if let Some(before) = before.upgrade() {
            before.supersede();
        }
        cached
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
        let tip = get("tip")?;
        if tip.len() == 96 {
            return Err(OLD_TIP.into());
        }
        let [app_hash, block_hash] = hashes(&tip)?;
        let tip = Tip {
            app_hash,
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
        let state = FlatState::over(self.snapshot(&txn)?, lattice)?;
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
        let txn = begin_write(&self.0)?;
        {
            let mut meta = txn.open_table(META)?;
            if let Some(saved) = meta.get("committee")? {
                if saved.value() != committee {
                    return Err(OTHER_NETWORK.into());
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
            let txn = begin_write(&self.0)?;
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
        let txn = begin_write(&self.0)?;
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
        at: (u64, u64, &Tip),
        unchecked: &mut dyn Iterator<Item = (&'a u64, &'a Computed)>,
        changes: &mut dyn Iterator<Item = (&'a [u8], Option<&'a Row>)>,
        lattice: &LtHash,
    ) -> Result<Arc<dyn Rows>> {
        self.write_rows(at, unchecked, changes, lattice)
    }

    fn write_layer<'a>(
        &self,
        at: (u64, u64, &Tip),
        unchecked: &mut dyn Iterator<Item = (&'a u64, &'a Computed)>,
        layer: &'a Layer,
        lattice: &LtHash,
    ) -> Result<Arc<dyn Rows>> {
        self.write_rows(at, unchecked, layer.shared_changes(), lattice)
    }
}

impl RedbState {
    fn write_rows<'a, V: SaveValue + 'a>(
        &self,
        (next, checked, tip): (u64, u64, &Tip),
        unchecked: &mut dyn Iterator<Item = (&'a u64, &'a Computed)>,
        changes: impl Iterator<Item = (&'a [u8], Option<&'a V>)>,
        lattice: &LtHash,
    ) -> Result<Arc<dyn Rows>> {
        let txn = begin_write(&self.0)?;
        {
            let mut rows = txn.open_table(ROWS)?;
            let mut row = Vec::new();
            for (key, stored) in changes {
                match stored {
                    Some(stored) => {
                        let (database, value) = stored.parts();
                        row.clear();
                        row.push(database_byte(database));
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
        self.snapshot(&self.0.begin_read()?)
    }
}

impl History for RedbHistory {
    fn record(&self, roads: &[Arc<Road>], keep_from: u64) -> Result<()> {
        let _recording = self
            .recording
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut txn = begin_write(&self.db)?;
        txn.set_durability(Durability::None)?;
        let mut bytes = 0;
        {
            let mut table = txn.open_table(ROADS)?;
            let mut hashes = txn.open_table(BLOCK_HASHES)?;
            let mut road_txs = txn.open_table(ROAD_TXS)?;
            for road in roads {
                let encoded = history::encode(road);
                bytes += encoded.len() as u64;
                table.insert(road.number, encoded.as_slice())?;
                hashes.insert(road.hash.as_slice(), road.number)?;
                let txs: Vec<u8> = road.receipts.iter().flat_map(|r| r.tx_hash).collect();
                road_txs.insert(road.number, txs.as_slice())?;
            }
        }
        let budget = PRUNE_PER_ROAD * roads.len().max(1) as u64;
        let (left, first) = prune(&txn, keep_from, budget)?;
        txn.commit()?;
        *self.first.lock().unwrap_or_else(PoisonError::into_inner) = first;
        METRICS.record_bytes.fetch_add(bytes, Relaxed);
        METRICS.history_prune_roads.store(left, Relaxed);
        Ok(())
    }

    fn index(&self, roads: &[Arc<Road>]) -> Result<()> {
        let mut txn = begin_write(&self.index)?;
        txn.set_durability(Durability::None)?;
        let from = indexed(&txn)?;
        let mut spans = spans(&txn)?;
        let mut keys = Vec::new();
        // A road indexed before a crash is not indexed again: a merge past
        // its keys would miss them.
        for road in roads.iter().filter(|road| road.number >= from) {
            let span = span_for(&mut spans, road.number, self.span);
            keys.extend(
                road.receipts
                    .iter()
                    .map(|r| (span, prefix(&r.tx_hash), road.number)),
            );
        }
        write_index(&txn, keys)?;
        if let Some(last) = roads.iter().map(|road| road.number).max() {
            txn.open_table(TX_INDEXED)?.insert((), from.max(last + 1))?;
        }
        Ok(txn.commit()?)
    }

    fn sync_index(&self) -> Result<()> {
        // Pruned roads' tables go in a commit that makes none: redb 3.1 can
        // lose the whole database after a crash if one does both.
        let txn = begin_write(&self.index)?;
        let durable = *self
            .durable_first
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let first = match (self.first()?, durable) {
            (Some(first), Some(durable)) => Some(first.min(durable)),
            (first, durable) => first.or(durable),
        };
        let first = first.map_or_else(|| indexed(&txn), Ok)?;
        drop_pruned_tables(&txn, first)?;
        Ok(txn.commit()?)
    }

    fn merge(&self, roads: u64) -> Result<bool> {
        // Started in a commit of their own, before the one that fills them,
        // so no commit makes a table and drops it: redb 3.1 can lose the
        // whole database after a crash if one does.
        let mut txn = begin_write(&self.index)?;
        txn.set_durability(Durability::None)?;
        if start_merges(&txn, &self.tiers)? {
            txn.commit()?;
        } else {
            txn.abort()?;
        }
        let mut txn = begin_write(&self.index)?;
        txn.set_durability(Durability::None)?;
        let merging = copy_merges(&txn, self.step, self.drop_keys, roads)?;
        let (tables, left) = backlog(&txn)?;
        txn.commit()?;
        METRICS.history_index_tables.store(tables, Relaxed);
        METRICS.history_merge_keys.store(left, Relaxed);
        Ok(merging)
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
        Ok(*self.first.lock().unwrap_or_else(PoisonError::into_inner))
    }

    fn tx(&self, hash: &[u8; 32], before: u64) -> Result<Option<(u64, usize)>> {
        let index = self.index.begin_read()?;
        let txn = self.db.begin_read()?;
        locate(&index, &txn, hash, |number, txs| {
            let at = txs.iter().rposition(|h| h == hash)?;
            (number < before).then_some(at)
        })
    }

    fn sync(&self) -> Result<()> {
        // Read in the commit that makes it durable, as a later one may prune.
        let txn = begin_write(&self.db)?;
        let first = txn.open_table(ROADS)?.first()?.map(|(n, _)| n.value());
        txn.commit()?;
        let mut durable = self
            .durable_first
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *durable = (*durable).max(first);
        Ok(())
    }
}

/// The first road `txn` reads in the history.
fn first_road(txn: &ReadTransaction) -> Result<Option<u64>> {
    let Some(roads) = open(txn, ROADS)? else {
        return Ok(None);
    };
    let first = roads.first()?.map(|(number, _)| number.value());
    Ok(first)
}

/// The latest indexed road whose transaction hashes `find` finds `hash` in,
/// and what it found. The index is read first, as it never holds a road
/// the history does not, but for one pruned since. `txn` reads the roads
/// and any index an older follower kept beside them.
fn locate<T>(
    index_txn: &ReadTransaction,
    txn: &ReadTransaction,
    hash: &[u8; 32],
    mut find: impl FnMut(u64, &[[u8; 32]]) -> Option<T>,
) -> Result<Option<(u64, T)>> {
    let Some(road_txs) = open(txn, ROAD_TXS)? else {
        return Ok(None);
    };
    let prefix = prefix(hash);
    // The latest road holding the transaction, as a later one replaces it,
    // and an older follower's tables beside the roads hold earlier ones.
    let spans = [index_txn, txn]
        .into_iter()
        .map(|t| Ok((t, read_spans(t)?)));
    let spans = spans.collect::<Result<Vec<_>>>()?;
    let spans = spans
        .iter()
        .flat_map(|(t, s)| s.iter().rev().map(move |s| (*t, s)));
    for (from, span) in spans {
        let Some(index) = open(from, index_table(&span.name()))? else {
            continue;
        };
        for key in index.range((prefix, 0)..=(prefix, u64::MAX))?.rev() {
            let number = key?.0.value().1;
            // A pruned road keeps its keys until its whole table goes.
            let Some(txs) = road_txs.get(number)? else {
                continue;
            };
            if let Some(found) = find(number, txs.value().as_chunks::<32>().0) {
                return Ok(Some((number, found)));
            }
        }
    }
    Ok(None)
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
/// Drops at most `limit` of the roads before `from`, oldest first, and the
/// index tables all of whose roads are gone. Returns how many roads before
/// `from` are left, and the first road left.
fn prune(txn: &redb::WriteTransaction, from: u64, limit: u64) -> Result<(u64, Option<u64>)> {
    let mut roads = txn.open_table(ROADS)?;
    let mut hashes = txn.open_table(BLOCK_HASHES)?;
    let mut road_txs = txn.open_table(ROAD_TXS)?;
    let old = roads
        .range(..from)?
        .take(usize::try_from(limit).unwrap_or(usize::MAX))
        .map(|r| r.map(|(number, _)| number.value()));
    for number in old.collect::<std::result::Result<Vec<_>, _>>()? {
        let road = roads.remove(number)?.ok_or("road vanished while pruning")?;
        hashes.remove(history::hash_of(road.value())?.as_slice())?;
        road_txs.remove(number)?;
    }
    let first = roads.first()?.map(|(number, _)| number.value());
    let kept = first.map_or(from, |first| first.min(from));
    // An older follower's index tables go as their roads do, the last of
    // them once every road it indexed is gone.
    let names: Vec<String> = txn.list_tables()?.map(|t| t.name().to_string()).collect();
    if names.iter().any(|name| name.starts_with(TX_INDEX)) {
        drop_pruned_tables(txn, kept)?;
        // Opened only if there, as a commit must not make tables and drop some.
        let watermark = match names.iter().any(|name| name == TX_INDEXED.name()) {
            true => txn.open_table(TX_INDEXED)?.get(())?.map(|n| n.value()),
            false => None,
        };
        if watermark.is_some_and(|indexed| indexed <= kept) {
            for name in names.iter().filter(|name| name.starts_with(TX_INDEX)) {
                txn.delete_table(index_table(name))?;
            }
        }
    }
    Ok((from - kept, first))
}

/// Drops the index tables of pruned roads: a table goes once the next one
/// starts at or below `kept`, the first road kept.
fn drop_pruned_tables(txn: &redb::WriteTransaction, kept: u64) -> Result<()> {
    for pair in spans(txn)?.windows(2) {
        if pair[1].start <= kept {
            txn.delete_table(index_table(&pair[0].name()))?;
        }
    }
    Ok(())
}

/// The road below which every recorded road is indexed.
fn indexed(txn: &redb::WriteTransaction) -> Result<u64> {
    Ok(txn
        .open_table(TX_INDEXED)?
        .get(())?
        .map_or(0, |n| n.value()))
}

/// The key of a transaction hash in an index table.
fn prefix(hash: &[u8; 32]) -> u64 {
    u64::from_be_bytes(*hash.first_chunk().expect("a hash has 8 bytes"))
}

fn index_table(name: &str) -> TableDefinition<'_, (u64, u64), ()> {
    TableDefinition::new(name)
}

/// An index table: its first road and the road it ends before, which an
/// older follower's tables don't name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Span {
    start: u64,
    end: Option<u64>,
}

impl Span {
    fn name(self) -> String {
        match self.end {
            Some(end) => format!("{TX_INDEX}{}_{end}", self.start),
            None => format!("{TX_INDEX}{}", self.start),
        }
    }

    fn parse(name: &str) -> Option<Self> {
        let name = name.strip_prefix(TX_INDEX)?;
        Some(match name.split_once('_') {
            Some((start, end)) => Self {
                start: start.parse().ok()?,
                end: Some(end.parse().ok()?),
            },
            None => Self {
                start: name.parse().ok()?,
                end: None,
            },
        })
    }
}

/// The index tables, but for those a merge is `building`, split into those a
/// lookup reads and those a finished merge's table holds whole, left to
/// drop. Each is in order of first road.
fn index_spans(
    tables: impl IntoIterator<Item = UntypedTableHandle>,
    building: &[Span],
) -> (Vec<Span>, Vec<Span>) {
    let mut spans: Vec<Span> = tables
        .into_iter()
        .filter_map(|table| Span::parse(table.name()))
        .filter(|span| !building.contains(span))
        .collect();
    // A merged table sorts before the tables it holds.
    spans.sort_unstable_by_key(|span| (span.start, std::cmp::Reverse(span.end)));
    let mut held_to = 0;
    let (merged, mut read): (Vec<Span>, Vec<Span>) = spans.into_iter().partition(|span| {
        let Some(end) = span.end else {
            return false;
        };
        let held = end <= held_to;
        held_to = held_to.max(end);
        held
    });
    read.sort_unstable();
    (read, merged)
}

/// The index tables a lookup reads, in order of their first road.
fn spans(txn: &redb::WriteTransaction) -> Result<Vec<Span>> {
    let building = building(Some(txn.open_table(TX_MERGES)?))?;
    Ok(index_spans(txn.list_tables()?, &building).0)
}

fn read_spans(txn: &ReadTransaction) -> Result<Vec<Span>> {
    let building = building(open(txn, TX_MERGES)?)?;
    Ok(index_spans(txn.list_tables()?, &building).0)
}

/// The index tables finished merges hold, left to drop.
fn merged_spans(txn: &redb::WriteTransaction) -> Result<Vec<Span>> {
    let building = building(Some(txn.open_table(TX_MERGES)?))?;
    Ok(index_spans(txn.list_tables()?, &building).1)
}

/// The tables the merges in progress are building.
fn building(merges: Option<impl ReadableTable<u64, (u64, u64)>>) -> Result<Vec<Span>> {
    let Some(merges) = merges else {
        return Ok(Vec::new());
    };
    merges
        .iter()?
        .map(|job| Ok(built(job?.1.value())))
        .collect()
}

/// The table a merge of `start..end` builds.
fn built((start, end): (u64, u64)) -> Span {
    Span {
        start,
        end: Some(end),
    }
}

/// The index table for road `number`, adding one that ends at the next
/// multiple of `size` unless a table holds the road.
fn span_for(spans: &mut Vec<Span>, number: u64, size: u64) -> Span {
    let at = spans.partition_point(|span| span.start <= number);
    let next = spans.get(at).map(|span| span.start);
    if let Some(&span) = at.checked_sub(1).map(|i| &spans[i]) {
        // An older follower's table holds the roads up to the next table.
        if span.end.map_or(next.is_some(), |end| number < end) {
            return span;
        }
    }
    let end = (number - number % size).saturating_add(size);
    let span = Span {
        start: number,
        end: Some(next.map_or(end, |next| next.min(end))),
    };
    spans.insert(at, span);
    span
}

/// Writes index keys of (table, prefix, road).
fn write_index(txn: &redb::WriteTransaction, mut keys: Vec<(Span, u64, u64)>) -> Result<()> {
    // In key order, so neighbouring keys share the pages they dirty.
    keys.sort_unstable();
    for table in keys.chunk_by(|a, b| a.0 == b.0) {
        let mut index = txn.open_table(index_table(&table[0].0.name()))?;
        for &(_, prefix, number) in table {
            index.insert((prefix, number), ())?;
        }
    }
    Ok(())
}

/// The tables a merge of `from..to` replaces: those it holds whole.
fn sources(spans: &[Span], (from, to): (u64, u64)) -> Vec<Span> {
    let first = spans.partition_point(|span| span.start < from);
    spans[first..]
        .iter()
        .take_while(|span| span.start < to)
        .filter(|span| span.end.is_some_and(|end| end <= to))
        .copied()
        .collect()
}

/// Starts a merge for each idle tier whose roads are all recorded, and tells
/// whether it started any.
fn start_merges(txn: &redb::WriteTransaction, tiers: &[u64]) -> Result<bool> {
    let mut started = false;
    for &tier in tiers {
        if txn.open_table(TX_MERGES)?.get(tier)?.is_some() {
            continue;
        }
        if let Some(job) = next_merge(txn, tier)? {
            txn.open_table(TX_MERGES)?.insert(tier, job)?;
            txn.open_table(index_table(&built(job).name()))?;
            started = true;
        }
    }
    Ok(started)
}

/// The keys per road a merge of `tier` ending at road `to` copies at road
/// `next`, with `keys` in all and `left` to go: the next merge of its tier is
/// due once `tier` more roads end, and it aims to finish [`MERGE_SLACK`]
/// before, at no more than [`MERGE_PACE`] times its average.
fn merge_pace(tier: u64, to: u64, next: u64, keys: u64, left: u64) -> u64 {
    let by = to + tier - tier / MERGE_SLACK;
    let over = by.saturating_sub(next).max(1);
    left.div_ceil(over).min(MERGE_PACE * keys.div_ceil(tier))
}

/// Warns of a merge that finished after the next of its tier was due, at
/// most every [`LATE_WARN_EVERY`], with how many did since the last line.
fn warn_late(tier: u64, roads_late: u64) {
    static LAST: Mutex<(Option<Instant>, u64)> = Mutex::new((None, 0));
    let mut last = LAST.lock().unwrap_or_else(PoisonError::into_inner);
    last.1 += 1;
    if last.0.is_some_and(|at| at.elapsed() < LATE_WARN_EVERY) {
        return;
    }
    tracing::warn!(
        tier,
        roads_late,
        late_merges = last.1,
        "a history merge finished after the next of its tier was due, so index tables piled up"
    );
    *last = (Some(Instant::now()), 0);
}

/// Copies into each merge in progress, tiers no longer kept included,
/// [`merge_pace`] keys for each of `roads` new roads, or `step` keys if more,
/// and drops tables finished merges hold, one and then more up to
/// `drop_keys` keys. Tells whether any merge is in progress, has tables left
/// to drop or may be due: the tier of one finished here.
fn copy_merges(
    txn: &redb::WriteTransaction,
    step: u64,
    drop_keys: u64,
    roads: u64,
) -> Result<bool> {
    let jobs = txn
        .open_table(TX_MERGES)?
        .iter()?
        .map(|job| job.map(|(tier, job)| (tier.value(), job.value())))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let next = indexed(txn)?;
    let mut finished = false;
    let mut late = 0;
    for (tier, job) in jobs {
        let spans = sources(&spans(txn)?, job);
        let mut keys = 0;
        for span in &spans {
            keys += txn.open_table(index_table(&span.name()))?.len()?;
        }
        let left = keys.saturating_sub(txn.open_table(index_table(&built(job).name()))?.len()?);
        let pace = merge_pace(tier, job.1, next, keys, left);
        let budget = step.max(roads.saturating_mul(pace));
        let past = next.saturating_sub(job.1 + tier);
        if copy_keys(txn, &built(job).name(), &spans, budget)? {
            // Lookups read the merged table from now on, in place of these.
            txn.open_table(TX_MERGES)?.remove(tier)?;
            finished = true;
            if past > 0 {
                METRICS.history_merges_late.fetch_add(1, Relaxed);
                warn_late(tier, past);
            }
        } else {
            late = late.max(past);
        }
    }
    METRICS.history_merge_late_roads.store(late, Relaxed);
    let mut merged = merged_spans(txn)?.into_iter();
    let mut dropped = 0;
    let left = loop {
        let Some(span) = merged.next() else {
            break false;
        };
        if dropped >= drop_keys {
            break true;
        }
        let name = span.name();
        dropped += txn.open_table(index_table(&name))?.len()?;
        txn.delete_table(index_table(&name))?;
    };
    Ok(finished || left || !txn.open_table(TX_MERGES)?.is_empty()?)
}

/// The index tables a lookup reads, and the keys the merges in progress
/// have left to copy.
fn backlog(txn: &redb::WriteTransaction) -> Result<(u64, u64)> {
    let spans = spans(txn)?;
    let jobs = txn
        .open_table(TX_MERGES)?
        .iter()?
        .map(|job| job.map(|(_, job)| job.value()))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let mut left = 0;
    for job in jobs {
        let mut keys = 0;
        for span in sources(&spans, job) {
            keys += txn.open_table(index_table(&span.name()))?.len()?;
        }
        let copied = txn.open_table(index_table(&built(job).name()))?.len()?;
        left += keys.saturating_sub(copied);
    }
    Ok((spans.len() as u64, left))
}

/// The next roads for a `tier` merge, from the first table it merges: roads
/// all recorded, held by more than one table and by no merge in progress.
fn next_merge(txn: &redb::WriteTransaction, tier: u64) -> Result<Option<(u64, u64)>> {
    let jobs = txn
        .open_table(TX_MERGES)?
        .iter()?
        .map(|job| job.map(|(_, job)| job.value()))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let spans = spans(txn)?;
    let Some(last) = spans.last().map(|span| span.start) else {
        return Ok(None);
    };
    Ok(spans.iter().find_map(|span| {
        let from = span.start - span.start % tier;
        let to = from.checked_add(tier)?;
        let merged = sources(&spans, (from, to));
        let ready = span.end.is_some_and(|end| end <= to)
            && last >= to
            && merged.len() > 1
            && !jobs.iter().any(|&(f, t)| f < to && from < t);
        ready.then(|| (merged[0].start, to))
    }))
}

/// Copies the next `budget` keys of `spans`, in key order, to the end of
/// table `to`, and tells whether none are left.
fn copy_keys(txn: &redb::WriteTransaction, to: &str, spans: &[Span], budget: u64) -> Result<bool> {
    use std::cmp::Reverse;
    use std::ops::Bound;
    let mut out = txn.open_table(index_table(to))?;
    let after = out.last()?.map(|(key, _)| key.value());
    let from = after.map_or(Bound::Unbounded, Bound::Excluded);
    let names: Vec<String> = spans.iter().map(|span| span.name()).collect();
    let tables = names
        .iter()
        .map(|name| txn.open_table(index_table(name)))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let mut keys = tables
        .iter()
        .map(|table| table.range::<(u64, u64)>((from, Bound::Unbounded)))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let mut heap = std::collections::BinaryHeap::new();
    for (i, keys) in keys.iter_mut().enumerate() {
        if let Some(key) = keys.next() {
            heap.push(Reverse((key?.0.value(), i)));
        }
    }
    for _ in 0..budget {
        let Some(Reverse((key, i))) = heap.pop() else {
            break;
        };
        out.insert(key, ())?;
        if let Some(key) = keys[i].next() {
            heap.push(Reverse((key?.0.value(), i)));
        }
    }
    Ok(heap.is_empty())
}

/// Indexes the transactions of roads recorded without index keys, as by a
/// follower without the index tables, committing about `batch` keys at a time.
/// Each whole `tier` of roads recorded gets one table, which no merge of that
/// tier then copies; the roads after the last whole one get tables of `span`.
fn index_txs(
    db: &redb::Database,
    index: &redb::Database,
    span: u64,
    tier: u64,
    batch: usize,
) -> Result<()> {
    while index_batch(db, index, span, tier, batch)? {}
    Ok(())
}

/// Indexes the next roads [`index_txs`] would, about `batch` keys of them, in
/// one commit. Returns whether any were left.
fn index_batch(
    db: &redb::Database,
    index: &redb::Database,
    span: u64,
    tier: u64,
    batch: usize,
) -> Result<bool> {
    let read = db.begin_read()?;
    let Some(road_txs) = open(&read, ROAD_TXS)? else {
        return Ok(false);
    };
    let txn = begin_write(index)?;
    let from = indexed(&txn)?;
    let end = road_txs.last()?.map_or(0, |(n, _)| n.value() + 1);
    let mut spans = spans(&txn)?;
    let mut keys = Vec::new();
    let mut next = None;
    for row in road_txs.range(from..)? {
        let (number, hashes) = row?;
        let number = number.value();
        let whole = (number - number % tier)
            .checked_add(tier)
            .is_some_and(|tier_end| tier_end <= end);
        let span = span_for(&mut spans, number, if whole { tier } else { span });
        let hashes = hashes.value();
        let hashes = hashes.as_chunks::<32>().0.iter();
        keys.extend(hashes.map(|hash| (span, prefix(hash), number)));
        next = Some(number + 1);
        if keys.len() >= batch {
            break;
        }
    }
    let Some(next) = next else {
        return Ok(false);
    };
    write_index(&txn, keys)?;
    txn.open_table(TX_INDEXED)?.insert((), next)?;
    txn.commit()?;
    Ok(true)
}

/// Starts `index` from the roads an older follower indexed beside them in
/// `db`, whose tables lookups go on reading, and empties it if it indexed
/// roads the history no longer holds, as when the history was moved away:
/// the index is never made durable past the roads.
fn move_index(db: &redb::Database, index: &redb::Database) -> Result<()> {
    let read = db.begin_read()?;
    let next = match open(&read, ROADS)? {
        Some(roads) => roads.last()?.map_or(0, |(n, _)| n.value() + 1),
        None => 0,
    };
    let legacy = match open(&read, TX_INDEXED)? {
        Some(indexed) => indexed.get(())?.map_or(0, |n| n.value()),
        None => 0,
    };
    drop(read);
    let read = index.begin_read()?;
    let indexed = match open(&read, TX_INDEXED)? {
        Some(indexed) => indexed.get(())?.map(|n| n.value()),
        None => None,
    };
    drop(read);
    if indexed.is_some_and(|n| n > next) {
        drop_index(index)?;
    }
    if indexed.is_none_or(|n| n > next) {
        let txn = begin_write(index)?;
        txn.open_table(TX_INDEXED)?.insert((), legacy.min(next))?;
        txn.commit()?;
    }
    Ok(())
}

/// Drops what an older follower's merges left in `db`, as nothing merges
/// there any more: the tables merges in progress were building, and those
/// finished merges hold. Their jobs go in the same commit, so no half-built
/// table is read in place of the tables it was merging.
fn drop_merge_leftovers(db: &redb::Database) -> Result<()> {
    let read = db.begin_read()?;
    let Some(merges) = open(&read, TX_MERGES)? else {
        return Ok(());
    };
    let building = building(Some(merges))?;
    let merged = index_spans(read.list_tables()?, &building).1;
    drop(read);
    if building.is_empty() && merged.is_empty() {
        return Ok(());
    }
    let txn = begin_write(db)?;
    for span in building.iter().chain(&merged) {
        txn.delete_table(index_table(&span.name()))?;
    }
    txn.open_table(TX_MERGES)?.retain(|_, _| false)?;
    Ok(txn.commit()?)
}

/// Deletes the index tables in `db`, in a commit that creates none: redb
/// 3.1 can lose the whole database after a crash if one does both.
fn drop_index(db: &redb::Database) -> Result<()> {
    let txn = begin_write(db)?;
    let tables: Vec<String> = txn
        .list_tables()?
        .map(|table| table.name().to_string())
        .filter(|name| name.starts_with(TX_INDEX))
        .collect();
    for name in &tables {
        txn.delete_table(index_table(name))?;
    }
    txn.delete_table(TX_MERGES)?;
    txn.delete_table(TX_INDEXED)?;
    Ok(txn.commit()?)
}

/// Records the history's layout if it has none, and refuses one this
/// follower does not know.
fn check_layout(db: &redb::Database) -> Result<()> {
    let txn = begin_write(db)?;
    {
        let mut meta = txn.open_table(HISTORY_META)?;
        let layout = meta.get("layout")?.map(|v| v.value());
        match layout {
            None => {
                meta.insert("layout", LAYOUT)?;
            }
            Some(LAYOUT) => {}
            Some(other) => {
                return Err(format!(
                    "the history has layout {other}, which this follower does not know; \
                     run a follower that does, or move history.redb away"
                )
                .into())
            }
        }
    }
    Ok(txn.commit()?)
}

/// Refuses the roads `keep` doesn't keep unless it prunes them, which
/// recording then does a few at a time.
fn retain(db: &redb::Database, keep: Retention) -> Result<()> {
    let txn = db.begin_read()?;
    let span = match open(&txn, ROADS)? {
        Some(roads) => {
            let first = roads.first()?.map(|(n, _)| n.value());
            let last = roads.last()?.map(|(n, _)| n.value());
            first.zip(last)
        }
        None => None,
    };
    let Some((first, last)) = span else {
        return Ok(());
    };
    let from = (last + 1).saturating_sub(keep.roads);
    if first < from {
        if !keep.prune {
            return Err(format!(
                "the history holds roads {first} to {last}, more than the {} kept by \
                 default; pass --history ROADS|all|none to choose how many to keep",
                keep.roads
            )
            .into());
        }
        tracing::info!(
            first,
            last,
            kept_from = from,
            per_road = PRUNE_PER_ROAD,
            "dropping the roads of history before the kept ones as roads are recorded"
        );
        METRICS.history_prune_roads.store(from - first, Relaxed);
    }
    Ok(())
}

/// Indexes the transactions of roads recorded with an index on disk by
/// road, and drops that index.
fn index_old_roads(db: &redb::Database) -> Result<()> {
    let txn = begin_write(db)?;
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
/// `history`, or drops them if `keep` keeps none. A crash partway leaves
/// them in the state, to move again.
fn move_old_history(
    state: &redb::Database,
    history: &redb::Database,
    keep: Retention,
) -> Result<()> {
    let read = state.begin_read()?;
    if open(&read, ROADS)?.is_none() {
        return Ok(());
    }
    if !keep.keeps_none() {
        let txn = begin_write(history)?;
        copy(&read, &txn, ROADS)?;
        copy(&read, &txn, BLOCK_HASHES)?;
        copy(&read, &txn, TXS)?;
        txn.commit()?;
    }
    drop(read);
    let txn = begin_write(state)?;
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
    let tip = [tip.app_hash, tip.block_hash].concat();
    meta.insert("tip", tip.as_slice())?;
    meta.insert("lattice", lattice.to_bytes().as_slice())?;
    Ok(())
}

/// The rows as of one save.
struct Snapshot(ReadOnlyTable<&'static [u8], &'static [u8]>);

/// Bytes of rows the latest snapshot keeps in memory once read, of all its
/// shards.
const CACHED_BYTES: usize = 256 << 20;
const CACHE_SHARDS: usize = 256;
/// Bytes a kept row costs beyond its key and value, including the shared
/// pointer and its strong count.
const KEPT_ROW_OVERHEAD: usize = 64 + 2 * size_of::<usize>();

/// Rows of a snapshot, or their absence, by key.
#[derive(Default)]
struct Shard {
    rows: HashMap<Box<[u8]>, Option<SharedRow>>,
    bytes: usize,
}

/// A [`Snapshot`] that keeps each row, or its absence, once read. A
/// snapshot never changes, and a state reads its base only for the rows it
/// has not changed since, so a kept row stays right until the next save
/// replaces the snapshot. Execution reads a row of its base several times,
/// each time through redb's B-tree and page cache, so this reads it once.
/// A snapshot something still holds once a later one is taken, such as a
/// state sync still writing it, drops its rows and keeps none.
struct Cached {
    rows: Snapshot,
    superseded: AtomicBool,
    shards: Box<[RwLock<Shard>]>,
    /// Bytes a shard keeps before it starts over.
    per_shard: usize,
    hasher: RandomState,
}

impl Cached {
    fn new(rows: Snapshot, bytes: usize) -> Self {
        Self {
            rows,
            superseded: AtomicBool::new(false),
            shards: (0..CACHE_SHARDS).map(|_| RwLock::default()).collect(),
            per_shard: bytes / CACHE_SHARDS,
            hasher: RandomState::new(),
        }
    }

    fn supersede(&self) {
        self.superseded.store(true, Relaxed);
        for shard in &self.shards {
            *shard.write().unwrap_or_else(PoisonError::into_inner) = Shard::default();
        }
    }
}

impl Rows for Cached {
    fn get(&self, key: &[u8]) -> std::result::Result<Option<Row>, StateReadError> {
        Ok(self.get_shared(key)?.map(SharedRow::unwrap_or_clone))
    }

    fn get_shared(&self, key: &[u8]) -> std::result::Result<Option<SharedRow>, StateReadError> {
        if self.superseded.load(Relaxed) {
            return self.rows.get_shared(key);
        }
        let shard = &self.shards[self.hasher.hash_one(key) as usize % CACHE_SHARDS];
        if let Some(row) = shard
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .rows
            .get(key)
        {
            return Ok(row.clone());
        }
        let row = self.rows.get_shared(key)?;
        let bytes = key.len() + row.as_ref().map_or(0, |row| row.value().len()) + KEPT_ROW_OVERHEAD;
        if bytes > self.per_shard {
            return Ok(row);
        }
        let mut kept = shard.write().unwrap_or_else(PoisonError::into_inner);
        // Read under the lock `supersede` clears the shards under.
        if self.superseded.load(Relaxed) {
            return Ok(row);
        }
        // Another reader may have filled the same slot while we read redb.
        if let Some(kept_row) = kept.rows.get(key) {
            return Ok(kept_row.clone());
        }
        if kept.bytes + bytes > self.per_shard {
            *kept = Shard::default();
        }
        kept.rows.insert(key.into(), row.clone());
        kept.bytes += bytes;
        Ok(row)
    }

    fn prefixed(&self, prefix: &[u8]) -> std::result::Result<Vec<(Vec<u8>, Row)>, StateReadError> {
        self.rows.prefixed(prefix)
    }

    fn each(&self, f: Visit<'_>) -> std::result::Result<(), VisitError> {
        self.rows.each(f)
    }
}

impl Rows for Snapshot {
    fn get(&self, key: &[u8]) -> std::result::Result<Option<Row>, StateReadError> {
        self.0
            .get(key)
            .map_err(StateReadError::new)?
            .map(|row| decode(key, row.value()).map_err(StateReadError::new))
            .transpose()
    }

    fn get_shared(&self, key: &[u8]) -> std::result::Result<Option<SharedRow>, StateReadError> {
        self.0
            .get(key)
            .map_err(StateReadError::new)?
            .map(|row| {
                let (database, value) =
                    decode_ref(key, row.value()).map_err(StateReadError::new)?;
                Ok(SharedRow::from_slice(database, value))
            })
            .transpose()
    }

    fn prefixed(&self, prefix: &[u8]) -> std::result::Result<Vec<(Vec<u8>, Row)>, StateReadError> {
        let mut rows = Vec::new();
        for entry in self.0.range(prefix..).map_err(StateReadError::new)? {
            let (key, row) = entry.map_err(StateReadError::new)?;
            if !key.value().starts_with(prefix) {
                break;
            }
            rows.push((
                key.value().to_vec(),
                decode(key.value(), row.value()).map_err(StateReadError::new)?,
            ));
        }
        Ok(rows)
    }

    fn each(&self, f: Visit<'_>) -> std::result::Result<(), VisitError> {
        let read_error = |error| VisitError::Read(StateReadError::new(error));
        for entry in self.0.iter().map_err(read_error)? {
            let (key, row) = entry.map_err(read_error)?;
            let row = decode(key.value(), row.value())
                .map_err(|error| VisitError::Read(StateReadError::new(error)))?;
            f(key.value(), &row).map_err(VisitError::Visitor)?;
        }
        Ok(())
    }
}

fn decode(key: &[u8], row: &[u8]) -> std::result::Result<Row, Error> {
    let (database, value) = decode_ref(key, row)?;
    Ok((database, value.to_vec()))
}

fn decode_ref<'a>(key: &[u8], row: &'a [u8]) -> std::result::Result<(Database, &'a [u8]), Error> {
    let (&database, value) = row
        .split_first()
        .ok_or_else(|| Error::new(ErrorKind::InvalidData, "empty row"))?;
    let database = database_of(database)?;
    if !valid_row_length(database, value.len())
        || value.first() != Some(&0)
        || crate::import::database_of(key) != Some(database)
    {
        return Err(Error::new(ErrorKind::InvalidData, "malformed stored row"));
    }
    Ok((database, value))
}

pub(crate) fn database_of(byte: u8) -> std::result::Result<Database, Error> {
    Ok(match byte {
        0 => Database::Account,
        1 => Database::Code,
        2 => Database::Storage,
        3 => Database::Misc,
        _ => return Err(Error::new(ErrorKind::InvalidData, "unknown database")),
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
    use std::env;

    use super::*;
    use crate::history::tests::{road, shared};

    #[test]
    fn names_an_older_tip_format() {
        let dir = env::temp_dir().join(format!("axion-old-tip-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let state = RedbState::new(redb::Database::create(dir.join("state.redb")).unwrap());
        let tip = Tip {
            app_hash: [1; 32],
            block_hash: [2; 32],
        };
        state.start_at(1, &tip, &LtHash::new()).unwrap();
        let txn = state.0.begin_write().unwrap();
        txn.open_table(META)
            .unwrap()
            .insert("tip", &[0; 96][..])
            .unwrap();
        txn.commit().unwrap();
        assert_eq!(state.load().err().unwrap().to_string(), OLD_TIP);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn redb_layer_retains_stored_bytes_across_deletion() {
        use axion_state_layout::{flat, storage_key};

        let dir = tempfile::tempdir().unwrap();
        let db = redb::Database::create(dir.path().join("state.redb")).unwrap();
        let store = RedbState::new(db);
        let mut state = FlatState::new();
        let (addr, slot) = ([2; 20], [3; 32]);
        let key = flat::storage_row_key(&addr, &slot);
        let mut save = |height, value| {
            let write = flat::Write {
                key: storage_key(&addr, &slot).to_vec(),
                value,
            };
            state.apply(height, &[write]).unwrap();
            let layer = state.freeze();
            let base = store
                .write_layer(
                    (height + 1, height, &Tip::default()),
                    &mut std::iter::empty(),
                    &layer,
                    state.lattice(),
                )
                .unwrap();
            state.unfreeze(&layer, base.clone());
            base
        };
        let first = save(1, Some(vec![9; 32]));
        let held = first.get_shared(&key).unwrap().unwrap();
        let second = save(2, None);
        assert!(second.get_shared(&key).unwrap().is_none());
        let expected = flat::storage_value(1, &[9; 32]).unwrap();
        assert_eq!(held.database(), Database::Storage);
        assert_eq!(held.value(), expected.as_slice());
        assert_eq!(
            first.get(&key).unwrap(),
            Some((Database::Storage, expected))
        );
    }

    /// A cached snapshot reads what its rows hold, also once its shards have
    /// started over or a later snapshot has superseded it. More keys than
    /// shards make some shard start over.
    #[test]
    fn cached_snapshot_reads_its_rows() {
        let dir = env::temp_dir().join(format!("axion-cached-rows-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let state = RedbState::new(redb::Database::create(dir.join("state.redb")).unwrap());
        let keys: Vec<_> = (0..2 * CACHE_SHARDS as u16)
            .map(|i| {
                let address = [&[0; 18][..], &i.to_be_bytes()].concat();
                axion_state_layout::flat::code_row_key(&address.try_into().unwrap())
            })
            .collect();
        let txn = state.0.begin_write().unwrap();
        {
            let mut rows = txn.open_table(ROWS).unwrap();
            for (i, key) in keys.iter().enumerate().step_by(2) {
                let row = [&[database_byte(Database::Code)][..], &[0; 9], &[i as u8]].concat();
                rows.insert(key.as_slice(), row.as_slice()).unwrap();
            }
        }
        txn.commit().unwrap();

        let read = state.0.begin_read().unwrap();
        let rows = Snapshot(read.open_table(ROWS).unwrap());
        let reads = |cached: &Cached| {
            for (i, key) in keys.iter().enumerate() {
                let row = cached.get(key).unwrap();
                assert_eq!(row, rows.get(key).unwrap());
                assert_eq!(row.is_some(), i % 2 == 0);
            }
        };
        let kept = |cached: &Cached| {
            let shards = cached.shards.iter();
            shards.map(|s| s.read().unwrap().rows.len()).sum::<usize>()
        };
        let cached = Cached::new(
            Snapshot(read.open_table(ROWS).unwrap()),
            CACHE_SHARDS * (80 + KEPT_ROW_OVERHEAD),
        );
        (0..2).for_each(|_| reads(&cached));
        assert!(kept(&cached) < keys.len());

        let before = state.cache(Snapshot(read.open_table(ROWS).unwrap()));
        let saved = before.get_shared(&keys[0]).unwrap().unwrap();
        reads(&before);
        assert!(SharedRow::ptr_eq(
            &saved,
            &before.get_shared(&keys[0]).unwrap().unwrap()
        ));
        assert!(before.get_shared(&keys[1]).unwrap().is_none());
        let mut owned = before.get(&keys[0]).unwrap().unwrap();
        assert_eq!(&owned, saved.as_ref());
        owned.1.clear();
        assert_ne!(&owned, saved.as_ref());
        assert_eq!(kept(&before), keys.len());
        let latest = state.cache(Snapshot(read.open_table(ROWS).unwrap()));
        assert_eq!(kept(&before), 0);
        assert_eq!(rows.get(&keys[0]).unwrap().as_ref(), Some(saved.as_ref()));
        assert_eq!(
            before.get_shared(&keys[0]).unwrap().as_deref(),
            Some(saved.as_ref())
        );
        reads(&before);
        reads(&latest);
        assert_eq!((kept(&before), kept(&latest)), (0, keys.len()));

        let uncached = Cached::new(Snapshot(read.open_table(ROWS).unwrap()), 0);
        assert_eq!(
            uncached.get_shared(&keys[0]).unwrap().as_deref(),
            Some(saved.as_ref())
        );
        assert_eq!(
            uncached.get(&keys[0]).unwrap().as_ref(),
            Some(saved.as_ref())
        );
        assert_eq!(kept(&uncached), 0);
        drop(uncached);

        drop((cached, before, latest, rows, read, state));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn snapshot_reads_report_a_malformed_row() {
        let dir = env::temp_dir().join(format!("axion-malformed-row-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let db = redb::Database::create(dir.join("state.redb")).unwrap();
        let txn = db.begin_write().unwrap();
        {
            let mut rows = txn.open_table(ROWS).unwrap();
            rows.insert(b"evm/short".as_slice(), &[0; 12][..]).unwrap();
        }
        txn.commit().unwrap();

        let read = db.begin_read().unwrap();
        let snapshot = Cached::new(Snapshot(read.open_table(ROWS).unwrap()), CACHED_BYTES);
        assert!(snapshot.get(b"evm/absent").unwrap().is_none());
        assert!(snapshot.get(b"evm/short").is_err());
        assert!(snapshot.prefixed(b"evm/").is_err());
        assert!(matches!(
            snapshot.each(&mut |_, _| panic!("invalid row visited")),
            Err(VisitError::Read(_))
        ));

        drop(snapshot);
        drop(read);
        drop(db);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn drops_roads_past_the_retained_ones_as_it_records() {
        let dir = std::env::temp_dir().join(format!("axion-retain-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let roads: Vec<_> = (2..=5).map(road).collect();
        let history = RedbHistory::open(&dir, Retention::ALL).unwrap();
        put(&history, &roads, 0).unwrap();
        drop(history);
        let keep = |prune| Retention { roads: 2, prune };
        let err = RedbHistory::open(&dir, keep(false)).err().unwrap();
        assert!(err.to_string().contains("roads 2 to 5"), "{err}");
        let history = RedbHistory::open(&dir, keep(true)).unwrap();
        assert_eq!(history.first().unwrap(), Some(2));
        put(&history, &[], 4).unwrap();
        for road in &roads {
            assert_eq!(
                history.road(road.number).unwrap().is_some(),
                road.number >= 4
            );
        }
        assert!(history
            .tx(&roads[1].receipts[0].tx_hash, u64::MAX)
            .unwrap()
            .is_none());
        // Road 4's first transaction hash is road 5's second one.
        let (road, index) = history
            .tx(&roads[2].receipts[0].tx_hash, u64::MAX)
            .unwrap()
            .unwrap();
        assert_eq!((road, index), (5, 1));
        // Below road 5 it is road 4's again.
        let (road, index) = history
            .tx(&roads[2].receipts[0].tx_hash, 5)
            .unwrap()
            .unwrap();
        assert_eq!((road, index), (4, 0));
        drop(history);
        RedbHistory::open(&dir, keep(false)).unwrap();
        let many: Vec<_> = (6..=40).map(crate::history::tests::road).collect();
        let history = RedbHistory::open(&dir, Retention::ALL).unwrap();
        put(&history, &many, 0).unwrap();
        drop(history);
        let history = RedbHistory::open(&dir, keep(true)).unwrap();
        put(&history, &[], 39).unwrap();
        assert_eq!(history.first().unwrap(), Some(4 + PRUNE_PER_ROAD));
        drop(history);
        let history = RedbHistory::open(
            &dir,
            Retention {
                roads: 0,
                prune: true,
            },
        )
        .unwrap();
        assert_eq!(history.first().unwrap(), None);
        assert!(history
            .tx(&roads[3].receipts[0].tx_hash, u64::MAX)
            .unwrap()
            .is_none());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn indexes_transactions_on_disk_and_prunes_them_with_their_road() {
        let dir = std::env::temp_dir().join(format!("axion-tx-index-{}", std::process::id()));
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
        put(&history, &roads, 0).unwrap();
        for road in &roads[1..] {
            let (found, index) = history
                .tx(&road.receipts[0].tx_hash, u64::MAX)
                .unwrap()
                .unwrap();
            assert_eq!((found, index), (road.number, 0));
        }
        let starts = || {
            let spans = read_spans(&history.index.begin_read().unwrap()).unwrap();
            spans.iter().map(|span| span.start).collect::<Vec<_>>()
        };
        assert_eq!(starts(), [2, 4]);
        // Road 2's keys stay in its table with road 3's, but no longer match.
        put(&history, &[], 3).unwrap();
        assert!(history
            .tx(&roads[0].receipts[1].tx_hash, u64::MAX)
            .unwrap()
            .is_none());
        assert_eq!(starts(), [2, 4]);
        put(&history, &[], 4).unwrap();
        assert!(history
            .tx(&roads[1].receipts[0].tx_hash, u64::MAX)
            .unwrap()
            .is_none());
        let (found, _) = history
            .tx(&roads[2].receipts[0].tx_hash, u64::MAX)
            .unwrap()
            .unwrap();
        assert_eq!(found, 4);
        assert_eq!(starts(), [4]);
        let txn = history.index.begin_read().unwrap();
        let table = Span {
            start: 4,
            end: Some(6),
        }
        .name();
        let index = txn.open_table(index_table(&table)).unwrap();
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
        let txn = history.index.begin_write().unwrap();
        txn.delete_table(index_table(&table)).unwrap();
        txn.delete_table(TX_INDEXED).unwrap();
        txn.commit().unwrap();
        let (later, last) = (road(5), road(6));
        record_unindexed(&history.db, std::slice::from_ref(&later));
        let span = keep.roads / INDEX_TABLES;
        index_txs(&history.db, &history.index, span, span, 1).unwrap();
        for road in [&roads[2], &later] {
            let (found, _) = history
                .tx(&road.receipts[0].tx_hash, u64::MAX)
                .unwrap()
                .unwrap();
            assert_eq!(found, road.number);
        }
        record_unindexed(&history.db, std::slice::from_ref(&last));
        drop(history);
        let history = RedbHistory::open(&dir, keep).unwrap();
        let (found, _) = history
            .tx(&last.receipts[0].tx_hash, u64::MAX)
            .unwrap()
            .unwrap();
        assert_eq!(found, 6);
        drop(history);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Records `roads` without index keys, as a follower without the index
    /// tables does.
    fn record_unindexed(db: &redb::Database, roads: &[Road]) {
        let txn = db.begin_write().unwrap();
        for road in roads {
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
        }
        txn.commit().unwrap();
    }

    /// Roads recorded without index keys, two whole first tiers and some.
    const UNINDEXED: std::ops::RangeInclusive<u64> = 1..=2_099;

    /// Road `number` with transaction hashes of its own.
    fn unique_road(number: u64) -> Road {
        let mut road = road(1);
        road.number = number;
        for (index, receipt) in (0..).zip(&mut road.receipts) {
            receipt.tx_hash[..8].copy_from_slice(&(number << 8 | index).to_be_bytes());
        }
        road
    }

    /// Checks that each transaction of `roads` is found in its road, or, if
    /// `indexed` is not past it, not found.
    fn finds_indexed(history: &RedbHistory, roads: std::ops::RangeInclusive<u64>, indexed: u64) {
        for number in roads {
            for (index, receipt) in unique_road(number).receipts.iter().enumerate() {
                let found = history.tx(&receipt.tx_hash, u64::MAX).unwrap();
                assert_eq!(found, (number < indexed).then_some((number, index)));
            }
        }
    }

    /// The index tables opening gives [`UNINDEXED`]: one for each whole
    /// first tier, then the usual tables of the roads past it.
    fn unindexed_spans() -> Vec<Span> {
        [
            (1, 1_024),
            (1_024, 2_048),
            (2_048, 2_064),
            (2_064, 2_080),
            (2_080, 2_096),
            (2_096, 2_112),
        ]
        .map(|(start, end)| Span {
            start,
            end: Some(end),
        })
        .to_vec()
    }

    #[test]
    fn indexes_a_whole_tier_of_roads_on_opening_into_one_table() {
        let dir = env::temp_dir().join(format!("axion-tier-index-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let history = RedbHistory::open(&dir, Retention::ALL).unwrap();
        assert_eq!((history.span, history.tiers[0]), (16, 1_024));
        record_unindexed(&history.db, &UNINDEXED.map(unique_road).collect::<Vec<_>>());
        drop(history);
        let history = RedbHistory::open(&dir, Retention::ALL).unwrap();
        let spans = read_spans(&history.index.begin_read().unwrap()).unwrap();
        assert_eq!(spans, unindexed_spans());
        assert!(!history.merge(1).unwrap());
        finds_indexed(&history, UNINDEXED, u64::MAX);
        drop(history);
        fs::remove_dir_all(&dir).unwrap();
    }

    // Run alone in CI: a child forked mid-spawn holds other tests' file
    // locks until it execs, so their reopen fails.
    #[test]
    #[ignore = "forks; CI runs it alone"]
    fn resumes_indexing_on_opening_after_a_crash() {
        const DIR: &str = "AXION_FOLLOW_INDEX_CRASH_DIR";
        let indexed = |db: &redb::Database| {
            let txn = db.begin_read().unwrap();
            open(&txn, TX_INDEXED)
                .unwrap()
                .and_then(|t| t.get(()).unwrap())
                .map_or(0, |n| n.value())
        };
        if let Some(dir) = env::var_os(DIR) {
            let history = RedbHistory::open(Path::new(&dir), Retention::ALL).unwrap();
            record_unindexed(&history.db, &UNINDEXED.map(unique_road).collect::<Vec<_>>());
            // A road a commit, killed halfway through the second tier.
            for _ in 0..1_100 {
                assert!(index_batch(&history.db, &history.index, 16, 1_024, 1).unwrap());
            }
            std::process::abort();
        }
        let dir = env::temp_dir().join(format!("axion-index-resume-crash-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let status = std::process::Command::new(env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "store::tests::resumes_indexing_on_opening_after_a_crash",
            ])
            .env(DIR, &dir)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(!status.success());
        // Lookups find the roads indexed before the crash, and nothing of
        // the others.
        let db = create_history(&dir.join(HISTORY), Retention::ALL).unwrap();
        let index = create_history(&dir.join(HISTORY_INDEX), Retention::ALL).unwrap();
        let until = indexed(&index);
        assert_eq!(until, 1_101);
        let history = RedbHistory {
            db,
            index,
            span: 16,
            tiers: Vec::new(),
            step: MERGE_STEP,
            drop_keys: MERGED_DROP,
            durable_first: Mutex::default(),
            first: Mutex::default(),
            recording: Mutex::default(),
        };
        finds_indexed(&history, UNINDEXED, until);
        drop(history);
        let history = RedbHistory::open(&dir, Retention::ALL).unwrap();
        let spans = read_spans(&history.index.begin_read().unwrap()).unwrap();
        assert_eq!(spans, unindexed_spans());
        finds_indexed(&history, UNINDEXED, u64::MAX);
        drop(history);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn keeps_the_index_tables_of_roads_pruned_until_durable() {
        let dir = env::temp_dir().join(format!("axion-durable-prune-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        // Two roads to a table.
        let keep = Retention {
            roads: 2 * INDEX_TABLES,
            prune: true,
        };
        let history = RedbHistory::open(&dir, keep).unwrap();
        let starts = || {
            let spans = read_spans(&history.index.begin_read().unwrap()).unwrap();
            spans.iter().map(|span| span.start).collect::<Vec<_>>()
        };
        let roads = shared(&(2..=5).map(road).collect::<Vec<_>>());
        history.record(&roads, 0).unwrap();
        history.index(&roads).unwrap();
        history.sync().unwrap();
        history.sync_index().unwrap();
        assert_eq!(starts(), [2, 4]);
        // Roads 2 and 3 go in a commit a crash may undo.
        history.record(&[], 4).unwrap();
        history.sync_index().unwrap();
        assert_eq!(starts(), [2, 4]);
        history.sync().unwrap();
        history.sync_index().unwrap();
        assert_eq!(starts(), [4]);
        drop(history);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn drops_the_merge_leftovers_of_an_older_follower_on_opening() {
        let dir = env::temp_dir().join(format!("axion-merge-leftovers-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let span = |start, end| Span {
            start,
            end: Some(end),
        };
        let history = RedbHistory::open(&dir, Retention::ALL).unwrap();
        // A finished merge of 0..4 whose tables were not dropped yet, and a
        // merge of 4..8 halfway through.
        let txn = history.db.begin_write().unwrap();
        let keys = [(0, 2), (2, 4), (0, 4), (4, 6), (6, 8), (4, 8)]
            .map(|(start, end)| (span(start, end), start, start))
            .to_vec();
        write_index(&txn, keys).unwrap();
        txn.open_table(TX_MERGES)
            .unwrap()
            .insert(16, (4, 8))
            .unwrap();
        txn.commit().unwrap();
        drop(history);
        let history = RedbHistory::open(&dir, Retention::ALL).unwrap();
        let txn = history.db.begin_read().unwrap();
        let mut tables: Vec<_> = txn
            .list_tables()
            .unwrap()
            .filter_map(|table| Span::parse(table.name()))
            .collect();
        tables.sort_unstable();
        assert_eq!(tables, [span(0, 4), span(4, 6), span(6, 8)]);
        assert!(open(&txn, TX_MERGES).unwrap().unwrap().is_empty().unwrap());
        drop((txn, history));
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A history of two-road index tables, merged four and then sixteen
    /// roads at a time.
    fn small_tiers(dir: &Path) -> RedbHistory {
        let mut history = RedbHistory::open(dir, Retention::ALL).unwrap();
        history.span = 2;
        history.tiers = vec![4, 16];
        history.step = 1;
        history
    }

    /// Records `roads`, indexes them and syncs the index, dropping pruned
    /// roads' tables.
    fn put(history: &RedbHistory, roads: &[Road], keep_from: u64) -> Result<()> {
        let roads = shared(roads);
        history.record(&roads, keep_from)?;
        history.index(&roads)?;
        history.sync_index()
    }

    /// Records `roads`, then merges as the recorder does.
    fn record(history: &RedbHistory, roads: &[Road], keep_from: u64) {
        put(history, roads, keep_from).unwrap();
        history.merge(roads.len() as u64).unwrap();
    }

    /// Checks that each hash of `roads` finds its latest road, as each
    /// road's first hash is the next road's second.
    fn finds_latest(history: &RedbHistory, roads: std::ops::RangeInclusive<u64>) {
        let mut latest = BTreeMap::new();
        for number in roads {
            for (index, receipt) in road(number).receipts.iter().enumerate() {
                latest.insert(receipt.tx_hash, (number, index));
            }
        }
        for (hash, want) in latest {
            let (found, index) = history.tx(&hash, u64::MAX).unwrap().unwrap();
            assert_eq!((found, index), want);
        }
    }

    /// The roads tier 16's merge covers and the keys it has copied.
    fn merging(history: &RedbHistory) -> Option<((u64, u64), u64)> {
        let txn = history.index.begin_read().unwrap();
        let job = open(&txn, TX_MERGES).unwrap()?.get(16).unwrap()?.value();
        let copied = txn.open_table(index_table(&built(job).name())).unwrap();
        Some((job, copied.len().unwrap()))
    }

    /// A history whose index an older follower kept beside the roads serves
    /// lookups from it as it is, and indexes later roads in the index file.
    #[test]
    fn serves_an_older_followers_index_without_moving_it() {
        let dir = tempfile::tempdir().unwrap();
        let history = RedbHistory::open(dir.path(), Retention::ALL).unwrap();
        let old: Vec<_> = (2..=5).map(road).collect();
        history.record(&shared(&old), 0).unwrap();
        let txn = history.db.begin_write().unwrap();
        let mut spans = Vec::new();
        let keys = old.iter().flat_map(|road| {
            let span = span_for(&mut spans, road.number, 2);
            let keys = road.receipts.iter();
            keys.map(move |r| (span, prefix(&r.tx_hash), road.number))
        });
        write_index(&txn, keys.collect()).unwrap();
        txn.open_table(TX_INDEXED).unwrap().insert((), 6).unwrap();
        txn.commit().unwrap();
        drop(history);
        fs::remove_file(dir.path().join(HISTORY_INDEX)).unwrap();
        let history = RedbHistory::open(dir.path(), Retention::ALL).unwrap();
        let indexed = |db: &redb::Database| indexed(&db.begin_write().unwrap()).unwrap();
        assert_eq!(indexed(&history.index), 6);
        assert!(read_spans(&history.index.begin_read().unwrap())
            .unwrap()
            .is_empty());
        finds_latest(&history, 2..=5);
        put(&history, &(6..=9).map(road).collect::<Vec<_>>(), 0).unwrap();
        finds_latest(&history, 2..=9);
        let legacy = || read_spans(&history.db.begin_read().unwrap()).unwrap();
        assert_eq!(legacy().len(), 2);
        assert_eq!(indexed(&history.index), 10);
        // Its tables go once every road it indexed is pruned, the last too.
        put(&history, &[], 6).unwrap();
        assert!(legacy().is_empty());
        finds_latest(&history, 6..=9);
    }

    // Run alone in CI: a child forked mid-spawn holds other tests' file
    // locks until it execs, so their reopen fails.
    #[test]
    #[ignore = "forks; CI runs it alone"]
    fn catches_the_index_up_after_a_kill_before_indexing() {
        const DIR: &str = "AXION_FOLLOW_INDEX_CRASH_DIR";
        if let Some(dir) = env::var_os(DIR) {
            let history = RedbHistory::open(Path::new(&dir), Retention::ALL).unwrap();
            let roads: Vec<_> = (2..=9).map(road).collect();
            put(&history, &roads[..4], 0).unwrap();
            history.sync().unwrap();
            history.sync_index().unwrap();
            // Recorded durably, and killed before indexing.
            history.record(&shared(&roads[4..]), 0).unwrap();
            history.sync().unwrap();
            std::process::abort();
        }
        let dir = env::temp_dir().join(format!("axion-index-catchup-crash-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let status = std::process::Command::new(env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "store::tests::catches_the_index_up_after_a_kill_before_indexing",
            ])
            .env(DIR, &dir)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(!status.success());
        let history = RedbHistory::open(&dir, Retention::ALL).unwrap();
        let keys = |history: &RedbHistory| {
            let txn = history.index.begin_read().unwrap();
            let indexed = txn.open_table(TX_INDEXED).unwrap().get(()).unwrap();
            let mut keys = Vec::new();
            for span in read_spans(&txn).unwrap() {
                let table = txn.open_table(index_table(&span.name())).unwrap();
                keys.extend(table.iter().unwrap().map(|k| k.unwrap().0.value()));
            }
            (indexed.unwrap().value(), keys)
        };
        let (indexed, caught_up) = keys(&history);
        assert_eq!(indexed, 10);
        let mut want: Vec<_> = (2..=9)
            .flat_map(|n| {
                road(n)
                    .receipts
                    .into_iter()
                    .map(move |r| (prefix(&r.tx_hash), n))
            })
            .collect();
        want.sort_unstable();
        assert_eq!(caught_up, want);
        finds_latest(&history, 2..=9);
        // Roads executed again after the restart are not indexed again.
        put(&history, &(6..=9).map(road).collect::<Vec<_>>(), 0).unwrap();
        assert_eq!(keys(&history), (10, want));
        drop(history);
        fs::remove_dir_all(&dir).unwrap();
    }

    // Run alone in CI: a child forked mid-spawn holds other tests' file
    // locks until it execs, so their reopen fails.
    #[test]
    #[ignore = "forks; CI runs it alone"]
    fn resumes_a_merge_after_a_crash() {
        const DIR: &str = "AXION_FOLLOW_MERGE_CRASH_DIR";
        if let Some(dir) = env::var_os(DIR) {
            let history = small_tiers(Path::new(&dir));
            let mut number = 1;
            while merging(&history).is_none_or(|(_, copied)| copied == 0) {
                number += 1;
                record(&history, &[road(number)], 0);
            }
            history.sync().unwrap();
            history.sync_index().unwrap();
            // Roads and merged keys after the last sync, so never durable.
            let next = shared(&[road(number + 1)]);
            history.record(&next, 0).unwrap();
            history.index(&next).unwrap();
            history.merge(1).unwrap();
            std::process::abort();
        }
        let dir = env::temp_dir().join(format!("axion-merge-crash-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let status = std::process::Command::new(env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "store::tests::resumes_a_merge_after_a_crash",
            ])
            .env(DIR, &dir)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(!status.success());
        let history = small_tiers(&dir);
        let txn = history.db.begin_read().unwrap();
        let last = txn
            .open_table(ROADS)
            .unwrap()
            .last()
            .unwrap()
            .unwrap()
            .0
            .value();
        drop(txn);
        let (job, copied) = merging(&history).unwrap();
        assert!(copied > 0 && job.1 <= last, "{job:?} {copied} {last}");
        finds_latest(&history, 2..=last);
        // A merge of 16 roads finishes within 12 of being due.
        for number in last + 1..=last + 16 - 16 / MERGE_SLACK {
            record(&history, &[road(number)], 0);
            finds_latest(&history, 2..=number);
        }
        assert!(merging(&history).is_none_or(|(next, _)| next != job));
        let spans = read_spans(&history.index.begin_read().unwrap()).unwrap();
        assert!(spans.contains(&Span {
            start: 2,
            end: Some(job.1),
        }));
        drop(history);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn merges_no_tier_in_a_history_of_up_to_unmerged_roads() {
        let dir = env::temp_dir().join(format!("axion-short-history-{}", std::process::id()));
        assert_eq!(UNMERGED_ROADS, 8_184);
        let cases = [
            (1, false),
            (1_024, false),
            (UNMERGED_ROADS, false),
            (UNMERGED_ROADS + 1, true),
        ];
        for (roads, merges) in cases {
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            let history = RedbHistory::open(&dir, Retention { roads, prune: true }).unwrap();
            assert_eq!(!history.tiers.is_empty(), merges, "{roads} roads");
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn tiers_bound_the_tables_of_each() {
        assert_eq!(tiers(16, 25_000), [1_024]);
        let all = tiers(TABLE_ROADS, Retention::ALL.roads.div_ceil(INDEX_TABLES));
        assert_eq!(all.len(), 9);
        assert!(all.windows(2).all(|pair| pair[1] == pair[0] * FANOUT));
    }

    #[test]
    fn finishes_a_merge_of_a_tier_no_longer_kept() {
        let dir = env::temp_dir().join(format!("axion-tx-untiered-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let history = small_tiers(&dir);
        let mut number = 1;
        while merging(&history).is_none_or(|(_, copied)| copied == 0) {
            number += 1;
            record(&history, &[road(number)], 0);
        }
        let (job, _) = merging(&history).unwrap();
        drop(history);
        let mut history = small_tiers(&dir);
        history.tiers = vec![4];
        for number in number + 1..=number + 16 - 16 / MERGE_SLACK {
            record(&history, &[road(number)], 0);
            finds_latest(&history, 2..=number);
        }
        assert_eq!(merging(&history), None);
        let spans = read_spans(&history.index.begin_read().unwrap()).unwrap();
        assert!(spans.contains(&built(job)), "{spans:?}");
        drop(history);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn merges_index_tables_and_finds_what_they_found() {
        let dir = env::temp_dir().join(format!("axion-tx-merge-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mut history = small_tiers(&dir);
        // An older follower's table, which stays as it is.
        record(&history, &[road(1)], 0);
        let txn = history.index.begin_write().unwrap();
        let new = Span {
            start: 1,
            end: Some(2),
        };
        let old = Span {
            start: 1,
            end: None,
        };
        txn.rename_table(index_table(&new.name()), index_table(&old.name()))
            .unwrap();
        txn.commit().unwrap();
        let spans =
            |history: &RedbHistory| read_spans(&history.index.begin_read().unwrap()).unwrap();
        for number in 2..=60 {
            record(&history, &[road(number)], 0);
            finds_latest(&history, 1..=number);
            if number == 30 {
                drop(history);
                history = small_tiers(&dir);
            }
        }
        let starts: Vec<_> = spans(&history).iter().map(|s| (s.start, s.end)).collect();
        assert_eq!(
            starts,
            [
                (1, None),
                (2, Some(16)),
                (16, Some(32)),
                (32, Some(48)),
                (48, Some(52)),
                (52, Some(56)),
                // Merging into 56..60, which lookups skip until it is done.
                (56, Some(58)),
                (58, Some(60)),
                (60, Some(62)),
            ]
        );
        let txn = history.index.begin_read().unwrap();
        let index = txn.open_table(index_table("tx_index_16_32")).unwrap();
        let keys: Vec<_> = index
            .iter()
            .unwrap()
            .map(|r| r.unwrap().0.value())
            .collect();
        let mut want: Vec<_> = (16..32)
            .flat_map(|n| {
                road(n)
                    .receipts
                    .into_iter()
                    .map(move |r| (prefix(&r.tx_hash), n))
            })
            .collect();
        want.sort_unstable();
        assert_eq!(keys, want);
        drop((index, txn));
        // Pruning drops a table, merged or not, once the next starts at or
        // below the first road kept, a few roads per record, and the history
        // holds the pruning durably.
        while history.first().unwrap() < Some(40) {
            record(&history, &[], 40);
        }
        history.sync().unwrap();
        history.sync_index().unwrap();
        finds_latest(&history, 40..=60);
        assert_eq!(spans(&history)[0], built((32, 48)));
        drop(history);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A road of `txs` transactions, each with a hash of its own.
    fn wide_road(number: u64, txs: u64) -> Road {
        let mut wide = road(1);
        let receipt = wide.receipts[1].clone();
        wide.number = number;
        wide.hash = *blake3::hash(&number.to_le_bytes()).as_bytes();
        wide.txs = vec![vec![7; 120]; txs as usize];
        wide.receipts = (0..txs)
            .map(|index| {
                let mut receipt = receipt.clone();
                let key = [number.to_le_bytes(), index.to_le_bytes()].concat();
                receipt.tx_hash = *blake3::hash(&key).as_bytes();
                receipt.tx_index = index;
                receipt
            })
            .collect();
        wide
    }

    /// The process's peak resident memory since it was last reset, in MiB.
    fn peak_mib() -> u64 {
        let status = fs::read_to_string("/proc/self/status").unwrap_or_default();
        let line = status.lines().find(|l| l.starts_with("VmHWM:"));
        let kib = line.and_then(|l| l.split_whitespace().nth(1)?.parse().ok());
        kib.unwrap_or(0) / 1024
    }

    /// How long opening takes, and each record after it, when the history
    /// holds far more roads than kept: `cargo test --release -p axion-follow
    /// prunes_a_long_history -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn prunes_a_long_history_in_bounded_steps() {
        const ROADS: u64 = 20_000;
        const TXS: u64 = 200;
        const KEEP: u64 = 1_024;
        let dir = env::temp_dir().join(format!("axion-long-history-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let history = RedbHistory::open(&dir, Retention::ALL).unwrap();
        for first in (1..=ROADS).step_by(100) {
            let batch: Vec<_> = (first..first + 100).map(|n| wide_road(n, TXS)).collect();
            put(&history, &batch, 0).unwrap();
        }
        history.sync().unwrap();
        drop(history);
        let bytes = fs::metadata(dir.join(HISTORY)).unwrap().len();
        // Resets the peak resident memory.
        let _ = fs::write("/proc/self/clear_refs", "5");
        let started = Instant::now();
        let keep = Retention {
            roads: KEEP,
            prune: true,
        };
        let history = RedbHistory::open(&dir, keep).unwrap();
        let opened = started.elapsed();
        let opened_mib = peak_mib();
        let (mut number, mut slowest) = (ROADS + 1, Duration::ZERO);
        loop {
            let keep_from = number + 1 - KEEP;
            let step = Instant::now();
            put(&history, &[wide_road(number, TXS)], keep_from).unwrap();
            slowest = slowest.max(step.elapsed());
            number += 1;
            // As often as the recorder makes the history durable.
            if number % 16 == 0 {
                history.sync().unwrap();
            }
            if history.first().unwrap() >= Some(keep_from) {
                break;
            }
        }
        println!(
            "{ROADS} roads of {TXS} txs, {} MiB: opened in {opened:?} at a peak of {opened_mib} \
             MiB, then caught up over {} roads, the slowest record taking {slowest:?}, at a \
             peak of {} MiB",
            bytes >> 20,
            number - ROADS - 1,
            peak_mib()
        );
        drop(history);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn refuses_a_history_layout_it_does_not_know() {
        let dir = env::temp_dir().join(format!("axion-layout-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let history = RedbHistory::open(&dir, Retention::ALL).unwrap();
        let txn = history.db.begin_read().unwrap();
        let meta = txn.open_table(HISTORY_META).unwrap();
        assert_eq!(meta.get("layout").unwrap().unwrap().value(), LAYOUT);
        drop((meta, txn));
        let txn = history.db.begin_write().unwrap();
        txn.open_table(HISTORY_META)
            .unwrap()
            .insert("layout", LAYOUT + 1)
            .unwrap();
        txn.commit().unwrap();
        drop(history);
        let err = RedbHistory::open(&dir, Retention::ALL).err().unwrap();
        assert!(err.to_string().contains("layout 2"), "{err}");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn logs_no_repair_of_a_new_database() {
        let dir = env::temp_dir().join(format!("axion-repair-log-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(HISTORY);
        assert!(repair_log(&path).is_none());
        drop(create_db(&path, None).unwrap());
        assert!(repair_log(&path).is_some());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn merges_apart_from_recording() {
        let dir = env::temp_dir().join(format!("axion-tx-merge-apart-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let history = small_tiers(&dir);
        let mut number = 1;
        while merging(&history).is_none_or(|(_, copied)| copied == 0) {
            number += 1;
            record(&history, &[road(number)], 0);
        }
        let (job, copied) = merging(&history).unwrap();
        number += 1;
        put(&history, &[road(number)], 0).unwrap();
        assert_eq!(merging(&history), Some((job, copied)));
        assert!(history.merge(0).unwrap());
        assert_eq!(merging(&history), Some((job, copied + 1)));
        // Further merge steps finish every merge without recording more roads.
        while history.merge(0).unwrap() {}
        finds_latest(&history, 2..=number);
        assert!(read_spans(&history.index.begin_read().unwrap())
            .unwrap()
            .contains(&built(job)));
        drop(history);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn drops_a_finished_merges_tables_a_step_at_a_time() {
        let dir = env::temp_dir().join(format!("axion-tx-merge-drop-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mut history = small_tiers(&dir);
        history.drop_keys = 1;
        let mut number = 1;
        while merging(&history).is_none() {
            number += 1;
            record(&history, &[road(number)], 0);
        }
        while merging(&history).is_some() {
            history.merge(0).unwrap();
        }
        let on_disk = |history: &RedbHistory| {
            let txn = history.index.begin_read().unwrap();
            let tables = txn.list_tables().unwrap();
            tables.filter(|t| t.name().starts_with(TX_INDEX)).count()
        };
        let read = read_spans(&history.index.begin_read().unwrap())
            .unwrap()
            .len();
        let mut left = on_disk(&history) - read;
        assert!(left > 1, "{left} tables left to drop");
        while left > 0 {
            finds_latest(&history, 2..=number);
            assert_eq!(history.merge(0).unwrap(), left > 1);
            left -= 1;
            assert_eq!(on_disk(&history), read + left);
        }
        assert!(!history.merge(0).unwrap());
        finds_latest(&history, 2..=number);
        drop(history);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn paces_a_merge_by_its_keys_left_and_its_deadline() {
        let keys = 768_000;
        for (next, left, pace) in [
            // Started on time, a merge spreads its keys over 3/4 of its tier.
            (2048, keys, 1000),
            // Copying done ahead, as while idle, lowers the pace.
            (2048, keys / 10, 100),
            (2560, keys / 3, 1000),
            // Late, it copies no more than twice its average per road.
            (2600, keys, 1500),
            (2816, keys / 10, 1500),
            (9000, keys, 1500),
            (2048, 0, 0),
        ] {
            assert_eq!(
                merge_pace(1024, 2048, next, keys, left),
                pace,
                "{next} {left}"
            );
        }
        // So a late merge's step for a full batch copies no more than 2x
        // its average for those roads.
        let batch = 1024 * merge_pace(1024, 2048, 9000, keys, keys);
        assert_eq!(batch, 2 * keys / 1024 * 1024);
        assert_eq!(merge_pace(4, 4, 9, 3, 3), 2);
    }

    #[test]
    fn keeps_merges_up_with_recording_that_never_idles() {
        let dir = env::temp_dir().join(format!("axion-tx-merge-pace-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mut history = small_tiers(&dir);
        history.step = 64;
        let template = road(1).receipts[1].clone();
        let hash = |number: u64, i: u64| {
            let mut hash = [0; 32];
            hash[..8].copy_from_slice(&(number << 32 | i).to_be_bytes());
            hash
        };
        let big = |number| {
            let mut road = road(number);
            road.txs = Vec::new();
            road.receipts = (0..256)
                .map(|i| {
                    let mut receipt = template.clone();
                    receipt.tx_hash = hash(number, i);
                    receipt.tx_index = i as _;
                    receipt
                })
                .collect();
            road
        };
        // Two roads a write, each with more keys than a step copies, and
        // one step after it, as when roads are always waiting.
        for first in (2..200).step_by(2) {
            let last = first + 1;
            record(&history, &[big(first), big(last)], 0);
            let txn = history.index.begin_read().unwrap();
            for job in open(&txn, TX_MERGES).unwrap().unwrap().iter().unwrap() {
                let (tier, job) = job.unwrap();
                let (tier, to) = (tier.value(), job.value().1);
                assert!(last < to + tier, "tier {tier} to {to} at {last}");
            }
        }
        for number in [2, 100, 199] {
            let (road, at) = history.tx(&hash(number, 7), u64::MAX).unwrap().unwrap();
            assert_eq!((road, at), (number, 7));
        }
        drop(history);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn counts_the_keys_merges_have_left() {
        let dir = env::temp_dir().join(format!("axion-tx-merge-backlog-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let history = small_tiers(&dir);
        let backlog = |history: &RedbHistory| {
            let txn = history.index.begin_write().unwrap();
            let backlog = super::backlog(&txn).unwrap();
            txn.abort().unwrap();
            backlog
        };
        let mut number = 1;
        while merging(&history).is_none() {
            number += 1;
            put(&history, &[road(number)], 0).unwrap();
            history.merge(0).unwrap();
        }
        let (_, left) = backlog(&history);
        assert!(left > 0);
        let jobs = history
            .index
            .begin_read()
            .unwrap()
            .open_table(TX_MERGES)
            .unwrap()
            .len()
            .unwrap();
        history.merge(0).unwrap();
        assert_eq!(backlog(&history).1, left - jobs);
        while history.merge(u64::MAX).unwrap() {}
        let spans = read_spans(&history.index.begin_read().unwrap()).unwrap();
        assert_eq!(backlog(&history), (spans.len() as u64, 0));
        drop(history);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn keeps_no_road_for_history_none() {
        let dir = std::env::temp_dir().join(format!("axion-no-history-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let store = RedbStore::open(&dir, Retention::ALL).unwrap();
        store.record(&shared(&[road(2), road(3)]), 0).unwrap();
        // A road an older follower recorded beside the state.
        let txn = store.0 .0.begin_write().unwrap();
        txn.open_table(ROADS)
            .unwrap()
            .insert(1, history::encode(&road(1)).as_slice())
            .unwrap();
        txn.commit().unwrap();
        drop(store);
        let none = Retention {
            roads: 0,
            prune: true,
        };
        let store = RedbStore::open(&dir, none).unwrap();
        assert_eq!(store.first().unwrap(), None);
        for number in 1..=3 {
            assert!(store.road(number).unwrap().is_none(), "road {number}");
        }
        assert!(open(&store.0 .0.begin_read().unwrap(), ROADS)
            .unwrap()
            .is_none());
        drop(store);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn moves_roads_recorded_beside_the_state() {
        let dir = std::env::temp_dir().join(format!("axion-old-history-{}", std::process::id()));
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
        move_old_history(&state, &history, Retention::ALL).unwrap();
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
