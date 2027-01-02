//! What the follower keeps on disk, as traits, so the state and the road
//! history can live in any store. [`crate::store::RedbStore`] keeps both in
//! redb; [`crate::changelog`] keeps the state in logs beside redb history.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use axion_flat_state::{FlatState, Layer, Row, Rows, SharedRow};
use axion_giga::apphash::Hash;
use axion_giga::block::Tip;
use axion_lthash::LtHash;
use axion_state_layout::flat::Database;

use crate::changelog;
use crate::history::Road;
use crate::store::{self, RedbStore};

/// The hashes Axion computed for one road, to explain a divergence.
#[derive(Debug, Clone, PartialEq)]
pub struct Computed {
    pub app: Hash,
    pub state: Hash,
    pub bud: Hash,
    pub receipts: Hash,
}

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// Tips held a third hash, 32 bytes more, before `block_info` rows replaced
/// the cursor row.
pub(crate) const OLD_TIP: &str = "the state was saved in an older format; \
    start from an empty data directory, or import or restore a current snapshot into one";

/// Why a store refuses state from a different network or an older commitment.
pub const OTHER_NETWORK: &str = "the network's committee, first road, chain ID, gas limit, \
    genesis alloc, epoch parameters or PQ schedule differ from those this state followed, or the state \
    predates the current app hash format; reset the network and follow it from an empty data directory";

/// Whether a FlatKV value has a valid length for its database, including its header.
pub fn valid_row_length(database: Database, len: usize) -> bool {
    match database {
        Database::Account => matches!(len, 49 | 81),
        Database::Code => len > 9,
        Database::Storage => len == 41,
        Database::Misc => len >= 9,
    }
}

/// A writer borrows the stored bytes without expanding shared rows back
/// into vectors. The changelog retains handles only after its log is durable.
pub(crate) trait SaveValue: Sync {
    fn parts(&self) -> (Database, &[u8]);

    fn retain(&self) -> SharedRow {
        let (database, value) = self.parts();
        SharedRow::from_slice(database, value)
    }
}

impl SaveValue for Row {
    fn parts(&self) -> (Database, &[u8]) {
        (self.0, &self.1)
    }
}

impl SaveValue for SharedRow {
    fn parts(&self) -> (Database, &[u8]) {
        (self.database(), self.value())
    }

    fn retain(&self) -> SharedRow {
        self.clone()
    }
}

/// A saved follower: the next road, the last checked road, the tip, the
/// unchecked roads' hashes and the state.
pub type Saved = (u64, u64, Tip, BTreeMap<u64, Computed>, FlatState);

/// The follower's state: its FlatKV rows, their lattice hash, the tip and
/// the hashes of executed roads no AppQC has checked yet. A save is atomic,
/// so a crash leaves the previous one whole.
pub trait State: Send + Sync {
    /// The last save, or `None` if nothing was saved yet.
    fn load(&self) -> Result<Option<Saved>>;

    /// Whether a tip was saved, even one that no longer loads. Rows without
    /// one are an import that did not finish.
    fn has_tip(&self) -> Result<bool>;

    /// Fails unless `committee` is the one saved: the state was checked
    /// against that committee only. Saves it on first use, which must be on
    /// a `fresh` store, one that started empty or was just imported.
    fn check_committee(&self, committee: &[u8], fresh: bool) -> Result<()>;

    /// Writes `rows` into an empty store. The store holds no state until
    /// [`State::start_at`] saves a tip over them.
    fn import(&self, rows: &mut dyn Iterator<Item = Result<(Vec<u8>, Row)>>) -> Result<()>;

    /// Saves the rows as they are as the checked state of `road`, imported
    /// with the tip's app hash.
    fn start_at(&self, road: u64, tip: &Tip, lattice: &LtHash) -> Result<()>;

    /// The app hash this state was imported with, if it was imported.
    fn imported(&self) -> Result<Option<Hash>>;

    /// Writes the `changes` to the rows and replaces the tip, its lattice
    /// hash and the unchecked roads. Returns the saved rows, to read the
    /// state from. Callers save through [`Store::save`].
    fn write<'a>(
        &self,
        at: (u64, u64, &Tip),
        unchecked: &mut dyn Iterator<Item = (&'a u64, &'a Computed)>,
        changes: &mut dyn Iterator<Item = (&'a [u8], Option<&'a Row>)>,
        lattice: &LtHash,
    ) -> Result<Arc<dyn Rows>>;

    /// Save a frozen layer. Stores retaining values may share them. The
    /// default streams the same changes to the ordinary writer.
    fn write_layer<'a>(
        &self,
        at: (u64, u64, &Tip),
        unchecked: &mut dyn Iterator<Item = (&'a u64, &'a Computed)>,
        layer: &'a Layer,
        lattice: &LtHash,
    ) -> Result<Arc<dyn Rows>> {
        self.write(at, unchecked, &mut layer.changes(), lattice)
    }
}

/// The executed roads, kept for the RPC.
pub trait History: Send + Sync {
    /// Records executed `roads` and drops the roads below `keep_from`. The
    /// records may stay in memory until [`History::sync`]; one lost in a
    /// crash is recorded again when its road executes again.
    fn record(&self, roads: &[Arc<Road>], keep_from: u64) -> Result<()>;

    /// Indexes the transactions of recorded `roads` by hash, skipping those
    /// already indexed. Until a road is indexed, [`History::tx`] does not
    /// find its transactions.
    fn index(&self, _roads: &[Arc<Road>]) -> Result<()> {
        Ok(())
    }

    /// Makes every road indexed so far durable, and drops the index tables
    /// of pruned roads.
    fn sync_index(&self) -> Result<()> {
        Ok(())
    }

    /// Copies into each merge of index tables in progress its share of keys
    /// for `roads` newly recorded roads, or a short step's when that is
    /// less, starting merges due, and tells whether any is left. A merge
    /// runs in writes of its own, so recording waits on one call's work at
    /// most, which grows with `roads`.
    fn merge(&self, roads: u64) -> Result<bool>;

    /// The recorded road `number`.
    fn road(&self, number: u64) -> Result<Option<Road>>;

    /// The recorded road whose block hash is `hash`.
    fn road_by_hash(&self, hash: &[u8; 32]) -> Result<Option<Road>>;

    /// The number of the oldest recorded road.
    fn first(&self) -> Result<Option<u64>>;

    /// The number of the latest recorded road below `before` holding
    /// transaction `hash`, and its index there.
    fn tx(&self, hash: &[u8; 32], before: u64) -> Result<Option<(u64, usize)>>;

    /// Makes every road recorded so far durable.
    fn sync(&self) -> Result<()>;
}

/// A store keeping both the state and the history.
pub trait Store: State + History {
    /// Makes the recorded roads durable, then [`State::write`]s, so a saved
    /// tip's road is always in the history.
    fn save<'a>(
        &self,
        at: (u64, u64, &Tip),
        unchecked: &mut dyn Iterator<Item = (&'a u64, &'a Computed)>,
        changes: &mut dyn Iterator<Item = (&'a [u8], Option<&'a Row>)>,
        lattice: &LtHash,
    ) -> Result<Arc<dyn Rows>> {
        self.sync()?;
        self.write(at, unchecked, changes, lattice)
    }

    /// As in [`Store::save`], sync history before committing the new tip.
    fn save_layer<'a>(
        &self,
        at: (u64, u64, &Tip),
        unchecked: &mut dyn Iterator<Item = (&'a u64, &'a Computed)>,
        layer: &'a Layer,
        lattice: &LtHash,
    ) -> Result<Arc<dyn Rows>> {
        self.sync()?;
        self.write_layer(at, unchecked, layer, lattice)
    }
}

impl<T: State + History> Store for T {}

/// A store whose state is kept by `S` and whose history by `H`.
pub struct Split<S, H>(pub S, pub H);

impl<S: State, H: Send + Sync> State for Split<S, H> {
    fn load(&self) -> Result<Option<Saved>> {
        self.0.load()
    }

    fn has_tip(&self) -> Result<bool> {
        self.0.has_tip()
    }

    fn check_committee(&self, committee: &[u8], fresh: bool) -> Result<()> {
        self.0.check_committee(committee, fresh)
    }

    fn import(&self, rows: &mut dyn Iterator<Item = Result<(Vec<u8>, Row)>>) -> Result<()> {
        self.0.import(rows)
    }

    fn start_at(&self, road: u64, tip: &Tip, lattice: &LtHash) -> Result<()> {
        self.0.start_at(road, tip, lattice)
    }

    fn imported(&self) -> Result<Option<Hash>> {
        self.0.imported()
    }

    fn write<'a>(
        &self,
        at: (u64, u64, &Tip),
        unchecked: &mut dyn Iterator<Item = (&'a u64, &'a Computed)>,
        changes: &mut dyn Iterator<Item = (&'a [u8], Option<&'a Row>)>,
        lattice: &LtHash,
    ) -> Result<Arc<dyn Rows>> {
        self.0.write(at, unchecked, changes, lattice)
    }

    fn write_layer<'a>(
        &self,
        at: (u64, u64, &Tip),
        unchecked: &mut dyn Iterator<Item = (&'a u64, &'a Computed)>,
        layer: &'a Layer,
        lattice: &LtHash,
    ) -> Result<Arc<dyn Rows>> {
        self.0.write_layer(at, unchecked, layer, lattice)
    }
}

impl<S: Send + Sync, H: History> History for Split<S, H> {
    fn record(&self, roads: &[Arc<Road>], keep_from: u64) -> Result<()> {
        self.1.record(roads, keep_from)
    }

    fn index(&self, roads: &[Arc<Road>]) -> Result<()> {
        self.1.index(roads)
    }

    fn sync_index(&self) -> Result<()> {
        self.1.sync_index()
    }

    fn merge(&self, roads: u64) -> Result<bool> {
        self.1.merge(roads)
    }

    fn road(&self, number: u64) -> Result<Option<Road>> {
        self.1.road(number)
    }

    fn road_by_hash(&self, hash: &[u8; 32]) -> Result<Option<Road>> {
        self.1.road_by_hash(hash)
    }

    fn first(&self) -> Result<Option<u64>> {
        self.1.first()
    }

    fn tx(&self, hash: &[u8; 32], before: u64) -> Result<Option<(u64, usize)>> {
        self.1.tx(hash, before)
    }

    fn sync(&self) -> Result<()> {
        self.1.sync()
    }
}

/// The kinds of state store the follower can keep.
#[derive(Clone, Copy, Debug)]
pub enum Backend {
    Redb,
    Changelog,
    #[cfg(feature = "fuzzing")]
    Memory,
}

/// The roads of history a store keeps.
#[derive(Clone, Copy, Debug)]
pub struct Retention {
    /// The number of latest roads kept.
    pub roads: u64,
    /// Whether to drop older roads found on opening, rather than refuse them.
    pub prune: bool,
}

impl Retention {
    /// Keeps every road.
    pub const ALL: Self = Self {
        roads: u64::MAX,
        prune: false,
    };

    /// Whether no road is kept, as with `--history none`.
    pub fn keeps_none(self) -> bool {
        self.roads == 0 && self.prune
    }
}

impl Backend {
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "redb" => Some(Self::Redb),
            "changelog" => Some(Self::Changelog),
            _ => None,
        }
    }

    pub fn open(self, dir: &Path, keep: Retention) -> Result<Box<dyn Store>> {
        self.check(dir)?;
        Ok(match self {
            Self::Redb => Box::new(RedbStore::open(dir, keep)?),
            Self::Changelog => Box::new(changelog::open(dir, keep)?),
            #[cfg(feature = "fuzzing")]
            Self::Memory => Box::new(RedbStore::open_memory(keep)?),
        })
    }

    /// Builds the state for `dir` with `build` apart from it, and moves it
    /// into place only if `build` succeeds.
    pub fn build(self, dir: &Path, build: impl FnOnce(&dyn State) -> Result<()>) -> Result<()> {
        self.check(dir)?;
        match self {
            Self::Redb => RedbStore::build(dir, build),
            Self::Changelog => changelog::build(dir, build),
            #[cfg(feature = "fuzzing")]
            Self::Memory => Err("memory backend does not support standalone builds".into()),
        }
    }

    /// Whether `dir` holds an import that did not finish.
    pub fn importing(self, dir: &Path) -> bool {
        match self {
            Self::Redb => store::importing(dir),
            Self::Changelog => changelog::importing(dir),
            #[cfg(feature = "fuzzing")]
            Self::Memory => false,
        }
    }

    /// Refuses `dir` if it holds the state of another backend.
    fn check(self, dir: &Path) -> Result<()> {
        let (selected, other, name) = match self {
            Self::Redb => (store::FILE, changelog::DIR, "changelog"),
            Self::Changelog => (changelog::DIR, store::FILE, "redb"),
            #[cfg(feature = "fuzzing")]
            Self::Memory => return Ok(()),
        };
        if dir.join(other).exists() {
            if dir.join(selected).exists() {
                return Err(format!(
                    "{}: Both state.redb and state/ exist. Use --data to select a directory with one store.",
                    dir.display()
                )
                .into());
            }
            return Err(format!(
                "{}: To open the {name} state, pass --store {name}",
                dir.display()
            )
            .into());
        }
        Ok(())
    }
}

/// Where a test stops an import, as a crash would.
#[cfg(any(test, feature = "test-support"))]
pub mod crash {
    use std::cell::Cell;

    thread_local! {
        pub static AT: Cell<Option<&'static str>> = const { Cell::new(None) };
    }

    pub fn point(step: &'static str) {
        if AT.get() == Some(step) {
            panic!("crashed at {step}");
        }
        if cfg!(debug_assertions)
            && std::env::var_os("AXION_FOLLOW_STOP_AT").is_some_and(|at| at == step)
        {
            println!("stopped at {step}");
            loop {
                std::thread::park();
            }
        }
    }
}

/// In a debug build, `AXION_FOLLOW_STOP_AT=<step>` holds the process at that
/// step of an import until it is killed.
#[cfg(not(any(test, feature = "test-support")))]
pub mod crash {
    pub fn point(step: &'static str) {
        if cfg!(debug_assertions)
            && std::env::var_os("AXION_FOLLOW_STOP_AT").is_some_and(|at| at == step)
        {
            println!("stopped at {step}");
            loop {
                std::thread::park();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn suggests_switching_backends_only_for_a_single_store() {
        let data = tempfile::tempdir().unwrap();
        let dir = data.path();
        let redb = dir.join(store::FILE);
        fs::write(&redb, b"saved").unwrap();
        Backend::Redb.check(dir).unwrap();
        let err = Backend::Changelog.check(dir).unwrap_err();
        assert!(err.to_string().contains("pass --store redb"));

        fs::create_dir(dir.join(changelog::DIR)).unwrap();
        for backend in [Backend::Redb, Backend::Changelog] {
            let err = backend.check(dir).unwrap_err().to_string();
            assert!(
                err.starts_with(&format!("{}: Both state.redb and state/", dir.display())),
                "{err}"
            );
            assert!(err.contains("Use --data"), "{err}");
            assert!(!err.contains("--store"), "{err}");
        }

        fs::remove_file(redb).unwrap();
        Backend::Changelog.check(dir).unwrap();
        let err = Backend::Redb.check(dir).unwrap_err();
        assert!(err.to_string().contains("pass --store changelog"));
    }
}
