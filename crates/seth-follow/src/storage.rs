//! What the follower keeps on disk, as traits, so the state and the road
//! history can live in any store. [`crate::store::RedbStore`] keeps both in
//! redb.

use std::collections::BTreeMap;
use std::sync::Arc;

use seth_executor::{FlatState, Row, Rows};
use seth_giga::block::Tip;
use seth_lthash::LtHash;

use crate::history::Road;
use crate::Computed;

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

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

    /// Saves the rows as they are as the checked state of `road`.
    fn start_at(&self, road: u64, tip: &Tip, lattice: &LtHash) -> Result<()>;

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
}

/// The executed roads, kept for the RPC.
pub trait History: Send + Sync {
    /// Records an executed road and drops the roads below `keep_from`. The
    /// record may stay in memory until [`History::sync`]; one lost in a
    /// crash is recorded again when its road executes again.
    fn record(&self, road: &Road, keep_from: u64) -> Result<()>;

    /// The recorded road `number`.
    fn road(&self, number: u64) -> Result<Option<Road>>;

    /// The recorded road whose block hash is `hash`.
    fn road_by_hash(&self, hash: &[u8; 32]) -> Result<Option<Road>>;

    /// The recorded road holding transaction `hash`, and its index there.
    fn tx(&self, hash: &[u8; 32]) -> Result<Option<(Road, usize)>>;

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
}

impl<T: State + History> Store for T {}
