//! The follower's state as logs. Rows are split into shards by a hash of
//! their key. A save appends its changes to each shard's log and syncs them
//! in parallel, then appends the tip to a log of its own, which commits it:
//! on reopening, a shard's frames after the last committed tip are dropped.
//! Only the save after it can have been interrupted, so a log holding a later
//! one means that tips were lost, and is refused with every file as it was.
//! Every row is held in memory, and a shard whose log outgrows its snapshot
//! writes a new snapshot and empties the log.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, ErrorKind, Write};
use std::iter;
use std::ops::Bound::{Included, Unbounded};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::thread;

use axion_engine::StateReadError;
use axion_flat_state::{FlatState, Layer, Row, Rows, SharedRow};
use axion_giga::apphash::Hash;
use axion_giga::block::Tip;
use axion_lthash::LtHash;

use crate::storage::{self, crash, Result, Retention, Split, State, OTHER_NETWORK};
use crate::store::{array, database_byte, database_of, hashes, RedbHistory};
use crate::Computed;

const SHARDS: usize = 8;
pub(crate) const DIR: &str = "state";
pub(crate) const IMPORTING: &str = "importing-state";
const TIPS: &str = "tips";
const COMMITTEE: &str = "committee";
const IMPORTED: &str = "imported";
const LOG: &str = "log";
const SNAPSHOT: &str = "snapshot";
const LOCK: &str = "lock";
/// The smallest log that a shard rewrites into a snapshot.
const MIN_SNAPSHOT: u64 = 64 << 20;
/// Rows written per frame.
const FRAME_ROWS: usize = 100_000;
/// A frame's payload length, save and check.
const HEADER: usize = 4 + 8 + 8;
/// The least of a file that a disk writes at once.
const SECTOR: usize = 512;
const DELETED: u8 = u8::MAX;

pub type ChangelogStore = Split<ChangelogState, RedbHistory>;

/// Opens the store in `dir`: the state in its own directory and the history
/// in redb.
pub fn open(dir: &Path, keep: Retention) -> Result<ChangelogStore> {
    let state = ChangelogState::open(&dir.join(DIR))?;
    File::open(dir)?.sync_all()?;
    Ok(Split(state, RedbHistory::open(dir, keep)?))
}

/// Builds the state for `dir` with `build` in a directory of its own, and
/// moves it into place only if `build` succeeds. Whatever was there is
/// replaced, so the caller checks first that it holds nothing.
pub fn build(dir: &Path, build: impl FnOnce(&dyn State) -> Result<()>) -> Result<()> {
    let path = dir.join(IMPORTING);
    remove_dir(&path)?;
    let built = ChangelogState::open(&path)?;
    if let Err(e) = build(&built) {
        drop(built);
        let _ = fs::remove_dir_all(&path);
        return Err(e);
    }
    drop(built);
    crash::point("built");
    remove_dir(&dir.join(DIR))?;
    crash::point("removed");
    fs::rename(&path, dir.join(DIR))?;
    crash::point("moved");
    Ok(File::open(dir)?.sync_all()?)
}

/// Whether `dir` holds an import that did not finish.
pub(crate) fn importing(dir: &Path) -> bool {
    dir.join(IMPORTING).exists()
}

/// The state kept in logs.
pub struct ChangelogState {
    dir: PathBuf,
    /// Held while open, so that one follower at a time uses the state.
    _lock: File,
    rows: Arc<Shards>,
    logs: Vec<Mutex<Log>>,
    tips: Mutex<Log>,
    /// The last committed tip, as written.
    tip: Mutex<Option<Vec<u8>>>,
    /// The save the next frames belong to. Every earlier one is committed.
    pending: AtomicU64,
}

// Saves replace whole values under the shard lock. A reader retaining the
// old row for sealing can release the lock before the next save.
type Map = BTreeMap<Box<[u8]>, SharedRow>;

/// Every row, by shard.
struct Shards(Vec<RwLock<Map>>);

struct Log {
    dir: PathBuf,
    file: File,
    bytes: u64,
    snapshot: u64,
}

impl ChangelogState {
    fn open(dir: &Path) -> Result<Self> {
        fs::create_dir_all(dir)?;
        let lock = File::create(dir.join(LOCK))?;
        lock.try_lock()
            .map_err(|e| format!("{}: in use by another follower: {e}", dir.display()))?;
        let (last, tips) = read_tips(dir)?;
        let committed = last.as_ref().map_or(0, |(seq, _)| *seq);
        let read = thread::scope(|s| {
            let shards = (0..SHARDS).map(|i| {
                let dir = dir.join(format!("s{i}"));
                s.spawn(move || read_shard(&dir, committed))
            });
            let shards: Vec<_> = shards.collect();
            shards
                .into_iter()
                .map(|h| h.join().expect("reading a shard panicked"))
                .collect::<Result<Vec<_>>>()
        })?;
        // Every file is sound, so the tails can go.
        let tips = Log::open(dir, TIPS, tips, 0)?;
        let (mut logs, mut maps) = (Vec::new(), Vec::new());
        for (i, (map, extent, snapshot)) in read.into_iter().enumerate() {
            let dir = dir.join(format!("s{i}"));
            fs::create_dir_all(&dir)?;
            let log = Log::open(&dir, LOG, extent, snapshot)?;
            File::open(dir)?.sync_all()?;
            logs.push(Mutex::new(log));
            maps.push(RwLock::new(map));
        }
        File::open(dir)?.sync_all()?;
        Ok(Self {
            dir: dir.into(),
            _lock: lock,
            rows: Arc::new(Shards(maps)),
            logs,
            tips: Mutex::new(tips),
            tip: Mutex::new(last.map(|(_, tip)| tip)),
            pending: AtomicU64::new(committed + 1),
        })
    }

    fn write_parts<'a, V: SaveValue>(
        &self,
        at: (u64, u64, &Tip),
        unchecked: &mut dyn Iterator<Item = (&'a u64, &'a Computed)>,
        parts: &[Part<'_, V>],
        lattice: &LtHash,
    ) -> Result<Arc<dyn Rows>> {
        let seq = self.pending.load(SeqCst);
        self.each_shard(parts, |log, _, part| log.append(seq, part, true))?;
        self.commit(encode_tip(at, lattice, unchecked))?;
        self.apply(parts)?;
        Ok(self.rows.clone())
    }

    /// Applies `parts` to the rows in memory and rewrites the snapshot of
    /// each shard whose log has outgrown it.
    fn apply<V: SaveValue>(&self, parts: &[Part<'_, V>]) -> Result<()> {
        let committed = self.pending.load(SeqCst) - 1;
        self.each_shard(parts, |log, rows, part| {
            {
                let mut rows = rows.write().unwrap_or_else(PoisonError::into_inner);
                for (key, row) in part {
                    match row {
                        Some(row) => rows.insert((*key).into(), row.retain()),
                        None => rows.remove(*key),
                    };
                }
            }
            if log.bytes > log.snapshot.max(MIN_SNAPSHOT) {
                let rows = rows.read().unwrap_or_else(PoisonError::into_inner);
                log.snapshot(committed, &rows)?;
            }
            Ok(())
        })
    }

    /// Runs `f` on every shard's log, rows and part at once.
    fn each_shard<P: Sync>(
        &self,
        parts: &[P],
        f: impl Fn(&mut Log, &RwLock<Map>, &P) -> Result<()> + Sync,
    ) -> Result<()> {
        thread::scope(|s| {
            let runs: Vec<_> = (0..SHARDS)
                .map(|i| {
                    let f = &f;
                    s.spawn(move || {
                        let mut log = self.logs[i].lock().unwrap_or_else(PoisonError::into_inner);
                        f(&mut log, &self.rows.0[i], &parts[i])
                    })
                })
                .collect();
            runs.into_iter()
                .try_for_each(|h| h.join().expect("a shard panicked"))
        })
    }

    /// Commits the pending save with `tip`.
    fn commit(&self, tip: Vec<u8>) -> Result<()> {
        let seq = self.pending.load(SeqCst);
        let mut tips = self.tips.lock().unwrap_or_else(PoisonError::into_inner);
        tips.append_frame(seq, &tip)?;
        tips.file.sync_data()?;
        self.pending.store(seq + 1, SeqCst);
        if tips.bytes > MIN_SNAPSHOT {
            tips.rewrite(TIPS, &[frame(seq, &tip)])?;
        }
        *self.tip.lock().unwrap_or_else(PoisonError::into_inner) = Some(tip);
        Ok(())
    }
}

impl State for ChangelogState {
    fn load(&self) -> Result<Option<storage::Saved>> {
        let tip = self.tip.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(tip) = tip.as_deref() else {
            if self.rows.0.iter().any(|rows| {
                !rows
                    .read()
                    .unwrap_or_else(PoisonError::into_inner)
                    .is_empty()
            }) {
                return Err("rows without a tip: an import did not finish".into());
            }
            return Ok(None);
        };
        let (next, checked, tip, lattice, computed) = decode_tip(tip)?;
        if checked >= next {
            return Err(format!("checked road {checked} not below road {next}").into());
        }
        if let Some(road) = computed.keys().find(|&&r| r <= checked || r >= next) {
            return Err(format!("unchecked road {road} out of range").into());
        }
        let rows: Arc<dyn Rows> = self.rows.clone();
        let state = FlatState::over(rows, lattice)?;
        Ok(Some((next, checked, tip, computed, state)))
    }

    fn has_tip(&self) -> Result<bool> {
        Ok(self.pending.load(SeqCst) > 1)
    }

    fn check_committee(&self, committee: &[u8], fresh: bool) -> Result<()> {
        let path = self.dir.join(COMMITTEE);
        match fs::read(&path) {
            Ok(saved) if saved == committee => Ok(()),
            Ok(_) => Err(OTHER_NETWORK.into()),
            Err(e) if e.kind() != ErrorKind::NotFound => Err(e.into()),
            Err(_) if !fresh => Err("the state was saved without the committee it followed; \
                                     import it again or start from an empty directory"
                .into()),
            Err(_) => write_file(&self.dir, COMMITTEE, committee),
        }
    }

    fn import(&self, rows: &mut dyn Iterator<Item = Result<(Vec<u8>, Row)>>) -> Result<()> {
        let mut rows = rows.peekable();
        while rows.peek().is_some() {
            let batch = rows.by_ref().take(FRAME_ROWS).collect::<Result<Vec<_>>>()?;
            let parts = partition(batch.iter().map(|(key, row)| (key.as_slice(), Some(row))));
            let seq = self.pending.load(SeqCst);
            self.each_shard(&parts, |log, _, part| log.append(seq, part, false))?;
            self.apply(&parts)?;
        }
        self.each_shard(&[(); SHARDS], |log, _, ()| Ok(log.file.sync_data()?))
    }

    fn start_at(&self, road: u64, tip: &Tip, lattice: &LtHash) -> Result<()> {
        let next = road.checked_add(1).ok_or("road out of range")?;
        write_file(&self.dir, IMPORTED, &tip.app_hash)?;
        self.commit(encode_tip(
            (next, road, tip),
            lattice,
            &mut std::iter::empty(),
        ))
    }

    fn imported(&self) -> Result<Option<Hash>> {
        match fs::read(self.dir.join(IMPORTED)) {
            Ok(hash) => Ok(Some(hash.try_into().map_err(|_| "bad imported app hash")?)),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn write<'a>(
        &self,
        at: (u64, u64, &Tip),
        unchecked: &mut dyn Iterator<Item = (&'a u64, &'a Computed)>,
        changes: &mut dyn Iterator<Item = (&'a [u8], Option<&'a Row>)>,
        lattice: &LtHash,
    ) -> Result<Arc<dyn Rows>> {
        self.write_parts(at, unchecked, &partition(changes), lattice)
    }

    fn write_layer<'a>(
        &self,
        at: (u64, u64, &Tip),
        unchecked: &mut dyn Iterator<Item = (&'a u64, &'a Computed)>,
        layer: &'a Layer,
        lattice: &LtHash,
    ) -> Result<Arc<dyn Rows>> {
        self.write_parts(at, unchecked, &partition(layer.shared_changes()), lattice)
    }
}

impl Rows for Shards {
    fn get(&self, key: &[u8]) -> std::result::Result<Option<Row>, StateReadError> {
        Ok(self.get_shared(key)?.map(SharedRow::unwrap_or_clone))
    }

    fn get_shared(&self, key: &[u8]) -> std::result::Result<Option<SharedRow>, StateReadError> {
        let rows = self.0[shard(key)]
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        Ok(rows.get(key).cloned())
    }

    fn prefixed(&self, prefix: &[u8]) -> std::result::Result<Vec<(Vec<u8>, Row)>, StateReadError> {
        let mut found = Vec::new();
        for rows in &self.0 {
            let rows = rows.read().unwrap_or_else(PoisonError::into_inner);
            let range = rows.range::<[u8], _>((Included(prefix), Unbounded));
            found.extend(
                range
                    .take_while(|(key, _)| key.starts_with(prefix))
                    .map(|(key, row)| (key.to_vec(), row.as_ref().clone())),
            );
        }
        found.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        Ok(found)
    }
}

impl Log {
    /// Opens the log `name` in `dir` at the end of what it keeps, dropping
    /// an unfinished or damaged tail.
    fn open(dir: &Path, name: &str, extent: Extent, snapshot: u64) -> Result<Self> {
        let path = dir.join(name);
        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        let Extent { kept, len } = extent;
        if kept != len {
            tracing::warn!(
                path = %path.display(),
                kept,
                dropped = len - kept,
                "dropping the unfinished or damaged end of a log"
            );
            file.set_len(kept)?;
            file.sync_all()?;
        }
        Ok(Self {
            dir: dir.into(),
            file,
            bytes: kept,
            snapshot,
        })
    }

    /// Appends `rows` as frames of save `seq`.
    fn append<V: SaveValue>(
        &mut self,
        seq: u64,
        rows: &[(&[u8], Option<&V>)],
        sync: bool,
    ) -> Result<()> {
        if rows.is_empty() {
            return Ok(());
        }
        let mut out = Vec::new();
        for chunk in rows.chunks(FRAME_ROWS) {
            let mut payload = Vec::new();
            for (key, row) in chunk {
                put(&mut payload, key, row.map(std::borrow::Borrow::borrow))?;
            }
            out.extend(frame(seq, &payload));
        }
        self.file.write_all(&out)?;
        self.bytes += out.len() as u64;
        if sync {
            self.file.sync_data()?;
        }
        Ok(())
    }

    fn append_frame(&mut self, seq: u64, payload: &[u8]) -> Result<()> {
        let frame = frame(seq, payload);
        self.file.write_all(&frame)?;
        self.bytes += frame.len() as u64;
        Ok(())
    }

    /// Writes `rows`, as of save `seq`, as the snapshot and empties the log.
    fn snapshot(&mut self, seq: u64, rows: &Map) -> Result<()> {
        let tmp = self.dir.join("snapshot.tmp");
        let mut file = BufWriter::new(File::create(&tmp)?);
        let mut written = 0;
        let mut payload = Vec::new();
        for (i, (key, row)) in rows.iter().enumerate() {
            put(&mut payload, key, Some(row))?;
            if (i + 1) % FRAME_ROWS == 0 || i + 1 == rows.len() {
                written += write_frame(&mut file, seq, &std::mem::take(&mut payload))?;
            }
        }
        if rows.is_empty() {
            written += write_frame(&mut file, seq, &payload)?;
        }
        file.into_inner().map_err(|e| e.into_error())?.sync_all()?;
        fs::rename(&tmp, self.dir.join(SNAPSHOT))?;
        File::open(&self.dir)?.sync_all()?;
        self.file.set_len(0)?;
        self.file.sync_all()?;
        self.snapshot = written;
        self.bytes = 0;
        Ok(())
    }

    /// Replaces the file `name` with `frames`.
    fn rewrite(&mut self, name: &str, frames: &[Vec<u8>]) -> Result<()> {
        write_file(&self.dir, name, &frames.concat())?;
        self.file = OpenOptions::new().append(true).open(self.dir.join(name))?;
        self.bytes = frames.iter().map(|f| f.len() as u64).sum();
        Ok(())
    }
}

/// A committed save and its tip.
type Committed = (u64, Vec<u8>);

/// How many of a log's `len` bytes to keep.
struct Extent {
    kept: u64,
    len: u64,
}

/// Reads the last whole tip in `dir`, and how much of the log to keep.
fn read_tips(dir: &Path) -> Result<(Option<Committed>, Extent)> {
    let path = dir.join(TIPS);
    let bytes = read(&path)?;
    let (found, end) = frames(&bytes);
    // A later whole tip proves this isn't a torn tail. Rolling back here
    // would also truncate the shards to an earlier save.
    if following(&bytes, end).next().is_some() {
        return Err(format!("{}: corrupt frame at byte {end}", path.display()).into());
    }
    let last = found
        .last()
        .map(|(seq, payload, _)| (*seq, payload.to_vec()));
    let extent = Extent {
        kept: end as u64,
        len: bytes.len() as u64,
    };
    Ok((last, extent))
}

/// Reads the rows of the shard in `dir` as of save `committed`, how much of
/// its log to keep and the size of its snapshot.
fn read_shard(dir: &Path, committed: u64) -> Result<(Map, Extent, u64)> {
    let mut rows = Map::new();
    let snapshot = read(&dir.join(SNAPSHOT))?;
    let (found, end) = frames(&snapshot);
    if end != snapshot.len() {
        return Err(format!("{}: torn snapshot", dir.display()).into());
    }
    let mut base = 0;
    for (seq, payload, _) in found {
        base = seq;
        apply(&mut rows, payload)?;
    }
    if base > committed {
        return Err(format!("{}: snapshot of an uncommitted save", dir.display()).into());
    }
    let bytes = read(&dir.join(LOG))?;
    let (found, end) = frames(&bytes);
    let other = following(&bytes, end).find(|&seq| seq != committed + 1);
    let newest = other.max(found.last().map(|(seq, ..)| *seq));
    if let Some(seq) = newest.filter(|&seq| seq > committed + 1) {
        return Err(format!(
            "{}: holds save {seq}, but the last whole tip is of save {committed}",
            dir.display()
        )
        .into());
    }
    let mut kept = 0;
    for (seq, payload, end) in found {
        if seq > committed {
            break;
        }
        if seq > base {
            apply(&mut rows, payload)?;
        }
        kept = end;
    }
    // Damage is safe to drop only in the save after `committed`.
    let committed_after = other.is_some_and(|seq| seq <= committed);
    if committed_after || !interrupted(&bytes, end, committed + 1) {
        return Err(format!("{}: corrupt frame at byte {end}", dir.display()).into());
    }
    let extent = Extent {
        kept: kept as u64,
        len: bytes.len() as u64,
    };
    Ok((rows, extent, snapshot.len() as u64))
}

fn frame(seq: u64, payload: &[u8]) -> Vec<u8> {
    let len = u32::try_from(payload.len()).expect("frame of under 4 GiB");
    let mut frame = Vec::with_capacity(HEADER + payload.len());
    frame.extend_from_slice(&len.to_le_bytes());
    frame.extend_from_slice(&seq.to_le_bytes());
    frame.extend_from_slice(&check(seq, payload));
    frame.extend_from_slice(payload);
    frame
}

fn check(seq: u64, payload: &[u8]) -> [u8; 8] {
    #[cfg(test)]
    tests::CHECKS.set(tests::CHECKS.get() + 1);
    let mut hasher = blake3::Hasher::new();
    hasher.update(&seq.to_le_bytes());
    hasher.update(payload);
    hasher.finalize().as_bytes()[..8].try_into().unwrap()
}

/// A frame's save, its payload and where it ends.
type Frame<'a> = (u64, &'a [u8], usize);

/// The frame at `at`, if it is whole.
fn frame_at(bytes: &[u8], at: usize) -> Option<Frame<'_>> {
    let header = bytes.get(at..at + HEADER)?;
    let len = u32::from_le_bytes(header[..4].try_into().unwrap()) as usize;
    let seq = u64::from_le_bytes(header[4..12].try_into().unwrap());
    let end = at + HEADER + len;
    let payload = bytes.get(at + HEADER..end)?;
    (header[12..] == check(seq, payload)).then_some((seq, payload, end))
}

/// The whole frames at the start of `bytes`, each with its save and where
/// it ends, and where the last of them ends.
fn frames(bytes: &[u8]) -> (Vec<Frame<'_>>, usize) {
    let (mut found, mut at) = (Vec::new(), 0);
    while let Some(frame) = frame_at(bytes, at) {
        at = frame.2;
        found.push(frame);
    }
    (found, at)
}

/// The saves of the whole frames right after the damaged one at `at`.
fn following(bytes: &[u8], at: usize) -> impl Iterator<Item = u64> + '_ {
    let len = bytes.get(at..at + 4);
    let len = len.map(|len| u32::from_le_bytes(len.try_into().unwrap()) as usize);
    let mut next = len.map(|len| at + HEADER + len);
    iter::from_fn(move || {
        let (seq, _, end) = frame_at(bytes, next?)?;
        next = Some(end);
        Some(seq)
    })
}

/// Whether the damaged frame at `at` may be one that save `seq` was
/// interrupted writing: its header names `seq`, except in a sector that never
/// reached the disk and so reads as zero.
fn interrupted(bytes: &[u8], at: usize, seq: u64) -> bool {
    let found = &bytes[at..bytes.len().min(at + HEADER)];
    let mut named = [0; HEADER];
    named[..found.len()].copy_from_slice(found);
    named[4..12].copy_from_slice(&seq.to_le_bytes());
    let (first, second) = found.split_at(found.len().min(SECTOR - at % SECTOR));
    let (named_first, named_second) = named.split_at(first.len());
    [(first, named_first), (second, named_second)]
        .iter()
        .all(|(found, named)| named.starts_with(found) || found.iter().all(|&b| b == 0))
}

/// Appends a row, or its deletion for `None`.
fn put(out: &mut Vec<u8>, key: &[u8], row: Option<&Row>) -> Result<()> {
    out.extend_from_slice(&u16::try_from(key.len())?.to_le_bytes());
    out.extend_from_slice(key);
    match row {
        Some((database, value)) => {
            out.push(database_byte(*database));
            out.extend_from_slice(&u32::try_from(value.len())?.to_le_bytes());
            out.extend_from_slice(value);
        }
        None => out.push(DELETED),
    }
    Ok(())
}

/// Applies the rows written by [`put`] in `payload`.
fn apply(rows: &mut Map, mut payload: &[u8]) -> Result<()> {
    while !payload.is_empty() {
        let len = u16::from_le_bytes(array(take(&mut payload, 2)?)?);
        let key = take(&mut payload, len.into())?;
        let tag = take(&mut payload, 1)?[0];
        if tag == DELETED {
            rows.remove(key);
            continue;
        }
        let len = u32::from_le_bytes(array(take(&mut payload, 4)?)?);
        let value = take(&mut payload, usize::try_from(len)?)?.to_vec();
        rows.insert(key.into(), SharedRow::new((database_of(tag)?, value)));
    }
    Ok(())
}

fn take<'a>(bytes: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
    if bytes.len() < n {
        return Err("truncated row".into());
    }
    let (head, rest) = bytes.split_at(n);
    *bytes = rest;
    Ok(head)
}

fn encode_tip<'a>(
    (next, checked, tip): (u64, u64, &Tip),
    lattice: &LtHash,
    unchecked: &mut dyn Iterator<Item = (&'a u64, &'a Computed)>,
) -> Vec<u8> {
    let mut out = [next.to_be_bytes(), checked.to_be_bytes()].concat();
    out.extend_from_slice(&[tip.app_hash, tip.legacy_hash, tip.block_hash].concat());
    out.extend_from_slice(&lattice.to_bytes());
    for (road, c) in unchecked {
        out.extend_from_slice(&road.to_be_bytes());
        out.extend_from_slice(&[c.app, c.state, c.bud, c.receipts].concat());
    }
    out
}

type Tipped = (u64, u64, Tip, LtHash, BTreeMap<u64, Computed>);

fn decode_tip(bytes: &[u8]) -> Result<Tipped> {
    const FIXED: usize = 8 + 8 + 96 + 2048;
    if bytes.len() < FIXED || !(bytes.len() - FIXED).is_multiple_of(8 + 128) {
        return Err(format!("tip of {} bytes", bytes.len()).into());
    }
    let next = u64::from_be_bytes(array(&bytes[..8])?);
    let checked = u64::from_be_bytes(array(&bytes[8..16])?);
    let [app_hash, legacy_hash, block_hash] = hashes(&bytes[16..112])?;
    let tip = Tip {
        app_hash,
        legacy_hash,
        block_hash,
    };
    let lattice = LtHash::from_bytes(&array(&bytes[112..FIXED])?);
    let mut computed = BTreeMap::new();
    for entry in bytes[FIXED..].chunks(8 + 128) {
        let [app, state, bud, receipts] = hashes(&entry[8..])?;
        computed.insert(
            u64::from_be_bytes(array(&entry[..8])?),
            Computed {
                app,
                state,
                bud,
                receipts,
            },
        );
    }
    Ok((next, checked, tip, lattice, computed))
}

// Encoding only borrows a row. The committed index retains it after
// the log is durable, sharing a frozen value if the caller has one.
trait SaveValue: std::borrow::Borrow<Row> + Sync {
    fn retain(&self) -> SharedRow;
}

impl SaveValue for Row {
    fn retain(&self) -> SharedRow {
        SharedRow::new(self.clone())
    }
}

impl SaveValue for SharedRow {
    fn retain(&self) -> SharedRow {
        self.clone()
    }
}

type Part<'a, V> = Vec<(&'a [u8], Option<&'a V>)>;

/// `changes` split by shard.
fn partition<'a, V: 'a>(
    changes: impl Iterator<Item = (&'a [u8], Option<&'a V>)>,
) -> Vec<Part<'a, V>> {
    let mut parts = vec![Vec::new(); SHARDS];
    for (key, row) in changes {
        parts[shard(key)].push((key, row));
    }
    parts
}

/// The shard of `key`, by its FNV-1a hash.
fn shard(key: &[u8]) -> usize {
    let hash = key.iter().fold(0xcbf2_9ce4_8422_2325_u64, |h, &b| {
        (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
    });
    (hash % SHARDS as u64) as usize
}

/// The bytes of the file at `path`, empty if there is none.
fn read(path: &Path) -> Result<Vec<u8>> {
    match fs::read(path) {
        Ok(bytes) => Ok(bytes),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e.into()),
    }
}

/// Replaces the file `name` in `dir` with `bytes`, durably.
/// Writes a frame of `payload` as of save `seq`, returning its length.
fn write_frame(out: &mut impl Write, seq: u64, payload: &[u8]) -> Result<u64> {
    let frame = frame(seq, payload);
    out.write_all(&frame)?;
    Ok(frame.len() as u64)
}

fn write_file(dir: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    let tmp = dir.join(format!("{name}.tmp"));
    let mut file = File::create(&tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    fs::rename(&tmp, dir.join(name))?;
    Ok(File::open(dir)?.sync_all()?)
}

fn remove_dir(path: &Path) -> Result<()> {
    match fs::remove_dir_all(path) {
        Err(e) if e.kind() != ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use axion_state_layout::flat::Database;

    use super::*;

    thread_local! {
        /// Frames this thread has checked.
        pub(super) static CHECKS: Cell<usize> = const { Cell::new(0) };
    }

    fn dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("axion-changelog-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    fn row(byte: u8) -> Row {
        (Database::Storage, vec![byte; 32])
    }

    fn tip(byte: u8) -> Tip {
        Tip {
            app_hash: [byte; 32],
            legacy_hash: [byte + 1; 32],
            block_hash: [byte + 2; 32],
        }
    }

    fn save(state: &ChangelogState, next: u64, changes: &[(Vec<u8>, Option<Row>)]) {
        let computed = BTreeMap::from([(
            next - 1,
            Computed {
                app: [1; 32],
                state: [2; 32],
                bud: [3; 32],
                receipts: [4; 32],
            },
        )]);
        let mut changes = changes.iter().map(|(k, r)| (k.as_slice(), r.as_ref()));
        state
            .write(
                (next, next - 2, &tip(next as u8)),
                &mut computed.iter(),
                &mut changes,
                &LtHash::new(),
            )
            .unwrap();
    }

    fn keys(n: u8) -> Vec<Vec<u8>> {
        (0..n)
            .map(|i| [b"evm/\x03".as_slice(), &[i; 20]].concat())
            .collect()
    }

    #[test]
    fn saving_a_layer_retains_values_without_pinning_the_layer() {
        use crate::storage::Store;
        use axion_state_layout::{flat, nonce_key, storage_key};

        let dir = dir("shared-save");
        let key = |n| flat::storage_row_key(&[n; 20], &[4; 32]);
        let write = |n, byte| flat::Write {
            key: storage_key(&[n; 20], &[4; 32]).to_vec(),
            value: (byte != 0).then(|| vec![byte; 32]),
        };
        let nonce = |n, value: u64| flat::Write {
            key: nonce_key(&[n; 20]).to_vec(),
            value: (value != 0).then(|| value.to_be_bytes().to_vec()),
        };
        let mut state = FlatState::new();
        let store = open(&dir, Retention::ALL).unwrap();
        let reference = ChangelogState::open(&dir.join("reference")).unwrap();
        let save = |state: &mut FlatState, height: u64| {
            let layer = state.freeze();
            let weak = Arc::downgrade(&layer);
            let held = layer.get_shared(&key(1)).unwrap().unwrap();
            let tip = tip(height as u8);
            let at = (height + 1, height, &tip);
            reference
                .write(
                    at,
                    &mut iter::empty(),
                    &mut layer.changes(),
                    state.lattice(),
                )
                .unwrap();
            let base = store
                .save_layer(at, &mut iter::empty(), &layer, state.lattice())
                .unwrap();
            assert!(SharedRow::ptr_eq(
                &held,
                &base.get_shared(&key(1)).unwrap().unwrap()
            ));
            state.unfreeze(&layer, base);
            drop(layer);
            assert!(weak.upgrade().is_none());
            held
        };
        state
            .apply(1, &[write(1, 5), write(2, 6), nonce(1, 8), nonce(2, 9)])
            .unwrap();
        let old = save(&mut state, 1);
        state
            .apply(2, &[write(1, 7), write(2, 0), nonce(1, 10), nonce(2, 0)])
            .unwrap();
        let new = save(&mut state, 2);
        assert_eq!(&old.1[9..], &[5; 32]);
        assert_eq!(&new.1[9..], &[7; 32]);
        assert!(state.row(&key(2)).unwrap().is_none());
        let checksum = state.checksum();
        drop(state);
        drop(store);
        drop(reference);

        // Both writers must produce exactly the same tip and shard frames.
        let bytes = |path: &Path| logs(path).into_iter().map(|(_, data)| data.unwrap());
        assert!(bytes(&dir.join(DIR)).eq(bytes(&dir.join("reference"))));

        let store = open(&dir, Retention::ALL).unwrap();
        let (next, _, _, _, loaded) = store.load().unwrap().unwrap();
        assert_eq!(next, 3);
        assert_eq!(loaded.checksum(), checksum);
        assert_eq!(loaded.row(&key(1)).unwrap().unwrap().as_ref(), new.as_ref());
        assert!(loaded.row(&key(2)).unwrap().is_none());
        assert_eq!(loaded.nonce(&[1; 20]).unwrap(), 10);
        assert!(loaded
            .row(&flat::account_row_key(&[2; 20]))
            .unwrap()
            .is_none());
        drop(loaded);
        drop(store);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn reopens_at_the_last_save() {
        let dir = dir("reopen");
        let keys = keys(40);
        {
            let state = ChangelogState::open(&dir).unwrap();
            assert!(!state.has_tip().unwrap() && state.load().unwrap().is_none());
            state.start_at(5, &tip(0), &LtHash::new()).unwrap();
            save(
                &state,
                7,
                &keys
                    .iter()
                    .map(|k| (k.clone(), Some(row(1))))
                    .collect::<Vec<_>>(),
            );
            let removed = state.rows.get_shared(&keys[0]).unwrap().unwrap();
            let replaced = state.rows.get_shared(&keys[20]).unwrap().unwrap();
            assert!(SharedRow::ptr_eq(
                &replaced,
                &state.rows.get_shared(&keys[20]).unwrap().unwrap()
            ));
            let mut changes: Vec<_> = keys[..10].iter().map(|k| (k.clone(), None)).collect();
            changes.push((keys[20].clone(), Some(row(2))));
            save(&state, 8, &changes);
            assert_eq!(removed.as_ref(), &row(1));
            assert_eq!(replaced.as_ref(), &row(1));
            assert!(state.rows.get_shared(&keys[0]).unwrap().is_none());
            assert_eq!(
                state.rows.get_shared(&keys[20]).unwrap().as_deref(),
                Some(&row(2))
            );
        }
        let state = ChangelogState::open(&dir).unwrap();
        let (next, checked, tip, computed, _) = state.load().unwrap().unwrap();
        assert_eq!((next, checked, tip.block_hash), (8, 6, [10; 32]));
        assert_eq!(computed.keys().collect::<Vec<_>>(), [&7]);
        assert_eq!(state.rows.get(&keys[0]).unwrap(), None);
        assert_eq!(state.rows.get(&keys[20]).unwrap(), Some(row(2)));
        assert_eq!(state.rows.get(&keys[30]).unwrap(), Some(row(1)));
        let prefixed = state.rows.prefixed(b"evm/\x03").unwrap();
        assert_eq!(prefixed.len(), 30);
        assert!(prefixed.windows(2).all(|w| w[0].0 < w[1].0));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn drops_uncommitted_and_torn_frames() {
        let dir = dir("torn");
        let keys = keys(16);
        {
            let state = ChangelogState::open(&dir).unwrap();
            state.start_at(5, &tip(0), &LtHash::new()).unwrap();
            save(&state, 7, &[(keys[0].clone(), Some(row(1)))]);
            let misc = (Database::Misc, vec![9]);
            let parts = partition(keys.iter().map(|k| (k.as_slice(), Some(&misc))));
            let seq = state.pending.load(SeqCst);
            state
                .each_shard(&parts, |log, _, part| log.append(seq, part, true))
                .unwrap();
        }
        let log = dir.join(format!("s{}", shard(&keys[0]))).join(LOG);
        let mut file = OpenOptions::new().append(true).open(&log).unwrap();
        file.write_all(&frame(3, b"torn")[..10]).unwrap();
        let state = ChangelogState::open(&dir).unwrap();
        assert_eq!(state.load().unwrap().unwrap().0, 7);
        assert_eq!(state.rows.get(&keys[0]).unwrap(), Some(row(1)));
        assert!(keys[1..]
            .iter()
            .all(|k| state.rows.get(k).unwrap().is_none()));
        save(&state, 8, &[(keys[1].clone(), Some(row(3)))]);
        drop(state);
        let state = ChangelogState::open(&dir).unwrap();
        assert_eq!(state.rows.get(&keys[1]).unwrap(), Some(row(3)));
        fs::remove_dir_all(&dir).unwrap();
    }

    fn save_twice(dir: &Path) -> Vec<u8> {
        let key = keys(1).pop().unwrap();
        let state = ChangelogState::open(dir).unwrap();
        state.start_at(5, &tip(0), &LtHash::new()).unwrap();
        save(&state, 7, &[(key.clone(), Some(row(1)))]);
        save(&state, 8, &[(key.clone(), Some(row(2)))]);
        key
    }

    #[test]
    fn refuses_a_corrupt_middle_tip_without_truncating_logs() {
        let dir = dir("corrupt-tip");
        let key = save_twice(&dir);
        let log = dir.join(format!("s{}", shard(&key))).join(LOG);
        let shard_bytes = fs::read(&log).unwrap();
        let path = dir.join(TIPS);
        let mut bytes = fs::read(&path).unwrap();
        let at = frames(&bytes).0[0].2;
        bytes[at + HEADER] ^= 1;
        fs::write(&path, &bytes).unwrap();

        let opened = ChangelogState::open(&dir).err().unwrap().to_string();
        assert!(
            opened.contains(&format!("corrupt frame at byte {at}")),
            "{opened}"
        );
        assert_eq!(fs::read(&path).unwrap(), bytes);
        assert_eq!(fs::read(&log).unwrap(), shard_bytes);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn drops_a_torn_final_tip_and_its_shard_changes() {
        let dir = dir("torn-tip");
        let key = save_twice(&dir);
        let path = dir.join(TIPS);
        let bytes = fs::read(&path).unwrap();
        let kept = frames(&bytes).0[1].2;
        fs::write(&path, &bytes[..bytes.len() - 1]).unwrap();

        let state = ChangelogState::open(&dir).unwrap();
        assert_eq!(state.load().unwrap().unwrap().0, 7);
        assert_eq!(state.rows.get(&key).unwrap(), Some(row(1)));
        assert_eq!(fs::read(&path).unwrap(), bytes[..kept]);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn refuses_a_corrupt_committed_frame() {
        let dir = dir("corrupt");
        let key = save_twice(&dir);
        let log = dir.join(format!("s{}", shard(&key))).join(LOG);
        let mut bytes = fs::read(&log).unwrap();
        bytes[HEADER] ^= 1;
        fs::write(&log, bytes).unwrap();
        let opened = ChangelogState::open(&dir).err().unwrap().to_string();
        assert!(opened.contains("corrupt frame at byte 0"), "{opened}");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Every log in `dir`, with its bytes.
    fn logs(dir: &Path) -> Vec<(PathBuf, Option<Vec<u8>>)> {
        let shards = (0..SHARDS).map(|i| dir.join(format!("s{i}")).join(LOG));
        shards
            .chain([dir.join(TIPS)])
            .map(|path| (path.clone(), fs::read(path).ok()))
            .collect()
    }

    #[test]
    fn refuses_a_shard_two_saves_ahead_of_the_tips() {
        type Damage = fn(&Path, Vec<u8>, &[usize]);
        let cases: [(&str, Damage); 5] = [
            ("length", |path, mut tips, starts| {
                tips[starts[1]] ^= 1;
                fs::write(path, tips).unwrap();
            }),
            ("adjacent", |path, mut tips, starts| {
                tips[starts[1] + HEADER] ^= 1;
                tips[starts[2] + HEADER] ^= 1;
                fs::write(path, tips).unwrap();
            }),
            ("zeroed", |path, mut tips, starts| {
                tips[starts[1]..starts[2] + HEADER].fill(0);
                fs::write(path, tips).unwrap();
            }),
            ("only", |path, mut tips, starts| {
                tips.drain(..starts[2]);
                tips[HEADER] ^= 1;
                fs::write(path, tips).unwrap();
            }),
            ("missing", |path, _, _| fs::remove_file(path).unwrap()),
        ];
        for (name, damage) in cases {
            let dir = dir(&format!("ahead-{name}"));
            save_twice(&dir);
            let path = dir.join(TIPS);
            let tips = fs::read(&path).unwrap();
            let ends: Vec<_> = frames(&tips).0.iter().map(|(.., end)| *end).collect();
            damage(&path, tips, &[0, ends[0], ends[1]]);
            let before = logs(&dir);

            let opened = ChangelogState::open(&dir).err().expect(name).to_string();
            assert!(opened.contains("holds save 3"), "{name}: {opened}");
            assert!(logs(&dir) == before, "{name}");
            fs::remove_dir_all(&dir).unwrap();
        }
    }

    /// Appends to the shard of `key` two frames of the save after the last
    /// tip, and returns the log's path, its bytes and where the frames start.
    fn interrupt(dir: &Path, key: &[u8]) -> (PathBuf, Vec<u8>, usize) {
        let state = ChangelogState::open(dir).unwrap();
        let mut log = state.logs[shard(key)].lock().unwrap();
        let (seq, at) = (state.pending.load(SeqCst), log.bytes as usize);
        for byte in [8, 9] {
            log.append(seq, &[(key, Some(&row(byte)))], true).unwrap();
        }
        let path = log.dir.join(LOG);
        let bytes = fs::read(&path).unwrap();
        (path, bytes, at)
    }

    #[test]
    fn drops_an_interrupted_save_that_lost_an_earlier_frame() {
        let dir = dir("lost-frame");
        let key = save_twice(&dir);
        let (path, mut bytes, at) = interrupt(&dir, &key);
        bytes[at + HEADER] ^= 1;
        fs::write(&path, &bytes).unwrap();

        let state = ChangelogState::open(&dir).unwrap();
        assert_eq!(state.load().unwrap().unwrap().0, 8);
        assert_eq!(state.rows.get(&key).unwrap(), Some(row(2)));
        assert_eq!(fs::read(&path).unwrap(), bytes[..at]);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn refuses_a_corrupt_last_committed_frame() {
        // Save 256 differs from the one after it only by a byte that is zero.
        for (seq, interrupted) in [(4, false), (4, true), (256, false), (256, true)] {
            let dir = dir(&format!("corrupt-last-{seq}-{interrupted}"));
            let key = save_twice(&dir);
            {
                let state = ChangelogState::open(&dir).unwrap();
                state.pending.store(seq, SeqCst);
                save(&state, 9, &[(key.clone(), Some(row(3)))]);
            }
            let (path, mut bytes, at) = interrupt(&dir, &key);
            if !interrupted {
                bytes.truncate(at);
            }
            let last = frames(&bytes).0[1].2;
            bytes[last + HEADER] ^= 1;
            fs::write(&path, &bytes).unwrap();

            let opened = ChangelogState::open(&dir).err().unwrap().to_string();
            assert!(
                opened.contains(&format!("corrupt frame at byte {last}")),
                "{opened}"
            );
            assert_eq!(fs::read(&path).unwrap(), bytes);
            fs::remove_dir_all(&dir).unwrap();
        }
    }

    #[test]
    fn refuses_a_lost_tip_that_a_damaged_save_hides() {
        let dir = dir("hidden-ahead");
        let key = save_twice(&dir);
        let (path, saved, at) = interrupt(&dir, &key);
        let tips = fs::read(dir.join(TIPS)).unwrap();
        fs::write(dir.join(TIPS), &tips[..tips.len() - 1]).unwrap();

        let torn = saved[..at + HEADER].to_vec();
        let last = frames(&saved).0[0].2;
        let mut damaged = saved[..at].to_vec();
        damaged.extend_from_slice(&saved[last..at]);
        damaged.extend_from_slice(&saved[at..]);
        damaged[last + HEADER] ^= 1;
        for bytes in [torn, damaged] {
            fs::write(&path, &bytes).unwrap();
            assert!(ChangelogState::open(&dir).is_err());
            assert_eq!(fs::read(&path).unwrap(), bytes);
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn tells_an_interrupted_frame_by_the_save_it_names() {
        // The header starts `before` bytes ahead of the end of a sector.
        let interrupted = |seq, before: usize, lost: std::ops::Range<usize>, len| {
            let mut bytes = vec![0; SECTOR - before];
            bytes.extend(&frame(seq, b"rows")[..len]);
            bytes[SECTOR - before..][lost].fill(0);
            interrupted(&bytes, SECTOR - before, 0x0101)
        };
        for before in 1..=SECTOR {
            let split = before.min(HEADER);
            assert!(interrupted(0x0101, before, 0..0, 24), "{before}");
            assert!(interrupted(0x0101, before, 0..split, 24), "{before}");
            assert!(interrupted(0x0101, before, split..24, 24), "{before}");
            assert!(interrupted(0x0101, before, 0..0, 5), "{before}");
            assert!(!interrupted(0x0100, before, 0..0, 24), "{before}");
            assert!(!interrupted(0x0102, before, 0..0, 24), "{before}");
        }
    }

    #[test]
    fn cuts_no_log_unless_every_one_is_sound() {
        let dir = dir("cut");
        let key = save_twice(&dir);
        let other = keys(16)
            .into_iter()
            .find(|k| shard(k) != shard(&key))
            .unwrap();
        interrupt(&dir, &other);
        let path = dir.join(format!("s{}", shard(&key))).join(LOG);
        let mut bytes = fs::read(&path).unwrap();
        bytes[HEADER] ^= 1;
        fs::write(&path, bytes).unwrap();
        let mut tips = OpenOptions::new()
            .append(true)
            .open(dir.join(TIPS))
            .unwrap();
        tips.write_all(b"torn").unwrap();
        let before = logs(&dir);

        assert!(ChangelogState::open(&dir).is_err());
        assert!(logs(&dir) == before);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn checks_one_frame_after_a_damaged_tip() {
        let dir = dir("one-check");
        fs::create_dir_all(&dir).unwrap();
        let mut tips = frame(1, b"tip");
        tips[HEADER] ^= 1;
        for seq in 2..100 {
            tips.extend(frame(seq, b"tip"));
        }
        fs::write(dir.join(TIPS), tips).unwrap();

        CHECKS.set(0);
        assert!(ChangelogState::open(&dir).is_err());
        assert_eq!(CHECKS.get(), 2);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn warns_of_a_dropped_tail() {
        #[derive(Clone, Default)]
        struct Lines(Arc<Mutex<Vec<u8>>>);
        impl Write for Lines {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().write(bytes)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let dir = dir("warns");
        save_twice(&dir);
        let mut tips = OpenOptions::new()
            .append(true)
            .open(dir.join(TIPS))
            .unwrap();
        tips.write_all(b"torn").unwrap();

        let lines = Lines::default();
        let out = lines.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || out.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            ChangelogState::open(&dir).unwrap();
            ChangelogState::open(&dir).unwrap();
        });
        let logged = String::from_utf8(lines.0.lock().unwrap().clone()).unwrap();
        assert_eq!(logged.matches("dropped=4").count(), 1, "{logged}");
        assert_eq!(logged.matches("WARN").count(), 1, "{logged}");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn drops_a_zeroed_tail() {
        let dir = dir("zeroed");
        let keys = keys(1);
        {
            let state = ChangelogState::open(&dir).unwrap();
            state.start_at(5, &tip(0), &LtHash::new()).unwrap();
            save(&state, 7, &[(keys[0].clone(), Some(row(1)))]);
        }
        let log = dir.join(format!("s{}", shard(&keys[0]))).join(LOG);
        let mut file = OpenOptions::new().append(true).open(&log).unwrap();
        file.write_all(&[0; 4096]).unwrap();
        let state = ChangelogState::open(&dir).unwrap();
        assert_eq!(state.rows.get(&keys[0]).unwrap(), Some(row(1)));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn reopens_from_a_snapshot_and_the_log_after_it() {
        let dir = dir("snapshot");
        let keys = keys(16);
        {
            let state = ChangelogState::open(&dir).unwrap();
            state.start_at(5, &tip(0), &LtHash::new()).unwrap();
            save(
                &state,
                7,
                &keys
                    .iter()
                    .map(|k| (k.clone(), Some(row(1))))
                    .collect::<Vec<_>>(),
            );
            for (i, log) in state.logs.iter().enumerate() {
                let rows = state.rows.0[i].read().unwrap();
                log.lock().unwrap().snapshot(1, &rows).unwrap();
            }
            save(
                &state,
                8,
                &[(keys[0].clone(), None), (keys[1].clone(), Some(row(2)))],
            );
        }
        let state = ChangelogState::open(&dir).unwrap();
        assert_eq!(state.rows.get(&keys[0]).unwrap(), None);
        assert_eq!(state.rows.get(&keys[1]).unwrap(), Some(row(2)));
        assert_eq!(state.rows.get(&keys[2]).unwrap(), Some(row(1)));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn keeps_a_second_follower_out() {
        let dir = dir("locked");
        let state = ChangelogState::open(&dir).unwrap();
        assert!(ChangelogState::open(&dir).is_err());
        drop(state);
        ChangelogState::open(&dir).unwrap();
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn builds_an_import_apart_from_the_state() {
        let dir = dir("build");
        fs::create_dir_all(&dir).unwrap();
        let keys = keys(4);
        let failed = build(&dir, |state| {
            state.import(&mut keys.iter().map(|k| Ok((k.clone(), row(1)))))?;
            Err("dump ended early".into())
        });
        assert!(failed.is_err() && !dir.join(IMPORTING).exists());
        build(&dir, |state| {
            state.import(&mut keys.iter().map(|k| Ok((k.clone(), row(1)))))?;
            state.start_at(5, &tip(0), &LtHash::new())?;
            state.check_committee(b"committee", true)
        })
        .unwrap();
        let state = ChangelogState::open(&dir.join(DIR)).unwrap();
        state.check_committee(b"committee", false).unwrap();
        assert!(state.check_committee(b"other", false).is_err());
        assert_eq!(state.load().unwrap().unwrap().0, 6);
        assert_eq!(state.rows.get(&keys[3]).unwrap(), Some(row(1)));
        fs::remove_dir_all(&dir).unwrap();
    }
}
