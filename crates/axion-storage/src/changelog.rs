//! The follower's state as logs. Rows are split into shards by a hash of
//! their key. A save appends its changes to each shard's log and syncs them
//! in parallel, then appends the tip to a log of its own, which commits it:
//! on reopening, a shard's frames after the last committed tip are dropped.
//! Every row is held in memory, and a shard whose log outgrows its snapshot
//! writes a new snapshot and empties the log.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, ErrorKind, Write};
use std::ops::Bound::{Included, Unbounded};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::thread;

use axion_engine::StateReadError;
use axion_flat_state::{FlatState, Row, Rows};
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

type Map = BTreeMap<Vec<u8>, Row>;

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
        let (tips, last) = open_tips(dir)?;
        let committed = last.as_ref().map_or(0, |(seq, _)| *seq);
        let opened = thread::scope(|s| {
            let shards = (0..SHARDS).map(|i| {
                let dir = dir.join(format!("s{i}"));
                s.spawn(move || open_shard(&dir, committed))
            });
            let shards: Vec<_> = shards.collect();
            shards
                .into_iter()
                .map(|h| h.join().expect("opening a shard panicked"))
                .collect::<Result<Vec<_>>>()
        })?;
        let (logs, maps) = opened
            .into_iter()
            .map(|(log, map)| (Mutex::new(log), RwLock::new(map)))
            .unzip();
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

    /// Applies `parts` to the rows in memory and rewrites the snapshot of
    /// each shard whose log has outgrown it.
    fn apply(&self, parts: &[Vec<(&[u8], Option<&Row>)>]) -> Result<()> {
        let committed = self.pending.load(SeqCst) - 1;
        self.each_shard(parts, |log, rows, part| {
            {
                let mut rows = rows.write().unwrap_or_else(PoisonError::into_inner);
                for (key, row) in part {
                    match row {
                        Some(row) => rows.insert(key.to_vec(), (*row).clone()),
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
        let parts = partition(changes);
        let seq = self.pending.load(SeqCst);
        self.each_shard(&parts, |log, _, part| log.append(seq, part, true))?;
        self.commit(encode_tip(at, lattice, unchecked))?;
        self.apply(&parts)?;
        Ok(self.rows.clone())
    }
}

impl Rows for Shards {
    fn get(&self, key: &[u8]) -> std::result::Result<Option<Row>, StateReadError> {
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
                    .map(|(key, row)| (key.clone(), row.clone())),
            );
        }
        found.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        Ok(found)
    }
}

impl Log {
    /// Appends `rows` as frames of save `seq`.
    fn append(&mut self, seq: u64, rows: &[(&[u8], Option<&Row>)], sync: bool) -> Result<()> {
        if rows.is_empty() {
            return Ok(());
        }
        let mut out = Vec::new();
        for chunk in rows.chunks(FRAME_ROWS) {
            let mut payload = Vec::new();
            for (key, row) in chunk {
                put(&mut payload, key, *row)?;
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

/// Opens the log of tips in `dir`, with its last whole frame.
fn open_tips(dir: &Path) -> Result<(Log, Option<Committed>)> {
    let path = dir.join(TIPS);
    let bytes = read(&path)?;
    let (found, end) = frames(&bytes);
    // A later whole tip proves this isn't a torn tail. Rolling back here
    // would also truncate the shards to an earlier save.
    if is_corrupt(&bytes, end) {
        return Err(format!("{}: corrupt frame at byte {end}", path.display()).into());
    }
    let last = found
        .last()
        .map(|(seq, payload, _)| (*seq, payload.to_vec()));
    let file = OpenOptions::new().create(true).append(true).open(&path)?;
    truncate(&file, end, bytes.len())?;
    let log = Log {
        dir: dir.into(),
        file,
        bytes: end as u64,
        snapshot: 0,
    };
    Ok((log, last))
}

/// Opens the shard in `dir` with its rows as of save `committed`.
fn open_shard(dir: &Path, committed: u64) -> Result<(Log, Map)> {
    fs::create_dir_all(dir)?;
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
    let path = dir.join(LOG);
    let bytes = read(&path)?;
    let (found, end) = frames(&bytes);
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
    if kept == end && is_corrupt(&bytes, end) {
        return Err(format!("{}: corrupt frame at byte {end}", dir.display()).into());
    }
    let file = OpenOptions::new().create(true).append(true).open(&path)?;
    truncate(&file, kept, bytes.len())?;
    File::open(dir)?.sync_all()?;
    let log = Log {
        dir: dir.into(),
        file,
        bytes: kept as u64,
        snapshot: snapshot.len() as u64,
    };
    Ok((log, rows))
}

/// Cuts `file` from `len` to `to` bytes, dropping a torn or uncommitted tail.
fn truncate(file: &File, to: usize, len: usize) -> Result<()> {
    if to != len {
        file.set_len(to as u64)?;
        file.sync_all()?;
    }
    Ok(())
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
    let mut hasher = blake3::Hasher::new();
    hasher.update(&seq.to_le_bytes());
    hasher.update(payload);
    hasher.finalize().as_bytes()[..8].try_into().unwrap()
}

/// A frame's save, its payload and where it ends.
type Frame<'a> = (u64, &'a [u8], usize);

/// The whole frames at the start of `bytes`, each with its save and where
/// it ends, and where the last of them ends.
fn frames(bytes: &[u8]) -> (Vec<Frame<'_>>, usize) {
    let (mut found, mut at) = (Vec::new(), 0);
    while let Some(header) = bytes.get(at..at + HEADER) {
        let len = u32::from_le_bytes(header[..4].try_into().unwrap()) as usize;
        let seq = u64::from_le_bytes(header[4..12].try_into().unwrap());
        let Some(payload) = bytes.get(at + HEADER..at + HEADER + len) else {
            break;
        };
        if header[12..] != check(seq, payload) {
            break;
        }
        at += HEADER + len;
        found.push((seq, payload, at));
    }
    (found, at)
}

/// Whether the frame at `at`, which failed its check, is followed by a valid
/// one. A torn write leaves only a partial tail, so that is corruption.
fn is_corrupt(bytes: &[u8], at: usize) -> bool {
    let Some(len) = bytes.get(at..at + 4) else {
        return false;
    };
    let next = at + HEADER + u32::from_le_bytes(len.try_into().unwrap()) as usize;
    bytes
        .get(next..)
        .is_some_and(|rest| !frames(rest).0.is_empty())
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
        let key = take(&mut payload, len.into())?.to_vec();
        let tag = take(&mut payload, 1)?[0];
        if tag == DELETED {
            rows.remove(&key);
            continue;
        }
        let len = u32::from_le_bytes(array(take(&mut payload, 4)?)?);
        let value = take(&mut payload, usize::try_from(len)?)?.to_vec();
        rows.insert(key, (database_of(tag)?, value));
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

type Parts<'a> = Vec<Vec<(&'a [u8], Option<&'a Row>)>>;

/// `changes` split by shard.
fn partition<'a>(changes: impl Iterator<Item = (&'a [u8], Option<&'a Row>)>) -> Parts<'a> {
    let mut parts: Parts = vec![Vec::new(); SHARDS];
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
    use axion_state_layout::flat::Database;

    use super::*;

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
            let mut changes: Vec<_> = keys[..10].iter().map(|k| (k.clone(), None)).collect();
            changes.push((keys[20].clone(), Some(row(2))));
            save(&state, 8, &changes);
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
        file.write_all(&frame(2, b"torn")[..10]).unwrap();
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
