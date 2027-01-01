//! The finalised roads a committee member serves to nodes outside the
//! committee: for each road, its FullCommitQC, the lane blocks of it the
//! member holds, and its AppQC. The latest roads are held in memory, and a
//! longer window of them on disk, a file per road, written on a thread of its
//! own with their AppQCs, so a restarted member serves the roads and AppQCs it
//! held before.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fs::{self, File};
use std::io::{Error, ErrorKind, Result, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};

use axion_p2p::autobahn::{AppQc, Block, FullCommitQc};
use axion_wal::log::{check, create_dir, Log};
use prost::Message;

use crate::stats::Actor;

const APP_SEGMENT_SIZE: u64 = 4 << 20;
/// The most AppQCs held of roads no longer held. At least [`MAX_HELD`], so a
/// member back from an outage they no longer cover skips its gap at once.
///
/// [`MAX_HELD`]: crate::app::MAX_HELD
pub(crate) const KEEP_APP_QCS: usize = 2 * crate::app::MAX_HELD;
/// The most roads without an AppQC written as empty records before the AppQC
/// log is started again instead.
const MAX_SKIPPED: u64 = 1024;
/// The most writes waiting for the log thread, past which adding a road waits.
const WRITES_AHEAD: usize = 8;
/// The most files of roads no longer served removed per road written.
const PRUNE_PER_ROAD: usize = 16;
/// The most roads read from disk kept decoded, for the lane block requests
/// that follow a road's FullCommitQC. Sized above Follower's prefetch window
/// (16) so prefetched QC reads do not evict the front road before its blocks
/// are served.
const RECENT: usize = 32;
/// Leave space for a large PQ Sedna road and its protobuf framing so a
/// follower's lane requests can share the decode of the preceding QC read.
const RECENT_BYTES: usize = if cfg!(all(feature = "pq", feature = "sedna")) {
    96 << 20
} else {
    64 << 20
};
const LOCK: &str = "lock";
const APP_DIR: &str = "app";

/// How many roads are served.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// The most bytes the roads and AppQCs held in memory encode to.
    pub memory_bytes: usize,
    /// The most roads on disk.
    pub disk_roads: u64,
    /// The most bytes the roads on disk take.
    pub disk_bytes: u64,
}

static UNREADABLE: AtomicU64 = AtomicU64::new(0);

/// The served road reads that failed, and torn roads dropped, since start.
pub fn unreadable_roads() -> u64 {
    UNREADABLE.load(Ordering::Relaxed)
}

/// A road as its file holds it, with a default block for each one not held.
#[derive(Clone, PartialEq, Message)]
struct Record {
    #[prost(message, optional, tag = "1")]
    qc: Option<FullCommitQc>,
    #[prost(message, repeated, tag = "2")]
    blocks: Vec<Block>,
}

impl Record {
    /// Count all retained blocks, even a headerless payload that cannot
    /// be served. Empty placeholders have zero encoded length.
    fn held_bytes(&self) -> usize {
        self.qc.as_ref().map_or(0, Message::encoded_len)
            + self.blocks.iter().map(Message::encoded_len).sum::<usize>()
    }
}

/// A road read back from disk.
pub struct Road {
    pub qc: FullCommitQc,
    blocks: Vec<Option<Block>>,
    bytes: usize,
}

impl Road {
    /// The lane block at `offset` among the road's headers, if held.
    pub fn block(&self, offset: u64) -> Option<&Block> {
        self.blocks.get(usize::try_from(offset).ok()?)?.as_ref()
    }
}

type InFlight = Arc<(Mutex<Option<Option<Arc<Road>>>>, Condvar)>;

/// Removes an in-flight entry and wakes waiters even if reading panics.
struct LoadGuard<'a> {
    disk: &'a Disk,
    index: u64,
    slot: InFlight,
    result: Option<Option<Arc<Road>>>,
}

impl Drop for LoadGuard<'_> {
    fn drop(&mut self) {
        let result = self.result.take().unwrap_or(None);
        {
            let mut guard = self.slot.0.lock().unwrap_or_else(|e| e.into_inner());
            *guard = Some(result);
            self.slot.1.notify_all();
        }
        let mut loading = self.disk.lock_loading();
        if loading
            .get(&self.index)
            .is_some_and(|s| Arc::ptr_eq(s, &self.slot))
        {
            loading.remove(&self.index);
        }
    }
}

#[derive(Default)]
struct RecentCache {
    entries: VecDeque<(u64, Arc<Road>)>,
    bytes: usize,
}

impl RecentCache {
    fn get(&mut self, index: u64) -> Option<Arc<Road>> {
        let pos = self.entries.iter().position(|(i, _)| *i == index)?;
        let entry = self.entries.remove(pos)?;
        let road = entry.1.clone();
        self.entries.push_back(entry);
        Some(road)
    }

    fn insert(&mut self, index: u64, road: Arc<Road>) {
        if road.bytes > RECENT_BYTES {
            return;
        }
        if let Some(pos) = self.entries.iter().position(|(i, _)| *i == index) {
            if let Some((_, old)) = self.entries.remove(pos) {
                self.bytes = self.bytes.saturating_sub(old.bytes);
            }
        }
        while self.entries.len() >= RECENT
            || (!self.entries.is_empty() && self.bytes.saturating_add(road.bytes) > RECENT_BYTES)
        {
            if let Some((_, evicted)) = self.entries.pop_front() {
                self.bytes = self.bytes.saturating_sub(evicted.bytes);
            }
        }
        self.bytes = self.bytes.saturating_add(road.bytes);
        self.entries.push_back((index, road));
    }
}

/// The roads on disk, read without holding [`Served`].
pub struct Disk {
    dir: PathBuf,
    /// The first road on disk that is served; the files before it are
    /// being removed.
    first: AtomicU64,
    /// The road after the last one on disk.
    next: AtomicU64,
    recent: Mutex<RecentCache>,
    loading: Mutex<HashMap<u64, InFlight>>,
}

impl Disk {
    fn window(&self) -> (u64, u64) {
        (
            self.first.load(Ordering::Acquire),
            self.next.load(Ordering::Acquire),
        )
    }

    /// Reads road `index` if it is served from disk, blocking on the disk.
    /// Concurrent callers for the same road share a single disk read and decode.
    pub fn road(&self, index: u64) -> Option<Arc<Road>> {
        self.road_with(index, read_road)
    }

    fn road_with(
        &self,
        index: u64,
        read: impl FnOnce(&Path, u64) -> Result<Road>,
    ) -> Option<Arc<Road>> {
        let (first, next) = self.window();
        if !(first..next).contains(&index) {
            return None;
        }
        if let Some(r) = self.lock_recent().get(index) {
            return Some(r);
        }
        let (slot, leader) = {
            let mut loading = self.lock_loading();
            if let Some(r) = self.lock_recent().get(index) {
                return Some(r);
            }
            if let Some(slot) = loading.get(&index) {
                (slot.clone(), false)
            } else {
                let slot = Arc::new((Mutex::new(None), Condvar::new()));
                loading.insert(index, slot.clone());
                (slot, true)
            }
        };
        if !leader {
            let mut guard = slot.0.lock().unwrap_or_else(|e| e.into_inner());
            while guard.is_none() {
                guard = slot.1.wait(guard).unwrap_or_else(|e| e.into_inner());
            }
            return guard.as_ref().and_then(Clone::clone);
        }
        let mut load = LoadGuard {
            disk: self,
            index,
            slot,
            result: None,
        };
        let road = match read(&self.dir, index) {
            Ok(r) => Arc::new(r),
            Err(e) => {
                if index >= self.first.load(Ordering::Acquire) {
                    UNREADABLE.fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(road = index, error = %e, "served road not read");
                }
                return None;
            }
        };
        self.lock_recent().insert(index, road.clone());
        load.result = Some(Some(road.clone()));
        Some(road)
    }

    fn lock_recent(&self) -> std::sync::MutexGuard<'_, RecentCache> {
        self.recent.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn lock_loading(&self) -> std::sync::MutexGuard<'_, HashMap<u64, InFlight>> {
        self.loading.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// What a lookup among the served roads found in memory or on disk.
pub enum Found<T> {
    Held(T),
    OnDisk(Arc<Disk>, u64),
}

/// Keeps the selected block available if its road is evicted during a read.
pub(crate) struct BlockRef {
    record: Arc<Record>,
    offset: usize,
}

impl BlockRef {
    pub(crate) fn get(&self) -> &Block {
        &self.record.blocks[self.offset]
    }
}

/// What the log thread writes: a road, and the AppQCs added since the last
/// write.
struct Write {
    road: Option<(u64, Arc<Record>)>,
    app_qcs: Vec<(u64, Vec<u8>)>,
    /// The first road held in memory, whose AppQCs are kept on disk.
    first: u64,
    /// A road, and who to tell, once the write is done and the AppQCs are
    /// synced, the first road from that one on with no AppQC in the log, or
    /// `None` if a write failed.
    done: Option<(u64, SyncSender<Option<u64>>)>,
}

pub struct Served {
    /// Hands roads to the log thread, which ends once this is dropped.
    writes: Option<(SyncSender<Write>, JoinHandle<()>)>,
    disk: Arc<Disk>,
    /// The index of the road after the last one handed to the log.
    next: Option<u64>,
    max_bytes: usize,
    /// The encoded size of the roads held.
    bytes: usize,
    /// The encoded size of the AppQCs held.
    app_bytes: usize,
    /// By road index, ascending and without a gap. Each queued write owns
    /// another reference until the log thread finishes with that road.
    roads: VecDeque<(u64, Arc<Record>, usize)>,
    app_qcs: BTreeMap<u64, AppQc>,
    /// The roads before it that have no AppQC here never get one.
    app_floor: u64,
    /// The AppQCs not yet handed to the log thread, encoded.
    unwritten: Vec<(u64, Vec<u8>)>,
}

impl Served {
    /// Opens the roads in `dir`, read from disk as they are asked for; the
    /// roads pushed from now on are held in memory while they, with their
    /// AppQCs, encode to at most `limits.memory_bytes`. What cannot be read
    /// is started again.
    pub fn open(dir: &Path, limits: Limits) -> Result<Self> {
        create_dir(dir)?;
        let lock = File::create(dir.join(LOCK))?;
        lock.try_lock()
            .map_err(|e| invalid(format!("{}: in use: {e}", dir.display())))?;
        let (mut served, writer) = Self::reopen(dir, limits, &lock).or_else(|e| {
            tracing::warn!(dir = %dir.display(), error = %e, "dropping the served roads");
            for entry in fs::read_dir(dir)? {
                let path = entry?.path();
                if path.is_dir() {
                    fs::remove_dir_all(path)?;
                } else if path.file_name() != Some(LOCK.as_ref()) {
                    fs::remove_file(path)?;
                }
            }
            Self::reopen(dir, limits, &lock)
        })?;
        let (tx, rx) = sync_channel(WRITES_AHEAD);
        let thread = thread::Builder::new()
            .name("served-log".into())
            .spawn(move || {
                let _up = Actor::ServedLog.up();
                writer.run(&rx)
            })?;
        served.writes = Some((tx, thread));
        Ok(served)
    }

    fn reopen(dir: &Path, limits: Limits, lock: &File) -> Result<(Self, Writer)> {
        let mut files = road_files(dir)?;
        // The roads served run without a gap up to the last one written.
        let run = files
            .iter()
            .rev()
            .zip(files.iter().rev().skip(1))
            .take_while(|((later, _), (earlier, _))| *earlier + 1 == *later)
            .count();
        let first = files.len().checked_sub(run + 1).map_or(0, |i| files[i].0);
        // A crash can only have torn the latest roads written. The rest are
        // read from disk as they are asked for, so reopening takes as long
        // whatever the roads served hold.
        while let Some(&(index, _)) = files.last().filter(|(i, _)| *i >= first) {
            let Err(e) = read_road(dir, index) else {
                break;
            };
            UNREADABLE.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(road = index, error = %e, "dropping a torn served road");
            fs::remove_file(road_path(dir, index))?;
            files.pop();
        }
        let next = files.last().map(|(i, _)| *i + 1);
        let first = first.min(next.unwrap_or(first));
        let disk = Arc::new(Disk {
            dir: dir.to_owned(),
            first: AtomicU64::new(first),
            next: AtomicU64::new(next.unwrap_or(first)),
            recent: Mutex::new(RecentCache::default()),
            loading: Mutex::new(HashMap::new()),
        });
        let mut served = Self {
            writes: None,
            disk: disk.clone(),
            next,
            max_bytes: limits.memory_bytes,
            bytes: 0,
            app_bytes: 0,
            roads: VecDeque::new(),
            app_qcs: BTreeMap::new(),
            app_floor: 0,
            unwritten: Vec::new(),
        };
        let app_dir = dir.join(APP_DIR);
        let (app_log, records) = Log::open(&app_dir, APP_SEGMENT_SIZE).or_else(|e| {
            tracing::warn!(dir = %app_dir.display(), error = %e, "dropping the served AppQCs");
            fs::remove_dir_all(&app_dir)?;
            Log::open(&app_dir, APP_SEGMENT_SIZE)
        })?;
        let bytes = files
            .iter()
            .filter(|(i, _)| *i >= first)
            .map(|(_, b)| b)
            .sum();
        let mut writer = Writer {
            disk,
            _lock: lock.try_clone()?,
            files: files.into(),
            bytes,
            limits,
            app_log,
            no_app_qcs: records
                .iter()
                .filter(|(_, record)| record.is_empty())
                .map(|(road, _)| *road)
                .collect(),
        };
        writer.trim();
        let keep = served.first_held();
        for (road, record) in records {
            if road < keep || record.is_empty() {
                continue;
            }
            if let Ok(qc) = AppQc::decode(&record[..]) {
                served.hold_app_qc(road, qc);
            }
        }
        Ok((served, writer))
    }

    /// Adds road `index`, finalised after every road held, with its lane
    /// blocks in the order of `qc`'s headers, and hands it to the log thread.
    pub fn push_road(
        &mut self,
        index: u64,
        qc: FullCommitQc,
        blocks: Vec<Option<Block>>,
    ) -> Result<()> {
        let record = Arc::new(Record {
            qc: Some(qc),
            blocks: blocks.into_iter().map(Option::unwrap_or_default).collect(),
        });
        self.hold(index, record.clone());
        self.next = Some(index + 1);
        self.write(Some((index, record)))
    }

    fn write(&mut self, road: Option<(u64, Arc<Record>)>) -> Result<()> {
        self.write_then(road, None)
    }

    fn write_then(
        &mut self,
        road: Option<(u64, Arc<Record>)>,
        done: Option<(u64, SyncSender<Option<u64>>)>,
    ) -> Result<()> {
        let write = Write {
            road,
            app_qcs: std::mem::take(&mut self.unwritten),
            first: self.roads.front().map_or(u64::MAX, |(r, ..)| *r),
            done,
        };
        match &self.writes {
            Some((tx, _)) if tx.send(write).is_ok() => Ok(()),
            _ => Err(Error::other("the served log thread stopped")),
        }
    }

    /// Holds road `index`, dropping the roads held unless it follows them.
    fn hold(&mut self, index: u64, record: Arc<Record>) {
        if self.roads.back().is_some_and(|(r, ..)| *r + 1 != index) {
            self.roads.clear();
            self.bytes = 0;
        }
        let size = record.held_bytes();
        self.bytes += size;
        self.roads.push_back((index, record, size));
        while self.bytes + self.app_bytes > self.max_bytes && self.roads.len() > 1 {
            if let Some((.., size)) = self.roads.pop_front() {
                self.bytes -= size;
            }
        }
        self.drop_app_qcs();
    }

    /// The index of the road after the last one handed to the log.
    pub fn next(&self) -> Option<u64> {
        self.next
    }

    /// Hands every AppQC added so far to the log thread, which tells the
    /// returned receiver, once they are synced, the first road from `from`
    /// on with no AppQC in the log, or `None` if a write failed.
    pub fn sync_app_qcs(&mut self, from: u64) -> Result<Receiver<Option<u64>>> {
        let (done, synced) = sync_channel(1);
        self.write_then(None, Some((from, done)))?;
        Ok(synced)
    }

    /// Adds the AppQC of `road`, held and written for as long as the road
    /// is served.
    pub fn push_app_qc(&mut self, road: u64, qc: AppQc) {
        self.unwritten.push((road, qc.encode_to_vec()));
        if self.unwritten.len() >= KEEP_APP_QCS {
            if let Err(e) = self.write(None) {
                tracing::warn!(error = %e, "AppQCs not handed to the served log");
                self.unwritten.clear();
            }
        }
        self.hold_app_qc(road, qc);
    }

    /// Holds the AppQC of `road`, already in the log or about to be.
    fn hold_app_qc(&mut self, road: u64, qc: AppQc) {
        self.app_bytes += qc.encoded_len();
        if let Some(old) = self.app_qcs.insert(road, qc) {
            self.app_bytes -= old.encoded_len();
        }
        self.drop_app_qcs();
    }

    /// The first road served, in memory or on disk.
    fn first_held(&self) -> u64 {
        let (first, next) = self.disk.window();
        let on_disk = if first < next { first } else { u64::MAX };
        self.roads
            .front()
            .map_or(on_disk, |(r, ..)| on_disk.min(*r))
    }

    /// The roads served, in memory or on disk.
    fn roads_held(&self) -> usize {
        let last = self.roads.back().map(|(r, ..)| *r + 1);
        let last = last.max(Some(self.disk.window().1));
        let held = last.unwrap_or(0).saturating_sub(self.first_held());
        usize::try_from(held).unwrap_or(usize::MAX)
    }

    /// Drops the oldest AppQCs of roads before those served past
    /// [`KEEP_APP_QCS`], then the newest past that many more than the roads
    /// served.
    fn drop_app_qcs(&mut self) {
        let first = self.first_held();
        while self.app_qcs.len() > KEEP_APP_QCS {
            let Some(e) = self.app_qcs.first_entry().filter(|e| *e.key() < first) else {
                break;
            };
            let (road, qc) = e.remove_entry();
            self.app_bytes -= qc.encoded_len();
            self.skip_app_qcs(road + 1);
        }
        while self.app_qcs.len() > KEEP_APP_QCS.saturating_add(self.roads_held()) {
            if let Some((_, qc)) = self.app_qcs.pop_last() {
                self.app_bytes -= qc.encoded_len();
            }
        }
    }

    /// The last road whose AppQC is held.
    pub fn last_app_qc_road(&self) -> Option<u64> {
        self.app_qcs.last_key_value().map(|(road, _)| *road)
    }

    /// The roads whose AppQCs are held, ascending.
    pub fn app_qc_roads(&self) -> Vec<u64> {
        self.app_qcs.keys().copied().collect()
    }

    /// Records that the roads before `road` that have no AppQC here never
    /// will, returning whether that moved past any.
    pub fn skip_app_qcs(&mut self, road: u64) -> bool {
        let moved = road > self.app_floor;
        self.app_floor = self.app_floor.max(road);
        moved
    }

    /// The FullCommitQC of road `next`, or of the first road served if
    /// `next` is before it.
    pub fn full_commit_qc(&self, next: u64) -> Option<Found<FullCommitQc>> {
        let held = self.roads.front().map(|(r, ..)| *r);
        let (first, end) = self.disk.window();
        let end = held.map_or(end, |h| end.min(h));
        if first < end && next < end {
            return Some(Found::OnDisk(self.disk.clone(), next.max(first)));
        }
        self.held_full_commit_qc(next).cloned().map(Found::Held)
    }

    /// The FullCommitQC of road `next`, or of the first road held in memory
    /// if `next` is before it.
    pub fn held_full_commit_qc(&self, next: u64) -> Option<&FullCommitQc> {
        let first = self.roads.front()?.0;
        let i = usize::try_from(next.saturating_sub(first)).ok()?;
        self.roads.get(i)?.1.qc.as_ref()
    }

    /// The AppQC of road `next`, or, if `next` never gets one here, of the
    /// first later road held.
    pub fn app_qc(&self, next: u64) -> Option<&AppQc> {
        if next < self.app_floor {
            return self.app_qcs.range(next..).next().map(|(_, qc)| qc);
        }
        self.app_qcs.get(&next)
    }

    /// The lane block at `offset` among road `index`'s headers, if served.
    pub fn block(&self, index: u64, offset: u64) -> Option<Found<Block>> {
        Some(match self.block_ref(index, offset)? {
            Found::Held(b) => Found::Held(b.get().clone()),
            Found::OnDisk(disk, index) => Found::OnDisk(disk, index),
        })
    }

    /// Pins an in-memory block so the caller can copy it after releasing the lock.
    pub(crate) fn block_ref(&self, index: u64, offset: u64) -> Option<Found<BlockRef>> {
        let i = self.roads.partition_point(|(r, ..)| *r < index);
        if let Some((_, record, _)) = self.roads.get(i).filter(|(r, ..)| *r == index) {
            let offset = usize::try_from(offset).ok()?;
            record.blocks.get(offset)?.header.as_ref()?;
            return Some(Found::Held(BlockRef {
                record: record.clone(),
                offset,
            }));
        }
        let (first, end) = self.disk.window();
        (first..end)
            .contains(&index)
            .then(|| Found::OnDisk(self.disk.clone(), index))
    }
}

#[cfg(test)]
impl Served {
    /// [`Self::full_commit_qc`], reading the disk under the caller's lock.
    pub fn full_commit_qc_now(&self, next: u64) -> Option<FullCommitQc> {
        match self.full_commit_qc(next)? {
            Found::Held(qc) => Some(qc),
            Found::OnDisk(disk, index) => Some(disk.road(index)?.qc.clone()),
        }
    }

    /// [`Self::block`], reading the disk under the caller's lock.
    pub fn block_now(&self, index: u64, offset: u64) -> Option<Block> {
        match self.block(index, offset)? {
            Found::Held(b) => Some(b),
            Found::OnDisk(disk, index) => disk.road(index)?.block(offset).cloned(),
        }
    }
}

impl Drop for Served {
    /// Waits for the log thread to write what was handed to it.
    fn drop(&mut self) {
        if !self.unwritten.is_empty() {
            let _ = self.write(None);
        }
        if let Some((tx, thread)) = self.writes.take() {
            drop(tx);
            let _ = thread.join();
        }
    }
}

/// Writes roads and AppQCs to disk, and removes those no longer served.
struct Writer {
    disk: Arc<Disk>,
    _lock: File,
    /// The road files on disk by index, ascending, with their sizes.
    files: VecDeque<(u64, u64)>,
    /// The size of the road files served.
    bytes: u64,
    limits: Limits,
    app_log: Log,
    /// The roads in the log with an empty record for want of an AppQC.
    no_app_qcs: BTreeSet<u64>,
}

impl Writer {
    /// The first road from `from` on with no AppQC in the log. One before
    /// the log's first needs none, as a restart counts from that one.
    fn missing_app_qc(&self, from: u64) -> u64 {
        let next = self.app_log.next().unwrap_or(0);
        let from = from.max(self.app_log.first().unwrap_or(0));
        self.no_app_qcs
            .range(from..)
            .next()
            .map_or(next, |r| next.min(*r))
    }

    /// Writes each road handed over, until the sender is dropped.
    fn run(mut self, writes: &Receiver<Write>) {
        for w in writes {
            if let Some((index, record)) = &w.road {
                if let Err(e) = self.write_road(*index, record) {
                    tracing::warn!(road = index, error = %e, "not written to the served log");
                }
            }
            let mut written = self.write_app_qcs(&w);
            if let Err(e) = &written {
                tracing::warn!(error = %e, "AppQCs not written to the served log");
            }
            if let Some((from, done)) = &w.done {
                written = written.and_then(|()| self.app_log.sync());
                let _ = done.send(written.ok().map(|()| self.missing_app_qc(*from)));
            }
        }
    }

    fn write_road(&mut self, index: u64, record: &Record) -> Result<()> {
        let (_, next) = self.disk.window();
        // A finalised road already on disk is the same road again.
        if index < next {
            return Ok(());
        }
        // Encode on the log thread, outside the validator and served locks.
        let encoded = record.encode_to_vec();
        let dir = &self.disk.dir;
        let tmp = dir.join(format!("{index:020}.tmp"));
        let mut file = File::create(&tmp)?;
        file.write_all(&check(index, &encoded))?;
        file.write_all(&encoded)?;
        drop(file);
        fs::rename(&tmp, road_path(dir, index))?;
        let size = 8 + encoded.len() as u64;
        if index != next {
            self.disk.first.store(index, Ordering::Release);
            self.bytes = 0;
        }
        self.files.push_back((index, size));
        self.bytes += size;
        self.disk.next.store(index + 1, Ordering::Release);
        self.trim();
        self.prune()
    }

    /// Stops serving the oldest roads past the limits.
    fn trim(&mut self) {
        let (mut first, next) = self.disk.window();
        let over = |first: u64, bytes: u64| {
            next - first > self.limits.disk_roads || bytes > self.limits.disk_bytes
        };
        while next.saturating_sub(first) > 1 && over(first, self.bytes) {
            let at = self.files.partition_point(|(i, _)| *i < first);
            if let Some((_, size)) = self.files.get(at).filter(|(i, _)| *i == first) {
                self.bytes -= size;
            }
            first += 1;
        }
        self.disk.first.store(first, Ordering::Release);
    }

    /// Removes at most [`PRUNE_PER_ROAD`] files of roads no longer served.
    fn prune(&mut self) -> Result<()> {
        let (first, _) = self.disk.window();
        for _ in 0..PRUNE_PER_ROAD {
            let Some(&(index, _)) = self.files.front().filter(|(i, _)| *i < first) else {
                break;
            };
            match fs::remove_file(road_path(&self.disk.dir, index)) {
                Err(e) if e.kind() != ErrorKind::NotFound => return Err(e),
                _ => self.files.pop_front(),
            };
        }
        Ok(())
    }

    fn write_app_qcs(&mut self, w: &Write) -> Result<()> {
        let log = &mut self.app_log;
        for (road, qc) in &w.app_qcs {
            match log.next() {
                Some(next) if *road < next => continue,
                // Roads without an AppQC are empty records, as the log's
                // indices run on.
                Some(next) if road - next <= MAX_SKIPPED => {
                    for skipped in next..*road {
                        log.append(skipped, &[])?;
                        self.no_app_qcs.insert(skipped);
                    }
                }
                Some(_) => {
                    log.clear()?;
                    self.no_app_qcs.clear();
                }
                None => {}
            }
            log.append(*road, qc)?;
        }
        let (first, next) = self.disk.window();
        let first = if first < next { first } else { u64::MAX };
        log.prune(first.min(w.first))?;
        let kept = log.first().unwrap_or(u64::MAX);
        self.no_app_qcs = self.no_app_qcs.split_off(&kept);
        Ok(())
    }
}

/// The road files in `dir` by index, ascending, with their sizes, once
/// files a write left behind are removed.
fn road_files(dir: &Path) -> Result<Vec<(u64, u64)>> {
    let mut files = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if name.ends_with(".tmp") || name.ends_with(".log") {
            fs::remove_file(entry.path())?;
        } else if let Some(index) = name.strip_suffix(".road") {
            let index = index.parse().map_err(|_| invalid(format!("{name:?}")))?;
            files.push((index, entry.metadata()?.len()));
        }
    }
    files.sort_unstable();
    Ok(files)
}

fn road_path(dir: &Path, index: u64) -> PathBuf {
    dir.join(format!("{index:020}.road"))
}

fn read_road(dir: &Path, index: u64) -> Result<Road> {
    let bytes = fs::read(road_path(dir, index))?;
    let (sum, record) = bytes
        .split_at_checked(8)
        .ok_or_else(|| invalid("short".into()))?;
    if sum != check(index, record) {
        return Err(invalid("bad checksum".into()));
    }
    let r = Record::decode(record).map_err(|e| Error::new(ErrorKind::InvalidData, e))?;
    let blocks = r
        .blocks
        .into_iter()
        .map(|b| b.header.is_some().then_some(b));
    Ok(Road {
        qc: r.qc.unwrap_or_default(),
        blocks: blocks.collect(),
        bytes: record.len(),
    })
}

fn invalid(msg: String) -> Error {
    Error::new(ErrorKind::InvalidData, msg)
}

#[cfg(test)]
mod tests {
    use super::*;

    use axion_p2p::autobahn::{AppProposal, BlockHeader, CommitQc, CommitVote, RoadBlockHeader};

    fn block(n: u64) -> Block {
        Block {
            header: Some(BlockHeader {
                chain_id: Some(713715),
                block_number: Some(n),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    fn app_qc(road: u64) -> AppQc {
        AppQc {
            vote: Some(AppProposal {
                chain_id: Some(713715),
                road_index: Some(road),
                ..Default::default()
            }),
            sigs: Vec::new(),
        }
    }

    fn qc(road: u64) -> FullCommitQc {
        let header = RoadBlockHeader {
            chain_id: Some(713715),
            index: Some(road),
            ..Default::default()
        };
        let vote = CommitVote {
            header: Some(header),
            ..Default::default()
        };
        FullCommitQc {
            qc: Some(CommitQc {
                vote: Some(vote),
                sigs: Vec::new(),
            }),
            headers: Vec::new(),
        }
    }

    fn limits(memory_bytes: usize, disk_roads: u64) -> Limits {
        Limits {
            memory_bytes,
            disk_roads,
            disk_bytes: u64::MAX,
        }
    }

    /// Waits for the log thread to finish every write handed to it.
    fn written(s: &Served) {
        let (done, wait) = sync_channel(1);
        let write = Write {
            road: None,
            app_qcs: Vec::new(),
            first: s.roads.front().map_or(u64::MAX, |(r, ..)| *r),
            done: Some((0, done)),
        };
        s.writes.as_ref().unwrap().0.send(write).unwrap();
        wait.recv().unwrap();
    }

    fn road_files_in(dir: &Path) -> Vec<u64> {
        road_files(dir)
            .unwrap()
            .into_iter()
            .map(|(i, _)| i)
            .collect()
    }

    #[test]
    fn queued_record_survives_eviction_with_the_same_disk_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let mut lane = block(0);
        lane.payload = Some(axion_p2p::autobahn::Payload {
            txs: vec![vec![7; 792], vec![8; 792]],
            ..Default::default()
        });
        let mut hidden = lane.clone();
        hidden.header = None;
        let bytes = qc(1).encoded_len() + lane.encoded_len() + hidden.encoded_len();
        let mut s = Served::open(dir.path(), limits(bytes, 2)).unwrap();
        // Intercept the writer queue so eviction always precedes serialization.
        let (tx, pending) = sync_channel(WRITES_AHEAD);
        let writer = std::mem::replace(&mut s.writes.as_mut().unwrap().0, tx);
        let blocks = vec![None, Some(lane.clone()), Some(hidden)];
        let expected = Record {
            qc: Some(qc(1)),
            blocks: blocks
                .iter()
                .cloned()
                .map(Option::unwrap_or_default)
                .collect(),
        }
        .encode_to_vec();
        s.push_road(1, qc(1), blocks).unwrap();
        let first = pending.recv().unwrap();
        assert!(Arc::ptr_eq(&first.road.as_ref().unwrap().1, &s.roads[0].1));
        assert_eq!(s.bytes, bytes);
        assert_eq!(s.block_now(1, 0), None);
        assert_eq!(s.block_now(1, 1), Some(lane.clone()));
        assert_eq!(s.block_now(1, 2), None);
        let Some(Found::Held(read)) = s.block_ref(1, 1) else {
            panic!("expected the lane block in memory");
        };
        assert!(std::ptr::eq(read.get(), &s.roads[0].1.blocks[1]));

        s.push_road(2, qc(2), Vec::new()).unwrap();
        assert_eq!(s.bytes, qc(2).encoded_len());
        assert_eq!(s.roads.front().unwrap().0, 2);
        assert_eq!(read.get(), &lane);
        writer.send(first).unwrap();
        writer.send(pending.recv().unwrap()).unwrap();
        s.writes.as_mut().unwrap().0 = writer;
        written(&s);

        let file = fs::read(road_path(dir.path(), 1)).unwrap();
        assert_eq!(&file[..8], check(1, &expected));
        assert_eq!(&file[8..], expected);
        assert_eq!(s.full_commit_qc_now(1), Some(qc(1)));
        assert_eq!(s.block_now(1, 0), None);
        assert_eq!(s.block_now(1, 1), Some(lane));
        assert_eq!(s.block_now(1, 2), None);
    }

    #[test]
    fn decoded_cache_holds_one_full_budget_road_and_skips_larger_records() {
        let mib = if cfg!(all(feature = "pq", feature = "sedna")) {
            96
        } else {
            64
        };
        let limit = mib << 20;
        let road = |bytes| {
            Arc::new(Road {
                qc: qc(1),
                blocks: Vec::new(),
                bytes,
            })
        };
        let mut cache = RecentCache::default();
        cache.insert(1, road(limit));
        cache.insert(2, road(limit + 1));
        assert!(cache.get(2).is_none());
        assert!(cache.get(1).is_some());
        assert_eq!(cache.bytes, limit);
        cache.insert(3, road(1));
        assert!(cache.get(1).is_none());
        assert_eq!(cache.bytes, 1);
    }

    #[test]
    fn serves_every_road_from_the_first_held_on() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Served::open(dir.path(), limits(usize::MAX, u64::MAX)).unwrap();
        for (road, blocks) in [(1, vec![Some(block(0))]), (2, vec![None, Some(block(1))])] {
            s.push_road(road, qc(road), blocks).unwrap();
            s.push_app_qc(road, app_qc(road));
        }
        written(&s);
        assert_eq!(s.full_commit_qc_now(0), Some(qc(1)));
        assert_eq!(s.full_commit_qc_now(2), Some(qc(2)));
        assert_eq!(s.full_commit_qc_now(3), None);
        assert_eq!(s.block_now(1, 0), Some(block(0)));
        assert_eq!(s.block_now(2, 0), None);
        assert_eq!(s.block_now(2, 1), Some(block(1)));
        assert_eq!(s.app_qc(2), Some(&app_qc(2)));
        s.push_app_qc(4, app_qc(4));
        assert_eq!(s.app_qc(3), None);
        assert_eq!(s.app_qc(4), Some(&app_qc(4)));
        s.skip_app_qcs(4);
        assert_eq!(s.app_qc(0), Some(&app_qc(1)));
        assert_eq!(s.app_qc(3), Some(&app_qc(4)));

        // Road 3 is missing, so the roads served start again at road 4.
        s.push_road(4, qc(4), vec![Some(block(2))]).unwrap();
        written(&s);
        assert_eq!(s.full_commit_qc_now(2), Some(qc(4)));
        assert_eq!(s.block_now(1, 0), None);
        assert_eq!(road_files_in(dir.path()), [4]);

        drop(s);
        let s = Served::open(dir.path(), limits(usize::MAX, u64::MAX)).unwrap();
        assert_eq!(s.full_commit_qc_now(0), Some(qc(4)));
        assert_eq!(s.full_commit_qc_now(5), None);
        assert_eq!(s.block_now(4, 0), Some(block(2)));
        assert_eq!(s.app_qc(4), Some(&app_qc(4)));
    }

    #[test]
    fn serves_roads_past_memory_from_disk_and_after_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Served::open(dir.path(), limits(1, u64::MAX)).unwrap();
        for road in 1..=5 {
            s.push_road(road, qc(road), vec![Some(block(road))])
                .unwrap();
            s.push_app_qc(road, app_qc(road));
        }
        written(&s);
        let check = |s: &Served| {
            assert!(matches!(s.full_commit_qc(0), Some(Found::OnDisk(_, 1))));
            for road in 1..=5 {
                assert_eq!(s.full_commit_qc_now(road), Some(qc(road)));
                assert_eq!(s.block_now(road, 0), Some(block(road)));
                assert_eq!(s.app_qc(road), Some(&app_qc(road)));
            }
            assert_eq!(s.next(), Some(6));
        };
        assert!(matches!(s.block(5, 0), Some(Found::Held(_))));
        check(&s);
        drop(s);
        check(&Served::open(dir.path(), limits(1, u64::MAX)).unwrap());
    }

    #[test]
    fn reopens_without_reading_the_roads_before_the_last() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Served::open(dir.path(), limits(usize::MAX, u64::MAX)).unwrap();
        for road in 1..=3 {
            s.push_road(road, qc(road), vec![Some(block(road))])
                .unwrap();
        }
        drop(s);
        let s = Served::open(dir.path(), limits(usize::MAX, u64::MAX)).unwrap();
        let read = |s: &Served| {
            let recent = s.disk.recent.lock().unwrap();
            let held = s.roads.iter().map(|r| r.0);
            held.chain(recent.entries.iter().map(|r| r.0))
                .filter(|&r| r < 3)
                .count()
        };
        assert_eq!(read(&s), 0);
        assert!(s.block_now(1, 0).is_some());
        assert_eq!(read(&s), 1);
    }

    #[test]
    fn warns_of_a_bad_road_file_once_it_is_read() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Served::open(dir.path(), limits(usize::MAX, u64::MAX)).unwrap();
        for road in 1..=3 {
            s.push_road(road, qc(road), Vec::new()).unwrap();
        }
        drop(s);
        fs::write(road_path(dir.path(), 2), b"bad").unwrap();
        let mut s = None;
        let opened = logged(|| s = Some(Served::open(dir.path(), limits(1, u64::MAX)).unwrap()));
        assert_eq!(opened, "");
        let s = s.unwrap();
        let unreadable = unreadable_roads();
        let read = logged(|| assert_eq!(s.full_commit_qc_now(2), None));
        assert!(read.contains("served road not read"), "{read}");
        assert!(unreadable_roads() > unreadable);
        assert_eq!(s.full_commit_qc_now(1), Some(qc(1)));
        assert_eq!(s.full_commit_qc_now(3), Some(qc(3)));
    }

    #[test]
    fn keeps_as_many_roads_on_disk_as_its_limits_allow() {
        let size = 8 + Record {
            qc: Some(qc(1)),
            blocks: Vec::new(),
        }
        .encoded_len() as u64;
        for (disk_roads, disk_bytes) in [(3, u64::MAX), (u64::MAX, 3 * size)] {
            let dir = tempfile::tempdir().unwrap();
            let limits = Limits {
                memory_bytes: 1,
                disk_roads,
                disk_bytes,
            };
            let mut s = Served::open(dir.path(), limits).unwrap();
            for road in 1..=40 {
                s.push_road(road, qc(road), Vec::new()).unwrap();
                s.push_app_qc(road, app_qc(road));
            }
            written(&s);
            assert_eq!(s.full_commit_qc_now(0), Some(qc(38)));
            assert_eq!(road_files_in(dir.path()), [38, 39, 40]);
            drop(s);
            let s = Served::open(dir.path(), limits).unwrap();
            assert_eq!(s.full_commit_qc_now(0), Some(qc(38)));
            assert_eq!(s.app_qcs.keys().min(), Some(&38));
        }
    }

    #[test]
    fn drops_what_a_crash_left_half_written() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Served::open(dir.path(), limits(usize::MAX, u64::MAX)).unwrap();
        for road in 1..=3 {
            s.push_road(road, qc(road), vec![Some(block(road))])
                .unwrap();
        }
        drop(s);
        let last = road_path(dir.path(), 3);
        let bytes = fs::read(&last).unwrap();
        fs::write(&last, &bytes[..bytes.len() - 1]).unwrap();
        fs::write(dir.path().join(format!("{:020}.tmp", 4)), b"half").unwrap();
        let s = Served::open(dir.path(), limits(usize::MAX, u64::MAX)).unwrap();
        assert_eq!(s.next(), Some(3));
        assert_eq!(s.full_commit_qc_now(2), Some(qc(2)));
        assert_eq!(s.full_commit_qc_now(3), None);
        let names: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|n| n.ends_with(".tmp") || n.ends_with(".road"))
            .collect();
        assert_eq!(names.len(), 2, "{names:?}");
    }

    #[test]
    fn keeps_the_app_qc_of_every_road_held() {
        let last = KEEP_APP_QCS as u64 + 2;
        for (max_bytes, oldest) in [(usize::MAX, 1), (1, 3)] {
            let dir = tempfile::tempdir().unwrap();
            let mut s = Served::open(dir.path(), limits(max_bytes, 1)).unwrap();
            for road in 1..=last {
                s.push_road(road, qc(road), Vec::new()).unwrap();
                s.push_app_qc(road, app_qc(road));
            }
            assert_eq!(s.app_qc(1), Some(&app_qc(oldest)));
            assert_eq!(s.app_qc(last), Some(&app_qc(last)));
            s.push_road(last + 2, qc(last + 2), Vec::new()).unwrap();
            assert_eq!(s.app_qc(1), Some(&app_qc(3)));
        }

        let dir = tempfile::tempdir().unwrap();
        let mut s = Served::open(dir.path(), limits(usize::MAX, 1)).unwrap();
        s.push_road(1, qc(1), Vec::new()).unwrap();
        for road in 1..=last {
            s.push_app_qc(road, app_qc(road));
        }
        assert_eq!(s.app_qcs.len(), KEEP_APP_QCS + 1);
        assert_eq!(s.app_qc(1), Some(&app_qc(1)));
    }

    /// Collects what is logged while `f` runs.
    fn logged(f: impl FnOnce()) -> String {
        #[derive(Clone, Default)]
        struct Buf(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Buf {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let buf = Buf::default();
        let out = buf.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || out.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, f);
        let logged = buf.0.lock().unwrap().clone();
        String::from_utf8(logged).unwrap()
    }

    #[test]
    fn reopens_more_app_qcs_than_it_writes_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let last = KEEP_APP_QCS as u64 + 1;
        {
            let mut s = Served::open(dir.path(), limits(usize::MAX, 1)).unwrap();
            s.push_road(1, qc(1), Vec::new()).unwrap();
            for road in 1..=last {
                s.push_app_qc(road, app_qc(road));
            }
            written(&s);
        }
        let mut s = None;
        let logged = logged(|| s = Some(Served::open(dir.path(), limits(usize::MAX, 1)).unwrap()));
        assert_eq!(logged, "");
        assert_eq!(s.unwrap().app_qc(1), Some(&app_qc(1)));
    }

    #[test]
    fn waits_for_a_road_from_its_floor_on_rather_than_serve_a_later_one() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Served::open(dir.path(), limits(usize::MAX, u64::MAX)).unwrap();
        s.skip_app_qcs(3);
        s.push_app_qc(4, app_qc(4));
        assert_eq!(s.app_qc(2), Some(&app_qc(4)));
        assert_eq!(s.app_qc(3), None);
    }

    #[test]
    fn keeps_the_latest_roads_within_its_budget() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Served::open(dir.path(), limits(1, 1)).unwrap();
        for road in 1..=2 {
            s.push_road(road, qc(road), vec![Some(block(road))])
                .unwrap();
        }
        written(&s);
        assert_eq!(s.full_commit_qc_now(1), Some(qc(2)));
        assert_eq!(s.block_now(1, 0), None);
        assert_eq!(s.block_now(2, 0), Some(block(2)));
    }

    #[test]
    fn deduplicates_concurrent_disk_reads_and_retains_prefetch_window() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Served::open(dir.path(), limits(1, 64)).unwrap();
        for i in 1..=20 {
            s.push_road(i, qc(i), vec![Some(block(i))]).unwrap();
        }
        written(&s);

        let disk = match s.block(1, 0).unwrap() {
            Found::OnDisk(disk, _) => disk,
            Found::Held(_) => panic!("expected road 1 on disk"),
        };
        let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let entered = Arc::new(std::sync::Barrier::new(2));
        let release = Arc::new(std::sync::Barrier::new(2));
        let leader = {
            let (disk, reads, entered, release) = (
                disk.clone(),
                reads.clone(),
                entered.clone(),
                release.clone(),
            );
            thread::spawn(move || {
                disk.road_with(1, |d, idx| {
                    reads.fetch_add(1, Ordering::SeqCst);
                    entered.wait();
                    release.wait();
                    read_road(d, idx)
                })
                .unwrap()
            })
        };
        // Wait until the leader is inside `read_road`, then start a follower
        // that must park on the in-flight slot instead of calling `read_road`.
        entered.wait();
        let waiter = {
            let (disk, reads) = (disk.clone(), reads.clone());
            thread::spawn(move || {
                disk.road_with(1, |d, idx| {
                    reads.fetch_add(1, Ordering::SeqCst);
                    read_road(d, idx)
                })
                .unwrap()
            })
        };
        // Wait until the waiter has cloned the in-flight Arc (strong_count >= 3:
        // loading map + leader LoadGuard + waiter).
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while disk
            .lock_loading()
            .get(&1)
            .is_none_or(|slot| Arc::strong_count(slot) < 3)
        {
            assert!(
                std::time::Instant::now() < deadline,
                "waiter did not park on the in-flight slot"
            );
            thread::yield_now();
        }
        release.wait();
        let first = leader.join().unwrap();
        let second = waiter.join().unwrap();
        assert_eq!(reads.load(Ordering::SeqCst), 1);
        assert!(Arc::ptr_eq(&first, &second));

        // Reading 19 later roads leaves road 1 in the 32-road LRU cache.
        for i in 2..=20 {
            assert!(disk.road(i).is_some());
        }
        let again = disk.road(1).unwrap();
        assert!(Arc::ptr_eq(&first, &again));
    }
}
