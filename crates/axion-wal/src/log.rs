//! An append-only log of numbered records, in segment files pruned whole.
//!
//! Records carry consecutive indices, such as a lane's block numbers. Each
//! is a frame `[len u32][index u64][8-byte blake3 of index and record]
//! [record]`, appended to the newest segment, which is sealed once it
//! reaches the segment size. A record is durable once `sync` returns.
//! Reopening drops everything from the first bad frame of the newest segment
//! on, as a crash may have torn it, and refuses a bad frame in a sealed one.

use std::fs::{self, File, OpenOptions};
use std::io::{Error, ErrorKind, Result, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::Arc;

const HEADER: usize = 4 + 8 + 8;
const LOCK: &str = "lock";
const REPLACEMENT: &str = "replacement";
const STAGED: &str = "replacement.tmp";

/// Records by index, as `Log::open` reads them back.
pub type Records = Vec<(u64, Vec<u8>)>;

/// A log, holding the records from its first segment's first index on.
pub struct Log {
    dir: PathBuf,
    segment_size: u64,
    _lock: File,
    /// Each segment's first index, oldest first.
    segments: Vec<u64>,
    file: Option<Arc<File>>,
    written: u64,
    next: Option<u64>,
    /// Set after an append, sync, or segment removal fails.
    failed: Arc<AtomicBool>,
}

impl Log {
    /// Opens the log in `dir`, creating the directory if needed, and returns
    /// it with every record it holds, by index.
    pub fn open(dir: &Path, segment_size: u64) -> Result<(Self, Records)> {
        create_dir(dir)?;
        let lock = File::create(dir.join(LOCK))?;
        lock.try_lock()
            .map_err(|e| invalid(format!("{}: in use: {e}", dir.display())))?;
        let mut segments = read_segments(dir)?;
        if let Some(index) = replacement_index(dir)? {
            successor(index)?;
            install_replacement(dir, index, &segments)?;
            segments.clear();
            segments.push(index);
        }
        let mut records = Vec::new();
        let mut next = None;
        let mut written = 0;
        for (i, &first) in segments.iter().enumerate() {
            let path = segment(dir, first);
            let bytes = fs::read(&path)?;
            let mut at = 0;
            let mut expect = first;
            while let Some((index, record, end)) = decode(&bytes, at) {
                if index != expect {
                    return Err(invalid(format!(
                        "{}: record {index} where {expect} was due",
                        path.display()
                    )));
                }
                (at, expect) = (end, successor(index)?);
                records.push((index, record.to_vec()));
            }
            let last = i + 1 == segments.len();
            if at != bytes.len() && !last {
                return Err(invalid(format!(
                    "{}: corrupt record at byte {at}",
                    path.display()
                )));
            }
            if last && at != bytes.len() {
                let file = OpenOptions::new().write(true).open(&path)?;
                file.set_len(at as u64)?;
                file.sync_all()?;
            }
            if next.is_some_and(|n| n != first) {
                return Err(invalid(format!(
                    "{}: starts at {first}, not {}",
                    path.display(),
                    next.unwrap()
                )));
            }
            next = Some(expect);
            written = at as u64;
        }
        let file = match segments.last() {
            Some(&first) => Some(Arc::new(
                OpenOptions::new().append(true).open(segment(dir, first))?,
            )),
            None => None,
        };
        let log = Log {
            dir: dir.to_owned(),
            segment_size,
            _lock: lock,
            segments,
            file,
            written,
            next,
            failed: Arc::default(),
        };
        Ok((log, records))
    }

    /// The index the next record must have, if the log holds any.
    pub fn next(&self) -> Option<u64> {
        self.next
    }

    /// The index of the oldest record held, if the log holds any.
    pub fn first(&self) -> Option<u64> {
        self.next.and(self.segments.first().copied())
    }

    /// Appends the record `index`, which must have a successor and follow
    /// the newest record if the log is nonempty. It is durable once `sync`
    /// returns. Reopen the log after an append, sync, or segment removal fails.
    pub fn append(&mut self, index: u64, record: &[u8]) -> Result<()> {
        self.usable()?;
        if self.next.is_some_and(|n| n != index) {
            return Err(invalid(format!(
                "appending {index} to a log expecting {:?}",
                self.next
            )));
        }
        let len =
            u32::try_from(record.len()).map_err(|_| invalid("record of 4 GiB or more".into()))?;
        let next = successor(index)?;
        if let Err(err) = self.write(index, len, record) {
            self.failed.store(true, Relaxed);
            return Err(err);
        }
        self.next = Some(next);
        Ok(())
    }

    /// Whether the next append starts a new segment, syncing the full one.
    pub fn rolls_next(&self) -> bool {
        self.file.is_some() && self.written >= self.segment_size
    }

    fn usable(&self) -> Result<()> {
        usable(&self.failed, &self.dir)
    }

    fn write(&mut self, index: u64, len: u32, record: &[u8]) -> Result<()> {
        if self.file.is_none() || self.written >= self.segment_size {
            if let Some(file) = &self.file {
                file.sync_data()?;
            }
            let file = OpenOptions::new()
                .append(true)
                .create_new(true)
                .open(segment(&self.dir, index))?;
            File::open(&self.dir)?.sync_all()?;
            self.segments.push(index);
            self.file = Some(Arc::new(file));
            self.written = 0;
        }
        let mut file: &File = self.file.as_deref().expect("a segment is open");
        file.write_all(&frame(index, len, record))?;
        self.written += HEADER as u64 + u64::from(len);
        Ok(())
    }

    /// Makes every record appended so far durable.
    pub fn sync(&mut self) -> Result<()> {
        self.syncer().sync()
    }

    /// A handle that makes every record appended so far durable, without
    /// holding the log.
    pub fn syncer(&self) -> Syncer {
        Syncer {
            dir: self.dir.clone(),
            file: self.file.clone(),
            failed: self.failed.clone(),
        }
    }

    /// Deletes the sealed segments holding only records below `index`.
    /// A failed prune may have deleted the oldest segments; reopen the log
    /// before using it again.
    pub fn prune(&mut self, index: u64) -> Result<()> {
        self.usable()?;
        let drop = self
            .segments
            .windows(2)
            .take_while(|w| w[1] <= index)
            .count();
        self.remove_segments(drop)
    }

    /// Deletes every record, so the next append may have any index with a successor.
    /// Reopen the log first if an append, sync, or segment removal failed.
    pub fn clear(&mut self) -> Result<()> {
        self.usable()?;
        self.file = None;
        self.remove_segments(self.segments.len())?;
        let synced = File::open(&self.dir).and_then(|dir| dir.sync_all());
        if synced.is_err() {
            self.failed.store(true, Relaxed);
        }
        synced?;
        self.next = None;
        Ok(())
    }

    /// Replaces the log with one durable record at `index`, even across
    /// an interruption. Reopen the log if replacement fails.
    pub fn replace(&mut self, index: u64, record: &[u8]) -> Result<()> {
        self.usable()?;
        let next = index
            .checked_add(1)
            .ok_or_else(|| invalid("replacement index has no successor".into()))?;
        let len =
            u32::try_from(record.len()).map_err(|_| invalid("record of 4 GiB or more".into()))?;
        let result = (|| {
            stage_replacement(&self.dir, &frame(index, len, record))?;
            self.file = None;
            install_replacement(&self.dir, index, &self.segments)?;
            let file = OpenOptions::new()
                .append(true)
                .open(segment(&self.dir, index))?;
            self.segments.clear();
            self.segments.push(index);
            self.file = Some(Arc::new(file));
            self.written = HEADER as u64 + u64::from(len);
            self.next = Some(next);
            Ok(())
        })();
        if result.is_err() {
            self.failed.store(true, Relaxed);
        }
        result
    }

    fn remove_segments(&mut self, count: usize) -> Result<()> {
        let mut removed = 0;
        let result = self.segments[..count].iter().try_for_each(|&first| {
            fs::remove_file(segment(&self.dir, first))?;
            removed += 1;
            Ok(())
        });
        drop(self.segments.drain(..removed));
        if result.is_err() {
            self.failed.store(true, Relaxed);
        }
        result
    }
}

/// Syncs the records a log held when the handle was taken. A failed sync
/// fails the log, as a failed append does.
pub struct Syncer {
    dir: PathBuf,
    file: Option<Arc<File>>,
    failed: Arc<AtomicBool>,
}

impl Syncer {
    /// Makes the records durable.
    pub fn sync(&self) -> Result<()> {
        usable(&self.failed, &self.dir)?;
        let synced = match &self.file {
            Some(file) => file.sync_data(),
            None => Ok(()),
        };
        if synced.is_err() {
            self.failed.store(true, Relaxed);
        }
        synced
    }
}

fn usable(failed: &AtomicBool, dir: &Path) -> Result<()> {
    if failed.load(Relaxed) {
        return Err(Error::other(format!(
            "{}: a log operation failed; reopen the log",
            dir.display()
        )));
    }
    Ok(())
}

fn successor(index: u64) -> Result<u64> {
    index
        .checked_add(1)
        .ok_or_else(|| invalid("record index has no successor".into()))
}

fn segment(dir: &Path, first: u64) -> PathBuf {
    dir.join(format!("{first:020}.log"))
}

fn read_segments(dir: &Path) -> Result<Vec<u64>> {
    let mut segments = Vec::new();
    for entry in fs::read_dir(dir)? {
        let name = entry?.file_name();
        let Some(first) = name.to_str().and_then(|n| n.strip_suffix(".log")) else {
            continue;
        };
        segments.push(first.parse().map_err(|_| invalid(format!("{name:?}")))?);
    }
    segments.sort_unstable();
    Ok(segments)
}

fn stage_replacement(dir: &Path, frame: &[u8]) -> Result<()> {
    let staged = dir.join(STAGED);
    let mut file = File::create(&staged)?;
    file.write_all(frame)?;
    file.sync_all()?;
    fs::rename(staged, dir.join(REPLACEMENT))
}

fn replacement_index(dir: &Path) -> Result<Option<u64>> {
    let path = dir.join(REPLACEMENT);
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    match decode(&bytes, 0) {
        Some((index, _, end)) if end == bytes.len() => Ok(Some(index)),
        _ => Err(invalid(format!("{}: corrupt replacement", path.display()))),
    }
}

fn install_replacement(dir: &Path, index: u64, old: &[u64]) -> Result<()> {
    let directory = File::open(dir)?;
    // Make the replacement durable before removing old segments, then
    // make their removal durable before publishing the new segment.
    directory.sync_all()?;
    for &first in old {
        fs::remove_file(segment(dir, first))?;
    }
    directory.sync_all()?;
    fs::rename(dir.join(REPLACEMENT), segment(dir, index))?;
    directory.sync_all()
}

fn frame(index: u64, len: u32, record: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(HEADER + record.len());
    frame.extend_from_slice(&len.to_le_bytes());
    frame.extend_from_slice(&index.to_le_bytes());
    frame.extend_from_slice(&check(index, record));
    frame.extend_from_slice(record);
    frame
}

/// The record framed at `at` in `bytes`, if a whole valid one is there.
fn decode(bytes: &[u8], at: usize) -> Option<(u64, &[u8], usize)> {
    let header = bytes.get(at..at.checked_add(HEADER)?)?;
    let len = u32::from_le_bytes(header[..4].try_into().unwrap()) as usize;
    let index = u64::from_le_bytes(header[4..12].try_into().unwrap());
    let end = (at + HEADER).checked_add(len)?;
    let record = bytes.get(at + HEADER..end)?;
    (header[12..] == check(index, record)).then_some((index, record, end))
}

/// Creates `dir` and any missing parents, syncing each new entry into its
/// parent so the directory survives a power loss.
pub fn create_dir(dir: &Path) -> Result<()> {
    if dir.is_dir() {
        return Ok(());
    }
    let parent = match dir.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    create_dir(parent)?;
    match fs::create_dir(dir) {
        Err(e) if e.kind() == ErrorKind::AlreadyExists && dir.is_dir() => {}
        r => r?,
    }
    File::open(parent)?.sync_all()
}

/// The 8-byte blake3 of `index` and `record` a frame carries.
pub fn check(index: u64, record: &[u8]) -> [u8; 8] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&index.to_le_bytes());
    hasher.update(record);
    hasher.finalize().as_bytes()[..8].try_into().unwrap()
}

fn invalid(msg: String) -> Error {
    Error::new(ErrorKind::InvalidData, msg)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn indices(records: &Records) -> Vec<u64> {
        records.iter().map(|(i, _)| *i).collect()
    }

    #[test]
    fn create_dir_accepts_an_existing_directory_but_refuses_a_file() {
        let dir = tempfile::tempdir().unwrap();
        let nested = dir.path().join("wal/segments");
        create_dir(&nested).unwrap();
        create_dir(&nested).unwrap();

        let file = nested.join("record");
        fs::write(&file, b"kept").unwrap();
        let err = create_dir(&file).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&file).unwrap(), b"kept");
    }

    #[test]
    fn appends_rolls_over_and_prunes_whole_segments() {
        let dir = tempfile::tempdir().unwrap();
        let (mut log, none) = Log::open(dir.path(), 64).unwrap();
        assert!(none.is_empty());
        for i in 5..15 {
            log.append(i, &[i as u8; 30]).unwrap();
        }
        log.sync().unwrap();
        assert!(log.append(16, b"gap").is_err());
        drop(log);

        let (mut log, records) = Log::open(dir.path(), 64).unwrap();
        assert_eq!(indices(&records), (5..15).collect::<Vec<_>>());
        assert_eq!(records[3].1, [8; 30]);
        assert_eq!(log.next(), Some(15));
        // Segments of two 50-byte frames each start at 5, 7, ..., 13.
        log.prune(10).unwrap();
        drop(log);
        let (mut log, records) = Log::open(dir.path(), 64).unwrap();
        assert_eq!(indices(&records), (9..15).collect::<Vec<_>>());
        assert_eq!(log.first(), Some(9));

        log.clear().unwrap();
        assert_eq!(log.first(), None);
        log.append(100, b"anew").unwrap();
        log.sync().unwrap();
        drop(log);
        let (_, records) = Log::open(dir.path(), 64).unwrap();
        assert_eq!(records, [(100, b"anew".to_vec())]);
    }

    #[test]
    fn append_requires_a_successor_before_writing() {
        let dir = tempfile::tempdir().unwrap();
        let (mut log, _) = Log::open(dir.path(), 1).unwrap();
        let err = log.append(u64::MAX, b"first").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
        assert_eq!(log.next(), None);
        assert!(read_segments(dir.path()).unwrap().is_empty());

        log.append(u64::MAX - 1, b"last").unwrap();
        let err = log.append(u64::MAX, b"overflow").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
        assert!(!segment(dir.path(), u64::MAX).exists());
        log.sync().unwrap();
        drop(log);

        let (log, records) = Log::open(dir.path(), 1).unwrap();
        assert_eq!(log.next(), Some(u64::MAX));
        assert_eq!(records, [(u64::MAX - 1, b"last".to_vec())]);
    }

    #[test]
    fn refuses_a_record_without_a_successor_on_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = segment(dir.path(), u64::MAX);
        let bytes = frame(u64::MAX, 1, b"x");
        fs::write(&path, &bytes).unwrap();
        let err = Log::open(dir.path(), 1).err().unwrap();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
        assert_eq!(fs::read(path).unwrap(), bytes);
    }

    #[test]
    fn a_replacement_requires_a_successor_index() {
        let dir = tempfile::tempdir().unwrap();
        let (mut log, _) = Log::open(dir.path(), 1).unwrap();
        log.append(0, b"first").unwrap();
        log.sync().unwrap();

        let err = log.replace(u64::MAX, b"replacement").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
        assert_eq!(log.next(), Some(1));
        log.append(1, b"second").unwrap();
        log.sync().unwrap();
        drop(log);

        let (_, records) = Log::open(dir.path(), 1).unwrap();
        assert_eq!(records, [(0, b"first".to_vec()), (1, b"second".to_vec())]);
    }

    #[test]
    fn refuses_a_replacement_without_a_successor_before_removing_segments() {
        let dir = tempfile::tempdir().unwrap();
        let path = segment(dir.path(), 0);
        let bytes = frame(0, 1, b"x");
        fs::write(&path, &bytes).unwrap();
        stage_replacement(dir.path(), &frame(u64::MAX, 1, b"y")).unwrap();

        let err = Log::open(dir.path(), 1).err().unwrap();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
        assert_eq!(fs::read(path).unwrap(), bytes);
    }

    #[test]
    fn a_replacement_survives_interrupted_segment_removal() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();
        let (mut log, _) = Log::open(path, 1).unwrap();
        log.append(0, b"first").unwrap();
        log.append(1, b"second").unwrap();
        log.append(2, b"third").unwrap();
        log.sync().unwrap();
        drop(log);

        fs::write(path.join(STAGED), b"partial frame").unwrap();
        let (log, records) = Log::open(path, 1).unwrap();
        assert_eq!(indices(&records), [0, 1, 2]);
        stage_replacement(path, &frame(5, 3, b"new")).unwrap();
        File::open(path).unwrap().sync_all().unwrap();
        fs::remove_file(segment(path, 1)).unwrap();
        drop(log);

        let (mut log, records) = Log::open(path, 1).unwrap();
        assert_eq!(records, [(5, b"new".to_vec())]);
        assert_eq!(log.first(), Some(5));
        log.append(6, b"next").unwrap();
        log.sync().unwrap();
        drop(log);
        let (_, records) = Log::open(path, 1).unwrap();
        assert_eq!(indices(&records), [5, 6]);
    }

    #[test]
    fn a_failed_append_prevents_clearing_the_log() {
        let dir = tempfile::tempdir().unwrap();
        let (mut log, _) = Log::open(dir.path(), 1).unwrap();
        log.append(0, b"first").unwrap();
        log.append(1, b"second").unwrap();
        log.sync().unwrap();

        // Occupy the next segment so the roll fails at create_new.
        let path = segment(dir.path(), 2);
        File::create(&path).unwrap();
        let err = log.append(2, b"third").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);
        fs::remove_file(path).unwrap();

        assert!(log.clear().is_err());
        drop(log);
        let (_, records) = Log::open(dir.path(), 1).unwrap();
        assert_eq!(indices(&records), [0, 1]);
    }

    #[test]
    fn segment_removal_failure_requires_reopening() {
        for clear in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let (mut log, _) = Log::open(dir.path(), 1).unwrap();
            for i in 0..4 {
                log.append(i, b"record").unwrap();
            }
            log.sync().unwrap();
            let remove = |log: &mut Log| {
                if clear {
                    log.clear()
                } else {
                    log.prune(3)
                }
            };
            let blocked = segment(dir.path(), 1);
            let saved = dir.path().join("saved");
            fs::rename(&blocked, &saved).unwrap();
            fs::create_dir(&blocked).unwrap();
            assert!(remove(&mut log).is_err());
            fs::remove_dir(&blocked).unwrap();
            fs::rename(&saved, &blocked).unwrap();

            assert!(remove(&mut log).is_err(), "clear={clear}");
            assert_eq!(log.segments, [1, 2, 3]);
            assert!(log.sync().is_err());
            assert!(log.append(4, b"next").is_err());
            drop(log);

            let (mut log, records) = Log::open(dir.path(), 1).unwrap();
            assert_eq!(indices(&records), [1, 2, 3]);
            remove(&mut log).unwrap();
        }
    }

    #[test]
    #[cfg(unix)]
    fn clear_directory_open_failure_requires_reopening() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let (mut log, _) = Log::open(dir.path(), 1).unwrap();
        log.append(0, b"first").unwrap();
        log.append(1, b"second").unwrap();
        log.sync().unwrap();

        let permissions = fs::metadata(dir.path()).unwrap().permissions();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o300)).unwrap();
        let can_open_dir = File::open(dir.path()).is_ok();
        let cleared = (!can_open_dir).then(|| log.clear());
        fs::set_permissions(dir.path(), permissions).unwrap();
        let Some(cleared) = cleared else {
            eprintln!("skipping directory-open failure test: the directory is still readable");
            return;
        };

        assert_eq!(cleared.unwrap_err().kind(), ErrorKind::PermissionDenied);
        assert!(log.segments.is_empty());
        for first in 0..2 {
            assert!(!segment(dir.path(), first).try_exists().unwrap());
        }
        assert!(log.append(2, b"next").is_err());
        drop(log);

        let (mut log, records) = Log::open(dir.path(), 1).unwrap();
        assert!(records.is_empty());
        log.append(2, b"next").unwrap();
    }

    #[test]
    fn a_syncer_syncs_without_the_log_and_outlives_its_segment() {
        let dir = tempfile::tempdir().unwrap();
        let (mut log, _) = Log::open(dir.path(), 64).unwrap();
        log.append(0, &[0; 30]).unwrap();
        let first = log.syncer();
        for i in 1..5 {
            log.append(i, &[i as u8; 30]).unwrap();
        }
        log.prune(4).unwrap();
        first.sync().unwrap();
        log.syncer().sync().unwrap();
        drop(log);
        let (_, records) = Log::open(dir.path(), 64).unwrap();
        assert_eq!(indices(&records), [4]);
    }

    #[test]
    fn drops_a_torn_tail_and_refuses_a_corrupt_sealed_segment() {
        let dir = tempfile::tempdir().unwrap();
        let (mut log, _) = Log::open(dir.path(), 1 << 20).unwrap();
        for i in 0..3 {
            log.append(i, b"record").unwrap();
        }
        log.sync().unwrap();
        drop(log);
        let path = segment(dir.path(), 0);
        let whole = fs::read(&path).unwrap();
        let frame = whole.len() / 3;

        for tail in [
            &whole[..2 * frame + 5],
            &[&whole[..], &[0; 40][..]].concat()[..],
        ] {
            fs::write(&path, tail).unwrap();
            let (mut log, records) = Log::open(dir.path(), 1 << 20).unwrap();
            assert_eq!(
                indices(&records),
                (0..(tail.len() / frame).min(3) as u64).collect::<Vec<_>>()
            );
            log.append(log.next().unwrap(), b"after").unwrap();
            log.sync().unwrap();
            drop(log);
            fs::write(&path, &whole).unwrap();
        }

        // A frame that looks valid inside a torn record is torn with it.
        let mut torn = whole[..frame + HEADER].to_vec();
        torn.extend_from_slice(&whole[2 * frame..]);
        fs::write(&path, &torn).unwrap();
        let (log, records) = Log::open(dir.path(), 1 << 20).unwrap();
        assert_eq!(indices(&records), [0]);

        drop(log);

        // With one record per segment, only the newest segment may be torn.
        let dir = tempfile::tempdir().unwrap();
        let (mut log, _) = Log::open(dir.path(), 1).unwrap();
        for i in 0..3 {
            log.append(i, b"record").unwrap();
        }
        log.sync().unwrap();
        drop(log);
        for (i, opens) in [(2, true), (0, false)] {
            let path = segment(dir.path(), i);
            let mut flipped = fs::read(&path).unwrap();
            flipped[HEADER] ^= 1;
            fs::write(&path, &flipped).unwrap();
            let opened = Log::open(dir.path(), 1).map(|(_, r)| indices(&r));
            assert_eq!(opened.is_ok(), opens, "segment {i}");
            assert!(opened.is_err() || opened.unwrap() == [0, 1]);
        }
    }
}
