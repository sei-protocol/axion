//! An append-only log of numbered records, in segment files pruned whole.
//!
//! Records carry consecutive indices, such as a lane's block numbers. Each
//! is a frame `[len u32][index u64][8-byte blake3 of index and record]
//! [record]`, appended to the newest segment, which is sealed once it
//! reaches the segment size. A record is durable once `sync` returns.
//! Reopening drops a tail torn by a crash and refuses a frame corrupted
//! anywhere else.

use std::fs::{self, File, OpenOptions};
use std::io::{Error, ErrorKind, Result, Write};
use std::path::{Path, PathBuf};

const HEADER: usize = 4 + 8 + 8;
const LOCK: &str = "lock";

/// Records by index, as `Log::open` reads them back.
pub type Records = Vec<(u64, Vec<u8>)>;

/// A log, holding the records from its first segment's first index on.
pub struct Log {
    dir: PathBuf,
    segment_size: u64,
    _lock: File,
    /// Each segment's first index, oldest first.
    segments: Vec<u64>,
    file: Option<File>,
    written: u64,
    next: Option<u64>,
}

impl Log {
    /// Opens the log in `dir`, creating the directory if needed, and returns
    /// it with every record it holds, by index.
    pub fn open(dir: &Path, segment_size: u64) -> Result<(Self, Records)> {
        fs::create_dir_all(dir)?;
        let lock = File::create(dir.join(LOCK))?;
        lock.try_lock()
            .map_err(|e| invalid(format!("{}: in use: {e}", dir.display())))?;
        let mut segments = Vec::new();
        for entry in fs::read_dir(dir)? {
            let name = entry?.file_name();
            let Some(first) = name.to_str().and_then(|n| n.strip_suffix(".log")) else {
                continue;
            };
            segments.push(first.parse().map_err(|_| invalid(format!("{name:?}")))?);
        }
        segments.sort_unstable();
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
                records.push((index, record.to_vec()));
                (at, expect) = (end, index + 1);
            }
            let last = i + 1 == segments.len();
            if at != bytes.len() && (!last || valid_after(&bytes, at, expect)) {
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
            Some(&first) => Some(OpenOptions::new().append(true).open(segment(dir, first))?),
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
        };
        Ok((log, records))
    }

    /// The index the next record must have, if the log holds any.
    pub fn next(&self) -> Option<u64> {
        self.next
    }

    /// Appends the record `index`, the one after the newest, or any index
    /// if the log is empty. It is durable once `sync` returns.
    pub fn append(&mut self, index: u64, record: &[u8]) -> Result<()> {
        if self.next.is_some_and(|n| n != index) {
            return Err(invalid(format!(
                "appending {index} to a log expecting {:?}",
                self.next
            )));
        }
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
            self.file = Some(file);
            self.written = 0;
        }
        let len =
            u32::try_from(record.len()).map_err(|_| invalid("record of 4 GiB or more".into()))?;
        let mut frame = Vec::with_capacity(HEADER + record.len());
        frame.extend_from_slice(&len.to_le_bytes());
        frame.extend_from_slice(&index.to_le_bytes());
        frame.extend_from_slice(&check(index, record));
        frame.extend_from_slice(record);
        self.file
            .as_mut()
            .expect("a segment is open")
            .write_all(&frame)?;
        self.written += frame.len() as u64;
        self.next = Some(index + 1);
        Ok(())
    }

    /// Makes every record appended so far durable.
    pub fn sync(&self) -> Result<()> {
        match &self.file {
            Some(file) => file.sync_data(),
            None => Ok(()),
        }
    }

    /// Deletes the sealed segments holding only records below `index`.
    pub fn prune(&mut self, index: u64) -> Result<()> {
        let drop = self
            .segments
            .windows(2)
            .take_while(|w| w[1] <= index)
            .count();
        for first in self.segments.drain(..drop) {
            fs::remove_file(segment(&self.dir, first))?;
        }
        Ok(())
    }

    /// Deletes every record, so the next append may have any index.
    pub fn clear(&mut self) -> Result<()> {
        self.file = None;
        for first in self.segments.drain(..) {
            fs::remove_file(segment(&self.dir, first))?;
        }
        File::open(&self.dir)?.sync_all()?;
        self.next = None;
        Ok(())
    }
}

fn segment(dir: &Path, first: u64) -> PathBuf {
    dir.join(format!("{first:020}.log"))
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

/// Whether a valid record from `expect` on follows the bad bytes at `at`,
/// which makes them corruption rather than a tail torn by a crash.
fn valid_after(bytes: &[u8], at: usize, expect: u64) -> bool {
    (at + 1..bytes.len()).any(|i| decode(bytes, i).is_some_and(|(index, ..)| index >= expect))
}

fn check(index: u64, record: &[u8]) -> [u8; 8] {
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

        log.clear().unwrap();
        log.append(100, b"anew").unwrap();
        log.sync().unwrap();
        drop(log);
        let (_, records) = Log::open(dir.path(), 64).unwrap();
        assert_eq!(records, [(100, b"anew".to_vec())]);
    }

    #[test]
    fn drops_a_torn_tail_and_refuses_corruption() {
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

        let mut flipped = whole.clone();
        flipped[frame + HEADER] ^= 1;
        fs::write(&path, &flipped).unwrap();
        assert!(Log::open(dir.path(), 1 << 20).is_err());
    }
}
