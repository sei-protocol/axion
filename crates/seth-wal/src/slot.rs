//! One record replaced atomically, kept in a pair of files written in turn.
//!
//! Each write goes to the file not holding the newest record and is synced
//! before it returns, so a crash mid-write leaves the other file, and with it
//! the previous record, intact. Unlike writing a temporary file and renaming
//! it, a write needs no directory sync once both files exist. On disk a file
//! is `[8-byte blake3 of seq and record][seq u64 LE][record]`.

use std::fs::{File, OpenOptions};
use std::io::{Error, ErrorKind, Result, Write};
use std::path::{Path, PathBuf};

const HEADER: usize = 8 + 8;

/// A record that survives crashes, replaced as a whole.
pub struct Slot {
    files: [PathBuf; 2],
    dir: PathBuf,
    /// The seq of the newest record and the file holding it.
    newest: Option<(u64, usize)>,
    _lock: File,
}

impl Slot {
    /// Opens the slot `name` in the existing directory `dir`, returning it
    /// and its newest record, if any. Fails if both files exist and neither
    /// holds a whole record, or if another `Slot` has it open.
    pub fn open(dir: &Path, name: &str) -> Result<(Self, Option<Vec<u8>>)> {
        let lock = File::create(dir.join(format!("{name}.lock")))?;
        lock.try_lock().map_err(|e| {
            Error::new(
                ErrorKind::InvalidData,
                format!("{}: {name} in use: {e}", dir.display()),
            )
        })?;
        let files = [0, 1].map(|i| dir.join(format!("{name}.{}", ["a", "b"][i])));
        let mut found = 0;
        let mut newest: Option<(u64, usize, Vec<u8>)> = None;
        for (i, path) in files.iter().enumerate() {
            let bytes = match std::fs::read(path) {
                Ok(bytes) => bytes,
                Err(e) if e.kind() == ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            };
            found += 1;
            if let Some((seq, record)) = decode(&bytes) {
                if newest.as_ref().is_none_or(|(s, ..)| seq > *s) {
                    newest = Some((seq, i, record.to_vec()));
                }
            }
        }
        if found == 2 && newest.is_none() {
            return Err(Error::new(
                ErrorKind::InvalidData,
                format!(
                    "{}: neither {name} file holds a whole record",
                    dir.display()
                ),
            ));
        }
        let slot = Slot {
            files,
            dir: dir.to_owned(),
            newest: newest.as_ref().map(|(seq, i, _)| (*seq, *i)),
            _lock: lock,
        };
        Ok((slot, newest.map(|(.., record)| record)))
    }

    /// Replaces the record with `record`, durably once this returns.
    pub fn write(&mut self, record: &[u8]) -> Result<()> {
        let (seq, i) = match self.newest {
            Some((seq, i)) => (seq + 1, 1 - i),
            None => (1, 0),
        };
        let path = &self.files[i];
        let created = !path.exists();
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)?;
        let mut bytes = Vec::with_capacity(HEADER + record.len());
        bytes.extend_from_slice(&check(seq, record));
        bytes.extend_from_slice(&seq.to_le_bytes());
        bytes.extend_from_slice(record);
        file.write_all(&bytes)?;
        file.sync_data()?;
        if created {
            File::open(&self.dir)?.sync_all()?;
        }
        self.newest = Some((seq, i));
        Ok(())
    }
}

fn decode(bytes: &[u8]) -> Option<(u64, &[u8])> {
    let (sum, rest) = bytes.split_at_checked(8)?;
    let (seq, record) = rest.split_at_checked(8)?;
    let seq = u64::from_le_bytes(seq.try_into().unwrap());
    (sum == check(seq, record)).then_some((seq, record))
}

fn check(seq: u64, record: &[u8]) -> [u8; 8] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&seq.to_le_bytes());
    hasher.update(record);
    hasher.finalize().as_bytes()[..8].try_into().unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_the_newest_whole_record() {
        let dir = tempfile::tempdir().unwrap();
        let (mut slot, none) = Slot::open(dir.path(), "inner").unwrap();
        assert_eq!(none, None);
        assert!(Slot::open(dir.path(), "inner").is_err());
        for record in [&b"one"[..], b"two", b"three"] {
            slot.write(record).unwrap();
            drop(slot);
            let got;
            (slot, got) = Slot::open(dir.path(), "inner").unwrap();
            assert_eq!(got.as_deref(), Some(record));
        }
        drop(slot);

        // A write torn by a crash leaves the record before it.
        let newest = dir.path().join("inner.a");
        let len = std::fs::metadata(&newest).unwrap().len();
        File::options()
            .write(true)
            .open(&newest)
            .unwrap()
            .set_len(len - 1)
            .unwrap();
        let (mut slot, got) = Slot::open(dir.path(), "inner").unwrap();
        assert_eq!(got.as_deref(), Some(&b"two"[..]));

        // Writing again after reopening replaces the torn file, not the good one.
        slot.write(b"four").unwrap();
        drop(slot);
        assert_eq!(
            Slot::open(dir.path(), "inner").unwrap().1.as_deref(),
            Some(&b"four"[..])
        );
        assert_eq!(
            decode(&std::fs::read(dir.path().join("inner.b")).unwrap()),
            Some((2, &b"two"[..]))
        );

        std::fs::write(dir.path().join("inner.b"), b"").unwrap();
        std::fs::write(dir.path().join("inner.a"), b"x").unwrap();
        assert!(Slot::open(dir.path(), "inner").is_err());
    }
}
