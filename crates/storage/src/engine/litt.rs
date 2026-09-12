//! Direct reader for a LittDB table: an append-only segmented key/value engine.
//!
//! A table directory holds `segments/` with, per segment `N`:
//!
//! ```text
//! N.metadata   version u32 | sharding u8 | lastValueTimestamp u64 | keyCount u32 | sealed u8 [| compression u8]
//! N.keys       repeated: kind u8 | keyLen u16 | key | address(13)
//! N-S.values   raw value bytes for shard S, addressed by (offset, size)
//! ```
//!
//! where `address = segment u32 | offset u32 | shard u8 | valueSize u32` (big-endian). LittDB
//! resolves keys through a separate keymap database, but the `.keys` files are written before
//! the keymap and carry the same addresses, so scanning them rebuilds an equivalent index without
//! touching the live keymap. Segment files vanish wholesale when LittDB garbage-collects them,
//! which is how expired records drop out of the index.

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::RwLock;

use crate::{Error, Result};

pub const ADDRESS_LEN: usize = 13;
const KEY_RECORD_HEADER: usize = 3;
const METADATA_V3_LEN: usize = 18;
const METADATA_COMPRESSION_OFFSET: usize = 18;

/// Where a value lives.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Address {
    pub segment: u32,
    pub offset: u32,
    pub shard: u8,
    pub size: u32,
}

impl Address {
    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() != ADDRESS_LEN {
            return None;
        }
        Some(Self {
            segment: u32::from_be_bytes(b[0..4].try_into().unwrap()),
            offset: u32::from_be_bytes(b[4..8].try_into().unwrap()),
            shard: b[8],
            size: u32::from_be_bytes(b[9..13].try_into().unwrap()),
        })
    }
}

/// Role of a key record inside a value group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyKind {
    Standalone,
    Primary,
    Secondary,
    LastSecondary,
    Unknown(u8),
}

impl From<u8> for KeyKind {
    fn from(b: u8) -> Self {
        match b {
            0 => KeyKind::Standalone,
            1 => KeyKind::Primary,
            2 => KeyKind::Secondary,
            3 => KeyKind::LastSecondary,
            o => KeyKind::Unknown(o),
        }
    }
}

/// One `.keys` record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyRecord {
    pub kind: KeyKind,
    pub key: Vec<u8>,
    pub address: Address,
}

/// Parses committed records from `buf`, returning them and the number of bytes consumed.
///
/// Records are group-atomic like LittDB's own recovery: a `Standalone` record is a group by itself,
/// and `Primary` followed by `Secondary*` is committed only once its `LastSecondary` is present.
/// Consumption stops at the start of an unterminated trailing group so a later call can resume
/// there; a stray secondary with no open group is skipped.
pub fn parse_key_records(buf: &[u8]) -> (Vec<KeyRecord>, usize) {
    let mut out = Vec::new();
    let mut group: Vec<KeyRecord> = Vec::new();
    let mut committed = 0;
    let mut i = 0;
    while i + KEY_RECORD_HEADER <= buf.len() {
        let kind = KeyKind::from(buf[i]);
        let key_len = u16::from_be_bytes([buf[i + 1], buf[i + 2]]) as usize;
        let end = i + KEY_RECORD_HEADER + key_len + ADDRESS_LEN;
        if end > buf.len() {
            break;
        }
        let key = buf[i + KEY_RECORD_HEADER..i + KEY_RECORD_HEADER + key_len].to_vec();
        let address = Address::decode(&buf[end - ADDRESS_LEN..end]).unwrap();
        let rec = KeyRecord { kind, key, address };
        i = end;
        match kind {
            KeyKind::Standalone => {
                group.clear();
                out.push(rec);
                committed = i;
            }
            KeyKind::Primary => {
                group.clear();
                group.push(rec);
            }
            KeyKind::Secondary if !group.is_empty() => group.push(rec),
            KeyKind::LastSecondary if !group.is_empty() => {
                group.push(rec);
                out.append(&mut group);
                committed = i;
            }
            KeyKind::Secondary | KeyKind::LastSecondary => committed = i,
            KeyKind::Unknown(_) => break,
        }
    }
    (out, committed)
}

#[derive(Clone, Copy, Debug, Default)]
struct SegmentMeta {
    compression: u8,
}

fn read_segment_meta(path: &Path) -> Result<SegmentMeta> {
    let data = fs::read(path)?;
    if data.len() < METADATA_V3_LEN {
        return Err(Error::Corrupt {
            what: "litt segment metadata",
            detail: format!("{}: {} bytes", path.display(), data.len()),
        });
    }
    let compression = data.get(METADATA_COMPRESSION_OFFSET).copied().unwrap_or(0);
    Ok(SegmentMeta { compression })
}

#[derive(Default)]
struct Index {
    /// key -> address of the most recent record for that key.
    keys: HashMap<Vec<u8>, Address>,
    /// segment -> bytes of its `.keys` file already folded into `keys`.
    consumed: HashMap<u32, u64>,
    meta: HashMap<u32, SegmentMeta>,
}

/// A read-only view of one LittDB table.
pub struct LittTable {
    segments_dir: PathBuf,
    index: RwLock<Index>,
}

impl LittTable {
    /// Opens `table_dir` (the directory containing `segments/`) and indexes every key file.
    pub fn open(table_dir: &Path) -> Result<Self> {
        let segments_dir = table_dir.join("segments");
        if !segments_dir.is_dir() {
            return Err(Error::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("{} is not a littdb table", table_dir.display()),
            )));
        }
        let t = Self {
            segments_dir,
            index: RwLock::new(Index::default()),
        };
        t.refresh()?;
        Ok(t)
    }

    fn list_segments(&self) -> Result<Vec<u32>> {
        let mut out = Vec::new();
        for entry in fs::read_dir(&self.segments_dir)? {
            let name = entry?.file_name();
            let name = name.to_string_lossy();
            if let Some(stem) = name.strip_suffix(".keys") {
                if let Ok(n) = stem.parse::<u32>() {
                    out.push(n);
                }
            }
        }
        out.sort_unstable();
        Ok(out)
    }

    /// Folds newly appended key records into the index and forgets garbage-collected segments.
    pub fn refresh(&self) -> Result<()> {
        let segments = self.list_segments()?;
        let mut idx = self.index.write().unwrap();

        let gone: Vec<u32> = idx
            .consumed
            .keys()
            .copied()
            .filter(|s| !segments.contains(s))
            .collect();
        if !gone.is_empty() {
            idx.keys.retain(|_, a| !gone.contains(&a.segment));
            for s in &gone {
                idx.consumed.remove(s);
                idx.meta.remove(s);
            }
        }

        for seg in segments {
            let path = self.segments_dir.join(format!("{seg}.keys"));
            let consumed = idx.consumed.get(&seg).copied().unwrap_or(0);
            let mut f = fs::File::open(&path)?;
            let len = f.metadata()?.len();
            if len <= consumed {
                continue;
            }
            f.seek(SeekFrom::Start(consumed))?;
            let mut buf = Vec::with_capacity((len - consumed) as usize);
            f.read_to_end(&mut buf)?;
            let (records, used) = parse_key_records(&buf);
            for r in records {
                idx.keys.insert(r.key, r.address);
            }
            idx.consumed.insert(seg, consumed + used as u64);
            if let std::collections::hash_map::Entry::Vacant(e) = idx.meta.entry(seg) {
                let meta_path = self.segments_dir.join(format!("{seg}.metadata"));
                if meta_path.exists() {
                    e.insert(read_segment_meta(&meta_path)?);
                }
            }
        }
        Ok(())
    }

    /// Every indexed key record, for callers that need to join on addresses (see [`crate::blocks`]).
    pub fn entries(&self) -> Vec<(Vec<u8>, Address)> {
        self.index
            .read()
            .unwrap()
            .keys
            .iter()
            .map(|(k, a)| (k.clone(), *a))
            .collect()
    }

    /// Looks `key` up, re-scanning the key files once on a miss so freshly flushed records are seen.
    pub fn address_of(&self, key: &[u8]) -> Result<Option<Address>> {
        if let Some(a) = self.index.read().unwrap().keys.get(key) {
            return Ok(Some(*a));
        }
        self.refresh()?;
        Ok(self.index.read().unwrap().keys.get(key).copied())
    }

    /// Reads the bytes at `addr`, decoding the per-value compression frame if the segment uses one.
    pub fn read(&self, addr: Address) -> Result<Option<Vec<u8>>> {
        let path = self
            .segments_dir
            .join(format!("{}-{}.values", addr.segment, addr.shard));
        let mut f = match fs::File::open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        f.seek(SeekFrom::Start(addr.offset as u64))?;
        let mut buf = vec![0u8; addr.size as usize];
        f.read_exact(&mut buf)?;

        let compression = self
            .index
            .read()
            .unwrap()
            .meta
            .get(&addr.segment)
            .map(|m| m.compression)
            .unwrap_or(0);
        if compression == 0 {
            return Ok(Some(buf));
        }
        match buf.first() {
            Some(0) => Ok(Some(buf[1..].to_vec())),
            Some(alg) => Err(Error::Unsupported {
                what: "litt value compression",
                detail: format!("algorithm {alg}"),
            }),
            None => Err(Error::Corrupt {
                what: "litt value",
                detail: "missing algorithm tag".into(),
            }),
        }
    }

    /// `Table.Get`: the value stored under `key`.
    pub fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        match self.address_of(key)? {
            None => Ok(None),
            Some(a) => self.read(a),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(kind: u8, key: &[u8], addr: Address) -> Vec<u8> {
        let mut v = vec![kind];
        v.extend_from_slice(&(key.len() as u16).to_be_bytes());
        v.extend_from_slice(key);
        v.extend_from_slice(&addr.segment.to_be_bytes());
        v.extend_from_slice(&addr.offset.to_be_bytes());
        v.push(addr.shard);
        v.extend_from_slice(&addr.size.to_be_bytes());
        v
    }

    #[test]
    fn parses_records_and_stops_at_partial_tail() {
        let a = Address {
            segment: 0,
            offset: 0,
            shard: 0,
            size: 3,
        };
        let standalone = record(0, b"s", a);
        let mut buf = standalone.clone();
        buf.extend_from_slice(&record(1, b"k1", a));
        let tail = record(
            3,
            b"k2",
            Address {
                offset: 3,
                size: 2,
                ..a
            },
        );

        // primary without its terminator: only the standalone group is committed
        let (recs, used) = parse_key_records(&buf);
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].kind, KeyKind::Standalone);
        assert_eq!(used, standalone.len());

        // partial terminator record: same
        buf.extend_from_slice(&tail[..10]);
        assert_eq!(parse_key_records(&buf).1, standalone.len());

        // complete group
        buf.extend_from_slice(&tail[10..]);
        let (recs, used) = parse_key_records(&buf);
        assert_eq!(recs.len(), 3);
        assert_eq!(recs[1].kind, KeyKind::Primary);
        assert_eq!(recs[2].key, b"k2");
        assert_eq!(used, buf.len());
    }

    #[test]
    fn reads_values_from_a_synthetic_table() {
        let dir = tempfile::tempdir().unwrap();
        let seg = dir.path().join("segments");
        fs::create_dir(&seg).unwrap();
        fs::write(seg.join("0-0.values"), b"hello world").unwrap();
        let mut keys = record(
            1,
            b"a",
            Address {
                segment: 0,
                offset: 0,
                shard: 0,
                size: 11,
            },
        );
        keys.extend(record(
            3,
            b"b",
            Address {
                segment: 0,
                offset: 6,
                shard: 0,
                size: 5,
            },
        ));
        fs::write(seg.join("0.keys"), &keys).unwrap();
        let mut meta = vec![0u8; 19];
        meta[3] = 4;
        fs::write(seg.join("0.metadata"), &meta).unwrap();

        let t = LittTable::open(dir.path()).unwrap();
        assert_eq!(t.get(b"a").unwrap().unwrap(), b"hello world");
        assert_eq!(t.get(b"b").unwrap().unwrap(), b"world");
        assert!(t.get(b"c").unwrap().is_none());

        // append a record after open: seen on miss
        fs::write(seg.join("0-0.values"), b"hello world!").unwrap();
        let mut f = fs::OpenOptions::new()
            .append(true)
            .open(seg.join("0.keys"))
            .unwrap();
        std::io::Write::write_all(
            &mut f,
            &record(
                0,
                b"c",
                Address {
                    segment: 0,
                    offset: 11,
                    shard: 0,
                    size: 1,
                },
            ),
        )
        .unwrap();
        assert_eq!(t.get(b"c").unwrap().unwrap(), b"!");

        // segment removed: keys forgotten
        fs::remove_file(seg.join("0.keys")).unwrap();
        t.refresh().unwrap();
        assert!(t.get(b"a").unwrap().is_none());
    }
}
