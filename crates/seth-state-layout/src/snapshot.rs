//! The framing of a state sync snapshot: its manifest, and the FlatKV rows
//! of its chunks, each a key and then a value, every field its length as a
//! uvarint and then its bytes.

use std::io::{BufRead, Read};

use serde::{Deserialize, Serialize};

/// The snapshot format version this crate reads and writes.
pub const FORMAT: u64 = 2;
/// The largest key of a row.
pub const MAX_KEY: u64 = 64 << 10;
/// The largest value of a row.
pub const MAX_VALUE: u64 = 64 << 20;

/// A snapshot's `manifest.json`.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub format_version: u64,
    pub chain_id: String,
    pub checkpoint_height: u64,
    pub created_at: String,
    pub producer_version: String,
    pub row_count: u64,
    pub state_bytes: u64,
    pub state_hash: String,
}

impl Manifest {
    /// Parses a manifest of format version [`FORMAT`].
    pub fn parse(json: &[u8]) -> Result<Self, String> {
        let manifest: Self = serde_json::from_slice(json).map_err(|e| e.to_string())?;
        if manifest.format_version != FORMAT {
            return Err(format!(
                "format version {}, not {FORMAT}",
                manifest.format_version
            ));
        }
        Ok(manifest)
    }
}

/// The name of chunk `index` in the snapshot tar.
pub fn chunk_name(index: u64) -> String {
    format!("flatkv/rows/{index:08}")
}

/// Appends `v` as a uvarint.
pub fn put_uvarint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push(v as u8 | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

/// Reads rows across a snapshot's chunks, whose keys strictly increase.
#[derive(Default)]
pub struct RowReader {
    last: Option<Vec<u8>>,
}

impl RowReader {
    /// The next row of `chunk`, which has bytes left.
    pub fn row(&mut self, chunk: &mut impl BufRead) -> Result<(Vec<u8>, Vec<u8>), String> {
        let key = field(chunk, MAX_KEY)?;
        let value = field(chunk, MAX_VALUE)?;
        if self.last.as_ref().is_some_and(|last| *last >= key) {
            return Err("key out of order".into());
        }
        self.last = Some(key.clone());
        Ok((key, value))
    }
}

/// A field of a row: its length as a uvarint, then its bytes.
pub fn field(r: &mut impl BufRead, max: u64) -> Result<Vec<u8>, String> {
    let mut len = 0u64;
    for shift in (0..64).step_by(7) {
        let mut byte = [0];
        r.read_exact(&mut byte).map_err(|_| "truncated row")?;
        if shift == 63 && byte[0] > 1 {
            break;
        }
        len |= u64::from(byte[0] & 0x7f) << shift;
        if byte[0] & 0x80 == 0 {
            if len > max {
                return Err(format!("field of {len} bytes, more than {max}"));
            }
            let mut out = Vec::new();
            r.take(len)
                .read_to_end(&mut out)
                .map_err(|e| e.to_string())?;
            if out.len() as u64 != len {
                return Err("truncated row".into());
            }
            return Ok(out);
        }
    }
    Err("field length overflows".into())
}
