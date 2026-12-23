//! Snapshot row framing and database classification (chapter 04 §4.1).

use axion_state_layout::flat::Database;

use crate::{Error, Step};

/// Canonical database order in a manifest (chapter 04 §4.1, §4.3).
pub const DATABASES: [Database; 4] = [
    Database::Account,
    Database::Code,
    Database::Storage,
    Database::Misc,
];

/// Classifies a FlatKV physical key into its snapshot database (chapter 04 §4.1).
///
/// Returns `None` for `_meta/` keys (which are forbidden in a snapshot) and
/// for empty keys.
pub fn database_of(key: &[u8]) -> Option<Database> {
    if key.is_empty() || key.starts_with(b"_meta/") {
        return None;
    }
    if key.len() == 25 && key.starts_with(b"evm/\x0a") {
        Some(Database::Account)
    } else if key.len() == 25 && key.starts_with(b"evm/\x07") {
        Some(Database::Code)
    } else if key.len() == 57 && key.starts_with(b"evm/\x03") {
        Some(Database::Storage)
    } else {
        Some(Database::Misc)
    }
}

/// Returns the 0..4 index of `db` in [`DATABASES`].
pub fn db_index(db: Database) -> usize {
    match db {
        Database::Account => 0,
        Database::Code => 1,
        Database::Storage => 2,
        Database::Misc => 3,
    }
}

/// Framed byte length of one `(key, value)` row: `8 + key.len() + value.len()`.
pub fn framed_len(key: &[u8], value: &[u8]) -> Option<usize> {
    if key.is_empty() || value.is_empty() {
        return None;
    }
    if u32::try_from(key.len()).is_err() || u32::try_from(value.len()).is_err() {
        return None;
    }
    8usize.checked_add(key.len())?.checked_add(value.len())
}

/// Appends `uint32_le(len(key)) || key || uint32_le(len(value)) || value` to `out`.
pub fn frame_row(key: &[u8], value: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
    if key.is_empty() || value.is_empty() {
        return Err(Error::new(
            Step::InvalidRow,
            "snapshot row key and value must be non-empty",
        ));
    }
    let klen = u32::try_from(key.len())
        .map_err(|_| Error::new(Step::InvalidRow, "snapshot row key exceeds u32::MAX"))?;
    let vlen = u32::try_from(value.len())
        .map_err(|_| Error::new(Step::InvalidRow, "snapshot row value exceeds u32::MAX"))?;
    out.extend_from_slice(&klen.to_le_bytes());
    out.extend_from_slice(key);
    out.extend_from_slice(&vlen.to_le_bytes());
    out.extend_from_slice(value);
    Ok(())
}

/// A zero-copy slice of one framed row inside a chunk buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RowSlice<'a> {
    pub key: &'a [u8],
    pub value: &'a [u8],
    /// The complete framed bytes `u32_le(klen) || key || u32_le(vlen) || value`.
    pub framed: &'a [u8],
    /// Byte offset of this row within its chunk.
    pub offset: usize,
}

/// Parses all framed rows in `chunk` (chapter 04 §4.1, §4.5 step C2).
///
/// Rejects empty chunks, truncated length prefixes or payloads, zero-length
/// keys or values, and trailing bytes with [`Step::C2`].
pub fn parse_chunk_rows(chunk: &[u8]) -> Result<Vec<RowSlice<'_>>, Error> {
    if chunk.is_empty() {
        return Err(Error::new(Step::C2, "empty chunk"));
    }
    let mut rows = Vec::new();
    let mut offset = 0usize;
    while offset < chunk.len() {
        let row = row_at(chunk, offset)?;
        offset += row.framed.len();
        rows.push(row);
    }
    Ok(rows)
}

/// Parses the framed row that starts at `offset` in `chunk` (chapter 04 §4.5
/// step C2).
pub fn row_at(chunk: &[u8], offset: usize) -> Result<RowSlice<'_>, Error> {
    let mut i = offset;
    let klen_bytes: [u8; 4] = chunk
        .get(i..i + 4)
        .ok_or_else(|| Error::new(Step::C2, "truncated row key length"))?
        .try_into()
        .expect("4 bytes");
    let klen = u32::from_le_bytes(klen_bytes) as usize;
    i += 4;
    if klen == 0 {
        return Err(Error::new(Step::C2, "row with empty key"));
    }
    let key_end = i
        .checked_add(klen)
        .ok_or_else(|| Error::new(Step::C2, "row key length overflow"))?;
    let key = chunk
        .get(i..key_end)
        .ok_or_else(|| Error::new(Step::C2, "truncated row key"))?;
    i = key_end;

    let vlen_bytes: [u8; 4] = chunk
        .get(i..i + 4)
        .ok_or_else(|| Error::new(Step::C2, "truncated row value length"))?
        .try_into()
        .expect("4 bytes");
    let vlen = u32::from_le_bytes(vlen_bytes) as usize;
    i += 4;
    if vlen == 0 {
        return Err(Error::new(Step::C2, "row with empty value"));
    }
    let val_end = i
        .checked_add(vlen)
        .ok_or_else(|| Error::new(Step::C2, "row value length overflow"))?;
    let value = chunk
        .get(i..val_end)
        .ok_or_else(|| Error::new(Step::C2, "truncated row value"))?;
    Ok(RowSlice {
        key,
        value,
        framed: &chunk[offset..val_end],
        offset,
    })
}
