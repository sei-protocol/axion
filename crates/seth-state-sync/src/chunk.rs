//! Content-defined chunking and object identifiers (chapter 04 §4.2, §4.3).

use seth_state_layout::flat::Database;

use crate::rows::{database_of, frame_row, framed_len};
use crate::{Error, ObjectId, Params, Step};

/// `Blake3-256` of raw chunk or manifest bytes (chapter 04 §4.3).
pub fn object_id(bytes: &[u8]) -> ObjectId {
    *blake3::hash(bytes).as_bytes()
}

/// Returns true iff `uint32_le(Blake3-256(key)[0..4]) mod 2^boundary_bits == 0`
/// (chapter 04 §4.2).
pub fn is_boundary(key: &[u8], boundary_bits: u32) -> bool {
    if boundary_bits == 0 {
        return true;
    }
    let digest = blake3::hash(key);
    let prefix = u32::from_le_bytes(digest.as_bytes()[..4].try_into().expect("4 bytes"));
    if boundary_bits >= 32 {
        prefix == 0
    } else {
        let mask = (1u32 << boundary_bits) - 1;
        (prefix & mask) == 0
    }
}

/// Cuts one database's strictly ascending `(key, value)` stream into chunks
/// according to chapter 04 §4.2.
///
/// Enforces:
/// - non-empty key and value
/// - `database_of(key) == Some(db)` (rejecting `_meta/` and wrong-database rows)
/// - strictly ascending unsigned-byte key order
/// - framed row length `<= params.max_chunk` (`Step::W1`)
pub fn cut_database<'a>(
    db: Database,
    rows: impl IntoIterator<Item = (&'a [u8], &'a [u8])>,
    params: &Params,
) -> Result<Vec<Vec<u8>>, Error> {
    let mut chunks: Vec<Vec<u8>> = Vec::new();
    let mut current: Vec<u8> = Vec::new();
    let mut prev_key: Option<&'a [u8]> = None;

    for (key, value) in rows {
        let Some(row_db) = database_of(key) else {
            return Err(Error::new(
                Step::C4,
                "row key is empty or under forbidden _meta/ prefix",
            ));
        };
        if row_db != db {
            return Err(Error::new(
                Step::C4,
                format!("row belongs to {row_db:?}, not {db:?}"),
            ));
        }
        if let Some(prev) = prev_key {
            if prev >= key {
                return Err(Error::new(
                    Step::C3,
                    "database rows are not in strictly ascending key order",
                ));
            }
        }
        prev_key = Some(key);

        let rlen = framed_len(key, value)
            .ok_or_else(|| Error::new(Step::InvalidRow, "snapshot row has empty key or value"))?;
        if rlen > params.max_chunk {
            return Err(Error::new(
                Step::W1,
                format!("row length {rlen} exceeds max_chunk {}", params.max_chunk),
            ));
        }
        if !current.is_empty()
            && ((current.len() >= params.min_chunk && is_boundary(key, params.boundary_bits))
                || current.len().saturating_add(rlen) > params.max_chunk)
        {
            chunks.push(std::mem::take(&mut current));
        }
        frame_row(key, value, &mut current)?;
    }

    if !current.is_empty() {
        chunks.push(current);
    }
    Ok(chunks)
}
