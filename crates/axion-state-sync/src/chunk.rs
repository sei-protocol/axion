//! Content-defined chunking and object identifiers (chapter 04 §4.2, §4.3).

use axion_state_layout::flat::Database;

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
/// according to chapter 04 §4.2. See [`Cutter::push`] for the checks.
pub fn cut_database<'a>(
    db: Database,
    rows: impl IntoIterator<Item = (&'a [u8], &'a [u8])>,
    params: &Params,
) -> Result<Vec<Vec<u8>>, Error> {
    let mut cutter = Cutter::new(db, *params);
    let mut chunks = Vec::new();
    for (key, value) in rows {
        chunks.extend(cutter.push(key, value)?);
    }
    chunks.extend(cutter.finish());
    Ok(chunks)
}

/// Cuts one database's rows into chunks as they arrive (chapter 04 §4.2),
/// holding at most one chunk.
pub struct Cutter {
    db: Database,
    params: Params,
    current: Vec<u8>,
    prev_key: Vec<u8>,
}

impl Cutter {
    pub fn new(db: Database, params: Params) -> Self {
        Self {
            db,
            params,
            current: Vec::new(),
            prev_key: Vec::new(),
        }
    }

    /// Adds a row and returns the chunk that it closes, if any.
    ///
    /// Enforces:
    /// - non-empty key and value
    /// - `database_of(key) == Some(db)` (rejecting `_meta/` and wrong-database rows)
    /// - strictly ascending unsigned-byte key order
    /// - framed row length `<= params.max_chunk` (`Step::W1`)
    pub fn push(&mut self, key: &[u8], value: &[u8]) -> Result<Option<Vec<u8>>, Error> {
        let Some(row_db) = database_of(key) else {
            return Err(Error::new(
                Step::C4,
                "row key is empty or under forbidden _meta/ prefix",
            ));
        };
        if row_db != self.db {
            return Err(Error::new(
                Step::C4,
                format!("row belongs to {row_db:?}, not {:?}", self.db),
            ));
        }
        if !self.prev_key.is_empty() && self.prev_key.as_slice() >= key {
            return Err(Error::new(
                Step::C3,
                "database rows are not in strictly ascending key order",
            ));
        }
        self.prev_key.clear();
        self.prev_key.extend_from_slice(key);

        let rlen = framed_len(key, value)
            .ok_or_else(|| Error::new(Step::InvalidRow, "snapshot row has empty key or value"))?;
        let params = &self.params;
        if rlen > params.max_chunk {
            return Err(Error::new(
                Step::W1,
                format!("row length {rlen} exceeds max_chunk {}", params.max_chunk),
            ));
        }
        let cut = !self.current.is_empty()
            && ((self.current.len() >= params.min_chunk && is_boundary(key, params.boundary_bits))
                || self.current.len().saturating_add(rlen) > params.max_chunk);
        let closed = cut.then(|| std::mem::take(&mut self.current));
        frame_row(key, value, &mut self.current)?;
        Ok(closed)
    }

    /// The last chunk, if a row is not yet in a chunk.
    pub fn finish(self) -> Option<Vec<u8>> {
        (!self.current.is_empty()).then_some(self.current)
    }
}
