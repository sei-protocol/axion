//! Physical keys and values have many readers but no weak owners. Keep one
//! strong reference per handle, even for variable-length keys. Layers still
//! use std::sync::Arc because their lifetime is tracked independently.

use std::borrow::Borrow;
use std::cmp::Ordering;
use std::hash::{Hash, Hasher};
use std::ops::Deref;

use axion_state_layout::flat::Database;

use once_cell::race::OnceBox;
use triomphe::ThinArc;

use crate::Row;

/// One strong handle. The tag and encoded value share the allocation.
/// Read with [`Self::database`] and [`Self::value`]. Dereferencing to
/// [`Row`] retains a compatibility copy until the last handle is dropped.
#[derive(Clone, Debug)]
pub struct SharedRow(ThinArc<RowHeader, u8>);

#[derive(Debug)]
struct RowHeader {
    database: Database,
    // Legacy APIs lending &Row need a stable Vec. Only those callers
    // materialise a copy. Its presence must never affect value equality.
    // A single pointer keeps unused compatibility storage small. Racing
    // initialisers can construct temporary copies but share one result.
    owned: OnceBox<Row>,
}

impl SharedRow {
    #[inline]
    pub fn from_slice(database: Database, value: &[u8]) -> Self {
        let header = RowHeader {
            database,
            owned: OnceBox::new(),
        };
        Self(ThinArc::from_header_and_slice(header, value))
    }

    pub fn new((database, value): Row) -> Self {
        Self::from_slice(database, &value)
    }

    #[inline]
    pub fn value(&self) -> &[u8] {
        &self.0.slice
    }

    #[inline]
    pub fn database(&self) -> Database {
        self.0.header.header.database
    }

    pub fn to_row(&self) -> Row {
        (self.database(), self.value().to_vec())
    }

    pub fn unwrap_or_clone(this: Self) -> Row {
        this.to_row()
    }

    pub fn ptr_eq(left: &Self, right: &Self) -> bool {
        left.0.as_ptr() == right.0.as_ptr()
    }

    #[cfg(test)]
    pub(crate) fn materialised(&self) -> bool {
        self.0.header.header.owned.get().is_some()
    }
}

impl PartialEq for SharedRow {
    fn eq(&self, other: &Self) -> bool {
        self.database() == other.database() && self.value() == other.value()
    }
}

impl Eq for SharedRow {}

impl AsRef<Row> for SharedRow {
    fn as_ref(&self) -> &Row {
        self.0
            .header
            .header
            .owned
            .get_or_init(|| Box::new(self.to_row()))
    }
}

impl Borrow<Row> for SharedRow {
    fn borrow(&self) -> &Row {
        self.as_ref()
    }
}

impl Deref for SharedRow {
    type Target = Row;

    fn deref(&self) -> &Row {
        self.as_ref()
    }
}

/// The length is stored with the key bytes, leaving one word in each map,
/// fresh-key set, pending change and shard batch.
#[derive(Clone, Debug, Eq)]
pub struct SharedKey(ThinArc<(), u8>);

impl From<&[u8]> for SharedKey {
    fn from(bytes: &[u8]) -> Self {
        Self(ThinArc::from_header_and_slice((), bytes))
    }
}

impl Deref for SharedKey {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0.slice
    }
}

impl AsRef<[u8]> for SharedKey {
    fn as_ref(&self) -> &[u8] {
        self
    }
}

impl Borrow<[u8]> for SharedKey {
    fn borrow(&self) -> &[u8] {
        self
    }
}

impl PartialEq for SharedKey {
    fn eq(&self, other: &Self) -> bool {
        self[..] == other[..]
    }
}

// A borrowed slice must probe the same bucket as its owned key.
impl Hash for SharedKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self[..].hash(state);
    }
}

// Compare only the bytes. Comparing the ThinArc header first would order
// by length, breaking both borrowed lookups and commitment order.
impl Ord for SharedKey {
    fn cmp(&self, other: &Self) -> Ordering {
        self[..].cmp(&other[..])
    }
}

impl PartialOrd for SharedKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
