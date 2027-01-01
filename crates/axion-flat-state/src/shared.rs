//! Physical keys and values have many readers but no weak owners. Keep one
//! strong reference per handle, even for variable-length keys. Layers still
//! use std::sync::Arc because their lifetime is tracked independently.

use std::borrow::Borrow;
use std::cmp::Ordering;
use std::hash::{Hash, Hasher};
use std::ops::Deref;

use triomphe::ThinArc;

use crate::Row;

/// An immutable row retained independently of its source layer.
pub type SharedRow = triomphe::Arc<Row>;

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
