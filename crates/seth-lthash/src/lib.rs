//! Lattice hash (LtHash) accumulator implementing the store commitment of
//! chapter 02, Lattice state commitment (pending). Entries are hashed into
//! 1024 little-endian u16 limbs that add and subtract with wraparound, so a
//! store root is order-independent and supports incremental updates.

use seth_types::StoreCommitment;

/// Number of u16 limbs in a [`LtHash`] accumulator or [`EntryHash`].
pub const LIMBS: usize = 1024;

/// The homomorphic accumulator over a store's entry hashes.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct LtHash {
    limbs: [u16; LIMBS],
}

impl Default for LtHash {
    fn default() -> Self {
        Self { limbs: [0; LIMBS] }
    }
}

/// The 2048-byte hash of one framed store entry, held as 1024 little-endian
/// u16 limbs.
pub struct EntryHash([u16; LIMBS]);

/// Hashes `framed` with BLAKE3 XOF: 2048 output bytes read little-endian
/// into u16 limbs (chapter 02, Lattice state commitment (pending)).
pub fn entry_hash(framed: &[u8]) -> EntryHash {
    let mut output = [0u8; 2048];
    blake3::Hasher::new()
        .update(framed)
        .finalize_xof()
        .fill(&mut output);
    let mut limbs = [0u16; LIMBS];
    for (limb, pair) in limbs.iter_mut().zip(output.as_chunks::<2>().0) {
        *limb = u16::from_le_bytes(*pair);
    }
    EntryHash(limbs)
}

impl LtHash {
    /// An empty accumulator.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds `entry` limb-wise with wraparound.
    pub fn add(&mut self, entry: &EntryHash) {
        for (limb, addend) in self.limbs.iter_mut().zip(entry.0.iter()) {
            *limb = limb.wrapping_add(*addend);
        }
    }

    /// Removes `entry` limb-wise with wraparound.
    pub fn sub(&mut self, entry: &EntryHash) {
        for (limb, subtrahend) in self.limbs.iter_mut().zip(entry.0.iter()) {
            *limb = limb.wrapping_sub(*subtrahend);
        }
    }

    /// BLAKE3 of the 2048 little-endian limb bytes.
    pub fn checksum(&self) -> [u8; 32] {
        let mut bytes = [0u8; 2048];
        for (pair, limb) in bytes
            .as_chunks_mut::<2>()
            .0
            .iter_mut()
            .zip(self.limbs.iter())
        {
            *pair = limb.to_le_bytes();
        }
        *blake3::hash(&bytes).as_bytes()
    }

    /// Whether the accumulator has no entries.
    pub fn is_empty(&self) -> bool {
        self.limbs.iter().all(|limb| *limb == 0)
    }
}

/// How a store entry is framed before hashing.
pub type Framing = fn(store: &str, key: &[u8], value: &[u8]) -> Vec<u8>;

/// Placeholder framing so tests run; hashes `key || value` and ignores the
/// store name.
// SPEC: chapter 02 lattice entry framing pending
pub fn placeholder_framing(_store: &str, key: &[u8], value: &[u8]) -> Vec<u8> {
    [key, value].concat()
}

/// A [`StoreCommitment`] whose store root is the LtHash checksum over its
/// framed entries.
pub struct LatticeCommitment {
    framing: Framing,
}

impl Default for LatticeCommitment {
    fn default() -> Self {
        Self {
            framing: placeholder_framing,
        }
    }
}

impl LatticeCommitment {
    /// Uses framing function `f` instead of the placeholder.
    pub fn with_framing(framing: Framing) -> Self {
        Self { framing }
    }
}

impl StoreCommitment for LatticeCommitment {
    fn store_root(&self, name: &str, entries: &[(Vec<u8>, Vec<u8>)]) -> [u8; 32] {
        let mut hash = LtHash::new();
        for (key, value) in entries {
            hash.add(&entry_hash(&(self.framing)(name, key, value)));
        }
        hash.checksum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn empty_checksum_is_blake3_of_zero_limbs() {
        assert_eq!(
            LtHash::new().checksum(),
            *blake3::hash(&[0; 2048]).as_bytes()
        );
    }

    #[test]
    fn add_then_sub_returns_to_empty() {
        let mut hash = LtHash::new();
        let entry = entry_hash(b"framed entry");
        hash.add(&entry);
        assert!(!hash.is_empty());
        hash.sub(&entry);
        assert!(hash.is_empty());
        assert_eq!(hash, LtHash::new());
    }

    #[test]
    fn distinct_entries_differ() {
        assert_ne!(LtHash::new().checksum(), {
            let mut hash = LtHash::new();
            hash.add(&entry_hash(b"a"));
            hash.checksum()
        });
    }

    proptest! {
        #[test]
        fn store_root_is_order_independent(
            entries in proptest::collection::vec(
                (proptest::collection::vec(any::<u8>(), 0..64),
                 proptest::collection::vec(any::<u8>(), 0..64)),
                1..16,
            ),
        ) {
            let commitment = LatticeCommitment::default();
            let mut permuted = entries.clone();
            permuted.rotate_left(1);
            prop_assert_eq!(
                commitment.store_root("evm", &entries),
                commitment.store_root("evm", &permuted),
            );
        }

        #[test]
        fn add_then_sub_is_identity(
            framed in proptest::collection::vec(any::<u8>(), 0..256),
        ) {
            let mut hash = LtHash::new();
            let entry = entry_hash(&framed);
            hash.add(&entry);
            hash.sub(&entry);
            prop_assert!(hash.is_empty());
        }

        #[test]
        fn distinct_entries_give_distinct_checksums(
            left in proptest::collection::vec(any::<u8>(), 1..64),
            right in proptest::collection::vec(any::<u8>(), 1..64),
        ) {
            prop_assume!(left != right);
            let mut a = LtHash::new();
            a.add(&entry_hash(&left));
            let mut b = LtHash::new();
            b.add(&entry_hash(&right));
            prop_assert_ne!(a.checksum(), b.checksum());
        }
    }
}
