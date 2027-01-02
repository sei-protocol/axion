//! Lattice hash (LtHash) accumulator implementing the lattice state
//! commitment of chapter 02 §2.5.1. Entries are hashed into 1024
//! little-endian u16 limbs that add and subtract with wraparound, so a store
//! root is order-independent and supports incremental updates.

#[cfg(all(
    target_arch = "aarch64",
    target_feature = "neon",
    target_endian = "little"
))]
mod xof;

/// Number of u16 limbs in a [`LtHash`] accumulator or [`EntryHash`]
/// (chapter 02 §2.5.1).
pub const LIMBS: usize = 1024;

/// The homomorphic accumulator over a store's entry hashes (chapter 02
/// §2.5.1).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct LtHash {
    limbs: [u16; LIMBS],
}

impl Default for LtHash {
    fn default() -> Self {
        Self { limbs: [0; LIMBS] }
    }
}

/// The 2048-byte hash of one entry, held as 1024 little-endian u16 limbs
/// (chapter 02 §2.5.1).
pub struct EntryHash([u16; LIMBS]);

/// The entry hash of an already-framed row
/// `uint32_le(len(key)) || key || uint32_le(len(value)) || value` (chapter 02
/// §2.5.1, chapter 04 §4.8), hashed in place with no copy.
pub fn framed_entry_hash(framed: &[u8]) -> EntryHash {
    let mut limbs = [0u16; LIMBS];
    #[cfg(all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    ))]
    if framed.len() <= xof::CHUNK_LEN {
        #[expect(unsafe_code, reason = "this build enables NEON")]
        // SAFETY: this target has NEON.
        unsafe {
            xof::fill(framed, &mut limbs)
        };
        return EntryHash(limbs);
    }
    let mut output = [0u8; 2048];
    blake3::Hasher::new()
        .update(framed)
        .finalize_xof()
        .fill(&mut output);
    for (limb, pair) in limbs.iter_mut().zip(output.as_chunks::<2>().0) {
        *limb = u16::from_le_bytes(*pair);
    }
    EntryHash(limbs)
}

/// The entry hash of `(key, value)`, or `None` when `key` or `value` is
/// empty: such a pair is not an entry and is not under the commitment
/// (chapter 02 §2.5.1).
///
/// The framing is `uint32_le(len(key)) || key || uint32_le(len(value)) ||
/// value`, and the hash is the first 2048 bytes of Blake3 XOF over the
/// framing, read as 1024 little-endian u16 limbs.
pub fn entry_hash(key: &[u8], value: &[u8]) -> Option<EntryHash> {
    if key.is_empty() || value.is_empty() {
        return None;
    }
    // Both storage slots and full account rows fit in two 64-byte blocks.
    // Keep the contiguous input for the single-chunk fast path on aarch64.
    let key_len = (key.len() as u32).to_le_bytes();
    let value_len = (value.len() as u32).to_le_bytes();
    let fields = [key_len.as_slice(), key, value_len.as_slice(), value];
    let mut frame = [0; 128];
    if key.len() + value.len() + 8 > frame.len() {
        return Some(framed_entry_hash(&fields.concat()));
    }
    let mut used = 0;
    for field in fields {
        frame[used..used + field.len()].copy_from_slice(field);
        used += field.len();
    }
    Some(framed_entry_hash(&frame[..used]))
}

impl LtHash {
    /// An empty accumulator.
    pub fn new() -> Self {
        Self::default()
    }

    /// Reads the 2048-byte serialization of chapter 02 §2.5.1.
    pub fn from_bytes(bytes: &[u8; 2048]) -> Self {
        let mut hash = Self::new();
        for (limb, pair) in hash.limbs.iter_mut().zip(bytes.as_chunks::<2>().0) {
            *limb = u16::from_le_bytes(*pair);
        }
        hash
    }

    /// The 2048-byte serialization of chapter 02 §2.5.1.
    pub fn to_bytes(&self) -> [u8; 2048] {
        let mut bytes = [0u8; 2048];
        for (pair, limb) in bytes
            .as_chunks_mut::<2>()
            .0
            .iter_mut()
            .zip(self.limbs.iter())
        {
            *pair = limb.to_le_bytes();
        }
        bytes
    }

    /// Adds `entry` limb-wise modulo 2^16.
    pub fn add(&mut self, entry: &EntryHash) {
        for (limb, addend) in self.limbs.iter_mut().zip(entry.0.iter()) {
            *limb = limb.wrapping_add(*addend);
        }
    }

    /// Adds the accumulator `other` limb-wise modulo 2^16.
    pub fn merge(&mut self, other: &LtHash) {
        for (limb, addend) in self.limbs.iter_mut().zip(other.limbs.iter()) {
            *limb = limb.wrapping_add(*addend);
        }
    }

    /// Removes `entry` limb-wise modulo 2^16.
    pub fn sub(&mut self, entry: &EntryHash) {
        for (limb, subtrahend) in self.limbs.iter_mut().zip(entry.0.iter()) {
            *limb = limb.wrapping_sub(*subtrahend);
        }
    }

    /// Applies the set semantics of chapter 02 §2.5.1 for a key whose
    /// stored value changes from `old` to `new`: removes the old entry when
    /// `(key, old)` is one, and adds `(key, new)` when it is one.
    pub fn update(&mut self, key: &[u8], old: Option<&[u8]>, new: Option<&[u8]>) {
        if let Some(entry) = old.and_then(|value| entry_hash(key, value)) {
            self.sub(&entry);
        }
        if let Some(entry) = new.and_then(|value| entry_hash(key, value)) {
            self.add(&entry);
        }
    }

    /// Blake3-256 of the 2048-byte serialization (chapter 02 §2.5.1).
    pub fn checksum(&self) -> [u8; 32] {
        *blake3::hash(&self.to_bytes()).as_bytes()
    }

    /// Whether the accumulator has no entries.
    pub fn is_empty(&self) -> bool {
        self.limbs.iter().all(|limb| *limb == 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn empty_checksum() {
        assert_eq!(
            hex_of(&LtHash::new().checksum()),
            "be2a8de3dcf46c94ce85cdc8e07ac308f4d8a95490d956c38d780fd610db0813"
        );
    }

    #[test]
    fn empty_checksum_is_blake3_of_zero_limbs() {
        assert_eq!(
            LtHash::new().checksum(),
            *blake3::hash(&[0; 2048]).as_bytes()
        );
    }

    #[test]
    fn empty_sides_are_not_entries() {
        assert!(entry_hash(b"", b"x").is_none());
        assert!(entry_hash(b"x", b"").is_none());
        assert!(entry_hash(b"", b"").is_none());
        assert!(entry_hash(b"x", b"y").is_some());
    }

    #[test]
    fn entry_framing_matches_streamed_bytes_across_boundaries() {
        for size in [63, 64, 65, 127, 128, 129, 1023, 1024, 1025, 4099] {
            for key_len in [1, 25, size - 9] {
                let key = vec![0x5a; key_len];
                let value = vec![0xa5; size - key_len - 8];
                let mut expected = [0; 2048];
                blake3::Hasher::new()
                    .update(&(key.len() as u32).to_le_bytes())
                    .update(&key)
                    .update(&(value.len() as u32).to_le_bytes())
                    .update(&value)
                    .finalize_xof()
                    .fill(&mut expected);
                let mut actual = LtHash::new();
                actual.add(&entry_hash(&key, &value).unwrap());
                assert_eq!(actual.to_bytes(), expected, "frame {size}, key {key_len}");
            }
        }
    }

    #[test]
    fn serialization_roundtrip() {
        let mut hash = LtHash::new();
        hash.add(&entry_hash(b"key", b"value").expect("entry"));
        assert_eq!(LtHash::from_bytes(&hash.to_bytes()), hash);
    }

    #[test]
    fn add_then_sub_returns_to_empty() {
        let mut hash = LtHash::new();
        let entry = entry_hash(b"key", b"value").expect("entry");
        hash.add(&entry);
        assert!(!hash.is_empty());
        hash.sub(&entry);
        assert!(hash.is_empty());
        assert_eq!(hash, LtHash::new());
    }

    #[test]
    fn update_semantics() {
        let mut hash = LtHash::new();
        hash.update(b"k", None, Some(b"v1"));
        let mut direct = LtHash::new();
        direct.add(&entry_hash(b"k", b"v1").expect("entry"));
        assert_eq!(hash, direct);
        hash.update(b"k", Some(b"v1"), Some(b"v2"));
        let mut moved = LtHash::new();
        moved.add(&entry_hash(b"k", b"v2").expect("entry"));
        assert_eq!(hash, moved);
        hash.update(b"k", Some(b"v2"), None);
        assert!(hash.is_empty());
    }

    fn hex_of(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn root(entries: &[(Vec<u8>, Vec<u8>)]) -> [u8; 32] {
        let mut hash = LtHash::new();
        for (key, value) in entries {
            if let Some(entry) = entry_hash(key, value) {
                hash.add(&entry);
            }
        }
        hash.checksum()
    }

    proptest! {
        #[test]
        fn root_is_order_independent(
            entries in proptest::collection::vec(
                (proptest::collection::vec(any::<u8>(), 1..64),
                 proptest::collection::vec(any::<u8>(), 1..64)),
                1..16,
            ),
        ) {
            let mut permuted = entries.clone();
            permuted.rotate_left(1);
            prop_assert_eq!(
                root(&entries),
                root(&permuted),
            );
        }

        #[test]
        fn add_then_sub_is_identity(
            key in proptest::collection::vec(any::<u8>(), 1..64),
            value in proptest::collection::vec(any::<u8>(), 1..64),
        ) {
            let mut hash = LtHash::new();
            let entry = entry_hash(&key, &value).expect("non-empty sides are an entry");
            hash.add(&entry);
            hash.sub(&entry);
            prop_assert!(hash.is_empty());
        }

        #[test]
        fn distinct_entries_give_distinct_checksums(
            left_key in proptest::collection::vec(any::<u8>(), 1..64),
            left_value in proptest::collection::vec(any::<u8>(), 1..64),
            right_key in proptest::collection::vec(any::<u8>(), 1..64),
            right_value in proptest::collection::vec(any::<u8>(), 1..64),
        ) {
            prop_assume!((&left_key, &left_value) != (&right_key, &right_value));
            let mut a = LtHash::new();
            a.add(&entry_hash(&left_key, &left_value).expect("entry"));
            let mut b = LtHash::new();
            b.add(&entry_hash(&right_key, &right_value).expect("entry"));
            prop_assert_ne!(a.checksum(), b.checksum());
        }
    }
}
