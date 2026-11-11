//! The `evmonly/cursor` misc row, and the internal hash chain sei-chain's
//! EVM-only app keeps in it. The chain feeds the state hash through that row.

use seth_state_layout::flat::{kind, Kind, Write};
use sha2::{Digest, Sha256};

use crate::apphash::Hash;

pub const CURSOR_STORE: &str = "evmonly";
pub const CURSOR_KEY: &[u8] = b"cursor";

const CHANGESET_NAME: &[u8] = b"evmonly-memory";

/// The cursor row: `be64(height) || hash || block_hash || be64(gas_limit)`.
pub fn cursor_value(height: u64, hash: &Hash, block_hash: &Hash, gas_limit: u64) -> [u8; 80] {
    let mut out = [0; 80];
    out[..8].copy_from_slice(&height.to_be_bytes());
    out[8..40].copy_from_slice(hash);
    out[40..72].copy_from_slice(block_hash);
    out[72..].copy_from_slice(&gas_limit.to_be_bytes());
    out
}

/// sei-chain's `hashEVMOnlyResult` over a block's logical `evm` writes, which
/// must be sorted by key as the executor returns them.
pub fn legacy_hash(
    previous: &Hash,
    height: u64,
    block_hash: &Hash,
    gas_used: u64,
    writes: &[Write],
) -> Hash {
    let mut h = Sha256::new();
    h.update(previous);
    h.update(height.to_be_bytes());
    h.update(block_hash);
    h.update(gas_used.to_be_bytes());
    sized(&mut h, CHANGESET_NAME);
    for (logical, memory) in [
        (Kind::Balance, 1u8),
        (Kind::Nonce, 2),
        (Kind::Code, 3),
        (Kind::Storage, 4),
    ] {
        for write in writes.iter().filter(|w| kind(&w.key) == logical) {
            let (delete, value): (bool, &[u8]) = match (&write.value, logical) {
                (Some(value), _) => (false, value),
                (None, Kind::Balance) => (false, &[0; 32]),
                (None, Kind::Nonce) => (false, &[0; 8]),
                (None, _) => (true, &[]),
            };
            h.update(((write.key.len()) as u64).to_be_bytes());
            h.update([memory]);
            h.update(&write.key[1..]);
            h.update([delete as u8]);
            sized(&mut h, value);
        }
    }
    h.finalize().into()
}

fn sized(h: &mut Sha256, bytes: &[u8]) {
    h.update((bytes.len() as u64).to_be_bytes());
    h.update(bytes);
}

#[cfg(test)]
mod tests {
    use super::*;
    use seth_state_layout::{balance_key, code_hash_key, code_key, nonce_key, storage_key};

    fn write(key: &[u8], value: Option<&[u8]>) -> Write {
        Write {
            key: key.to_vec(),
            value: value.map(<[u8]>::to_vec),
        }
    }

    fn word(byte: u8) -> [u8; 32] {
        let mut out = [0; 32];
        out[31] = byte;
        out
    }

    /// Vectors from sei-chain's `hashEVMOnlyResult`: a balance change, a
    /// balance drained to zero, code set with a nonce bump, code removed, a
    /// storage set and a storage delete.
    #[test]
    fn legacy_hash_matches_sei_chain() {
        let addr = |b: u8| {
            let mut a = [0; 20];
            a[0] = b;
            a
        };
        let (a, b, c, d) = (addr(0x11), addr(0x22), addr(0x33), addr(0x44));
        let writes = [
            write(&storage_key(&c, &word(1)), Some(&word(7))),
            write(&storage_key(&c, &word(2)), None),
            write(&code_key(&c), Some(&[0x60, 0x00])),
            write(&code_key(&d), None),
            write(&code_hash_key(&c), Some(&[0xcc; 32])),
            write(&nonce_key(&a), Some(&1u64.to_be_bytes())),
            write(&nonce_key(&c), Some(&1u64.to_be_bytes())),
            write(&balance_key(&a), Some(&word(5))),
            write(&balance_key(&b), None),
        ];
        let (prev, block) = ([0xaa; 32], [0xbb; 32]);
        assert_eq!(
            hex::encode(legacy_hash(&prev, 7, &block, 21000, &writes)),
            "356d5aca93a5f6a54f7be15140c760101147e10f7046a83c4f6826055df9c016"
        );
        assert_eq!(
            hex::encode(legacy_hash(&prev, 7, &block, 0, &[])),
            "6ad1116f869e7d8f668981d9b064acebc926ddb1f28ec76fb9f1d18b7d8b43c2"
        );
    }

    #[test]
    fn cursor_layout() {
        let row = cursor_value(0x0102, &[0xaa; 32], &[0xbb; 32], 30_000_000);
        assert_eq!(row[..8], 0x0102u64.to_be_bytes());
        assert_eq!(row[8..40], [0xaa; 32]);
        assert_eq!(row[40..72], [0xbb; 32]);
        assert_eq!(row[72..], 30_000_000u64.to_be_bytes());
    }
}
