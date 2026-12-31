//! The `evmonly/cursor` misc row, and the internal hash chain sei-chain's
//! EVM-only app keeps in it. The chain feeds the state hash through that row.

use alloy_primitives::U256;
use axion_executor::EvmWrites;
use axion_state_layout::flat::{kind, Kind, Write};
use rayon::prelude::*;
use sha2::{Digest, Sha256};

use crate::apphash::Hash;

pub const CURSOR_STORE: &str = "evmonly";
pub const CURSOR_KEY: &[u8] = b"cursor";
/// The row holding the chain's EVM chain ID as 8 big-endian bytes, written
/// with every block.
pub const CHAIN_ID_KEY: &[u8] = b"chain_id";
/// The row holding the digest of the alloc a chain started with, written
/// with its initial height's block.
pub const GENESIS_ALLOC_KEY: &[u8] = b"genesis_alloc";

const CHANGESET_NAME: &[u8] = b"evmonly-memory";

/// Writes serialized by one task before they are hashed in order.
const ENCODE_CHUNK: usize = 1024;

const CURSOR_HEADER: usize = 80;

/// The cursor row: `be64(height) || hash || block_hash || be64(gas_limit)`,
/// then each of `base_fees` as 32 big-endian bytes.
pub fn cursor_value(
    height: u64,
    hash: &Hash,
    block_hash: &Hash,
    gas_limit: u64,
    base_fees: &[U256],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(CURSOR_HEADER + 32 * base_fees.len());
    out.extend_from_slice(&height.to_be_bytes());
    out.extend_from_slice(hash);
    out.extend_from_slice(block_hash);
    out.extend_from_slice(&gas_limit.to_be_bytes());
    for fee in base_fees {
        out.extend_from_slice(&fee.to_be_bytes::<32>());
    }
    out
}

/// The base fee schedule of a cursor row, or `None` if the row does not hold
/// 2 to 17 base fees.
pub fn cursor_base_fees(value: &[u8]) -> Option<Vec<U256>> {
    let fees = value.get(CURSOR_HEADER..)?;
    if fees.len() % 32 != 0 || !(2..=17).contains(&(fees.len() / 32)) {
        return None;
    }
    Some(fees.chunks(32).map(U256::from_be_slice).collect())
}

/// sei-chain's `hashEVMOnlyResult` over a block's logical `evm` writes, which
/// must be sorted by key as the executor returns them.
pub fn legacy_hash(
    previous: &Hash,
    height: u64,
    block_hash: &Hash,
    base_fee: &U256,
    gas_used: u64,
    writes: &[Write],
) -> Hash {
    // The logical prefix order differs from the in-memory store order.
    // Bucket once, preserving the input order within each store.
    let mut balances = Vec::new();
    let mut nonces = Vec::new();
    let mut codes = Vec::new();
    let mut storage = Vec::new();
    for write in writes {
        match kind(&write.key) {
            Kind::Balance => balances.push(write),
            Kind::Nonce => nonces.push(write),
            Kind::Code => codes.push(write),
            Kind::Storage => storage.push(write),
            Kind::CodeHash | Kind::Misc => {}
        }
    }
    let bucket = |logical| match logical {
        Kind::Balance => &balances,
        Kind::Nonce => &nonces,
        Kind::Code => &codes,
        Kind::Storage => &storage,
        Kind::CodeHash | Kind::Misc => unreachable!(),
    };
    hash_writes(
        previous,
        height,
        block_hash,
        base_fee,
        gas_used,
        |logical| bucket(logical).len(),
        |logical, i| {
            let write = bucket(logical)[i];
            Some((&write.key[1..], write.value.as_deref()))
        },
    )
}

/// The same digest as [`legacy_hash`], borrowing fields from staged rows.
pub(crate) fn staged_hash(
    previous: &Hash,
    height: u64,
    block_hash: &Hash,
    base_fee: &U256,
    gas_used: u64,
    writes: EvmWrites<'_>,
) -> Hash {
    hash_writes(
        previous,
        height,
        block_hash,
        base_fee,
        gas_used,
        |logical| writes.candidate_count(logical),
        |logical, i| writes.get(logical, i),
    )
}

fn hash_writes<'a>(
    previous: &Hash,
    height: u64,
    block_hash: &Hash,
    base_fee: &U256,
    gas_used: u64,
    len: impl Fn(Kind) -> usize,
    get: impl Fn(Kind, usize) -> Option<(&'a [u8], Option<&'a [u8]>)> + Sync,
) -> Hash {
    let mut h = Sha256::new();
    h.update(previous);
    h.update(height.to_be_bytes());
    h.update(block_hash);
    h.update(base_fee.to_be_bytes::<32>());
    h.update(gas_used.to_be_bytes());
    sized(&mut h, CHANGESET_NAME);
    for (logical, memory, value_len) in [
        (Kind::Balance, 1u8, 32),
        (Kind::Nonce, 2, 8),
        (Kind::Code, 3, 0),
        (Kind::Storage, 4, 32),
    ] {
        let count = len(logical);
        let encoded = (0..count.div_ceil(ENCODE_CHUNK))
            .into_par_iter()
            .map(|chunk| {
                let start = chunk * ENCODE_CHUNK;
                let end = (start + ENCODE_CHUNK).min(count);
                let mut out = Vec::new();
                for i in start..end {
                    // An account row can leave one of its fields unchanged.
                    let Some((key, value)) = get(logical, i) else {
                        continue;
                    };
                    if out.is_empty() {
                        // Two lengths, the store byte and deletion flag,
                        // plus the key suffix and usual value.
                        out.reserve_exact((end - i) * (18 + key.len() + value_len));
                    }
                    encode(&mut out, logical, memory, key, value);
                }
                out
            })
            .collect::<Vec<_>>();
        for bytes in encoded {
            h.update(bytes);
        }
    }
    h.finalize().into()
}

fn encode(out: &mut Vec<u8>, logical: Kind, memory: u8, key: &[u8], value: Option<&[u8]>) {
    let (delete, value): (bool, &[u8]) = match (value, logical) {
        (Some(value), _) => (false, value),
        (None, Kind::Balance) => (false, &[0; 32]),
        (None, Kind::Nonce) => (false, &[0; 8]),
        (None, _) => (true, &[]),
    };
    out.extend_from_slice(&((1 + key.len()) as u64).to_be_bytes());
    out.push(memory);
    out.extend_from_slice(key);
    out.push(delete as u8);
    out.extend_from_slice(&(value.len() as u64).to_be_bytes());
    out.extend_from_slice(value);
}

fn sized(h: &mut Sha256, bytes: &[u8]) {
    h.update((bytes.len() as u64).to_be_bytes());
    h.update(bytes);
}

#[cfg(test)]
mod tests {
    use super::*;
    use axion_state_layout::{balance_key, code_hash_key, code_key, nonce_key, storage_key};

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

    /// The specs' `no writes` vector, from sei-chain's `hashEVMOnlyResult`;
    /// `axion-conformance` checks the others.
    #[test]
    fn legacy_hash_matches_sei_chain() {
        let gwei = U256::from(1_000_000_000u64);
        assert_eq!(
            hex::encode(legacy_hash(&[0xaa; 32], 7, &[0xbb; 32], &gwei, 0, &[])),
            "4f35071abe06f8f2d4df20d66257f1169c97230708bef8dd98a7e0ae1149baef"
        );
    }

    #[test]
    fn legacy_hash_of_many_writes_hashes_them_in_order() {
        let mut writes = (0..2 * ENCODE_CHUNK as u32 + 1)
            .flat_map(|i| {
                let mut addr = [0; 20];
                addr[..4].copy_from_slice(&i.to_be_bytes());
                [
                    write(&storage_key(&addr, &word(1)), Some(&word(i as u8))),
                    write(&storage_key(&addr, &word(2)), None),
                    write(&balance_key(&addr), (i % 2 == 0).then_some(&word(3)[..])),
                    write(&nonce_key(&addr), (i % 3 == 0).then_some(&[1; 8])),
                    write(&code_key(&addr), (i % 2 == 0).then_some(&[1, 2, 3])),
                    write(&code_hash_key(&addr), Some(&word(4))),
                    write(&balance_key(&addr)[..20], None),
                ]
            })
            .collect::<Vec<_>>();
        let mut h = Sha256::new();
        h.update([0xaa; 32]);
        h.update(7u64.to_be_bytes());
        h.update([0xbb; 32]);
        h.update([0xcc; 32]);
        h.update(0u64.to_be_bytes());
        sized(&mut h, CHANGESET_NAME);
        for (logical, memory) in [
            (Kind::Balance, 1),
            (Kind::Nonce, 2),
            (Kind::Code, 3),
            (Kind::Storage, 4),
        ] {
            for write in writes.iter().filter(|w| kind(&w.key) == logical) {
                let mut key = write.key.clone();
                key[0] = memory;
                sized(&mut h, &key);
                match (&write.value, logical) {
                    (Some(value), _) => {
                        h.update([0]);
                        sized(&mut h, value);
                    }
                    (None, Kind::Balance | Kind::Nonce) => {
                        h.update([0]);
                        sized(
                            &mut h,
                            if logical == Kind::Balance {
                                &[0; 32]
                            } else {
                                &[0; 8]
                            },
                        );
                    }
                    (None, _) => {
                        h.update([1]);
                        sized(&mut h, &[]);
                    }
                }
            }
        }
        let expected: Hash = h.finalize().into();
        let digest = |writes: &[Write]| {
            legacy_hash(
                &[0xaa; 32],
                7,
                &[0xbb; 32],
                &U256::from_be_bytes([0xcc; 32]),
                0,
                writes,
            )
        };
        // The interleaved fixture already has increasing keys within each kind.
        // Sorting moves the kinds around without changing the expected digest.
        assert_eq!(digest(&writes), expected);
        writes.sort_by(|a, b| a.key.cmp(&b.key));
        for workers in [1, 4] {
            let pool = rayon::ThreadPoolBuilder::new()
                .num_threads(workers)
                .build()
                .unwrap();
            assert_eq!(pool.install(|| digest(&writes)), expected);
        }
    }

    #[test]
    fn cursor_layout() {
        let fees = [U256::from(7), U256::MAX];
        let row = cursor_value(0x0102, &[0xaa; 32], &[0xbb; 32], 30_000_000, &fees);
        assert_eq!(row[..8], 0x0102u64.to_be_bytes());
        assert_eq!(row[8..40], [0xaa; 32]);
        assert_eq!(row[40..72], [0xbb; 32]);
        assert_eq!(row[72..80], 30_000_000u64.to_be_bytes());
        assert_eq!(cursor_base_fees(&row), Some(fees.to_vec()));
        assert_eq!(cursor_base_fees(&row[..row.len() - 32]), None);
        assert_eq!(cursor_base_fees(&row[..row.len() - 1]), None);
    }
}
