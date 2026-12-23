//! The app hash giga-testnet-0 validators sign in App QCs, as defined by
//! sei-chain's `giga/apphash` specifications.

use axion_executor::Log;
use rayon::prelude::*;
use sha2::{Digest, Sha256};

pub type Hash = [u8; 32];

pub const VERSION: u8 = 1;
/// Serialized length of `data(S)` (chapter 02 §2.6, version 1).
pub const DATA_LEN: usize = 177;

/// Leaves from which a tree is hashed in parallel.
const PARALLEL_LEAVES: usize = 1024;

/// The inputs of one block's app hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppHashData {
    pub chain_id: u64,
    pub height: u64,
    pub block_hash: Hash,
    pub state_hash: Hash,
    pub bud_hash: Hash,
    pub receipt_hash: Hash,
    /// The app hash of the previous block, or zero at the first block.
    pub previous: Hash,
}

impl AppHashData {
    /// Serializes `data(S)` in the 177-byte version-1 format (chapter 02 §2.6).
    pub fn encode(&self) -> [u8; DATA_LEN] {
        let mut out = [0u8; DATA_LEN];
        out[0] = VERSION;
        out[1..9].copy_from_slice(&self.chain_id.to_be_bytes());
        out[9..17].copy_from_slice(&self.height.to_be_bytes());
        out[17..49].copy_from_slice(&self.block_hash);
        out[49..81].copy_from_slice(&self.state_hash);
        out[81..113].copy_from_slice(&self.bud_hash);
        out[113..145].copy_from_slice(&self.receipt_hash);
        out[145..177].copy_from_slice(&self.previous);
        out
    }

    /// Parses a 177-byte version-1 `data(S)` buffer (chapter 02 §2.6).
    pub fn decode(bytes: &[u8; DATA_LEN]) -> Result<Self, &'static str> {
        if bytes[0] != VERSION {
            return Err("unsupported app hash data version");
        }
        Ok(Self {
            chain_id: u64::from_be_bytes(bytes[1..9].try_into().expect("8 bytes")),
            height: u64::from_be_bytes(bytes[9..17].try_into().expect("8 bytes")),
            block_hash: bytes[17..49].try_into().expect("32 bytes"),
            state_hash: bytes[49..81].try_into().expect("32 bytes"),
            bud_hash: bytes[81..113].try_into().expect("32 bytes"),
            receipt_hash: bytes[113..145].try_into().expect("32 bytes"),
            previous: bytes[145..177].try_into().expect("32 bytes"),
        })
    }

    pub fn hash(&self) -> Hash {
        hash_data(&self.encode())
    }
}

/// `SHA-256("sei-apphash" || data(S))` (chapter 02 §2.6).
pub fn hash_data(data: &[u8; DATA_LEN]) -> Hash {
    Sha256::new()
        .chain_update(b"sei-apphash")
        .chain_update(data)
        .finalize()
        .into()
}

/// The RFC 6962 Merkle Tree Hash; an odd node is carried up unhashed.
pub fn merkle_root<T: AsRef<[u8]> + Sync>(leaves: &[T]) -> Hash {
    root_of(map(leaves, |leaf| leaf_hash(leaf.as_ref())))
}

fn leaf_hash(leaf: &[u8]) -> Hash {
    Sha256::new()
        .chain_update([0])
        .chain_update(leaf)
        .finalize()
        .into()
}

/// The Merkle root over leaf hashes `level`.
fn root_of(mut level: Vec<Hash>) -> Hash {
    if level.is_empty() {
        return Sha256::digest([]).into();
    }
    while level.len() > 1 {
        let pairs: Vec<&[Hash]> = level.chunks(2).collect();
        level = map(&pairs, |pair| match pair {
            [l, r] => Sha256::new()
                .chain_update([1])
                .chain_update(l)
                .chain_update(r)
                .finalize()
                .into(),
            [one] => *one,
            _ => unreachable!(),
        });
    }
    level[0]
}

/// Maps `items` in order, in parallel once there are enough of them.
fn map<T: Sync, U: Send>(items: &[T], f: impl Fn(&T) -> U + Sync + Send) -> Vec<U> {
    if items.len() < PARALLEL_LEAVES {
        items.iter().map(f).collect()
    } else {
        items.par_iter().map(f).collect()
    }
}

fn varint(out: &mut Vec<u8>, mut x: u64) {
    while x >= 0x80 {
        out.push(x as u8 | 0x80);
        x >>= 7;
    }
    out.push(x as u8);
}

/// The receipt of a transaction that consumed a nonce.
#[derive(Debug, Clone, Copy)]
pub struct Receipt<'a> {
    pub success: bool,
    pub tx_hash: Hash,
    /// Position in the block, counting rejected transactions.
    pub block_index: u64,
    pub gas_used: u64,
    pub logs: &'a [Log],
}

impl Receipt<'_> {
    fn preimage(&self) -> Vec<u8> {
        let logs = root_of(
            self.logs
                .iter()
                .map(|log| leaf_hash(&log_leaf(log)))
                .collect(),
        );
        let mut out = Vec::with_capacity(95);
        out.push(self.success as u8);
        out.extend_from_slice(&self.tx_hash);
        varint(&mut out, self.block_index);
        varint(&mut out, self.gas_used);
        varint(&mut out, self.logs.len() as u64);
        out.extend_from_slice(&logs);
        out
    }
}

/// EVM logs carry at most four topics, so the padding below is exact.
fn log_leaf(log: &Log) -> Vec<u8> {
    let mut out = Vec::with_capacity(149 + log.data.len());
    out.extend_from_slice(&log.address);
    out.push(log.topics.len() as u8);
    for i in 0..4 {
        out.extend_from_slice(log.topics.get(i).unwrap_or(&[0; 32]));
    }
    out.extend_from_slice(&log.data);
    out
}

/// The receipt hash of a block's receipts, in block order.
pub fn receipt_hash(receipts: &[Receipt]) -> Hash {
    let root = merkle_root(&map(receipts, Receipt::preimage));
    Sha256::new()
        .chain_update(b"sei-receipts")
        .chain_update([VERSION])
        .chain_update((receipts.len() as u64).to_be_bytes())
        .chain_update(root)
        .finalize()
        .into()
}

/// One key a block wrote: its new and previous BUD payloads (empty when
/// absent), and the height that last wrote the previous payload (0 when
/// absent).
#[derive(Debug, Clone, Copy)]
pub struct Budlet<'a> {
    pub key: &'a [u8],
    pub value: &'a [u8],
    pub previous: &'a [u8],
    pub not_modified_since: u64,
}

impl Budlet<'_> {
    fn serialize(&self) -> Option<Vec<u8>> {
        let mut out =
            Vec::with_capacity(20 + self.key.len() + self.value.len() + self.previous.len());
        for part in [self.key, self.value, self.previous] {
            out.extend_from_slice(&u32::try_from(part.len()).ok()?.to_be_bytes());
            out.extend_from_slice(part);
        }
        out.extend_from_slice(&self.not_modified_since.to_be_bytes());
        Some(out)
    }
}

/// Splits a stored FlatKV value into its BUD payload (version and data) and
/// the height that wrote it.
pub fn bud_payload(stored: &[u8]) -> Option<(Vec<u8>, u64)> {
    let (&version, rest) = stored.split_first()?;
    let (height, data) = rest.split_first_chunk::<8>()?;
    Some(([&[version], data].concat(), u64::from_be_bytes(*height)))
}

/// The BUD hash of a block's budlets, which must be in strictly increasing
/// key order with non-empty keys.
pub fn bud_hash(budlets: &[Budlet]) -> Result<Hash, &'static str> {
    if budlets.iter().any(|b| b.key.is_empty()) {
        return Err("empty BUD key");
    }
    if budlets.windows(2).any(|w| w[0].key >= w[1].key) {
        return Err("BUD keys are not strictly increasing");
    }
    let leaves = map(budlets, Budlet::serialize)
        .into_iter()
        .collect::<Option<Vec<_>>>()
        .ok_or("BUD field longer than 2^32 - 1 bytes")?;
    Ok(Sha256::new()
        .chain_update(b"sei-bud")
        .chain_update([VERSION])
        .chain_update((budlets.len() as u64).to_be_bytes())
        .chain_update(merkle_root(&leaves))
        .finalize()
        .into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(s: &str) -> Hash {
        hex::decode(s).unwrap().try_into().unwrap()
    }

    #[test]
    fn merkle_root_of_large_trees_matches_rfc_6962() {
        fn mth(leaves: &[Vec<u8>]) -> Hash {
            match leaves {
                [] => Sha256::digest([]).into(),
                [leaf] => leaf_hash(leaf),
                _ => {
                    let k = leaves.len().next_power_of_two() / 2;
                    Sha256::new()
                        .chain_update([1])
                        .chain_update(mth(&leaves[..k]))
                        .chain_update(mth(&leaves[k..]))
                        .finalize()
                        .into()
                }
            }
        }
        for n in [
            PARALLEL_LEAVES - 1,
            PARALLEL_LEAVES,
            PARALLEL_LEAVES + 1,
            2048,
            2049,
            3001,
        ] {
            let leaves: Vec<Vec<u8>> = (0..n as u32).map(|i| i.to_be_bytes().to_vec()).collect();
            assert_eq!(merkle_root(&leaves), mth(&leaves), "{n} leaves");
        }
    }

    #[test]
    fn app_hash_vector() {
        let data = AppHashData {
            chain_id: 0x1112131415161718,
            height: 0x0102030405060708,
            block_hash: [0xa1; 32],
            state_hash: [0xb2; 32],
            bud_hash: [0xc3; 32],
            receipt_hash: [0xd4; 32],
            previous: [0xe5; 32],
        };
        assert_eq!(
            data.hash(),
            h("5cc80f7617e8286151501cfccacbf5bc8b60826b7e224832519b84bdfef6c533")
        );
    }

    #[test]
    fn bud_vectors() {
        let b = |key: &'static [u8], value: &'static [u8], previous: &'static [u8], n| Budlet {
            key,
            value,
            previous,
            not_modified_since: n,
        };
        let budlets = [
            b(b"evm/a", &[0, 0xaa, 0xbb], &[0, 0xaa], 0),
            b(b"evm/b", &[0, 0xbb, 0xcc], &[0, 0xbb], 7),
            b(b"evm/c", &[0, 0xcc], &[], 8),
        ];
        assert_eq!(
            merkle_root(&budlets.map(|b| b.serialize().unwrap())),
            h("bc19858156c6b699dd78dd68213e06fbf347d30a6c5596cb3686902775148282")
        );
        assert_eq!(
            bud_hash(&budlets),
            Ok(h(
                "4f3428944c0a960bb22d615446c3badd7790eaa96a2dd4519c14abc1c48cf086"
            ))
        );
        assert_eq!(
            bud_hash(&[]),
            Ok(h(
                "9725d028d186ff14d54a60658eac9ea435e5bace76d9aa01df155e4e89f1678f"
            ))
        );
        assert!(bud_hash(&[budlets[1], budlets[0]]).is_err());
        assert!(bud_hash(&[budlets[0], budlets[0]]).is_err());
        assert!(bud_hash(&[b(b"", &[], &[], 0)]).is_err());
    }

    #[test]
    fn bud_payload_strips_height() {
        let stored = [[0].as_slice(), &9u64.to_be_bytes(), &[0xaa, 0xbb]].concat();
        assert_eq!(bud_payload(&stored), Some((vec![0, 0xaa, 0xbb], 9)));
        assert_eq!(bud_payload(&stored[..8]), None);
    }

    #[test]
    fn receipt_vectors() {
        let log = |a: u8, topics: Vec<[u8; 32]>, data: &[u8]| Log {
            address: [a; 20],
            topics,
            data: data.to_vec(),
        };
        let log0 = log(0x11, vec![[0x22; 32]], &[0xbe, 0xef]);
        let log1 = log(0x33, vec![], &[]);
        let logs = [log0, log1.clone()];
        assert_eq!(
            merkle_root(&logs.iter().map(log_leaf).collect::<Vec<_>>()),
            h("c6ab01a590f123c121f3dad8fcc5e8a59ef73156492f384931e0158cd6d12e4e")
        );
        let only1 = [log1];
        let r = |success, byte, block_index, gas_used, logs| Receipt {
            success,
            tx_hash: [byte; 32],
            block_index,
            gas_used,
            logs,
        };
        let receipts = [
            r(true, 0xaa, 0, 21_000, &logs[..]),
            r(false, 0xbb, 2, 250_000, &[]),
            r(true, 0xcc, 3, 50_000, &only1[..]),
        ];
        let want = [
            "b76c94e23577845473017e9ffd350313a3a8fe4e63fd7ac0a869ae9ff2f9129b",
            "32b95177fd02367881c7fbadad25ace4c913704bfb0461a4933801f6707f84c8",
            "dcb5777bf0270f28d32b8753e0234b9c2944f80f6ebcae7aa6d1f29699700b37",
            "3bc5f724a5daab50b2875110abf0c268a7d3e0fd6d23b91f5537a51d9cccb358",
        ];
        for (n, want) in want.iter().enumerate() {
            assert_eq!(receipt_hash(&receipts[..n]), h(want), "{n} receipts");
        }
    }
}
