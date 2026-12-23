//! The app hash giga-testnet-0 validators sign in App QCs, as defined by
//! sei-chain's `giga/apphash` specifications.

use alloy_primitives::U256;
use axion_executor::Log;
use rayon::prelude::*;
use sha2::{Digest, Sha256};

pub type Hash = [u8; 32];

pub const VERSION: u8 = 2;
pub const RECEIPT_VERSION: u8 = 2;
const BUD_VERSION: u8 = 1;
/// Serialized length of `data(S)` (chapter 02 §2.6, version 2).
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
    /// Serializes `data(S)` in the 177-byte version-2 format (chapter 02 §2.6).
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

    /// Parses a 177-byte version-2 `data(S)` buffer (chapter 02 §2.6).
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

/// Encodes an effective gas price as a 12-byte big-endian unsigned 96-bit
/// integer (chapter 02 §2.6.2).
pub fn effective_gas_price_u96(price: U256) -> Result<[u8; 12], &'static str> {
    if price.bit_len() > 96 {
        return Err("effective gas price exceeds 96 bits");
    }
    let bytes = price.to_be_bytes::<32>();
    Ok(bytes[20..32].try_into().expect("12 bytes"))
}

fn opt_address(out: &mut Vec<u8>, address: Option<[u8; 20]>) {
    match address {
        Some(addr) => {
            out.push(1);
            out.extend_from_slice(&addr);
        }
        None => out.push(0),
    }
}

/// The receipt of a transaction that consumed a nonce.
#[derive(Debug, Clone, Copy)]
pub struct Receipt<'a> {
    pub success: bool,
    pub tx_hash: Hash,
    pub gas_used: u64,
    pub tx_type: u8,
    pub from: [u8; 20],
    pub to: Option<[u8; 20]>,
    pub contract_address: Option<[u8; 20]>,
    pub effective_gas_price: [u8; 12],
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
        let mut out = Vec::with_capacity(145);
        out.push(self.success as u8);
        out.extend_from_slice(&self.tx_hash);
        varint(&mut out, self.gas_used);
        varint(&mut out, self.logs.len() as u64);
        out.push(self.tx_type);
        out.extend_from_slice(&self.from);
        opt_address(&mut out, self.to);
        opt_address(&mut out, self.contract_address);
        out.extend_from_slice(&self.effective_gas_price);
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

/// The receipt hash of a block's receipts, in block order (chapter 02 §2.6.2).
pub fn receipt_hash(receipts: &[Receipt]) -> Hash {
    let root = merkle_root(&map(receipts, Receipt::preimage));
    Sha256::new()
        .chain_update(b"sei-receipts")
        .chain_update([RECEIPT_VERSION])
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
        .chain_update([BUD_VERSION])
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
            chain_id: 713715,
            height: 1,
            block_hash: [0x11; 32],
            state_hash: [0x22; 32],
            bud_hash: [0x33; 32],
            receipt_hash: [0x44; 32],
            previous: [0x00; 32],
        };
        assert_eq!(
            data.hash(),
            h("9532fe9c550db2a2fbb82fbd1577a61f601c65ef92d817be910a264c256d0207")
        );
        let encoded = data.encode();
        assert_eq!(encoded[0], 2);
        assert_eq!(AppHashData::decode(&encoded), Ok(data));
        let mut v1 = encoded;
        v1[0] = 1;
        assert!(AppHashData::decode(&v1).is_err());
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
        let r = |success,
                 byte,
                 gas_used,
                 tx_type,
                 from: u8,
                 to: Option<u8>,
                 contract: Option<u8>,
                 price: u64,
                 logs| Receipt {
            success,
            tx_hash: [byte; 32],
            gas_used,
            tx_type,
            from: [from; 20],
            to: to.map(|b| [b; 20]),
            contract_address: contract.map(|b| [b; 20]),
            effective_gas_price: effective_gas_price_u96(U256::from(price)).unwrap(),
            logs,
        };
        let receipts = [
            r(
                true,
                0xaa,
                21_000,
                2,
                0x44,
                Some(0x55),
                None,
                1_000_000_000,
                &logs[..],
            ),
            r(false, 0xbb, 250_000, 0, 0x66, Some(0x55), None, 7, &[]),
            r(
                true,
                0xcc,
                50_000,
                2,
                0x44,
                None,
                Some(0x77),
                1_000_000_000,
                &only1[..],
            ),
        ];
        let want = [
            "9f16add2e709f5ab1f19738f6582eec8caf098a8621da124e611149602db86dd",
            "0fb6fc395bf510ce75a320f0b64e0108ebeb717d472e37ca3d3567e870c089e4",
            "043f4cf6df59862a97fa3386694e3590b1c38e2cdd8edfd4ef4cff776532acdb",
            "53654830f2503e000ff55116cf9453518727b19a1fe7736ec415b9806969d257",
        ];
        for (n, want) in want.iter().enumerate() {
            assert_eq!(receipt_hash(&receipts[..n]), h(want), "{n} receipts");
        }
        assert!(effective_gas_price_u96(U256::ONE << 96).is_err());
        assert!(effective_gas_price_u96((U256::ONE << 96) - U256::ONE).is_ok());
    }
}
