//! The app hash giga-testnet-0 validators sign in App QCs, as defined by
//! sei-chain's `giga/apphash` specifications.

use alloy_primitives::U256;
pub use axion_bud::{
    bud_hash, bud_payload, compute_bud_hash, hash_data, AppHashData, BudError, BudProof,
    BudStateProof, BudTree, Budlet, OwnedBudlet, APPHASH_DATA_LEN as DATA_LEN,
    APPHASH_VERSION as VERSION, BUD_PROOF_VERSION, BUD_STATE_PROOF_VERSION, BUD_VERSION,
};
use axion_executor::Log;
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use std::convert::Infallible;

pub type Hash = [u8; 32];

pub const RECEIPT_VERSION: u8 = 2;

/// Leaves from which a tree is hashed in parallel.
const PARALLEL_LEAVES: usize = 1024;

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
pub(super) fn root_of(mut level: Vec<Hash>) -> Hash {
    if level.is_empty() {
        return Sha256::digest([]).into();
    }
    let hash_pair = |left: &Hash, right: &Hash| -> Hash {
        Sha256::new()
            .chain_update([1])
            .chain_update(left)
            .chain_update(right)
            .finalize()
            .into()
    };
    while level.len() > 1 {
        let n = level.len() / 2;
        if n < PARALLEL_LEAVES {
            // Write each parent over already consumed children. Carry the
            // unpaired final node to the next level without hashing it.
            for i in 0..n {
                level[i] = hash_pair(&level[2 * i], &level[2 * i + 1]);
            }
            if level.len() % 2 == 1 {
                level[n] = level[2 * n];
            }
            level.truncate(level.len().div_ceil(2));
        } else {
            let (pairs, odd) = level.as_chunks::<2>();
            let mut next = Vec::with_capacity(n + odd.len());
            pairs
                .par_iter()
                .map(|[a, b]| hash_pair(a, b))
                .collect_into_vec(&mut next);
            next.extend_from_slice(odd);
            level = next;
        }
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
    fn leaf_hash(&self, out: &mut Vec<u8>) -> Hash {
        // A single log is already the root of its tree.
        let logs = match self.logs {
            [log] => log_hash(log, out),
            logs => root_of(logs.iter().map(|log| log_hash(log, out)).collect()),
        };
        out.clear();
        out.push(self.success as u8);
        out.extend_from_slice(&self.tx_hash);
        varint(out, self.gas_used);
        varint(out, self.logs.len() as u64);
        out.push(self.tx_type);
        out.extend_from_slice(&self.from);
        opt_address(out, self.to);
        opt_address(out, self.contract_address);
        out.extend_from_slice(&self.effective_gas_price);
        out.extend_from_slice(&logs);
        leaf_hash(out)
    }
}

/// Encode the 149-byte header in scratch and hash the variable payload
/// directly from the log, so even a large event cannot grow the buffer.
fn log_hash(log: &Log, out: &mut Vec<u8>) -> Hash {
    out.clear();
    out.push(0); // RFC 6962 leaf prefix
    out.extend_from_slice(&log.address);
    out.push(log.topics.len() as u8);
    for i in 0..4 {
        out.extend_from_slice(log.topics.get(i).unwrap_or(&[0; 32]));
    }
    Sha256::new()
        .chain_update(out)
        .chain_update(&log.data)
        .finalize()
        .into()
}

/// The receipt hash of a block's receipts, in block order (chapter 02 §2.6.2).
pub fn receipt_hash(receipts: &[Receipt]) -> Hash {
    let Ok(hash) = hash_receipts(receipts, |out, r| Ok::<_, Infallible>(r.leaf_hash(out)));
    hash
}

/// Project the executor's receipts one at a time instead of retaining a
/// second array of receipt headers throughout the seal.
pub(super) fn executed_receipt_hash(
    receipts: &[axion_executor::Receipt],
) -> Result<Hash, &'static str> {
    hash_receipts(receipts, |out, r| {
        let receipt = Receipt {
            success: r.status,
            tx_hash: r.tx_hash,
            gas_used: r.gas_used,
            tx_type: r.tx_type,
            from: r.sender,
            to: r.to,
            contract_address: r.contract_address,
            effective_gas_price: effective_gas_price_u96(r.effective_gas_price)?,
            logs: &r.logs,
        };
        Ok(receipt.leaf_hash(out))
    })
}

fn hash_receipts<T: Sync, E: Send>(
    receipts: &[T],
    leaf: impl Fn(&mut Vec<u8>, &T) -> Result<Hash, E> + Sync,
) -> Result<Hash, E> {
    // Both varints can occupy ten bytes and both addresses can be present.
    // One buffer holds a complete receipt or a prefixed log header.
    let scratch = || Vec::with_capacity(160);
    let mut leaves = Vec::with_capacity(receipts.len());
    if !receipts.is_empty() && receipts.len() < PARALLEL_LEAVES {
        let mut out = scratch();
        for r in receipts {
            leaves.push(leaf(&mut out, r)?);
        }
    } else if !receipts.is_empty() {
        // Each worker writes to the original receipt's index.
        leaves.resize(receipts.len(), [0; 32]);
        leaves
            .par_iter_mut()
            .zip(receipts)
            .try_for_each_init(scratch, |out, (slot, r)| {
                *slot = leaf(out, r)?;
                Ok::<_, E>(())
            })?;
    }
    let root = root_of(leaves);
    Ok(Sha256::new()
        .chain_update(b"sei-receipts")
        .chain_update([RECEIPT_VERSION])
        .chain_update((receipts.len() as u64).to_be_bytes())
        .chain_update(root)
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
            0,
            1,
            2,
            3,
            5,
            500,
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

    // Keep an owned encoding as a reference for the scratch path.
    fn log_leaf(log: &Log) -> Vec<u8> {
        let mut out = log.address.to_vec();
        out.push(log.topics.len() as u8);
        for topic in &log.topics {
            out.extend_from_slice(topic);
        }
        out.resize(149, 0);
        out.extend_from_slice(&log.data);
        out
    }

    fn receipt_leaf(r: &Receipt<'_>) -> Vec<u8> {
        let logs = merkle_root(&r.logs.iter().map(log_leaf).collect::<Vec<_>>());
        let mut out = vec![r.success as u8];
        out.extend_from_slice(&r.tx_hash);
        varint(&mut out, r.gas_used);
        varint(&mut out, r.logs.len() as u64);
        out.push(r.tx_type);
        out.extend_from_slice(&r.from);
        opt_address(&mut out, r.to);
        opt_address(&mut out, r.contract_address);
        out.extend_from_slice(&r.effective_gas_price);
        out.extend_from_slice(&logs);
        out
    }

    #[test]
    fn receipt_hash_matches_owned_preimages_across_parallel_threshold() {
        let logs: Vec<_> = (0..128u8)
            .map(|i| Log {
                address: [i; 20],
                topics: (0..(i + 3) % 5).map(|t| [t; 32]).collect(),
                data: vec![i; [32, 0, 4097, 1, 64][usize::from(i) % 5]],
            })
            .collect();
        let receipts: Vec<_> = (0..=PARALLEL_LEAVES)
            .map(|i| Receipt {
                success: i.is_multiple_of(2),
                tx_hash: Sha256::digest((i as u64).to_be_bytes()).into(),
                gas_used: [0, 127, 128, u64::MAX][i % 4],
                tx_type: 2,
                from: [1; 20],
                to: (!i.is_multiple_of(3)).then_some([2; 20]),
                contract_address: (i % 3 != 1).then_some([3; 20]),
                effective_gas_price: [0xff; 12],
                logs: if i == 5 {
                    &logs
                } else {
                    &logs[..[1, 0, 3, 5][i % 4]]
                },
            })
            .collect();
        let leaves: Vec<_> = receipts.iter().map(receipt_leaf).collect();
        let mut executed: Vec<_> = receipts
            .iter()
            .enumerate()
            .map(|(i, r)| axion_executor::Receipt {
                tx_type: r.tx_type,
                status: r.success,
                gas_used: r.gas_used,
                cumulative_gas_used: 123,
                effective_gas_price: U256::from_be_slice(&r.effective_gas_price),
                logs: r.logs.to_vec(),
                bloom: [0xab; 256],
                tx_hash: r.tx_hash,
                tx_index: i as u64,
                sender: r.from,
                to: r.to,
                contract_address: r.contract_address,
            })
            .collect();
        for n in [
            0,
            1,
            3,
            500,
            PARALLEL_LEAVES - 1,
            PARALLEL_LEAVES,
            PARALLEL_LEAVES + 1,
        ] {
            let expected: Hash = Sha256::new()
                .chain_update(b"sei-receipts")
                .chain_update([RECEIPT_VERSION])
                .chain_update((n as u64).to_be_bytes())
                .chain_update(merkle_root(&leaves[..n]))
                .finalize()
                .into();
            assert_eq!(receipt_hash(&receipts[..n]), expected, "{n} receipts");
            assert_eq!(
                executed_receipt_hash(&executed[..n]),
                Ok(expected),
                "{n} executed receipts"
            );
        }
        // The largest 96-bit price above is valid. One more must refuse
        // the complete commitment in both the serial and parallel paths.
        for n in [500, PARALLEL_LEAVES + 1] {
            let price = executed[n - 1].effective_gas_price;
            executed[n - 1].effective_gas_price = price + U256::from(1);
            assert_eq!(
                executed_receipt_hash(&executed[..n]),
                Err("effective gas price exceeds 96 bits")
            );
            executed[n - 1].effective_gas_price = price;
        }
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
