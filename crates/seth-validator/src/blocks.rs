//! The lane blocks a committee member holds, on disk: one [`Log`] a lane,
//! indexed by block number, as sei-tendermint keeps its block WAL. A member
//! votes for a block, or sends its own, only once the block is synced here.

use std::collections::HashMap;
use std::fs;
use std::io::{Error, ErrorKind, Result};
use std::path::{Path, PathBuf};

use prost::Message;
use seth_p2p::autobahn::{Hash, SignedBlock};
use seth_p2p::verify::block_header_hash;
use seth_wal::{Log, Syncer};

const SEGMENT_SIZE: u64 = 64 << 20;

pub struct Blocks {
    dir: PathBuf,
    logs: HashMap<[u8; 32], Log>,
}

/// The blocks held on one lane at opening, in block-number order.
pub type Held = Vec<([u8; 32], Vec<SignedBlock>)>;

fn hex(key: &[u8; 32]) -> String {
    key.iter().map(|b| format!("{b:02x}")).collect()
}

impl Blocks {
    /// Opens the logs of the lanes of `validators`, returning what they hold.
    pub fn open(dir: &Path, validators: &[[u8; 32]]) -> Result<(Self, Held)> {
        let mut blocks = Self {
            dir: dir.to_owned(),
            logs: HashMap::new(),
        };
        let mut held = Vec::new();
        for key in validators {
            let (log, records) = blocks.open_lane(key)?;
            let lane = records
                .into_iter()
                .map(|(_, r)| SignedBlock::decode(&r[..]))
                .collect::<std::result::Result<_, _>>()
                .map_err(|e| Error::new(ErrorKind::InvalidData, e))?;
            held.push((*key, lane));
            blocks.logs.insert(*key, log);
        }
        Ok((blocks, held))
    }

    fn open_lane(&self, key: &[u8; 32]) -> Result<(Log, seth_wal::log::Records)> {
        let dir = self.dir.join(hex(key));
        fs::create_dir_all(&dir)?;
        Log::open(&dir, SEGMENT_SIZE)
    }

    fn log(&mut self, key: &[u8; 32]) -> Result<&mut Log> {
        self.logs
            .get_mut(key)
            .ok_or_else(|| Error::new(ErrorKind::NotFound, "lane not in the committee"))
    }

    /// Appends `block`, numbered `number`, to its lane's log. It is durable
    /// once [`Blocks::sync`] returns.
    pub fn append(&mut self, key: &[u8; 32], number: u64, block: &SignedBlock) -> Result<()> {
        let log = self.log(key)?;
        match log.next() {
            Some(n) if number < n => {
                return Err(Error::new(
                    ErrorKind::InvalidInput,
                    format!("block {number} is below the lane's next block {n}"),
                ))
            }
            Some(n) if number > n => log.clear()?,
            _ => {}
        }
        log.append(number, &block.encode_to_vec())
    }

    pub fn sync(&mut self, key: &[u8; 32]) -> Result<()> {
        self.logs.get_mut(key).map_or(Ok(()), Log::sync)
    }

    /// A handle that syncs the lane's blocks appended so far, without holding
    /// the blocks.
    pub fn syncer(&self, key: &[u8; 32]) -> Option<Syncer> {
        self.logs.get(key).map(Log::syncer)
    }

    /// Drops the lane's blocks below `first` that whole segments hold, keeping
    /// the block at `first - 1` so a restart can chain to it.
    pub fn prune(&mut self, key: &[u8; 32], first: u64) -> Result<()> {
        let log = self.log(key)?;
        if log.next().is_some_and(|n| n < first) {
            log.clear()
        } else {
            log.prune(first.saturating_sub(1))
        }
    }
}

/// The header hash of block `next - 1` among a lane's `stored` blocks.
pub fn stored_parent(stored: &[SignedBlock], next: u64) -> Result<Option<Hash>> {
    let header = stored
        .iter()
        .filter_map(|b| b.msg.as_ref()?.header.as_ref())
        .find(|h| h.block_number.is_some_and(|n| n + 1 == next));
    header
        .map(|h| block_header_hash(h).map_err(|e| Error::new(ErrorKind::InvalidData, e)))
        .transpose()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lanes::{Lanes, Pushed};
    use crate::mempool::{Limits, Mempool, Tx};
    use seth_p2p::autobahn::{LaneId, PublicKey};
    use seth_p2p::ed25519;
    use std::time::SystemTime;

    #[test]
    fn produced_blocks_survive_reopening() {
        let dir = tempfile::tempdir().unwrap();
        let seed = [3; 32];
        let key = ed25519::public(&seed);
        let id = LaneId {
            validator: Some(PublicKey {
                ed25519: Some(key.to_vec()),
            }),
            joined: Some(0),
        };
        let limits = Limits {
            txs: 10,
            gas_wanted: u64::MAX,
            gas_estimated: u64::MAX,
        };
        let mut pool = Mempool::new(limits, 10);
        let mut lanes = Lanes::new(seed, [(id.clone(), 0)]).unwrap();
        let (mut store, held) = Blocks::open(dir.path(), &[key]).unwrap();
        assert!(held[0].1.is_empty());
        let mut produced = Vec::new();
        for i in 0..3 {
            let tx = Tx {
                raw: vec![i],
                sender: [i; 20],
                nonce: 0,
                gas_wanted: 21_000,
                gas_estimated: 21_000,
            };
            assert!(pool.insert(tx, 0).is_ok());
            let b = lanes.produce(pool.seal(SystemTime::now())).unwrap();
            store.append(&key, i.into(), &b).unwrap();
            produced.push(b);
        }
        store.sync(&key).unwrap();
        drop(store);

        let (mut store, held) = Blocks::open(dir.path(), &[key]).unwrap();
        assert_eq!(held, vec![(key, produced.clone())]);
        let mut restored = Lanes::new(seed, [(id, 0)]).unwrap();
        for b in held.into_iter().flat_map(|(_, l)| l) {
            assert_eq!(restored.push(b).unwrap(), Pushed::Added);
        }
        assert_eq!(restored.next(&key), Some(3));

        store.prune(&key, 3).unwrap();
        drop(store);
        let (mut store, held) = Blocks::open(dir.path(), &[key]).unwrap();
        let tip = produced[2].msg.as_ref().unwrap().header.as_ref().unwrap();
        let tip = block_header_hash(tip).unwrap();
        assert_eq!(stored_parent(&held[0].1, 3).unwrap(), Some(tip));
        assert_eq!(stored_parent(&held[0].1, 9).unwrap(), None);

        store.prune(&key, 7).unwrap();
        store.append(&key, 7, &produced[0]).unwrap();
        assert!(store.append(&key, 7, &produced[1]).is_err());
        store.sync(&key).unwrap();
        drop(store);
        let (_, held) = Blocks::open(dir.path(), &[key]).unwrap();
        assert_eq!(held[0].1.len(), 1);
    }
}
