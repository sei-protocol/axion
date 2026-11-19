//! The lane blocks a committee member holds, on disk: one [`Log`] a lane,
//! indexed by block number, as sei-tendermint keeps its block WAL. A member
//! votes for a block, or sends its own, only once the block is synced here.
//! Next to each log, a [`Slot`] saves the header hash of the lane's block
//! `first - 1` once the log no longer holds that block.

use std::collections::HashMap;
use std::fs;
use std::io::{Error, ErrorKind, Result};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

use prost::Message;
use seth_p2p::autobahn::{Hash, SignedBlock};
use seth_p2p::verify::block_header_hash;
use seth_wal::{Log, Slot, Syncer};

const SEGMENT_SIZE: u64 = 64 << 20;
const PARENT: &str = "parent";

pub struct Blocks {
    dir: PathBuf,
    lanes: HashMap<[u8; 32], Mutex<Lane>>,
}

/// One lane's log of blocks.
pub struct Lane {
    log: Log,
    parent: Slot,
    /// The `first` and parent hash the slot holds.
    saved: Option<(u64, Hash)>,
}

/// What a lane held on disk at opening.
#[derive(Debug, PartialEq)]
pub struct Stored {
    /// The lane's blocks, in block-number order.
    pub blocks: Vec<SignedBlock>,
    /// A `first` and the header hash of the lane's block `first - 1`.
    pub parent: Option<(u64, Hash)>,
}

/// What each lane held at opening.
pub type Held = Vec<([u8; 32], Stored)>;

pub(crate) fn hex(key: &[u8; 32]) -> String {
    key.iter().map(|b| format!("{b:02x}")).collect()
}

fn invalid_data(e: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> Error {
    Error::new(ErrorKind::InvalidData, e)
}

impl Blocks {
    /// Opens the logs of the lanes of `validators`, returning what they hold.
    pub fn open(dir: &Path, validators: &[[u8; 32]]) -> Result<(Self, Held)> {
        let mut blocks = Self {
            dir: dir.to_owned(),
            lanes: HashMap::new(),
        };
        let mut held = Vec::new();
        for key in validators {
            let lane_dir = blocks.dir.join(hex(key));
            fs::create_dir_all(&lane_dir)?;
            let (log, records) = Log::open(&lane_dir, SEGMENT_SIZE)?;
            let (parent, record) = Slot::open(&lane_dir, PARENT)?;
            let saved = record.map(|r| decode_parent(&r)).transpose()?;
            let stored = Stored {
                blocks: records
                    .into_iter()
                    .map(|(_, r)| SignedBlock::decode(&r[..]))
                    .collect::<std::result::Result<_, _>>()
                    .map_err(invalid_data)?,
                parent: saved,
            };
            held.push((*key, stored));
            let lane = Lane { log, parent, saved };
            blocks.lanes.insert(*key, Mutex::new(lane));
        }
        Ok((blocks, held))
    }

    /// Locks the lane's log. Lanes lock apart, so one lane's write never
    /// waits for another's.
    pub fn lane(&self, key: &[u8; 32]) -> Result<MutexGuard<'_, Lane>> {
        self.lanes
            .get(key)
            .map(|l| l.lock().unwrap_or_else(PoisonError::into_inner))
            .ok_or_else(|| Error::new(ErrorKind::NotFound, "lane not in the committee"))
    }

    /// Appends `block`, numbered `number`, to its lane's log. It is durable
    /// once [`Blocks::sync`] returns.
    pub fn append(&self, key: &[u8; 32], number: u64, block: &SignedBlock) -> Result<()> {
        self.lane(key)?.append(number, block)
    }

    pub fn sync(&self, key: &[u8; 32]) -> Result<()> {
        self.lane(key).map_or(Ok(()), |mut l| l.log.sync())
    }

    /// Drops the lane's blocks below `first`, as [`Lane::prune`] does.
    pub fn prune(&self, key: &[u8; 32], first: u64, parent: Option<Hash>) -> Result<()> {
        self.lane(key)?.prune(first, parent)
    }
}

impl Lane {
    /// Appends `block`, numbered `number`. It is durable once the lane's
    /// [`Syncer`] has synced.
    pub fn append(&mut self, number: u64, block: &SignedBlock) -> Result<()> {
        let log = &mut self.log;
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

    /// A handle that syncs the blocks appended so far, without holding the
    /// lane.
    pub fn syncer(&self) -> Syncer {
        self.log.syncer()
    }

    /// Drops the blocks below `first` that whole segments hold, keeping
    /// the block at `first - 1` so a restart can chain to it. If the log does
    /// not hold that block, `parent`, its header hash, is saved first, so no
    /// crash leaves the lane without it.
    fn prune(&mut self, first: u64, parent: Option<Hash>) -> Result<()> {
        let log = &self.log;
        let holds_parent = log.first().is_some_and(|f| f < first) && log.next() >= Some(first);
        let save = parent.filter(|h| !holds_parent && *h != Hash::default());
        if let Some(h) = save.filter(|h| self.saved != Some((first, *h))) {
            self.parent
                .write(&[&first.to_le_bytes()[..], &h].concat())?;
            self.saved = Some((first, h));
        }
        let log = &mut self.log;
        if log.next().is_some_and(|n| n < first) {
            log.clear()
        } else {
            log.prune(first.saturating_sub(1))
        }
    }
}

fn decode_parent(record: &[u8]) -> Result<(u64, Hash)> {
    let (first, hash) = record
        .split_first_chunk::<8>()
        .filter(|(_, h)| h.len() == 32)
        .ok_or_else(|| invalid_data("a saved lane parent is not 40 bytes"))?;
    Ok((u64::from_le_bytes(*first), hash.try_into().unwrap()))
}

impl Stored {
    /// The header hash of the lane's block `next - 1`, if a stored block or
    /// the saved parent has it.
    pub fn parent(&self, next: u64) -> Result<Option<Hash>> {
        let header = self
            .blocks
            .iter()
            .filter_map(|b| b.msg.as_ref()?.header.as_ref())
            .find(|h| h.block_number.is_some_and(|n| n + 1 == next));
        if let Some(h) = header {
            return block_header_hash(h).map(Some).map_err(invalid_data);
        }
        Ok(self.parent.filter(|(f, _)| *f == next).map(|(_, h)| h))
    }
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
        let (store, held) = Blocks::open(dir.path(), &[key]).unwrap();
        assert!(held[0].1.blocks.is_empty());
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

        let (store, held) = Blocks::open(dir.path(), &[key]).unwrap();
        assert_eq!(held[0].1.blocks, produced);
        let mut restored = Lanes::new(seed, [(id, 0)]).unwrap();
        for b in held.into_iter().flat_map(|(_, l)| l.blocks) {
            assert_eq!(restored.push(b).unwrap(), Pushed::Added);
        }
        assert_eq!(restored.next(&key), Some(3));

        let tip = produced[2].msg.as_ref().unwrap().header.as_ref().unwrap();
        let tip = block_header_hash(tip).unwrap();
        store.prune(&key, 3, Some(tip)).unwrap();
        drop(store);
        let (store, held) = Blocks::open(dir.path(), &[key]).unwrap();
        assert_eq!(held[0].1.parent, None);
        assert_eq!(held[0].1.parent(3).unwrap(), Some(tip));
        assert_eq!(held[0].1.parent(9).unwrap(), None);

        store.prune(&key, 7, Some([7; 32])).unwrap();
        store.append(&key, 7, &produced[0]).unwrap();
        assert!(store.append(&key, 7, &produced[1]).is_err());
        store.sync(&key).unwrap();
        drop(store);
        let (store, held) = Blocks::open(dir.path(), &[key]).unwrap();
        assert_eq!(held[0].1.blocks.len(), 1);
        assert_eq!(held[0].1.parent(7).unwrap(), Some([7; 32]));

        store.prune(&key, 8, None).unwrap();
        drop(store);
        let (_, held) = Blocks::open(dir.path(), &[key]).unwrap();
        assert_eq!(held[0].1.parent(7).unwrap(), Some([7; 32]));
        assert_eq!(held[0].1.parent(8).unwrap(), None);
    }
}
