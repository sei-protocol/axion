//! The lane blocks a committee member holds, on disk: one [`Log`] a lane,
//! indexed by block number, as sei-tendermint keeps its block WAL. A member
//! votes for a block, or sends its own, only once the block is synced here.
//! Next to each log, a [`Slot`] saves the header hash of the lane's block
//! `first - 1` once the log no longer holds that block.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Error, ErrorKind, Result};
use std::path::{Path, PathBuf};

use prost::Message;
use seth_p2p::autobahn::{Block, BlockHeader, Hash, Signature, SignedBlock};
use seth_p2p::giga;
use seth_p2p::verify::block_header_hash;
use seth_wal::{Log, Slot, Syncer};

use crate::lanes::header;

#[cfg(not(test))]
const SEGMENT_SIZE: u64 = 64 << 20;
/// Small enough that lane appends in tests roll segments.
#[cfg(test)]
const SEGMENT_SIZE: u64 = 4 << 10;
const PARENT: &str = "parent";

pub struct Blocks {
    dir: PathBuf,
    lanes: HashMap<[u8; 32], Lane>,
}

struct Lane {
    joined: u64,
    log: Log,
    parent: Slot,
    /// The `first` and parent hash the slot holds.
    saved: Option<(u64, Hash)>,
}

/// What a lane held on disk at opening.
#[derive(Debug, PartialEq)]
pub struct Stored {
    /// The lane's blocks, in block-number order.
    pub blocks: Vec<giga::LaneProposal>,
    /// A `first` and the header hash of the lane's block `first - 1`.
    pub parent: Option<(u64, Hash)>,
}

#[derive(Clone, PartialEq, Message)]
struct LaneRecord {
    #[prost(message, optional, tag = "1")]
    msg: Option<Block>,
    #[prost(message, optional, tag = "2")]
    sig: Option<Signature>,
    #[prost(message, repeated, tag = "101")]
    later: Vec<BlockHeader>,
}

impl From<LaneRecord> for giga::LaneProposal {
    fn from(record: LaneRecord) -> Self {
        Self {
            lane_proposal: Some(SignedBlock {
                msg: record.msg,
                sig: record.sig,
            }),
            later: record.later,
        }
    }
}

fn encode_record(proposal: &giga::LaneProposal) -> Vec<u8> {
    let signed = proposal.lane_proposal.as_ref();
    let mut buf = Vec::with_capacity(
        signed.map_or(0, |b| b.encoded_len())
            + prost::encoding::message::encoded_len_repeated(101, &proposal.later),
    );
    if let Some(signed) = signed {
        signed
            .encode(&mut buf)
            .expect("encoding to a Vec cannot fail");
    }
    for later in &proposal.later {
        prost::encoding::message::encode(101, later, &mut buf);
    }
    buf
}

/// What each lane held at opening.
pub type Held = Vec<([u8; 32], Stored)>;

pub(crate) fn hex(key: &[u8; 32]) -> String {
    key.iter().map(|b| format!("{b:02x}")).collect()
}

/// The directory of the lane that `key` joined in epoch `joined`.
fn lane_dir(key: &[u8; 32], joined: u64) -> String {
    match joined {
        0 => hex(key),
        _ => format!("{}-{joined}", hex(key)),
    }
}

fn invalid_data(e: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> Error {
    Error::new(ErrorKind::InvalidData, e)
}

impl Blocks {
    /// Opens the logs of `lanes`, each a validator key and the epoch its
    /// lane joined, returning what they hold, as [`Blocks::set`] holds them.
    pub fn open(dir: &Path, lanes: &[([u8; 32], u64)]) -> Result<(Self, Held)> {
        fs::create_dir_all(dir)?;
        let mut blocks = Self {
            dir: dir.to_owned(),
            lanes: HashMap::new(),
        };
        let held = blocks.add(lanes)?;
        blocks.sweep(lanes)?;
        Ok((blocks, held))
    }

    /// Holds `lanes`. A validator's first lane in `lanes` is opened; a later
    /// one, an earlier joining, keeps its log on disk. Every other log is
    /// removed.
    pub fn set(&mut self, lanes: &[([u8; 32], u64)]) -> Result<()> {
        self.lanes.retain(|key, lane| {
            lanes
                .iter()
                .find(|(k, _)| k == key)
                .is_some_and(|(_, joined)| *joined == lane.joined)
        });
        self.add(lanes)?;
        self.sweep(lanes)
    }

    /// Removes every lane directory that `lanes` does not name.
    fn sweep(&self, lanes: &[([u8; 32], u64)]) -> Result<()> {
        let named: HashSet<_> = lanes
            .iter()
            .map(|(key, joined)| lane_dir(key, *joined))
            .collect();
        for entry in fs::read_dir(&self.dir)? {
            let entry = entry?;
            let name = entry.file_name();
            if entry.file_type()?.is_dir() && !name.to_str().is_some_and(|n| named.contains(n)) {
                fs::remove_dir_all(entry.path())?;
            }
        }
        Ok(())
    }

    /// Opens the first lane of each validator in `lanes` not held.
    fn add(&mut self, lanes: &[([u8; 32], u64)]) -> Result<Held> {
        let mut held = Vec::new();
        for &(key, joined) in lanes {
            if self.lanes.contains_key(&key) {
                continue;
            }
            let lane_dir = self.dir.join(lane_dir(&key, joined));
            fs::create_dir_all(&lane_dir)?;
            let (log, records) = Log::open(&lane_dir, SEGMENT_SIZE)?;
            let (parent, record) = Slot::open(&lane_dir, PARENT)?;
            let saved = record.map(|r| decode_parent(&r)).transpose()?;
            let stored = Stored {
                blocks: records
                    .into_iter()
                    .map(|(_, r)| LaneRecord::decode(&r[..]).map(Into::into))
                    .collect::<std::result::Result<_, _>>()
                    .map_err(invalid_data)?,
                parent: saved,
            };
            held.push((key, stored));
            let lane = Lane {
                joined,
                log,
                parent,
                saved,
            };
            self.lanes.insert(key, lane);
        }
        Ok(held)
    }

    fn lane(&mut self, key: &[u8; 32]) -> Result<&mut Lane> {
        self.lanes
            .get_mut(key)
            .ok_or_else(|| Error::new(ErrorKind::NotFound, "lane not in the committee"))
    }

    /// Appends `proposal`, numbered `number`, to its lane's log. It is durable
    /// once [`Blocks::sync`] returns.
    pub fn append(
        &mut self,
        key: &[u8; 32],
        number: u64,
        proposal: &giga::LaneProposal,
    ) -> Result<()> {
        let log = &mut self.lane(key)?.log;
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
        log.append(number, &encode_record(proposal))
    }

    /// Whether the lane's next append rolls its log to a new segment.
    pub fn rolls_next(&self, key: &[u8; 32]) -> bool {
        self.lanes.get(key).is_some_and(|l| l.log.rolls_next())
    }

    pub fn sync(&mut self, key: &[u8; 32]) -> Result<()> {
        self.lanes.get_mut(key).map_or(Ok(()), |l| l.log.sync())
    }

    /// A handle that syncs the lane's blocks appended so far, without holding
    /// the blocks.
    pub fn syncer(&self, key: &[u8; 32]) -> Option<Syncer> {
        self.lanes.get(key).map(|l| l.log.syncer())
    }

    /// Drops the lane's blocks below `first` that whole segments hold, keeping
    /// the block at `first - 1` so a restart can chain to it. If the log does
    /// not hold that block, `parent`, its header hash, is saved first, so no
    /// crash leaves the lane without it.
    pub fn prune(&mut self, key: &[u8; 32], first: u64, parent: Option<Hash>) -> Result<()> {
        let lane = self.lane(key)?;
        let log = &lane.log;
        let holds_parent = log.first().is_some_and(|f| f < first) && log.next() >= Some(first);
        let save = parent.filter(|h| !holds_parent && *h != Hash::default());
        if let Some(h) = save.filter(|h| lane.saved != Some((first, *h))) {
            lane.parent
                .write(&[&first.to_le_bytes()[..], &h].concat())?;
            lane.saved = Some((first, h));
        }
        let log = &mut lane.log;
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
    /// The number of the first stored block.
    pub fn first(&self) -> Option<u64> {
        header(self.blocks.first()?)?.block_number
    }

    /// The header hash of the lane's block `next - 1`, if a stored block or
    /// the saved parent has it.
    pub fn parent(&self, next: u64) -> Result<Option<Hash>> {
        let header = self
            .blocks
            .iter()
            .filter_map(header)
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
        let (mut store, held) = Blocks::open(dir.path(), &[(key, 0)]).unwrap();
        assert!(held[0].1.blocks.is_empty());
        let mut produced = Vec::new();
        for i in 0..3 {
            let tx = Tx {
                raw: vec![i],
                sender: [i; 20],
                nonce: 0,
                gas_wanted: 21_000,
                gas_estimated: 21_000,
                cost: [0; 32],
                ..Default::default()
            };
            assert!(pool.insert(tx, 0, Default::default()).is_ok());
            let proposal = lanes
                .produce(vec![pool.seal(SystemTime::now())])
                .unwrap()
                .remove(0);
            store.append(&key, i.into(), &proposal).unwrap();
            produced.push(proposal);
        }
        store.sync(&key).unwrap();
        drop(store);

        let (mut store, held) = Blocks::open(dir.path(), &[(key, 0)]).unwrap();
        assert_eq!(held[0].1.blocks, produced);
        let mut restored = Lanes::new(seed, [(id, 0)]).unwrap();
        for b in held.into_iter().flat_map(|(_, l)| l.blocks) {
            assert_eq!(restored.push(b).unwrap(), Pushed::Added);
        }
        assert_eq!(restored.next(&key), Some(3));

        let tip = crate::lanes::header(&produced[2]).unwrap();
        let tip = block_header_hash(tip).unwrap();
        store.prune(&key, 3, Some(tip)).unwrap();
        drop(store);
        let (mut store, held) = Blocks::open(dir.path(), &[(key, 0)]).unwrap();
        assert_eq!(held[0].1.parent, None);
        assert_eq!(held[0].1.parent(3).unwrap(), Some(tip));
        assert_eq!(held[0].1.parent(9).unwrap(), None);

        store.prune(&key, 7, Some([7; 32])).unwrap();
        store.append(&key, 7, &produced[0]).unwrap();
        assert!(store.append(&key, 7, &produced[1]).is_err());
        store.sync(&key).unwrap();
        drop(store);
        let (mut store, held) = Blocks::open(dir.path(), &[(key, 0)]).unwrap();
        assert_eq!(held[0].1.blocks.len(), 1);
        assert_eq!(held[0].1.parent(7).unwrap(), Some([7; 32]));

        store.prune(&key, 8, None).unwrap();
        drop(store);
        let (_, held) = Blocks::open(dir.path(), &[(key, 0)]).unwrap();
        assert_eq!(held[0].1.parent(7).unwrap(), Some([7; 32]));
        assert_eq!(held[0].1.parent(8).unwrap(), None);
    }

    #[test]
    fn a_rejoined_lane_starts_on_a_new_log() {
        let dir = tempfile::tempdir().unwrap();
        let key = [3; 32];
        let (mut store, _) = Blocks::open(dir.path(), &[(key, 0)]).unwrap();
        store
            .append(&key, 0, &proposal(SignedBlock::default()))
            .unwrap();
        store.sync(&key).unwrap();
        store.set(&[(key, 2)]).unwrap();
        assert!(!dir.path().join(hex(&key)).exists());
        store
            .append(&key, 0, &proposal(SignedBlock::default()))
            .unwrap();
        store.set(&[]).unwrap();
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn a_rejoined_lane_keeps_its_old_log_while_named() {
        let dir = tempfile::tempdir().unwrap();
        let key = [3; 32];
        let (mut store, _) = Blocks::open(dir.path(), &[(key, 0)]).unwrap();
        store
            .append(&key, 0, &proposal(SignedBlock::default()))
            .unwrap();
        store.sync(&key).unwrap();
        store.set(&[(key, 2), (key, 0)]).unwrap();
        store
            .append(&key, 0, &proposal(SignedBlock::default()))
            .unwrap();
        store
            .append(&key, 1, &proposal(SignedBlock::default()))
            .unwrap();
        store.sync(&key).unwrap();
        drop(store);
        let (mut store, held) = Blocks::open(dir.path(), &[(key, 2), (key, 0)]).unwrap();
        assert_eq!(held.len(), 1);
        assert_eq!(held[0].1.blocks.len(), 2);
        assert!(dir.path().join(hex(&key)).exists());
        store.set(&[(key, 2)]).unwrap();
        assert!(!dir.path().join(hex(&key)).exists());
    }

    #[test]
    fn opening_removes_the_logs_of_lanes_not_held() {
        let dir = tempfile::tempdir().unwrap();
        let (key, other) = ([3; 32], [4; 32]);
        for lane in [(key, 0), (key, 5), (other, 0)] {
            drop(Blocks::open(dir.path(), &[lane]).unwrap());
        }
        drop(Blocks::open(dir.path(), &[(key, 5)]).unwrap());
        let left: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(left, [lane_dir(&key, 5)]);
    }

    #[test]
    fn lane_records_preserve_classical_bytes_and_round_trip_later_headers() {
        let signed = SignedBlock {
            msg: Some(Block {
                header: Some(BlockHeader {
                    block_number: Some(2),
                    ..Default::default()
                }),
                payload: Some(Default::default()),
            }),
            sig: Some(Signature::default()),
        };
        let classical = proposal(signed.clone());
        assert_eq!(encode_record(&classical), signed.encode_to_vec());
        assert_eq!(
            encode_record(&giga::LaneProposal {
                lane_proposal: None,
                later: Vec::new(),
            }),
            SignedBlock::default().encode_to_vec()
        );

        let batch = giga::LaneProposal {
            lane_proposal: Some(signed),
            later: vec![BlockHeader {
                block_number: Some(3),
                ..Default::default()
            }],
        };
        let signed = batch.lane_proposal.as_ref().unwrap();
        let record = LaneRecord {
            msg: signed.msg.clone(),
            sig: signed.sig.clone(),
            later: batch.later.clone(),
        };
        let encoded = encode_record(&batch);
        assert_eq!(encoded, record.encode_to_vec());
        let restored = LaneRecord::decode(&encoded[..]).unwrap();
        assert_eq!(giga::LaneProposal::from(restored), batch);
    }

    fn proposal(block: SignedBlock) -> giga::LaneProposal {
        giga::LaneProposal {
            lane_proposal: Some(block),
            later: Vec::new(),
        }
    }
}
