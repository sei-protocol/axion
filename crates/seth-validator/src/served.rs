//! The finalised roads a committee member serves to nodes outside the
//! committee: for each recent road, its FullCommitQC, the lane blocks of it
//! the member holds, and its AppQC. Roads are also written to a log, so a
//! restarted member serves the roads it held before.

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::io::{Error, ErrorKind, Result};
use std::path::Path;

use prost::Message;
use seth_p2p::autobahn::{AppQc, Block, FullCommitQc};
use seth_wal::log::Log;

const SEGMENT_SIZE: u64 = 64 << 20;
/// The most AppQCs held.
const KEEP_APP_QCS: usize = 8192;
/// The most roads not served written as empty records before the log is
/// started again instead.
const MAX_SKIPPED: u64 = 1024;

/// A road as the log holds it, with a default block for each one not held.
#[derive(Clone, PartialEq, Message)]
struct Record {
    #[prost(message, optional, tag = "1")]
    qc: Option<FullCommitQc>,
    #[prost(message, repeated, tag = "2")]
    blocks: Vec<Block>,
}

pub struct Served {
    log: Log,
    max_bytes: usize,
    /// The encoded size of the roads held.
    bytes: usize,
    /// By road index, ascending; a road whose headers were not all known is
    /// missing.
    roads: VecDeque<(u64, FullCommitQc, Vec<Option<Block>>, usize)>,
    app_qcs: BTreeMap<u64, AppQc>,
}

impl Served {
    /// Opens the log in `dir` and holds the latest roads it has that encode
    /// to at most `max_bytes`. A log that cannot be read is started again.
    pub fn open(dir: &Path, max_bytes: usize) -> Result<Self> {
        Self::reopen(dir, max_bytes).or_else(|e| {
            eprintln!(
                "warning: dropping the served roads in {}: {e}",
                dir.display()
            );
            fs::remove_dir_all(dir)?;
            Self::reopen(dir, max_bytes)
        })
    }

    fn reopen(dir: &Path, max_bytes: usize) -> Result<Self> {
        let (log, records) = Log::open(dir, SEGMENT_SIZE)?;
        let mut served = Self {
            log,
            max_bytes,
            bytes: 0,
            roads: VecDeque::new(),
            app_qcs: BTreeMap::new(),
        };
        for (index, record) in records.into_iter().filter(|(_, r)| !r.is_empty()) {
            let r =
                Record::decode(&record[..]).map_err(|e| Error::new(ErrorKind::InvalidData, e))?;
            let blocks = r
                .blocks
                .into_iter()
                .map(|b| b.header.is_some().then_some(b));
            served.hold(index, r.qc.unwrap_or_default(), blocks.collect());
        }
        Ok(served)
    }

    /// Adds road `index`, finalised after every road held, with its lane
    /// blocks in the order of `qc`'s headers, and writes it to the log.
    pub fn push_road(
        &mut self,
        index: u64,
        qc: FullCommitQc,
        blocks: Vec<Option<Block>>,
    ) -> Result<()> {
        let record = Record {
            qc: Some(qc),
            blocks: blocks.into_iter().map(Option::unwrap_or_default).collect(),
        };
        let encoded = record.encode_to_vec();
        let blocks = record
            .blocks
            .into_iter()
            .map(|b| b.header.is_some().then_some(b));
        self.hold(index, record.qc.unwrap_or_default(), blocks.collect());
        match self.log.next() {
            // Roads not served are empty records, as the log's indices run on.
            Some(next) if next <= index && index - next <= MAX_SKIPPED => {
                for skipped in next..index {
                    self.log.append(skipped, &[])?;
                }
            }
            Some(_) => self.log.clear()?,
            None => {}
        }
        self.log.append(index, &encoded)?;
        self.log
            .prune(self.roads.front().map_or(index, |(r, ..)| *r))
    }

    fn hold(&mut self, index: u64, qc: FullCommitQc, blocks: Vec<Option<Block>>) {
        let size = qc.encoded_len()
            + blocks
                .iter()
                .flatten()
                .map(Message::encoded_len)
                .sum::<usize>();
        self.bytes += size;
        self.roads.push_back((index, qc, blocks, size));
        while self.bytes > self.max_bytes && self.roads.len() > 1 {
            if let Some((.., size)) = self.roads.pop_front() {
                self.bytes -= size;
            }
        }
    }

    pub fn push_app_qc(&mut self, road: u64, qc: AppQc) {
        self.app_qcs.insert(road, qc);
        if self.app_qcs.len() > KEEP_APP_QCS {
            self.app_qcs.pop_first();
        }
    }

    /// The FullCommitQC of road `next`, or of the first later road held.
    pub fn full_commit_qc(&self, next: u64) -> Option<&FullCommitQc> {
        let i = self.roads.partition_point(|(r, ..)| *r < next);
        self.roads.get(i).map(|(_, qc, ..)| qc)
    }

    /// The AppQC of road `next`, or of the first later road held.
    pub fn app_qc(&self, next: u64) -> Option<&AppQc> {
        self.app_qcs.range(next..).next().map(|(_, qc)| qc)
    }

    /// The lane block at `offset` among road `index`'s headers, if held.
    pub fn block(&self, index: u64, offset: u64) -> Option<&Block> {
        let i = self.roads.partition_point(|(r, ..)| *r < index);
        let (_, _, blocks, _) = self.roads.get(i).filter(|(r, ..)| *r == index)?;
        blocks.get(usize::try_from(offset).ok()?)?.as_ref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use seth_p2p::autobahn::{AppProposal, BlockHeader};

    fn block(n: u64) -> Block {
        Block {
            header: Some(BlockHeader {
                block_number: Some(n),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    fn app_qc(road: u64) -> AppQc {
        AppQc {
            vote: Some(AppProposal {
                road_index: Some(road),
                ..Default::default()
            }),
            sigs: Vec::new(),
        }
    }

    #[test]
    fn serves_the_latest_roads_and_skips_to_the_next_held() {
        let dir = tempfile::tempdir().unwrap();
        let size = block(0).encoded_len();
        let mut s = Served::open(dir.path(), 2 * size).unwrap();
        for (road, blocks) in [(1, vec![Some(block(0))]), (3, vec![None, Some(block(1))])] {
            s.push_road(road, FullCommitQc::default(), blocks).unwrap();
            s.push_app_qc(road, app_qc(road));
        }
        assert!(s.full_commit_qc(2).is_some());
        assert_eq!(s.block(1, 0), Some(&block(0)));
        assert_eq!(s.block(2, 0), None);
        assert_eq!(s.block(3, 0), None);
        assert_eq!(s.block(3, 1), Some(&block(1)));
        assert_eq!(s.app_qc(2), Some(&app_qc(3)));

        s.push_road(4, FullCommitQc::default(), vec![Some(block(2))])
            .unwrap();
        assert_eq!(s.block(1, 0), None);
        assert_eq!(s.block(3, 1), Some(&block(1)));
        assert!(s.full_commit_qc(5).is_none());

        drop(s);
        let s = Served::open(dir.path(), 2 * size).unwrap();
        assert_eq!(s.block(1, 0), None);
        assert_eq!(s.block(3, 0), None);
        assert_eq!(s.block(3, 1), Some(&block(1)));
        assert_eq!(s.block(4, 0), Some(&block(2)));
        assert!(s.full_commit_qc(2).is_some());

        drop(s);
        let (mut log, _) = Log::open(dir.path(), SEGMENT_SIZE).unwrap();
        log.append(5, &[0xff]).unwrap();
        drop(log);
        let s = Served::open(dir.path(), 2 * size).unwrap();
        assert!(s.full_commit_qc(0).is_none());
    }
}
