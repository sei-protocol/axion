//! The finalised roads a committee member serves to nodes outside the
//! committee: for each recent road, its FullCommitQC, the lane blocks of it
//! the member holds, and its AppQC. Roads are also written to a log, on a
//! thread of its own, so a restarted member serves the roads it held before.

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::io::{Error, ErrorKind, Result};
use std::path::Path;
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::thread::{self, JoinHandle};

use prost::Message;
use seth_p2p::autobahn::{AppQc, Block, FullCommitQc};
use seth_wal::log::Log;

use crate::stats::Actor;

const SEGMENT_SIZE: u64 = 64 << 20;
/// The most AppQCs held of roads no longer held.
const KEEP_APP_QCS: usize = 8192;
/// The most roads not served written as empty records before the log is
/// started again instead.
const MAX_SKIPPED: u64 = 1024;
/// The most roads waiting for the log thread, past which adding a road waits.
const WRITES_AHEAD: usize = 8;

/// A road as the log holds it, with a default block for each one not held.
#[derive(Clone, PartialEq, Message)]
struct Record {
    #[prost(message, optional, tag = "1")]
    qc: Option<FullCommitQc>,
    #[prost(message, repeated, tag = "2")]
    blocks: Vec<Block>,
}

/// A road for the log thread to write.
struct Write {
    index: u64,
    record: Vec<u8>,
    /// The first road still held, before which the log is pruned.
    first: u64,
}

pub struct Served {
    /// Hands roads to the log thread, which ends once this is dropped.
    writes: Option<(SyncSender<Write>, JoinHandle<()>)>,
    /// The index of the road after the last one handed to the log.
    next: Option<u64>,
    max_bytes: usize,
    /// The encoded size of the roads held.
    bytes: usize,
    /// The encoded size of the AppQCs held.
    app_bytes: usize,
    /// By road index, ascending and without a gap.
    roads: VecDeque<(u64, FullCommitQc, Vec<Option<Block>>, usize)>,
    app_qcs: BTreeMap<u64, AppQc>,
    /// The roads before it that have no AppQC here never get one.
    app_floor: u64,
}

impl Served {
    /// Opens the log in `dir` and holds the latest roads it has that, with
    /// their AppQCs, encode to at most `max_bytes`. A log that cannot be
    /// read is started again.
    pub fn open(dir: &Path, max_bytes: usize) -> Result<Self> {
        let (mut served, log) = Self::reopen(dir, max_bytes).or_else(|e| {
            tracing::warn!(dir = %dir.display(), error = %e, "dropping the served roads");
            fs::remove_dir_all(dir)?;
            Self::reopen(dir, max_bytes)
        })?;
        let (tx, rx) = sync_channel(WRITES_AHEAD);
        let thread = thread::Builder::new()
            .name("served-log".into())
            .spawn(move || {
                let _up = Actor::ServedLog.up();
                write_roads(log, &rx)
            })?;
        served.writes = Some((tx, thread));
        Ok(served)
    }

    fn reopen(dir: &Path, max_bytes: usize) -> Result<(Self, Log)> {
        let (log, records) = Log::open(dir, SEGMENT_SIZE)?;
        let mut served = Self {
            writes: None,
            next: log.next(),
            max_bytes,
            bytes: 0,
            app_bytes: 0,
            roads: VecDeque::new(),
            app_qcs: BTreeMap::new(),
            app_floor: 0,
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
        Ok((served, log))
    }

    /// Adds road `index`, finalised after every road held, with its lane
    /// blocks in the order of `qc`'s headers, and hands it to the log thread.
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
        self.next = Some(index + 1);
        let write = Write {
            index,
            record: encoded,
            first: self.roads.front().map_or(index, |(r, ..)| *r),
        };
        match &self.writes {
            Some((tx, _)) if tx.send(write).is_ok() => Ok(()),
            _ => Err(Error::other("the served log thread stopped")),
        }
    }

    /// Holds road `index`, dropping the roads held unless it follows them.
    fn hold(&mut self, index: u64, qc: FullCommitQc, blocks: Vec<Option<Block>>) {
        if self.roads.back().is_some_and(|(r, ..)| *r + 1 != index) {
            self.roads.clear();
            self.bytes = 0;
        }
        let size = qc.encoded_len()
            + blocks
                .iter()
                .flatten()
                .map(Message::encoded_len)
                .sum::<usize>();
        self.bytes += size;
        self.roads.push_back((index, qc, blocks, size));
        while self.bytes + self.app_bytes > self.max_bytes && self.roads.len() > 1 {
            if let Some((.., size)) = self.roads.pop_front() {
                self.bytes -= size;
            }
        }
        self.drop_app_qcs();
    }

    /// The index of the road after the last one handed to the log.
    pub fn next(&self) -> Option<u64> {
        self.next
    }

    /// Adds the AppQC of `road`, held for as long as the road is.
    pub fn push_app_qc(&mut self, road: u64, qc: AppQc) {
        self.app_bytes += qc.encoded_len();
        if let Some(old) = self.app_qcs.insert(road, qc) {
            self.app_bytes -= old.encoded_len();
        }
        self.drop_app_qcs();
    }

    /// Drops the oldest AppQCs of roads before those held past
    /// [`KEEP_APP_QCS`], then the newest past that many more than the roads
    /// held.
    fn drop_app_qcs(&mut self) {
        let first = self.roads.front().map_or(u64::MAX, |(r, ..)| *r);
        while self.app_qcs.len() > KEEP_APP_QCS {
            let Some(e) = self.app_qcs.first_entry().filter(|e| *e.key() < first) else {
                break;
            };
            let (road, qc) = e.remove_entry();
            self.app_bytes -= qc.encoded_len();
            self.skip_app_qcs(road + 1);
        }
        while self.app_qcs.len() > KEEP_APP_QCS + self.roads.len() {
            if let Some((_, qc)) = self.app_qcs.pop_last() {
                self.app_bytes -= qc.encoded_len();
            }
        }
    }

    /// Records that the roads before `road` that have no AppQC here never
    /// will, returning whether that moved past any.
    pub fn skip_app_qcs(&mut self, road: u64) -> bool {
        let moved = road > self.app_floor;
        self.app_floor = self.app_floor.max(road);
        moved
    }

    /// The FullCommitQC of road `next`, or of the first road held if `next`
    /// is before it.
    pub fn full_commit_qc(&self, next: u64) -> Option<&FullCommitQc> {
        let first = self.roads.front()?.0;
        let i = usize::try_from(next.saturating_sub(first)).ok()?;
        self.roads.get(i).map(|(_, qc, ..)| qc)
    }

    /// The AppQC of road `next`, or, if `next` never gets one here, of the
    /// first later road held.
    pub fn app_qc(&self, next: u64) -> Option<&AppQc> {
        if next < self.app_floor {
            return self.app_qcs.range(next..).next().map(|(_, qc)| qc);
        }
        self.app_qcs.get(&next)
    }

    /// The lane block at `offset` among road `index`'s headers, if held.
    pub fn block(&self, index: u64, offset: u64) -> Option<&Block> {
        let i = self.roads.partition_point(|(r, ..)| *r < index);
        let (_, _, blocks, _) = self.roads.get(i).filter(|(r, ..)| *r == index)?;
        blocks.get(usize::try_from(offset).ok()?)?.as_ref()
    }
}

impl Drop for Served {
    /// Waits for the log thread to write the roads handed to it.
    fn drop(&mut self) {
        if let Some((tx, thread)) = self.writes.take() {
            drop(tx);
            let _ = thread.join();
        }
    }
}

/// Writes each road handed over to `log`, until the sender is dropped.
fn write_roads(mut log: Log, writes: &Receiver<Write>) {
    for w in writes {
        if let Err(e) = append(&mut log, &w) {
            tracing::warn!(road = w.index, error = %e, "not written to the served log");
        }
    }
}

fn append(log: &mut Log, w: &Write) -> Result<()> {
    match log.next() {
        // Roads not served are empty records, as the log's indices run on.
        Some(next) if next <= w.index && w.index - next <= MAX_SKIPPED => {
            for skipped in next..w.index {
                log.append(skipped, &[])?;
            }
        }
        Some(_) => log.clear()?,
        None => {}
    }
    log.append(w.index, &w.record)?;
    log.prune(w.first)
}

#[cfg(test)]
mod tests {
    use super::*;
    use seth_p2p::autobahn::{AppProposal, BlockHeader, CommitQc, CommitVote, RoadBlockHeader};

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

    fn qc(road: u64) -> FullCommitQc {
        let header = RoadBlockHeader {
            index: Some(road),
            ..Default::default()
        };
        let vote = CommitVote {
            header: Some(header),
            ..Default::default()
        };
        FullCommitQc {
            qc: Some(CommitQc {
                vote: Some(vote),
                sigs: Vec::new(),
            }),
            headers: Vec::new(),
        }
    }

    #[test]
    fn serves_every_road_from_the_first_held_on() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Served::open(dir.path(), usize::MAX).unwrap();
        for (road, blocks) in [(1, vec![Some(block(0))]), (2, vec![None, Some(block(1))])] {
            s.push_road(road, qc(road), blocks).unwrap();
            s.push_app_qc(road, app_qc(road));
        }
        assert_eq!(s.full_commit_qc(0), Some(&qc(1)));
        assert_eq!(s.full_commit_qc(2), Some(&qc(2)));
        assert_eq!(s.full_commit_qc(3), None);
        assert_eq!(s.block(1, 0), Some(&block(0)));
        assert_eq!(s.block(2, 0), None);
        assert_eq!(s.block(2, 1), Some(&block(1)));
        assert_eq!(s.app_qc(2), Some(&app_qc(2)));
        s.push_app_qc(4, app_qc(4));
        assert_eq!(s.app_qc(3), None);
        assert_eq!(s.app_qc(4), Some(&app_qc(4)));
        s.skip_app_qcs(4);
        assert_eq!(s.app_qc(0), Some(&app_qc(1)));
        assert_eq!(s.app_qc(3), Some(&app_qc(4)));

        // Road 3 is missing, so the roads held start again at road 4.
        s.push_road(4, qc(4), vec![Some(block(2))]).unwrap();
        assert_eq!(s.full_commit_qc(2), Some(&qc(4)));
        assert_eq!(s.block(1, 0), None);

        drop(s);
        let s = Served::open(dir.path(), usize::MAX).unwrap();
        assert_eq!(s.full_commit_qc(0), Some(&qc(4)));
        assert_eq!(s.full_commit_qc(5), None);
        assert_eq!(s.block(4, 0), Some(&block(2)));

        drop(s);
        let (mut log, _) = Log::open(dir.path(), SEGMENT_SIZE).unwrap();
        log.append(5, &[0xff]).unwrap();
        drop(log);
        let s = Served::open(dir.path(), usize::MAX).unwrap();
        assert!(s.full_commit_qc(0).is_none());
    }

    #[test]
    fn keeps_the_app_qc_of_every_road_held() {
        let last = KEEP_APP_QCS as u64 + 2;
        for (max_bytes, oldest) in [(usize::MAX, 1), (1, 3)] {
            let dir = tempfile::tempdir().unwrap();
            let mut s = Served::open(dir.path(), max_bytes).unwrap();
            for road in 1..=last {
                s.push_road(road, qc(road), Vec::new()).unwrap();
                s.push_app_qc(road, app_qc(road));
            }
            assert_eq!(s.app_qc(1), Some(&app_qc(oldest)));
            assert_eq!(s.app_qc(last), Some(&app_qc(last)));
            s.push_road(last + 2, qc(last + 2), Vec::new()).unwrap();
            assert_eq!(s.app_qc(1), Some(&app_qc(3)));
        }

        let dir = tempfile::tempdir().unwrap();
        let mut s = Served::open(dir.path(), usize::MAX).unwrap();
        s.push_road(1, qc(1), Vec::new()).unwrap();
        for road in 1..=last {
            s.push_app_qc(road, app_qc(road));
        }
        assert_eq!(s.app_qcs.len(), KEEP_APP_QCS + 1);
        assert_eq!(s.app_qc(1), Some(&app_qc(1)));
    }

    #[test]
    fn waits_for_a_road_from_its_floor_on_rather_than_serve_a_later_one() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Served::open(dir.path(), usize::MAX).unwrap();
        s.skip_app_qcs(3);
        s.push_app_qc(4, app_qc(4));
        assert_eq!(s.app_qc(2), Some(&app_qc(4)));
        assert_eq!(s.app_qc(3), None);
    }

    #[test]
    fn keeps_the_latest_roads_within_its_budget() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Served::open(dir.path(), 1).unwrap();
        for road in 1..=2 {
            s.push_road(road, qc(road), vec![Some(block(road))])
                .unwrap();
        }
        assert_eq!(s.full_commit_qc(1), Some(&qc(2)));
        assert_eq!(s.block(1, 0), None);
        assert_eq!(s.block(2, 0), Some(&block(2)));
    }
}
