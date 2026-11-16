//! The finalised roads a committee member serves to nodes outside the
//! committee: for each recent road, its FullCommitQC, the lane blocks of it
//! the member holds, and its AppQC.

use std::collections::{BTreeMap, VecDeque};

use seth_p2p::autobahn::{AppQc, Block, FullCommitQc};

pub struct Served {
    keep: usize,
    /// By road index, ascending; a road whose headers were not all known is
    /// missing.
    roads: VecDeque<(u64, FullCommitQc, Vec<Option<Block>>)>,
    app_qcs: BTreeMap<u64, AppQc>,
}

impl Served {
    /// Keeps the latest `keep` roads and AppQCs.
    pub fn new(keep: usize) -> Self {
        Self {
            keep,
            roads: VecDeque::new(),
            app_qcs: BTreeMap::new(),
        }
    }

    /// Adds road `index`, finalised after every road held, with its lane
    /// blocks in the order of `qc`'s headers.
    pub fn push_road(&mut self, index: u64, qc: FullCommitQc, blocks: Vec<Option<Block>>) {
        if self.roads.len() == self.keep {
            self.roads.pop_front();
        }
        self.roads.push_back((index, qc, blocks));
    }

    pub fn push_app_qc(&mut self, road: u64, qc: AppQc) {
        self.app_qcs.insert(road, qc);
        if self.app_qcs.len() > self.keep {
            self.app_qcs.pop_first();
        }
    }

    /// The FullCommitQC of road `next`, or of the first later road held.
    pub fn full_commit_qc(&self, next: u64) -> Option<&FullCommitQc> {
        let i = self.roads.partition_point(|(r, ..)| *r < next);
        self.roads.get(i).map(|(_, qc, _)| qc)
    }

    /// The AppQC of road `next`, or of the first later road held.
    pub fn app_qc(&self, next: u64) -> Option<&AppQc> {
        self.app_qcs.range(next..).next().map(|(_, qc)| qc)
    }

    /// The lane block at `offset` among road `index`'s headers, if held.
    pub fn block(&self, index: u64, offset: u64) -> Option<&Block> {
        let i = self.roads.partition_point(|(r, ..)| *r < index);
        let (_, _, blocks) = self.roads.get(i).filter(|(r, ..)| *r == index)?;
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
        let mut s = Served::new(2);
        for (road, blocks) in [(1, vec![Some(block(0))]), (3, vec![None, Some(block(1))])] {
            s.push_road(road, FullCommitQc::default(), blocks);
            s.push_app_qc(road, app_qc(road));
        }
        assert!(s.full_commit_qc(2).is_some());
        assert_eq!(s.block(1, 0), Some(&block(0)));
        assert_eq!(s.block(2, 0), None);
        assert_eq!(s.block(3, 0), None);
        assert_eq!(s.block(3, 1), Some(&block(1)));
        assert_eq!(s.app_qc(2), Some(&app_qc(3)));

        s.push_road(4, FullCommitQc::default(), Vec::new());
        s.push_app_qc(4, app_qc(4));
        assert_eq!(s.block(1, 0), None);
        assert_eq!(s.app_qc(0), Some(&app_qc(3)));
        assert!(s.full_commit_qc(5).is_none());
    }
}
