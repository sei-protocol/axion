//! Tip votes: how a post-quantum committee certifies lane blocks. A member
//! signs one vote naming the highest block it holds on every lane, where a
//! classical member signs a vote for each block, and a proposal carries the
//! members' newest tip votes in place of the signatures of its LaneQCs.
//!
//! A tip vote for block `n` of a lane says its signer holds that block and
//! every block before it: a member takes a lane block only onto its parent.
//! So a lane block is as available as a LaneQC makes it once members of
//! LaneQC weight voted a tip that is the block or chains back to it.

use std::collections::HashMap;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use seth_p2p::autobahn::{BlockHeader, Hash, LaneQc, LaneVote, SignedTipVote, Tip, TipVote};
use seth_p2p::verify::{block_header_hash, tip_vote_hash, Epoch, MAX_TIP_CHAIN};

use crate::consensus::MAX_LANE_RANGE;
use crate::lanes::Lanes;
use crate::signature_at;

#[derive(Default)]
pub struct Tips {
    /// The highest block this member voted for on each lane, with when the
    /// lane's validator joined.
    own: HashMap<[u8; 32], (u64, Tip)>,
    /// The newest tip vote of each member, this one's included.
    votes: HashMap<[u8; 32], SignedTipVote>,
    /// Whether this member holds a block its last vote does not cover.
    pub due: bool,
    /// When this member last voted.
    pub sent: Option<Instant>,
    seq: u64,
}

/// A lane block that tip votes certify, as a LaneQC without signatures, and
/// the headers that chain the votes' tips back to it.
pub struct Cut {
    pub qc: LaneQc,
    pub headers: Vec<BlockHeader>,
}

fn seq(v: &SignedTipVote) -> Option<u64> {
    v.msg.as_ref()?.seq
}

impl Tips {
    /// Has this member's next vote cover the block `header`, which it holds
    /// on `lane`.
    pub fn hold(&mut self, lane: [u8; 32], header: &BlockHeader) {
        let (Some(number), Ok(hash)) = (header.block_number, block_header_hash(header)) else {
            return;
        };
        let joined = header.lane_id.as_ref().and_then(|l| l.joined);
        let held = self.own.get(&lane);
        let held = held.filter(|(j, _)| Some(*j) == joined);
        if held.is_none_or(|(_, tip)| tip.number < Some(number)) {
            let tip = Tip {
                number: Some(number),
                hash: Some(hash.to_vec()),
            };
            self.own.insert(lane, (joined.unwrap_or_default(), tip));
        }
        self.due = true;
    }

    /// This member's vote in `epoch` for what it holds, signed with `seed`
    /// and counted as the newest vote of `key`.
    pub fn vote(&mut self, seed: &[u8; 32], key: [u8; 32], epoch: &Epoch) -> SignedTipVote {
        let vote = self.next(epoch);
        let sig = signature_at(seed, epoch.index, &tip_vote_hash(&vote));
        self.signed(key, vote, sig)
    }

    /// This member's next vote in `epoch` for what it holds, to sign.
    pub fn next(&mut self, epoch: &Epoch) -> TipVote {
        let own = |key: &[u8; 32], joined: u64| {
            let held = self.own.get(key).filter(|(j, _)| *j == joined);
            held.map(|(_, tip)| tip.clone()).unwrap_or_default()
        };
        let members = epoch.committee.members();
        // A clock that steps back still orders this member's votes.
        let now = SystemTime::now().duration_since(UNIX_EPOCH);
        self.seq = (self.seq + 1).max(now.map_or(0, |d| d.as_millis() as u64));
        TipVote {
            epoch_index: Some(epoch.index),
            seq: Some(self.seq),
            tips: members.iter().map(|m| own(&m.key, m.joined)).collect(),
        }
    }

    /// Counts `vote`, signed, as the newest vote of this member, `key`.
    pub fn signed(
        &mut self,
        key: [u8; 32],
        vote: TipVote,
        sig: Option<seth_p2p::autobahn::Signature>,
    ) -> SignedTipVote {
        let signed = SignedTipVote {
            sig,
            msg: Some(vote),
        };
        self.votes.insert(key, signed.clone());
        (self.due, self.sent) = (false, Some(Instant::now()));
        signed
    }

    /// Keeps `vote`, verified to be `signer`'s, if it is its newest.
    pub fn take(&mut self, signer: [u8; 32], vote: &SignedTipVote) {
        let held = self.votes.get(&signer);
        if held.is_none_or(|held| seq(held) < seq(vote)) {
            self.votes.insert(signer, vote.clone());
        }
    }

    /// Drops the votes of an epoch that ended; this member votes again.
    pub fn clear(&mut self) {
        self.votes.clear();
        self.due = true;
    }

    /// The members' votes, for a proposal.
    pub fn votes(&self) -> Vec<SignedTipVote> {
        self.votes.values().cloned().collect()
    }

    /// The block a proposal in `epoch` may extend each lane to: the highest
    /// that members of LaneQC weight voted a tip at or past, as far as a
    /// proposal may take a lane whose first uncommitted block is
    /// `first(lane)`. A vote counts on a lane if its tip is a block of
    /// `lanes`, which hold one chain for each lane.
    pub fn cuts(
        &self,
        epoch: &Epoch,
        lanes: &Lanes,
        first: impl Fn(&[u8; 32]) -> u64,
    ) -> HashMap<[u8; 32], Cut> {
        let c = &epoch.committee;
        let header = |lane: &[u8; 32], n: u64| lanes.block(lane, n)?.msg.as_ref()?.header.as_ref();
        let mut cuts = HashMap::new();
        for (i, m) in c.members().iter().enumerate() {
            let held = |tip: &Tip| {
                let n = tip.number?;
                let h = header(&m.key, n)?;
                let joined = h.lane_id.as_ref().and_then(|l| l.joined) == Some(m.joined);
                let hash: Hash = block_header_hash(h).ok()?;
                (joined && tip.hash.as_deref() == Some(&hash[..])).then_some(n)
            };
            let mut voted: Vec<(u64, u64)> = (self.votes.iter())
                .filter(|(_, v)| v.msg.as_ref().and_then(|v| v.epoch_index) == Some(epoch.index))
                .filter_map(|(signer, v)| {
                    let tip = v.msg.as_ref()?.tips.get(i)?;
                    Some((held(tip)?, c.member(signer)?.weight))
                })
                .collect();
            voted.sort_unstable_by(|a, b| b.cmp(a));
            let mut weight = 0;
            let quorum = voted.iter().find(|(_, w)| {
                weight += w;
                weight > c.faulty()
            });
            let (Some((certified, _)), Some((top, _))) = (quorum, voted.first()) else {
                continue;
            };
            let first = first(&m.key);
            let cut = (*certified).min(first + MAX_LANE_RANGE - 1);
            let Some(cut_header) = header(&m.key, cut).filter(|_| cut >= first) else {
                continue;
            };
            let top = (*top).min(cut + MAX_TIP_CHAIN as u64 - 1);
            let headers: Option<Vec<BlockHeader>> = (cut + 1..=top)
                .map(|n| header(&m.key, n).cloned())
                .collect();
            let qc = LaneQc {
                sigs: Vec::new(),
                vote: Some(LaneVote {
                    epoch_index: Some(epoch.index),
                    header: Some(cut_header.clone()),
                }),
            };
            if let Some(headers) = headers {
                cuts.insert(m.key, Cut { qc, headers });
            }
        }
        cuts
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use seth_p2p::autobahn::{LaneId, Payload, PublicKey, Timestamp};
    use seth_p2p::ed25519;
    use seth_p2p::verify::{Committee, Member};

    const SEEDS: [[u8; 32]; 4] = [[1; 32], [2; 32], [3; 32], [4; 32]];

    fn lanes(seed: [u8; 32]) -> Lanes {
        let id = |seed: &[u8; 32]| LaneId {
            validator: Some(PublicKey {
                ed25519: Some(ed25519::public(seed).to_vec()),
            }),
            joined: Some(0),
        };
        Lanes::new(seed, SEEDS.iter().map(|seed| (id(seed), 0))).unwrap()
    }

    #[test]
    fn a_lane_is_cut_at_the_highest_block_a_lane_quorum_voted_to() {
        let keys = SEEDS.map(|seed| ed25519::public(&seed));
        let member = |key| Member {
            key,
            joined: 0,
            weight: 1,
        };
        let epoch = Epoch {
            index: 3,
            first_road: 0,
            next_road: 100,
            committee: Committee::new(keys.map(member).to_vec()).unwrap(),
        };
        // The first member's lane has 14 blocks; its peers hold 14, 12, 5
        // and none of them.
        let mut held = SEEDS.map(lanes);
        let payload = || Payload {
            created_at: Some(Timestamp {
                seconds: Some(1),
                nanos: Some(0),
            }),
            txs: vec![vec![1]],
            total_gas_wanted: Some(21_000),
            total_gas_estimated: Some(21_000),
        };
        let blocks: Vec<_> = (0..14)
            .map(|_| held[0].produce(payload()).unwrap())
            .collect();
        let mut tips = SEEDS.map(|_| Tips::default());
        for (i, holds) in [14, 12, 5, 0].into_iter().enumerate() {
            for block in &blocks[..holds] {
                if i > 0 {
                    held[i].push(block.clone()).unwrap();
                }
                tips[i].hold(
                    keys[0],
                    block.msg.as_ref().unwrap().header.as_ref().unwrap(),
                );
            }
        }
        let votes: Vec<_> = (0..4)
            .map(|i| tips[i].vote(&SEEDS[i], keys[i], &epoch))
            .collect();
        assert!(!tips[0].due);
        let number = |h: &BlockHeader| h.block_number.unwrap();

        // The proposer holds all 14. Faulty + 1 is 2 of 4, so the block two
        // members voted to is number 11, the twelfth; a proposal takes at
        // most MAX_LANE_RANGE blocks from the lane's first.
        let mut proposer = Tips::default();
        for (key, vote) in keys.iter().zip(&votes) {
            proposer.take(*key, vote);
        }
        let cuts = proposer.cuts(&epoch, &held[0], |_| 4);
        assert_eq!(cuts.len(), 1);
        let cut = &cuts[&keys[0]];
        assert_eq!(cut.qc.header().map(number), Some(11));
        assert!(cut.qc.sigs.is_empty());
        let chained: Vec<u64> = cut.headers.iter().map(number).collect();
        assert_eq!(chained, [12, 13], "headers chain the highest tip back");
        let capped = proposer.cuts(&epoch, &held[0], |_| 0);
        assert_eq!(
            capped[&keys[0]].qc.header().map(number),
            Some(MAX_LANE_RANGE - 1)
        );
        assert_eq!(capped[&keys[0]].headers.len(), 14 - MAX_LANE_RANGE as usize);

        // One vote is below the lane quorum, and a lane whose blocks to the
        // cut are committed already gives none.
        let mut alone = Tips::default();
        alone.take(keys[0], &votes[0]);
        assert!(alone.cuts(&epoch, &held[0], |_| 0).is_empty());
        assert!(proposer.cuts(&epoch, &held[0], |_| 12).is_empty());

        // A member that holds only five blocks counts the votes it can
        // check: its own and no other's tip is a block it holds.
        assert!(proposer.cuts(&epoch, &held[2], |_| 0).is_empty());

        // An older vote does not replace a newer one, and votes of an
        // epoch that ended are not counted.
        let older = proposer.votes.clone();
        tips[1].hold(
            keys[0],
            blocks[13].msg.as_ref().unwrap().header.as_ref().unwrap(),
        );
        let newer = tips[1].vote(&SEEDS[1], keys[1], &epoch);
        proposer.take(keys[1], &newer);
        proposer.take(keys[1], &older[&keys[1]]);
        assert_eq!(proposer.votes[&keys[1]], newer);
        let next = Epoch {
            index: 4,
            ..epoch.clone()
        };
        assert!(proposer.cuts(&next, &held[0], |_| 0).is_empty());
        proposer.clear();
        assert!(proposer.votes().is_empty() && proposer.due);
    }
}
