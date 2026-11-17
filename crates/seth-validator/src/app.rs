//! App votes: each validator signs the app hash it reached executing a
//! finalised road, and a quorum of matching votes forms the road's AppQC.
//! As in sei-tendermint, votes are held for every finalised road without an
//! AppQC, however far past the first such road it is, so validators that
//! execute at different speeds still meet on one.

use std::collections::{BTreeMap, HashMap, HashSet};

use seth_p2p::autobahn::{msg_hash, AppProposal, AppQc, Hash, MsgKind, Signature, SignedAppVote};
use seth_p2p::verify::{verify_app_vote, Epoch, Result};

use crate::signature;

/// This validator's vote for the app hash it reached executing `road`. The
/// caller signs only once the executed road is durable.
pub fn vote(seed: &[u8; 32], epoch: u64, road: u64, app_hash: Hash) -> SignedAppVote {
    let msg = AppProposal {
        road_index: Some(road),
        app_hash: Some(app_hash.to_vec()),
        epoch_index: Some(epoch),
    };
    SignedAppVote {
        sig: signature(seed, &msg_hash(MsgKind::AppVote, &msg)),
        msg: Some(msg),
    }
}

#[derive(Default)]
struct Road {
    signers: HashSet<[u8; 32]>,
    by_hash: HashMap<Hash, (u64, Vec<Signature>)>,
}

/// The app votes of one epoch's roads that have no AppQC yet.
pub struct AppVotes {
    epoch: Epoch,
    next: u64,
    roads: BTreeMap<u64, Road>,
}

impl AppVotes {
    /// Collects votes for the roads from `next` on.
    pub fn new(epoch: Epoch, next: u64) -> Self {
        Self {
            next: next.max(epoch.first_road),
            epoch,
            roads: BTreeMap::new(),
        }
    }

    /// The first road without an AppQC.
    pub fn next(&self) -> u64 {
        self.next
    }

    /// Counts a vote for a finalised road, returning the AppQC it completes.
    /// Each validator's first vote for a road counts; votes for roads with an
    /// AppQC are dropped.
    pub fn push(&mut self, v: &SignedAppVote) -> Result<Option<AppQc>> {
        let (signer, vote) = verify_app_vote(v, &self.epoch)?;
        let road = vote.road_index.unwrap();
        if road < self.next {
            return Ok(None);
        }
        let r = self.roads.entry(road).or_default();
        if !r.signers.insert(signer) {
            return Ok(None);
        }
        let c = &self.epoch.committee;
        let (weight, sigs) = r
            .by_hash
            .entry(msg_hash(MsgKind::AppVote, &vote))
            .or_default();
        *weight += c.member(&signer).unwrap().weight;
        sigs.push(v.sig.clone().unwrap());
        if *weight < c.quorum() {
            return Ok(None);
        }
        let qc = AppQc {
            vote: Some(vote),
            sigs: std::mem::take(sigs),
        };
        self.prune(road + 1);
        Ok(Some(qc))
    }

    /// Drops the votes for roads before `next`, which have an AppQC.
    pub fn prune(&mut self, next: u64) {
        self.next = self.next.max(next);
        self.roads = self.roads.split_off(&self.next);
    }
}

#[cfg(test)]
mod tests {
    use seth_p2p::ed25519;
    use seth_p2p::verify::{verify_app_qc, Committee, Member};

    use super::*;

    fn epoch(seeds: &[[u8; 32]]) -> Epoch {
        let members = seeds.iter().map(|s| Member {
            key: ed25519::public(s),
            joined: 0,
            weight: 1,
        });
        Epoch {
            index: 2,
            first_road: 5,
            next_road: 100,
            committee: Committee::new(members.collect()).unwrap(),
        }
    }

    #[test]
    fn a_quorum_of_matching_votes_forms_an_app_qc() {
        let seeds: Vec<[u8; 32]> = (1..=4u8).map(|i| [i; 32]).collect();
        let mut votes = AppVotes::new(epoch(&seeds), 0);
        let (good, bad) = ([7; 32], [8; 32]);
        assert_eq!(votes.push(&vote(&seeds[0], 2, 6, good)).unwrap(), None);
        assert_eq!(votes.push(&vote(&seeds[0], 2, 6, good)).unwrap(), None);
        assert_eq!(votes.push(&vote(&seeds[1], 2, 6, bad)).unwrap(), None);
        assert_eq!(votes.push(&vote(&seeds[2], 2, 6, good)).unwrap(), None);
        assert!(votes.push(&vote(&seeds[3], 2, 4, good)).is_err());
        assert!(votes.push(&vote(&[9; 32], 2, 6, good)).is_err());
        let qc = votes.push(&vote(&seeds[3], 2, 6, good)).unwrap().unwrap();
        let p = verify_app_qc(&qc, &epoch(&seeds)).unwrap();
        assert_eq!((p.road_index, p.app_hash), (Some(6), Some(good.to_vec())));
        assert_eq!(votes.next(), 7);
        assert_eq!(votes.push(&vote(&seeds[1], 2, 6, good)).unwrap(), None);
    }

    #[test]
    fn votes_count_far_past_the_first_road_without_an_app_qc() {
        let seeds: Vec<[u8; 32]> = (1..=4u8).map(|i| [i; 32]).collect();
        let mut votes = AppVotes::new(epoch(&seeds), 0);
        let hash = [7; 32];
        assert_eq!(votes.push(&vote(&seeds[0], 2, 95, hash)).unwrap(), None);
        assert_eq!(votes.push(&vote(&seeds[1], 2, 95, hash)).unwrap(), None);
        assert!(votes.push(&vote(&seeds[2], 2, 95, hash)).unwrap().is_some());
        assert_eq!(votes.next(), 96);
    }
}
