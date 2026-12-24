//! App votes: each validator signs the app hash it reached executing a
//! finalised road, and a quorum of matching votes forms the road's AppQC.
//! As in sei-tendermint, every finalised road gets an AppQC of its own, and
//! votes are held for every road without one, however far past the first such
//! road it is, so validators that execute at different speeds still meet on
//! each.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use axion_p2p::autobahn::{msg_hash, AppProposal, AppQc, Hash, MsgKind, Signature, SignedAppVote};
use axion_p2p::verify::{verify_app_vote, Epoch, Result};

use crate::signature;

/// Roads one validator's votes are held for: twice as many as an executor
/// runs past its last AppQC, so an honest validator never reaches it.
/// Tests scale it down so an outage past it fits in one.
pub(crate) const MAX_HELD: usize = if cfg!(test) { 128 } else { 4096 };

/// This validator's vote for the app hash it reached executing `road`. The
/// caller signs only once the executed road is durable.
pub fn vote(
    seed: &[u8; 32],
    chain_id: u64,
    epoch: u64,
    road: u64,
    app_hash: Hash,
) -> SignedAppVote {
    let msg = AppProposal {
        road_index: Some(road),
        app_hash: Some(app_hash.to_vec()),
        epoch_index: Some(epoch),
        chain_id: Some(chain_id),
    };
    SignedAppVote {
        sig: signature(epoch, seed, &msg_hash(MsgKind::AppVote, &msg)),
        msg: Some(msg),
    }
}

#[derive(Default)]
struct Road {
    signers: HashSet<[u8; 32]>,
    by_hash: HashMap<Hash, Tally>,
    /// Whether the road has an AppQC, after which it holds no votes.
    formed: bool,
}

/// The votes for one app hash of a road.
struct Tally {
    vote: AppProposal,
    weight: u64,
    sigs: Vec<Signature>,
}

/// The app votes of one epoch's roads that have no AppQC yet, and of the
/// previous epoch's last roads while they have none.
pub struct AppVotes {
    epoch: Epoch,
    prev: Option<Epoch>,
    next: u64,
    /// The first road not finalised here.
    finalised: u64,
    roads: BTreeMap<u64, Road>,
    /// How many of `roads` each validator has a vote in.
    held: HashMap<[u8; 32], usize>,
    /// Votes for the next epoch, at most [`MAX_HELD`], counted once it begins.
    ahead: VecDeque<SignedAppVote>,
}

impl AppVotes {
    /// Collects votes for the roads from `next` on, where the roads before
    /// `finalised` are finalised.
    pub fn new(epoch: Epoch, next: u64, finalised: u64) -> Self {
        Self {
            next: next.max(epoch.first_road),
            epoch,
            prev: None,
            finalised,
            roads: BTreeMap::new(),
            held: HashMap::new(),
            ahead: VecDeque::new(),
        }
    }

    /// The votes held for the next epoch.
    pub fn into_ahead(self) -> VecDeque<SignedAppVote> {
        self.ahead
    }

    /// Moves to `epoch`, returning the votes held for it. The current epoch's
    /// roads without an AppQC keep their votes if `epoch` directly follows it;
    /// any earlier road's are dropped.
    pub fn enter(&mut self, epoch: Epoch) -> VecDeque<SignedAppVote> {
        let old = std::mem::replace(&mut self.epoch, epoch);
        let follows = old.index + 1 == self.epoch.index && self.next < old.next_road;
        self.prune(if follows {
            old.first_road
        } else {
            self.epoch.first_road
        });
        self.prev = follows.then_some(old);
        std::mem::take(&mut self.ahead)
    }

    /// The epoch of `road`.
    fn epoch_of(&self, road: u64) -> &Epoch {
        match &self.prev {
            Some(p) if road < p.next_road => p,
            _ => &self.epoch,
        }
    }

    /// The first road without an AppQC.
    pub fn next(&self) -> u64 {
        self.next
    }

    /// Counts a vote, returning the AppQC it completes if its road is
    /// finalised. Each validator's first vote for a road counts, for at most
    /// [`MAX_HELD`] roads at once; votes for roads with an AppQC are dropped,
    /// and votes for the next epoch are held until it begins.
    pub fn push(&mut self, v: &SignedAppVote) -> Result<Option<AppQc>> {
        self.push_signed(v, None)
    }

    /// Counts a vote as [`Self::push`] does. `checked`, when given, is what
    /// verifying `v`'s signature against the current epoch's committee found.
    pub fn push_signed(
        &mut self,
        v: &SignedAppVote,
        checked: Option<Result<([u8; 32], AppProposal)>>,
    ) -> Result<Option<AppQc>> {
        let epoch = v.msg.as_ref().and_then(|m| m.epoch_index);
        if epoch == Some(self.epoch.index + 1) {
            if self.ahead.len() < MAX_HELD {
                self.ahead.push_back(v.clone());
            }
            return Ok(None);
        }
        let (ep, checked) = match &self.prev {
            Some(p) if epoch == Some(p.index) => (p, None),
            _ => (&self.epoch, checked),
        };
        let (signer, vote) = match checked {
            Some(Ok((signer, vote))) if ep.committee.member(&signer).is_some() => {
                ep.check(vote.epoch_index.unwrap(), vote.road_index.unwrap())?;
                (signer, vote)
            }
            Some(Err(e)) => return Err(e),
            _ => verify_app_vote(v, ep)?,
        };
        let weight = ep.committee.member(&signer).unwrap().weight;
        let road = vote.road_index.unwrap();
        let held = self.held.entry(signer).or_default();
        let voted = self
            .roads
            .get(&road)
            .is_some_and(|r| r.formed || r.signers.contains(&signer));
        if road < self.next || voted || *held >= MAX_HELD {
            return Ok(None);
        }
        *held += 1;
        let r = self.roads.entry(road).or_default();
        r.signers.insert(signer);
        let t = r
            .by_hash
            .entry(msg_hash(MsgKind::AppVote, &vote))
            .or_insert_with(|| Tally {
                vote,
                weight: 0,
                sigs: Vec::new(),
            });
        t.weight += weight;
        t.sigs.push(v.sig.clone().unwrap());
        if road >= self.finalised {
            return Ok(None);
        }
        Ok(self.app_qc(road))
    }

    /// Records that the roads before `finalised` are finalised, returning in
    /// road order the AppQCs their held votes complete.
    pub fn finalise(&mut self, finalised: u64) -> Vec<AppQc> {
        let from = self.finalised.max(self.next);
        self.finalised = self.finalised.max(finalised);
        let roads: Vec<u64> = self
            .roads
            .range(from..self.finalised.max(from))
            .map(|(r, _)| *r)
            .collect();
        roads.into_iter().filter_map(|r| self.app_qc(r)).collect()
    }

    /// The AppQC `road`'s votes complete, if any.
    fn app_qc(&mut self, road: u64) -> Option<AppQc> {
        let quorum = self.epoch_of(road).committee.quorum();
        let r = self.roads.get_mut(&road)?;
        let t = r.by_hash.values_mut().find(|t| t.weight >= quorum)?;
        let qc = AppQc {
            vote: Some(t.vote.clone()),
            sigs: std::mem::take(&mut t.sigs),
        };
        self.settle(road);
        Some(qc)
    }

    /// Records that `road` has an AppQC, dropping its votes. A road
    /// [`MAX_HELD`] or more roads before it that has none is given up on.
    pub fn settle(&mut self, road: u64) {
        if road < self.next {
            return;
        }
        let floor = (road + 1).saturating_sub(MAX_HELD as u64);
        if floor > self.next {
            tracing::warn!(
                from = self.next,
                to = floor,
                "moving past roads without an AppQC"
            );
            self.prune(floor);
        }
        let done = Road {
            formed: true,
            ..Road::default()
        };
        let r = std::mem::replace(self.roads.entry(road).or_default(), done);
        self.release(r);
        while let Some(e) = self.roads.first_entry() {
            if *e.key() != self.next || !e.get().formed {
                break;
            }
            e.remove();
            self.next += 1;
        }
    }

    /// Drops the votes for roads before `next`, which have an AppQC.
    pub fn prune(&mut self, next: u64) {
        self.next = self.next.max(next);
        let kept = self.roads.split_off(&self.next);
        for r in std::mem::replace(&mut self.roads, kept).into_values() {
            self.release(r);
        }
    }

    /// Frees the vote counts `r` holds against its signers.
    fn release(&mut self, r: Road) {
        for s in r.signers {
            if let Some(h) = self.held.get_mut(&s) {
                *h -= 1;
            }
        }
    }

    #[cfg(test)]
    pub fn signers(&self, road: u64) -> usize {
        self.roads.get(&road).map_or(0, |r| r.signers.len())
    }
}

#[cfg(test)]
mod tests {
    use axion_p2p::ed25519;
    use axion_p2p::verify::{verify_app_qc, Committee, Member};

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
            committee: Committee::new(713715, members.collect()).unwrap(),
        }
    }

    /// Epoch 2 is followed by epochs of 100 roads each.
    fn later(seeds: &[[u8; 32]], index: u64) -> Epoch {
        let first_road = (index - 2) * 100;
        Epoch {
            index,
            first_road,
            next_road: first_road + 100,
            ..epoch(seeds)
        }
    }

    fn vote(seed: &[u8; 32], epoch: u64, road: u64, app_hash: Hash) -> SignedAppVote {
        super::vote(seed, 713715, epoch, road, app_hash)
    }

    #[test]
    fn roads_finalised_by_entering_an_epoch_get_app_qcs() {
        let seeds: Vec<[u8; 32]> = (1..=4u8).map(|i| [i; 32]).collect();
        let mut votes = AppVotes::new(epoch(&seeds), 0, 50);
        for s in &seeds[..3] {
            assert_eq!(votes.push(&vote(s, 2, 60, [7; 32])).unwrap(), None);
        }
        assert!(votes.enter(later(&seeds, 3)).is_empty());
        let qcs = votes.finalise(100);
        assert_eq!(qcs.len(), 1);
        assert_eq!(qcs[0].vote.as_ref().unwrap().road_index, Some(60));
    }

    #[test]
    fn entering_two_epochs_on_drops_the_first_s_votes() {
        let seeds: Vec<[u8; 32]> = (1..=4u8).map(|i| [i; 32]).collect();
        let mut votes = AppVotes::new(epoch(&seeds), 0, 100);
        for s in &seeds[..2] {
            assert_eq!(votes.push(&vote(s, 2, 60, [7; 32])).unwrap(), None);
        }
        votes.enter(later(&seeds, 3));
        assert_eq!(votes.signers(60), 2);
        votes.enter(later(&seeds, 4));
        assert_eq!((votes.next(), votes.signers(60)), (100, 0));
    }

    #[test]
    fn signed_votes_are_still_checked_against_the_epoch() {
        let seeds: Vec<[u8; 32]> = (1..=4u8).map(|i| [i; 32]).collect();
        let mut votes = AppVotes::new(epoch(&seeds), 0, u64::MAX);
        let unsigned = |seed: &[u8; 32], road| {
            let mut v = vote(seed, 2, road, [7; 32]);
            v.sig.as_mut().unwrap().sig = Some(vec![0; 64]);
            v
        };
        let signed = |seed: &[u8; 32], road| {
            let v = vote(seed, 2, road, [7; 32]);
            Some(Ok((ed25519::public(seed), v.msg.unwrap())))
        };
        let v = unsigned(&seeds[0], 6);
        assert_eq!(votes.push_signed(&v, signed(&seeds[0], 6)).unwrap(), None);
        assert_eq!(votes.signers(6), 1);
        let v = unsigned(&seeds[1], 4);
        assert!(votes.push_signed(&v, signed(&seeds[1], 4)).is_err());
        let v = unsigned(&[9; 32], 6);
        assert!(votes.push_signed(&v, signed(&[9; 32], 6)).is_err());
        let refused = Some(verify_app_vote(&unsigned(&seeds[2], 6), &epoch(&seeds)));
        assert!(votes
            .push_signed(&vote(&seeds[2], 2, 6, [7; 32]), refused)
            .is_err());
        assert_eq!(votes.signers(6), 1);
    }

    #[test]
    fn a_quorum_of_matching_votes_forms_an_app_qc() {
        let seeds: Vec<[u8; 32]> = (1..=4u8).map(|i| [i; 32]).collect();
        let mut votes = AppVotes::new(epoch(&seeds), 0, u64::MAX);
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
        assert_eq!(votes.signers(6), 0);
        assert_eq!(votes.push(&vote(&seeds[1], 2, 6, good)).unwrap(), None);
    }

    #[test]
    fn votes_count_far_past_the_first_road_without_an_app_qc() {
        let seeds: Vec<[u8; 32]> = (1..=4u8).map(|i| [i; 32]).collect();
        let mut votes = AppVotes::new(epoch(&seeds), 0, u64::MAX);
        let hash = [7; 32];
        assert_eq!(votes.push(&vote(&seeds[0], 2, 95, hash)).unwrap(), None);
        assert_eq!(votes.push(&vote(&seeds[1], 2, 95, hash)).unwrap(), None);
        assert!(votes.push(&vote(&seeds[2], 2, 95, hash)).unwrap().is_some());
        assert_eq!(votes.next(), 5);
    }

    #[test]
    fn finalising_past_roads_peer_app_qcs_settled() {
        let seeds: Vec<[u8; 32]> = (1..=4u8).map(|i| [i; 32]).collect();
        let mut votes = AppVotes::new(epoch(&seeds), 5, 6);
        for road in 5..8 {
            votes.settle(road);
        }
        assert_eq!(votes.next(), 8);
        assert!(votes.finalise(7).is_empty());
        for s in &seeds[..3] {
            assert_eq!(votes.push(&vote(s, 2, 8, [7; 32])).unwrap(), None);
        }
        let qcs = votes.finalise(9);
        assert_eq!(qcs.len(), 1);
        assert_eq!(qcs[0].vote.as_ref().unwrap().road_index, Some(8));
    }

    #[test]
    fn every_finalised_road_gets_its_own_app_qc() {
        let seeds: Vec<[u8; 32]> = (1..=4u8).map(|i| [i; 32]).collect();
        let mut votes = AppVotes::new(epoch(&seeds), 5, 9);
        let road = |qc: AppQc| qc.vote.unwrap().road_index.unwrap();
        let mut formed = Vec::new();
        for r in [5, 7, 8, 6] {
            for s in &seeds[..3] {
                formed.extend(votes.push(&vote(s, 2, r, [7; 32])).unwrap().map(road));
            }
        }
        assert_eq!((formed, votes.next()), (vec![5, 7, 8, 6], 9));
    }

    #[test]
    fn a_road_is_given_up_on_once_max_held_later_roads_have_app_qcs() {
        let seeds: Vec<[u8; 32]> = (1..=4u8).map(|i| [i; 32]).collect();
        let mut votes = AppVotes::new(epoch(&seeds), 5, 5);
        assert_eq!(votes.push(&vote(&seeds[0], 2, 5, [7; 32])).unwrap(), None);
        let last = 5 + MAX_HELD as u64;
        votes.settle(last - 1);
        assert_eq!((votes.next(), votes.signers(5)), (5, 1));
        votes.settle(last);
        assert_eq!((votes.next(), votes.signers(5)), (6, 0));
    }

    #[test]
    fn finalising_roads_forms_the_app_qc_of_each_in_order() {
        let seeds: Vec<[u8; 32]> = (1..=4u8).map(|i| [i; 32]).collect();
        let mut votes = AppVotes::new(epoch(&seeds), 5, 5);
        for r in [5, 7, 8] {
            for s in &seeds[..3] {
                assert_eq!(votes.push(&vote(s, 2, r, [7; 32])).unwrap(), None);
            }
        }
        let road = |qc: AppQc| qc.vote.unwrap().road_index.unwrap();
        let formed: Vec<u64> = votes.finalise(9).into_iter().map(road).collect();
        assert_eq!((formed, votes.next()), (vec![5, 7, 8], 6));
    }

    #[test]
    fn a_vote_for_a_road_not_finalised_counts_once_it_is() {
        let seeds: Vec<[u8; 32]> = (1..=4u8).map(|i| [i; 32]).collect();
        let mut votes = AppVotes::new(epoch(&seeds), 0, 8);
        let hash = [7; 32];
        for s in &seeds[..3] {
            assert_eq!(votes.push(&vote(s, 2, 9, hash)).unwrap(), None);
        }
        assert_eq!(votes.signers(9), 3);
        assert!(votes.finalise(9).is_empty());
        let qcs = votes.finalise(10);
        assert_eq!(qcs.len(), 1);
        assert_eq!(qcs[0].vote.as_ref().unwrap().road_index, Some(9));
        assert_eq!(votes.signers(9), 0);
    }

    #[test]
    fn a_validator_holds_votes_for_a_bounded_number_of_roads() {
        let seeds: Vec<[u8; 32]> = (1..=4u8).map(|i| [i; 32]).collect();
        let long = Epoch {
            next_road: u64::MAX,
            ..epoch(&seeds)
        };
        let mut votes = AppVotes::new(long, 0, 0);
        let last = 5 + MAX_HELD as u64;
        for road in 5..=last {
            votes.push(&vote(&seeds[0], 2, road, [7; 32])).unwrap();
        }
        assert_eq!((votes.signers(last - 1), votes.signers(last)), (1, 0));
        votes.prune(6);
        votes.push(&vote(&seeds[0], 2, last, [7; 32])).unwrap();
        assert_eq!(votes.signers(last), 1);
    }

    #[test]
    fn a_vote_for_the_next_epoch_is_held_until_it_begins() {
        let seeds: Vec<[u8; 32]> = (1..=4u8).map(|i| [i; 32]).collect();
        let mut votes = AppVotes::new(epoch(&seeds), 0, u64::MAX);
        let v = vote(&seeds[0], 3, 100, [7; 32]);
        assert_eq!(votes.push(&v).unwrap(), None);
        assert_eq!(votes.into_ahead(), [v]);
    }
}
