//! Outbound participation evidence. This cache schedules publication only.
//! The execution layer derives credit from evidence in verified lane payloads.

use super::commits::road_of;
use super::state::State;
use super::{other, Node};
use axion_p2p::autobahn::{
    hash, Consensus as Msg, ConsensusMsg, Hash, SignedAppVote, SignedBlock, SignedCommitVote,
};
use axion_p2p::rewards::{Evidence, MAX_LANE_BYTES, MAX_LANE_RECORDS, MAX_RECORD_BYTES};
use axion_p2p::verify::road_header;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Result;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use tokio::sync::broadcast;

/// The binding is the native genesis hash. A source road r can be credited
/// on roads r+1 through r+grace, inclusive.
#[derive(Clone, Copy)]
pub struct RewardConfig {
    pub domain: Hash,
    pub grace: u64,
}

pub(super) fn check_enabled(block: &SignedBlock, enabled: bool) -> Result<()> {
    if !enabled
        && block
            .msg
            .as_ref()
            .and_then(|b| b.payload.as_ref())
            .is_some_and(|p| !p.reward_evidence.is_empty())
    {
        return Err(other("reward evidence is disabled"));
    }
    Ok(())
}

/// Each signer may attest to an app hash and up to three commit views per
/// road. Signatures are checked before public admission. Duplicates even
/// after sealing consume no more lane capacity.
const MAX_VIEWS: usize = 3;
const MAX_WAITING_RELAY: usize = 256;
// One complete opportunity per signer can wait for relay. A long grace
// period must not let one member occupy the public queue across roads.
const MAX_WAITING_PER_SIGNER: usize = MAX_VIEWS + 1;
type Id = (u64, Hash, Option<u64>);

#[derive(Default)]
struct Votes {
    records: BTreeMap<Id, Vec<u8>>,
    waiting: BTreeSet<Id>,
    // Local scheduling hint only. No signer list participates in scoring.
    certified: BTreeMap<u64, u64>,
}

impl Votes {
    fn expire(&mut self, first: u64) {
        while let Some((&id, _)) = self.records.first_key_value() {
            if id.0 >= first {
                break;
            }
            self.records.remove(&id);
            self.waiting.remove(&id);
            self.certified.remove(&id.0);
        }
    }

    fn enqueue(&mut self, id: Id, bytes: Vec<u8>, limit: usize) -> Result<()> {
        if self.records.contains_key(&id) {
            return Ok(());
        }
        if bytes.len() > MAX_RECORD_BYTES || self.waiting.len() >= limit {
            return Err(other("reward evidence capacity exceeded"));
        }
        let (road, key, view) = id;
        if let Some(view) = view {
            // The QC can arrive before our persister releases the matching
            // vote. Alternate views must leave it a slot across captures,
            // including after one of those alternatives has been packed.
            let reserved = self.certified.get(&road).is_some_and(|&certified| {
                certified != view && !self.records.contains_key(&(road, key, Some(certified)))
            });
            let count = self
                .records
                .range((road, key, Some(0))..=(road, key, Some(u64::MAX)))
                .count();
            if count >= MAX_VIEWS - usize::from(reserved) {
                return Err(other("too many reward views for this signer"));
            }
        }
        self.records.insert(id, bytes);
        self.waiting.insert(id);
        Ok(())
    }

    // Relayers submit one record at a time. Keep the app vote first, then
    // the certified view, even after we have packed our own copy.
    fn for_relay(&self, road: u64, key: Hash) -> Vec<Vec<u8>> {
        let certified = self.certified.get(&road).copied();
        let mut records: Vec<_> = self
            .records
            .range((road, key, None)..=(road, key, Some(u64::MAX)))
            .collect();
        records.sort_by_key(|(id, _)| id.2.is_some() && id.2 != certified);
        records
            .into_iter()
            .map(|(_, bytes)| bytes.clone())
            .collect()
    }

    fn first(&self, next: u64, space: Budget, local: bool) -> Option<Id> {
        if space.records == 0 || space.bytes == 0 {
            return None;
        }
        // Earliest deadline first. Within that road, serve primary votes
        // across all signers before any alternate view. Keep key order for
        // ties and skip records too large for the remaining allocation.
        let mut alternate: Option<Id> = None;
        for &id in &self.waiting {
            let (road, key, view) = id;
            if road >= next || alternate.is_some_and(|a| a.0 != road) {
                break;
            }
            if self.records[&id].len() > space.bytes {
                continue;
            }
            if view.is_none() || view == self.certified.get(&road).copied() {
                return Some(id);
            }
            // Execution may be behind finality. Local alternate views can
            // wait until the app vote has been packed. Relayers may only
            // have a commit, so never require an app vote from them.
            if local
                && self.certified.contains_key(&road)
                && (!self.records.contains_key(&(road, key, None))
                    || self.waiting.contains(&(road, key, None)))
            {
                continue;
            }
            alternate.get_or_insert(id);
        }
        alternate
    }

    fn take(&mut self, next: u64, local: bool, output: &mut Vec<Vec<u8>>, mut space: Budget) {
        while let Some(id) = self.first(next, space, local) {
            let bytes = self.records.get_mut(&id).expect("queued proof");
            space.records -= 1;
            space.bytes -= bytes.len();
            output.push(if local {
                bytes.clone()
            } else {
                std::mem::take(bytes)
            });
            self.waiting.remove(&id);
        }
    }
}

#[derive(Default)]
pub(super) struct Queue {
    own: Votes,
    relay: Votes,
    reserve_local: bool,
    awaiting_certified: bool,
}

/// Execution caps evidence across all blocks from one lane on a road.
/// Charge any uncommitted predecessor that could share this cut, including
/// predecessors restored from disk. A deferred vote stays in the queue.
#[derive(Clone, Copy)]
pub(super) struct Budget {
    records: usize,
    bytes: usize,
}

impl Budget {
    const FULL: Self = Self {
        records: MAX_LANE_RECORDS,
        bytes: MAX_LANE_BYTES,
    };

    pub(super) fn available(st: &State, key: &Hash) -> Self {
        let mut space = Self::FULL;
        let next = st.lanes.next(key).unwrap_or_default();
        let start = next.saturating_sub(st.tally.limits.range() - 1);
        for n in start..next {
            if let Some(payload) = st
                .lanes
                .block(key, n)
                .and_then(|b| b.msg.as_ref())
                .and_then(|b| b.payload.as_ref())
            {
                space = space.after(&payload.reward_evidence);
            }
        }
        space
    }

    fn after(self, records: &[Vec<u8>]) -> Self {
        Self {
            records: self.records.saturating_sub(records.len()),
            bytes: self
                .bytes
                .saturating_sub(records.iter().map(Vec::len).sum()),
        }
    }

    fn local(self) -> Self {
        Self {
            records: self.records.min(MAX_LANE_RECORDS / 2),
            bytes: self.bytes.min(2 * MAX_RECORD_BYTES),
        }
    }

    fn relay(self) -> Self {
        Self {
            records: self.records.saturating_sub(MAX_LANE_RECORDS / 2),
            bytes: self.bytes.saturating_sub(2 * MAX_RECORD_BYTES),
        }
    }
}

impl Queue {
    // A vote may still be in the persister or awaiting execution. Keep
    // the local allocation until both duties have arrived for every open
    // road served by this member. Packed local records remain in records.
    fn reserve_for(&mut self, key: Hash, mut roads: std::ops::Range<u64>) {
        // An alternate commit in the queue does not discharge the duty.
        // Even if the app vote has arrived, keep a lane slot for the
        // certified vote across seals until it arrives or the road expires.
        self.awaiting_certified = self
            .own
            .certified
            .range(roads.clone())
            .any(|(&road, &view)| !self.own.records.contains_key(&(road, key, Some(view))));
        self.reserve_local = self.awaiting_certified
            || (!self.relay.waiting.is_empty()
                && roads.any(|road| {
                    !self.own.records.contains_key(&(road, key, None))
                        || self
                            .own
                            .records
                            .range((road, key, Some(0))..=(road, key, Some(u64::MAX)))
                            .next()
                            .is_none()
                }));
    }

    fn local_space(&self, space: Budget) -> Budget {
        if self.awaiting_certified {
            Budget {
                records: space.records.saturating_sub(1),
                bytes: space.bytes.saturating_sub(MAX_RECORD_BYTES),
            }
        } else {
            space
        }
    }

    fn enqueue_verified(
        &mut self,
        local_key: Hash,
        id: Id,
        bytes: Vec<u8>,
        certified: Option<u64>,
    ) -> Result<()> {
        let votes = if id.1 == local_key {
            self.own.enqueue(id, bytes, usize::MAX)?;
            &mut self.own
        } else {
            self.enqueue_relay(id, bytes)?;
            &mut self.relay
        };
        if let Some(view) = certified {
            votes.certified.insert(id.0, view);
        }
        Ok(())
    }

    fn enqueue_relay(&mut self, id: Id, bytes: Vec<u8>) -> Result<()> {
        // Use the authenticated source key, independent of who submitted
        // the proof. Packing and expiry free space even while the duplicate
        // marker remains. The scan is bounded by MAX_WAITING_RELAY.
        if !self.relay.records.contains_key(&id)
            && self
                .relay
                .waiting
                .iter()
                .filter(|other| other.1 == id.1)
                .count()
                >= MAX_WAITING_PER_SIGNER
        {
            return Err(other("reward relay capacity for this signer exceeded"));
        }
        self.relay.enqueue(id, bytes, MAX_WAITING_RELAY)
    }

    pub(super) fn ready(&self, next: u64, space: Budget) -> bool {
        let public = if self.reserve_local {
            space.relay()
        } else {
            space
        };
        self.own
            .first(next, self.local_space(space), true)
            .is_some()
            || self.relay.first(next, public, false).is_some()
    }

    pub(super) fn pack(&mut self, next: u64, space: Budget) -> Vec<Vec<u8>> {
        // Serve both reservations in deadline order, then offer remaining
        // space to local votes first. A new member with no local votes
        // can relay both duties of a departed member in one block.
        let mut out = Vec::new();
        self.own
            .take(next, true, &mut out, self.local_space(space.local()));
        self.relay.take(next, false, &mut out, space.relay());
        let spare = self.local_space(space.after(&out));
        self.own.take(next, true, &mut out, spare);
        if !self.reserve_local {
            let spare = space.after(&out);
            self.relay.take(next, false, &mut out, spare);
        }
        out
    }
}

struct Published {
    out: broadcast::Receiver<Arc<ConsensusMsg>>,
    // A durable vote can precede finality. Keep the latest views until
    // the canonical header is known, including votes outside the local QC.
    waiting: BTreeMap<(u64, u64), SignedCommitVote>,
}

impl Published {
    /// Keep one broadcast backlog while finality is unknown. The three-view
    /// publication limit applies only after we know which view was certified.
    fn finalized(
        &mut self,
        next: u64,
        grace: u64,
        mut lookup: impl FnMut(u64) -> Option<(Hash, u64)>,
    ) -> Vec<(u64, u64, u64, SignedCommitVote)> {
        let pending = self.waiting.split_off(&(next, 0));
        let mut votes = std::mem::replace(&mut self.waiting, pending);
        while self.waiting.len() > super::OUT_CAPACITY {
            self.waiting.pop_first();
        }
        let mut selected = Vec::new();
        while let Some((&(road, _), _)) = votes.last_key_value() {
            if next - road > grace {
                break;
            }
            let mut views = votes.split_off(&(road, 0));
            let Some((expected, certified)) = lookup(road) else {
                continue;
            };
            let preferred = views.remove_entry(&(road, certified));
            let matching = preferred
                .into_iter()
                .chain(views.into_iter().rev())
                .filter(|(_, v)| {
                    v.msg
                        .as_ref()
                        .and_then(|m| m.header.as_ref())
                        .is_some_and(|h| hash(h) == expected)
                });
            for ((_, view), vote) in matching.take(MAX_VIEWS) {
                selected.push((road, view, certified, vote));
            }
        }
        selected
    }
}

pub(super) struct Rewards {
    config: RewardConfig,
    published: Mutex<Published>,
    queue: Mutex<Queue>,
}

impl Rewards {
    pub(super) fn new(config: RewardConfig, out: broadcast::Receiver<Arc<ConsensusMsg>>) -> Self {
        Self {
            config,
            published: Mutex::new(Published {
                out,
                waiting: BTreeMap::new(),
            }),
            queue: Mutex::default(),
        }
    }

    pub(super) fn queue(&self, next: u64) -> MutexGuard<'_, Queue> {
        let mut q = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        let first = next.saturating_sub(self.config.grace);
        q.own.expire(first);
        q.relay.expire(first);
        q
    }

    pub(super) fn lane_queue(&self, st: &State, key: Hash) -> MutexGuard<'_, Queue> {
        let next = st.consensus.index();
        let mut q = self.queue(next);
        let mut first = next.saturating_sub(self.config.grace);
        // Grace is shorter than an epoch. A lane joining in this epoch
        // has no duties for the retiring committee.
        if st
            .epoch
            .committee
            .member(&key)
            .is_some_and(|m| m.joined == st.epoch.index)
        {
            first = first.max(st.epoch.first_road);
        }
        q.reserve_for(key, first..next);
        q
    }

    pub(super) fn capture_app(&self, node: &Node, road: u64, vote: &SignedAppVote) {
        let next = node.index();
        if road.abs_diff(next) <= self.config.grace {
            let bytes = Evidence::app(self.config.domain, &node.seed, vote.clone()).to_bytes();
            let _ = self
                .queue(next)
                .own
                .enqueue((road, node.key, None), bytes, usize::MAX);
        }
    }

    /// Only the persister releases these messages, after syncing the
    /// consensus record and previous CommitQCs. Never sign a queued step.
    /// The published lock is acquired before the state lock. Signing runs
    /// outside the state, mempool and evidence queue locks.
    pub(super) fn capture_commits(&self, node: &Node) {
        use broadcast::error::TryRecvError;
        let mut published = self
            .published
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        // Drain at most one backlog, plus the lag notification if the
        // subscriber fell behind. A busy sender cannot extend the loop.
        for _ in 0..published.out.len().min(super::OUT_CAPACITY + 1) {
            let message = match published.out.try_recv() {
                Ok(m) => m,
                Err(TryRecvError::Lagged(_)) => continue,
                Err(_) => break,
            };
            if let Some(Msg::CommitVote(vote)) = &message.t {
                let Some(msg) = vote.msg.as_ref() else {
                    continue;
                };
                let Some(id) = msg
                    .header
                    .as_ref()
                    .and_then(|h| h.index)
                    .zip(msg.view_number)
                else {
                    continue;
                };
                published.waiting.insert(id, vote.clone());
            }
        }
        let next = node.index();
        let finalized = published.finalized(next, self.config.grace, |road| {
            canonical(&node.lock(), road)
        });
        for (road, view, certified, vote) in finalized {
            let bytes = Evidence::commit(self.config.domain, &node.seed, vote).to_bytes();
            let mut q = self.queue(next);
            q.own.certified.insert(road, certified);
            let _ = q
                .own
                .enqueue((road, node.key, Some(view)), bytes, usize::MAX);
        }
    }
}

// A local CommitQC supplies a header for admission and a scheduling hint. The
// signers, view and app hash used for rewards are checked during execution.
fn canonical(st: &State, road: u64) -> Option<(Hash, u64)> {
    let index = st.qcs.binary_search_by_key(&Some(road), road_of).ok()?;
    let vote = st.qcs[index].vote.as_ref()?;
    Some((
        hash(&road_header(vote.header.as_ref()?).ok()?),
        vote.view_number?,
    ))
}

impl Node {
    /// Retrieve this validator's signed evidence for public relay, including
    /// during the grace period after it has left the serving committee.
    pub fn reward_evidence(&self, road: u64) -> Result<Vec<Vec<u8>>> {
        let rewards = self
            .rewards
            .as_ref()
            .ok_or_else(|| other("reward evidence is disabled"))?;
        rewards.capture_commits(self);
        let next = self.index();
        if road >= next || next - road > rewards.config.grace {
            return Err(other("reward road outside evidence window"));
        }
        Ok(rewards.queue(next).own.for_relay(road, self.key))
    }

    /// Any caller may relay a proof. The source committee authenticates it,
    /// even across a committee change. Local admission does not require
    /// knowing the canonical app hash yet.
    pub fn submit_reward_evidence(&self, bytes: Vec<u8>) -> Result<()> {
        let rewards = self
            .rewards
            .as_ref()
            .ok_or_else(|| other("reward evidence is disabled"))?;
        let evidence =
            Evidence::from_bytes(&bytes).ok_or_else(|| other("invalid reward encoding"))?;
        let road = evidence
            .road()
            .ok_or_else(|| other("missing reward road"))?;
        let next = self.index();
        if road >= next || next - road > rewards.config.grace {
            return Err(other("reward road outside evidence window"));
        }
        let epoch = self
            .epochs
            .epoch(road)
            .ok_or_else(|| other("unknown reward epoch"))?;
        let verified = evidence
            .verify(rewards.config.domain, &epoch)
            .ok_or_else(|| other("invalid reward evidence"))?;
        let st = self.lock();
        let next = st.consensus.index();
        if st.epoch.committee.member(&self.key).is_none() {
            return Err(other("no active lane for reward relay"));
        }
        if next.saturating_sub(road) > rewards.config.grace {
            return Err(other("expired reward evidence"));
        }
        let certified = if verified.view.is_some() {
            let (_, view) = canonical(&st, road)
                .filter(|(header, _)| *header == verified.commitment)
                .ok_or_else(|| other("reward vote is for a different road header"))?;
            Some(view)
        } else {
            None
        };
        let id = (road, verified.key, verified.view);
        rewards
            .queue(next)
            .enqueue_verified(self.key, id, bytes, certified)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reward_capture_retains_the_certified_vote_until_finality_across_view_changes() {
        use axion_p2p::autobahn::{CommitVote, RoadBlockHeader};
        let header = RoadBlockHeader {
            chain_id: Some(713715),
            index: Some(42),
            ..Default::default()
        };
        let mut published = Published {
            out: broadcast::channel(1).1,
            waiting: BTreeMap::new(),
        };
        for view in 1..=6 {
            let vote = SignedCommitVote {
                msg: Some(CommitVote {
                    header: Some(header.clone()),
                    view_number: Some(view),
                }),
                sig: None,
            };
            published.waiting.insert((42, view), vote);
            assert!(published.finalized(42, 1, |_| unreachable!()).is_empty());
        }
        let selected = published.finalized(43, 1, |_| Some((hash(&header), 2)));
        assert_eq!(selected.iter().map(|v| v.1).collect::<Vec<_>>(), [2, 6, 5]);
        assert!(published.waiting.is_empty());
    }

    #[test]
    fn duplicate_and_excess_views_cannot_displace_another_signer() {
        let mut votes = Votes::default();
        let limit = MAX_VIEWS + 2;
        for view in 0..MAX_VIEWS as u64 {
            let id = (42, [1; 32], Some(view));
            votes.enqueue(id, vec![1], limit).unwrap();
            votes.enqueue(id, vec![1], limit).unwrap();
        }
        assert!(votes
            .enqueue((42, [1; 32], Some(42)), vec![1], limit)
            .is_err());
        votes.enqueue((42, [1; 32], None), vec![2], limit).unwrap();
        votes
            .enqueue((42, [2; 32], Some(42)), vec![3], limit)
            .unwrap();
        assert_eq!(votes.waiting.len(), limit);
        assert!(votes.enqueue((43, [2; 32], None), vec![1], limit).is_err());
        votes.expire(43);
        votes.enqueue((43, [2; 32], None), vec![1], limit).unwrap();
    }

    #[test]
    fn reward_relay_limits_each_signer_across_roads_until_packed_or_expired() {
        let mut queue = Queue::default();
        let app = |road| (road, [1; 32], None);
        let n = MAX_WAITING_PER_SIGNER as u64;
        for road in 0..n {
            queue.enqueue_relay(app(road), vec![1]).unwrap();
        }
        queue.enqueue_relay(app(0), vec![1]).unwrap();
        assert!(queue.enqueue_relay(app(n), vec![1]).is_err());
        queue.enqueue_relay((n, [2; 32], Some(0)), vec![2]).unwrap();
        assert_eq!(queue.relay.waiting.len(), MAX_WAITING_PER_SIGNER + 1);
        queue.relay.expire(1);
        queue.enqueue_relay(app(n), vec![1]).unwrap();
        assert!(queue.enqueue_relay(app(n + 1), vec![1]).is_err());
        assert!(!queue.pack(n + 1, Budget::FULL).is_empty());
        queue.enqueue_relay(app(n + 1), vec![1]).unwrap();
        let waiting = queue.relay.waiting.len();
        queue.enqueue_relay(app(1), vec![1]).unwrap();
        assert_eq!(queue.relay.waiting.len(), waiting);
    }

    #[test]
    fn reward_relay_leaves_room_for_late_local_votes() {
        let key = [1; 32];
        for bytes in [1, MAX_RECORD_BYTES] {
            for late in [None, Some(3)] {
                let mut queue = Queue::default();
                let early = if late.is_some() { None } else { Some(3) };
                queue
                    .own
                    .enqueue((42, key, early), vec![1; bytes], usize::MAX)
                    .unwrap();
                for i in 2..=9 {
                    queue
                        .enqueue_relay((42, [i; 32], None), vec![i; bytes])
                        .unwrap();
                }
                queue.reserve_for(key, 42..43);
                let records = queue.pack(43, Budget::FULL);
                let space = Budget::FULL.after(&records);
                assert!(!queue.ready(43, space));
                assert!(queue.pack(43, space).is_empty());
                queue
                    .own
                    .enqueue((42, key, late), vec![1; bytes], usize::MAX)
                    .unwrap();
                queue.reserve_for(key, 42..43);
                assert!(queue.ready(43, space));
                let rest = queue.pack(43, space);
                assert_eq!(rest[0], vec![1; bytes]);
                assert!(axion_p2p::rewards::valid_frame(&[records, rest].concat()));
            }
        }
    }

    #[test]
    fn reward_lane_keeps_room_for_a_late_certified_vote_despite_alternates_and_relays() {
        let key = [1; 32];
        for size in [1, MAX_RECORD_BYTES] {
            let mut queue = Queue::default();
            queue
                .enqueue_verified(key, (42, key, None), vec![0; size], None)
                .unwrap();
            let commit = |q: &mut Queue, view: u8| {
                q.enqueue_verified(key, (42, key, Some(view.into())), vec![view; size], Some(5))
            };
            commit(&mut queue, 1).unwrap();
            commit(&mut queue, 2).unwrap();
            for i in 6..14 {
                queue
                    .enqueue_relay((42, [i; 32], None), vec![i; size])
                    .unwrap();
            }
            queue.reserve_for(key, 42..43);
            let first = queue.pack(43, Budget::FULL);
            let space = Budget::FULL.after(&first);
            assert!(space.bytes >= MAX_RECORD_BYTES && space.records >= 1);
            assert!(!queue.ready(43, space));
            assert!(queue.pack(43, space).is_empty());
            commit(&mut queue, 5).unwrap();
            queue.reserve_for(key, 42..43);
            assert!(queue.ready(43, space));
            let last = queue.pack(43, space);
            assert_eq!(last[0], vec![5; size]);
            assert!(axion_p2p::rewards::valid_frame(&[first, last].concat()));
        }
    }

    #[test]
    fn reward_alternates_wait_for_the_local_app_vote() {
        let key = [1; 32];
        for bytes in [1, MAX_RECORD_BYTES] {
            let mut queue = Queue::default();
            for view in [1, 5, 9] {
                queue
                    .enqueue_verified(key, (42, key, Some(view)), vec![view as u8; bytes], Some(5))
                    .unwrap();
            }
            for i in 10..18 {
                queue
                    .enqueue_relay((42, [i; 32], None), vec![i; bytes])
                    .unwrap();
            }
            queue.reserve_for(key, 42..43);
            let first = queue.pack(43, Budget::FULL);
            assert_eq!(first[0][0], 5);
            assert!(first[1..].iter().all(|r| r[0] >= 10));
            let space = Budget::FULL.after(&first);
            assert!(!queue.ready(43, space));
            queue
                .enqueue_verified(key, (42, key, None), vec![0; bytes], None)
                .unwrap();
            queue.reserve_for(key, 42..43);
            let rest = queue.pack(43, space);
            assert_eq!(rest[0][0], 0);
            assert!(axion_p2p::rewards::valid_frame(&[first, rest].concat()));
        }
    }

    #[test]
    fn reward_certified_vote_has_a_slot_even_when_it_arrives_in_a_later_capture() {
        for signer in [[1; 32], [2; 32]] {
            let mut queue = Queue::default();
            let enqueue = |q: &mut Queue, view: u8| {
                q.enqueue_verified(
                    [1; 32],
                    (42, signer, Some(view.into())),
                    vec![view],
                    Some(5),
                )
            };
            enqueue(&mut queue, 9).unwrap();
            enqueue(&mut queue, 8).unwrap();
            assert!(enqueue(&mut queue, 7).is_err());
            let slot = Budget {
                records: 1,
                ..Budget::FULL
            };
            if signer == [1; 32] {
                queue
                    .enqueue_verified(signer, (42, signer, None), vec![0], None)
                    .unwrap();
                assert_eq!(queue.pack(43, slot).concat(), [0]);
            }
            assert_eq!(queue.pack(43, slot).concat(), [8]);
            assert!(enqueue(&mut queue, 6).is_err());
            enqueue(&mut queue, 5).unwrap();
            assert_eq!(queue.pack(43, slot).concat(), [5]);
            assert!(enqueue(&mut queue, 4).is_err());
        }
    }

    #[test]
    fn reward_packing_prefers_the_certified_commit_view_on_the_same_road() {
        let mut queue = Queue::default();
        let key = [1; 32];
        for view in [9, 5, 1] {
            queue
                .own
                .enqueue((42, key, Some(view)), vec![view as u8], usize::MAX)
                .unwrap();
        }
        queue.own.certified.insert(42, 5);
        queue
            .own
            .enqueue((42, key, None), vec![0], usize::MAX)
            .unwrap();
        let space = Budget {
            records: 2,
            ..Budget::FULL
        };
        assert_eq!(queue.own.for_relay(42, key).concat(), [0, 5, 1, 9]);
        assert_eq!(queue.pack(43, space).concat(), [0, 5]);
        assert_eq!(queue.pack(43, space).concat(), [1, 9]);
        assert_eq!(queue.own.for_relay(42, key).concat(), [0, 5, 1, 9]);
        queue.own.expire(43);
        assert!(queue.own.for_relay(42, key).is_empty());
        assert!(queue.own.certified.is_empty());
    }

    #[test]
    fn reward_relay_serves_primary_votes_across_signers_before_alternate_views() {
        let mut queue = Queue::default();
        let successor = [0; 32];
        for signer in 1..=64 {
            for view in [None, Some(1), Some(5), Some(9)] {
                queue
                    .enqueue_verified(
                        successor,
                        (42, [signer; 32], view),
                        vec![signer, view.unwrap_or_default() as u8],
                        view.map(|_| 5),
                    )
                    .unwrap();
            }
        }
        assert_eq!(queue.relay.waiting.len(), MAX_WAITING_RELAY);
        queue.reserve_for(successor, 43..43);
        for first in (1..=64).step_by(4) {
            let expected: Vec<_> = (first..first + 4)
                .flat_map(|signer| [vec![signer, 0], vec![signer, 5]])
                .collect();
            assert_eq!(queue.pack(43, Budget::FULL), expected);
        }
        // An older alternate still has an earlier deadline than a fresh app.
        queue
            .enqueue_relay((43, [99; 32], None), vec![99, 0])
            .unwrap();
        assert!(queue
            .pack(44, Budget::FULL)
            .iter()
            .all(|record| matches!(record[1], 1 | 9)));
    }

    #[test]
    fn reward_relay_uses_the_last_slot_for_the_departed_signers_certified_view() {
        let mut queue = Queue::default();
        let successor = [1; 32];
        let departed = [2; 32];
        for view in [1, 5, 9] {
            queue
                .enqueue_verified(
                    successor,
                    (42, departed, Some(view)),
                    vec![view as u8],
                    Some(5),
                )
                .unwrap();
        }
        queue.reserve_for(successor, 43..43);
        let last = Budget {
            records: 1,
            ..Budget::FULL
        };
        assert!(queue.ready(43, last));
        assert_eq!(queue.pack(43, last), [vec![5]]);
        assert_eq!(queue.pack(43, Budget::FULL).concat(), [1, 9]);
        queue.relay.expire(43);
        assert!(queue.relay.certified.is_empty());
    }

    #[test]
    fn reward_relay_can_send_both_large_votes_at_handover_in_one_road() {
        let mut queue = Queue::default();
        // The successor had no duties on road 42. With grace one, both
        // source votes must fit on road 43, even with a pending block.
        let record = vec![1; MAX_RECORD_BYTES];
        let space = Budget::FULL.after(std::slice::from_ref(&record));
        for view in [None, Some(0)] {
            queue
                .enqueue_relay((42, [2; 32], view), record.clone())
                .unwrap();
        }
        queue.reserve_for([1; 32], 43..43);
        assert!(queue.ready(43, space));
        let records = queue.pack(43, space);
        assert_eq!(records, [record.clone(), record]);
        assert!(axion_p2p::rewards::valid_frame(&records));
        assert!(!queue.ready(43, Budget::FULL));
    }

    #[test]
    fn relay_capacity_and_priority_are_independent_of_local_demand() {
        let mut queue = Queue::default();
        for road in (0..10).rev() {
            queue
                .own
                .enqueue((road, [1; 32], None), vec![road as u8], usize::MAX)
                .unwrap();
            queue
                .enqueue_relay((road, [road as u8 + 2; 32], None), vec![road as u8 + 100])
                .unwrap();
        }
        let records = queue.pack(10, Budget::FULL);
        assert_eq!(records.concat(), [0, 1, 2, 3, 100, 101, 102, 103]);
        let mut queue = Queue::default();
        for road in 0..2 {
            queue
                .own
                .enqueue((road, [1; 32], None), vec![1; MAX_RECORD_BYTES], usize::MAX)
                .unwrap();
            queue
                .enqueue_relay((road, [2; 32], None), vec![2; MAX_RECORD_BYTES])
                .unwrap();
        }
        let records = queue.pack(2, Budget::FULL);
        assert_eq!(records.len(), 3);
        assert_eq!((records[0][0], records[1][0], records[2][0]), (1, 1, 2));
        assert!(axion_p2p::rewards::valid_frame(&records));
        let pending = Budget::FULL.after(&records);
        assert!(!queue.ready(2, pending));
        assert!(queue.pack(2, pending).is_empty());
        assert!(queue.ready(2, Budget::FULL));
        queue.relay.expire(2);
        queue.own.expire(2);
        assert!(!queue.ready(2, Budget::FULL));
    }
}
