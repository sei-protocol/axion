//! Routes and counts lane and tip votes and tracks the LaneQCs they certify.
//! Lane blocks are appended in state acceptance order and synced before voting.
use super::peers::Checked;
use super::state::State;
use super::tally::Vote;
use super::{lane_of, other, Node};
use crate::blocks::Blocks;
use crate::persister::Point;
use crate::stats::{Signed, Stats};
use axion_p2p::autobahn::{BlockHeader, Hash, LaneQc, SignedBlock, SignedTipVote};
use axion_p2p::giga::LaneVote;
use axion_p2p::hot;
use axion_p2p::verify::{tip_vote_signer, verify_lane_qc, verify_lane_vote};
use axion_wal::Syncer;
use std::io::Result;
use std::time::Instant;

/// Peers' lane votes for the next epoch kept until this member enters it.
const KEEP_EARLY_VOTES: usize = 4096;

/// The header `v` votes for or certifies.
pub(super) fn vote_header(v: &LaneVote) -> Option<&BlockHeader> {
    match &v.lane_qc {
        Some(qc) => qc.header(),
        None => v.lane_vote.as_ref()?.msg.as_ref()?.header.as_ref(),
    }
}

impl Node {
    /// Drops the lane votes counted so far, votes again, in the current
    /// epoch, for every block this member voted for, and counts the peers'
    /// votes kept for this epoch.
    pub(super) fn revote(&self, st: &mut State) {
        st.tally.clear();
        st.tips.clear();
        let index = st.epoch.index;
        st.unsettled.clear();
        st.overdue.clear();
        st.sent_qcs.clear();
        for v in std::mem::take(&mut st.lane_votes) {
            if let Some(header) = vote_header(&v).filter(|_| v.lane_qc.is_none()) {
                let v = st.lanes.vote(header, index);
                self.vote(st, v);
            }
        }
        for v in std::mem::take(&mut st.early_votes) {
            self.count(st, &v, None);
        }
        for (lane, qc) in std::mem::take(&mut st.early_qcs) {
            let n = qc.header().and_then(|h| h.block_number).unwrap_or_default();
            if Self::wants_lane_qc(st, &qc, lane, n) && verify_lane_qc(&qc, &st.epoch).is_ok() {
                st.tally.take(lane, n, &qc);
            }
        }
    }

    /// Whether a LaneQC for block `n` of `lane` is one to verify and keep:
    /// the lane is the current committee's, the block is one votes count
    /// for, and no LaneQC is held for it.
    fn wants_lane_qc(st: &State, qc: &LaneQc, lane: [u8; 32], n: u64) -> bool {
        let joined = qc.header().and_then(|h| h.lane_id.as_ref()?.joined);
        let member = st.epoch.committee.member(&lane);
        member.is_some_and(|m| Some(m.joined) == joined)
            && st.tally.in_window(&lane, n)
            && !st.tally.has_qc(&lane, n)
    }

    /// Keeps a LaneQC of the next epoch until this member enters it: for
    /// each validator of the current committee, the one for the highest
    /// block.
    fn keep_early_qc(st: &mut State, qc: &LaneQc, lane: [u8; 32], n: u64) {
        if st.epoch.committee.member(&lane).is_none() {
            return;
        }
        let number = |qc: &LaneQc| qc.header().and_then(|h| h.block_number).unwrap_or_default();
        if st.early_qcs.get(&lane).is_none_or(|held| number(held) < n) {
            st.early_qcs.insert(lane, qc.clone());
        }
    }

    /// Counts and serves this member's own lane vote.
    pub(super) fn vote(&self, st: &mut State, v: LaneVote) {
        if hot::enabled() {
            if let Some((lane, header)) = vote_header(&v).and_then(|h| Some((lane_of(h)?, h))) {
                st.tips.hold(lane, header);
            }
            // At most one tip vote a tick, however many blocks come.
            if st.tips.sent.is_none_or(|at| at.elapsed() >= self.tick) {
                self.tip_vote(st);
            }
            return;
        }
        self.count(st, &v, None);
        let to = self.owner_alone(st, &v);
        if to.is_some() {
            st.unsettled.push_back((Instant::now(), v.clone()));
        }
        st.lane_votes.push(v.clone());
        let _ = self.lane_votes.send((v, to.map(|(lane, _)| lane)));
    }

    /// The lane and block number of `v` when it goes to the lane's owner
    /// alone, or `None` when it goes to every member.
    pub(super) fn owner_alone(&self, st: &State, v: &LaneVote) -> Option<([u8; 32], u64)> {
        if !self.lane_votes_to_owner || v.lane_qc.is_some() {
            return None;
        }
        let header = vote_header(v)?;
        let at = (lane_of(header)?, header.block_number.unwrap_or_default());
        (!st.overdue.contains(&at)).then_some(at)
    }

    /// For each vote that went to its lane's owner alone a view timeout ago
    /// and whose block is not finalised, sends every member the LaneQC held
    /// for the block, or the vote when none is, and keeps it for members
    /// that connect later. A leader then holds the LaneQC or can form it,
    /// also when the owner sent its LaneQC to only some members. A LaneQC
    /// is sent once, so the votes one LaneQC covers send it once together.
    pub(super) fn send_overdue(&self, st: &mut State) {
        let now = Instant::now();
        while (st.unsettled.front())
            .is_some_and(|(at, _)| now.duration_since(*at) >= self.view_timeout)
        {
            let Some((_, vote)) = st.unsettled.pop_front() else {
                break;
            };
            let Some(header) = vote_header(&vote) else {
                continue;
            };
            let Some(lane) = lane_of(header) else {
                continue;
            };
            let n = header.block_number.unwrap_or_default();
            if st.tally.finalised(&lane, n) {
                continue;
            }
            let Some((at, qc)) = st.tally.qc_from(&lane, n) else {
                st.overdue.insert((lane, n));
                let _ = self.lane_votes.send((vote, None));
                continue;
            };
            let qc = qc.clone();
            self.send_lane_qc(st, lane, at, qc);
        }
    }

    /// Sends every member the LaneQC for block `n` of `lane` and keeps it
    /// for members that connect later, unless it was sent before.
    fn send_lane_qc(&self, st: &mut State, lane: [u8; 32], n: u64, qc: LaneQc) {
        if !st.sent_qcs.insert((lane, n)) {
            return;
        }
        let v = LaneVote {
            lane_vote: None,
            lane_qc: Some(qc),
            tip_vote: None,
        };
        st.lane_votes.push(v.clone());
        let _ = self.lane_votes.send((v, None));
    }

    /// On a post-quantum committee, signs and serves this member's tip vote
    /// if it holds a block its last one does not cover. The newest vote
    /// stands for those before it.
    pub(super) fn tip_vote(&self, st: &mut State) {
        let member = st.epoch.committee.member(&self.key).is_some();
        if !hot::enabled() || !st.tips.due || !member {
            return;
        }
        let v = LaneVote {
            lane_vote: None,
            lane_qc: None,
            tip_vote: Some(st.tips.vote(&self.seed, self.key, &st.epoch)),
        };
        st.lane_votes = vec![v.clone()];
        let _ = self.lane_votes.send((v, None));
    }

    /// Takes a peer's tip vote for the current epoch.
    pub(super) fn take_tip_vote(&self, peer: [u8; 32], v: &SignedTipVote) -> Result<()> {
        let epoch = self.lock().epoch.clone();
        let signed = tip_vote_signer(v, &epoch);
        let mut st = self.lock();
        if st.epoch.index != epoch.index {
            return Ok(());
        }
        match signed {
            Ok(signer) => {
                Stats::bump(&self.stats.lane_votes);
                st.tips.take(signer, v);
            }
            Err(e) if e.is_bad_signature() => self.refuse(&mut st, peer, Signed::LaneVote)?,
            Err(_) => {}
        }
        Ok(())
    }

    /// Counts a lane vote for a committee lane and keeps one for the next
    /// epoch until this member enters it; any other is dropped.
    pub(super) fn count(
        &self,
        st: &mut State,
        v: &LaneVote,
        checked: Option<Checked<([u8; 32], Hash)>>,
    ) {
        let c = &st.epoch.committee;
        let Some(s) = &v.lane_vote else {
            return;
        };
        let Some(vote) = &s.msg else {
            return;
        };
        if vote.epoch_index == Some(st.epoch.index + 1) {
            if st.early_votes.len() == KEEP_EARLY_VOTES {
                st.early_votes.pop_front();
            }
            st.early_votes.push_back(v.clone());
            return;
        }
        let (Some(header), Some(sig)) = (&vote.header, &s.sig) else {
            return;
        };
        let Some(lane) = lane_of(header) else {
            return;
        };
        let joined = header.lane_id.as_ref().and_then(|l| l.joined);
        if c.member(&lane).is_none_or(|m| Some(m.joined) != joined) {
            return;
        }
        let verified = match self.current(checked) {
            Some(Err(_)) => return,
            Some(Ok(k)) if vote.epoch_index == Some(st.epoch.index) => Ok(k),
            _ => verify_lane_vote(s, &st.epoch),
        };
        let Ok((signer, hash)) = verified else {
            return;
        };
        Stats::bump(&self.stats.lane_votes);
        let weight = c.member(&signer).map_or(0, |m| m.weight);
        let vote = Vote { header, sig, vote };
        let send_qc = lane == self.key && self.lane_votes_to_owner;
        let formed = st
            .tally
            .push(lane, signer, weight, c.faulty() + 1, vote, hash);
        if let Some(qc) = formed {
            Stats::bump(&self.stats.lane_qcs);
            let to_send = send_qc.then(|| qc.clone());
            let n = header.block_number.unwrap_or_default();
            if lane == self.key {
                self.record_lane_qc_wait(st, n);
                if let Some(qc) = to_send {
                    self.send_lane_qc(st, lane, n, qc);
                }
            }
        }
    }

    fn record_lane_qc_wait(&self, st: &mut State, n: u64) {
        if let Some((_, made, qced)) = st.produced.iter_mut().find(|(num, _, _)| *num == n) {
            if !*qced {
                *qced = true;
                self.stats.lane_qc_wait.observe(made.elapsed());
            }
        }
    }

    /// Takes the LaneQC a lane's owner formed from the votes sent to it
    /// alone, from any peer and whether or not this member sends its own
    /// votes that way. A member that sent every member its vote for the
    /// block or an earlier one of the lane sends them the LaneQC too, since
    /// its sender may have left others without it.
    pub(super) fn take_lane_qc(&self, peer: [u8; 32], qc: &LaneQc) -> Result<()> {
        let Some(header) = qc.header() else {
            return Ok(());
        };
        let Some(lane) = lane_of(header) else {
            return Ok(());
        };
        let n = header.block_number.unwrap_or_default();
        let epoch = {
            let mut st = self.lock();
            if qc.vote.as_ref().and_then(|v| v.epoch_index) == Some(st.epoch.index + 1) {
                Self::keep_early_qc(&mut st, qc, lane, n);
                return Ok(());
            }
            if !Self::wants_lane_qc(&st, qc, lane, n) {
                return Ok(());
            }
            st.epoch.clone()
        };
        let verified = verify_lane_qc(qc, &epoch);
        let mut st = self.lock();
        if st.epoch.index != epoch.index {
            return Ok(());
        }
        match verified {
            Ok(_) => {
                if st.tally.in_window(&lane, n) && !st.tally.has_qc(&lane, n) {
                    Stats::bump(&self.stats.lane_qcs);
                }
                st.tally.take(lane, n, qc);
                if lane == self.key {
                    self.record_lane_qc_wait(&mut st, n);
                }
                if st.overdue.iter().any(|(l, at)| *l == lane && *at <= n) {
                    self.send_lane_qc(&mut st, lane, n, qc.clone());
                }
            }
            Err(e) if e.is_bad_signature() => self.refuse(&mut st, peer, Signed::LaneVote)?,
            Err(_) => {}
        }
        Ok(())
    }

    /// Writes the held `block` to disk, returning its header and what syncs
    /// it. Both run without the state lock, before `voted` is called.
    pub(super) fn append_lane_block(
        &self,
        blocks: &mut Blocks,
        lane: &[u8; 32],
        block: &SignedBlock,
    ) -> Result<(BlockHeader, Syncer)> {
        if blocks.rolls_next(lane) {
            self.persister.at(Point::LaneRoll)?;
        }
        self.persister.at(Point::LaneAppend)?;
        let header = block
            .msg
            .as_ref()
            .and_then(|b| b.header.clone())
            .unwrap_or_default();
        let lane = lane_of(&header).ok_or_else(|| other("block without a lane"))?;
        let n = header.block_number.unwrap_or_default();
        blocks.append(&lane, n, block)?;
        let sync = blocks
            .syncer(&lane)
            .expect("the lane's log was appended to");
        Ok((header, sync))
    }

    /// Syncs a written block to disk on a blocking thread.
    async fn sync(sync: Syncer) -> Result<()> {
        tokio::task::spawn_blocking(move || sync.sync())
            .await
            .map_err(other)?
    }

    /// Votes for the synced block `header`, unless it is no longer held.
    ///
    /// TODO(sedna-poa-filter): PoA currently stays stateless (structural caps
    /// only) and invalid Sedna bundles are deterministically dropped at
    /// execution (`axion-pipeline::decoding::resolve_sedna_road`) with 2f+1
    /// agreement via AppQC. If we later want defense-in-depth pre-filtering on
    /// the PoA path (arXiv:2512.17045v2 §5.1 Lemma 1), verify `0x7e` bundles
    /// before calling `append_lane_block` / `voted` — weighing the ~110 us/core
    /// Ed25519 cost per bundle against BFM's proposer-paid byte toll.
    fn voted(&self, st: &mut State, header: &BlockHeader) {
        let lane = lane_of(header).expect("a written block has a lane");
        let n = header.block_number.unwrap_or_default();
        let held = st
            .lanes
            .block(&lane, n)
            .and_then(|b| b.msg.as_ref()?.header.as_ref());
        if held == Some(header) {
            let v = st.lanes.vote(header, st.epoch.index);
            self.vote(st, v);
        }
        self.bump(st);
    }

    /// Votes for a written block once it is synced to disk.
    pub(super) async fn sync_and_vote(&self, (header, sync): (BlockHeader, Syncer)) -> Result<()> {
        self.persister.at(Point::LaneSync)?;
        Self::sync(sync).await?;
        let mut st = self.lock();
        if lane_of(&header) == Some(self.key) {
            st.unsynced = None;
        }
        self.voted(&mut st, &header);
        Ok(())
    }
}
