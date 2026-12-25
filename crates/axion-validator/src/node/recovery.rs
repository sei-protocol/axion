//! Reconstruct lanes from the commit log and the blocks held on disk.
//! Keep blocks needed to serve old roads until Node::open has requeued them.
use super::commits::road_of;
use super::epoch::{per_validator, restored_lanes};
use super::serving::MAX_UNSERVED;
use super::tally::Tally;
use super::{lane_id, lane_of, other, Config};
use crate::blocks::{hex, Blocks, Stored};
use crate::lanes::{Lanes, Pushed};
use crate::served::Served;
use axion_p2p::autobahn::{CommitQc, Hash};
use axion_p2p::giga::LaneVote;
use axion_p2p::verify::{lane_range, Epoch};
use std::collections::VecDeque;
use std::io::Result;

pub(super) struct RecoveredLanes {
    pub(super) lanes: Lanes,
    pub(super) blocks: Blocks,
    pub(super) tally: Tally,
    pub(super) lane_votes: Vec<LaneVote>,
    pub(super) finalised: Vec<([u8; 32], u64, Hash)>,
    pub(super) anchor: u64,
    pub(super) anchor_next: u64,
}

pub(super) fn restore_lanes(
    cfg: &Config,
    key: [u8; 32],
    epoch: &Epoch,
    served: &Served,
    qcs: &VecDeque<CommitQc>,
    rewards_enabled: bool,
) -> Result<RecoveredLanes> {
    let anchor = served.app_qc_roads().last().copied().unwrap_or(cfg.start);
    let retained = restored_lanes(&*cfg.epochs, anchor, None, epoch);
    let members = per_validator(&retained);
    let anchor_next = cfg.epochs.epoch(anchor).map_or(0, |e| e.next_road);
    let mut lanes = Lanes::new(
        epoch.committee.chain_id(),
        cfg.seed,
        members
            .iter()
            .map(|(key, joined)| (lane_id(key, *joined), 0)),
    )
    .map_err(other)?;
    let (mut blocks, held) = Blocks::open(&cfg.dir.join("lanes"), &retained)?;
    let limits = epoch.committee.lane_limits();
    lanes.set_buffer(limits.buffer());
    let mut tally = Tally {
        limits,
        ..Default::default()
    };
    let unserved = first_unserved(qcs, served.next());
    let mut finalised = Vec::with_capacity(members.len());
    for (&lane, (_, stored)) in members.iter().zip(&held) {
        let (next, from) = restored_range(qcs, lane, unserved)?;
        // A log that starts past `from` misses the blocks before it, so the
        // lane is kept from its first stored block for those to replay.
        let from = stored
            .first()
            .map_or(from, |first| from.max(first).min(next));
        // As seid's producer does after a restart, a lane block whose
        // parent nothing names chains to zero; receivers hold no
        // predecessor to check it against by then.
        let parent = restored_parent(stored, qcs, lane, next)?.unwrap_or_else(|| {
            if next > 0 && lane.0 == key {
                tracing::warn!(
                    missing = next - 1,
                    block = next,
                    lane = hex(&lane.0),
                    "no stored block, CommitQC or saved parent names the missing block, so the block chains to a zero parent"
                );
            }
            Hash::default()
        });
        let from_parent = match from == next {
            true => Some(parent),
            false => restored_parent(stored, qcs, lane, from)?,
        };
        lanes.prune(&lane.0, from, from_parent);
        blocks.prune(&lane.0, from, from_parent)?;
        tally.prune(lane.0, next);
        finalised.push((lane.0, next, parent));
    }
    let mut lane_votes = Vec::new();
    for b in held.into_iter().flat_map(|(_, l)| l.blocks) {
        super::rewards::check_enabled(&b, rewards_enabled)?;
        if lanes.push(b.clone()).map_err(other)? == Pushed::Added {
            let header = b.msg.and_then(|b| b.header).unwrap_or_default();
            let lane = lane_of(&header);
            let n = header.block_number.unwrap_or_default();
            if finalised
                .iter()
                .any(|(k, next, _)| Some(*k) == lane && n >= *next)
            {
                lane_votes.push(lanes.vote(&header, epoch.index));
            }
        }
    }
    Ok(RecoveredLanes {
        lanes,
        blocks,
        tally,
        lane_votes,
        finalised,
        anchor,
        anchor_next,
    })
}

/// The header hash of block `next - 1` on `lane`, read back from what the
/// lane `stored` or else from the last of `qcs` whose range for it ends at
/// `next` with a hash.
fn restored_parent(
    stored: &Stored,
    qcs: &VecDeque<CommitQc>,
    lane: ([u8; 32], u64),
    next: u64,
) -> Result<Option<Hash>> {
    if let Some(h) = stored.parent(next)? {
        return Ok(Some(h));
    }
    let mut ranges = Vec::with_capacity(qcs.len());
    for qc in qcs.iter().rev() {
        ranges.push(lane_range(qc_header(qc), lane).map_err(other)?);
    }
    Ok(ranges
        .into_iter()
        .skip_while(|(_, n, _)| *n != next)
        .take_while(|(_, n, _)| *n == next)
        .map(|(.., last)| last)
        .find(|last| *last != Hash::default()))
}

fn qc_header(qc: &CommitQc) -> Option<&axion_p2p::autobahn::RoadBlockHeader> {
    qc.vote.as_ref()?.header.as_ref()
}

/// The first road that a reopened member has finalised but not served, as
/// [`Node::requeue`] counts it.
fn first_unserved(qcs: &VecDeque<CommitQc>, served: Option<u64>) -> u64 {
    let Some(last) = qcs.back().and_then(road_of) else {
        return 0;
    };
    let first = qcs.front().and_then(road_of).unwrap_or(last);
    served
        .unwrap_or(first)
        .max((last + 1).saturating_sub(MAX_UNSERVED as u64))
}

/// The next block that `qcs` finalise on `lane`, and the first block of
/// that lane the roads from `unserved` on hold, which a reopened member
/// keeps to serve them.
fn restored_range(
    qcs: &VecDeque<CommitQc>,
    lane: ([u8; 32], u64),
    unserved: u64,
) -> Result<(u64, u64)> {
    let mut next = 0;
    let mut from = None;
    let id = lane_id(&lane.0, lane.1);
    for qc in qcs {
        let header = qc_header(qc);
        next = next.max(lane_range(header, lane).map_err(other)?.1);
        if from.is_none() && road_of(qc).is_some_and(|r| r >= unserved) {
            from = header
                .into_iter()
                .flat_map(|h| &h.lane_ranges)
                .find(|r| r.lane_id.as_ref() == Some(&id))
                .and_then(|r| r.first);
        }
    }
    Ok((next, from.unwrap_or(next).min(next)))
}
