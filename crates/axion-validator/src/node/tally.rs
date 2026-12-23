//! Accumulates votes and LaneQCs within each lane's retained block window.
//! Each signer counts once per block number; callers hold the state lock.
use axion_p2p::autobahn::{self, BlockHeader, Hash, LaneQc, Signature};
use axion_p2p::verify::{block_header_hash, LaneLimits};
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, HashMap, HashSet};

/// The votes for one lane's blocks: who voted per block number, and the weight,
/// signatures and header behind each header hash.
type LaneVotes = BTreeMap<
    u64,
    (
        HashSet<[u8; 32]>,
        HashMap<Hash, (u64, Vec<Signature>, BlockHeader)>,
    ),
>;

#[derive(Default)]
pub(super) struct Tally {
    pub(super) limits: LaneLimits,
    pub(super) lanes: HashMap<[u8; 32], (u64, LaneVotes)>,
    /// The LaneQCs formed on each lane, by block number.
    pub(super) qcs: HashMap<[u8; 32], BTreeMap<u64, LaneQc>>,
}

impl Tally {
    pub(super) fn push(
        &mut self,
        lane: [u8; 32],
        signer: [u8; 32],
        weight: u64,
        need: u64,
        vote: Vote,
        hash: Hash,
    ) -> Option<&LaneQc> {
        let Vote { header, sig, vote } = vote;
        let n = header.block_number.unwrap_or_default();
        let (first, votes) = self.lanes.entry(lane).or_default();
        if n < *first || n - *first >= self.limits.buffer() {
            return None;
        }
        let (signers, by_hash) = votes.entry(n).or_default();
        if !signers.insert(signer) {
            return None;
        }
        let (w, sigs, _) = by_hash
            .entry(hash)
            .or_insert_with(|| (0, Vec::new(), header.clone()));
        *w += weight;
        sigs.push(sig.clone());
        if *w < need {
            return None;
        }
        match self.qcs.entry(lane).or_default().entry(n) {
            Entry::Vacant(e) => Some(e.insert(LaneQc {
                sigs: sigs.clone(),
                vote: Some(vote.clone()),
            })),
            Entry::Occupied(_) => None,
        }
    }

    /// Whether block `n` of `lane` is in the window of blocks votes count for.
    pub(super) fn in_window(&self, lane: &[u8; 32], n: u64) -> bool {
        let first = self.lanes.get(lane).map_or(0, |(first, _)| *first);
        n >= first && n - first < self.limits.buffer()
    }

    /// Whether a LaneQC is held for block `n` of `lane`.
    pub(super) fn has_qc(&self, lane: &[u8; 32], n: u64) -> bool {
        (self.qcs.get(lane)).is_some_and(|qcs| qcs.contains_key(&n))
    }

    /// Keeps a verified LaneQC for block `n` of `lane` that a peer sent.
    pub(super) fn take(&mut self, lane: [u8; 32], n: u64, qc: &LaneQc) {
        if self.in_window(&lane, n) {
            let qcs = self.qcs.entry(lane).or_default();
            qcs.entry(n).or_insert_with(|| qc.clone());
        }
    }

    /// Whether block `n` of `lane` is finalised.
    pub(super) fn finalised(&self, lane: &[u8; 32], n: u64) -> bool {
        n < self.lanes.get(lane).map_or(0, |(first, _)| *first)
    }

    /// The LaneQC held for block `n` of `lane`, or else for a later block,
    /// with the number of its block.
    pub(super) fn qc_from(&self, lane: &[u8; 32], n: u64) -> Option<(u64, &LaneQc)> {
        let (at, qc) = self.qcs.get(lane)?.range(n..).next()?;
        Some((*at, qc))
    }

    /// The highest LaneQC on each lane that a proposal may extend it to.
    pub(super) fn usable(&self) -> HashMap<[u8; 32], LaneQc> {
        let mut out = HashMap::new();
        for (lane, qcs) in &self.qcs {
            let first = self.lanes.get(lane).map_or(0, |(f, _)| *f);
            if let Some((_, qc)) = qcs
                .range(..first.saturating_add(self.limits.range()))
                .next_back()
            {
                out.insert(*lane, qc.clone());
            }
        }
        out
    }

    /// Drops every vote and LaneQC, keeping each lane's window.
    pub(super) fn clear(&mut self) {
        for (_, votes) in self.lanes.values_mut() {
            votes.clear();
        }
        self.qcs.clear();
    }

    /// Records `header`, with hash `hash`, from a verified LaneQC a proposal
    /// carries.
    pub(super) fn hear(&mut self, lane: [u8; 32], header: &BlockHeader, hash: Hash) {
        let n = header.block_number.unwrap_or_default();
        let (first, votes) = self.lanes.entry(lane).or_default();
        if n < *first || n - *first >= self.limits.buffer() {
            return;
        }
        let (_, by_hash) = votes.entry(n).or_default();
        by_hash
            .entry(hash)
            .or_insert_with(|| (0, Vec::new(), header.clone()));
    }

    /// The header of block `n` on `lane` with hash `hash`, if a vote or a
    /// LaneQC gave it.
    pub(super) fn header(&self, lane: &[u8; 32], n: u64, hash: &Hash) -> Option<&BlockHeader> {
        let (_, votes) = self.lanes.get(lane)?;
        if let Some((.., h)) = votes.get(&n).and_then(|(_, by_hash)| by_hash.get(hash)) {
            return Some(h);
        }
        let qc = self.qcs.get(lane)?.get(&n)?.header()?;
        (block_header_hash(qc).ok()? == *hash).then_some(qc)
    }

    /// Drops the lanes not in `keys`.
    pub(super) fn retain(&mut self, keys: &[[u8; 32]]) {
        self.lanes.retain(|k, _| keys.contains(k));
        self.qcs.retain(|k, _| keys.contains(k));
    }

    pub(super) fn prune(&mut self, lane: [u8; 32], first: u64) {
        let (f, votes) = self.lanes.entry(lane).or_default();
        *f = first.max(*f);
        votes.retain(|n, _| *n >= first);
        if let Some(qcs) = self.qcs.get_mut(&lane) {
            qcs.retain(|n, _| *n >= first);
        }
    }
}

/// The parts of a lane vote a LaneQC is built from.
pub(super) struct Vote<'a> {
    pub(super) header: &'a BlockHeader,
    pub(super) sig: &'a Signature,
    pub(super) vote: &'a autobahn::LaneVote,
}
