//! One validator's part in Autobahn consensus, as sei-tendermint runs it, with
//! no IO: each event returns the state to persist and the messages to send, and
//! the caller persists before it sends.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axion_p2p::autobahn::{
    hash, msg_hash, CommitQc, CommitVote, FullProposal, FullTimeoutVote, Hash, LaneId, LaneQc,
    LaneRange, MsgKind, PrepareQc, PrepareVote, Proposal, PublicKey, RoadBlockHeader,
    SignedCommitVote, SignedPrepareVote, SignedProposal, SignedTimeoutVote, TimeoutQc, TimeoutVote,
    Timestamp, View as WireView,
};
use axion_p2p::verify::{
    self, allowing_hashed_empty_ranges, block_header_hash, check_parent, lane_range, road_header,
    verify_commit_qc, verify_commit_vote, verify_full_proposal, verify_full_timeout_vote,
    verify_prepare_qc_with_parent, verify_prepare_vote, verify_timeout_qc, Epoch, Result, View,
    ViewSpec,
};

use axion_p2p::hot;

use crate::persisted::Inner;
use crate::Signer;

/// Whether a road whose lane starts at `first` may take `qc`'s block.
fn advances(first: u64, qc: &LaneQc, cap: u64) -> bool {
    let end = qc
        .header()
        .and_then(|h| h.block_number)
        .and_then(|n| n.checked_add(1));
    end.is_some_and(|end| end > first && end - first <= cap)
}
/// How many view numbers past the current one votes and proposals are held for.
const AHEAD: u64 = 4;

/// A message for the other validators.
#[derive(Debug, Clone, PartialEq)]
pub enum Out {
    Prepare(SignedPrepareVote),
    Commit(SignedCommitVote),
    Timeout(FullTimeoutVote),
    TimeoutQc(TimeoutQc),
}

/// What an event changed: the record to persist, then the messages to send and
/// the CommitQC that finalised a road, if one did.
#[derive(Debug, Default)]
pub struct Step {
    pub persist: Option<Inner>,
    pub send: Vec<Out>,
    pub committed: Option<CommitQc>,
}

impl Step {
    fn merge(&mut self, o: Step) {
        self.persist = o.persist.or(self.persist.take());
        self.send.extend(o.send);
        self.committed = o.committed.or(self.committed.take());
    }
}

/// The validators who voted in a view, and their votes and weight by what they
/// vote for.
type Votes<V> = (HashSet<[u8; 32]>, HashMap<Hash, (u64, Vec<V>)>);

/// Votes of one kind, grouped by view and then by what they vote for.
struct Tally<V> {
    views: BTreeMap<View, Votes<V>>,
    formed: Option<View>,
}

impl<V> Default for Tally<V> {
    fn default() -> Self {
        Self {
            views: BTreeMap::new(),
            formed: None,
        }
    }
}

impl<V> Tally<V> {
    /// Adds `signer`'s first vote in `view`, returning the votes for `bucket`
    /// once they reach `quorum`, at most once and only for a newer view.
    fn add(
        &mut self,
        view: View,
        signer: [u8; 32],
        weight: u64,
        bucket: Hash,
        vote: V,
        quorum: u64,
    ) -> Option<Vec<V>> {
        if self.formed.is_some_and(|f| f >= view) {
            return None;
        }
        let (signers, buckets) = self.views.entry(view).or_default();
        if !signers.insert(signer) {
            return None;
        }
        let (w, votes) = buckets.entry(bucket).or_default();
        *w += weight;
        votes.push(vote);
        if *w < quorum {
            return None;
        }
        self.formed = Some(view);
        let votes = std::mem::take(votes);
        self.views.retain(|v, _| *v > view);
        Some(votes)
    }

    /// The weight of the most-voted bucket in `view`, or `quorum` once one
    /// formed for it.
    fn held(&self, view: View, quorum: u64) -> u64 {
        if self.formed == Some(view) {
            return quorum;
        }
        self.views
            .get(&view)
            .and_then(|(_, buckets)| buckets.values().map(|(w, _)| *w).max())
            .unwrap_or(0)
    }

    fn prune(&mut self, current: View) {
        self.views.retain(|v, _| *v >= current);
    }
}

/// Whether `h` has an empty lane range with a non-zero hash, as headers
/// signed before that was rejected may.
fn legacy(h: Option<&RoadBlockHeader>) -> bool {
    h.is_some_and(|h| {
        h.lane_ranges.iter().any(|r| {
            r.first == r.next
                && r.last_hash
                    .as_deref()
                    .is_some_and(|b| b.iter().any(|&x| x != 0))
        })
    })
}

fn prepare_qc_header(q: Option<&PrepareQc>) -> Option<&RoadBlockHeader> {
    q?.vote.as_ref()?.header.as_ref()
}

/// Whether `q` carries a PrepareQC over a legacy header, which peers reject.
fn stale_timeout_qc(q: &TimeoutQc) -> bool {
    legacy(prepare_qc_header(q.latest_prepare_qc.as_ref()))
}

/// Whether `v` carries a PrepareQC over a legacy header, which peers reject.
fn stale_timeout_vote(v: &FullTimeoutVote) -> bool {
    legacy(prepare_qc_header(v.latest_prepare_qc.as_ref()))
}

/// Verifies a persisted item with `check`, returning what it gives and
/// whether the item is stale: valid but for an empty lane range with a
/// non-zero hash. Any other failure is an error. `then` says what becomes of
/// a stale item.
fn restored<T>(what: &str, then: &str, check: impl Fn() -> Result<T>) -> Result<(T, bool)> {
    let e = match check() {
        Ok(t) => return Ok((t, false)),
        Err(e) => e,
    };
    let Ok(t) = allowing_hashed_empty_ranges(&check) else {
        return Err(e);
    };
    tracing::warn!(%what, %then, "persisted record has a non-zero hash for an empty lane range");
    Ok((t, true))
}

/// Where the current view stands: what a timed out view is logged with.
#[derive(Debug, PartialEq, Eq)]
pub struct ViewSummary {
    pub view: View,
    pub leader: [u8; 32],
    /// Whether the leader's proposal for the view arrived and verified.
    pub proposal: bool,
    /// Weight of the votes held per phase, against `quorum`.
    pub prepares: u64,
    pub commits: u64,
    pub timeouts: u64,
    pub quorum: u64,
}

/// A validator's consensus state for one epoch.
pub struct Consensus {
    signer: Signer,
    epoch: Epoch,
    genesis: Timestamp,
    view_timeout: Duration,
    committed: Option<CommitQc>,
    inner: Inner,
    /// The view the stored TimeoutQC ends.
    timeout: Option<View>,
    proposals: BTreeMap<View, FullProposal>,
    /// PrepareQCs formed for later views, held until this validator reaches them.
    prepared: BTreeMap<View, PrepareQc>,
    proposed: Option<View>,
    /// The last view whose proposal arrived and verified.
    proposal: Option<View>,
    prepares: Tally<SignedPrepareVote>,
    commits: Tally<SignedCommitVote>,
    timeouts: Tally<FullTimeoutVote>,
}

fn now_nanos(t: SystemTime) -> i128 {
    t.duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as i128)
}

fn wire_view(v: View) -> WireView {
    WireView {
        index: Some(v.index),
        number: Some(v.number),
        epoch_index: Some(v.epoch),
    }
}

impl Consensus {
    /// Resumes consensus after the road `committed` finalised, from the record
    /// last persisted, if it is for the road now being decided.
    pub fn new(
        seed: [u8; 32],
        epoch: Epoch,
        genesis: Timestamp,
        view_timeout: Duration,
        committed: Option<CommitQc>,
        inner: Option<Inner>,
    ) -> Result<Self> {
        let mut c = Self {
            signer: Signer::new(seed),
            epoch,
            genesis,
            view_timeout,
            committed,
            inner: Inner::default(),
            timeout: None,
            proposals: BTreeMap::new(),
            prepared: BTreeMap::new(),
            proposed: None,
            proposal: None,
            prepares: Tally::default(),
            commits: Tally::default(),
            timeouts: Tally::default(),
        };
        c.inner.index = Some(c.index());
        if let Some(i) = inner.filter(|i| i.index == Some(c.index())) {
            c.restore(i)?;
        }
        Ok(c)
    }

    /// Takes the persisted record of the current road. Stale items are never
    /// sent: a stale PrepareQC is dropped, and a stale TimeoutQC or vote is
    /// kept, so this validator keeps its view and does not vote twice in it.
    fn restore(&mut self, mut i: Inner) -> Result<()> {
        let parent = self.committed_header().cloned();
        let (ep, parent) = (&self.epoch, parent.as_ref());
        if let Some(q) = &i.timeout_qc {
            let then = "kept for its view, not sent";
            let (view, _) = restored("TimeoutQC", then, || verify_timeout_qc(q, ep, parent))?;
            self.timeout = Some(view);
        }
        if let Some(q) = &i.prepare_qc {
            let check = || verify_prepare_qc_with_parent(q, ep, parent);
            if restored("PrepareQC", "dropped", check)?.1 {
                i.prepare_qc = None;
            }
        }
        if let Some(v) = &i.prepare_vote {
            restored("prepare vote", "kept, not sent", || {
                verify_prepare_vote(v, ep)
            })?;
        }
        if let Some(v) = &i.commit_vote {
            restored("commit vote", "kept, not sent", || {
                verify_commit_vote(v, ep)
            })?;
        }
        if let Some(v) = &i.timeout_vote {
            let then = "signed again without its PrepareQC";
            restored("timeout vote", then, || verify_full_timeout_vote(v, ep))?;
        }
        self.inner = i;
        Ok(())
    }

    /// The road being decided.
    pub fn index(&self) -> u64 {
        self.committed_header()
            .map_or(self.epoch.first_road, |h| h.index.unwrap() + 1)
    }

    /// The current view: the one after the stored TimeoutQC's, or the road's first.
    pub fn view(&self) -> View {
        self.timeout.map_or(
            View {
                epoch: self.epoch.index,
                index: self.index(),
                number: 0,
            },
            View::next,
        )
    }

    /// Where the current view stands.
    pub fn summary(&self) -> ViewSummary {
        let view = self.view();
        let quorum = self.epoch.committee.quorum();
        ViewSummary {
            view,
            leader: self.leader(),
            proposal: self.proposal == Some(view),
            prepares: self.prepares.held(view, quorum),
            commits: self.commits.held(view, quorum),
            timeouts: self.timeouts.held(view, quorum),
            quorum,
        }
    }

    /// Whether this validator has voted to time out the current view.
    pub fn timed_out(&self) -> bool {
        self.inner.timeout_vote.is_some()
    }

    /// The leader of the current view.
    pub fn leader(&self) -> [u8; 32] {
        let v = self.view();
        self.epoch.committee.leader(v.index, v.number)
    }

    /// If the current view has a verified proposal that covers `lane`, returns
    /// `(first, next, prepared)` where `prepared` is whether a PrepareQC has
    /// formed for the current view.
    pub fn proposal_lane_range(&self, lane: &[u8; 32]) -> Option<(u64, u64, bool)> {
        let v = self.view();
        let header = self
            .proposals
            .get(&v)?
            .proposal
            .as_ref()?
            .msg
            .as_ref()?
            .header
            .as_ref()?;
        let member = self.epoch.committee.member(lane)?;
        let (first, next, _) = lane_range(Some(header), (member.key, member.joined)).ok()?;
        let prepared = self.prepares.formed == Some(v);
        Some((first, next, prepared))
    }

    /// What to do first after a restart: send this validator's persisted
    /// votes and TimeoutQC again, but not stale ones, and count the votes, as
    /// the tallies start empty. A stale timeout vote is signed again without
    /// its PrepareQC, since peers reject it.
    pub fn resume(&mut self) -> Result<Step> {
        let i = self.inner.clone();
        let prepare = i
            .prepare_vote
            .filter(|v| !legacy(v.msg.as_ref().and_then(|m| m.header.as_ref())));
        let commit = i
            .commit_vote
            .filter(|v| !legacy(v.msg.as_ref().and_then(|m| m.header.as_ref())));
        let (timeout, resign) = match i.timeout_vote {
            Some(v) if stale_timeout_vote(&v) => (None, true),
            v => (v, false),
        };
        let mut step = Step::default();
        step.send.extend(prepare.clone().map(Out::Prepare));
        step.send.extend(commit.clone().map(Out::Commit));
        step.send.extend(timeout.clone().map(Out::Timeout));
        step.send.extend(
            i.timeout_qc
                .filter(|q| !stale_timeout_qc(q))
                .map(Out::TimeoutQc),
        );
        if let Some(v) = prepare {
            step.merge(self.on_prepare_vote(v)?);
        }
        if let Some(v) = commit {
            step.merge(self.on_commit_vote(v)?);
        }
        if let Some(v) = timeout {
            step.merge(self.on_timeout_vote(v)?);
        }
        if resign {
            // The vote is for the current view, as a TimeoutQC clears the record.
            self.inner.timeout_vote = None;
            let view = self.view();
            step.merge(self.on_view_timeout(view)?);
        }
        Ok(step)
    }

    pub(crate) fn committed_header(&self) -> Option<&RoadBlockHeader> {
        self.committed.as_ref()?.vote.as_ref()?.header.as_ref()
    }

    fn spec(&self) -> ViewSpec<'_> {
        ViewSpec {
            epoch: &self.epoch,
            committed: self.committed_header(),
            genesis: &self.genesis,
            view: self.view(),
            timeout: self.timeout,
            view_timeout: self.view_timeout,
        }
    }

    fn weight(&self, k: &[u8; 32]) -> u64 {
        self.epoch.committee.member(k).map_or(0, |m| m.weight)
    }

    /// Whether a vote or proposal for `view` is close enough to keep. Peers
    /// that finalise this road first already send theirs for the next.
    fn near(&self, view: View) -> bool {
        let cur = self.view();
        let first = match view.index.checked_sub(cur.index) {
            Some(0) => cur.number,
            Some(1) => 0,
            _ => return false,
        };
        view.epoch == cur.epoch && (first..=first + AHEAD).contains(&view.number)
    }

    fn persisted(&self) -> Step {
        Step {
            persist: Some(self.inner.clone()),
            ..Step::default()
        }
    }

    /// Verifies a CommitQC a peer sent and moves to the road after its own.
    pub fn on_commit_qc(&mut self, qc: CommitQc) -> Result<Step> {
        let header = verify_commit_qc(&qc, &self.epoch)?;
        if header.index == Some(self.index()) {
            check_parent(&header, &self.epoch, self.committed_header())?;
        }
        self.commit(qc)
    }

    /// Moves to the road after `qc`'s, a verified CommitQC.
    fn commit(&mut self, qc: CommitQc) -> Result<Step> {
        let index = qc
            .vote
            .as_ref()
            .and_then(|v| v.header.as_ref())
            .and_then(|h| h.index);
        if index.is_none_or(|i| i < self.index()) {
            return Ok(Step::default());
        }
        self.committed = Some(qc);
        self.inner = Inner {
            index: Some(self.index()),
            ..Inner::default()
        };
        self.timeout = None;
        let mut step = self.advanced()?;
        step.committed = Some(self.committed.clone().unwrap());
        Ok(step)
    }

    /// Takes a TimeoutQC that ends a view of the current road at or after the
    /// current one.
    pub fn on_timeout_qc(&mut self, qc: TimeoutQc) -> Result<Step> {
        let index = qc
            .votes
            .first()
            .and_then(|v| v.msg.as_ref()?.view.as_ref()?.index);
        if index != Some(self.index()) {
            return Ok(Step::default());
        }
        let view = verify_timeout_qc(&qc, &self.epoch, self.committed_header())?;
        if view < self.view() {
            return Ok(Step::default());
        }
        self.inner = Inner {
            index: Some(self.index()),
            timeout_qc: Some(qc.clone()),
            ..Inner::default()
        };
        self.timeout = Some(view);
        let mut step = self.advanced()?;
        step.send.insert(0, Out::TimeoutQc(qc));
        Ok(step)
    }

    /// Clears what belongs to earlier views and takes up a proposal held for
    /// the new one.
    fn advanced(&mut self) -> Result<Step> {
        let cur = self.view();
        self.prepares.prune(cur);
        self.commits.prune(cur);
        self.timeouts.prune(cur);
        self.proposals.retain(|v, _| *v >= cur);
        self.prepared.retain(|v, _| *v >= cur);
        let mut step = self.persisted();
        // A held proposal is checked only now; an invalid one is dropped.
        if let Some(Ok(s)) = self.proposals.remove(&cur).map(|p| self.on_proposal(p)) {
            step.merge(s);
        }
        if let Some(qc) = self.prepared.remove(&cur) {
            step.merge(self.on_prepare_qc(qc, cur)?);
        }
        Ok(step)
    }

    /// Whether `p` carries a valid signature by the leader of `view`.
    fn signed_by_leader(&self, p: &FullProposal, view: View) -> bool {
        let Some((msg, sig)) = p
            .proposal
            .as_ref()
            .and_then(|s| Some((s.msg.as_ref()?, s.sig.as_ref()?)))
        else {
            return false;
        };
        let key = sig.key.as_ref().and_then(|k| k.ed25519.as_deref());
        let leader = self.epoch.committee.leader(view.index, view.number);
        key == Some(&leader[..])
            && sig.sig.as_deref().is_some_and(|s| {
                hot::verify(view.epoch, &leader, &msg_hash(MsgKind::Proposal, msg), s)
            })
    }

    /// Prepare-votes for the leader's proposal of the current view, holding a
    /// proposal for a later view until this validator reaches it.
    pub fn on_proposal(&mut self, p: FullProposal) -> Result<Step> {
        let Some(view) = p
            .proposal
            .as_ref()
            .and_then(|s| s.msg.as_ref())
            .and_then(|m| {
                let h = m.header.as_ref()?;
                Some(View {
                    epoch: h.epoch_index?,
                    index: h.index?,
                    number: m.view_number?,
                })
            })
        else {
            return Ok(Step::default());
        };
        if self.epoch.index.checked_add(1) == Some(view.epoch) {
            // Refused rather than ignored, so the node retries it on entry.
            // Catching up can skip an epoch and miss a proposal dropped here,
            // which costs at most a view timeout.
            return Err(verify::Error::new("proposal for the next epoch"));
        }
        if !self.near(view) {
            return Ok(Step::default());
        }
        if view != self.view() {
            if self.signed_by_leader(&p, view) {
                self.proposals.insert(view, p);
            }
            return Ok(Step::default());
        }
        let proposal = verify_full_proposal(&p, &self.spec())?;
        self.proposal = Some(view);
        if self.inner.timeout_vote.is_some() || self.inner.prepare_vote.is_some() {
            return Ok(Step::default());
        }
        let vote = PrepareVote {
            header: proposal.header,
            view_number: proposal.view_number,
        };
        let signed = SignedPrepareVote {
            sig: self
                .signer
                .signature(self.epoch.index, &msg_hash(MsgKind::PrepareVote, &vote)),
            msg: Some(vote),
        };
        self.inner.prepare_vote = Some(signed.clone());
        let mut step = self.persisted();
        step.send.push(Out::Prepare(signed.clone()));
        step.merge(self.on_prepare_vote(signed)?);
        Ok(step)
    }

    /// Counts a prepare vote, commit-voting once they form a PrepareQC.
    pub fn on_prepare_vote(&mut self, v: SignedPrepareVote) -> Result<Step> {
        let (signer, vote, view) = verify_prepare_vote(&v, &self.epoch)?;
        if !self.near(view) {
            return Ok(Step::default());
        }
        let bucket = msg_hash(MsgKind::PrepareVote, &vote);
        let quorum = self.epoch.committee.quorum();
        let Some(votes) = self
            .prepares
            .add(view, signer, self.weight(&signer), bucket, v, quorum)
        else {
            return Ok(Step::default());
        };
        let qc = PrepareQc {
            sigs: votes.into_iter().filter_map(|v| v.sig).collect(),
            vote: Some(vote),
        };
        self.on_prepare_qc(qc, view)
    }

    fn on_prepare_qc(&mut self, qc: PrepareQc, view: View) -> Result<Step> {
        if view > self.view() {
            self.prepared.insert(view, qc);
            return Ok(Step::default());
        }
        let i = &self.inner;
        if view != self.view() || i.timeout_vote.is_some() || i.commit_vote.is_some() {
            return Ok(Step::default());
        }
        let p = qc.vote.as_ref().unwrap();
        let vote = CommitVote {
            header: p.header.clone(),
            view_number: p.view_number,
        };
        let signed = SignedCommitVote {
            sig: self
                .signer
                .signature(self.epoch.index, &msg_hash(MsgKind::CommitVote, &vote)),
            msg: Some(vote),
        };
        self.inner.prepare_qc = Some(qc);
        self.inner.commit_vote = Some(signed.clone());
        let mut step = self.persisted();
        step.send.push(Out::Commit(signed.clone()));
        step.merge(self.on_commit_vote(signed)?);
        Ok(step)
    }

    /// Counts a commit vote, finalising the road once they form a CommitQC.
    pub fn on_commit_vote(&mut self, v: SignedCommitVote) -> Result<Step> {
        let (signer, vote, view) = verify_commit_vote(&v, &self.epoch)?;
        if !self.near(view) {
            return Ok(Step::default());
        }
        let bucket = msg_hash(MsgKind::CommitVote, &vote);
        let quorum = self.epoch.committee.quorum();
        let Some(votes) = self
            .commits
            .add(view, signer, self.weight(&signer), bucket, v, quorum)
        else {
            return Ok(Step::default());
        };
        let qc = CommitQc {
            sigs: votes.into_iter().filter_map(|v| v.sig).collect(),
            vote: Some(vote),
        };
        self.commit(qc)
    }

    /// Votes to end `view` if it is still current; the caller calls this
    /// each time the view has run for its timeout. Later calls send the vote
    /// again with the TimeoutQC that opened the view, for a member that
    /// missed them while it caught up and cannot leave the earlier view.
    pub fn on_view_timeout(&mut self, view: View) -> Result<Step> {
        if view != self.view() {
            return Ok(Step::default());
        }
        let i = &self.inner;
        if let Some(v) = &i.timeout_vote {
            let mut step = Step::default();
            let qc = i.timeout_qc.as_ref().filter(|q| !stale_timeout_qc(q));
            step.send.extend(qc.cloned().map(Out::TimeoutQc));
            let v = Some(v).filter(|v| !stale_timeout_vote(v));
            step.send.extend(v.cloned().map(Out::Timeout));
            return Ok(step);
        }
        let latest = self.inner.prepare_qc.clone().or_else(|| {
            let q = self.inner.timeout_qc.as_ref();
            q.filter(|q| !stale_timeout_qc(q))?
                .latest_prepare_qc
                .clone()
        });
        let vote = TimeoutVote {
            view: Some(wire_view(view)),
            latest_prepare_qc_view_number: latest
                .as_ref()
                .and_then(|q| q.vote.as_ref()?.view_number),
            chain_id: Some(self.epoch.committee.chain_id()),
        };
        let full = FullTimeoutVote {
            latest_prepare_qc: latest,
            vote: Some(SignedTimeoutVote {
                sig: self
                    .signer
                    .signature(self.epoch.index, &msg_hash(MsgKind::TimeoutVote, &vote)),
                msg: Some(vote),
            }),
        };
        self.inner.timeout_vote = Some(full.clone());
        let mut step = self.persisted();
        step.send.push(Out::Timeout(full.clone()));
        step.merge(self.on_timeout_vote(full)?);
        Ok(step)
    }

    /// Counts a timeout vote, moving to the next view once they form a TimeoutQC.
    pub fn on_timeout_vote(&mut self, v: FullTimeoutVote) -> Result<Step> {
        let (signer, view) = verify_full_timeout_vote(&v, &self.epoch)?;
        // A TimeoutQC is only taken for the current road, and a view forms one
        // once, so the next road's votes wait for their sender to repeat them.
        if view.index != self.index() || !self.near(view) {
            return Ok(Step::default());
        }
        let quorum = self.epoch.committee.quorum();
        let Some(votes) = self.timeouts.add(
            view,
            signer,
            self.weight(&signer),
            Hash::default(),
            v,
            quorum,
        ) else {
            return Ok(Step::default());
        };
        let number =
            |v: &FullTimeoutVote| v.vote.as_ref()?.msg.as_ref()?.latest_prepare_qc_view_number;
        let latest = votes
            .iter()
            .filter(|v| number(v).is_some())
            .max_by_key(|v| number(v))
            .and_then(|v| v.latest_prepare_qc.clone());
        let qc = TimeoutQc {
            latest_prepare_qc: latest,
            votes: votes.into_iter().filter_map(|v| v.vote).collect(),
        };
        self.on_timeout_qc(qc)
    }

    /// Whether this member may propose now. Check before assembling lane
    /// certificates under the node lock and again before signing.
    pub(crate) fn can_propose(&self) -> bool {
        // A prepare vote in our own view survives a restart. A stale
        // TimeoutQC cannot justify a proposal peers would accept.
        self.leader() == self.signer.key
            && self.proposed != Some(self.view())
            && self.inner.prepare_vote.is_none()
            && !self.inner.timeout_qc.as_ref().is_some_and(stale_timeout_qc)
    }

    /// The proposal for the current view if this validator leads it and has
    /// not proposed in it yet. `lane_qcs` are verified LaneQCs by lane
    /// validator; the caller then hands the proposal to `on_proposal` too,
    /// and sends it only once that Step is persisted, so a restart cannot
    /// sign a second proposal for the view.
    pub fn propose(
        &mut self,
        now: SystemTime,
        lane_qcs: &HashMap<[u8; 32], LaneQc>,
    ) -> Result<Option<FullProposal>> {
        if !self.can_propose() {
            return Ok(None);
        }
        let view = self.view();
        let timeout_qc = self.inner.timeout_qc.clone();
        let (header, qcs) = match timeout_qc
            .as_ref()
            .and_then(|q| q.latest_prepare_qc.as_ref())
        {
            Some(pqc) => (
                road_header(pqc.vote.as_ref().unwrap().header.as_ref().unwrap())?,
                Vec::new(),
            ),
            None => self.build(now, lane_qcs)?,
        };
        let msg = Proposal {
            header: Some(header),
            view_number: Some(view.number),
        };
        self.proposed = Some(view);
        Ok(Some(FullProposal {
            lane_qcs: qcs,
            app_qc: None,
            timeout_qc,
            proposal: Some(SignedProposal {
                sig: self
                    .signer
                    .signature(self.epoch.index, &msg_hash(MsgKind::Proposal, &msg)),
                msg: Some(msg),
            }),
            tip_votes: Vec::new(),
            tip_headers: Vec::new(),
        }))
    }

    /// A new road header extending each lane to its LaneQC, as far as a
    /// proposal may.
    fn build(
        &self,
        now: SystemTime,
        lane_qcs: &HashMap<[u8; 32], LaneQc>,
    ) -> Result<(RoadBlockHeader, Vec<LaneQc>)> {
        let spec = self.spec();
        let range = spec.timestamps()?;
        let t = now_nanos(now).clamp(*range.start(), *range.end());
        let (mut ranges, mut qcs) = (Vec::new(), Vec::new());
        for m in self.epoch.committee.members() {
            let (_, first, _) = lane_range(spec.committed, (m.key, m.joined))?;
            let (mut next, mut last) = (first, Hash::default());
            let cap = self.epoch.committee.lane_limits().range();
            if let Some(qc) = lane_qcs.get(&m.key).filter(|qc| advances(first, qc, cap)) {
                let header = qc.header().unwrap();
                (next, last) = (header.block_number.unwrap() + 1, block_header_hash(header)?);
                qcs.push(qc.clone());
            }
            ranges.push(LaneRange {
                first: Some(first),
                next: Some(next),
                last_hash: Some(last.to_vec()),
                lane_id: Some(LaneId {
                    validator: Some(PublicKey {
                        ed25519: Some(m.key.to_vec()),
                    }),
                    joined: Some(m.joined),
                }),
            });
        }
        let header = road_header(&RoadBlockHeader {
            timestamp: Some(Timestamp {
                seconds: Some(t.div_euclid(1_000_000_000) as i64),
                nanos: Some(t.rem_euclid(1_000_000_000) as i32),
            }),
            lane_ranges: ranges,
            epoch_index: Some(self.epoch.index),
            index: Some(self.index()),
            parent_hash: spec.committed.map(|h| hash(h).to_vec()),
            chain_id: Some(self.epoch.committee.chain_id()),
        })?;
        Ok((header, qcs))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use axion_p2p::autobahn::Payload;
    use axion_p2p::ed25519;
    use axion_p2p::verify::{Committee, Member};

    use super::*;
    use crate::lanes::Lanes;
    use crate::signature;

    const T0: i64 = 1_700_000_000;

    struct Net {
        nodes: Vec<Consensus>,
        seeds: Vec<[u8; 32]>,
        stored: Vec<Option<Inner>>,
        committed: Vec<Vec<CommitQc>>,
    }

    fn epoch(seeds: &[[u8; 32]]) -> Epoch {
        let members = seeds.iter().map(|s| Member {
            key: ed25519::public(s),
            joined: 0,
            weight: 1,
        });
        Epoch {
            index: 3,
            first_road: 10,
            next_road: 1_000,
            committee: Committee::new(713715, members.collect()).unwrap(),
        }
    }

    fn node(seeds: &[[u8; 32]], i: usize, inner: Option<Inner>) -> Consensus {
        try_node(seeds, i, inner).unwrap()
    }

    fn try_node(seeds: &[[u8; 32]], i: usize, inner: Option<Inner>) -> Result<Consensus> {
        let genesis = Timestamp {
            seconds: Some(T0),
            nanos: Some(0),
        };
        Consensus::new(
            seeds[i],
            epoch(seeds),
            genesis,
            Duration::from_millis(1500),
            None,
            inner,
        )
    }

    fn now() -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(T0 as u64) + Duration::from_millis(1)
    }

    impl Net {
        fn new() -> Self {
            let seeds: Vec<[u8; 32]> = (1..=4u8).map(|i| [i; 32]).collect();
            Self {
                nodes: (0..4).map(|i| node(&seeds, i, None)).collect(),
                seeds,
                stored: vec![None; 4],
                committed: vec![Vec::new(); 4],
            }
        }

        fn leader(&self) -> usize {
            let l = self.nodes[0].leader();
            self.nodes.iter().position(|n| n.signer.key == l).unwrap()
        }

        /// Applies `step` at node `i`, then delivers everything sent to the
        /// nodes `up` holds, until nothing is left to send.
        fn run(&mut self, i: usize, step: Step, up: &[usize], drop_commits: bool) {
            let mut queue = VecDeque::from([(i, step)]);
            while let Some((i, step)) = queue.pop_front() {
                if let Some(inner) = step.persist {
                    self.stored[i] = Some(inner);
                }
                self.committed[i].extend(step.committed);
                for out in step.send {
                    if drop_commits && matches!(out, Out::Commit(_)) {
                        continue;
                    }
                    for &j in up.iter().filter(|&&j| j != i) {
                        let n = &mut self.nodes[j];
                        let s = match out.clone() {
                            Out::Prepare(v) => n.on_prepare_vote(v),
                            Out::Commit(v) => n.on_commit_vote(v),
                            Out::Timeout(v) => n.on_timeout_vote(v),
                            Out::TimeoutQc(q) => n.on_timeout_qc(q),
                        };
                        queue.push_back((j, s.unwrap()));
                    }
                }
            }
        }

        fn propose(&mut self, lane_qcs: &HashMap<[u8; 32], LaneQc>, up: &[usize]) -> FullProposal {
            let l = self.leader();
            let p = self.nodes[l].propose(now(), lane_qcs).unwrap().unwrap();
            for &j in up {
                let s = self.nodes[j].on_proposal(p.clone()).unwrap();
                self.run(j, s, up, false);
            }
            p
        }

        fn time_out(&mut self, up: &[usize]) {
            let v = self.nodes[up[0]].view();
            for &j in up {
                let s = self.nodes[j].on_view_timeout(v).unwrap();
                self.run(j, s, up, false);
            }
        }
    }

    fn header(qc: &CommitQc) -> &RoadBlockHeader {
        qc.vote.as_ref().unwrap().header.as_ref().unwrap()
    }

    const ALL: [usize; 4] = [0, 1, 2, 3];

    #[test]
    fn only_the_leader_can_propose_once_per_view() {
        let mut net = Net::new();
        let leader = net.leader();
        for (i, member) in net.nodes.iter().enumerate() {
            assert_eq!(member.can_propose(), i == leader);
        }

        let qcs = HashMap::new();
        let member = &mut net.nodes[leader];
        let proposal = member.propose(now(), &qcs).unwrap().unwrap();
        assert!(!member.can_propose());
        assert!(member.propose(now(), &qcs).unwrap().is_none());

        let stored = member.on_proposal(proposal).unwrap().persist.unwrap();
        let restored = node(&net.seeds, leader, Some(stored));
        assert!(!restored.can_propose());
    }

    #[test]
    fn sums_up_a_view_short_of_a_quorum() {
        let mut net = Net::new();
        let view = net.nodes[0].view();
        let leader = net.nodes[0].leader();
        let want = |proposal, prepares, timeouts| ViewSummary {
            view,
            leader,
            proposal,
            prepares,
            commits: 0,
            timeouts,
            quorum: 3,
        };
        assert_eq!(net.nodes[0].summary(), want(false, 0, 0));
        let l = net.leader();
        let up = [l, (l + 1) % 4];
        net.propose(&HashMap::new(), &up);
        net.time_out(&up);
        assert_eq!(net.nodes[l].summary(), want(true, 2, 2));
        let down = (l + 2) % 4;
        assert_eq!(net.nodes[down].summary(), want(false, 0, 0));
    }

    #[test]
    fn commits_a_road_with_a_lane_block() {
        let mut net = Net::new();
        let mut lanes: Vec<_> = net
            .seeds
            .iter()
            .map(|s| {
                let ids = net.seeds.iter().map(|s| {
                    let id = LaneId {
                        validator: Some(PublicKey {
                            ed25519: Some(ed25519::public(s).to_vec()),
                        }),
                        joined: Some(0),
                    };
                    (id, 0)
                });
                Lanes::new(713715, *s, ids).unwrap()
            })
            .collect();
        let block = lanes[0]
            .produce(
                Payload {
                    created_at: Some(Timestamp {
                        seconds: Some(T0),
                        nanos: Some(0),
                    }),
                    txs: vec![vec![1]],
                    reward_evidence: Vec::new(),
                    total_gas_wanted: Some(21_000),
                    total_gas_estimated: Some(21_000),
                },
                0,
            )
            .unwrap();
        let h = block.msg.unwrap().header.unwrap();
        let index = net.nodes[0].epoch.index;
        let qc = LaneQc {
            sigs: lanes[..2]
                .iter()
                .filter_map(|l| l.vote(&h, index).lane_vote?.sig)
                .collect(),
            vote: Some(axion_p2p::autobahn::LaneVote {
                epoch_index: Some(index),
                header: Some(h.clone()),
            }),
        };
        let key = ed25519::public(&net.seeds[0]);
        net.propose(&HashMap::from([(key, qc)]), &ALL);
        for (i, c) in net.committed.iter().enumerate() {
            assert_eq!(c.len(), 1, "node {i}");
            assert_eq!(header(&c[0]).index, Some(10));
            let (first, next, last) = lane_range(Some(header(&c[0])), (key, 0)).unwrap();
            assert_eq!((first, next, last), (0, 1, block_header_hash(&h).unwrap()));
        }
        assert!(net.nodes.iter().all(|n| n.view().index == 11));
    }

    #[test]
    fn a_view_without_a_leader_times_out() {
        let mut net = Net::new();
        let leader = net.leader();
        let up: Vec<usize> = ALL.into_iter().filter(|&i| i != leader).collect();
        net.time_out(&up);
        for &i in &up {
            assert_eq!(net.nodes[i].view().number, 1, "node {i}");
        }
        let qc = net.nodes[up[0]].inner.timeout_qc.clone().unwrap();
        let s = net.nodes[leader].on_timeout_qc(qc).unwrap();
        net.run(leader, s, &[leader], false);
        assert_eq!(net.nodes[leader].view().number, 1);
        net.propose(&HashMap::new(), &ALL);
        assert!(net.committed.iter().all(|c| c.len() == 1));
    }

    #[test]
    fn a_road_after_the_first_may_advance_no_lane() {
        let mut net = Net::new();
        net.propose(&HashMap::new(), &ALL);
        net.propose(&HashMap::new(), &ALL);
        assert!(net.committed.iter().all(|c| c.len() == 2));
    }

    #[test]
    fn a_prepared_road_is_reproposed_after_a_timeout() {
        let mut net = Net::new();
        let l = net.leader();
        let p = net.nodes[l]
            .propose(now(), &HashMap::new())
            .unwrap()
            .unwrap();
        for j in ALL {
            let s = net.nodes[j].on_proposal(p.clone()).unwrap();
            net.run(j, s, &ALL, true);
        }
        assert!(net.nodes.iter().all(|n| n.inner.prepare_qc.is_some()));
        assert!(net.committed.iter().all(Vec::is_empty));
        for node in &mut net.nodes {
            node.inner
                .prepare_qc
                .as_mut()
                .unwrap()
                .vote
                .as_mut()
                .unwrap()
                .header
                .as_mut()
                .unwrap()
                .lane_ranges
                .swap(0, 1);
        }
        net.time_out(&ALL);
        let rp = net.propose(&HashMap::new(), &ALL);
        let msg = |p: &FullProposal| p.proposal.clone().unwrap().msg.unwrap();
        assert_eq!(msg(&rp).header, msg(&p).header);
        assert_eq!(msg(&rp).view_number, Some(1));
        assert_eq!(
            hash(msg(&rp).header.as_ref().unwrap()),
            hash(msg(&p).header.as_ref().unwrap())
        );
        assert_eq!(
            hex::encode(msg_hash(MsgKind::Proposal, &msg(&rp))),
            "b8d8a3bc5c90d96fced96ed002d5794e2767d271a96b57903f4c4b3cfe365dfa"
        );
        for c in &net.committed {
            assert_eq!(header(&c[0]), msg(&p).header.as_ref().unwrap());
        }
    }

    #[test]
    fn a_restarted_validator_does_not_vote_twice() {
        let mut net = Net::new();
        let l = net.leader();
        let p = net.nodes[l]
            .propose(now(), &HashMap::new())
            .unwrap()
            .unwrap();
        let s = net.nodes[0].on_proposal(p.clone()).unwrap();
        net.run(0, s, &[0], false);
        let stored = net.stored[0].clone();
        assert!(stored.as_ref().unwrap().prepare_vote.is_some());
        let mut again = node(&net.seeds, 0, stored);
        assert!(matches!(
            &again.resume().unwrap().send[..],
            [Out::Prepare(_)]
        ));
        assert!(again.on_proposal(p).unwrap().send.is_empty());
        let v = again.view();
        assert!(again
            .on_view_timeout(v)
            .unwrap()
            .send
            .iter()
            .any(|o| matches!(o, Out::Timeout(_))));
    }

    /// `vote` with its empty first lane range given a hash, as written before
    /// that was rejected: the first seed's signed vote and a PrepareQC.
    fn legacy_votes(seeds: &[[u8; 32]], mut vote: PrepareVote) -> (SignedPrepareVote, PrepareQc) {
        let h = vote.header.as_mut().unwrap();
        assert_eq!(h.lane_ranges[0].first, h.lane_ranges[0].next);
        h.lane_ranges[0].last_hash = Some(vec![7; 32]);
        let votes: Vec<_> = seeds
            .iter()
            .map(|s| SignedPrepareVote {
                sig: signature(
                    vote.header.as_ref().unwrap().epoch_index.unwrap(),
                    s,
                    &msg_hash(MsgKind::PrepareVote, &vote),
                ),
                msg: Some(vote.clone()),
            })
            .collect();
        let qc = PrepareQc {
            sigs: votes[..3].iter().filter_map(|v| v.sig.clone()).collect(),
            vote: Some(vote),
        };
        (votes[0].clone(), qc)
    }

    /// The timeout vote `seed` signs for `view` naming the stale PrepareQC `qc`.
    fn legacy_timeout_vote(seed: &[u8; 32], view: View, qc: PrepareQc) -> FullTimeoutVote {
        let vote = TimeoutVote {
            chain_id: Some(713715),
            view: Some(wire_view(view)),
            latest_prepare_qc_view_number: qc.vote.as_ref().unwrap().view_number,
        };
        FullTimeoutVote {
            latest_prepare_qc: Some(qc),
            vote: Some(SignedTimeoutVote {
                sig: signature(view.epoch, seed, &msg_hash(MsgKind::TimeoutVote, &vote)),
                msg: Some(vote),
            }),
        }
    }

    #[test]
    fn a_record_with_a_stale_vote_keeps_it_unsent() {
        let mut net = Net::new();
        let l = net.leader();
        let p = net.nodes[l]
            .propose(now(), &HashMap::new())
            .unwrap()
            .unwrap();
        let msg = p.proposal.clone().unwrap().msg.unwrap();
        let (own, qc) = legacy_votes(
            &net.seeds,
            PrepareVote {
                header: msg.header,
                view_number: msg.view_number,
            },
        );
        let commit = CommitVote {
            header: qc.vote.clone().unwrap().header,
            view_number: msg.view_number,
        };
        let stored = Inner {
            index: Some(10),
            prepare_qc: Some(qc),
            prepare_vote: Some(own),
            commit_vote: Some(SignedCommitVote {
                sig: signature(
                    commit.header.as_ref().unwrap().epoch_index.unwrap(),
                    &net.seeds[0],
                    &msg_hash(MsgKind::CommitVote, &commit),
                ),
                msg: Some(commit),
            }),
            ..Inner::default()
        };
        let mut forged = stored.clone();
        forged.prepare_vote.as_mut().unwrap().sig = forged.commit_vote.clone().unwrap().sig;
        assert!(try_node(&net.seeds, 0, Some(forged)).is_err());
        let mut again = node(&net.seeds, 0, Some(stored.clone()));
        assert_eq!(
            again.inner,
            Inner {
                prepare_qc: None,
                ..stored
            }
        );
        assert!(again.resume().unwrap().send.is_empty());
        assert!(again.prepares.views.is_empty() && again.commits.views.is_empty());
        assert!(again.on_proposal(p).unwrap().send.is_empty());
    }

    #[test]
    fn a_stale_timeout_qc_keeps_its_view_across_restarts() {
        let mut net = Net::new();
        let l = net.leader();
        let p = net.nodes[l]
            .propose(now(), &HashMap::new())
            .unwrap()
            .unwrap();
        for j in ALL {
            let s = net.nodes[j].on_proposal(p.clone()).unwrap();
            net.run(j, s, &ALL, true);
        }
        net.time_out(&ALL);
        let j = (0..4)
            .find(|&j| net.nodes[j].leader() == net.nodes[j].signer.key)
            .unwrap();
        let mut stored = net.stored[j].clone().unwrap();
        let tqc = stored.timeout_qc.as_mut().unwrap();
        let vote = tqc.latest_prepare_qc.clone().unwrap().vote.unwrap();
        let (_, qc) = legacy_votes(&net.seeds, vote);
        tqc.latest_prepare_qc = Some(qc.clone());
        let view = net.nodes[j].view();
        stored.timeout_vote = Some(legacy_timeout_vote(&net.seeds[j], view, qc));
        let mut again = node(&net.seeds, j, Some(stored.clone()));
        assert_eq!((again.view(), &again.inner), (view, &stored));
        assert!(again.propose(now(), &HashMap::new()).unwrap().is_none());
        let s = again.resume().unwrap();
        let [Out::Timeout(v)] = &s.send[..] else {
            panic!("sent {} messages", s.send.len());
        };
        assert!(v.latest_prepare_qc.is_none());
        verify_full_timeout_vote(v, &again.epoch).unwrap();
        assert_eq!(again.timeouts.views.len(), 1);
        let mut third = node(&net.seeds, j, s.persist);
        assert_eq!(third.view(), view);
        assert!(third.propose(now(), &HashMap::new()).unwrap().is_none());
        assert!(matches!(&third.resume().unwrap().send[..], [Out::Timeout(w)] if w == v));
    }

    #[test]
    fn a_quorum_restarted_with_stale_timeout_votes_ends_the_view() {
        let mut net = Net::new();
        let l = net.leader();
        let p = net.nodes[l]
            .propose(now(), &HashMap::new())
            .unwrap()
            .unwrap();
        let msg = p.proposal.unwrap().msg.unwrap();
        let vote = PrepareVote {
            header: msg.header,
            view_number: msg.view_number,
        };
        let (_, qc) = legacy_votes(&net.seeds, vote);
        let view = net.nodes[0].view();
        for j in ALL {
            let stored = Inner {
                index: Some(view.index),
                timeout_vote: Some(legacy_timeout_vote(&net.seeds[j], view, qc.clone())),
                ..Inner::default()
            };
            net.nodes[j] = node(&net.seeds, j, Some(stored));
        }
        for j in ALL {
            let s = net.nodes[j].resume().unwrap();
            net.run(j, s, &ALL, false);
        }
        for j in ALL {
            assert_eq!(net.nodes[j].view().number, 1, "node {j}");
        }
    }

    #[test]
    fn a_member_that_missed_a_timeout_qc_still_joins_the_next_view() {
        let mut net = Net::new();
        net.time_out(&[0, 1, 2]);
        assert_eq!(net.nodes[3].view().number, 0);
        let up = [0, 1, 3];
        for _ in 0..2 {
            for j in up {
                let v = net.nodes[j].view();
                let s = net.nodes[j].on_view_timeout(v).unwrap();
                net.run(j, s, &up, false);
            }
        }
        for j in up {
            assert_eq!(net.nodes[j].view().number, 2, "node {j}");
        }
    }

    #[test]
    fn a_quorum_restarted_mid_view_still_times_it_out() {
        let mut net = Net::new();
        let leader = net.leader();
        let up: Vec<usize> = ALL.into_iter().filter(|&i| i != leader).collect();
        let v = net.nodes[up[0]].view();
        for &j in &up {
            let s = net.nodes[j].on_view_timeout(v).unwrap();
            net.run(j, s, &[j], false);
        }
        for &j in &up {
            net.nodes[j] = node(&net.seeds, j, net.stored[j].clone());
        }
        for &j in &up {
            let s = net.nodes[j].resume().unwrap();
            net.run(j, s, &up, false);
        }
        for &j in &up {
            assert_eq!(net.nodes[j].view().number, 1, "node {j}");
        }
    }

    /// Finalises a road at every node but one that neither led it nor leads
    /// the next, returning that node, the next leader and the CommitQC.
    fn one_behind(net: &mut Net) -> (usize, usize, CommitQc) {
        let n = &net.nodes[0];
        let next = n.epoch.committee.leader(n.index() + 1, 0);
        let next = net.nodes.iter().position(|n| n.signer.key == next).unwrap();
        let late = (0..4).find(|&i| i != net.leader() && i != next).unwrap();
        let up: Vec<usize> = (0..4).filter(|&i| i != late).collect();
        net.propose(&HashMap::new(), &up);
        let qc = net.committed[next][0].clone();
        (late, next, qc)
    }

    #[test]
    fn messages_for_the_next_road_are_held_until_this_one_is_final() {
        let mut net = Net::new();
        let (late, next, qc) = one_behind(&mut net);
        let early = net.nodes[next].propose(now(), &HashMap::new());
        let early = early.unwrap().unwrap();
        let mut votes = Vec::new();
        for i in (0..4).filter(|&i| i != late) {
            votes.extend(net.nodes[i].on_proposal(early.clone()).unwrap().send);
        }

        let n = &mut net.nodes[late];
        assert!(n.on_proposal(early).unwrap().send.is_empty());
        for vote in votes {
            let Out::Prepare(v) = vote else {
                panic!("{vote:?}")
            };
            assert!(n.on_prepare_vote(v).unwrap().send.is_empty());
        }
        let step = n.on_commit_qc(qc).unwrap();
        assert!(matches!(step.send[..], [Out::Prepare(_), Out::Commit(_)]));
    }

    #[test]
    fn repeated_timeout_votes_for_the_next_road_still_end_its_view() {
        let mut net = Net::new();
        let (late, _, qc) = one_behind(&mut net);
        let mut votes = Vec::new();
        for i in (0..4).filter(|&i| i != late) {
            let view = net.nodes[i].view();
            votes.extend(net.nodes[i].on_view_timeout(view).unwrap().send);
        }
        let n = &mut net.nodes[late];
        let deliver = |n: &mut Consensus| {
            for vote in &votes {
                let Out::Timeout(v) = vote.clone() else {
                    panic!("{vote:?}")
                };
                n.on_timeout_vote(v).unwrap();
            }
        };
        deliver(n);
        n.on_commit_qc(qc).unwrap();
        assert_eq!(n.view().number, 0);
        deliver(n);
        assert_eq!(n.view().number, 1);
    }

    #[test]
    fn only_a_proposal_for_the_next_epoch_is_refused_for_retry() {
        let mut net = Net::new();
        let p = net.propose(&HashMap::new(), &[]);
        let n = &mut net.nodes[0];
        for (ahead, refused) in [(1, true), (2, false)] {
            let mut p = p.clone();
            let msg = p.proposal.as_mut().unwrap().msg.as_mut().unwrap();
            msg.header.as_mut().unwrap().epoch_index = Some(n.epoch.index + ahead);
            assert_eq!(n.on_proposal(p).is_err(), refused, "{ahead} epochs ahead");
        }
    }
}
