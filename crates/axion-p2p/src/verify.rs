//! Verification of Autobahn certificates and blocks against an epoch's
//! committee. Messages are canonicalised the way Go decodes and re-encodes
//! them before hashing, so hashes match the ones validators signed.

use std::cell::Cell;
use std::fmt;

use crate::autobahn::{
    hash, msg_hash, AppProposal, AppQc, Block, BlockHeader, CommitQc, CommitVote, Consensus,
    FullCommitQc, FullProposal, FullTimeoutVote, Hash, LaneQc, LaneRange, LaneVote, MsgKind,
    PrepareQc, PrepareVote, Proposal, PublicKey, RoadBlockHeader, Signature, SignedAppVote,
    SignedCommitVote, SignedLaneVote, SignedPrepareVote, SignedTimeoutVote, SignedTipVote,
    StateSyncProof, TimeoutQc, Timestamp, Tip, TipVote,
};
use crate::ed25519;
use crate::hot;

use axion_types::MAX_VALIDATORS;
pub use axion_types::{LaneLimits, MAX_TXS_PER_LANE_BLOCK as MAX_TXS};
use sha2::{Digest, Sha256};

pub const TAG: &[u8] = b"sei_giga_autobahn";
/// The wire byte limit is independent of the producer's epoch transaction cap.
pub const MAX_TXS_BYTES: usize = MAX_TXS * 1024;
const NANOS: i64 = 1_000_000_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    msg: String,
    bad_signature: bool,
}

impl Error {
    pub fn new(msg: impl Into<String>) -> Self {
        Self {
            msg: msg.into(),
            bad_signature: false,
        }
    }

    fn bad_signature(msg: &str) -> Self {
        Self {
            bad_signature: true,
            ..Self::new(msg)
        }
    }

    /// Whether a committee member's signature failed to verify: something
    /// no member following the protocol sends, unlike a vote from another
    /// epoch or a signer outside this committee.
    pub fn is_bad_signature(&self) -> bool {
        self.bad_signature
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.msg)
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

macro_rules! bail {
    ($($arg:tt)*) => { return Err(Error::new(format!($($arg)*))) };
}

fn req<T>(v: Option<T>, what: &str) -> Result<T> {
    v.ok_or_else(|| Error::new(format!("{what}: missing")))
}

fn bytes<const N: usize>(v: &Option<Vec<u8>>, what: &str) -> Result<[u8; N]> {
    req(v.as_deref(), what)?
        .try_into()
        .map_err(|_| Error::new(format!("{what}: want {N} bytes")))
}

fn key(k: &Option<PublicKey>) -> Result<[u8; 32]> {
    bytes(&req(k.as_ref(), "key")?.ed25519, "key")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Member {
    pub key: [u8; 32],
    /// The epoch in which this validator's lane began.
    pub joined: u64,
    pub weight: u64,
}

/// The validators of one epoch, sorted by key as Go orders lanes.
#[derive(Debug, Clone)]
pub struct Committee {
    /// The chain ID every message its members sign must name.
    chain_id: u64,
    members: Vec<Member>,
    total: u64,
    limits: LaneLimits,
}

impl Committee {
    pub fn new(chain_id: u64, mut members: Vec<Member>) -> Result<Self> {
        if members.is_empty() || members.len() > MAX_VALIDATORS {
            bail!("committee of {} validators", members.len());
        }
        members.sort_by_key(|m| m.key);
        if members.windows(2).any(|w| w[0].key == w[1].key) {
            bail!("duplicate validator");
        }
        let mut total = 0u64;
        for m in &members {
            #[cfg(feature = "pq")]
            if !hot::has_keys(&m.key) {
                bail!("validator is missing registered PQ keys");
            }
            if m.weight == 0 {
                bail!("zero weight");
            }
            total = total
                .checked_add(m.weight)
                .ok_or(Error::new("total weight overflow"))?;
        }
        Ok(Self {
            chain_id,
            members,
            total,
            limits: LaneLimits::default(),
        })
    }

    /// The signature precheck shares this committee outside the consensus lock.
    pub fn with_lane_limits(mut self, limits: LaneLimits) -> Self {
        self.limits = limits;
        self
    }

    pub fn lane_limits(&self) -> LaneLimits {
        self.limits
    }

    pub fn chain_id(&self) -> u64 {
        self.chain_id
    }

    /// Checks the chain a message names, before any of its signatures.
    pub fn check_chain(&self, chain_id: Option<u64>) -> Result<()> {
        let got = req(chain_id, "chain_id")?;
        if got != self.chain_id {
            bail!("wrong chain ID: got {got}, want {}", self.chain_id);
        }
        Ok(())
    }

    pub fn members(&self) -> &[Member] {
        &self.members
    }

    pub fn member(&self, key: &[u8; 32]) -> Option<&Member> {
        self.members
            .binary_search_by_key(key, |m| m.key)
            .ok()
            .map(|i| &self.members[i])
    }

    /// The weight a QC needs: all but the at most a third that may be faulty.
    pub fn quorum(&self) -> u64 {
        self.total - (self.total - 1) / 3
    }

    fn verify_qc(&self, epoch: u64, hash: &Hash, sigs: &[Signature]) -> Result<()> {
        self.verify_qc_at(epoch, hash, sigs, self.quorum())
    }

    /// The weight of faulty validators the committee tolerates: `3f < n`.
    pub fn faulty(&self) -> u64 {
        (self.total - 1) / 3
    }

    /// The leader of view `number` at road `index`: sha256 of both, big
    /// endian, walked over the members by weight.
    pub fn leader(&self, index: u64, number: u64) -> [u8; 32] {
        let mut seed = [0u8; 16];
        seed[..8].copy_from_slice(&index.to_be_bytes());
        seed[8..].copy_from_slice(&number.to_be_bytes());
        self.replica(&seed)
    }

    /// The member whose lane sequences transactions from `sender`, as
    /// sei-tendermint's `Committee.EvmShard` picks it.
    pub fn evm_shard(&self, sender: &[u8; 20]) -> [u8; 32] {
        self.replica(sender)
    }

    /// The member sha256 of `seed`, reduced mod the total weight, lands on
    /// when walked over the members in key order.
    fn replica(&self, seed: &[u8]) -> [u8; 32] {
        let h = <sha2::Sha256 as sha2::Digest>::digest(seed);
        let total = u128::from(self.total);
        let mut y = h
            .iter()
            .fold(0u128, |r, b| ((r << 8) | u128::from(*b)) % total) as u64;
        for m in &self.members {
            if y < m.weight {
                return m.key;
            }
            y -= m.weight;
        }
        unreachable!("y < total weight")
    }

    fn verify_qc_at(&self, epoch: u64, hash: &Hash, sigs: &[Signature], quorum: u64) -> Result<()> {
        if sigs.len() > self.members.len() {
            bail!(
                "{} signatures from {} validators",
                sigs.len(),
                self.members.len()
            );
        }
        let mut signers = Vec::with_capacity(sigs.len());
        let mut weight = 0;
        for s in sigs {
            let k = key(&s.key)?;
            let Some(m) = self.member(&k) else {
                bail!("signer is not a validator")
            };
            if signers.contains(&k) {
                bail!("duplicate signature");
            }
            if !hot::verify(epoch, &k, hash, req(s.sig.as_deref(), "sig")?) {
                return Err(Error::bad_signature("bad signature"));
            }
            signers.push(k);
            weight += m.weight;
        }
        if weight < quorum {
            bail!("signature weight {weight} below quorum {quorum}");
        }
        Ok(())
    }
}

/// A committee and the road indices `[first_road, next_road)` it certifies.
#[derive(Debug, Clone)]
pub struct Epoch {
    pub index: u64,
    pub first_road: u64,
    pub next_road: u64,
    pub committee: Committee,
}

impl Epoch {
    /// Checks that `road` of `epoch` is in this epoch.
    pub fn check(&self, epoch: u64, road: u64) -> Result<()> {
        if epoch != self.index {
            bail!("epoch {epoch}, want {}", self.index);
        }
        if !(self.first_road..self.next_road).contains(&road) {
            bail!("road {road} outside epoch {}", self.index);
        }
        Ok(())
    }
}

/// Checks a timestamp: `seconds` not negative and `nanos` below one second.
fn timestamp(t: &Option<Timestamp>) -> Result<Timestamp> {
    let t = req(t.as_ref(), "timestamp")?;
    let (seconds, nanos) = (req(t.seconds, "seconds")?, req(t.nanos, "nanos")?);
    if seconds < 0 || !(0..NANOS).contains(&i64::from(nanos)) {
        bail!("timestamp {seconds}s {nanos}ns out of range");
    }
    Ok(t.clone())
}

fn lane(r: &LaneRange) -> Result<([u8; 32], u64)> {
    let l = req(r.lane_id.as_ref(), "lane_id")?;
    Ok((key(&l.validator)?, req(l.joined, "joined")?))
}

thread_local! {
    static HASHED_EMPTY_RANGES: Cell<bool> = const { Cell::new(false) };
}

/// Runs `f` with road headers allowed to give an empty lane range a non-zero
/// hash, as headers signed before that was rejected do.
pub fn allowing_hashed_empty_ranges<T>(f: impl FnOnce() -> T) -> T {
    struct Reset(bool);
    impl Drop for Reset {
        fn drop(&mut self) {
            HASHED_EMPTY_RANGES.set(self.0);
        }
    }
    let _reset = Reset(HASHED_EMPTY_RANGES.replace(true));
    f()
}

/// Checks a road header and returns it in canonical form, its lane ranges in
/// lane order.
pub fn road_header(h: &RoadBlockHeader) -> Result<RoadBlockHeader> {
    let mut ranges = Vec::with_capacity(h.lane_ranges.len());
    for r in &h.lane_ranges {
        let (first, next) = (req(r.first, "first")?, req(r.next, "next")?);
        let last: Hash = bytes(&r.last_hash, "last_hash")?;
        if first > next {
            bail!("lane range [{first}, {next})");
        }
        if first == next && last != Hash::default() && !HASHED_EMPTY_RANGES.get() {
            bail!("non-zero hash for an empty lane range");
        }
        ranges.push((lane(r)?, r.clone()));
    }
    ranges.sort_by_key(|(l, _)| *l);
    if ranges.windows(2).any(|w| w[0].0 == w[1].0) {
        bail!("duplicate lane range");
    }
    if h.parent_hash.is_some() {
        bytes::<32>(&h.parent_hash, "parent_hash")?;
    }
    Ok(RoadBlockHeader {
        timestamp: Some(timestamp(&h.timestamp)?),
        lane_ranges: ranges.into_iter().map(|(_, r)| r).collect(),
        epoch_index: Some(req(h.epoch_index, "epoch_index")?),
        index: Some(req(h.index, "index")?),
        parent_hash: h.parent_hash.clone(),
        chain_id: Some(req(h.chain_id, "chain_id")?),
    })
}

pub fn block_header_hash(h: &BlockHeader) -> Result<Hash> {
    req(h.chain_id, "chain_id")?;
    req(h.block_number, "block_number")?;
    bytes::<32>(&h.parent_hash, "parent_hash")?;
    bytes::<32>(&h.payload_hash, "payload_hash")?;
    let l = req(h.lane_id.as_ref(), "lane_id")?;
    key(&l.validator)?;
    req(l.joined, "joined")?;
    Ok(hash(h))
}

/// A road block whose CommitQC verified, with its lane block headers in
/// execution order.
#[derive(Debug, Clone)]
pub struct Road {
    pub header: RoadBlockHeader,
    pub hash: Hash,
    pub header_hashes: Vec<Hash>,
}

impl Road {
    pub fn index(&self) -> u64 {
        self.header.index.unwrap()
    }
}

/// Verifies a CommitQC and returns the road header it commits in canonical
/// form.
pub fn verify_commit_qc(qc: &CommitQc, ep: &Epoch) -> Result<RoadBlockHeader> {
    let vote = req(qc.vote.as_ref(), "vote")?;
    let header = road_header(req(vote.header.as_ref(), "header")?)?;
    let c = &ep.committee;
    c.check_chain(header.chain_id)?;
    ep.check(header.epoch_index.unwrap(), header.index.unwrap())?;
    check_range_lanes(&header, c)?;
    let signed = CommitVote {
        header: Some(header),
        view_number: Some(req(vote.view_number, "view_number")?),
    };
    c.verify_qc(ep.index, &msg_hash(MsgKind::CommitVote, &signed), &qc.sigs)?;
    Ok(signed.header.unwrap())
}

/// The index of the road after `parent`, or `ep`'s first road for none.
fn next_road(ep: &Epoch, parent: Option<&RoadBlockHeader>) -> Result<u64> {
    match parent {
        None => Ok(ep.first_road),
        Some(h) => req(h.index, "index")?
            .checked_add(1)
            .ok_or_else(|| Error::new("road index overflows")),
    }
}

/// Checks that `header` follows `parent`, the header of the previous road's
/// CommitQC, or `None` for the first road of the chain: it names `parent`'s
/// hash, sits at the road after it, and starts each lane of `ep` where
/// `parent` stopped.
pub fn check_parent(
    header: &RoadBlockHeader,
    ep: &Epoch,
    parent: Option<&RoadBlockHeader>,
) -> Result<()> {
    ep.committee.check_chain(header.chain_id)?;
    if header.parent_hash != parent.map(|h| hash(h).to_vec()) {
        bail!("road block does not name the previous road as its parent");
    }
    check_range_lanes(header, &ep.committee)?;
    let index = next_road(ep, parent)?;
    if header.index != Some(index) {
        bail!("road block at {:?}, want {index}", header.index);
    }
    for m in ep.committee.members() {
        let lane = (m.key, m.joined);
        let (first, _, _) = lane_range(Some(header), lane)?;
        let (_, next, _) = lane_range(parent, lane)?;
        if first != next {
            bail!("lane range starts at {first}, want {next}");
        }
    }
    Ok(())
}

/// Verifies a FullCommitQC and that its headers are the lane blocks it finalises.
pub fn verify_full_commit_qc(f: &FullCommitQc, ep: &Epoch) -> Result<Road> {
    let qc = req(f.qc.as_ref(), "qc")?;
    let header = verify_commit_qc(qc, ep)?;
    let c = &ep.committee;
    let total: u64 = header
        .lane_ranges
        .iter()
        .map(|r| r.next.unwrap() - r.first.unwrap())
        .sum();
    if f.headers.len() as u64 != total {
        bail!("{} headers for {total} blocks", f.headers.len());
    }

    let mut hashes = Vec::with_capacity(f.headers.len());
    for m in c.members() {
        let Some(r) = header
            .lane_ranges
            .iter()
            .find(|r| lane(r).is_ok_and(|l| l == (m.key, m.joined)))
        else {
            continue;
        };
        let at = hashes.len();
        let first = r.first.unwrap();
        let len = (r.next.unwrap() - first) as usize;
        for (number, h) in (first..).zip(&f.headers[at..at + len]) {
            let l = req(h.lane_id.as_ref(), "lane_id")?;
            if (key(&l.validator)?, req(l.joined, "joined")?) != (m.key, m.joined)
                || h.block_number != Some(number)
            {
                bail!("lane block header is not at its committed position");
            }
        }
        let lane_hashes = f.headers[at..at + len]
            .iter()
            .map(block_header_hash)
            .collect::<Result<Vec<_>>>()?;
        let mut want: Hash = r.last_hash.as_deref().unwrap().try_into().unwrap();
        for (h, got) in f.headers[at..at + len].iter().zip(&lane_hashes).rev() {
            if *got != want {
                bail!("lane block header does not chain to the committed range");
            }
            want = h.parent_hash.as_deref().unwrap().try_into().unwrap();
        }
        hashes.extend(lane_hashes);
    }
    Ok(Road {
        hash: hash(&header),
        header,
        header_hashes: hashes,
    })
}

/// Verifies that `b` is the lane block whose header hashes to `want`.
pub fn verify_block(b: &Block, want: &Hash) -> Result<()> {
    let header = req(b.header.as_ref(), "header")?;
    if block_header_hash(header)? != *want {
        bail!("block header is not the committed one");
    }
    let payload = req(b.payload.as_ref(), "payload")?;
    if payload.txs.len() > MAX_TXS
        || payload.txs.iter().map(Vec::len).sum::<usize>() > MAX_TXS_BYTES
        || !crate::rewards::valid_frame(&payload.reward_evidence)
    {
        bail!("payload above the block limits");
    }
    req(payload.total_gas_wanted, "total_gas_wanted")?;
    req(payload.total_gas_estimated, "total_gas_estimated")?;
    timestamp(&payload.created_at)?;
    if hash(payload) != bytes::<32>(&header.payload_hash, "payload_hash")? {
        bail!("payload does not match its header");
    }
    Ok(())
}

/// Verifies an AppQC and returns the app hash it certifies.
pub fn verify_app_qc(q: &AppQc, ep: &Epoch) -> Result<AppProposal> {
    let p = req(q.vote.as_ref(), "vote")?;
    bytes::<32>(&p.app_hash, "app_hash")?;
    ep.committee.check_chain(p.chain_id)?;
    ep.check(
        req(p.epoch_index, "epoch_index")?,
        req(p.road_index, "road_index")?,
    )?;
    ep.committee
        .verify_qc(ep.index, &msg_hash(MsgKind::AppVote, p), &q.sigs)?;
    Ok(p.clone())
}

/// Verifies `StateSyncProof.app_hash_data` per chapter 02 §2.7 and chapter 04 P6:
/// 177-byte version 2 `data(S)` record of the chain of `c` with block height
/// `road` hashing under `SHA-256("sei-apphash" || data)` to `app_hash`.
pub fn verify_app_hash_data(
    data: Option<&[u8]>,
    c: &Committee,
    road: u64,
    app_hash: Hash,
) -> Result<()> {
    let data = req(data, "app_hash_data")?;
    if data.len() != 177 || data[0] != 2 {
        bail!("app_hash_data must be a 177-byte version 2 record");
    }
    let chain_id = u64::from_be_bytes(data[1..9].try_into().expect("8 bytes"));
    c.check_chain(Some(chain_id))
        .map_err(|e| Error::new(format!("app_hash_data: {e}")))?;
    let height = u64::from_be_bytes(data[9..17].try_into().expect("8 bytes"));
    if height != road {
        bail!("app_hash_data block height does not match road");
    }
    let mut h = Sha256::new();
    h.update(b"sei-apphash");
    h.update(data);
    if <[u8; 32]>::from(h.finalize()) != app_hash {
        bail!("app_hash_data does not match app_qc.vote.app_hash");
    }
    Ok(())
}

/// Verifies a state sync proof and returns its road and the app hash the
/// AppQC certifies after it (chapter 02 §2.7, chapter 04 §4.4 P1..P6).
pub fn verify_state_sync_proof(p: &StateSyncProof, ep: &Epoch) -> Result<(Road, Hash)> {
    let header = verify_commit_qc(req(p.commit_qc_v2.as_ref(), "commit_qc_v2")?, ep)?;
    let app = verify_app_qc(req(p.app_qc.as_ref(), "app_qc")?, ep)?;
    if app.road_index != header.index {
        bail!("AppQC of another road");
    }
    let app_hash = bytes::<32>(&app.app_hash, "app_hash")?;
    let road_index = req(header.index, "road index")?;
    verify_app_hash_data(
        p.app_hash_data.as_deref(),
        &ep.committee,
        road_index,
        app_hash,
    )?;
    let road = Road {
        hash: hash(&header),
        header,
        header_hashes: Vec::new(),
    };
    Ok((road, app_hash))
}

/// Verifies a signed app vote; returns its signer and the vote in canonical
/// form.
pub fn verify_app_vote(v: &SignedAppVote, ep: &Epoch) -> Result<([u8; 32], AppProposal)> {
    let vote = app_vote(v, &ep.committee)?;
    ep.check(vote.epoch_index.unwrap(), vote.road_index.unwrap())?;
    let signer = signer(
        ep.index,
        &v.sig,
        &msg_hash(MsgKind::AppVote, &vote),
        &ep.committee,
    )?;
    Ok((signer, vote))
}

/// Verifies an app vote's signature by a member of `c`, leaving its epoch
/// and road to the caller; returns its signer and the vote it signs.
pub fn app_vote_signer(v: &SignedAppVote, c: &Committee) -> Result<([u8; 32], AppProposal)> {
    let vote = app_vote(v, c)?;
    let signer = signer(
        vote.epoch_index.unwrap(),
        &v.sig,
        &msg_hash(MsgKind::AppVote, &vote),
        c,
    )?;
    Ok((signer, vote))
}

fn app_vote(v: &SignedAppVote, c: &Committee) -> Result<AppProposal> {
    let p = req(v.msg.as_ref(), "msg")?;
    c.check_chain(p.chain_id)?;
    Ok(AppProposal {
        road_index: Some(req(p.road_index, "road_index")?),
        app_hash: Some(bytes::<32>(&p.app_hash, "app_hash")?.to_vec()),
        epoch_index: Some(req(p.epoch_index, "epoch_index")?),
        chain_id: p.chain_id,
    })
}

/// A consensus view: the road it decides and the attempt at it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct View {
    pub epoch: u64,
    pub index: u64,
    pub number: u64,
}

impl View {
    pub fn next(self) -> Self {
        Self {
            number: self.number + 1,
            ..self
        }
    }
}

/// Verifies a LaneQC against `ep` and returns the hash of the header it
/// certifies. The QC must be for `ep`.
pub fn verify_lane_qc(q: &LaneQc, ep: &Epoch) -> Result<Hash> {
    let c = &ep.committee;
    let vote = req(q.vote.as_ref(), "vote")?;
    let hash = block_header_hash(lane_vote_in(vote, ep)?)?;
    c.verify_qc_at(ep.index, &lane_vote_hash(vote), &q.sigs, c.faulty() + 1)?;
    Ok(hash)
}

/// Verifies a lane vote from a member of `ep`'s committee; returns its
/// signer and the hash of the header it votes for.
pub fn verify_lane_vote(v: &SignedLaneVote, ep: &Epoch) -> Result<([u8; 32], Hash)> {
    lane_vote_in(req(v.msg.as_ref(), "msg")?, ep)?;
    lane_vote_signer(v, &ep.committee)
}

/// Verifies a lane vote's signature by a member of `c`,
/// leaving its epoch to the caller; returns its signer and the hash of the
/// header it votes for.
pub fn lane_vote_signer(v: &SignedLaneVote, c: &Committee) -> Result<([u8; 32], Hash)> {
    let vote = req(v.msg.as_ref(), "msg")?;
    let header = req(vote.header.as_ref(), "header")?;
    c.check_chain(header.chain_id)?;
    let hash = block_header_hash(header)?;
    let signer = signer(
        req(vote.epoch_index, "epoch_index")?,
        &v.sig,
        &lane_vote_hash(vote),
        c,
    )?;
    Ok((signer, hash))
}

/// The hash a member signs to vote `v`.
pub fn lane_vote_hash(v: &LaneVote) -> Hash {
    msg_hash(MsgKind::LaneVote, v)
}

/// The header of `v`, once `v` is checked to be a vote in `ep`.
fn lane_vote_in<'a>(v: &'a LaneVote, ep: &Epoch) -> Result<&'a BlockHeader> {
    let index = req(v.epoch_index, "epoch_index")?;
    if index != ep.index {
        bail!("epoch_index: got {index}, want {}", ep.index);
    }
    let header = req(v.header.as_ref(), "header")?;
    ep.committee.check_chain(header.chain_id)?;
    Ok(header)
}

fn prepare_vote(v: &PrepareVote, ep: &Epoch) -> Result<(PrepareVote, View)> {
    let header = road_header(req(v.header.as_ref(), "header")?)?;
    ep.committee.check_chain(header.chain_id)?;
    let view = View {
        epoch: header.epoch_index.unwrap(),
        index: header.index.unwrap(),
        number: req(v.view_number, "view_number")?,
    };
    ep.check(view.epoch, view.index)?;
    check_range_lanes(&header, &ep.committee)?;
    let vote = PrepareVote {
        header: Some(header),
        view_number: Some(view.number),
    };
    Ok((vote, view))
}

fn signer(epoch: u64, sig: &Option<Signature>, hash: &Hash, c: &Committee) -> Result<[u8; 32]> {
    let sig = req(sig.as_ref(), "sig")?;
    let signer = key(&sig.key)?;
    if c.member(&signer).is_none() {
        bail!("vote from a non-validator");
    }
    if !hot::verify(epoch, &signer, hash, req(sig.sig.as_deref(), "sig")?) {
        return Err(Error::bad_signature("bad vote signature"));
    }
    Ok(signer)
}

/// Verifies a signed prepare vote; returns its signer, the vote in canonical
/// form and its view.
pub fn verify_prepare_vote(
    v: &SignedPrepareVote,
    ep: &Epoch,
) -> Result<([u8; 32], PrepareVote, View)> {
    let (vote, view) = prepare_vote(req(v.msg.as_ref(), "msg")?, ep)?;
    let signer = signer(
        ep.index,
        &v.sig,
        &msg_hash(MsgKind::PrepareVote, &vote),
        &ep.committee,
    )?;
    Ok((signer, vote, view))
}

/// Verifies a signed commit vote; returns its signer, the vote in canonical
/// form and its view.
pub fn verify_commit_vote(
    v: &SignedCommitVote,
    ep: &Epoch,
) -> Result<([u8; 32], CommitVote, View)> {
    let m = req(v.msg.as_ref(), "msg")?;
    let (p, view) = prepare_vote(
        &PrepareVote {
            header: m.header.clone(),
            view_number: m.view_number,
        },
        ep,
    )?;
    let vote = CommitVote {
        header: p.header,
        view_number: p.view_number,
    };
    let signer = signer(
        ep.index,
        &v.sig,
        &msg_hash(MsgKind::CommitVote, &vote),
        &ep.committee,
    )?;
    Ok((signer, vote, view))
}

/// Verifies a PrepareQC and returns the view it was formed in.
pub fn verify_prepare_qc(q: &PrepareQc, ep: &Epoch) -> Result<View> {
    let (vote, view) = prepare_vote(req(q.vote.as_ref(), "vote")?, ep)?;
    ep.committee
        .verify_qc(ep.index, &msg_hash(MsgKind::PrepareVote, &vote), &q.sigs)?;
    Ok(view)
}

/// Verifies a PrepareQC whose header follows `parent` (see [`check_parent`])
/// and returns the view it was formed in.
pub fn verify_prepare_qc_with_parent(
    q: &PrepareQc,
    ep: &Epoch,
    parent: Option<&RoadBlockHeader>,
) -> Result<View> {
    let view = verify_prepare_qc(q, ep)?;
    check_parent(&prepared_header(q)?, ep, parent)?;
    Ok(view)
}

/// The road block header `q` prepares, in canonical form.
fn prepared_header(q: &PrepareQc) -> Result<RoadBlockHeader> {
    road_header(req(
        req(q.vote.as_ref(), "vote")?.header.as_ref(),
        "header",
    )?)
}

/// Verifies a signed timeout vote and returns its signer, view and the view
/// number of the latest PrepareQC it claims.
fn timeout_vote(v: &SignedTimeoutVote, ep: &Epoch) -> Result<([u8; 32], View, Option<u64>)> {
    let msg = req(v.msg.as_ref(), "msg")?;
    let sig = req(v.sig.as_ref(), "sig")?;
    ep.committee.check_chain(msg.chain_id)?;
    let w = req(msg.view.as_ref(), "view")?;
    let view = View {
        epoch: req(w.epoch_index, "epoch_index")?,
        index: req(w.index, "index")?,
        number: req(w.number, "number")?,
    };
    ep.check(view.epoch, view.index)?;
    let signer = key(&sig.key)?;
    if ep.committee.member(&signer).is_none() {
        bail!("timeout vote from a non-validator");
    }
    if !hot::verify(
        ep.index,
        &signer,
        &msg_hash(MsgKind::TimeoutVote, msg),
        req(sig.sig.as_deref(), "sig")?,
    ) {
        bail!("bad timeout vote signature");
    }
    Ok((signer, view, msg.latest_prepare_qc_view_number))
}

/// Checks that `qc` is present exactly when `number` is, and is the PrepareQC
/// of that number in `view`'s road.
fn latest_prepare_qc(
    qc: &Option<PrepareQc>,
    number: Option<u64>,
    view: View,
    ep: &Epoch,
) -> Result<()> {
    match (qc, number) {
        (None, None) => Ok(()),
        (Some(qc), Some(number)) => {
            if verify_prepare_qc(qc, ep)? != (View { number, ..view }) {
                bail!("latest PrepareQC of another view");
            }
            Ok(())
        }
        (None, Some(_)) => bail!("missing latest PrepareQC"),
        (Some(_), None) => bail!("unnecessary latest PrepareQC"),
    }
}

/// Verifies a timeout vote with the PrepareQC it carries; returns its signer and view.
pub fn verify_full_timeout_vote(v: &FullTimeoutVote, ep: &Epoch) -> Result<([u8; 32], View)> {
    let (signer, view, number) = timeout_vote(req(v.vote.as_ref(), "vote")?, ep)?;
    latest_prepare_qc(&v.latest_prepare_qc, number, view, ep)?;
    Ok((signer, view))
}

/// Verifies a TimeoutQC for the road after `parent`, the header of the last
/// CommitQC, and returns its view. The PrepareQC it holds must follow
/// `parent`, as the reproposal re-signs its header.
pub fn verify_timeout_qc(
    q: &TimeoutQc,
    ep: &Epoch,
    parent: Option<&RoadBlockHeader>,
) -> Result<View> {
    let index = next_road(ep, parent)?;
    let c = &ep.committee;
    if q.votes.is_empty() || q.votes.len() > c.members().len() {
        bail!("timeout QC of {} votes", q.votes.len());
    }
    let mut signers = Vec::with_capacity(q.votes.len());
    let (mut weight, mut view, mut latest) = (0, None, None);
    for v in &q.votes {
        let (signer, got, number) = timeout_vote(v, ep)?;
        if *view.get_or_insert(got) != got {
            bail!("timeout votes of different views");
        }
        if signers.contains(&signer) {
            bail!("duplicate timeout vote");
        }
        signers.push(signer);
        weight += c.member(&signer).unwrap().weight;
        latest = latest.max(number);
    }
    let view = view.unwrap();
    if view.index != index {
        bail!("timeout QC for road {}, want {index}", view.index);
    }
    if weight < c.quorum() {
        bail!("timeout weight {weight} below quorum {}", c.quorum());
    }
    latest_prepare_qc(&q.latest_prepare_qc, latest, view, ep)?;
    if let Some(qc) = &q.latest_prepare_qc {
        check_parent(&prepared_header(qc)?, ep, parent)?;
    }
    Ok(view)
}

fn nanos(t: &Timestamp) -> i128 {
    i128::from(t.seconds.unwrap()) * i128::from(NANOS) + i128::from(t.nanos.unwrap())
}

/// The `(first, next, last_hash)` of the lane range `h` holds for `lane`,
/// empty from 0 if it holds none.
pub fn lane_range(h: Option<&RoadBlockHeader>, lane: ([u8; 32], u64)) -> Result<(u64, u64, Hash)> {
    for r in h.into_iter().flat_map(|h| &h.lane_ranges) {
        if self::lane(r)? == lane {
            return Ok((
                r.first.unwrap(),
                r.next.unwrap(),
                bytes(&r.last_hash, "last_hash")?,
            ));
        }
    }
    Ok((0, 0, Hash::default()))
}

/// What a proposal for the current view must agree with.
pub struct ViewSpec<'a> {
    pub epoch: &'a Epoch,
    /// The header of the last CommitQC, if any.
    pub committed: Option<&'a RoadBlockHeader>,
    /// The timestamp the first road may carry.
    pub genesis: &'a Timestamp,
    pub view: View,
    /// The view of the TimeoutQC that started this view, if one did.
    pub timeout: Option<View>,
    pub view_timeout: std::time::Duration,
}

impl ViewSpec<'_> {
    /// The timestamps, in nanoseconds since the Unix epoch, a proposal for the
    /// view may carry.
    pub fn timestamps(&self) -> Result<std::ops::RangeInclusive<i128>> {
        let earliest = match self.committed {
            Some(h) => nanos(&timestamp(&h.timestamp)?) + 1_000,
            None => nanos(&timestamp(&Some(self.genesis.clone()))?),
        };
        let views = i128::from(self.view.number) + 1;
        Ok(earliest..=earliest + self.view_timeout.as_nanos() as i128 * views)
    }
}

/// Checks signatures against `c`, not the claims they sign. Returns the
/// first check that failed. Consensus can reuse cached results only for
/// signatures checked before that failure. Screens proposals for `view` and
/// prepare/commit votes, but not timeouts or proposal-carried PQ tip votes.
/// Success does not imply acceptance. `Node::push` dispatches independently
/// of the screen, except when the peer exceeds its bad-signature limit.
pub fn check_signatures(m: &Consensus, c: &Committee, view: View) -> Result<()> {
    match m {
        Consensus::Proposal(p) => check_proposal(p, c, view),
        Consensus::PrepareVote(v) => (|| {
            let m = req(v.msg.as_ref(), "msg")?;
            let header = road_header(req(m.header.as_ref(), "header")?)?;
            if header.epoch_index != Some(view.epoch) {
                bail!("vote for another epoch than {view:?}");
            }
            let vote = PrepareVote {
                header: Some(header),
                view_number: m.view_number,
            };
            check(
                view.epoch,
                req(v.sig.as_ref(), "sig")?,
                &msg_hash(MsgKind::PrepareVote, &vote),
                c,
            )
        })(),
        Consensus::CommitVote(v) => (|| {
            let m = req(v.msg.as_ref(), "msg")?;
            let header = road_header(req(m.header.as_ref(), "header")?)?;
            if header.epoch_index != Some(view.epoch) {
                bail!("vote for another epoch than {view:?}");
            }
            let vote = CommitVote {
                header: Some(header),
                view_number: m.view_number,
            };
            check(
                view.epoch,
                req(v.sig.as_ref(), "sig")?,
                &msg_hash(MsgKind::CommitVote, &vote),
                c,
            )
        })(),
        Consensus::TimeoutVote(_) | Consensus::TimeoutQc(_) => Ok(()),
    }
}

/// Checks the signature of `view`'s leader, then the LaneQCs consensus
/// verifies, with at most one signature per member.
fn check_proposal(p: &FullProposal, c: &Committee, view: View) -> Result<()> {
    let signed = req(p.proposal.as_ref(), "proposal")?;
    let msg = req(signed.msg.as_ref(), "msg")?;
    let header = road_header(req(msg.header.as_ref(), "header")?)?;
    let number = req(msg.view_number, "view_number")?;
    if (header.epoch_index, header.index, number)
        != (Some(view.epoch), Some(view.index), view.number)
    {
        bail!("proposal for another view than {view:?}");
    }
    let sig = req(signed.sig.as_ref(), "sig")?;
    if key(&sig.key)? != c.leader(view.index, view.number) {
        bail!("proposal not from the view's leader");
    }
    let proposal = Proposal {
        header: Some(header),
        view_number: Some(number),
    };
    check(view.epoch, sig, &msg_hash(MsgKind::Proposal, &proposal), c)?;
    let members = c.members().len();
    // Checking more than the cache keeps would evict the first signatures
    // before consensus looks them up.
    if members * members > ed25519::REMEMBERED / 2 {
        bail!("{members} validators are too many to check ahead");
    }
    if p.timeout_qc
        .as_ref()
        .is_some_and(|q| q.latest_prepare_qc.is_some())
    {
        return Ok(());
    }
    // Consensus verifies no LaneQC once any of these checks fails.
    let header = proposal.header.as_ref().unwrap();
    check_lane_qc_headers(p)?;
    check_range_lanes(header, c)?;
    for m in c.members() {
        let (first, next, _) = lane_range(Some(header), (m.key, m.joined))?;
        if first == next {
            continue;
        }
        let q = last_lane_qc(p, m).ok_or(Error::new("missing lane QC"))?;
        if q.header().and_then(|h| h.block_number) != Some(next - 1) {
            bail!("lane QC for another block than the range ends at");
        }
        if q.sigs.len() > members {
            bail!("{} signatures from {members} validators", q.sigs.len());
        }
        let hash = lane_vote_hash(req(q.vote.as_ref(), "vote")?);
        let mut signers = Vec::with_capacity(q.sigs.len());
        for s in &q.sigs {
            let signer = key(&s.key)?;
            if signers.contains(&signer) {
                bail!("duplicate signature");
            }
            signers.push(signer);
            check(view.epoch, s, &hash, c)?;
        }
    }
    Ok(())
}

/// Checks `sig` over `hash` if a member of `c` made it.
fn check(epoch: u64, sig: &Signature, hash: &Hash, c: &Committee) -> Result<()> {
    let signer = key(&sig.key)?;
    if c.member(&signer).is_none() {
        bail!("signer is not a validator");
    }
    if !hot::verify(epoch, &signer, hash, req(sig.sig.as_deref(), "sig")?) {
        return Err(Error::bad_signature("bad signature"));
    }
    Ok(())
}

/// Verifies the leader's proposal for `vs.view` and returns the proposal to
/// prepare-vote for.
pub fn verify_full_proposal(p: &FullProposal, vs: &ViewSpec) -> Result<Proposal> {
    let (ep, c) = (vs.epoch, &vs.epoch.committee);
    let signed = req(p.proposal.as_ref(), "proposal")?;
    let msg = req(signed.msg.as_ref(), "msg")?;
    let proposal = Proposal {
        header: Some(road_header(req(msg.header.as_ref(), "header")?)?),
        view_number: Some(req(msg.view_number, "view_number")?),
    };
    let header = proposal.header.as_ref().unwrap();
    let view = View {
        epoch: header.epoch_index.unwrap(),
        index: header.index.unwrap(),
        number: proposal.view_number.unwrap(),
    };
    if view != vs.view {
        bail!("proposal for view {view:?}, want {:?}", vs.view);
    }
    if !vs
        .timestamps()?
        .contains(&nanos(header.timestamp.as_ref().unwrap()))
    {
        bail!("proposal timestamp outside the view's range");
    }
    check_parent(header, ep, vs.committed)?;
    let sig = req(signed.sig.as_ref(), "sig")?;
    let signer = key(&sig.key)?;
    if signer != c.leader(view.index, view.number) {
        bail!("proposal not from the view's leader");
    }
    if !hot::verify(
        ep.index,
        &signer,
        &msg_hash(MsgKind::Proposal, &proposal),
        req(sig.sig.as_deref(), "sig")?,
    ) {
        bail!("bad proposal signature");
    }
    check_lane_qc_headers(p)?;
    let timeout = match &p.timeout_qc {
        Some(q) => Some((q, verify_timeout_qc(q, ep, vs.committed)?)),
        None => None,
    };
    if timeout.map(|t| t.1) != vs.timeout {
        bail!("proposal with an inconsistent TimeoutQC");
    }
    if let Some(pqc) = timeout.and_then(|t| t.0.latest_prepare_qc.as_ref()) {
        let vote = req(pqc.vote.as_ref(), "vote")?;
        let want = Proposal {
            header: Some(road_header(req(vote.header.as_ref(), "header")?)?),
            view_number: Some(view.number),
        };
        if !p.lane_qcs.is_empty() || proposal != want {
            bail!("proposal is not the reproposal its TimeoutQC requires");
        }
        return Ok(proposal);
    }
    ep.check(view.epoch, view.index)?;
    // A post-quantum committee certifies lane blocks by tip votes.
    let tips = if hot::enabled() {
        Some(TipVotes::verify(p, ep)?)
    } else {
        None
    };
    let mut tip_headers = match &tips {
        Some(_) => &p.tip_headers[..],
        None => &[],
    };
    for m in c.members() {
        let lane = (m.key, m.joined);
        let (first, next, last) = lane_range(Some(header), lane)?;
        if first == next {
            continue;
        }
        let qc = last_lane_qc(p, m).ok_or(Error::new("missing lane QC"))?;
        let certified = match &tips {
            Some(tips) => tips.certify(qc, m, &mut tip_headers)?,
            None => verify_lane_qc(qc, ep)?,
        };
        if qc.header().unwrap().block_number != Some(next - 1) || certified != last {
            bail!("lane QC for another block than the range ends at");
        }
    }
    if !tip_headers.is_empty() {
        bail!("tip headers that no lane range uses");
    }
    Ok(proposal)
}

/// The most headers that chain one lane's tips to its LaneQC's block.
pub const MAX_TIP_CHAIN: usize = 128;

/// The verified tip votes of a proposal.
pub struct TipVotes<'a> {
    ep: &'a Epoch,
    /// Each vote's signer weight and tips.
    votes: Vec<(u64, &'a [Tip])>,
}

impl<'a> TipVotes<'a> {
    /// Verifies every tip vote of `p`: each by another member of `ep`.
    pub fn verify(p: &'a FullProposal, ep: &'a Epoch) -> Result<Self> {
        let c = &ep.committee;
        if p.tip_votes.len() > c.members().len() {
            bail!(
                "{} tip votes from {} validators",
                p.tip_votes.len(),
                c.members().len()
            );
        }
        let mut signers = Vec::with_capacity(p.tip_votes.len());
        let mut votes = Vec::with_capacity(p.tip_votes.len());
        for v in &p.tip_votes {
            let signer = tip_vote_signer(v, ep)?;
            if signers.contains(&signer) {
                bail!("duplicate tip vote");
            }
            signers.push(signer);
            let weight = c.member(&signer).expect("a signer is a member").weight;
            votes.push((weight, &v.msg.as_ref().expect("a signed vote").tips[..]));
        }
        Ok(Self { ep, votes })
    }

    /// The hash of the header `q` names on `m`'s lane, once members of
    /// LaneQC weight voted a tip that is that block or chains to it through
    /// the head of `headers`, which this takes.
    pub fn certify(&self, q: &LaneQc, m: &Member, headers: &mut &[BlockHeader]) -> Result<Hash> {
        let c = &self.ep.committee;
        if !q.sigs.is_empty() {
            bail!("a lane QC with signatures beside tip votes");
        }
        let cut = lane_vote_in(req(q.vote.as_ref(), "vote")?, self.ep)?;
        let cut_hash = block_header_hash(cut)?;
        let mut number = req(cut.block_number, "block_number")?;
        // The hash of each block from the QC's on, by its distance from it.
        let mut chain = vec![cut_hash];
        while let Some((next, rest)) = headers.split_first() {
            if next.lane_id != cut.lane_id {
                break;
            }
            let Some(next_number) = number.checked_add(1) else {
                bail!("a tip header block number overflowed");
            };
            number = next_number;
            let parent = next.parent_hash.as_deref();
            if next.block_number != Some(number) || parent != chain.last().map(|h| &h[..]) {
                bail!("a tip header that does not extend its lane");
            }
            if chain.len() > MAX_TIP_CHAIN {
                bail!("more than {MAX_TIP_CHAIN} tip headers on a lane");
            }
            chain.push(block_header_hash(next)?);
            *headers = rest;
        }
        let lane = c.members().iter().position(|other| other.key == m.key);
        let lane = lane.expect("a member of the committee");
        let first = number - (chain.len() as u64 - 1);
        let covers = |tips: &[Tip]| {
            let tip = &tips[lane];
            let at = tip.number.and_then(|n| n.checked_sub(first));
            let voted = at.and_then(|at| chain.get(usize::try_from(at).ok()?));
            voted.is_some_and(|hash| tip.hash.as_deref() == Some(&hash[..]))
        };
        let voted = self.votes.iter().filter(|(_, tips)| covers(tips));
        let weight: u64 = voted.map(|(weight, _)| weight).sum();
        if weight <= c.faulty() {
            bail!(
                "tip vote weight {weight} below the lane quorum {}",
                c.faulty() + 1
            );
        }
        Ok(cut_hash)
    }
}

/// Verifies a tip vote of a member of `ep`'s committee: one tip for each
/// lane, in `ep`. Returns its signer.
pub fn tip_vote_signer(v: &SignedTipVote, ep: &Epoch) -> Result<[u8; 32]> {
    let vote = req(v.msg.as_ref(), "msg")?;
    ep.committee.check_chain(vote.chain_id)?;
    let index = req(vote.epoch_index, "epoch_index")?;
    if index != ep.index {
        bail!("epoch_index: got {index}, want {}", ep.index);
    }
    req(vote.seq, "seq")?;
    if vote.tips.len() != ep.committee.members().len() {
        bail!(
            "{} tips for {} lanes",
            vote.tips.len(),
            ep.committee.members().len()
        );
    }
    // A tip is a number and a hash or neither, so a vote has a bounded size.
    let well_formed = |tip: &Tip| match (&tip.number, &tip.hash) {
        (None, None) => true,
        (Some(_), Some(hash)) => hash.len() == 32,
        _ => false,
    };
    if !vote.tips.iter().all(well_formed) {
        bail!("a tip that is not a block number and a hash");
    }
    signer(ep.index, &v.sig, &tip_vote_hash(vote), &ep.committee)
}

/// The hash a member signs to vote `v`.
pub fn tip_vote_hash(v: &TipVote) -> Hash {
    msg_hash(MsgKind::TipVote, v)
}

/// Checks that each of `p`'s LaneQCs names its block and lane.
fn check_lane_qc_headers(p: &FullProposal) -> Result<()> {
    if p.lane_qcs.len() > MAX_VALIDATORS {
        bail!("{} lane QCs", p.lane_qcs.len());
    }
    for q in &p.lane_qcs {
        let h = req(q.header(), "lane QC vote")?;
        req(h.chain_id, "chain_id")?;
        req(h.block_number, "block_number")?;
        let l = req(h.lane_id.as_ref(), "lane_id")?;
        key(&l.validator)?;
        req(l.joined, "joined")?;
    }
    Ok(())
}

/// Checks the lane membership and range cap of the epoch.
pub fn check_range_lanes(header: &RoadBlockHeader, c: &Committee) -> Result<()> {
    for r in &header.lane_ranges {
        let (k, joined) = lane(r)?;
        if c.member(&k).is_none_or(|m| m.joined != joined) {
            bail!("lane range for a lane outside the committee");
        }
        let len = req(r.next, "next")?
            .checked_sub(req(r.first, "first")?)
            .ok_or_else(|| Error::new("reversed lane range"))?;
        if len > c.limits.range() {
            bail!("lane range of {len} blocks");
        }
    }
    Ok(())
}

/// The LaneQC `p` carries for `m`'s lane. sei-tendermint keys the QCs by
/// lane, so the last one for a lane wins.
pub fn last_lane_qc<'a>(p: &'a FullProposal, m: &Member) -> Option<&'a LaneQc> {
    p.lane_qcs.iter().rev().find(|q| {
        q.header()
            .and_then(|h| h.lane_id.as_ref())
            .is_some_and(|l| {
                l.validator.as_ref().and_then(|k| k.ed25519.as_deref()) == Some(&m.key[..])
                    && l.joined == Some(m.joined)
            })
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use prost::Message;

    use super::*;

    pub(crate) struct Golden {
        pub epoch: Epoch,
        pub fqc: FullCommitQc,
        pub road_hash: Hash,
        pub blocks: Vec<Block>,
        pub app_qc: AppQc,
    }

    /// sei-chain's lane vote, its wire forms and a LaneQC of 3
    /// of its 4 members, from `testdata/lane_vote.json`.
    #[test]
    fn lane_vote_vectors() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../testdata/lane_vote.json")).unwrap();
        let raw = |v: &serde_json::Value| hex::decode(v.as_str().unwrap()).unwrap();
        let keys: Vec<[u8; 32]> = v["members"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| raw(&m["key"]).try_into().unwrap())
            .collect();
        let members = keys.iter().map(|&key| Member {
            key,
            joined: 0,
            weight: 1,
        });
        let mut ep = Epoch {
            index: v["epoch_index"].as_u64().unwrap(),
            first_road: 0,
            next_road: u64::MAX,
            committee: Committee::new(713715, members.collect()).unwrap(),
        };
        let vote = LaneVote::decode(&raw(&v["lane_vote"])[..]).unwrap();
        let header = vote.header.as_ref().unwrap();
        assert_eq!(vote.encode_to_vec(), raw(&v["lane_vote"]));
        assert_eq!(header.encode_to_vec(), raw(&v["header"]));
        assert_eq!(lane_vote_hash(&vote).to_vec(), raw(&v["msg_hash"]));
        let signed = v["signed_lane_vote"].as_array().unwrap();
        for (s, key) in signed.iter().zip(&keys) {
            let s = raw(s);
            let vote = SignedLaneVote::decode(&s[..]).unwrap();
            assert_eq!(vote.encode_to_vec(), s);
            assert_eq!(verify_lane_vote(&vote, &ep).unwrap().0, *key);
        }
        let wire = raw(&v["giga_lane_vote"]);
        let msg = crate::giga::LaneVote::decode(&wire[..]).unwrap();
        assert_eq!(msg.encode_to_vec(), wire);
        let vote = msg.lane_vote.unwrap();
        let qc = LaneQc::decode(&raw(&v["lane_qc"])[..]).unwrap();
        assert_eq!(qc.encode_to_vec(), raw(&v["lane_qc"]));
        let hash = block_header_hash(header).unwrap();
        assert_eq!(verify_lane_vote(&vote, &ep).unwrap().1, hash);
        assert_eq!(verify_lane_qc(&qc, &ep).unwrap(), hash);
        ep.index += 1;
        assert!(verify_lane_vote(&vote, &ep).is_err());
        assert!(verify_lane_qc(&qc, &ep).is_err());
    }

    /// Certificates signed by sei-tendermint for a 4-validator committee at
    /// road 150 of epoch 3, which spans roads [100, 200).
    pub(crate) fn golden() -> Golden {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../testdata/autobahn_golden.json")).unwrap();
        let raw = |v: &serde_json::Value| hex::decode(v.as_str().unwrap()).unwrap();
        let members = v["members"].as_array().unwrap().iter();
        let members = members.map(|m| Member {
            key: raw(&m["key"]).try_into().unwrap(),
            joined: m["joined"].as_u64().unwrap(),
            weight: m["weight"].as_u64().unwrap(),
        });
        Golden {
            epoch: Epoch {
                index: 3,
                first_road: 100,
                next_road: 200,
                committee: Committee::new(713715, members.collect()).unwrap(),
            },
            fqc: FullCommitQc::decode(&raw(&v["fqc"])[..]).unwrap(),
            road_hash: raw(&v["road_hash"]).try_into().unwrap(),
            blocks: v["blocks"]
                .as_array()
                .unwrap()
                .iter()
                .map(|b| Block::decode(&raw(b)[..]).unwrap())
                .collect(),
            app_qc: AppQc::decode(&raw(&v["app_qc"])[..]).unwrap(),
        }
    }

    #[test]
    fn verifies_live_certificates() {
        let g = golden();
        let road = verify_full_commit_qc(&g.fqc, &g.epoch).unwrap();
        assert_eq!((road.index(), road.hash), (150, g.road_hash));
        assert_eq!(road.header_hashes.len(), g.blocks.len());
        for (b, h) in g.blocks.iter().zip(&road.header_hashes) {
            verify_block(b, h).unwrap();
        }
        let p = verify_app_qc(&g.app_qc, &g.epoch).unwrap();
        assert_eq!((p.road_index, p.epoch_index), (Some(150), Some(3)));
    }

    #[test]
    fn verifies_state_sync_proofs() {
        use crate::autobahn::{CommitVote, RoadBlockHeader, Timestamp};
        let seed = [9u8; 32];
        let pk = ed25519::public(&seed);
        let epoch = Epoch {
            index: 3,
            first_road: 100,
            next_road: 200,
            committee: Committee::new(
                713715,
                vec![Member {
                    key: pk,
                    joined: 0,
                    weight: 1,
                }],
            )
            .unwrap(),
        };
        let mut data = [0u8; 177];
        data[0] = 2;
        data[1..9].copy_from_slice(&713715u64.to_be_bytes());
        data[9..17].copy_from_slice(&150u64.to_be_bytes());
        let hash_data = |data: &[u8]| -> Hash {
            Sha256::digest([b"sei-apphash".as_slice(), data].concat()).into()
        };
        let want = hash_data(&data);

        let header = RoadBlockHeader {
            index: Some(150),
            epoch_index: Some(3),
            lane_ranges: Vec::new(),
            timestamp: Some(Timestamp {
                seconds: Some(1_700_000_000),
                nanos: Some(0),
            }),
            parent_hash: Some(vec![0u8; 32]),
            chain_id: Some(713715),
        };
        let commit_vote = CommitVote {
            header: Some(header),
            view_number: Some(1),
        };
        let commit_sig = ed25519::sign(
            &seed,
            Some(TAG),
            &msg_hash(MsgKind::CommitVote, &commit_vote),
        );
        let app_vote = AppProposal {
            road_index: Some(150),
            epoch_index: Some(3),
            app_hash: Some(want.to_vec()),
            chain_id: Some(713715),
        };
        let app_sig = ed25519::sign(&seed, Some(TAG), &msg_hash(MsgKind::AppVote, &app_vote));
        let pub_key = Some(PublicKey {
            ed25519: Some(pk.to_vec()),
        });
        let base = StateSyncProof {
            app_qc: Some(AppQc {
                vote: Some(app_vote),
                sigs: vec![Signature {
                    key: pub_key.clone(),
                    sig: Some(app_sig.to_vec()),
                }],
            }),
            app_hash_data: Some(data.to_vec()),
            commit_qc_v2: Some(CommitQc {
                vote: Some(commit_vote),
                sigs: vec![Signature {
                    key: pub_key,
                    sig: Some(commit_sig.to_vec()),
                }],
            }),
        };

        let (road, app_hash) = verify_state_sync_proof(&base, &epoch).unwrap();
        assert_eq!((road.index(), app_hash), (150, want));

        let tampers: [fn(&mut StateSyncProof); 8] = [
            |p| p.commit_qc_v2 = None,
            |p| p.app_qc = None,
            |p| p.app_qc.as_mut().unwrap().vote.as_mut().unwrap().road_index = Some(151),
            |p| p.app_hash_data = None,
            |p| p.app_hash_data = Some(Vec::new()),
            |p| p.app_hash_data.as_mut().unwrap()[0] = 1,
            |p| p.app_hash_data.as_mut().unwrap()[9..17].copy_from_slice(&151u64.to_be_bytes()),
            |p| p.app_hash_data.as_mut().unwrap()[176] ^= 1,
        ];
        for tamper in tampers {
            let mut p = base.clone();
            tamper(&mut p);
            assert!(verify_state_sync_proof(&p, &epoch).is_err());
        }

        // A record of another chain, under its own hash.
        for chain_id in [0u64, 1, 713716] {
            data[1..9].copy_from_slice(&chain_id.to_be_bytes());
            let err = verify_app_hash_data(Some(&data), &epoch.committee, 150, hash_data(&data))
                .unwrap_err();
            assert_eq!(
                err.to_string(),
                format!("app_hash_data: wrong chain ID: got {chain_id}, want 713715")
            );
        }
    }

    #[test]
    fn rejects_a_hash_on_an_empty_lane_range() {
        let g = golden();
        let vote = g.fqc.qc.as_ref().unwrap().vote.as_ref().unwrap();
        let mut h = vote.header.clone().unwrap();
        let r = &mut h.lane_ranges[0];
        assert_ne!(r.last_hash, Some(vec![0; 32]));
        (r.first, r.next) = (Some(1), Some(1));
        assert!(road_header(&h).is_err());
        allowing_hashed_empty_ranges(|| road_header(&h)).unwrap();
        assert!(road_header(&h).is_err());
        h.lane_ranges[0].last_hash = Some(vec![0; 32]);
        road_header(&h).unwrap();
    }

    #[test]
    fn rejects_timestamps_out_of_range() {
        let g = golden();
        let vote = g.fqc.qc.as_ref().unwrap().vote.as_ref().unwrap();
        let mut h = vote.header.clone().unwrap();
        let mut b = g.blocks[0].clone();
        let cases = [
            (0, 0, true),
            (i64::MAX, 999_999_999, true),
            (1, 1_000_000_000, false),
            (1, -1, false),
            (-1, 999_999_999, false),
            (i64::MIN, 0, false),
        ];
        for (seconds, nanos, valid) in cases {
            h.timestamp = Some(Timestamp {
                seconds: Some(seconds),
                nanos: Some(nanos),
            });
            assert_eq!(road_header(&h).is_ok(), valid, "{seconds}s {nanos}ns");
            let payload = b.payload.as_mut().unwrap();
            payload.created_at = h.timestamp.clone();
            let payload_hash = hash(payload).to_vec();
            let header = b.header.as_mut().unwrap();
            header.payload_hash = Some(payload_hash);
            let want = block_header_hash(header).unwrap();
            assert_eq!(
                verify_block(&b, &want).is_ok(),
                valid,
                "{seconds}s {nanos}ns"
            );
        }
        let road = verify_full_commit_qc(&g.fqc, &g.epoch).unwrap();
        let mut b = g.blocks[0].clone();
        let t = b.payload.as_mut().unwrap().created_at.as_mut().unwrap();
        t.seconds = t.seconds.map(|s| s - 1);
        t.nanos = t.nanos.map(|n| n + 1_000_000_000);
        assert!(verify_block(&b, &road.header_hashes[0]).is_err());
    }

    #[test]
    fn hashes_lane_ranges_in_lane_order() {
        fn ranges(g: &mut Golden) -> &mut Vec<LaneRange> {
            let vote = g.fqc.qc.as_mut().unwrap().vote.as_mut().unwrap();
            &mut vote.header.as_mut().unwrap().lane_ranges
        }
        let mut g = golden();
        ranges(&mut g).reverse();
        assert_eq!(
            verify_full_commit_qc(&g.fqc, &g.epoch).unwrap().hash,
            g.road_hash
        );
        let dup = ranges(&mut g)[0].clone();
        ranges(&mut g).push(dup);
        assert!(verify_full_commit_qc(&g.fqc, &g.epoch).is_err());
    }

    #[test]
    fn rejects_bad_certificates() {
        type Tamper = fn(&mut Golden);
        let cases: &[(&str, Tamper)] = &[
            ("below quorum", |g| {
                g.fqc.qc.as_mut().unwrap().sigs.truncate(2)
            }),
            ("duplicate signer", |g| {
                let sigs = &mut g.fqc.qc.as_mut().unwrap().sigs;
                sigs[1] = sigs[0].clone();
            }),
            ("other epoch", |g| g.epoch.index = 4),
            ("road outside epoch", |g| g.epoch.next_road = 150),
            ("other view", |g| {
                g.fqc
                    .qc
                    .as_mut()
                    .unwrap()
                    .vote
                    .as_mut()
                    .unwrap()
                    .view_number = Some(3)
            }),
            ("missing header", |g| drop(g.fqc.headers.pop())),
            ("reordered headers", |g| g.fqc.headers.swap(0, 1)),
            ("altered header", |g| {
                g.fqc.headers[0].payload_hash = Some(vec![1; 32])
            }),
            ("non-member", |g| {
                let mut m = g.epoch.committee.members().to_vec();
                m[0].key = [7; 32];
                g.epoch.committee = Committee::new(713715, m).unwrap();
            }),
        ];
        for (name, tamper) in cases {
            let mut g = golden();
            tamper(&mut g);
            assert!(verify_full_commit_qc(&g.fqc, &g.epoch).is_err(), "{name}");
        }

        let mut g = golden();
        g.app_qc.vote.as_mut().unwrap().app_hash = Some(vec![0; 32]);
        assert!(verify_app_qc(&g.app_qc, &g.epoch).is_err());
    }

    #[test]
    fn rejects_bad_blocks() {
        let g = golden();
        let road = verify_full_commit_qc(&g.fqc, &g.epoch).unwrap();
        assert!(verify_block(&g.blocks[0], &road.header_hashes[1]).is_err());
        let mut b = g.blocks[0].clone();
        b.payload.as_mut().unwrap().txs.push(vec![1]);
        assert!(verify_block(&b, &road.header_hashes[0]).is_err());
        b.payload.as_mut().unwrap().txs = vec![vec![]; MAX_TXS + 1];
        assert!(verify_block(&b, &road.header_hashes[0]).is_err());
    }

    #[test]
    fn rejects_bad_committees() {
        let m = Member {
            key: [1; 32],
            joined: 0,
            weight: 1,
        };
        assert!(Committee::new(713715, vec![]).is_err());
        assert!(Committee::new(713715, vec![m, m]).is_err());
        assert!(Committee::new(713715, vec![Member { weight: 0, ..m }]).is_err());
        let big = Member {
            key: [2; 32],
            weight: u64::MAX,
            ..m
        };
        assert!(Committee::new(713715, vec![m, big]).is_err());
        assert_eq!(Committee::new(713715, vec![m]).unwrap().quorum(), 1);
    }

    fn hex_key<const N: usize>(v: &serde_json::Value) -> [u8; N] {
        let hex = v.as_str().unwrap();
        hex::decode(hex.strip_prefix("0x").unwrap_or(hex))
            .unwrap()
            .try_into()
            .unwrap()
    }

    /// The committee of unequal weights in a sei-tendermint vector file.
    fn weighted(v: &serde_json::Value) -> Committee {
        let members = v["Members"].as_array().unwrap().iter().map(|m| Member {
            key: hex_key(&m["Key"]),
            joined: 0,
            weight: m["Weight"].as_u64().unwrap(),
        });
        Committee::new(713715, members.collect()).unwrap()
    }

    #[test]
    fn checks_a_road_against_its_parent() {
        let key = [3; 32];
        let ep = Epoch {
            index: 0,
            first_road: 5,
            next_road: 10,
            committee: Committee::new(
                713715,
                vec![Member {
                    key,
                    joined: 0,
                    weight: 1,
                }],
            )
            .unwrap(),
        };
        let road = |index, parent: Option<&RoadBlockHeader>, first, next| RoadBlockHeader {
            chain_id: Some(713715),
            index: Some(index),
            parent_hash: parent.map(|h| hash(h).to_vec()),
            lane_ranges: vec![LaneRange {
                first: Some(first),
                next: Some(next),
                last_hash: Some(vec![1; 32]),
                lane_id: Some(crate::autobahn::LaneId {
                    validator: Some(PublicKey {
                        ed25519: Some(key.to_vec()),
                    }),
                    joined: Some(0),
                }),
            }],
            ..RoadBlockHeader::default()
        };
        let first = road(5, None, 0, 2);
        check_parent(&first, &ep, None).unwrap();
        check_parent(&road(6, Some(&first), 2, 3), &ep, Some(&first)).unwrap();
        for (header, parent) in [
            (road(6, None, 0, 2), None),
            (road(5, None, 1, 2), None),
            (road(7, Some(&first), 2, 3), Some(&first)),
            (road(6, Some(&first), 1, 3), Some(&first)),
            (road(6, Some(&first), 3, 4), Some(&first)),
            (road(6, None, 2, 3), Some(&first)),
            (first.clone(), Some(&first)),
        ] {
            assert!(check_parent(&header, &ep, parent).is_err(), "{header:?}");
        }
    }

    #[test]
    fn verifies_vote_signers_by_members_only() {
        let seed = [7; 32];
        let key = ed25519::public(&seed);
        let c = Committee::new(
            713715,
            vec![Member {
                key,
                joined: 0,
                weight: 1,
            }],
        )
        .unwrap();
        let sig = |seed: &[u8; 32], hash: &Hash| {
            Some(Signature {
                key: Some(PublicKey {
                    ed25519: Some(ed25519::public(seed).to_vec()),
                }),
                sig: Some(ed25519::sign(seed, Some(TAG), hash).to_vec()),
            })
        };
        let header = BlockHeader {
            chain_id: Some(713715),
            lane_id: Some(crate::autobahn::LaneId {
                validator: Some(PublicKey {
                    ed25519: Some(key.to_vec()),
                }),
                joined: Some(0),
            }),
            block_number: Some(0),
            parent_hash: Some(vec![0; 32]),
            payload_hash: Some(vec![0; 32]),
        };
        let hash = block_header_hash(&header).unwrap();
        let vote = LaneVote {
            epoch_index: Some(0),
            header: Some(header.clone()),
        };
        let lane = |seed| SignedLaneVote {
            sig: sig(seed, &lane_vote_hash(&vote)),
            msg: Some(vote.clone()),
        };
        assert_eq!(lane_vote_signer(&lane(&seed), &c).unwrap(), (key, hash));
        assert!(!lane_vote_signer(&lane(&[8; 32]), &c)
            .unwrap_err()
            .is_bad_signature());
        let mut other = lane(&seed);
        other.msg.as_mut().unwrap().epoch_index = Some(1);
        assert!(lane_vote_signer(&other, &c).unwrap_err().is_bad_signature());

        let vote = AppProposal {
            chain_id: Some(713715),
            road_index: Some(3),
            app_hash: Some(vec![1; 32]),
            epoch_index: Some(0),
        };
        let app = |seed| SignedAppVote {
            sig: sig(seed, &msg_hash(MsgKind::AppVote, &vote)),
            msg: Some(vote.clone()),
        };
        assert_eq!(
            app_vote_signer(&app(&seed), &c).unwrap(),
            (key, vote.clone())
        );
        assert!(!app_vote_signer(&app(&[8; 32]), &c)
            .unwrap_err()
            .is_bad_signature());
        let mut other = app(&seed);
        other.msg.as_mut().unwrap().road_index = Some(4);
        assert!(app_vote_signer(&other, &c).unwrap_err().is_bad_signature());
    }

    /// Each message is accepted when it names the committee's chain. Another
    /// chain ID or none is refused as such even when its signature is bad.
    #[test]
    fn checks_the_chain_id_before_signatures() {
        use crate::autobahn::{LaneId, SignedProposal, TimeoutVote};
        const CHAIN: u64 = 713_715;
        let seed = [7; 32];
        let me = ed25519::public(&seed);
        let pk = || {
            Some(PublicKey {
                ed25519: Some(me.to_vec()),
            })
        };
        let member = Member {
            key: me,
            joined: 0,
            weight: 1,
        };
        let ep = Epoch {
            index: 0,
            first_road: 0,
            next_road: 10,
            committee: Committee::new(CHAIN, vec![member]).unwrap(),
        };
        let sign = |valid: bool, hash: Hash| {
            let mut sig = ed25519::sign(&seed, Some(TAG), &hash);
            sig[0] ^= u8::from(!valid);
            Signature {
                key: pk(),
                sig: Some(sig.to_vec()),
            }
        };
        let road = |chain_id| {
            Some(RoadBlockHeader {
                chain_id,
                index: Some(0),
                epoch_index: Some(0),
                timestamp: Some(Timestamp {
                    seconds: Some(0),
                    nanos: Some(0),
                }),
                ..RoadBlockHeader::default()
            })
        };
        let lane = |chain_id| LaneVote {
            epoch_index: Some(0),
            header: Some(BlockHeader {
                chain_id,
                lane_id: Some(LaneId {
                    validator: pk(),
                    joined: Some(0),
                }),
                block_number: Some(0),
                parent_hash: Some(vec![0; 32]),
                payload_hash: Some(vec![0; 32]),
            }),
        };
        let app = |chain_id| AppProposal {
            chain_id,
            road_index: Some(0),
            app_hash: Some(vec![1; 32]),
            epoch_index: Some(0),
        };
        let prepare = |chain_id| PrepareVote {
            header: road(chain_id),
            view_number: Some(0),
        };
        let commit = |chain_id| CommitVote {
            header: road(chain_id),
            view_number: Some(0),
        };
        let timeout = |chain_id| {
            let msg = TimeoutVote {
                chain_id,
                view: Some(crate::autobahn::View {
                    epoch_index: Some(0),
                    index: Some(0),
                    number: Some(0),
                }),
                latest_prepare_qc_view_number: None,
            };
            (msg_hash(MsgKind::TimeoutVote, &msg), msg)
        };

        type Check<'a> = (&'a str, &'a dyn Fn(Option<u64>, bool) -> Result<()>);
        let checks: [Check<'_>; 11] = [
            ("lane vote", &|id, valid| {
                let vote = SignedLaneVote {
                    sig: Some(sign(valid, lane_vote_hash(&lane(id)))),
                    msg: Some(lane(id)),
                };
                verify_lane_vote(&vote, &ep)?;
                lane_vote_signer(&vote, &ep.committee).map(drop)
            }),
            ("LaneQC", &|id, valid| {
                let qc = LaneQc {
                    sigs: vec![sign(valid, lane_vote_hash(&lane(id)))],
                    vote: Some(lane(id)),
                };
                verify_lane_qc(&qc, &ep).map(drop)
            }),
            ("proposal", &|id, valid| {
                let msg = Proposal {
                    header: road(id),
                    view_number: Some(0),
                };
                let proposal = FullProposal {
                    proposal: Some(SignedProposal {
                        sig: Some(sign(valid, msg_hash(MsgKind::Proposal, &msg))),
                        msg: Some(msg),
                    }),
                    ..FullProposal::default()
                };
                let spec = ViewSpec {
                    epoch: &ep,
                    view: View {
                        epoch: 0,
                        index: 0,
                        number: 0,
                    },
                    committed: None,
                    genesis: &Timestamp {
                        seconds: Some(0),
                        nanos: Some(0),
                    },
                    timeout: None,
                    view_timeout: std::time::Duration::ZERO,
                };
                verify_full_proposal(&proposal, &spec).map(drop)
            }),
            ("prepare vote", &|id, valid| {
                let vote = SignedPrepareVote {
                    sig: Some(sign(valid, msg_hash(MsgKind::PrepareVote, &prepare(id)))),
                    msg: Some(prepare(id)),
                };
                verify_prepare_vote(&vote, &ep).map(drop)
            }),
            ("PrepareQC", &|id, valid| {
                let qc = PrepareQc {
                    sigs: vec![sign(valid, msg_hash(MsgKind::PrepareVote, &prepare(id)))],
                    vote: Some(prepare(id)),
                };
                verify_prepare_qc(&qc, &ep).map(drop)
            }),
            ("commit vote", &|id, valid| {
                let vote = SignedCommitVote {
                    sig: Some(sign(valid, msg_hash(MsgKind::CommitVote, &commit(id)))),
                    msg: Some(commit(id)),
                };
                verify_commit_vote(&vote, &ep).map(drop)
            }),
            ("CommitQC", &|id, valid| {
                let qc = CommitQc {
                    sigs: vec![sign(valid, msg_hash(MsgKind::CommitVote, &commit(id)))],
                    vote: Some(commit(id)),
                };
                verify_commit_qc(&qc, &ep).map(drop)
            }),
            ("timeout vote", &|id, valid| {
                let (hash, msg) = timeout(id);
                let vote = FullTimeoutVote {
                    vote: Some(SignedTimeoutVote {
                        msg: Some(msg),
                        sig: Some(sign(valid, hash)),
                    }),
                    latest_prepare_qc: None,
                };
                verify_full_timeout_vote(&vote, &ep).map(drop)
            }),
            ("TimeoutQC", &|id, valid| {
                let (hash, msg) = timeout(id);
                let qc = TimeoutQc {
                    votes: vec![SignedTimeoutVote {
                        msg: Some(msg),
                        sig: Some(sign(valid, hash)),
                    }],
                    latest_prepare_qc: None,
                };
                verify_timeout_qc(&qc, &ep, None).map(drop)
            }),
            ("app vote", &|id, valid| {
                let vote = SignedAppVote {
                    sig: Some(sign(valid, msg_hash(MsgKind::AppVote, &app(id)))),
                    msg: Some(app(id)),
                };
                verify_app_vote(&vote, &ep)?;
                app_vote_signer(&vote, &ep.committee).map(drop)
            }),
            ("AppQC", &|id, valid| {
                let qc = AppQc {
                    sigs: vec![sign(valid, msg_hash(MsgKind::AppVote, &app(id)))],
                    vote: Some(app(id)),
                };
                verify_app_qc(&qc, &ep).map(drop)
            }),
        ];
        for (name, check) in checks {
            check(Some(CHAIN), true).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert!(check(Some(CHAIN), false).is_err(), "{name}");
            for valid in [true, false] {
                for (id, want) in [
                    (Some(CHAIN + 1), "wrong chain ID: got 713716, want 713715"),
                    (Some(0), "wrong chain ID: got 0, want 713715"),
                    (None, "chain_id"),
                ] {
                    let error = check(id, valid).unwrap_err().to_string();
                    assert!(error.contains(want), "{name}: {error}");
                }
            }
        }
    }

    #[test]
    fn checks_a_lane_range_before_its_lane_qc_signatures() {
        const FIRST: u64 = 27;
        const MAX_LANE_RANGE: u64 = 13;
        use crate::autobahn::{LaneId, SignedProposal};
        let seed = [7; 32];
        let me = ed25519::public(&seed);
        let c = Committee::new(
            713715,
            vec![Member {
                key: me,
                joined: 0,
                weight: 1,
            }],
        )
        .unwrap()
        .with_lane_limits(LaneLimits::new(MAX_LANE_RANGE, 20).unwrap());
        let view = View {
            epoch: 0,
            index: 0,
            number: 0,
        };
        let pk = || {
            Some(PublicKey {
                ed25519: Some(me.to_vec()),
            })
        };
        let lane_id = || {
            Some(LaneId {
                validator: pk(),
                joined: Some(0),
            })
        };
        // A proposal signed by the leader whose range of its lane ends at
        // `next`, with a LaneQC for `block` that carries a bad signature.
        let why = |next: u64, block: u64| {
            let proposal = Proposal {
                header: Some(RoadBlockHeader {
                    chain_id: Some(713715),
                    timestamp: Some(Timestamp {
                        seconds: Some(0),
                        nanos: Some(0),
                    }),
                    lane_ranges: vec![LaneRange {
                        first: Some(FIRST),
                        next: Some(next),
                        last_hash: Some(vec![1; 32]),
                        lane_id: lane_id(),
                    }],
                    epoch_index: Some(0),
                    index: Some(0),
                    parent_hash: None,
                }),
                view_number: Some(0),
            };
            let sig = ed25519::sign(&seed, Some(TAG), &msg_hash(MsgKind::Proposal, &proposal));
            let qc = LaneQc {
                vote: Some(LaneVote {
                    epoch_index: Some(0),
                    header: Some(BlockHeader {
                        chain_id: Some(713715),
                        block_number: Some(block),
                        parent_hash: Some(vec![0; 32]),
                        payload_hash: Some(vec![0; 32]),
                        lane_id: lane_id(),
                    }),
                }),
                sigs: vec![Signature {
                    key: pk(),
                    sig: Some(vec![0; 64]),
                }],
            };
            let p = FullProposal {
                lane_qcs: vec![qc],
                proposal: Some(SignedProposal {
                    msg: Some(proposal),
                    sig: Some(Signature {
                        key: pk(),
                        sig: Some(sig.to_vec()),
                    }),
                }),
                ..Default::default()
            };
            check_proposal(&p, &c, view).unwrap_err().to_string()
        };
        let end = FIRST + MAX_LANE_RANGE;
        assert_eq!(why(end, end - 1), "bad signature");
        assert_eq!(
            why(end + 1, end),
            format!("lane range of {} blocks", MAX_LANE_RANGE + 1)
        );
        assert_eq!(
            why(end, end - 2),
            "lane QC for another block than the range ends at"
        );
    }

    /// Leaders sei-tendermint picks for a committee of unequal weights.
    #[test]
    fn leader_matches_sei_tendermint() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../testdata/leader.json")).unwrap();
        let c = weighted(&v);
        for l in v["Leaders"].as_array().unwrap() {
            let (index, number) = (l["Index"].as_u64().unwrap(), l["Number"].as_u64().unwrap());
            assert_eq!(
                c.leader(index, number),
                hex_key(&l["Leader"]),
                "{index}/{number}"
            );
        }
    }

    /// The shard owners sei-tendermint's `EvmShard` picks for that committee.
    #[test]
    fn evm_shard_matches_sei_tendermint() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../testdata/shard.json")).unwrap();
        let c = weighted(&v);
        for s in v["Shards"].as_array().unwrap() {
            let sender = hex_key(&s["Sender"]);
            assert_eq!(
                c.evm_shard(&sender),
                hex_key(&s["Owner"]),
                "{}",
                s["Sender"]
            );
        }
    }

    /// Harpoon's shardRouting (sei-load's `Committee.Owner`) picks the same
    /// owners as `Committee::evm_shard` for both classical and PQ committees.
    #[test]
    fn evm_shard_matches_harpoon_shard_routing() {
        let validators = [
            (
                "9fe44bf229883f2648de8a6b9b6f49b08fa02f7b8a441045512aa9e97b305faf",
                7u64,
            ),
            (
                "0a5c8f804ffc78eb1a643fb49c81159ecdf39c7c52f988e24faa40ad7e0042d2",
                1u64,
            ),
            (
                "a7164adb758da78d811dcedd3ac9dd6fde967b8992d5f26c56440f2223517395",
                1u64,
            ),
            (
                "1252603b3afbefaa2d67e0a7694e6860fa450c9c9b4feb912617cea32100aa1c",
                1u64,
            ),
        ];
        let keys: Vec<[u8; 32]> = validators
            .iter()
            .map(|(k, _)| hex::decode(k).unwrap().try_into().unwrap())
            .collect();
        let members = keys
            .iter()
            .zip(validators.iter().map(|(_, w)| *w))
            .map(|(&key, weight)| Member {
                key,
                joined: 0,
                weight,
            })
            .collect();
        let c = Committee::new(713715, members).unwrap();
        // Vectors from sei-load/sender/testdata/evmshard_7111.json.
        let vectors = [
            ("005ab63fa4af4aee330698cfbe068cb44c330c5e", 2usize),
            ("032dbdfd62a06a26448d711d3952baf86a93f7e4", 0),
            ("07b481a6c080caec721fb2cc229afe215da258df", 3),
            ("0d29cd5d3f7a381bea7b09a191c035949471c6fc", 1),
            ("13f169d2e92fb618e7727520a5eca6cd1fa34398", 3),
        ];
        for (sender_hex, input_idx) in vectors {
            let sender: [u8; 20] = hex::decode(sender_hex).unwrap().try_into().unwrap();
            assert_eq!(
                c.evm_shard(&sender),
                keys[input_idx],
                "sender 0x{sender_hex}"
            );
        }
    }

    /// A proposal, its PrepareQC, a TimeoutQC over it and the reproposal that
    /// follows, all built and accepted by sei-tendermint.
    #[test]
    fn views_match_sei_tendermint() {
        use crate::autobahn::{Consensus, ConsensusMsg};
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../testdata/views.json")).unwrap();
        let raw = |k: &str| hex::decode(v[k].as_str().unwrap()).unwrap();
        let msg = |k: &str| ConsensusMsg::decode(&raw(k)[..]).unwrap().t.unwrap();
        let members = v["Members"].as_array().unwrap().iter().map(|m| Member {
            key: hex::decode(m["Key"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap(),
            joined: m["Joined"].as_u64().unwrap(),
            weight: m["Weight"].as_u64().unwrap(),
        });
        let e: Vec<u64> = serde_json::from_value(v["Epoch"].clone()).unwrap();
        let ep = Epoch {
            index: e[0],
            first_road: e[1],
            next_road: e[2],
            committee: Committee::new(713715, members.collect()).unwrap(),
        };
        let genesis = Timestamp {
            seconds: v["Genesis"].as_i64(),
            nanos: Some(0),
        };
        let view = View {
            epoch: e[0],
            index: e[1],
            number: 0,
        };
        let mut vs = ViewSpec {
            epoch: &ep,
            committed: None,
            genesis: &genesis,
            view,
            timeout: None,
            view_timeout: std::time::Duration::from_millis(1500),
        };
        let Consensus::Proposal(p) = msg("Proposal") else {
            panic!()
        };
        verify_full_proposal(&p, &vs).unwrap();
        check_proposal(&p, &ep.committee, view).unwrap();
        let later = View { number: 1, ..view };
        assert!(check_proposal(&p, &ep.committee, later).is_err());
        let mut repeated = p.clone();
        let q = repeated.lane_qcs.first_mut().expect("a lane QC");
        q.sigs = vec![q.sigs[0].clone(), q.sigs[0].clone()];
        assert!(check_proposal(&repeated, &ep.committee, view).is_err());
        let outsider = Committee::new(
            713715,
            vec![Member {
                key: [9; 32],
                joined: 0,
                weight: 1,
            }],
        )
        .unwrap();
        assert!(check_proposal(&p, &outsider, view).is_err());
        // Only the last LaneQC for a lane counts, so neither checks a forged
        // one before it.
        let mut padded = p.clone();
        let mut forged = padded.lane_qcs[0].clone();
        forged.sigs[0].sig.as_mut().unwrap()[0] ^= 1;
        padded.lane_qcs.insert(0, forged);
        check_proposal(&padded, &ep.committee, view).unwrap();
        verify_full_proposal(&padded, &vs).unwrap();
        let mut many = p.clone();
        many.lane_qcs.resize(MAX_VALIDATORS, p.lane_qcs[0].clone());
        assert!(check_lane_qc_headers(&many).is_ok());
        many.lane_qcs.push(p.lane_qcs[0].clone());
        assert!(check_lane_qc_headers(&many).is_err());
        assert!(check_proposal(&many, &ep.committee, view).is_err());
        assert!(verify_full_proposal(&many, &vs).is_err());
        // Both reject a malformed LaneQC, or a range without its LaneQC,
        // before verifying any LaneQC.
        let mut malformed = p.clone();
        malformed.lane_qcs.push(LaneQc::default());
        let mut missing = p.clone();
        missing.lane_qcs.clear();
        for rejected in [malformed, missing] {
            assert!(verify_full_proposal(&rejected, &vs).is_err());
            assert!(check_proposal(&rejected, &ep.committee, view).is_err());
        }
        let mut last = padded.clone();
        last.lane_qcs.swap(0, 1);
        assert!(check_proposal(&last, &ep.committee, view).is_err());
        vs.view_timeout = std::time::Duration::ZERO;
        assert!(verify_full_proposal(&p, &vs).is_err());

        let pqc = PrepareQc::decode(&raw("PrepareQC")[..]).unwrap();
        assert_eq!(verify_prepare_qc(&pqc, &ep).unwrap(), view);
        let Consensus::TimeoutVote(tv) = msg("TimeoutVote") else {
            panic!()
        };
        assert_eq!(verify_full_timeout_vote(&tv, &ep).unwrap().1, view);
        let Consensus::TimeoutQc(tqc) = msg("TimeoutQC") else {
            panic!()
        };
        assert_eq!(verify_timeout_qc(&tqc, &ep, None).unwrap(), view);
        let earlier = RoadBlockHeader {
            chain_id: Some(713715),
            index: Some(view.index),
            ..RoadBlockHeader::default()
        };
        assert!(verify_timeout_qc(&tqc, &ep, Some(&earlier)).is_err());

        let Consensus::Proposal(rp) = msg("Reproposal") else {
            panic!()
        };
        vs.view = view.next();
        vs.view_timeout = std::time::Duration::from_millis(1500);
        assert!(verify_full_proposal(&rp, &vs).is_err());
        vs.timeout = Some(view);
        let want = p.proposal.unwrap().msg.unwrap();
        let got = verify_full_proposal(&rp, &vs).unwrap();
        assert_eq!((got.header, got.view_number), (want.header, Some(1)));
    }
}
