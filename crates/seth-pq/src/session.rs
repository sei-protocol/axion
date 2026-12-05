//! Session MAC with delayed key disclosure, rooted in a SIP-5 binding.
//!
//! An account opens a session with a SIP-5 signed transaction that registers
//! the anchor `k_0` of a hash chain `k_{i-1} = step(i, k_i)`. Its
//! transaction `seq` is then a [`Commit`]: the hash of its body under a MAC
//! keyed with `k_seq`, which nobody else knows yet. Once the commitment is
//! final the account sends a [`Reveal`] of `k_m` and the bodies up to `m`.
//! Every node walks the chain from `k_m` to the anchor, takes for each
//! sequence number the earliest ordered commitment whose MAC verifies,
//! checks the body against it and advances the anchor to `k_m`.
//!
//! A key is public from the moment its reveal is sent, so everything here
//! rests on one rule: a commitment that was ordered before a key was
//! revealed beats every commitment ordered after.

use std::collections::BTreeMap;

use alloy_eips::eip2930::AccessList;
use alloy_primitives::{keccak256, Address, Bytes, TxKind, B256, U256};
use sha3::{Digest, Sha3_256};

use crate::registry::{self, Slots, Writes};
use crate::rlp::{self, List};
use crate::sip5::{Binding, Fees, Mode};
use crate::Spec;

pub const SESSION_COMMIT_TX_TYPE: u8 = 0x76;
pub const SESSION_REVEAL_TX_TYPE: u8 = 0x77;
/// A revealed body as a road holds it once executed. Lanes never carry it.
pub const SESSION_BODY_TX_TYPE: u8 = 0x78;
/// The selector of the registry call that opens a session.
pub const SESSION_OPEN: [u8; 4] = [0x5e, 0x55, 0x00, 0x01];
pub const SESSION_CHAIN_TAG: &[u8; 17] = b"SEI_SESS_CHAIN_V1";
pub const SESSION_MAC_TAG: &[u8; 15] = b"SEI_SESS_MAC_V1";
pub const SESSION_BODY_TAG: &[u8; 16] = b"SEI_SESS_BODY_V1";
pub const SESSION_ADMIT_TAG: &[u8; 17] = b"SEI_SESS_ADMIT_V1";
/// What opening a session prepays for each sequence number: a chain step,
/// a MAC, and the rows its commitment holds until it is revealed.
pub const G_SESSION_SEQ: u64 = 2_000;
pub const COMMIT_LEN: usize = 73;
pub const MAC_LEN: usize = 16;
/// A commitment with its admission tag.
pub const SUBMITTED_LEN: usize = COMMIT_LEN + MAC_LEN;
pub const SESSION_HELLO_TAG: &[u8; 17] = b"SEI_SESS_HELLO_V1";

/// The hash the chain, the MAC and the body hash are built from.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Hash {
    /// Keyed BLAKE3.
    #[default]
    Blake3,
    /// SHA3-256 over the key and then the message.
    Sha3,
}

/// What a network fixes about sessions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Params {
    pub hash: Hash,
    /// `W`: how far past the anchor a commitment or a reveal may reach.
    pub window: u32,
    /// The blocks a commitment waits for its reveal before it expires and
    /// closes its sequence number.
    pub ttl: u64,
    /// The most sequence numbers a session has.
    pub max_len: u32,
    /// The most blocks a session lasts.
    pub max_blocks: u64,
    /// The most commitments of a lane that wait at once.
    pub lane_budget: u64,
    /// The most chain steps the reveals of a block walk, valid or not.
    pub max_steps_per_block: u64,
}

impl Default for Params {
    fn default() -> Self {
        Self {
            hash: Hash::Blake3,
            window: 256,
            ttl: 600,
            max_len: 1 << 16,
            max_blocks: 1 << 22,
            lane_budget: 1 << 20,
            max_steps_per_block: 1 << 20,
        }
    }
}

/// Why a session transaction does nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reject {
    Malformed,
    /// The sender has no session, or it expired, or its binding changed.
    NoSession,
    /// The sequence number is at or before the anchor, or past the session.
    Sequence,
    /// The sequence number is more than the window past the anchor.
    Window,
    /// A commitment of its sequence number expired.
    Closed,
    /// The lane already carried a commitment of this sender and sequence.
    Duplicate,
    /// The lane's commitments in waiting are at its budget.
    LaneBudget,
    /// The block's reveals already walked as many steps as it allows.
    Steps,
    /// The key does not hash to the anchor.
    Key,
    /// The body of this sequence number is missing or not the one committed.
    Body(u32),
    /// The parameters of an opening are out of range.
    Open,
    /// The opening names another migration nonce than the binding's.
    MigrationNonce,
}

/// What separates one session's keys from every other's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Domain {
    pub chain_id: u64,
    pub sender: Address,
    /// The count of sessions the sender opened, this one included.
    pub sid: u32,
}

impl Domain {
    fn bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[..8].copy_from_slice(&self.chain_id.to_be_bytes());
        out[8..28].copy_from_slice(self.sender.as_slice());
        out[28..].copy_from_slice(&self.sid.to_be_bytes());
        out
    }
}

fn keyed(hash: Hash, key: &[u8; 32], parts: &[&[u8]]) -> [u8; 32] {
    match hash {
        Hash::Blake3 => {
            let mut hasher = blake3::Hasher::new_keyed(key);
            parts.iter().for_each(|part| _ = hasher.update(part));
            *hasher.finalize().as_bytes()
        }
        Hash::Sha3 => {
            let mut hasher = Sha3_256::new();
            hasher.update(key);
            parts.iter().for_each(|part| hasher.update(part));
            hasher.finalize().into()
        }
    }
}

/// `k_{i-1}` from `k_i`.
pub fn step(hash: Hash, domain: &Domain, i: u32, key: &[u8; 32]) -> [u8; 32] {
    let parts: [&[u8]; 3] = [SESSION_CHAIN_TAG, &domain.bytes(), &i.to_be_bytes()];
    keyed(hash, key, &parts)
}

/// The tag of the commitment to `h` at `seq` under `k_seq`.
pub fn mac(hash: Hash, domain: &Domain, key: &[u8; 32], seq: u32, h: &[u8; 32]) -> [u8; MAC_LEN] {
    let parts: [&[u8]; 4] = [SESSION_MAC_TAG, &domain.bytes(), &seq.to_be_bytes(), h];
    let mut tag = [0u8; MAC_LEN];
    tag.copy_from_slice(&keyed(hash, key, &parts)[..MAC_LEN]);
    tag
}

/// What a commitment commits to: the hash of `body`.
pub fn body_hash(hash: Hash, body: &[u8]) -> [u8; 32] {
    match hash {
        Hash::Blake3 => {
            let mut hasher = blake3::Hasher::new();
            hasher.update(SESSION_BODY_TAG);
            hasher.update(body);
            *hasher.finalize().as_bytes()
        }
        Hash::Sha3 => {
            let mut hasher = Sha3_256::new();
            hasher.update(SESSION_BODY_TAG);
            hasher.update(body);
            hasher.finalize().into()
        }
    }
}

/// The tag a validator asks of a commitment before its lane carries it,
/// under the key it shares with the sender. It never leaves the validator.
pub fn admission_tag(key: &[u8; 32], commit: &[u8]) -> [u8; MAC_LEN] {
    let mut hasher = blake3::Hasher::new_keyed(key);
    hasher.update(SESSION_ADMIT_TAG);
    hasher.update(commit);
    let mut tag = [0u8; MAC_LEN];
    tag.copy_from_slice(&hasher.finalize().as_bytes()[..MAC_LEN]);
    tag
}

/// A wallet's chain: `k_length` is its seed, which MUST be fresh and random
/// for every session.
pub struct Chain {
    hash: Hash,
    domain: Domain,
    length: u32,
    stride: u32,
    /// `k_i` for every `i` that is a multiple of `stride`, and `k_length`.
    kept: Vec<[u8; 32]>,
    top: [u8; 32],
}

impl Chain {
    pub fn new(hash: Hash, domain: Domain, seed: [u8; 32], length: u32, stride: u32) -> Self {
        let stride = stride.max(1);
        let mut kept = vec![[0u8; 32]; (length / stride) as usize + 1];
        let mut key = seed;
        for i in (0..=length).rev() {
            if i % stride == 0 {
                kept[(i / stride) as usize] = key;
            }
            if i > 0 {
                key = step(hash, &domain, i, &key);
            }
        }
        Self {
            hash,
            domain,
            length,
            stride,
            kept,
            top: seed,
        }
    }

    pub fn domain(&self) -> &Domain {
        &self.domain
    }

    pub fn length(&self) -> u32 {
        self.length
    }

    /// `k_0`.
    pub fn anchor(&self) -> [u8; 32] {
        self.kept[0]
    }

    /// `k_i`, for `i` up to the length.
    pub fn key(&self, i: u32) -> [u8; 32] {
        let above = i.div_ceil(self.stride) * self.stride;
        let (mut at, mut key) = match above <= self.length {
            true => (above, self.kept[(above / self.stride) as usize]),
            false => (self.length, self.top),
        };
        while at > i {
            key = step(self.hash, &self.domain, at, &key);
            at -= 1;
        }
        key
    }

    pub fn commit(&self, seq: u32, body: &[u8]) -> Commit {
        let h = body_hash(self.hash, body);
        Commit {
            sender: self.domain.sender,
            seq,
            h,
            mac: mac(self.hash, &self.domain, &self.key(seq), seq, &h),
            lane: 0,
        }
    }
}

/// A commitment to the body of one sequence number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Commit {
    pub sender: Address,
    pub seq: u32,
    pub h: [u8; 32],
    pub mac: [u8; MAC_LEN],
    /// The lane that carried it, which the node that executes the road
    /// appends; zero on the wire.
    pub lane: u64,
}

impl Commit {
    /// The 73 bytes a lane carries.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(COMMIT_LEN);
        out.push(SESSION_COMMIT_TX_TYPE);
        out.extend_from_slice(self.sender.as_slice());
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&self.h);
        out.extend_from_slice(&self.mac);
        out
    }

    /// Decodes what follows the type byte: a commitment as a lane carries
    /// it, with the lane after it as a road's executor has it, or with the
    /// admission tag after it as a wallet submits it.
    pub fn decode(buf: &[u8]) -> Result<Self, Reject> {
        let lane = match buf.len() + 1 {
            COMMIT_LEN | SUBMITTED_LEN => 0,
            len if len == COMMIT_LEN + 8 => u64::from_be_bytes(tail(buf)),
            _ => return Err(Reject::Malformed),
        };
        Ok(Self {
            sender: Address::from_slice(&buf[..20]),
            seq: u32::from_be_bytes(buf[20..24].try_into().expect("4 bytes")),
            h: buf[24..56].try_into().expect("32 bytes"),
            mac: buf[56..72].try_into().expect("16 bytes"),
            lane,
        })
    }
}

/// Splits a commitment as submitted into what a lane carries and its
/// admission tag.
pub fn submitted(raw: &[u8]) -> Option<(&[u8], [u8; MAC_LEN])> {
    (raw.len() == SUBMITTED_LEN).then(|| (&raw[..COMMIT_LEN], tail(raw)))
}

/// What an account signs with its SIP-5 key to be given the key of its
/// admission tags at the validator `validator`.
pub fn hello_message(chain_id: u64, sender: Address, validator: &[u8; 32]) -> B256 {
    let mut preimage = SESSION_HELLO_TAG.to_vec();
    preimage.extend_from_slice(&chain_id.to_be_bytes());
    preimage.extend_from_slice(sender.as_slice());
    preimage.extend_from_slice(validator);
    keccak256(preimage)
}

fn tail<const N: usize>(buf: &[u8]) -> [u8; N] {
    buf[buf.len() - N..].try_into().expect("long enough")
}

/// Marks `raw`, if it is a commitment, as carried by `lane`, whatever
/// followed it there.
pub fn in_lane(raw: &mut Vec<u8>, lane: u64) {
    if raw.first() == Some(&SESSION_COMMIT_TX_TYPE) && raw.len() >= COMMIT_LEN {
        raw.truncate(COMMIT_LEN);
        raw.extend_from_slice(&lane.to_be_bytes());
    }
}

/// The key of `lane_id` in the state.
pub fn lane_key(lane_id: &[u8]) -> u64 {
    u64::from_be_bytes(tail(&keccak256(lane_id).0)).max(1)
}

/// The reveal of `k_m` and the bodies committed up to `m`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reveal {
    pub sender: Address,
    pub m: u32,
    pub key: [u8; 32],
    /// Bodies by sequence number, ascending.
    pub bodies: Vec<(u32, Bytes)>,
}

impl Reveal {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![SESSION_REVEAL_TX_TYPE];
        out.extend_from_slice(self.sender.as_slice());
        out.extend_from_slice(&self.m.to_be_bytes());
        out.extend_from_slice(&self.key);
        for (seq, body) in &self.bodies {
            out.extend_from_slice(&seq.to_be_bytes());
            out.extend_from_slice(&(body.len() as u32).to_be_bytes());
            out.extend_from_slice(body);
        }
        out
    }

    /// Decodes what follows the type byte.
    pub fn decode(buf: &[u8]) -> Result<Self, Reject> {
        if buf.len() < 56 {
            return Err(Reject::Malformed);
        }
        let (head, mut rest) = buf.split_at(56);
        let mut bodies: Vec<(u32, Bytes)> = Vec::new();
        while !rest.is_empty() {
            if rest.len() < 8 {
                return Err(Reject::Malformed);
            }
            let seq = u32::from_be_bytes(rest[..4].try_into().expect("4 bytes"));
            let len = u32::from_be_bytes(rest[4..8].try_into().expect("4 bytes")) as usize;
            if rest.len() - 8 < len || bodies.last().is_some_and(|(last, _)| *last >= seq) {
                return Err(Reject::Malformed);
            }
            bodies.push((seq, Bytes::copy_from_slice(&rest[8..8 + len])));
            rest = &rest[8 + len..];
        }
        Ok(Self {
            sender: Address::from_slice(&head[..20]),
            m: u32::from_be_bytes(head[20..24].try_into().expect("4 bytes")),
            key: head[24..].try_into().expect("32 bytes"),
            bodies,
        })
    }
}

/// What a revealed body executes as: a `PQAuthTx` without its signatures.
/// The empty body is a no-op, which fills a sequence number.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Body {
    pub fees: Fees,
    pub to: TxKind,
    pub value: U256,
    pub data: Bytes,
    pub access_list: AccessList,
}

impl Body {
    pub fn encode(&self) -> Vec<u8> {
        self.fees
            .push(List::default())
            .push(&self.to)
            .push(&self.value)
            .push(&self.data)
            .push(&self.access_list)
            .finish(&[])
    }

    pub fn decode(buf: &[u8]) -> Option<Self> {
        let decode = |buf: &[u8]| -> alloy_rlp::Result<Self> {
            let buf = &mut rlp::list(buf)?;
            let body = Self {
                fees: Fees::decode(buf)?,
                to: rlp::item(buf)?,
                value: rlp::item(buf)?,
                data: rlp::item(buf)?,
                access_list: rlp::item(buf)?,
            };
            rlp::end(buf)?;
            Ok(body)
        };
        decode(buf).ok()
    }
}

/// An executed body as a road holds it.
pub fn executed(sender: Address, sid: u32, seq: u32, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(29 + body.len());
    out.push(SESSION_BODY_TX_TYPE);
    out.extend_from_slice(sender.as_slice());
    out.extend_from_slice(&sid.to_be_bytes());
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(body);
    out
}

/// The sender, session, sequence number and body of what [`executed`] built,
/// given what follows the type byte.
pub fn executed_parts(buf: &[u8]) -> Option<(Address, u32, u32, Body)> {
    if buf.len() < 28 {
        return None;
    }
    let sid = u32::from_be_bytes(buf[20..24].try_into().expect("4 bytes"));
    let seq = u32::from_be_bytes(buf[24..28].try_into().expect("4 bytes"));
    Some((
        Address::from_slice(&buf[..20]),
        sid,
        seq,
        Body::decode(&buf[28..])?,
    ))
}

/// The calldata of the registry call that opens a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Open {
    /// `k_0`.
    pub anchor: [u8; 32],
    /// `L`: the sequence numbers 1 to `length` are the session's.
    pub length: u32,
    /// The first height at which the session is over.
    pub expiry: u64,
    /// The migration nonce of the binding that signs the opening.
    pub migration_nonce: u64,
}

impl Open {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = SESSION_OPEN.to_vec();
        out.extend_from_slice(&self.anchor);
        out.extend_from_slice(&self.length.to_be_bytes());
        out.extend_from_slice(&self.expiry.to_be_bytes());
        out.extend_from_slice(&self.migration_nonce.to_be_bytes());
        out
    }

    /// The opening `data` is, if it has the selector.
    pub fn decode(data: &[u8]) -> Option<Result<Self, Reject>> {
        let data = data.strip_prefix(&SESSION_OPEN)?;
        if data.len() != 52 {
            return Some(Err(Reject::Malformed));
        }
        Some(Ok(Self {
            anchor: data[..32].try_into().expect("32 bytes"),
            length: u32::from_be_bytes(data[32..36].try_into().expect("4 bytes")),
            expiry: u64::from_be_bytes(data[36..44].try_into().expect("8 bytes")),
            migration_nonce: u64::from_be_bytes(data[44..].try_into().expect("8 bytes")),
        }))
    }

    /// Whether `binding`, which signed the opening, may open it at `height`.
    pub fn check(
        &self,
        params: &Params,
        height: u64,
        binding: Option<&Binding>,
    ) -> Result<(), Reject> {
        let binding = binding.ok_or(Reject::NoSession)?;
        if binding.migration_nonce != self.migration_nonce {
            return Err(Reject::MigrationNonce);
        }
        let lasts = self.expiry.saturating_sub(height);
        if self.length == 0
            || self.length > params.max_len
            || lasts == 0
            || lasts > params.max_blocks
            || self.anchor == [0; 32]
        {
            return Err(Reject::Open);
        }
        Ok(())
    }

    /// What the opening adds to the gas floor of its transaction.
    pub fn gas(&self) -> u64 {
        u64::from(self.length) * G_SESSION_SEQ
    }
}

/// `Session[address]`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Session {
    /// `k_index`.
    pub anchor: [u8; 32],
    pub sid: u32,
    /// The last sequence number revealed.
    pub index: u32,
    /// The last sequence number of the session.
    pub end: u32,
    pub expiry: u64,
    pub migration_nonce: u64,
    /// Cleared once a change of the binding voids the session.
    pub open: bool,
}

const SESSION: u8 = 4;
const PENDING: u8 = 5;
const CLOSED: u8 = 6;
const QUEUE: u8 = 7;
const LANE: u8 = 8;

fn slot(domain: u8, parts: &[&[u8]]) -> U256 {
    let mut preimage = vec![domain];
    parts
        .iter()
        .for_each(|part| preimage.extend_from_slice(part));
    keccak256(preimage).into()
}

fn session_slot(sender: Address, index: u8) -> U256 {
    slot(SESSION, &[sender.as_slice(), &[index]])
}

/// The slot of entry `entry` of the commitments to `seq`: its hash when
/// `meta` is false, else its tag, lane and, in entry 0, the count of entries.
pub fn pending_slot(sender: Address, sid: u32, seq: u32, entry: u8, meta: bool) -> U256 {
    let index = [entry, meta.into()];
    let (sid, seq) = (sid.to_be_bytes(), seq.to_be_bytes());
    slot(PENDING, &[sender.as_slice(), &sid, &seq, &index])
}

fn closed_slot(sender: Address, sid: u32, seq: u32) -> U256 {
    let (sid, page) = (sid.to_be_bytes(), (seq >> 8).to_be_bytes());
    slot(CLOSED, &[sender.as_slice(), &sid, &page])
}

fn queue_slot(height: u64, index: u64) -> U256 {
    slot(QUEUE, &[&height.to_be_bytes(), &index.to_be_bytes()])
}

fn lane_slot(lane: u64) -> U256 {
    slot(LANE, &[&lane.to_be_bytes()])
}

fn session_meta(session: &Session) -> U256 {
    let mut word = [0u8; 32];
    word[0] = session.open.into();
    word[1..5].copy_from_slice(&session.sid.to_be_bytes());
    word[5..9].copy_from_slice(&session.index.to_be_bytes());
    word[9..13].copy_from_slice(&session.end.to_be_bytes());
    word[13..21].copy_from_slice(&session.expiry.to_be_bytes());
    word[21..29].copy_from_slice(&session.migration_nonce.to_be_bytes());
    U256::from_be_bytes(word)
}

/// `Session[sender]`, without its anchor: what a commitment is checked
/// against. `None` if the sender never opened one.
fn session_head<E>(slots: &impl Slots<E>, sender: Address) -> Result<Option<Session>, E> {
    let word = slots.read(session_slot(sender, 0))?.to_be_bytes::<32>();
    if word == [0; 32] {
        return Ok(None);
    }
    Ok(Some(Session {
        anchor: [0; 32],
        open: word[0] == 1,
        sid: u32::from_be_bytes(word[1..5].try_into().expect("4 bytes")),
        index: u32::from_be_bytes(word[5..9].try_into().expect("4 bytes")),
        end: u32::from_be_bytes(word[9..13].try_into().expect("4 bytes")),
        expiry: u64::from_be_bytes(word[13..21].try_into().expect("8 bytes")),
        migration_nonce: u64::from_be_bytes(word[21..29].try_into().expect("8 bytes")),
    }))
}

/// `Session[sender]`.
pub fn session<E>(slots: &impl Slots<E>, sender: Address) -> Result<Option<Session>, E> {
    let Some(mut session) = session_head(slots, sender)? else {
        return Ok(None);
    };
    session.anchor = slots.read(session_slot(sender, 1))?.to_be_bytes();
    Ok(Some(session))
}

fn set_session(writes: &mut Writes, sender: Address, session: &Session) {
    writes.insert(session_slot(sender, 0), session_meta(session));
    writes.insert(session_slot(sender, 1), U256::from_be_bytes(session.anchor));
}

/// Opens the session `open` describes in place of `old`, the sender's last.
pub fn open(writes: &mut Writes, sender: Address, old: Option<&Session>, open: &Open) {
    let session = Session {
        anchor: open.anchor,
        sid: old.map_or(0, |old| old.sid) + 1,
        index: 0,
        end: open.length,
        expiry: open.expiry,
        migration_nonce: open.migration_nonce,
        open: true,
    };
    set_session(writes, sender, &session);
}

/// Voids `old`, the session of `sender`, whose binding changed.
pub fn void(writes: &mut Writes, sender: Address, old: &Session) {
    let voided = Session {
        anchor: [0; 32],
        open: false,
        ..*old
    };
    set_session(writes, sender, &voided);
}

/// One commitment in waiting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    pub h: [u8; 32],
    pub mac: [u8; MAC_LEN],
    pub lane: u64,
}

fn entry_meta(entry: &Entry, count: u8) -> U256 {
    let mut word = [0u8; 32];
    word[..16].copy_from_slice(&entry.mac);
    word[16..24].copy_from_slice(&entry.lane.to_be_bytes());
    word[24] = count;
    // Never zero, which would delete the slot.
    word[31] = 1;
    U256::from_be_bytes(word)
}

/// The commitments to `seq` in waiting, in the order they were ordered.
pub fn pending<E>(
    slots: &impl Slots<E>,
    sender: Address,
    sid: u32,
    seq: u32,
) -> Result<Vec<Entry>, E> {
    let mut entries = Vec::new();
    let mut count = 1;
    let mut at = 0u8;
    while at < count {
        let meta = slots.read(pending_slot(sender, sid, seq, at, true))?;
        let meta = meta.to_be_bytes::<32>();
        if at == 0 {
            count = meta[24];
        }
        if count == 0 {
            break;
        }
        entries.push(Entry {
            h: slots
                .read(pending_slot(sender, sid, seq, at, false))?
                .to_be_bytes(),
            mac: meta[..16].try_into().expect("16 bytes"),
            lane: u64::from_be_bytes(meta[16..24].try_into().expect("8 bytes")),
        });
        at += 1;
    }
    Ok(entries)
}

/// The commitment of `entries` a reveal of `key`, which is `k_seq`, takes:
/// the earliest whose tag verifies.
pub fn earliest_valid<'a>(
    hash: Hash,
    domain: &Domain,
    key: &[u8; 32],
    seq: u32,
    entries: &'a [Entry],
) -> Option<&'a Entry> {
    entries
        .iter()
        .find(|entry| mac(hash, domain, key, seq, &entry.h) == entry.mac)
}

/// A body a reveal runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Revealed {
    pub sid: u32,
    pub seq: u32,
    pub body: Bytes,
}

/// The sessions over one block: the registry as the block found it and
/// what the block's commitments and reveals write.
pub struct Block<'a, S> {
    spec: &'a Spec,
    chain_id: u64,
    height: u64,
    slots: &'a S,
    h_q: u64,
    writes: Writes,
    read: BTreeMap<U256, U256>,
    steps: u64,
}

impl<'a, S> Block<'a, S> {
    /// The sessions of the block at `height`, whose first act is to expire
    /// the commitments that waited `ttl` blocks.
    pub fn new<E>(spec: &'a Spec, chain_id: u64, height: u64, slots: &'a S) -> Result<Self, E>
    where
        S: Slots<E>,
    {
        let mut block = Self::unexpired(spec, chain_id, height, slots)?;
        block.expire()?;
        Ok(block)
    }

    /// The sessions the block at `height` starts from, with nothing
    /// expired yet: what a validator checks a submission against.
    pub fn unexpired<E>(spec: &'a Spec, chain_id: u64, height: u64, slots: &'a S) -> Result<Self, E>
    where
        S: Slots<E>,
    {
        Ok(Self {
            spec,
            chain_id,
            height,
            slots,
            h_q: registry::h_q(slots, spec.h_q)?,
            writes: Writes::new(),
            read: BTreeMap::new(),
            steps: 0,
        })
    }

    /// What the block writes to the registry.
    pub fn into_writes(self) -> Writes {
        self.writes
    }

    fn get<E>(&mut self, slot: U256) -> Result<U256, E>
    where
        S: Slots<E>,
    {
        if let Some(value) = self.writes.get(&slot).or_else(|| self.read.get(&slot)) {
            return Ok(*value);
        }
        let value = self.slots.read(slot)?;
        self.read.insert(slot, value);
        Ok(value)
    }

    fn add<E>(&mut self, slot: U256, by: i64) -> Result<u64, E>
    where
        S: Slots<E>,
    {
        let value = u64::try_from(self.get(slot)?).unwrap_or(u64::MAX);
        let value = value.saturating_add_signed(by);
        self.writes.insert(slot, U256::from(value));
        Ok(value)
    }

    /// The session of `sender` if it can still be used: opened, not
    /// expired, and under the binding that opened it, which still signs.
    fn live<E>(&mut self, sender: Address, anchor: bool) -> Result<Option<Session>, E>
    where
        S: Slots<E>,
    {
        let now = Overlay(&self.writes, &self.read, self.slots);
        let found = match anchor {
            true => session(&now, sender)?,
            false => session_head(&now, sender)?,
        };
        let Some(session) = found.filter(|s| s.open && self.height < s.expiry) else {
            return Ok(None);
        };
        // The binding as the block found it, as everything SIP-5 is.
        let binding = registry::binding(self.slots, sender)?;
        let mode = Mode::at(
            binding.as_ref(),
            self.height,
            self.h_q,
            self.spec.ml_dsa_44_disabled_at,
        );
        let signs = !matches!(mode, Mode::Legacy | Mode::Invalid | Mode::AlgorithmDisabled);
        let same = binding.is_some_and(|b| b.migration_nonce == session.migration_nonce);
        Ok((signs && same).then_some(session))
    }

    fn entries<E>(&mut self, sender: Address, sid: u32, seq: u32) -> Result<Vec<Entry>, E>
    where
        S: Slots<E>,
    {
        pending(
            &Overlay(&self.writes, &self.read, self.slots),
            sender,
            sid,
            seq,
        )
    }

    fn is_closed<E>(&mut self, sender: Address, sid: u32, seq: u32) -> Result<bool, E>
    where
        S: Slots<E>,
    {
        Ok(self
            .get(closed_slot(sender, sid, seq))?
            .bit((seq & 255) as usize))
    }

    /// Drops the commitments to `seq`, giving their lanes their room back.
    fn drop_entries<E>(&mut self, sender: Address, sid: u32, seq: u32) -> Result<bool, E>
    where
        S: Slots<E>,
    {
        let entries = self.entries(sender, sid, seq)?;
        for (at, entry) in entries.iter().enumerate() {
            self.writes
                .insert(pending_slot(sender, sid, seq, at as u8, false), U256::ZERO);
            self.writes
                .insert(pending_slot(sender, sid, seq, at as u8, true), U256::ZERO);
            self.add(lane_slot(entry.lane), -1)?;
        }
        Ok(!entries.is_empty())
    }

    /// Expires what was ordered `ttl` blocks ago and still waits: every
    /// commitment to its sequence number goes, and the number is closed.
    fn expire<E>(&mut self) -> Result<(), E>
    where
        S: Slots<E>,
    {
        let Some(due) = self.height.checked_sub(self.spec.session.ttl) else {
            return Ok(());
        };
        let count = u64::try_from(self.get(queue_slot(due, 0))?).unwrap_or(0);
        for index in 1..=count {
            let row = self.get(queue_slot(due, index))?.to_be_bytes::<32>();
            self.writes.insert(queue_slot(due, index), U256::ZERO);
            let sender = Address::from_slice(&row[4..24]);
            let sid = u32::from_be_bytes(row[24..28].try_into().expect("4 bytes"));
            let seq = u32::from_be_bytes(row[28..].try_into().expect("4 bytes"));
            if !self.drop_entries(sender, sid, seq)? {
                continue;
            }
            let current = session_head(&Overlay(&self.writes, &self.read, self.slots), sender)?;
            if current.is_some_and(|s| s.sid == sid && s.open && seq > s.index) {
                let slot = closed_slot(sender, sid, seq);
                let mut page = self.get(slot)?;
                page.set_bit((seq & 255) as usize, true);
                self.writes.insert(slot, page);
            }
        }
        if count > 0 {
            self.writes.insert(queue_slot(due, 0), U256::ZERO);
        }
        Ok(())
    }

    /// Takes a commitment a lane ordered into the set in waiting, and
    /// returns the session it waits in.
    pub fn commit<E>(&mut self, commit: &Commit) -> Result<Result<u32, Reject>, E>
    where
        S: Slots<E>,
    {
        let params = self.spec.session;
        let Some(session) = self.live(commit.sender, false)? else {
            return Ok(Err(Reject::NoSession));
        };
        let (sender, sid, seq) = (commit.sender, session.sid, commit.seq);
        if seq <= session.index || seq > session.end {
            return Ok(Err(Reject::Sequence));
        }
        if seq - session.index > params.window {
            return Ok(Err(Reject::Window));
        }
        if self.is_closed(sender, sid, seq)? {
            return Ok(Err(Reject::Closed));
        }
        let entries = self.entries(sender, sid, seq)?;
        if entries.len() >= 255 || entries.iter().any(|entry| entry.lane == commit.lane) {
            return Ok(Err(Reject::Duplicate));
        }
        let lane = lane_slot(commit.lane);
        if u64::try_from(self.get(lane)?).unwrap_or(u64::MAX) >= params.lane_budget {
            return Ok(Err(Reject::LaneBudget));
        }
        self.add(lane, 1)?;
        let entry = Entry {
            h: commit.h,
            mac: commit.mac,
            lane: commit.lane,
        };
        let at = entries.len() as u8;
        let count = at + 1;
        self.writes.insert(
            pending_slot(sender, sid, seq, at, false),
            U256::from_be_bytes(entry.h),
        );
        self.writes.insert(
            pending_slot(sender, sid, seq, at, true),
            entry_meta(&entry, if at == 0 { count } else { 0 }),
        );
        if at > 0 {
            let first = entry_meta(&entries[0], count);
            self.writes
                .insert(pending_slot(sender, sid, seq, 0, true), first);
        }
        let queued = self.add(queue_slot(self.height, 0), 1)?;
        let mut row = [0u8; 32];
        row[4..24].copy_from_slice(sender.as_slice());
        row[24..28].copy_from_slice(&sid.to_be_bytes());
        row[28..].copy_from_slice(&seq.to_be_bytes());
        self.writes
            .insert(queue_slot(self.height, queued), U256::from_be_bytes(row));
        Ok(Ok(sid))
    }

    /// Checks a reveal and, if it is valid, advances its session's anchor
    /// and returns the bodies it runs, in order. An invalid one changes
    /// nothing.
    pub fn reveal<E>(&mut self, reveal: &Reveal) -> Result<Result<Vec<Revealed>, Reject>, E>
    where
        S: Slots<E>,
    {
        let params = self.spec.session;
        let sender = reveal.sender;
        let Some(session) = self.live(sender, true)? else {
            return Ok(Err(Reject::NoSession));
        };
        if reveal.m <= session.index || reveal.m > session.end {
            return Ok(Err(Reject::Sequence));
        }
        let steps = reveal.m - session.index;
        if steps > params.window {
            return Ok(Err(Reject::Window));
        }
        if self.steps + u64::from(steps) > params.max_steps_per_block {
            return Ok(Err(Reject::Steps));
        }
        self.steps += u64::from(steps);
        let domain = Domain {
            chain_id: self.chain_id,
            sender,
            sid: session.sid,
        };
        // keys[i] is k_{index + 1 + i}.
        let mut keys = vec![reveal.key; steps as usize];
        let mut key = reveal.key;
        for seq in (session.index + 1..=reveal.m).rev() {
            keys[(seq - session.index - 1) as usize] = key;
            key = step(params.hash, &domain, seq, &key);
        }
        if key != session.anchor {
            return Ok(Err(Reject::Key));
        }
        let mut bodies = reveal.bodies.iter().peekable();
        let mut run = Vec::new();
        for (seq, key) in (session.index + 1..=reveal.m).zip(&keys) {
            while bodies.next_if(|(of, _)| *of < seq).is_some() {}
            let body = bodies.next_if(|(of, _)| *of == seq);
            if self.is_closed(sender, session.sid, seq)? {
                continue;
            }
            let entries = self.entries(sender, session.sid, seq)?;
            let Some(entry) = earliest_valid(params.hash, &domain, key, seq, &entries) else {
                continue;
            };
            match body {
                Some((_, body)) if body_hash(params.hash, body) == entry.h => run.push(Revealed {
                    sid: session.sid,
                    seq,
                    body: body.clone(),
                }),
                _ => return Ok(Err(Reject::Body(seq))),
            }
        }
        for seq in session.index + 1..=reveal.m {
            self.drop_entries(sender, session.sid, seq)?;
        }
        // The pages of closed numbers wholly behind the new anchor.
        for page in (session.index + 1) >> 8..(reveal.m + 1) >> 8 {
            let slot = closed_slot(sender, session.sid, page << 8);
            if self.get(slot)? != U256::ZERO {
                self.writes.insert(slot, U256::ZERO);
            }
        }
        let advanced = Session {
            anchor: reveal.key,
            index: reveal.m,
            ..session
        };
        set_session(&mut self.writes, sender, &advanced);
        Ok(Ok(run))
    }
}

/// The registry under what a block wrote and read so far.
struct Overlay<'a, S>(&'a Writes, &'a BTreeMap<U256, U256>, &'a S);

impl<E, S: Slots<E>> Slots<E> for Overlay<'_, S> {
    fn read(&self, slot: U256) -> Result<U256, E> {
        match self.0.get(&slot).or_else(|| self.1.get(&slot)) {
            Some(value) => Ok(*value),
            None => self.2.read(slot),
        }
    }
}

/// The hash a revealed body is known by: that of [`executed`]'s bytes.
pub fn executed_hash(sender: Address, sid: u32, seq: u32, body: &[u8]) -> B256 {
    keccak256(executed(sender, sid, seq, body))
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::convert::Infallible;

    use super::*;
    use crate::sip5::ML_DSA_44_ID;

    const CHAIN: u64 = 713_715;
    const ALICE: Address = Address::repeat_byte(0xa1);

    /// What a reveal ran, or why it was refused.
    type Ran = Result<Vec<Revealed>, Reject>;

    /// A registry in memory.
    #[derive(Default)]
    struct State(RefCell<BTreeMap<U256, U256>>);

    impl Slots<Infallible> for State {
        fn read(&self, slot: U256) -> Result<U256, Infallible> {
            Ok(self.0.borrow().get(&slot).copied().unwrap_or_default())
        }
    }

    impl State {
        fn apply(&self, writes: Writes) {
            let mut slots = self.0.borrow_mut();
            for (slot, value) in writes {
                match value.is_zero() {
                    true => slots.remove(&slot),
                    false => slots.insert(slot, value),
                };
            }
        }

        fn bind(&self, address: Address, migration_nonce: u64) {
            let binding = Binding {
                alg_id: ML_DSA_44_ID,
                transition_mode: crate::sip5::SOLO,
                migration_nonce,
                activate_height: 0,
                pk: vec![7; 1312],
            };
            let mut writes = Writes::new();
            registry::set_binding(&mut writes, address, &binding);
            self.apply(writes);
        }

        /// Opens a session of `length` for `sender` under `seed`.
        fn open(
            &self,
            spec: &Spec,
            sender: Address,
            seed: u8,
            length: u32,
            chain_id: u64,
        ) -> Chain {
            let Ok(old) = session(self, sender);
            let nonce = registry::binding(self, sender)
                .unwrap()
                .map_or(0, |b| b.migration_nonce);
            let domain = Domain {
                chain_id,
                sender,
                sid: old.map_or(0, |old| old.sid) + 1,
            };
            let chain = Chain::new(spec.session.hash, domain, [seed; 32], length, 4);
            let opening = Open {
                anchor: chain.anchor(),
                length,
                expiry: 1_000_000,
                migration_nonce: nonce,
            };
            let mut writes = Writes::new();
            open(&mut writes, sender, old.as_ref(), &opening);
            self.apply(writes);
            chain
        }

        /// Runs a block of commitments and then reveals at `height`.
        fn block(
            &self,
            spec: &Spec,
            height: u64,
            commits: &[Commit],
            reveals: &[Reveal],
        ) -> (Vec<Result<(), Reject>>, Vec<Ran>) {
            let Ok(mut block) = Block::new(spec, CHAIN, height, self);
            let revealed = reveals.iter().map(|r| block.reveal(r).unwrap()).collect();
            let committed = commits
                .iter()
                .map(|c| block.commit(c).unwrap().map(|_| ()))
                .collect();
            self.apply(block.into_writes());
            (committed, revealed)
        }

        fn index(&self, sender: Address) -> u32 {
            session(self, sender).unwrap().unwrap().index
        }
    }

    fn spec() -> Spec {
        Spec {
            h_reg: 0,
            ..Spec::default()
        }
    }

    fn setup() -> (Spec, State, Chain) {
        let (spec, state) = (spec(), State::default());
        state.bind(ALICE, 0);
        let chain = state.open(&spec, ALICE, 1, 64, CHAIN);
        (spec, state, chain)
    }

    fn body(n: u8) -> Bytes {
        vec![n; 40].into()
    }

    fn reveal(chain: &Chain, m: u32, bodies: &[(u32, Bytes)]) -> Reveal {
        Reveal {
            sender: chain.domain().sender,
            m,
            key: chain.key(m),
            bodies: bodies.to_vec(),
        }
    }

    fn on(lane: u64, commit: Commit) -> Commit {
        Commit { lane, ..commit }
    }

    /// Fixed inputs, so another implementation can check its bytes: the
    /// anchor, `k_3`, `h`, the tag, the admission tag and the hash executed.
    #[test]
    fn vectors() {
        let domain = Domain {
            chain_id: 1329,
            sender: ALICE,
            sid: 1,
        };
        let want = [
            (
                Hash::Blake3,
                [
                    "b9dd167260c1cd3ee087ff0b6ded7060de03e7b83db2d30f30587a0203981e70",
                    "1edcebbb9bfb8baaca4323d55162824011a280f37954da0806feb66951a4ab33",
                    "4f1eb59825d30103483e146b316adf5cf930345608555d0842399df0f5504354",
                    "32c69962b65137118f8a957f2dd7fa41",
                    "b750b79e902cb64f224f9c88515ed806",
                    "3f84d2ccdd64956ad626c70e02aa7e0b7aa1d865b857c017f420fa09cbdce026",
                ],
            ),
            (
                Hash::Sha3,
                [
                    "65524c5a7172a498a314f3b49dbb832213d89340b8448e9ef4522825ccea3140",
                    "40d2fa0b84b626b3ad9def9ec65f14116b8d82f3595469f2d4a46aca18be60e9",
                    "4f98f732ec0b143d93401991c746301931861960994a3820576367f2f2cd2392",
                    "1b69ac749866fab7d386c1c7c3c808d6",
                    "142b47406026c7c91acafe06a941b5ff",
                    "3f84d2ccdd64956ad626c70e02aa7e0b7aa1d865b857c017f420fa09cbdce026",
                ],
            ),
        ];
        for (hash, want) in want {
            let chain = Chain::new(hash, domain, [7; 32], 8, 4);
            let commit = chain.commit(3, &body(3));
            let got = [
                alloy_primitives::hex::encode(chain.anchor()),
                alloy_primitives::hex::encode(chain.key(3)),
                alloy_primitives::hex::encode(commit.h),
                alloy_primitives::hex::encode(commit.mac),
                alloy_primitives::hex::encode(admission_tag(&[9; 32], &commit.encode())),
                alloy_primitives::hex::encode(executed_hash(ALICE, 1, 3, &body(3))),
            ];
            assert_eq!(got, want, "{hash:?}");
        }
    }

    #[test]
    fn a_reveal_runs_what_was_committed_and_advances_the_anchor() {
        for hash in [Hash::Blake3, Hash::Sha3] {
            let (mut spec, state) = (spec(), State::default());
            spec.session.hash = hash;
            state.bind(ALICE, 0);
            let chain = state.open(&spec, ALICE, 1, 64, CHAIN);
            let commits = [chain.commit(1, &body(1)), chain.commit(2, &body(2))];
            let (committed, _) = state.block(&spec, 10, &commits, &[]);
            assert_eq!(committed, [Ok(()), Ok(())]);
            let both = reveal(&chain, 2, &[(1, body(1)), (2, body(2))]);
            let (_, revealed) = state.block(&spec, 11, &[], std::slice::from_ref(&both));
            let run = revealed[0].clone().unwrap();
            assert_eq!(run.iter().map(|r| r.seq).collect::<Vec<_>>(), [1, 2]);
            assert_eq!(run[1].body, body(2));
            assert_eq!(state.index(ALICE), 2);
            // The same reveal again is behind the anchor.
            let (_, again) = state.block(&spec, 12, &[], &[both]);
            assert_eq!(again, [Err(Reject::Sequence)]);
        }
    }

    #[test]
    fn encodings_round_trip() {
        let (_, _, chain) = setup();
        let commit = chain.commit(3, &body(3));
        let raw = commit.encode();
        assert_eq!(raw.len(), COMMIT_LEN);
        assert_eq!(Commit::decode(&raw[1..]), Ok(commit));
        let mut laned = raw.clone();
        in_lane(&mut laned, 9);
        assert_eq!(Commit::decode(&laned[1..]), Ok(on(9, commit)));
        assert_eq!(Commit::decode(&raw[1..70]), Err(Reject::Malformed));
        // A lane cannot pass its commitments off as another's.
        in_lane(&mut laned, 4);
        assert_eq!(Commit::decode(&laned[1..]), Ok(on(4, commit)));
        let mut tagged = raw.clone();
        tagged.extend_from_slice(&admission_tag(&[5; 32], &raw));
        assert_eq!(Commit::decode(&tagged[1..]), Ok(commit));
        assert_eq!(
            submitted(&tagged),
            Some((&raw[..], admission_tag(&[5; 32], &raw)))
        );
        let revealed = reveal(&chain, 3, &[(1, body(1)), (3, Bytes::new())]);
        assert_eq!(
            Reveal::decode(&revealed.encode()[1..]),
            Ok(revealed.clone())
        );
        let unordered = reveal(&chain, 3, &[(3, body(1)), (1, body(1))]);
        assert_eq!(
            Reveal::decode(&unordered.encode()[1..]),
            Err(Reject::Malformed)
        );
        let tx = Body {
            fees: Fees {
                chain_id: CHAIN,
                nonce: 4,
                gas_limit: 21_000,
                ..Fees::default()
            },
            to: TxKind::Call(ALICE),
            value: U256::from(5),
            ..Body::default()
        };
        assert_eq!(Body::decode(&tx.encode()), Some(tx));
        assert_eq!(Body::decode(&[]), None);
    }

    #[test]
    fn a_wrong_tag_or_key_is_refused_and_changes_nothing() {
        let (spec, state, chain) = setup();
        let mut forged = chain.commit(1, &body(1));
        forged.mac[0] ^= 1;
        state.block(&spec, 10, &[forged], &[]);
        let before = state.0.borrow().clone();
        // The only commitment does not verify, so nothing is committed
        // and the body is ignored: but the reveal itself is valid.
        let mut wrong = reveal(&chain, 1, &[(1, body(1))]);
        wrong.key[0] ^= 1;
        let (_, revealed) = state.block(&spec, 11, &[], &[wrong]);
        assert_eq!(revealed, [Err(Reject::Key)]);
        assert_eq!(*state.0.borrow(), before);
        let (_, revealed) = state.block(&spec, 12, &[], &[reveal(&chain, 1, &[(1, body(1))])]);
        assert_eq!(revealed, [Ok(vec![])]);
        assert_eq!(state.index(ALICE), 1);
    }

    #[test]
    fn a_reveal_without_the_committed_body_is_invalid() {
        let (spec, state, chain) = setup();
        state.block(
            &spec,
            10,
            &[chain.commit(1, &body(1)), chain.commit(2, &body(2))],
            &[],
        );
        let before = state.0.borrow().clone();
        let missing = reveal(&chain, 2, &[(2, body(2))]);
        let other = reveal(&chain, 2, &[(1, body(9)), (2, body(2))]);
        let (_, revealed) = state.block(&spec, 11, &[], &[missing, other]);
        assert_eq!(revealed, [Err(Reject::Body(1)), Err(Reject::Body(1))]);
        assert_eq!(*state.0.borrow(), before);
    }

    /// The vectors of the selection rule: per sequence number, the
    /// commitments in the order they were ordered, and the one taken.
    #[test]
    fn the_earliest_valid_commitment_is_taken() {
        let (spec, state, chain) = setup();
        let junk = |seq, lane, fill: u8| Commit {
            sender: ALICE,
            seq,
            h: [fill; 32],
            mac: [fill; 16],
            lane,
        };
        // seq 1: junk, then the first valid, then a second valid one.
        // seq 2: valid only. seq 3: junk only. seq 4: two valid, in one block.
        state.block(&spec, 10, &[junk(1, 1, 0xee), junk(3, 1, 0xdd)], &[]);
        let first = [
            on(2, chain.commit(1, &body(1))),
            on(2, chain.commit(2, &body(2))),
            on(2, chain.commit(4, &body(4))),
            on(3, chain.commit(4, &body(44))),
        ];
        assert_eq!(state.block(&spec, 11, &first, &[]).0, [Ok(()); 4]);
        state.block(&spec, 12, &[on(3, chain.commit(1, &body(11)))], &[]);
        let Ok(entries) = pending(&state, ALICE, 1, 1);
        assert_eq!(entries.len(), 3);
        let taken = earliest_valid(
            spec.session.hash,
            chain.domain(),
            &chain.key(1),
            1,
            &entries,
        );
        assert_eq!(taken, Some(&entries[1]));
        let bodies = [(1, body(1)), (2, body(2)), (3, body(3)), (4, body(4))];
        let (_, revealed) = state.block(&spec, 13, &[], &[reveal(&chain, 4, &bodies)]);
        let run: Vec<(u32, Bytes)> = revealed[0]
            .clone()
            .unwrap()
            .into_iter()
            .map(|r| (r.seq, r.body))
            .collect();
        assert_eq!(run, [(1, body(1)), (2, body(2)), (4, body(4))]);
        // The later valid ones lose even with their own bodies.
        let (spec, state, chain) = setup();
        state.block(&spec, 10, &[on(1, chain.commit(1, &body(1)))], &[]);
        state.block(&spec, 11, &[on(2, chain.commit(1, &body(11)))], &[]);
        let (_, revealed) = state.block(&spec, 12, &[], &[reveal(&chain, 1, &[(1, body(11))])]);
        assert_eq!(revealed, [Err(Reject::Body(1))]);
        // Everything the reveal passed is gone from the set in waiting.
        let (_, revealed) = state.block(&spec, 13, &[], &[reveal(&chain, 1, &[(1, body(1))])]);
        assert!(revealed[0].is_ok());
        assert!(pending(&state, ALICE, 1, 1).unwrap().is_empty());
        assert_eq!(state.0.borrow().get(&lane_slot(1)), None);
    }

    /// Whoever sees a reveal knows its keys. A commitment forged with them
    /// is ordered after the real one, in the same block as the reveal or
    /// before it, and loses.
    #[test]
    fn a_commitment_forged_from_a_reveal_loses() {
        let (spec, state, chain) = setup();
        state.block(&spec, 10, &[on(1, chain.commit(1, &body(1)))], &[]);
        let theft = on(2, chain.commit(1, &body(66)));
        let stolen = reveal(&chain, 1, &[(1, body(66))]);
        let honest = reveal(&chain, 1, &[(1, body(1))]);
        // The forgery and the thief's reveal come first in the block.
        let (committed, revealed) =
            state.block(&spec, 11, &[theft], &[stolen.clone(), honest.clone()]);
        assert_eq!(committed, [Err(Reject::Sequence)]);
        assert_eq!(revealed[0], Err(Reject::Body(1)));
        assert_eq!(revealed[1].clone().unwrap()[0].body, body(1));
        // Ordered a block before the reveal, it still loses.
        let (spec, state, chain) = setup();
        state.block(&spec, 10, &[on(1, chain.commit(1, &body(1)))], &[]);
        state.block(&spec, 11, &[theft], &[]);
        let (_, revealed) = state.block(&spec, 12, &[], &[stolen, honest]);
        assert_eq!(revealed[0], Err(Reject::Body(1)));
        assert_eq!(revealed[1].clone().unwrap()[0].body, body(1));
    }

    /// Why a wallet MUST NOT reveal past a gap: the keys of the reveal
    /// commit to anything at a number the wallet left empty.
    #[test]
    fn a_gap_is_the_thief_s_and_a_no_op_fills_it() {
        let (spec, state, chain) = setup();
        state.block(&spec, 10, &[chain.commit(2, &body(2))], &[]);
        // The wallet's reveal of k_2 is seen and held back.
        state.block(&spec, 11, &[on(2, chain.commit(1, &body(66)))], &[]);
        let stolen = reveal(&chain, 2, &[(1, body(66)), (2, body(2))]);
        let (_, revealed) = state.block(&spec, 12, &[], &[stolen]);
        assert_eq!(revealed[0].clone().unwrap()[0].body, body(66));
        // With a no-op committed at 1 the same theft fails.
        let (spec, state, chain) = setup();
        state.block(
            &spec,
            10,
            &[chain.commit(1, &[]), chain.commit(2, &body(2))],
            &[],
        );
        state.block(&spec, 11, &[on(2, chain.commit(1, &body(66)))], &[]);
        let stolen = reveal(&chain, 2, &[(1, body(66)), (2, body(2))]);
        let honest = reveal(&chain, 2, &[(1, Bytes::new()), (2, body(2))]);
        let (_, revealed) = state.block(&spec, 12, &[], &[stolen, honest]);
        assert_eq!(revealed[0], Err(Reject::Body(1)));
        let run = revealed[1].clone().unwrap();
        assert_eq!((run[0].body.len(), &run[1].body), (0, &body(2)));
    }

    #[test]
    fn expiry_closes_a_sequence_number_for_good() {
        let (spec, state, chain) = setup();
        let ttl = spec.session.ttl;
        state.block(&spec, 10, &[on(1, chain.commit(1, &body(1)))], &[]);
        state.block(&spec, 11, &[on(1, chain.commit(2, &body(2)))], &[]);
        // The reveal of 1 is late by a block: the keys are public, the
        // number is closed, and a commitment forged with them is refused.
        state.block(&spec, 10 + ttl, &[], &[]);
        assert!(pending(&state, ALICE, 1, 1).unwrap().is_empty());
        let forged = on(2, chain.commit(1, &body(66)));
        let late = reveal(&chain, 1, &[(1, body(1))]);
        let (committed, revealed) = state.block(&spec, 10 + ttl, &[forged], &[late]);
        assert_eq!(committed, [Err(Reject::Sequence)]);
        assert_eq!(revealed, [Ok(vec![])]);
        // Closed while still ahead of the anchor.
        let (spec, state, chain) = setup();
        state.block(&spec, 10, &[on(1, chain.commit(1, &body(1)))], &[]);
        state.block(&spec, 10 + ttl, &[], &[]);
        let (committed, _) = state.block(&spec, 11 + ttl, &[forged], &[]);
        assert_eq!(committed, [Err(Reject::Closed)]);
        // The session goes on past the closed number.
        state.block(&spec, 12 + ttl, &[chain.commit(2, &body(2))], &[]);
        let both = reveal(&chain, 2, &[(1, body(1)), (2, body(2))]);
        let (_, revealed) = state.block(&spec, 13 + ttl, &[], &[both]);
        assert_eq!(revealed[0].clone().unwrap().len(), 1);
        assert_eq!(state.index(ALICE), 2);
        // Once the queue of the last commitment's block is due, all that is
        // left is the page of closed numbers the anchor is still in.
        state.block(&spec, 12 + 2 * ttl, &[], &[]);
        let left = state.0.borrow().len() - 1;
        let (spec, fresh, _) = (spec, State::default(), ());
        fresh.bind(ALICE, 0);
        fresh.open(&spec, ALICE, 1, 64, CHAIN);
        assert_eq!(left, fresh.0.borrow().len());
    }

    #[test]
    fn a_session_ends_at_its_expiry_height() {
        let (spec, state, chain) = setup();
        state.block(&spec, 999_998, &[chain.commit(1, &body(1))], &[]);
        let once = reveal(&chain, 1, &[(1, body(1))]);
        let (committed, revealed) =
            state.block(&spec, 1_000_000, &[chain.commit(2, &body(2))], &[once]);
        assert_eq!(committed, [Err(Reject::NoSession)]);
        assert_eq!(revealed, [Err(Reject::NoSession)]);
    }

    #[test]
    fn a_lane_carries_one_commitment_a_number_within_its_budget_and_window() {
        let (mut spec, state, chain) = setup();
        spec.session.lane_budget = 3;
        let commits = [
            on(1, chain.commit(1, &body(1))),
            on(1, chain.commit(1, &body(2))),
            on(2, chain.commit(1, &body(3))),
            on(1, chain.commit(2, &body(1))),
            on(1, chain.commit(3, &body(1))),
            on(1, chain.commit(4, &body(1))),
            on(2, chain.commit(0, &body(1))),
            on(2, chain.commit(65, &body(1))),
        ];
        let (committed, _) = state.block(&spec, 10, &commits, &[]);
        let want = [
            Ok(()),
            Err(Reject::Duplicate),
            Ok(()),
            Ok(()),
            Ok(()),
            Err(Reject::LaneBudget),
            Err(Reject::Sequence),
            Err(Reject::Sequence),
        ];
        assert_eq!(committed, want);
        spec.session.window = 2;
        let (committed, _) = state.block(&spec, 11, &[on(3, chain.commit(3, &body(1)))], &[]);
        assert_eq!(committed, [Err(Reject::Window)]);
        let far = reveal(&chain, 3, &[]);
        assert_eq!(state.block(&spec, 12, &[], &[far]).1, [Err(Reject::Window)]);
    }

    /// A lane full of junk for every number of the window delays nothing:
    /// the real commitments are found behind it, and a reveal's work is
    /// bounded by the block's steps.
    #[test]
    fn a_flood_of_junk_neither_blocks_nor_outlives_its_ttl() {
        let (mut spec, state, chain) = setup();
        let junk: Vec<Commit> = (1..=64)
            .map(|seq| Commit {
                sender: ALICE,
                seq,
                h: [seq as u8; 32],
                mac: [0x66; 16],
                lane: 7,
            })
            .collect();
        assert!(state
            .block(&spec, 10, &junk, &[])
            .0
            .iter()
            .all(Result::is_ok));
        let real: Vec<Commit> = (1..=8)
            .map(|seq| on(1, chain.commit(seq, &body(seq as u8))))
            .collect();
        state.block(&spec, 11, &real, &[]);
        let bodies: Vec<(u32, Bytes)> = (1..=8).map(|seq| (seq, body(seq as u8))).collect();
        spec.session.max_steps_per_block = 10;
        let all = reveal(&chain, 8, &bodies);
        let (_, revealed) = state.block(&spec, 12, &[], &[all.clone(), all.clone()]);
        assert_eq!(revealed[0].clone().unwrap().len(), 8);
        assert_eq!(revealed[1], Err(Reject::Sequence));
        let (_, revealed) = state.block(
            &spec,
            13,
            &[],
            &[reveal(&chain, 16, &[]), reveal(&chain, 20, &[])],
        );
        assert_eq!(revealed, [Ok(vec![]), Err(Reject::Steps)]);
        // The rest of the junk expires and gives the lane its room back.
        state.block(&spec, 10 + spec.session.ttl, &[], &[]);
        assert_eq!(state.0.borrow().get(&lane_slot(7)), None);
    }

    #[test]
    fn keys_do_not_cross_chains_sessions_or_rotations() {
        let (spec, state, chain) = setup();
        // The same seed on another chain, and in the sender's next session.
        let domain = |chain_id, sid| Domain {
            chain_id,
            sender: ALICE,
            sid,
        };
        let elsewhere = Chain::new(spec.session.hash, domain(1, 1), [1; 32], 64, 4);
        let next = Chain::new(spec.session.hash, domain(CHAIN, 2), [1; 32], 64, 4);
        for other in [&elsewhere, &next] {
            assert_ne!(other.anchor(), chain.anchor());
            assert_ne!(other.key(63), chain.key(63));
            // A commitment and reveal replayed from there are refused here.
            state.block(&spec, 10, &[other.commit(1, &body(1))], &[]);
            let replayed = reveal(other, 1, &[(1, body(1))]);
            assert_eq!(
                state.block(&spec, 11, &[], &[replayed]).1,
                [Err(Reject::Key)]
            );
        }
        // A new session leaves the old one's commitments and keys behind.
        state.block(&spec, 20, &[chain.commit(2, &body(2))], &[]);
        let reopened = state.open(&spec, ALICE, 2, 64, CHAIN);
        let old = reveal(&chain, 2, &[(2, body(2))]);
        assert_eq!(
            state.block(&spec, 21, &[], std::slice::from_ref(&old)).1,
            [Err(Reject::Key)]
        );
        state.block(
            &spec,
            22,
            &[reopened.commit(1, &body(1)), reopened.commit(2, &[])],
            &[],
        );
        let new = reveal(&reopened, 2, &[(1, body(1)), (2, Bytes::new())]);
        assert_eq!(
            state.block(&spec, 23, &[], &[new]).1[0]
                .clone()
                .unwrap()
                .len(),
            2
        );
        // A rotation of the binding voids the session, with or without the
        // executor's `void`.
        state.block(&spec, 24, &[reopened.commit(3, &body(3))], &[]);
        state.bind(ALICE, 1);
        let third = reveal(&reopened, 3, &[(3, body(3))]);
        let (committed, revealed) = state.block(
            &spec,
            25,
            &[reopened.commit(4, &body(4))],
            std::slice::from_ref(&third),
        );
        assert_eq!(committed, [Err(Reject::NoSession)]);
        assert_eq!(revealed, [Err(Reject::NoSession)]);
        let live = session(&state, ALICE).unwrap().unwrap();
        let mut writes = Writes::new();
        void(&mut writes, ALICE, &live);
        state.apply(writes);
        state.bind(ALICE, 0);
        assert_eq!(
            state.block(&spec, 26, &[], &[third]).1,
            [Err(Reject::NoSession)]
        );
    }

    /// Re-anchoring: a seed leaked from one window opens nothing in the
    /// next, and what was in flight under the old anchor is dropped, not
    /// replayed.
    #[test]
    fn a_new_anchor_heals_a_leaked_seed() {
        let (spec, state, old) = setup();
        state.block(&spec, 10, &[old.commit(1, &body(1))], &[]);
        // In flight when the new anchor lands: committed, not yet revealed.
        state.block(&spec, 11, &[old.commit(2, &body(2))], &[]);
        let new = state.open(&spec, ALICE, 9, 64, CHAIN);
        // The thief holds the old seed: every old key, for every number.
        let thief = Chain::new(spec.session.hash, *old.domain(), [1; 32], 64, 4);
        let (committed, _) = state.block(&spec, 12, &[on(2, thief.commit(1, &body(66)))], &[]);
        assert_eq!(committed, [Ok(())]);
        for m in [1, 2, 3] {
            let stolen = reveal(&thief, m, &[(1, body(66)), (2, body(2))]);
            assert_eq!(state.block(&spec, 13, &[], &[stolen]).1, [Err(Reject::Key)]);
        }
        // Nor do the old keys commit under the new session's domain.
        let relabelled = Chain::new(spec.session.hash, *new.domain(), [1; 32], 64, 4);
        state.block(&spec, 14, &[on(3, relabelled.commit(2, &body(66)))], &[]);
        state.block(
            &spec,
            15,
            &[new.commit(1, &body(5)), new.commit(2, &[])],
            &[],
        );
        let honest = reveal(&new, 2, &[(1, body(5)), (2, Bytes::new())]);
        let run = state.block(&spec, 16, &[], &[honest]).1[0].clone().unwrap();
        assert_eq!(
            run.iter().map(|r| r.body.clone()).collect::<Vec<_>>(),
            [body(5), Bytes::new()]
        );
        assert_eq!(run[0].sid, 2);
        // What was in flight never runs: the wallet commits it again.
        assert_eq!(session(&state, ALICE).unwrap().unwrap().index, 2);
    }
}
