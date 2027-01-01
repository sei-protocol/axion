//! Sedna bundle wire format and 4-step verification (arXiv:2512.17045v2 §4).
//!
//! Bundles travel inside Autobahn lane payloads (`Payload.txs`) prefixed by
//! [`BUNDLE_TYPE_BYTE`]. V8 also accepts signed Merkle rounds.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::sync::{Mutex, OnceLock, PoisonError};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::accumulator::{MAX_REPAIR_ROWS, MAX_ROAD_DECODE_OPS};
use crate::codec::{self, CodecError, Variant};

mod round;
pub use round::{round_proof_overhead, BundleAuth, RoundProof};

/// Envelope prefix byte distinguishing Sedna bundles from EIP-2718 and SIP-5
/// transactions inside `autobahn::Payload.txs`.
pub const BUNDLE_TYPE_BYTE: u8 = 0x7e;

/// Full Ed25519 public key of the validator whose lane carries the bundle.
pub type LaneKey = [u8; 32];

const LANE_KEY_LEN: usize = std::mem::size_of::<LaneKey>();

/// Commitment randomness length (`|σ|`, §3).
pub const SIGMA_LEN: usize = 32;

/// Maximum payload size accepted in a Sedna bundle (128 KiB, matching RPC cap).
pub const MAX_PAYLOAD_LEN: u32 = 128 * 1024;

/// Serialized bundle limit including its header and symbol metadata.
pub const MAX_BUNDLE_LEN: usize = 128 * 1024;
/// Cap excess work independently of the u16 wire field.
pub const MAX_DECODE_OVERHEAD: usize = 32;

/// Maximum symbols allowed in a single addressed bundle.
pub const MAX_SYMBOLS_PER_BUNDLE: usize = 512;

/// Minimum symbol size in bytes, preventing tiny-symbol `O(k^3)` amplification
/// per finalized wire byte.
pub const MIN_SYMBOL_LEN: u16 = 64;

/// Maximum road horizon a bundle's `expiry` may sit ahead of the current
/// height, bounding pending accumulator memory against far-future expiries.
pub const MAX_EXPIRY_WINDOW: u64 = 1_000;

/// Fixed byte length of `PreHeader` (`H_pre`).
pub const PRE_HEADER_LEN: usize = 1 + 32 + 8 + 8 + 8 + 4 + 2 + 2 + 8 + 8;

/// Base overhead for direct signatures. Add [`round_proof_overhead`] for a round
/// (`M_h`: type byte + txID + lane + pre-header + commitment + 2 sigs + count).
pub const BUNDLE_HEADER_OVERHEAD: usize = 1 + 32 + LANE_KEY_LEN + PRE_HEADER_LEN + 32 + 64 + 64 + 2;

/// Per-symbol metadata overhead (`M_s`: 4-byte symbol index `j`).
pub const SYMBOL_META_OVERHEAD: usize = 4;

/// A single solve, including all allowed repairs, can consume at most
/// one eighth of the consensus road budget.
pub const MAX_ENTRY_DECODE_OPS: u64 = MAX_ROAD_DECODE_OPS / 8;
/// Bound the cost of processing each distinct row by its serialized bytes.
pub const MAX_OPS_PER_SYMBOL_BYTE: u64 = 256;
/// Cap each lane reservation in proportion to the signed bundle's wire size.
pub const MAX_GAS_PER_BYTE: u64 = 128;

pub(crate) fn row_ops(k: u64, width: u64) -> u64 {
    k.saturating_mul(k + width)
}

/// V9 scheduling charge for validated rows. Admission always uses the
/// full generic bound. Interpolation only touches k rows of data, even
/// when additional prefix rows are available. Keep the matrix allowance
/// on *all* rows and charge one work unit per pair of interpolated bytes.
/// A 768-byte floor retains at least 3/4 of the V8 charge on short rows.
/// This is a consensus weight, independent of the local CPU features.
pub(crate) fn solve_work(k: u64, width: u64, rows: usize, last_index: u32) -> u64 {
    let full = row_ops(k, width) * rows as u64;
    if k > codec::MDS_SYMBOLS as u64 || last_index > codec::MDS_SYMBOLS as u32 {
        return full;
    }
    let data = (k * k.max(8) * width.max(768)).div_ceil(2);
    full.min(k * k * rows as u64 + data)
}

/// Shared by the planner and the wire decoder after checking codec bounds.
pub(crate) fn fits_decode_budget(k: usize, width: usize, threshold: usize) -> bool {
    let cost = row_ops(k as u64, width as u64);
    cost <= MAX_OPS_PER_SYMBOL_BYTE * (width + SYMBOL_META_OVERHEAD) as u64
        && cost * (threshold + MAX_REPAIR_ROWS) as u64 <= MAX_ENTRY_DECODE_OPS
}

pub(crate) fn proportional_gas(gas_limit: u64, symbols: usize, threshold: u16) -> u64 {
    if gas_limit == 0 || symbols == 0 {
        return 0;
    }
    let k = usize::from(threshold.max(1));
    let s = symbols.min(k) as u128;
    u64::try_from((u128::from(gas_limit) * s).div_ceil(k as u128)).unwrap_or(u64::MAX)
}

pub(crate) fn check_reservation(gas: u64, bytes: usize) -> Result<(), BundleError> {
    if gas == 0 {
        return Err(BundleError::InvalidGasLimit);
    }
    let max = (MAX_GAS_PER_BYTE * bytes as u64).max(21_000);
    if gas > max {
        return Err(BundleError::ExcessiveGasReservation { gas, max });
    }
    Ok(())
}

/// Deterministic preimage header `H_pre` (§3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PreHeader {
    pub variant: Variant,
    pub sender: [u8; 32],
    pub nonce: u64,
    pub expiry: u64,
    /// Legacy signed field. V5 sends zero and never debits it.
    pub fee_per_byte: u64,
    /// Full gas limit (sum of member reservations for a microbatch). Each lane reserves its
    /// proportional share via [`PreHeader::bundle_gas_reservation`].
    pub gas_limit: u64,
    /// Declared PIVOT-K bounty budget `B` (arXiv:2603.17614v1 §5).
    /// Signing this amount does not reserve funds or authorize a transfer.
    pub bounty: u64,
    pub payload_len: u32,
    pub symbol_len: u16,
    pub decode_threshold: u16,
}

impl PreHeader {
    fn check_location(
        &self,
        actual: LaneKey,
        expected_lane: Option<LaneKey>,
        current_height: u64,
    ) -> Result<(), BundleError> {
        if let Some(lane) = expected_lane {
            if actual != lane {
                return Err(BundleError::WrongLane {
                    expected: lane,
                    actual,
                });
            }
        }
        if self.expiry < current_height
            || self.expiry > current_height.saturating_add(MAX_EXPIRY_WINDOW)
        {
            return Err(BundleError::Expired {
                expiry: self.expiry,
                height: current_height,
            });
        }
        Ok(())
    }

    /// Proportional lane gas reservation for a bundle carrying `symbols`
    /// coded rows: `ceil(gas_limit * min(symbols, K) / K)`.
    ///
    /// Any set of bundles supplying `K = decode_threshold` symbols reserves at
    /// least `gas_limit` total gas across contributing lanes.
    pub fn bundle_gas_reservation(&self, symbols: usize) -> u64 {
        proportional_gas(self.gas_limit, symbols, self.decode_threshold)
    }

    /// Upper bound on GF(256) work for `rows` retained symbols, counting
    /// both the coefficient matrix and the symbol bytes at every pivot.
    pub fn decode_ops(&self, rows: usize) -> u64 {
        let width = u64::from(self.symbol_len);
        if width == 0 {
            return u64::MAX;
        }
        let k = (SIGMA_LEN as u64 + u64::from(self.payload_len)).div_ceil(width);
        row_ops(k, width).saturating_mul(rows as u64)
    }

    pub fn encode(&self) -> [u8; PRE_HEADER_LEN] {
        let mut out = [0u8; PRE_HEADER_LEN];
        out[0] = self.variant as u8;
        out[1..33].copy_from_slice(&self.sender);
        out[33..41].copy_from_slice(&self.nonce.to_be_bytes());
        out[41..49].copy_from_slice(&self.expiry.to_be_bytes());
        out[49..57].copy_from_slice(&self.fee_per_byte.to_be_bytes());
        out[57..61].copy_from_slice(&self.payload_len.to_be_bytes());
        out[61..63].copy_from_slice(&self.symbol_len.to_be_bytes());
        out[63..65].copy_from_slice(&self.decode_threshold.to_be_bytes());
        out[65..73].copy_from_slice(&self.gas_limit.to_be_bytes());
        out[73..81].copy_from_slice(&self.bounty.to_be_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, BundleError> {
        if bytes.len() < PRE_HEADER_LEN {
            return Err(BundleError::Truncated);
        }
        let variant = Variant::from_byte(bytes[0]).map_err(BundleError::Codec)?;
        let mut sender = [0u8; 32];
        sender.copy_from_slice(&bytes[1..33]);
        let nonce = u64::from_be_bytes(bytes[33..41].try_into().unwrap());
        let expiry = u64::from_be_bytes(bytes[41..49].try_into().unwrap());
        let fee_per_byte = u64::from_be_bytes(bytes[49..57].try_into().unwrap());
        let payload_len = u32::from_be_bytes(bytes[57..61].try_into().unwrap());
        let symbol_len = u16::from_be_bytes(bytes[61..63].try_into().unwrap());
        let decode_threshold = u16::from_be_bytes(bytes[63..65].try_into().unwrap());
        let gas_limit = u64::from_be_bytes(bytes[65..73].try_into().unwrap());
        let bounty = u64::from_be_bytes(bytes[73..81].try_into().unwrap());
        if gas_limit == 0 {
            return Err(BundleError::InvalidGasLimit);
        }
        if payload_len == 0 || payload_len > MAX_PAYLOAD_LEN {
            return Err(BundleError::InvalidPayloadLen(payload_len));
        }
        if symbol_len < MIN_SYMBOL_LEN {
            return Err(BundleError::InvalidSymbolLen);
        }
        let msg_len = SIGMA_LEN + payload_len as usize;
        let k_src = codec::source_blocks(variant, msg_len, usize::from(symbol_len))
            .map_err(BundleError::Codec)?;
        if usize::from(decode_threshold) < k_src {
            return Err(BundleError::ThresholdBelowSourceBlocks {
                threshold: decode_threshold,
                k_src,
            });
        }
        let mut max = k_src + MAX_DECODE_OVERHEAD;
        if variant == Variant::Mds {
            max = max.min(codec::MDS_SYMBOLS);
        }
        if usize::from(decode_threshold) > max {
            return Err(BundleError::ThresholdAboveLimit {
                threshold: decode_threshold,
                max,
            });
        }
        if !fits_decode_budget(
            k_src,
            usize::from(symbol_len),
            usize::from(decode_threshold),
        ) {
            return Err(BundleError::ExcessiveDecodeWork);
        }
        Ok(Self {
            gas_limit,
            bounty,
            variant,
            sender,
            nonce,
            expiry,
            fee_per_byte,
            payload_len,
            symbol_len,
            decode_threshold,
        })
    }
}

/// Public transaction header `H_pub = (H_pre, C, Σ)` (§3).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PubHeader {
    pub pre: PreHeader,
    pub commitment: [u8; 32],
    pub header_sig: [u8; 64],
}

/// Addressed bundle `Bundle_i = (txID, i, J_i, {y_j}, Σ_i, H_pub)` (§4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bundle {
    pub tx_id: [u8; 32],
    pub lane: LaneKey,
    pub header: PubHeader,
    pub auth: BundleAuth,
    pub symbols: Vec<(u32, Vec<u8>)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BundleError {
    NotSednaBundle,
    Truncated,
    TrailingBytes,
    InvalidPayloadLen(u32),
    InvalidSymbolLen,
    InvalidGasLimit,
    ExcessiveGasReservation { gas: u64, max: u64 },
    ExcessiveDecodeWork,
    ThresholdAboveLimit { threshold: u16, max: usize },
    OversizedBundle,
    ThresholdBelowSourceBlocks { threshold: u16, k_src: usize },
    EmptySymbols,
    TooManySymbols(usize),
    UnsortedOrDuplicateIndex(u32),
    InvalidSenderKey,
    TxIdMismatch,
    HeaderSignatureInvalid,
    BundleSignatureInvalid,
    InvalidRoundProof,
    Expired { expiry: u64, height: u64 },
    WrongLane { expected: LaneKey, actual: LaneKey },
    Codec(CodecError),
}

impl fmt::Display for BundleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotSednaBundle => write!(f, "not a Sedna bundle"),
            Self::Truncated => write!(f, "truncated Sedna bundle"),
            Self::TrailingBytes => write!(f, "trailing bytes after Sedna bundle"),
            Self::InvalidPayloadLen(n) => write!(f, "invalid Sedna payload length {n}"),
            Self::InvalidGasLimit => write!(f, "zero Sedna gas limit"),
            Self::ExcessiveGasReservation { gas, max } => {
                write!(f, "Sedna gas reservation {gas} exceeds bundle limit {max}")
            }
            Self::ExcessiveDecodeWork => {
                write!(f, "Sedna decode work exceeds the entry or per-byte limit")
            }
            Self::ThresholdAboveLimit { threshold, max } => {
                write!(f, "decode threshold {threshold} exceeds max {max}")
            }
            Self::OversizedBundle => write!(f, "encoded bundle exceeds size limit"),
            Self::InvalidSymbolLen => {
                write!(f, "Sedna symbol length is below {MIN_SYMBOL_LEN} bytes")
            }
            Self::ThresholdBelowSourceBlocks { threshold, k_src } => {
                write!(f, "decode threshold {threshold} < source blocks {k_src}")
            }
            Self::EmptySymbols => write!(f, "Sedna bundle carries no symbols"),
            Self::TooManySymbols(n) => write!(f, "Sedna bundle symbol count {n} exceeds cap"),
            Self::UnsortedOrDuplicateIndex(j) => {
                write!(f, "Sedna symbol index {j} is zero, unsorted, or duplicate")
            }
            Self::InvalidSenderKey => write!(f, "invalid Ed25519 sender public key"),
            Self::TxIdMismatch => write!(f, "txID does not match H(H_pre || C)"),
            Self::InvalidRoundProof => write!(f, "invalid Sedna round size or leaf index"),
            Self::HeaderSignatureInvalid => write!(f, "header signature failed verification"),
            Self::BundleSignatureInvalid => write!(f, "bundle signature failed verification"),
            Self::Expired { expiry, height } => {
                write!(f, "bundle expired at height {expiry} (current {height})")
            }
            Self::WrongLane { expected, actual } => {
                write!(
                    f,
                    "bundle addressed to lane {actual:02x?}, expected {expected:02x?}"
                )
            }
            Self::Codec(e) => write!(f, "codec error: {e}"),
        }
    }
}

impl std::error::Error for BundleError {}

/// Fast prefix check for partitioning `Payload.txs`.
#[inline]
pub fn is_sedna_bundle(raw: &[u8]) -> bool {
    raw.first() == Some(&BUNDLE_TYPE_BYTE)
}

/// Hiding commitment `C = SHA256("sedna/v1/com" || σ || payload)` (§3).
pub fn commit(sigma: &[u8; SIGMA_LEN], payload: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"sedna/v1/com");
    h.update(sigma);
    h.update(payload);
    h.finalize().into()
}

/// Transaction identifier `txID = SHA256("sedna/v1/txid" || H_pre || C)` (§3).
pub fn compute_tx_id(pre: &PreHeader, commitment: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"sedna/v1/txid");
    h.update(pre.encode());
    h.update(commitment);
    h.finalize().into()
}

fn bundle_hasher(tx_id: &[u8; 32], lane: LaneKey) -> Sha256 {
    Sha256::new()
        .chain_update(b"sedna/v1/bundle")
        .chain_update(tx_id)
        .chain_update(lane)
}

/// Digest signed by `Σ_i = Sig(txID || i || ⟨j, y_j⟩)` (§4).
pub fn bundle_signing_digest(
    tx_id: &[u8; 32],
    lane: LaneKey,
    symbols: &[(u32, Vec<u8>)],
) -> [u8; 32] {
    row_digest(tx_id, lane, symbols)
}

fn row_digest(tx_id: &[u8; 32], lane: LaneKey, symbols: &[(u32, impl AsRef<[u8]>)]) -> [u8; 32] {
    let mut h = bundle_hasher(tx_id, lane);
    for (j, y) in symbols {
        h.update(j.to_be_bytes());
        h.update(y.as_ref());
    }
    h.finalize().into()
}

pub(crate) fn bundle_len(symbol_len: u16, rows: usize) -> usize {
    BUNDLE_HEADER_OVERHEAD + rows * (SYMBOL_META_OVERHEAD + usize::from(symbol_len))
}

type LaneReceipt = ([u8; 32], [u8; 64]);

impl PubHeader {
    fn check_id(&self, tx_id: &[u8; 32]) -> Result<(), BundleError> {
        if compute_tx_id(&self.pre, &self.commitment) != *tx_id {
            return Err(BundleError::TxIdMismatch);
        }
        Ok(())
    }

    fn verify_signature(&self, message: &[u8; 32]) -> Result<VerifyingKey, BundleError> {
        let vk = VerifyingKey::from_bytes(&self.pre.sender)
            .map_err(|_| BundleError::InvalidSenderKey)?;
        if vk.is_weak() {
            return Err(BundleError::InvalidSenderKey);
        }
        let h_sig = Signature::from_bytes(&self.header_sig);
        vk.verify_strict(message, &h_sig)
            .map_err(|_| BundleError::HeaderSignatureInvalid)?;
        Ok(vk)
    }
}

fn verify_lane(
    vk: &VerifyingKey,
    lane: Option<LaneReceipt>,
) -> Result<Option<LaneReceipt>, BundleError> {
    if let Some((digest, signature)) = &lane {
        vk.verify_strict(digest, &Signature::from_bytes(signature))
            .map_err(|_| BundleError::BundleSignatureInvalid)?;
    }
    Ok(lane)
}

/// The exact inputs of the successful strict Ed25519 checks. Only
/// Bundle::verify_for_admission can issue a receipt. It grants no credit
/// towards expiry, lane assignment or spending authorization.
#[derive(Clone, Copy)]
pub struct VerifiedBundle {
    key: VerifyingKey,
    tx_id: [u8; 32],
    header_sig: [u8; 64],
    digest: [u8; 32],
    bundle_sig: Option<[u8; 64]>,
}

#[derive(Default)]
struct Recent {
    by_signature: HashMap<[u8; 64], VerifiedBundle>,
    order: VecDeque<[u8; 64]>,
}

/// Bounded, per-validator cache of accepted RPC signature checks. Only
/// fixed-size inputs are retained. Eviction just restores the cold path.
#[derive(Default)]
pub struct IngressCache(Mutex<Recent>);

impl IngressCache {
    // Retain a few cuts of local admission receipts through finality.
    // 1,800 singleton rounds sent to 21 of 40 lanes average 945 per lane.
    const CAPACITY: usize = 8_192;

    pub fn remember(&self, verified: VerifiedBundle) {
        let mut recent = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let sig = verified.bundle_sig.unwrap_or(verified.header_sig);
        if recent.by_signature.contains_key(&sig) {
            return;
        }
        if recent.order.len() == Self::CAPACITY {
            let oldest = recent.order.pop_front().unwrap();
            recent.by_signature.remove(&oldest);
        }
        recent.order.push_back(sig);
        recent.by_signature.insert(sig, verified);
    }

    fn lookup(
        &self,
        input: &HeaderInputs,
        lane_sig: Option<&[u8; 64]>,
        digest: impl FnOnce() -> [u8; 32],
    ) -> Option<VerifyingKey> {
        debug_assert_eq!(input.round, lane_sig.is_none());
        let sig = lane_sig.unwrap_or(&input.header.header_sig);
        let hit = self
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .by_signature
            .get(sig)
            .copied()?;
        // Check the fixed inputs before hashing direct rows. The cache
        // lock is already released, even when the receipt matches.
        (hit.key.as_bytes() == &input.header.pre.sender
            && hit.tx_id == input.tx_id
            && hit.header_sig == input.header.header_sig
            && hit.bundle_sig.as_ref() == lane_sig
            && hit.digest == digest())
        .then_some(hit.key)
    }
}

enum WireAuth<'a> {
    Signature([u8; 64]),
    Round(round::ProofRef<'a>),
}

/// Shared wire validation for owned RPC bundles and finalized candidates.
struct WireBundle<'a> {
    tx_id: [u8; 32],
    lane: LaneKey,
    header: PubHeader,
    auth: WireAuth<'a>,
    rows: &'a [u8],
}

impl<'a> WireBundle<'a> {
    fn parse(raw: &'a [u8]) -> Result<Self, BundleError> {
        if raw.first() != Some(&BUNDLE_TYPE_BYTE) {
            return Err(BundleError::NotSednaBundle);
        }
        if raw.len() > MAX_BUNDLE_LEN {
            return Err(BundleError::OversizedBundle);
        }
        if raw.len() < BUNDLE_HEADER_OVERHEAD {
            return Err(BundleError::Truncated);
        }
        let mut at = 1;
        let tx_id: [u8; 32] = raw[at..at + 32].try_into().unwrap();
        at += 32;
        let lane: LaneKey = raw[at..at + LANE_KEY_LEN].try_into().unwrap();
        at += LANE_KEY_LEN;
        let mut pre: [u8; PRE_HEADER_LEN] = raw[at..at + PRE_HEADER_LEN].try_into().unwrap();
        let is_round = pre[0] & round::ROUND_FLAG != 0;
        pre[0] &= !round::ROUND_FLAG;
        let pre = PreHeader::decode(&pre)?;
        at += PRE_HEADER_LEN;
        let commitment: [u8; 32] = raw[at..at + 32].try_into().unwrap();
        at += 32;
        let header_sig: [u8; 64] = raw[at..at + 64].try_into().unwrap();
        at += 64;
        let auth = if is_round {
            WireAuth::Round(round::ProofRef::decode(raw, &mut at)?)
        } else {
            let sig = raw[at..at + 64].try_into().unwrap();
            at += 64;
            WireAuth::Signature(sig)
        };
        if raw.len() < at + 2 {
            return Err(BundleError::Truncated);
        }
        let count = usize::from(u16::from_be_bytes(raw[at..at + 2].try_into().unwrap()));
        at += 2;
        if count == 0 {
            return Err(BundleError::EmptySymbols);
        }
        if count > MAX_SYMBOLS_PER_BUNDLE {
            return Err(BundleError::TooManySymbols(count));
        }
        let sym_len = usize::from(pre.symbol_len);
        let expected_end = at + count * (SYMBOL_META_OVERHEAD + sym_len);
        if raw.len() < expected_end {
            return Err(BundleError::Truncated);
        }
        if raw.len() > expected_end {
            return Err(BundleError::TrailingBytes);
        }
        // The signed limit is shared across bundles. Check this bundle's
        // reservation as soon as its row count and wire length are known.
        check_reservation(pre.bundle_gas_reservation(count), raw.len())?;
        let rows = &raw[at..];
        let mut prev_j = 0u32;
        for row in rows.chunks_exact(SYMBOL_META_OVERHEAD + sym_len) {
            let j = u32::from_be_bytes(row[..4].try_into().unwrap());
            if j == 0 || j <= prev_j {
                return Err(BundleError::UnsortedOrDuplicateIndex(j));
            }
            if pre.variant == Variant::Mds && j > codec::MDS_SYMBOLS as u32 {
                return Err(BundleError::Codec(CodecError::InvalidSymbolIndex(j)));
            }
            prev_j = j;
        }
        Ok(Self {
            tx_id,
            lane,
            header: PubHeader {
                pre,
                commitment,
                header_sig,
            },
            auth,
            rows,
        })
    }

    fn symbols(&self) -> impl ExactSizeIterator<Item = (u32, &'a [u8])> + 'a {
        let stride = SYMBOL_META_OVERHEAD + usize::from(self.header.pre.symbol_len);
        self.rows
            .chunks_exact(stride)
            .map(|row| (u32::from_be_bytes(row[..4].try_into().unwrap()), &row[4..]))
    }
}

pub(crate) type CandidateRows = smallvec::SmallVec<[(u32, bytes::Bytes); 1]>;

/// Temporary storage private to one parallel parsing job.
#[derive(Default)]
pub(crate) struct ParseScratch {
    rows: RowPool,
    proofs: Option<round::ProofCache>,
    last_id: Option<([u8; 32], PreHeader, [u8; 32])>,
}

impl ParseScratch {
    pub(crate) fn new(bulk: bool) -> Self {
        Self {
            rows: RowPool::new(bulk),
            proofs: bulk.then(round::ProofCache::default),
            last_id: None,
        }
    }

    fn check_id(&mut self, wire: &WireBundle<'_>) -> Result<(), BundleError> {
        // Clustered lanes often share the same ID. Reuse only its exact
        // preimage and claimed value, independently of signature checks.
        let inputs = (wire.tx_id, wire.header.pre, wire.header.commitment);
        if self.last_id.as_ref() != Some(&inputs) {
            wire.header.check_id(&wire.tx_id)?;
            self.last_id = Some(inputs);
        }
        Ok(())
    }
}

/// A scheduling hint only. Parsing below always validates the entire wire.
pub(crate) fn has_round_flag(raw: &[u8]) -> bool {
    raw.get(1 + 32 + LANE_KEY_LEN)
        .is_some_and(|b| b & round::ROUND_FLAG != 0)
}

/// Each parsing job packs short-lived rows into shared pages. A surviving row
/// must leave its page before the next cut so one partial ID cannot pin
/// the rest of the page outside the retained-symbol budget.
#[derive(Default)]
pub(crate) struct RowPool(Option<bytes::BytesMut>);

impl RowPool {
    const PAGE: usize = 32 * 1024;
    const MAX_SHARED: usize = Self::PAGE / 4;

    pub(crate) fn new(pooled: bool) -> Self {
        Self(pooled.then(bytes::BytesMut::new))
    }

    fn copy(&mut self, data: &[u8]) -> bytes::Bytes {
        let Some(page) = self.0.as_mut().filter(|_| data.len() <= Self::MAX_SHARED) else {
            return bytes::Bytes::copy_from_slice(data);
        };
        if page.capacity() < data.len() {
            *page = bytes::BytesMut::with_capacity(Self::PAGE);
        }
        page.extend_from_slice(data);
        page.split().freeze()
    }

    pub(crate) fn detach(data: &mut bytes::Bytes) {
        if data.len() <= Self::MAX_SHARED {
            *data = bytes::Bytes::copy_from_slice(data);
        }
    }
}

/// Every distinct lane folds its own rows and proof. Only identical
/// header inputs, including the resulting message, can share a slot.
#[derive(Clone, PartialEq, Eq, Hash)]
pub(crate) struct HeaderInputs {
    pub(crate) tx_id: [u8; 32],
    pub(crate) header: PubHeader,
    message: [u8; 32],
    round: bool,
}

pub(crate) struct Candidate {
    shard: usize,
    slot: usize,
    pub(crate) lane: LaneKey,
    pub(crate) symbols: CandidateRows,
    direct: Option<Box<DirectLane>>,
}

struct DirectLane {
    signature: [u8; 64],
    // A matching signature can accompany different rows. Reuse the
    // candidate digest on fallback to strict verification.
    digest: OnceLock<[u8; 32]>,
}

impl DirectLane {
    fn digest(&self, input: &HeaderInputs, candidate: &Candidate) -> [u8; 32] {
        *self
            .digest
            .get_or_init(|| row_digest(&input.tx_id, candidate.lane, &candidate.symbols))
    }
}

impl Candidate {
    pub(crate) fn group(&self, offsets: &[Vec<usize>]) -> usize {
        offsets[self.shard][self.slot]
    }

    fn lane_check(&self, input: &HeaderInputs) -> Option<LaneReceipt> {
        self.direct
            .as_ref()
            .map(|lane| (lane.digest(input, self), lane.signature))
    }
}

struct HeaderCheck {
    input: HeaderInputs,
    round_lanes: usize,
}

#[derive(Default)]
struct Index {
    first: HashMap<[u8; 32], usize>,
    variants: HashMap<HeaderInputs, usize>,
    headers: Vec<HeaderCheck>,
    individual: Vec<usize>,
}

/// Build the signature index during parallel parsing. These private
/// indices never determine lane order, scheduling or checkpoint contents.
#[repr(align(64))]
#[derive(Default)]
struct Stripe {
    index: Mutex<Index>,
}

pub(crate) struct RoadHeaders {
    stripes: Vec<Stripe>,
}

impl RoadHeaders {
    pub(crate) fn new(count: usize) -> Self {
        // Avoid allocating a large index for tiny or plain-only roads.
        let count = count.div_ceil(128).min(64);
        Self {
            stripes: (0..count).map(|_| Stripe::default()).collect(),
        }
    }

    pub(crate) fn prepare(
        &self,
        i: usize,
        raw: &[u8],
        lane: LaneKey,
        height: u64,
        scratch: &mut ParseScratch,
    ) -> Result<Candidate, BundleError> {
        let wire = WireBundle::parse(raw)?;
        wire.header
            .pre
            .check_location(wire.lane, Some(lane), height)?;
        // Reject unbound IDs on this worker before hashing rows or
        // letting a direct bundle's claimed ID select a shared stripe.
        scratch.check_id(&wire)?;
        let (message, direct) = match &wire.auth {
            WireAuth::Signature(sig) => (
                wire.tx_id,
                Some(Box::new(DirectLane {
                    signature: *sig,
                    digest: OnceLock::new(),
                })),
            ),
            WireAuth::Round(path) => {
                // Only a round needs the lane leaf to derive its signed message.
                let mut hash = bundle_hasher(&wire.tx_id, wire.lane);
                hash.update(wire.rows);
                let leaf = hash.finalize().into();
                let digest = match &mut scratch.proofs {
                    Some(cache) => cache.message(path, &wire.tx_id, leaf),
                    None => path.message(&wire.tx_id, leaf),
                };
                (digest, None)
            }
        };
        let shard = usize::from(message[0]) % self.stripes.len();
        let input = HeaderInputs {
            tx_id: wire.tx_id,
            header: wire.header.clone(),
            message,
            round: direct.is_none(),
        };
        let slot = self.stripes[shard]
            .index
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(i, input);
        Ok(Candidate {
            shard,
            slot,
            lane,
            symbols: wire
                .symbols()
                .map(|(i, data)| (i, scratch.rows.copy(data)))
                .collect(),
            direct,
        })
    }

    pub(crate) fn finish(self) -> RoadSignatures {
        let mut individual = Vec::new();
        let shards = self
            .stripes
            .into_iter()
            .map(|stripe| {
                let index = stripe
                    .index
                    .into_inner()
                    .unwrap_or_else(PoisonError::into_inner);
                individual.extend(index.individual);
                index.headers
            })
            .collect();
        RoadSignatures { shards, individual }
    }
}

impl Index {
    fn insert(&mut self, i: usize, input: HeaderInputs) -> usize {
        // Hash only the message on the common path. A changed header,
        // signature or proof must never inherit a signature check.
        let first = self.first.get(&input.message).copied();
        let existing = first.and_then(|slot| {
            if self.headers[slot].input == input {
                Some(slot)
            } else {
                self.variants.get(&input).copied()
            }
        });
        let slot = if let Some(slot) = existing {
            slot
        } else {
            let slot = self.headers.len();
            if first.is_some() {
                self.variants.insert(input.clone(), slot);
            } else {
                self.first.insert(input.message, slot);
            }
            self.headers.push(HeaderCheck {
                input,
                round_lanes: 0,
            });
            slot
        };
        if self.headers[slot].input.round {
            self.headers[slot].round_lanes += 1;
        } else {
            self.individual.push(i);
        }
        slot
    }
}

pub(crate) struct RoadChecks {
    pub(crate) verified: Vec<bool>,
    pub(crate) reused_checks: usize,
}

pub(crate) struct RoadSignatures {
    shards: Vec<Vec<HeaderCheck>>,
    individual: Vec<usize>,
}

impl RoadSignatures {
    pub(crate) fn headers(
        &self,
    ) -> impl Iterator<Item = impl ExactSizeIterator<Item = &HeaderInputs>> {
        self.shards
            .iter()
            .map(|shard| shard.iter().map(|check| &check.input))
    }

    pub(crate) fn row_hint(&self, candidate: &Candidate) -> usize {
        self.shards[candidate.shard][candidate.slot].round_lanes
    }

    pub(crate) fn header(&self, candidate: &Candidate) -> &HeaderInputs {
        &self.shards[candidate.shard][candidate.slot].input
    }

    pub(crate) fn verify(
        &self,
        candidates: &[Option<Candidate>],
        cache: Option<&IngressCache>,
    ) -> RoadChecks {
        use rayon::prelude::*;

        let mut verified = vec![false; candidates.len()];
        let mut reused_checks = 0;
        let mut keys: Vec<_> = self
            .shards
            .iter()
            .map(|shard| vec![None; shard.len()])
            .collect();
        if let Some(cache) = cache {
            for (shard, keys) in self.shards.iter().zip(&mut keys) {
                for (check, key) in shard.iter().zip(keys) {
                    if check.round_lanes > 0 {
                        *key = cache.lookup(&check.input, None, || check.input.message);
                        if key.is_some() {
                            reused_checks += check.round_lanes;
                        }
                    }
                }
            }
            // Direct hits need the full row digest. Keep that work parallel.
            let hits: Vec<_> = self
                .individual
                .par_iter()
                .filter_map(|&i| {
                    let candidate = candidates[i].as_ref().expect("indexed candidate");
                    let input = self.header(candidate);
                    let lane = candidate.direct.as_ref().expect("direct lane");
                    let key = cache.lookup(input, Some(&lane.signature), || {
                        lane.digest(input, candidate)
                    })?;
                    Some((i, key))
                })
                .collect();
            for (i, key) in hits {
                let candidate = candidates[i].as_ref().expect("indexed candidate");
                keys[candidate.shard][candidate.slot] = Some(key);
                verified[i] = true;
                reused_checks += 1;
            }
        }
        // Parallelize over independent signatures, so lanes of the same
        // round never block worker threads on a shared verification.
        self.shards
            .par_iter()
            .zip(&mut keys)
            .for_each(|(shard, keys)| {
                shard.par_iter().zip(keys).for_each(|(check, key)| {
                    if key.is_none() {
                        let input = &check.input;
                        *key = input.header.verify_signature(&input.message).ok();
                    }
                });
            });
        verified
            .par_iter_mut()
            .zip(candidates)
            .for_each(|(ok, lane)| {
                if let Some(candidate) = lane {
                    // A shared header alone cannot authenticate a direct lane.
                    if !*ok {
                        *ok = keys[candidate.shard][candidate.slot]
                            .as_ref()
                            .is_some_and(|key| {
                                verify_lane(key, candidate.lane_check(self.header(candidate)))
                                    .is_ok()
                            });
                    }
                }
            });
        RoadChecks {
            verified,
            reused_checks,
        }
    }
}

impl Bundle {
    fn encoded_len(&self) -> usize {
        bundle_len(self.header.pre.symbol_len, self.symbols.len())
            + match &self.auth {
                BundleAuth::Signature(_) => 0,
                BundleAuth::Round(proof) => proof.overhead(),
            }
    }

    /// Serializes the bundle into wire bytes prefixed by [`BUNDLE_TYPE_BYTE`].
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_len());
        out.push(BUNDLE_TYPE_BYTE);
        out.extend_from_slice(&self.tx_id);
        out.extend_from_slice(&self.lane);
        // The flag is a wire discriminator only. Repair rounds under the
        // same txID may use different trees or direct signatures.
        let mut pre = self.header.pre.encode();
        if matches!(self.auth, BundleAuth::Round(_)) {
            pre[0] |= round::ROUND_FLAG;
        }
        out.extend_from_slice(&pre);
        out.extend_from_slice(&self.header.commitment);
        out.extend_from_slice(&self.header.header_sig);
        match &self.auth {
            BundleAuth::Signature(sig) => out.extend_from_slice(sig),
            BundleAuth::Round(proof) => proof.encode(&mut out),
        }
        out.extend_from_slice(&(self.symbols.len() as u16).to_be_bytes());
        for (j, y) in &self.symbols {
            out.extend_from_slice(&j.to_be_bytes());
            out.extend_from_slice(y);
        }
        out
    }

    /// Parses a wire-encoded bundle without verifying cryptographic signatures.
    pub fn decode(raw: &[u8]) -> Result<Self, BundleError> {
        let wire = WireBundle::parse(raw)?;
        Ok(Self {
            tx_id: wire.tx_id,
            lane: wire.lane,
            symbols: wire.symbols().map(|(i, data)| (i, data.to_vec())).collect(),
            header: wire.header,
            auth: match wire.auth {
                WireAuth::Signature(sig) => BundleAuth::Signature(sig),
                WireAuth::Round(proof) => BundleAuth::Round(proof.into_owned()),
            },
        })
    }

    /// Cryptographic checks 1, 2, and 4 from paper §4 (`Ver = 1`).
    pub fn verify_crypto(&self) -> Result<(), BundleError> {
        self.check_id()?;
        self.verify_signatures()
    }

    pub fn check_id(&self) -> Result<(), BundleError> {
        self.header.check_id(&self.tx_id)
    }

    pub fn verify_signatures(&self) -> Result<(), BundleError> {
        verify_lane(
            &self.header.verify_signature(&self.header_message())?,
            self.lane_check(),
        )
        .map(|_| ())
    }

    /// Check the full envelope and return a receipt to retain after admission.
    pub fn verify_for_admission(&self) -> Result<VerifiedBundle, BundleError> {
        self.check_id()?;
        let message = self.header_message();
        let key = self.header.verify_signature(&message)?;
        let lane = verify_lane(&key, self.lane_check())?;
        Ok(VerifiedBundle {
            key,
            tx_id: self.tx_id,
            header_sig: self.header.header_sig,
            digest: lane.map_or(message, |(digest, _)| digest),
            bundle_sig: lane.map(|(_, sig)| sig),
        })
    }

    fn header_message(&self) -> [u8; 32] {
        match &self.auth {
            BundleAuth::Signature(_) => self.tx_id,
            BundleAuth::Round(proof) => proof.message(self),
        }
    }

    fn lane_check(&self) -> Option<LaneReceipt> {
        let BundleAuth::Signature(sig) = &self.auth else {
            return None;
        };
        Some((
            bundle_signing_digest(&self.tx_id, self.lane, &self.symbols),
            *sig,
        ))
    }

    /// Proportional lane gas reservation for this bundle's symbol count.
    pub fn gas_reservation(&self) -> u64 {
        self.header.pre.bundle_gas_reservation(self.symbols.len())
    }

    /// Stateless lane and expiry checks.
    pub fn check_accounting(
        &self,
        expected_lane: Option<LaneKey>,
        current_height: u64,
    ) -> Result<(), BundleError> {
        self.header
            .pre
            .check_location(self.lane, expected_lane, current_height)?;
        check_reservation(self.gas_reservation(), self.encoded_len())
    }
}

/// Sender parameters for sharding one transaction payload into addressed bundles.
pub struct SendParams<'a> {
    pub variant: Variant,
    pub nonce: u64,
    pub expiry: u64,
    /// Legacy signed field. V5 sends zero and never debits it.
    pub fee_per_byte: u64,
    /// A singleton's signed gas limit must fit the network transaction cap.
    /// For a microbatch, use the checked sum of the member reservations.
    /// Each member must reserve at least 21,000 gas and fit the transaction
    /// cap. The sum must fit one road. Each lane reserves its proportional
    /// share via [`PreHeader::bundle_gas_reservation`].
    pub gas_limit: u64,
    /// Declared PIVOT-K budget. Use zero to disable provisional payouts.
    /// No settlement is performed by Sedna.
    pub bounty: u64,
    pub symbol_len: u16,
    pub decode_threshold: u16,
    pub symbols_per_lane: usize,
    pub lanes: &'a [LaneKey],
    pub sigma: [u8; SIGMA_LEN],
}

/// Encodes `payload` into one addressed [`Bundle`] per lane in `params.lanes`
/// with disjoint symbol index sets `J_i` starting at `j = 1` (§4).
pub fn build_bundles(
    sk: &SigningKey,
    params: &SendParams<'_>,
    payload: &[u8],
) -> Result<([u8; 32], Vec<Bundle>), BundleError> {
    build_bundles_from(sk, params, payload, 1)
}

fn checked_pre_header(
    params: &SendParams<'_>,
    sender: [u8; 32],
    payload_len: usize,
    round_auth: bool,
) -> Result<PreHeader, BundleError> {
    let payload_len =
        u32::try_from(payload_len).map_err(|_| BundleError::InvalidPayloadLen(u32::MAX))?;
    if payload_len == 0 || payload_len > MAX_PAYLOAD_LEN {
        return Err(BundleError::InvalidPayloadLen(payload_len));
    }
    if params.symbol_len < MIN_SYMBOL_LEN {
        return Err(BundleError::InvalidSymbolLen);
    }
    if params.symbols_per_lane == 0 || params.symbols_per_lane > MAX_SYMBOLS_PER_BUNDLE {
        return Err(BundleError::TooManySymbols(params.symbols_per_lane));
    }

    let extra = if round_auth {
        round_proof_overhead(params.lanes.len()).ok_or(BundleError::InvalidRoundProof)?
    } else {
        0
    };
    let encoded_len = bundle_len(params.symbol_len, params.symbols_per_lane) + extra;
    if encoded_len > MAX_BUNDLE_LEN {
        return Err(BundleError::OversizedBundle);
    }

    let pre = PreHeader {
        variant: params.variant,
        sender,
        nonce: params.nonce,
        expiry: params.expiry,
        fee_per_byte: params.fee_per_byte,
        gas_limit: params.gas_limit,
        bounty: params.bounty,
        payload_len,
        symbol_len: params.symbol_len,
        decode_threshold: params.decode_threshold,
    };
    // Keep sender and receiver acceptance criteria identical.
    let pre = PreHeader::decode(&pre.encode())?;
    check_reservation(
        pre.bundle_gas_reservation(params.symbols_per_lane),
        encoded_len,
    )?;
    Ok(pre)
}

/// Encodes `payload` into one addressed [`Bundle`] per lane in `params.lanes`
/// with disjoint symbol indices starting at `first_symbol_index` (>= 1). Used
/// by multi-slot repair rounds (e.g. the adaptive sender ratchet) so later
/// slots emit fresh symbol indices under the same `tx_id`.
pub fn build_bundles_from(
    sk: &SigningKey,
    params: &SendParams<'_>,
    payload: &[u8],
    first_symbol_index: u32,
) -> Result<([u8; 32], Vec<Bundle>), BundleError> {
    build(sk, params, payload, first_symbol_index, false)
}

/// Sign one Merkle root over the addressed bundles of a dissemination
/// round. A later repair round keeps the same txID, with its own signature.
pub fn build_round_bundles_from(
    sk: &SigningKey,
    params: &SendParams<'_>,
    payload: &[u8],
    first_symbol_index: u32,
) -> Result<([u8; 32], Vec<Bundle>), BundleError> {
    build(sk, params, payload, first_symbol_index, true)
}

fn build(
    sk: &SigningKey,
    params: &SendParams<'_>,
    payload: &[u8],
    first_symbol_index: u32,
    round_auth: bool,
) -> Result<([u8; 32], Vec<Bundle>), BundleError> {
    if first_symbol_index == 0 {
        return Err(BundleError::Codec(CodecError::InvalidSymbolIndex(0)));
    }
    let pre = checked_pre_header(
        params,
        sk.verifying_key().to_bytes(),
        payload.len(),
        round_auth,
    )?;
    let mut msg = Vec::with_capacity(SIGMA_LEN + payload.len());
    msg.extend_from_slice(&params.sigma);
    msg.extend_from_slice(payload);
    let commitment = commit(&params.sigma, payload);
    let tx_id = compute_tx_id(&pre, &commitment);
    let header_sig = if round_auth {
        [0; 64]
    } else {
        sk.sign(&tx_id).to_bytes()
    };
    let header = PubHeader {
        pre,
        commitment,
        header_sig,
    };

    let mut bundles = Vec::with_capacity(params.lanes.len());
    let mut next_j = first_symbol_index;
    for &lane in params.lanes {
        let mut symbols = Vec::with_capacity(params.symbols_per_lane);
        for _ in 0..params.symbols_per_lane {
            let y =
                codec::encode_symbol(params.variant, &msg, usize::from(params.symbol_len), next_j)
                    .map_err(BundleError::Codec)?;
            symbols.push((next_j, y));
            next_j = next_j
                .checked_add(1)
                .ok_or(BundleError::TooManySymbols(usize::MAX))?;
        }
        let sig = if round_auth {
            [0; 64]
        } else {
            sk.sign(&bundle_signing_digest(&tx_id, lane, &symbols))
                .to_bytes()
        };
        bundles.push(Bundle {
            tx_id,
            lane,
            header: header.clone(),
            auth: BundleAuth::Signature(sig),
            symbols,
        });
    }

    if round_auth {
        round::sign(sk, &tx_id, &mut bundles);
    }
    Ok((tx_id, bundles))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn single_symbol() -> SendParams<'static> {
        SendParams {
            variant: Variant::Rateless,
            nonce: 1,
            expiry: 10,
            fee_per_byte: 1,
            gas_limit: 21_000,
            bounty: 0,
            symbol_len: 64,
            decode_threshold: 1,
            symbols_per_lane: 1,
            lanes: &[[7; 32]],
            sigma: [9; SIGMA_LEN],
        }
    }

    #[test]
    fn entry_and_per_byte_limits_include_all_repair_rows() {
        let header = |k: u16, width: u16| PreHeader {
            variant: Variant::Rateless,
            sender: [7; 32],
            nonce: 1,
            expiry: 10,
            fee_per_byte: 1,
            gas_limit: 21_000,
            bounty: 0,
            payload_len: u32::from(k) * u32::from(width) - SIGMA_LEN as u32,
            symbol_len: width,
            decode_threshold: k,
        };
        // At width 64 the per-byte limit binds first.
        let small = header(103, 64);
        assert_eq!(PreHeader::decode(&small.encode()), Ok(small));
        for k in [104, 512] {
            assert_eq!(
                PreHeader::decode(&header(k, 64).encode()),
                Err(BundleError::ExcessiveDecodeWork)
            );
        }
        // At width 1024 even a nominally affordable threshold must leave
        // room for the entire repair allowance.
        let mut large = header(120, 1024);
        assert_eq!(PreHeader::decode(&large.encode()), Ok(large));
        assert_eq!(large.decode_ops(136), 18_670_080);
        large.decode_threshold += 1;
        assert!(large.decode_ops(121) < MAX_ENTRY_DECODE_OPS);
        assert!(large.decode_ops(121 + MAX_REPAIR_ROWS) > MAX_ENTRY_DECODE_OPS);
        assert_eq!(
            PreHeader::decode(&large.encode()),
            Err(BundleError::ExcessiveDecodeWork)
        );
    }

    #[test]
    fn v9_prefix_charge_is_bounded_and_repairs_keep_generic_cost() {
        let (k, width, n) = (19, 5720, 32);
        let full = row_ops(k, width) * n as u64;
        assert_eq!(solve_work(k, width, n, 255), 1_044_012);
        assert!(141 * solve_work(k, width, n, 255) <= MAX_ROAD_DECODE_OPS);
        assert_eq!(solve_work(k, width, n, 256), full);
        assert_eq!(solve_work(256, width, 256, 255), 256 * row_ops(256, width));
        // Check both floors, the former floor and the generic cap. One
        // unit still pays for at most two interpolation byte updates.
        for k in 1..=255 {
            for w in [64, 380, 767, 768, 769, 1023, 1024, 1025, 5720, 65535] {
                for n in [k, k + 1, k + 16] {
                    let cost = solve_work(k, w, n as usize, 255);
                    let generic = n * row_ops(k, w);
                    let v8 = generic.min(n * k * k + (k * k.max(8) * w.max(1024)).div_ceil(2));
                    assert!(cost <= v8 && 4 * cost >= 3 * v8);
                    if w >= 1024 {
                        assert_eq!(cost, v8);
                    }
                    assert!(cost * 2 >= k * k * w);
                    assert_eq!(solve_work(k, w, n as usize, 256), generic);
                }
            }
        }
    }

    /// The solve work vectors of chapter 07 of the specs, read from `SPECS_DIR`.
    /// Without it, the test needs no checkout of the specs.
    #[test]
    fn solve_work_vectors_match_specs() {
        let dir = std::env::var_os("SPECS_DIR").map(std::path::PathBuf::from);
        let required = dir.is_some();
        let path = dir
            .unwrap_or_else(|| concat!(env!("CARGO_MANIFEST_DIR"), "/../../../specs").into())
            .join("vectors/07-sedna-bundles.json");
        if !required && !path.exists() {
            eprintln!("skipped: no {}", path.display());
            return;
        }
        let raw = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let doc: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        let mut cases = 0;
        for case in doc["cases"].as_array().unwrap() {
            if case["computes"] != "solve_work" {
                continue;
            }
            cases += 1;
            let [k, width, rows, last] = ["k_src", "symbol_len", "rows", "last_index"]
                .map(|name| case["input"][name].as_u64().unwrap());
            let got = solve_work(k, width, rows as usize, last as u32);
            assert_eq!(Some(got), case["output"].as_u64(), "{}", case["name"]);
        }
        assert!(cases > 0, "no solve work vectors in {}", path.display());
    }

    #[test]
    fn candidate_matches_owned_checks_for_direct_and_round_wires() {
        let sk = SigningKey::from_bytes(&[11; 32]);
        let lanes = [[1; 32], [2; 32], [3; 32], [4; 32], [5; 32]];
        for rows in [1, 3] {
            let params = SendParams {
                lanes: &lanes,
                symbols_per_lane: rows,
                ..single_symbol()
            };
            for builder in [build_bundles_from, build_round_bundles_from] {
                let (_, bundles) = builder(&sk, &params, &[2; 16], 255).unwrap();
                let wire = bundles[4].encode();
                let compare = |raw: &[u8], lane, height| {
                    let owned = Bundle::decode(raw).and_then(|b| {
                        b.check_accounting(Some(lane), height)?;
                        b.check_id()?;
                        Ok(b)
                    });
                    let headers = RoadHeaders::new(1);
                    match (
                        owned,
                        headers.prepare(0, raw, lane, height, &mut ParseScratch::default()),
                    ) {
                        (Ok(a), Ok(b)) => {
                            let checks = headers.finish();
                            let input = checks.header(&b);
                            assert_eq!(a.header, input.header);
                            assert_eq!(a.tx_id, input.tx_id);
                            assert_eq!(a.lane, b.lane);
                            assert_eq!(
                                a.symbols,
                                b.symbols
                                    .iter()
                                    .map(|(i, y)| (*i, y.to_vec()))
                                    .collect::<Vec<_>>()
                            );
                            assert_eq!(a.header_message(), input.message);
                            assert_eq!(a.lane_check(), b.lane_check(input));
                            assert_eq!(b.symbols.spilled(), rows > 1);
                        }
                        (Err(a), Err(b)) => assert_eq!(a, b),
                        _ => panic!("candidate and owned bundle disagree"),
                    }
                };
                assert_eq!(Bundle::decode(&wire).unwrap(), bundles[4]);
                compare(&wire, lanes[4], params.expiry);
                compare(&wire, lanes[0], 1);
                compare(&wire, lanes[4], params.expiry + 1);
                for end in 0..wire.len() {
                    compare(&wire[..end], lanes[4], 1);
                }
                let mut changed = wire.clone();
                for byte in 0..wire.len() {
                    changed[byte] ^= 1;
                    compare(&changed, lanes[4], 1);
                    changed[byte] ^= 1;
                }
            }
        }
    }

    #[test]
    fn adjacent_lanes_reuse_only_an_exact_validated_id() {
        let sk = SigningKey::from_bytes(&[11; 32]);
        let params = SendParams {
            lanes: &[[1; 32], [2; 32], [3; 32]],
            ..single_symbol()
        };
        for builder in [build_bundles_from, build_round_bundles_from] {
            let (_, bundles) = builder(&sk, &params, &[2; 16], 1).unwrap();
            let headers = RoadHeaders::new(3);
            let mut scratch = ParseScratch::new(true);
            let mut prepare =
                |i, b: &Bundle| headers.prepare(i, &b.encode(), b.lane, 1, &mut scratch);
            let first = prepare(0, &bundles[0]).unwrap();
            let mut bad = [bundles[1].clone(), bundles[1].clone(), bundles[1].clone()];
            bad[0].tx_id[31] ^= 1;
            bad[1].header.pre.nonce += 1;
            bad[2].header.commitment[0] ^= 1;
            for b in bad {
                // A failed check must not prime the next lookup.
                for _ in 0..2 {
                    assert!(matches!(prepare(1, &b), Err(BundleError::TxIdMismatch)));
                }
            }
            let second = prepare(2, &bundles[2]).unwrap();
            let checks = headers.finish();
            assert_eq!(checks.header(&first).tx_id, checks.header(&second).tx_id);
            assert_eq!(checks.headers().map(|s| s.len()).sum::<usize>(), 1);
        }
    }

    fn prepare_road<'a>(
        bundles: impl IntoIterator<Item = &'a Bundle>,
    ) -> (RoadSignatures, Vec<Option<Candidate>>) {
        let bundles = bundles.into_iter();
        let headers = RoadHeaders::new(bundles.size_hint().0.max(1));
        let candidates = bundles
            .enumerate()
            .map(|(i, b)| {
                Some(
                    headers
                        .prepare(i, &b.encode(), b.lane, 1, &mut ParseScratch::default())
                        .unwrap(),
                )
            })
            .collect();
        (headers.finish(), candidates)
    }

    #[test]
    fn round_cache_reuse_counts_only_exact_checks_in_a_mixed_road() {
        let sk = SigningKey::from_bytes(&[13; 32]);
        let params = SendParams {
            lanes: &[[1; 32], [2; 32], [3; 32], [4; 32]],
            ..single_symbol()
        };
        let (_, round) = build_round_bundles_from(&sk, &params, &[1], 1).unwrap();
        let (_, direct) = build_bundles_from(&sk, &params, &[1], 5).unwrap();
        let cache = IngressCache::default();
        cache.remember(round[0].verify_for_admission().unwrap());
        cache.remember(direct[1].verify_for_admission().unwrap());
        let mut bad = round[0].clone();
        bad.header.header_sig[0] ^= 1;
        let mut other = round[1].clone();
        other.header.header_sig[0] ^= 1;
        let mut damaged = round[2].clone();
        damaged.symbols[0].1[1] ^= 1;
        for reversed in [false, true] {
            let mut input = [
                &round[0], &direct[0], &round[3], &other, &damaged, &direct[1], &bad,
            ];
            if reversed {
                input.reverse();
            }
            let (checks, candidates) = prepare_road(input);
            assert_eq!(checks.shards.iter().map(Vec::len).sum::<usize>(), 4);
            let warm = checks.verify(&candidates, Some(&cache));
            let cold = checks.verify(&candidates, None);
            assert_eq!(warm.reused_checks, 3);
            assert_eq!(cold.reused_checks, 0);
            assert_eq!(warm.verified, cold.verified);
            assert_eq!(warm.verified, input.map(|b| b.verify_crypto().is_ok()));
        }
    }

    #[test]
    fn round_encoding_shares_only_the_exact_authenticated_message() {
        let sk = SigningKey::from_bytes(&[7; 32]);
        for n in [3, 4, 5, 32, 33, 255, 256, 257] {
            let lanes: Vec<_> = (0..n).map(|i| [i as u8; 32]).collect();
            let params = SendParams {
                lanes: &lanes,
                ..single_symbol()
            };
            let (_, bundles) = build_round_bundles_from(&sk, &params, &[1], 1).unwrap();
            for b in &bundles {
                let wire = b.encode();
                assert_eq!(wire.len(), 376 + round_proof_overhead(n).unwrap());
                assert_eq!(Bundle::decode(&wire).unwrap(), *b);
            }
            let (checks, candidates) = prepare_road(&bundles);
            assert_eq!(checks.shards.iter().map(Vec::len).sum::<usize>(), 1);
            assert_eq!(checks.verify(&candidates, None).verified, vec![true; n]);
        }
        assert_eq!(round_proof_overhead(2), None);
        assert_eq!(round_proof_overhead(65535), Some(452));
        assert_eq!(round_proof_overhead(65536), None);
    }

    #[test]
    fn round_wire_rejects_noncanonical_size_position_and_path() {
        let sk = SigningKey::from_bytes(&[7; 32]);
        let lanes = [[1; 32], [2; 32], [3; 32], [4; 32], [5; 32]];
        let params = SendParams {
            lanes: &lanes,
            ..single_symbol()
        };
        let (_, b) = build_round_bundles_from(&sk, &params, &[1], 1).unwrap();
        let wire = b[4].encode();
        for end in 0..wire.len() {
            assert!(Bundle::decode(&wire[..end]).is_err());
        }
        let start = BUNDLE_HEADER_OVERHEAD - 64 - 2;
        for (off, value) in [(0, 0), (0, 2), (2, 5), (2, u16::MAX)] {
            let mut raw = wire.clone();
            raw[start + off..start + off + 2].copy_from_slice(&value.to_be_bytes());
            assert_eq!(Bundle::decode(&raw), Err(BundleError::InvalidRoundProof));
        }
        // Increasing the count within a depth cannot authorize a padded leaf.
        for (offset, xor) in [(1, 3), (3, 1 << 2), (4, 1), (99, 1)] {
            let mut raw = wire.clone();
            raw[start + offset] ^= xor;
            let altered = Bundle::decode(&raw).unwrap();
            assert!(altered.verify_for_admission().is_err());
        }
        let mut oversized = wire;
        oversized.push(0);
        assert_eq!(Bundle::decode(&oversized), Err(BundleError::TrailingBytes));
    }

    #[test]
    fn reservation_scales_with_serialized_bundle_bytes() {
        let sk = SigningKey::from_bytes(&[7; 32]);
        let mut params = single_symbol();
        let max = 376 * MAX_GAS_PER_BYTE;
        params.gas_limit = max;
        let (_, mut bundles) = build_bundles(&sk, &params, &[1]).unwrap();
        let b = &mut bundles[0];
        assert_eq!(b.encode().len(), 376);
        assert_eq!(b.gas_reservation(), max);
        b.check_accounting(Some(b.lane), 1).unwrap();
        for gas in [max + 1, 50_000_000] {
            let error = BundleError::ExcessiveGasReservation { gas, max };
            params.gas_limit = gas;
            assert_eq!(build_bundles(&sk, &params, &[1]).unwrap_err(), error);
            b.header.pre.gas_limit = gas;
            assert_eq!(Bundle::decode(&b.encode()).unwrap_err(), error);
            assert_eq!(b.check_accounting(Some(b.lane), 1).unwrap_err(), error);
        }
    }

    #[test]
    fn round_reservation_counts_path_bytes_in_both_directions() {
        let sk = SigningKey::from_bytes(&[7; 32]);
        let lanes: Vec<_> = (0..32).map(|i| [i; 32]).collect();
        let mut params = SendParams {
            lanes: &lanes,
            gas_limit: 476 * MAX_GAS_PER_BYTE,
            ..single_symbol()
        };
        assert!(build_bundles(&sk, &params, &[1]).is_err());
        let (_, b) = build_round_bundles_from(&sk, &params, &[1], 1).unwrap();
        assert_eq!(b[0].encode().len(), 476);
        Bundle::decode(&b[0].encode())
            .unwrap()
            .check_accounting(Some(lanes[0]), 1)
            .unwrap();
        params.gas_limit += 1;
        assert!(matches!(
            build_round_bundles_from(&sk, &params, &[1], 1),
            Err(BundleError::ExcessiveGasReservation { .. })
        ));
    }

    #[test]
    fn proportional_reservation_covers_gas_limit_across_threshold() {
        let sk = SigningKey::from_bytes(&[7; 32]);
        let payload = [0x55u8; 224]; // SIGMA_LEN + 224 = 256 => k_src = 4 at symbol_len = 64
        let lanes: Vec<LaneKey> = (1..=6u8).map(|i| [i; 32]).collect();
        let gas_limit = 160_003; // exceeds single-bundle max (48_128), fits at 1/4 share (40_001)
        let params = SendParams {
            variant: Variant::Mds,
            nonce: 1,
            expiry: 10,
            fee_per_byte: 1,
            gas_limit,
            bounty: 0,
            symbol_len: 64,
            decode_threshold: 4,
            symbols_per_lane: 1,
            lanes: &lanes,
            sigma: [9; SIGMA_LEN],
        };
        let (_, bundles) = build_bundles(&sk, &params, &payload).unwrap();
        assert_eq!(bundles[0].gas_reservation(), gas_limit.div_ceil(4));
        assert!(bundles[0].gas_reservation() * 4 >= gas_limit);
        for b in &bundles {
            let decoded = Bundle::decode(&b.encode()).unwrap();
            assert_eq!(decoded.gas_reservation(), 40_001);
            b.check_accounting(Some(b.lane), 1).unwrap();
        }
        // Overshooting the proportional cap is still rejected.
        let max = bundles[0].encoded_len() as u64 * MAX_GAS_PER_BYTE;
        let too_high = max * 4 + 1;
        let mut bad = params;
        bad.gas_limit = too_high;
        assert_eq!(
            build_bundles(&sk, &bad, &payload).unwrap_err(),
            BundleError::ExcessiveGasReservation {
                gas: too_high.div_ceil(4),
                max,
            }
        );
        // Carrying >= K symbols clamps to gas_limit rather than over-reserving.
        assert_eq!(bundles[0].header.pre.bundle_gas_reservation(4), gas_limit);
        assert_eq!(bundles[0].header.pre.bundle_gas_reservation(8), gas_limit);
    }

    #[test]
    fn ingress_cache_requires_both_exact_signed_inputs_and_is_bounded() {
        let sk = SigningKey::from_bytes(&[7; 32]);
        let (_, mut b) = build_bundles(&sk, &single_symbol(), &[1]).unwrap();
        let original = b.remove(0);
        let cache = IngressCache::default();
        let receipt = original.verify_for_admission().unwrap();
        cache.remember(receipt);
        cache.remember(receipt);
        let lookup = |b: &Bundle| {
            let input = HeaderInputs {
                tx_id: b.tx_id,
                header: b.header.clone(),
                message: b.header_message(),
                round: b.lane_check().is_none(),
            };
            let (digest, sig) = b.lane_check().unwrap();
            cache.lookup(&input, Some(&sig), || digest)
        };
        assert_eq!(lookup(&original), Some(sk.verifying_key()));
        let mut changes = vec![original.clone(); 7];
        changes[0].tx_id[0] ^= 1;
        changes[1].header.pre.sender[0] ^= 1;
        changes[2].header.header_sig[0] ^= 1;
        let BundleAuth::Signature(sig) = &mut changes[3].auth else {
            unreachable!()
        };
        sig[0] ^= 1;
        changes[4].lane[0] ^= 1;
        changes[5].symbols[0].0 += 1;
        changes[6].symbols[0].1[0] ^= 1;
        for changed in changes {
            assert!(lookup(&changed).is_none());
            assert!(changed.verify_for_admission().is_err());
        }
        // Exercise FIFO bookkeeping with synthetic indices, without signing
        // thousands of messages. Real receipts have private fields.
        let remember = |n: usize| {
            let mut extra = receipt;
            extra.bundle_sig.as_mut().unwrap()[..8].copy_from_slice(&(n as u64).to_le_bytes());
            cache.remember(extra);
        };
        // The oldest receipt remains available through three 945-bundle cuts.
        (1..3 * 945).for_each(remember);
        assert_eq!(lookup(&original), Some(sk.verifying_key()));
        (3 * 945..=IngressCache::CAPACITY).for_each(remember);
        assert!(lookup(&original).is_none());
        let recent = cache.0.lock().unwrap();
        assert_eq!(recent.order.len(), IngressCache::CAPACITY);
        assert_eq!(recent.by_signature.len(), IngressCache::CAPACITY);
    }

    #[test]
    fn direct_rows_wait_for_a_valid_header_even_with_a_cached_lane_signature() {
        let sk = SigningKey::from_bytes(&[13; 32]);
        let params = SendParams {
            symbols_per_lane: 3,
            ..single_symbol()
        };
        let (_, bundles) = build_bundles(&sk, &params, b"direct").unwrap();
        let valid = &bundles[0];
        let mut bad_header = valid.clone();
        bad_header.header.header_sig[0] ^= 1;
        let mut bad_rows = valid.clone();
        bad_rows.symbols[2].1[0] ^= 1;
        let empty = IngressCache::default();
        let warm = IngressCache::default();
        warm.remember(valid.verify_for_admission().unwrap());
        for (cache, hits) in [(None, 0), (Some(&empty), 0), (Some(&warm), 1)] {
            let (checks, candidates) = prepare_road([&bad_header, valid, &bad_rows]);
            let hashed = || {
                std::array::from_fn(|i| {
                    let lane = candidates[i].as_ref().unwrap().direct.as_ref().unwrap();
                    lane.digest.get().is_some()
                })
            };
            assert_eq!(hashed(), [false; 3]);
            let result = checks.verify(&candidates, cache);
            assert_eq!(result.verified, [false, true, false]);
            assert_eq!(hashed(), [false, true, true]);
            assert_eq!(result.reused_checks, hits);
        }
    }

    #[test]
    fn road_checks_only_share_identical_headers_and_still_authenticate_each_lane() {
        let sk = SigningKey::from_bytes(&[7; 32]);
        let params = SendParams {
            lanes: &[[1; 32], [2; 32], [3; 32], [4; 32]],
            ..single_symbol()
        };
        let (_, mut bundles) = build_bundles(&sk, &params, &[1]).unwrap();
        bundles[0].header.header_sig[0] ^= 1;
        bundles[2].symbols[0].1[0] ^= 1;
        let (checks, candidates) = prepare_road(&bundles);
        assert_eq!(checks.shards.iter().map(Vec::len).sum::<usize>(), 2);
        assert_eq!(
            checks.verify(&candidates, None).verified,
            [false, true, false, true]
        );
    }

    #[test]
    fn weak_senders_are_rejected_before_admission_or_accumulation() {
        let sk = SigningKey::from_bytes(&[7; 32]);
        let (_, mut bundles) = build_bundles(&sk, &single_symbol(), &[1]).unwrap();
        let b = &mut bundles[0];
        b.verify_crypto().unwrap();
        b.header.header_sig[0] ^= 1;
        assert_eq!(b.verify_crypto(), Err(BundleError::HeaderSignatureInvalid));
        // Encoded Ed25519 identity is a parseable, weak verifying key.
        let mut identity = [0; 32];
        identity[0] = 1;
        b.header.pre.sender = identity;
        b.tx_id = compute_tx_id(&b.header.pre, &b.header.commitment);
        assert_eq!(b.verify_crypto(), Err(BundleError::InvalidSenderKey));
        let mut acc = crate::Accumulator::new();
        let outcome = acc.ingest_road(1, &[(b.lane, &b.encode())]);
        assert_eq!(outcome.dropped_invalid, 1);
        assert!(outcome.decoded.is_empty());
        assert!(acc.take_changes().is_empty());
    }

    #[test]
    fn bundle_encode_decode_verify_round_trip() {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let payload = b"raw-eip2718-transaction-bytes-for-sedna-test".repeat(12);
        let params = SendParams {
            variant: Variant::Rateless,
            nonce: 42,
            expiry: 100,
            fee_per_byte: 10,
            gas_limit: 21_000,
            bounty: 0,
            symbol_len: 128,
            decode_threshold: 6,
            symbols_per_lane: 2,
            lanes: &[[0; 32], [1; 32], [2; 32], [3; 32], [4; 32]],
            sigma: [9u8; SIGMA_LEN],
        };
        let (tx_id, bundles) = build_bundles(&sk, &params, &payload).unwrap();
        assert_eq!(bundles.len(), 5);
        let mut pre = bundles[0].header.pre;
        pre.gas_limit = 0;
        assert_eq!(
            PreHeader::decode(&pre.encode()),
            Err(BundleError::InvalidGasLimit)
        );
        for b in &bundles {
            let raw = b.encode();
            assert!(is_sedna_bundle(&raw));
            let parsed = Bundle::decode(&raw).unwrap();
            assert_eq!(parsed.tx_id, tx_id);
            parsed.verify_crypto().unwrap();
            parsed.check_accounting(Some(b.lane), 50).unwrap();
        }
    }

    #[test]
    fn lane_address_and_signature_bind_the_entire_validator_key() {
        let sk = SigningKey::from_bytes(&[3; 32]);
        let recipient = [0x42; 32];
        let mut other = recipient;
        other[31] ^= 1;
        let params = SendParams {
            variant: Variant::Rateless,
            nonce: 1,
            expiry: 10,
            fee_per_byte: 1,
            gas_limit: 21_000,
            bounty: 0,
            symbol_len: 64,
            decode_threshold: 2,
            symbols_per_lane: 2,
            lanes: &[recipient],
            sigma: [1; SIGMA_LEN],
        };
        let (_, bundles) = build_bundles(&sk, &params, &[0xab; 96]).unwrap();
        let mut raw = bundles[0].encode();
        let bundle = Bundle::decode(&raw).unwrap();
        assert_eq!(bundle.lane, recipient);
        bundle.verify_crypto().unwrap();
        bundle.check_accounting(Some(recipient), 1).unwrap();
        assert_eq!(
            bundle.check_accounting(Some(other), 1),
            Err(BundleError::WrongLane {
                expected: other,
                actual: recipient
            })
        );

        // Alter only the final byte of the signed lane key on the wire.
        raw[1 + 32 + LANE_KEY_LEN - 1] ^= 1;
        let changed = Bundle::decode(&raw).unwrap();
        assert_eq!(changed.lane, other);
        assert_eq!(
            changed.verify_crypto(),
            Err(BundleError::BundleSignatureInvalid)
        );
    }

    #[test]
    fn tampered_symbol_fails_bundle_signature() {
        let sk = SigningKey::from_bytes(&[3u8; 32]);
        let payload = vec![0xab; 300];
        let params = SendParams {
            variant: Variant::Rateless,
            nonce: 1,
            expiry: 10,
            fee_per_byte: 1,
            gas_limit: 21_000,
            bounty: 0,
            symbol_len: 64,
            decode_threshold: 6,
            symbols_per_lane: 2,
            lanes: &[[0; 32]],
            sigma: [1u8; SIGMA_LEN],
        };
        let (_, mut bundles) = build_bundles(&sk, &params, &payload).unwrap();
        bundles[0].symbols[0].1[0] ^= 0xff;
        assert_eq!(
            bundles[0].verify_crypto(),
            Err(BundleError::BundleSignatureInvalid)
        );
    }
    #[test]
    fn oversized_decode_threshold_is_rejected() {
        let pre = PreHeader {
            variant: Variant::Rateless,
            sender: [2u8; 32],
            nonce: 1,
            expiry: 100,
            fee_per_byte: 1,
            gas_limit: 21_000,
            bounty: 0,
            payload_len: 100,
            symbol_len: 64,
            decode_threshold: 4000,
        };
        let encoded = pre.encode();
        assert!(matches!(
            PreHeader::decode(&encoded),
            Err(BundleError::ThresholdAboveLimit {
                threshold: 4000,
                ..
            })
        ));
    }
}
