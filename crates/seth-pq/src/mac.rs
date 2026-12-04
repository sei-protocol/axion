//! The MAC fast path: an account bound under SIP-5 shares one secret key with
//! each validator, and then authorizes a transaction with one short tag per
//! validator instead of a signature.
//!
//! A validator checks only its own tag and signs a report of the result. The
//! proposer of the account's lane gathers the reports and puts the
//! transactions enough validators accepted, with those reports, in a bundle
//! on its lane. A bundle proves what the committee attested, not what the
//! account authorized: validators holding [`Profile::accept`] keys of an
//! account can spend from it, up to its caps.

use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Mutex, OnceLock, PoisonError};

use alloy_eips::eip2930::AccessList;
use alloy_primitives::{keccak256, Address, Bytes, TxKind, B256, U256};
use ed25519_dalek::{Signer as _, SigningKey, Verifier as _, VerifyingKey};
use ml_kem::kem::Decapsulate;
use ml_kem::ml_kem_768::{Ciphertext, DecapsulationKey, EncapsulationKey};
use ml_kem::KeyExport;

use crate::rlp::{self, List};
use crate::sip5::{self, Binding, Check, Fees, Mode};

pub const MAC_SETUP_TX_TYPE: u8 = 0x73;
pub const MAC_TX_TYPE: u8 = 0x74;
pub const MAC_BUNDLE_TYPE: u8 = 0x75;
pub const CIPHERTEXT_LEN: usize = 1088;
pub const KEM_KEY_LEN: usize = 1184;
/// The most transactions of one bundle.
pub const MAX_BUNDLE_TXS: usize = 4096;
const REPORT_DOMAIN: &[u8] = b"SEI_MAC_REPORT_V1";
const KEM_SEED_DOMAIN: &str = "SEI_MAC_KEM_SEED_V1";
/// The most steps a ratchet takes at once.
const MAX_RATCHET_STEPS: u64 = 1 << 16;
const RATCHET_MIX_DOMAIN: &str = "SEI_MAC_RATCHET_MIX_V1";
const RATCHET_STEP_DOMAIN: &str = "SEI_MAC_RATCHET_STEP_V1";
const RATCHET_TAG_DOMAIN: &str = "SEI_MAC_RATCHET_TAG_V1";

/// Why a MAC transaction is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reject {
    /// The network runs no MAC committee.
    Disabled,
    /// The account has no MAC setup for the committee.
    NotSetUp,
    /// The transaction names another epoch or is past `valid_until`.
    Expired,
    /// The transaction spends more than the account's per-transaction cap.
    OverTxCap,
    /// The transaction would take the account over its cap for the epoch.
    OverEpochCap,
    /// The setup does not carry one ciphertext per validator.
    Ciphertexts,
    /// The setup names another committee.
    Committee,
    /// It did not come out of a bundle.
    Uncertified,
}

/// The committee MAC accounts share keys with and how it decides.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Profile {
    /// The hash of the validators' keys, zero when there is no committee.
    pub committee_id: [u8; 32],
    /// The number of validators.
    pub n: u16,
    /// The yes reports that accept a transaction.
    pub accept: u16,
    /// The length of a tag in bits, at most 256.
    pub tag_bits: u16,
}

impl Profile {
    pub fn enabled(&self) -> bool {
        self.n > 0
    }

    /// The length of the tags of one transaction, bit-packed.
    pub fn row_len(&self) -> usize {
        (usize::from(self.n) * usize::from(self.tag_bits)).div_ceil(8)
    }

    /// The length of one tag when sent alone.
    pub fn tag_len(&self) -> usize {
        usize::from(self.tag_bits).div_ceil(8)
    }
}

/// A validator of the committee, as accounts and followers know it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Validator {
    /// The Ed25519 key it signs reports with: its consensus key.
    pub key: [u8; 32],
    /// The ML-KEM-768 key accounts encapsulate tag keys to.
    pub kem: Vec<u8>,
}

/// The identifier of a committee: accounts set up for one are not set up for
/// another.
pub fn committee_id(validators: &[Validator]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key("SEI_MAC_COMMITTEE_V1");
    for validator in validators {
        hasher.update(&validator.key);
        hasher.update(&validator.kem);
    }
    *hasher.finalize().as_bytes()
}

/// A validator's ML-KEM-768 key, derived from the seed of its consensus key.
pub struct KemKey(DecapsulationKey);

impl KemKey {
    pub fn from_validator_seed(seed: &[u8; 32]) -> Self {
        let mut kem_seed = [0; 64];
        blake3::Hasher::new_derive_key(KEM_SEED_DOMAIN)
            .update(seed)
            .finalize_xof()
            .fill(&mut kem_seed);
        Self(DecapsulationKey::from_seed(kem_seed.into()))
    }

    pub fn public(&self) -> Vec<u8> {
        self.0.encapsulation_key().to_bytes().to_vec()
    }

    /// The tag key in `ciphertext`. A ciphertext made for another key yields
    /// a key no tag verifies under.
    pub fn decapsulate(&self, ciphertext: &[u8]) -> Option<[u8; 32]> {
        let ciphertext = Ciphertext::try_from(ciphertext).ok()?;
        Some(self.0.decapsulate(&ciphertext).into())
    }
}

/// Encapsulates a fresh tag key to a validator's `kem` key from the secret
/// randomness `m`, returning the ciphertext and the key.
pub fn encapsulate(kem: &[u8], m: &[u8; 32]) -> Option<(Vec<u8>, [u8; 32])> {
    let key = EncapsulationKey::new(kem.try_into().ok()?).ok()?;
    let (ciphertext, shared) = key.encapsulate_deterministic(&(*m).into());
    Some((ciphertext.to_vec(), shared.into()))
}

/// The first `bits` bits of the tag `key` gives the transcript `tr`, the
/// rest zero.
pub fn tag(key: &[u8; 32], tr: &B256, bits: u16) -> [u8; 32] {
    let mut tag = *blake3::keyed_hash(key, tr.as_slice()).as_bytes();
    let bits = usize::from(bits).min(256);
    for (i, byte) in tag.iter_mut().enumerate() {
        let keep = bits.saturating_sub(i * 8).min(8);
        *byte &= !(0xffu16 >> keep) as u8;
    }
    tag
}

/// Packs `bits`-bit tags end to end.
pub fn pack(tags: &[[u8; 32]], bits: u16) -> Vec<u8> {
    let bits = usize::from(bits);
    let mut row = vec![0u8; (tags.len() * bits).div_ceil(8)];
    for (i, tag) in tags.iter().enumerate() {
        for bit in 0..bits {
            if tag[bit / 8] & (0x80 >> (bit % 8)) != 0 {
                let at = i * bits + bit;
                row[at / 8] |= 0x80 >> (at % 8);
            }
        }
    }
    row
}

/// The tag at `index` of a row [`pack`] made, or `None` if the row is short.
pub fn unpack(row: &[u8], index: usize, bits: u16) -> Option<[u8; 32]> {
    let bits = usize::from(bits);
    if (index + 1) * bits > row.len() * 8 {
        return None;
    }
    let mut tag = [0u8; 32];
    for bit in 0..bits {
        let at = index * bits + bit;
        if row[at / 8] & (0x80 >> (at % 8)) != 0 {
            tag[bit / 8] |= 0x80 >> (bit % 8);
        }
    }
    Some(tag)
}

/// Whether two tags are equal, in time that does not depend on where they
/// differ.
pub fn tags_equal(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().zip(b).fold(0, |acc, (a, b)| acc | (a ^ b)) == 0
}

/// `MacSetupTx`: a bound account opts in to the MAC fast path, or with no
/// ciphertexts out of it. Signed with the account's SIP-5 key.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MacSetupTx {
    pub fees: Fees,
    pub address: Address,
    pub committee_id: B256,
    /// The most one MAC transaction may spend: its value and its fee at most.
    pub per_tx_cap: U256,
    /// The most the account's MAC transactions may spend in one epoch.
    pub epoch_cap: U256,
    /// One tag key encapsulated to each validator, in committee order.
    pub ciphertexts: Vec<Bytes>,
    pub alg_id: u8,
    pub pq_signature: Bytes,
}

impl MacSetupTx {
    fn body(&self) -> List {
        let mut ciphertexts = List::default();
        for ciphertext in &self.ciphertexts {
            ciphertexts = ciphertexts.push(ciphertext);
        }
        let ciphertexts = Raw(ciphertexts.finish(&[]));
        self.fees
            .push(List::default())
            .push(&self.address)
            .push(&self.committee_id)
            .push(&self.per_tx_cap)
            .push(&self.epoch_cap)
            .push(&ciphertexts)
            .push(&self.alg_id)
    }

    pub fn message(&self) -> B256 {
        keccak256(self.body().finish(&[MAC_SETUP_TX_TYPE]))
    }

    pub fn encode(&self) -> Vec<u8> {
        self.body()
            .push(&self.pq_signature)
            .finish(&[MAC_SETUP_TX_TYPE])
    }

    pub fn decode(buf: &[u8]) -> Result<Self, sip5::Reject> {
        Self::decode_rlp(buf).map_err(|_| sip5::Reject::Malformed)
    }

    fn decode_rlp(buf: &[u8]) -> alloy_rlp::Result<Self> {
        let buf = &mut rlp::list(buf)?;
        let tx = Self {
            fees: Fees::decode(buf)?,
            address: rlp::item(buf)?,
            committee_id: rlp::item(buf)?,
            per_tx_cap: rlp::item(buf)?,
            epoch_cap: rlp::item(buf)?,
            ciphertexts: rlp::item::<Vec<Bytes>>(buf)?,
            alg_id: rlp::item(buf)?,
            pq_signature: sip5::signature(buf)?,
        };
        rlp::end(buf)?;
        Ok(tx)
    }

    /// The hash of the ciphertexts, which the registry keeps for audit.
    pub fn keys_hash(&self) -> B256 {
        let mut hasher = blake3::Hasher::new();
        for ciphertext in &self.ciphertexts {
            hasher.update(ciphertext);
        }
        B256::from(*hasher.finalize().as_bytes())
    }

    pub fn gas_floor(&self) -> u64 {
        let bytes: usize = self.ciphertexts.iter().map(|c| c.len()).sum();
        21_000
            + (bytes + self.pq_signature.len()) as u64 * sip5::G_AUTH_BYTE
            + sip5::G_PQ_VERIFY
            + sip5::G_BINDING_READ
            + sip5::G_BINDING_REPLACE
    }

    /// Checks the setup against the account's `binding` and `mode`, leaving
    /// its signature in `checks`.
    pub fn validate<'a>(
        &'a self,
        profile: &Profile,
        mode: Mode,
        binding: Option<&'a Binding>,
        checks: &mut Vec<Check<'a>>,
    ) -> Result<(), sip5::Reject> {
        if !profile.enabled() {
            return Err(sip5::Reject::Mac(Reject::Disabled));
        }
        // The fast path rests on the post-quantum key alone, whatever else
        // the account's mode still permits.
        let binding = match (mode, binding) {
            (Mode::Invalid | Mode::AlgorithmDisabled | Mode::Legacy, _) | (_, None) => {
                return Err(sip5::Reject::Mode(mode))
            }
            (_, Some(binding)) => binding,
        };
        if self.alg_id != binding.alg_id {
            return Err(sip5::Reject::Algorithm);
        }
        if !self.ciphertexts.is_empty() {
            if self.committee_id.0 != profile.committee_id {
                return Err(sip5::Reject::Mac(Reject::Committee));
            }
            let lengths = self.ciphertexts.iter().all(|c| c.len() == CIPHERTEXT_LEN);
            if self.ciphertexts.len() != usize::from(profile.n) || !lengths {
                return Err(sip5::Reject::Mac(Reject::Ciphertexts));
            }
        }
        checks.push(Check {
            alg_id: binding.alg_id,
            key: &binding.pk,
            message: self.message(),
            signature: &self.pq_signature,
            failure: sip5::Reject::BadPqSignature,
        });
        Ok(())
    }
}

/// Bytes that are already RLP.
struct Raw(Vec<u8>);

impl alloy_rlp::Encodable for Raw {
    fn encode(&self, out: &mut dyn alloy_rlp::BufMut) {
        out.put_slice(&self.0);
    }

    fn length(&self) -> usize {
        self.0.len()
    }
}

/// `MacTx`: an EIP-1559 transaction with an explicit sender that validators
/// accept on the strength of the sender's tags.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MacTx {
    pub fees: Fees,
    pub to: TxKind,
    pub value: U256,
    pub data: Bytes,
    pub access_list: AccessList,
    pub sender: Address,
    /// The epoch whose committee the tags are for.
    pub epoch: u64,
    /// The last height the transaction may execute at.
    pub valid_until: u64,
    /// One tag per validator, bit-packed; empty once the transaction is in a
    /// bundle, which carries reports instead.
    pub tags: Bytes,
}

impl MacTx {
    fn body(&self) -> List {
        self.fees
            .push(List::default())
            .push(&self.to)
            .push(&self.value)
            .push(&self.data)
            .push(&self.access_list)
            .push(&self.sender)
            .push(&self.epoch)
            .push(&self.valid_until)
    }

    /// The hash of the transaction without its tags.
    pub fn inner(&self) -> B256 {
        keccak256(self.body().finish(&[MAC_TX_TYPE]))
    }

    /// The transcript the tags authenticate, which is also the hash of the
    /// transaction: tags are no part of what a block carries.
    pub fn transcript(&self) -> B256 {
        transcript(&self.sender, &self.inner())
    }

    pub fn encode(&self) -> Vec<u8> {
        self.body().push(&self.tags).finish(&[MAC_TX_TYPE])
    }

    pub fn decode(buf: &[u8]) -> Result<Self, sip5::Reject> {
        Self::decode_rlp(buf).map_err(|_| sip5::Reject::Malformed)
    }

    fn decode_rlp(buf: &[u8]) -> alloy_rlp::Result<Self> {
        let buf = &mut rlp::list(buf)?;
        let tx = Self {
            fees: Fees::decode(buf)?,
            to: rlp::item(buf)?,
            value: rlp::item(buf)?,
            data: rlp::item(buf)?,
            access_list: rlp::item(buf)?,
            sender: rlp::item(buf)?,
            epoch: rlp::item(buf)?,
            valid_until: rlp::item(buf)?,
            tags: rlp::item(buf)?,
        };
        rlp::end(buf)?;
        Ok(tx)
    }

    /// The most the transaction can take from its sender.
    pub fn spend(&self) -> U256 {
        U256::from(self.fees.gas_limit)
            .saturating_mul(U256::from(self.fees.max_fee_per_gas))
            .saturating_add(self.value)
    }

    /// Fills in the tags the account's `keys` give, one per validator.
    pub fn tagged(mut self, keys: &[[u8; 32]], bits: u16) -> Self {
        let tr = self.transcript();
        let tags: Vec<_> = keys.iter().map(|key| tag(key, &tr, bits)).collect();
        self.tags = pack(&tags, bits).into();
        self
    }
}

/// What the registry holds of an account's MAC setup.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Account {
    pub committee_id: [u8; 32],
    pub per_tx_cap: U256,
    pub epoch_cap: U256,
    /// The epoch `spent` counts in.
    pub spent_epoch: u64,
    pub spent: U256,
}

impl Account {
    /// Checks a certified transaction against the setup at `height` of
    /// `epoch` and counts what it may spend.
    pub fn spend(
        &mut self,
        profile: &Profile,
        tx: &MacTx,
        height: u64,
        epoch: u64,
    ) -> Result<(), Reject> {
        if !profile.enabled() {
            return Err(Reject::Disabled);
        }
        if self.committee_id != profile.committee_id {
            return Err(Reject::NotSetUp);
        }
        if tx.epoch != epoch || height > tx.valid_until {
            return Err(Reject::Expired);
        }
        let spend = tx.spend();
        if spend > self.per_tx_cap {
            return Err(Reject::OverTxCap);
        }
        if self.spent_epoch != epoch {
            (self.spent_epoch, self.spent) = (epoch, U256::ZERO);
        }
        let spent = self.spent.saturating_add(spend);
        if spent > self.epoch_cap {
            return Err(Reject::OverEpochCap);
        }
        self.spent = spent;
        Ok(())
    }
}

/// The transcript of the transaction of `sender` whose hash without tags is
/// `inner`. A validator asked to check a tag is told both and derives the
/// transcript itself, with the key it shares with `sender`: a transcript it
/// was merely told could be that of another account's transaction, tagged
/// with the keys of an account the proposer holds.
pub fn transcript(sender: &Address, inner: &B256) -> B256 {
    let mut preimage = [0u8; 52];
    preimage[..20].copy_from_slice(sender.as_slice());
    preimage[20..].copy_from_slice(inner.as_slice());
    keccak256(preimage)
}

/// One validator's column of a batch: what a lane's proposer asks it to
/// check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Column {
    pub epoch: u64,
    /// Each transaction's sender, its hash without tags, and its tag for
    /// this validator.
    pub entries: Vec<(Address, B256, [u8; 32])>,
}

impl Column {
    pub fn encode(&self, profile: &Profile) -> Vec<u8> {
        let tag = profile.tag_len();
        let mut out = Vec::with_capacity(8 + self.entries.len() * (52 + tag));
        out.extend_from_slice(&self.epoch.to_be_bytes());
        for (sender, inner, value) in &self.entries {
            out.extend_from_slice(sender.as_slice());
            out.extend_from_slice(inner.as_slice());
            out.extend_from_slice(&value[..tag]);
        }
        out
    }

    pub fn decode(buf: &[u8], profile: &Profile) -> Option<Self> {
        let tag = profile.tag_len();
        let (epoch, entries) = buf.split_first_chunk::<8>()?;
        if entries.len() % (52 + tag) != 0 || entries.len() / (52 + tag) > MAX_BUNDLE_TXS {
            return None;
        }
        let entry = |entry: &[u8]| {
            let mut value = [0u8; 32];
            value[..tag].copy_from_slice(&entry[52..]);
            (
                Address::from_slice(&entry[..20]),
                B256::from_slice(&entry[20..52]),
                value,
            )
        };
        Some(Self {
            epoch: u64::from_be_bytes(*epoch),
            entries: entries.chunks_exact(52 + tag).map(entry).collect(),
        })
    }

    /// This validator's report on the column for `proposer`, signed with its
    /// consensus `seed`: it accepts a transaction whose tag is the one its
    /// key with the sender gives, unless `refuse` says otherwise.
    pub fn report(
        &self,
        seed: &[u8; 32],
        validator: u16,
        profile: &Profile,
        proposer: &[u8; 32],
        refuse: impl Fn(&Address, &B256) -> bool,
    ) -> Report {
        let mut transcripts = Vec::with_capacity(self.entries.len());
        let mut rejected = Vec::new();
        for (position, (sender, inner, claimed)) in self.entries.iter().enumerate() {
            let tr = transcript(sender, inner);
            let right = !refuse(sender, &tr)
                && tag_key(sender, &profile.committee_id, self.epoch)
                    .is_some_and(|key| tags_equal(&tag(&key, &tr, profile.tag_bits), claimed));
            if !right {
                rejected.push(position as u16);
            }
            transcripts.push(tr);
        }
        let root = batch_root(transcripts);
        Report::sign(
            seed, validator, profile, self.epoch, proposer, &root, rejected,
        )
    }
}

/// What one validator says of a batch of transactions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// The validator's position in the committee.
    pub validator: u16,
    /// The positions in the batch of the transactions it rejects.
    pub rejected: Vec<u16>,
    pub signature: [u8; 64],
}

/// What a report signs: the committee and epoch, the proposer whose lane the
/// batch is for, the transcripts in order, and the rejected positions.
fn report_message(
    profile: &Profile,
    epoch: u64,
    proposer: &[u8; 32],
    transcripts: &B256,
    rejected: &[u16],
) -> Vec<u8> {
    let mut message = Vec::with_capacity(128 + rejected.len() * 2);
    message.extend_from_slice(REPORT_DOMAIN);
    message.extend_from_slice(&profile.committee_id);
    message.extend_from_slice(&epoch.to_be_bytes());
    message.extend_from_slice(proposer);
    message.extend_from_slice(transcripts.as_slice());
    for position in rejected {
        message.extend_from_slice(&position.to_be_bytes());
    }
    message
}

/// The hash of a batch's transcripts in order.
pub fn batch_root(transcripts: impl IntoIterator<Item = B256>) -> B256 {
    let mut hasher = blake3::Hasher::new_derive_key("SEI_MAC_BATCH_V1");
    for transcript in transcripts {
        hasher.update(transcript.as_slice());
    }
    B256::from(*hasher.finalize().as_bytes())
}

impl Report {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(66 + self.rejected.len() * 2);
        out.extend_from_slice(&self.validator.to_be_bytes());
        out.extend_from_slice(&self.signature);
        for position in &self.rejected {
            out.extend_from_slice(&position.to_be_bytes());
        }
        out
    }

    pub fn decode(buf: &[u8]) -> Option<Self> {
        let (validator, rest) = buf.split_first_chunk::<2>()?;
        let (signature, rejected) = rest.split_first_chunk::<64>()?;
        if rejected.len() % 2 != 0 || rejected.len() / 2 > MAX_BUNDLE_TXS {
            return None;
        }
        Some(Self {
            validator: u16::from_be_bytes(*validator),
            rejected: rejected
                .as_chunks::<2>()
                .0
                .iter()
                .map(|position| u16::from_be_bytes(*position))
                .collect(),
            signature: *signature,
        })
    }

    /// Signs a report with the validator's consensus `seed`.
    pub fn sign(
        seed: &[u8; 32],
        validator: u16,
        profile: &Profile,
        epoch: u64,
        proposer: &[u8; 32],
        root: &B256,
        rejected: Vec<u16>,
    ) -> Self {
        let message = report_message(profile, epoch, proposer, root, &rejected);
        Self {
            validator,
            signature: SigningKey::from_bytes(seed).sign(&message).to_bytes(),
            rejected,
        }
    }

    /// Whether `key` signed the report for the batch.
    pub fn verify(
        &self,
        key: &[u8; 32],
        profile: &Profile,
        epoch: u64,
        proposer: &[u8; 32],
        root: &B256,
    ) -> bool {
        let message = report_message(profile, epoch, proposer, root, &self.rejected);
        VerifyingKey::from_bytes(key).is_ok_and(|key| {
            key.verify(
                &message,
                &ed25519_dalek::Signature::from_bytes(&self.signature),
            )
            .is_ok()
        })
    }
}

/// A batch of MAC transactions with the reports of the validators that
/// checked them: what a lane carries in place of the tags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bundle {
    pub epoch: u64,
    /// The validator that gathered the reports and whose lane carries it.
    pub proposer: [u8; 32],
    /// The transactions the reports are about, without tags.
    pub txs: Vec<MacTx>,
    pub reports: Vec<Report>,
}

impl Bundle {
    pub fn encode(&self) -> Vec<u8> {
        let mut txs = List::default();
        for tx in &self.txs {
            txs = txs.push(&Raw(tx.body().push(&Bytes::new()).finish(&[])));
        }
        let mut reports = List::default();
        for report in &self.reports {
            let item = List::default()
                .push(&report.validator)
                .push(&report.rejected)
                .push(&Bytes::copy_from_slice(&report.signature));
            reports = reports.push(&Raw(item.finish(&[])));
        }
        List::default()
            .push(&self.epoch)
            .push(&B256::from(self.proposer))
            .push(&Raw(txs.finish(&[])))
            .push(&Raw(reports.finish(&[])))
            .finish(&[MAC_BUNDLE_TYPE])
    }

    /// Decodes what follows the type byte.
    pub fn decode(buf: &[u8]) -> Option<Self> {
        Self::decode_rlp(buf).ok()
    }

    fn decode_rlp(buf: &[u8]) -> alloy_rlp::Result<Self> {
        let buf = &mut rlp::list(buf)?;
        let epoch = rlp::item(buf)?;
        let proposer = rlp::item::<B256>(buf)?.0;
        let mut txs = Vec::new();
        let mut items = sublist(buf)?;
        while !items.is_empty() {
            let start = items;
            let header = alloy_rlp::Header::decode(&mut items)?;
            let len = start.len() - items.len() + header.payload_length;
            if !header.list || len > start.len() || txs.len() == MAX_BUNDLE_TXS {
                return Err(alloy_rlp::Error::UnexpectedLength);
            }
            let tx = MacTx::decode_rlp(&start[..len])?;
            if !tx.tags.is_empty() {
                return Err(alloy_rlp::Error::UnexpectedLength);
            }
            txs.push(tx);
            items = &start[len..];
        }
        let mut reports = Vec::new();
        let mut items = sublist(buf)?;
        while !items.is_empty() {
            let report = &mut sublist(&mut items)?;
            reports.push(Report {
                validator: rlp::item(report)?,
                rejected: rlp::item(report)?,
                signature: rlp::sized(report, &[64])?[..].try_into().expect("64 bytes"),
            });
            rlp::end(report)?;
        }
        rlp::end(buf)?;
        Ok(Self {
            epoch,
            proposer,
            txs,
            reports,
        })
    }

    /// The transactions `profile.accept` validators of `committee` accepted,
    /// by reports each signed. A validator counts once, and a report that
    /// does not verify counts for nothing.
    pub fn accepted(self, profile: &Profile, committee: &[[u8; 32]]) -> Vec<MacTx> {
        if !profile.enabled() || !committee.contains(&self.proposer) {
            return Vec::new();
        }
        let root = batch_root(self.txs.iter().map(MacTx::transcript));
        let mut yes = vec![0u16; self.txs.len()];
        let mut seen = BTreeSet::new();
        for report in &self.reports {
            let Some(key) = committee.get(usize::from(report.validator)) else {
                continue;
            };
            if !seen.insert(report.validator)
                || !report.verify(key, profile, self.epoch, &self.proposer, &root)
            {
                continue;
            }
            let rejected: BTreeSet<_> = report.rejected.iter().copied().collect();
            for (position, yes) in yes.iter_mut().enumerate() {
                if !rejected.contains(&(position as u16)) {
                    *yes += 1;
                }
            }
        }
        let epoch = self.epoch;
        self.txs
            .into_iter()
            .zip(yes)
            .filter(|(tx, yes)| *yes >= profile.accept && tx.epoch == epoch)
            .map(|(tx, _)| tx)
            .collect()
    }
}

/// The payload of the list at the front of `buf`, which it is taken from.
fn sublist<'a>(buf: &mut &'a [u8]) -> alloy_rlp::Result<&'a [u8]> {
    let header = alloy_rlp::Header::decode(buf)?;
    if !header.list || header.payload_length > buf.len() {
        return Err(alloy_rlp::Error::UnexpectedLength);
    }
    let (payload, rest) = buf.split_at(header.payload_length);
    *buf = rest;
    Ok(payload)
}

/// The tag keys this process holds as a validator. They are learnt from the
/// setups the process executes and kept in memory only: a validator that
/// restarts holds none until accounts set up again.
struct Keystore {
    kem: KemKey,
    /// The validator's position in the committee.
    index: usize,
    keys: Mutex<HashMap<Address, Held>>,
}

/// An account's tag key: the committee it is for, and the key's ratchet.
type Held = ([u8; 32], Ratchet);

static KEYSTORE: OnceLock<Keystore> = OnceLock::new();
/// The epochs a key exchange serves when tag keys ratchet, zero when they
/// do not.
static RATCHET_EPOCHS: AtomicU64 = AtomicU64::new(0);

/// A tag key that changes every epoch. Each epoch's key comes from the one
/// before it by a one-way step, so that a key says nothing of earlier ones,
/// and a key exchange is mixed in every `k` epochs, so that a leaked key
/// says nothing of those after the next exchange. With `k` zero the key is
/// the exchanged secret, for as long as the committee lasts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ratchet {
    chain: [u8; 32],
    /// The epoch `chain` is at.
    epoch: u64,
    /// The epoch of the last key exchange.
    mixed: u64,
}

impl Ratchet {
    /// Mixes the secret `shared`, exchanged in `epoch`, into the ratchet the
    /// account held before, if any, stepped to that epoch.
    pub fn mix(before: Option<&Self>, shared: &[u8; 32], epoch: u64, k: u64) -> Self {
        let chain = match (k, before) {
            (0, _) => *shared,
            (_, before) => {
                let before = before.map_or([0; 32], |held| {
                    let mut held = *held;
                    held.step(epoch);
                    held.chain
                });
                let mut hasher = blake3::Hasher::new_derive_key(RATCHET_MIX_DOMAIN);
                *hasher.update(&before).update(shared).finalize().as_bytes()
            }
        };
        Self {
            chain,
            epoch,
            mixed: epoch,
        }
    }

    /// The tag key of `epoch`, stepping to it and dropping what came
    /// before. None for an epoch already left, or one a new key exchange
    /// was due by.
    pub fn key(&mut self, epoch: u64, k: u64) -> Option<[u8; 32]> {
        if k == 0 {
            return Some(self.chain);
        }
        if epoch < self.epoch || epoch - self.mixed >= k {
            return None;
        }
        self.step(epoch);
        Some(blake3::derive_key(RATCHET_TAG_DOMAIN, &self.chain))
    }

    /// Steps to `epoch`, by as many steps as `MAX_RATCHET_STEPS` at most: an
    /// account away for longer has to exchange keys anyway.
    fn step(&mut self, epoch: u64) {
        for _ in 0..(epoch.saturating_sub(self.epoch)).min(MAX_RATCHET_STEPS) {
            self.chain = blake3::derive_key(RATCHET_STEP_DOMAIN, &self.chain);
        }
        self.epoch = self.epoch.max(epoch);
    }

    /// The epoch a new key exchange is due by.
    pub fn due(&self, k: u64) -> u64 {
        match k {
            0 => u64::MAX,
            k => self.mixed.saturating_add(k),
        }
    }
}

/// Makes this process the validator at `index` of the committee, holding
/// the tag keys encapsulated to `kem`, which ratchet if `ratchet_epochs` is
/// not zero. The first call wins.
pub fn hold_keys(kem: KemKey, index: usize, ratchet_epochs: u64) {
    let store = Keystore {
        kem,
        index,
        keys: Mutex::default(),
    };
    if KEYSTORE.set(store).is_ok() {
        RATCHET_EPOCHS.store(ratchet_epochs, Relaxed);
    }
}

/// Takes this validator's tag key from a `setup` executed in `epoch`, or
/// forgets the account's if the setup opts out.
pub fn learn(setup: &MacSetupTx, epoch: u64) {
    let Some(store) = KEYSTORE.get() else {
        return;
    };
    let key = setup
        .ciphertexts
        .get(store.index)
        .and_then(|ciphertext| store.kem.decapsulate(ciphertext));
    let mut keys = store.keys.lock().unwrap_or_else(PoisonError::into_inner);
    match key {
        Some(key) => {
            let committee = setup.committee_id.0;
            let before = keys.get(&setup.address).filter(|(id, _)| *id == committee);
            let before = before.map(|(_, ratchet)| ratchet);
            let ratchet = Ratchet::mix(before, &key, epoch, RATCHET_EPOCHS.load(Relaxed));
            keys.insert(setup.address, (committee, ratchet))
        }
        None => keys.remove(&setup.address),
    };
}

/// Forgets `address`'s tag key: its SIP-5 binding changed.
pub fn forget(address: &Address) {
    if let Some(store) = KEYSTORE.get() {
        let mut keys = store.keys.lock().unwrap_or_else(PoisonError::into_inner);
        keys.remove(address);
    }
}

/// The tag key this validator shares with `address` for `committee` in
/// `epoch`.
pub fn tag_key(address: &Address, committee: &[u8; 32], epoch: u64) -> Option<[u8; 32]> {
    let mut keys = KEYSTORE
        .get()?
        .keys
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    keys.get_mut(address)
        .filter(|(id, _)| id == committee)
        .and_then(|(_, ratchet)| ratchet.key(epoch, RATCHET_EPOCHS.load(Relaxed)))
}

/// What the transactions a road orders execute as. A bundle becomes the
/// transactions its reports accept, without tags. A MAC transaction outside a
/// bundle is dropped, since nothing certifies it, and so is a SIP-5 or MAC
/// transaction that does not decode, since nothing can execute it.
pub fn expand(txs: Vec<Vec<u8>>, profile: &Profile, committee: &[[u8; 32]]) -> Vec<Vec<u8>> {
    let special = |raw: &Vec<u8>| matches!(raw.first(), Some(0x70..=MAC_BUNDLE_TYPE));
    if !txs.iter().any(special) {
        return txs;
    }
    let mut out = Vec::with_capacity(txs.len());
    for raw in txs {
        let well_formed = match raw.split_first() {
            Some((&sip5::PQ_AUTH_TX_TYPE, body)) => sip5::PqAuthTx::decode(body).is_ok(),
            Some((&sip5::SET_PQ_KEY_TX_TYPE, body)) => sip5::SetPqKeyTx::decode(body).is_ok(),
            Some((&sip5::CREATE_PQ_ACCOUNT_TX_TYPE, body)) => {
                sip5::CreatePqAccountTx::decode(body).is_ok()
            }
            Some((&MAC_SETUP_TX_TYPE, body)) => MacSetupTx::decode(body).is_ok(),
            Some((&MAC_TX_TYPE, _)) => false,
            Some((&MAC_BUNDLE_TYPE, body)) => {
                let accepted = Bundle::decode(body)
                    .map(|bundle| bundle.accepted(profile, committee))
                    .unwrap_or_default();
                out.extend(accepted.iter().map(MacTx::encode));
                false
            }
            _ => true,
        };
        if well_formed {
            out.push(raw);
        }
    }
    out
}
