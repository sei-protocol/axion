//! SIP-5 with its initial ML-DSA-44 profile and an SLH-DSA-SHA2-128s one.
//!
//! Where SIP-5 leaves a value open this module pins one, marked `PINNED`.

use alloy_eips::eip2930::AccessList;
use alloy_primitives::{keccak256, Address, Bytes, Signature, TxKind, B256, U256};
use alloy_rlp::Encodable;
use fips204::ml_dsa_44;
use fips204::traits::{KeyGen, SerDes, Signer as _, Verifier};
use fips205::slh_dsa_sha2_128s;
use fips205::traits::{KeyGen as _, SerDes as _, Signer as _, Verifier as _};

use crate::rlp::{self, List};

pub const PQ_AUTH_TX_TYPE: u8 = 0x70;
pub const SET_PQ_KEY_TX_TYPE: u8 = 0x71;
/// PINNED: SIP-5 names the type and gives it no value.
pub const CREATE_PQ_ACCOUNT_TX_TYPE: u8 = 0x72;
pub const ML_DSA_44_ID: u8 = 0x01;
/// PINNED: SIP-5 allows ML-DSA-44 alone; this profile and its identifier are
/// this implementation's. It signs under `SIP5_ML_DSA_CONTEXT` too.
pub const SLH_DSA_SHA2_128S_ID: u8 = 0x02;
pub const SOLO: u8 = 0x00;
pub const DUAL: u8 = 0x01;
pub const NO_CUTOFF: u64 = u64::MAX;
pub const PQADDR_TAG: &[u8; 16] = b"SEI_PQ_ADDR_V1__";
pub const PQCREATE_TAG: &[u8; 16] = b"SEI_PQ_CREATE_V1";
pub const SIP5_ML_DSA_CONTEXT: &[u8] = b"SEI_SIP_5_V1";
/// PINNED: SIP-5 verifies transactions under `PQ_TX_CONTEXT` and defines
/// only `SIP5_ML_DSA_CONTEXT`, "for every ML-DSA operation".
pub const PQ_TX_CONTEXT: &[u8] = SIP5_ML_DSA_CONTEXT;
pub const AUTH_KIND_BIND: u8 = 0x01;
pub const AUTH_KIND_POP: u8 = 0x02;
pub const AUTH_KIND_CREATE_POP: u8 = 0x04;
/// The lengths a post-quantum signature has, by algorithm.
const SIG_LENS: &[usize] = &[ml_dsa_44::SIG_LEN, slh_dsa_sha2_128s::SIG_LEN];
/// The same, for a signature that may be absent.
const OPTIONAL_SIG_LENS: &[usize] = &[0, ml_dsa_44::SIG_LEN, slh_dsa_sha2_128s::SIG_LEN];
pub const CLASSICAL_SIG_LEN: usize = 65;

/// SIP-5's draft gas schedule. PINNED: the last three have no draft value.
pub const G_PQ_VERIFY: u64 = 50_000;
pub const G_ADDITIONAL_ECDSA: u64 = 3_000;
pub const G_BINDING_READ: u64 = 2_100;
pub const G_AUTH_BYTE: u64 = 16;
pub const G_BINDING_CREATE: u64 = 20_000;
pub const G_BINDING_REPLACE: u64 = 5_000;
pub const G_CREATE_PROBE: u64 = 2_600;
const G_TX: u64 = 21_000;

/// `SIP5_AUTH_PREFIX` followed by the message kind.
fn auth_prefix(kind: u8) -> Vec<u8> {
    let mut prefix = vec![0x19, 0x00];
    prefix.extend_from_slice(&[0; 20]);
    prefix.extend_from_slice(b"SEI_SIP_5_AUTH_V1");
    prefix.push(kind);
    prefix
}

/// Why a SIP-5 transaction is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reject {
    /// Not the canonical encoding of its type.
    Malformed,
    /// Before `H_reg`.
    NotYetValid,
    /// The algorithm is unknown, disabled, or not the binding's.
    Algorithm,
    /// The account's mode does not permit this authorization.
    Mode(Mode),
    /// A signature the mode requires is missing, or one it forbids is present.
    Signatures(Mode),
    BadClassicalSignature,
    BadPqSignature,
    BadProofOfPossession,
    MigrationNonce,
    ActivationHeight,
    TransitionMode,
    /// The target of a derived registration is bound, not empty, reserved,
    /// or not the address of the key.
    NotDerivable,
    /// Every candidate address of a creation is taken.
    NoCandidate,
    /// An earlier transaction of the block changes the same binding.
    BindingBusy,
    /// The gas limit is below the SIP-5 intrinsic floor.
    GasFloor,
    /// The block's post-quantum authentication bytes are used up.
    AuthBytes,
    /// EIP-7702 tuples SIP-5 adds are not implemented.
    Authorizations,
    Mac(crate::mac::Reject),
    Session(crate::session::Reject),
}

/// The fields every SIP-5 transaction pays with.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Fees {
    pub chain_id: u64,
    pub nonce: u64,
    pub max_priority_fee_per_gas: u128,
    pub max_fee_per_gas: u128,
    pub gas_limit: u64,
}

impl Fees {
    pub(crate) fn push(&self, list: List) -> List {
        list.push(&self.chain_id)
            .push(&self.nonce)
            .push(&self.max_priority_fee_per_gas)
            .push(&self.max_fee_per_gas)
            .push(&self.gas_limit)
    }

    pub(crate) fn decode(buf: &mut &[u8]) -> alloy_rlp::Result<Self> {
        Ok(Self {
            chain_id: rlp::item(buf)?,
            nonce: rlp::item(buf)?,
            max_priority_fee_per_gas: rlp::item(buf)?,
            max_fee_per_gas: rlp::item(buf)?,
            gas_limit: rlp::item(buf)?,
        })
    }
}

/// `PQAuthTx`: an EIP-1559 transaction with an explicit sender, authorized by
/// its binding.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PqAuthTx {
    pub fees: Fees,
    pub to: TxKind,
    pub value: U256,
    pub data: Bytes,
    pub access_list: AccessList,
    pub sender: Address,
    pub alg_id: u8,
    pub classical_signature: Bytes,
    pub pq_signature: Bytes,
}

/// An empty RLP list: the `authorization_list` this implementation takes.
struct NoAuthorizations;

impl Encodable for NoAuthorizations {
    fn encode(&self, out: &mut dyn alloy_rlp::BufMut) {
        out.put_u8(0xc0);
    }

    fn length(&self) -> usize {
        1
    }
}

impl PqAuthTx {
    fn body(&self) -> List {
        self.fees
            .push(List::default())
            .push(&self.to)
            .push(&self.value)
            .push(&self.data)
            .push(&self.access_list)
            .push(&NoAuthorizations)
            .push(&self.sender)
            .push(&self.alg_id)
    }

    /// `tx_message`.
    pub fn message(&self) -> B256 {
        keccak256(self.body().finish(&[PQ_AUTH_TX_TYPE]))
    }

    pub fn encode(&self) -> Vec<u8> {
        self.body()
            .push(&self.classical_signature)
            .push(&self.pq_signature)
            .finish(&[PQ_AUTH_TX_TYPE])
    }

    /// Decodes what follows the type byte.
    pub fn decode(buf: &[u8]) -> Result<Self, Reject> {
        Self::decode_rlp(buf).map_err(|_| Reject::Malformed)
    }

    fn decode_rlp(buf: &[u8]) -> alloy_rlp::Result<Self> {
        let buf = &mut rlp::list(buf)?;
        let fees = Fees::decode(buf)?;
        let (to, value, data, access_list) = (
            rlp::item(buf)?,
            rlp::item(buf)?,
            rlp::item(buf)?,
            rlp::item(buf)?,
        );
        // The extended EIP-7702 tuples are not implemented, so the list is empty.
        rlp::end(rlp::list(&buf[..1.min(buf.len())])?)?;
        *buf = &buf[1..];
        let tx = Self {
            fees,
            to,
            value,
            data,
            access_list,
            sender: rlp::item(buf)?,
            alg_id: rlp::item(buf)?,
            classical_signature: rlp::optional(buf, CLASSICAL_SIG_LEN)?,
            pq_signature: rlp::sized(buf, SIG_LENS)?,
        };
        rlp::end(buf)?;
        Ok(tx)
    }

    /// The bytes `MaxPQAuthBytesPerBlock` counts and `G_auth_byte` prices.
    pub fn auth_bytes(&self) -> u64 {
        rlp::len(&self.sender)
            + rlp::len(&self.alg_id)
            + rlp::len(&self.classical_signature)
            + rlp::len(&self.pq_signature)
    }

    /// The least gas limit: SIP-5's intrinsic floor of a plain transfer.
    pub fn gas_floor(&self) -> u64 {
        let ecdsa = if self.classical_signature.is_empty() {
            0
        } else {
            G_ADDITIONAL_ECDSA
        };
        G_TX + self.auth_bytes() * G_AUTH_BYTE + G_PQ_VERIFY + G_BINDING_READ + ecdsa
    }

    /// Checks the signatures the sender's `mode` asks of an ordinary
    /// transaction, leaving the post-quantum one to `checks`.
    pub fn authorize<'a>(
        &'a self,
        mode: Mode,
        binding: Option<&'a Binding>,
        checks: &mut Vec<Check<'a>>,
    ) -> Result<(), Reject> {
        let (classical, pq) = match mode {
            Mode::LegacyOrDual | Mode::DualOnly => (Need::Required, Need::Required),
            Mode::LegacyOrPq => (Need::Optional, Need::Required),
            Mode::PqOnly => (Need::Forbidden, Need::Required),
            Mode::Legacy | Mode::Invalid | Mode::AlgorithmDisabled => {
                return Err(Reject::Mode(mode))
            }
        };
        let signed = Signed {
            who: self.sender,
            alg_id: self.alg_id,
            message: self.message(),
            classical: &self.classical_signature,
            pq: &self.pq_signature,
        };
        signed.check(mode, binding, classical, pq, checks)
    }
}

/// Whether a mode asks for a signature.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Need {
    Required,
    Optional,
    Forbidden,
}

/// The signatures of one party over one message.
struct Signed<'a> {
    who: Address,
    /// The algorithm the party claims for its binding, zero for none.
    alg_id: u8,
    message: B256,
    classical: &'a [u8],
    pq: &'a [u8],
}

impl<'a> Signed<'a> {
    /// Every signature present must verify. The classical one is checked
    /// here; the post-quantum one, the costly one, is left in `checks`.
    fn check(
        &self,
        mode: Mode,
        binding: Option<&'a Binding>,
        classical: Need,
        pq: Need,
        checks: &mut Vec<Check<'a>>,
    ) -> Result<(), Reject> {
        if self.alg_id != binding.map_or(0, |b| b.alg_id) {
            return Err(Reject::Algorithm);
        }
        let allowed = |need, present| match need {
            Need::Required => present,
            Need::Optional => true,
            Need::Forbidden => !present,
        };
        if !allowed(classical, !self.classical.is_empty()) || !allowed(pq, !self.pq.is_empty()) {
            return Err(Reject::Signatures(mode));
        }
        if !self.classical.is_empty() && recover(&self.message, self.classical) != Some(self.who) {
            return Err(Reject::BadClassicalSignature);
        }
        if !self.pq.is_empty() {
            // A post-quantum signature is invalid when no binding exists.
            let binding = binding.ok_or(Reject::Signatures(mode))?;
            checks.push(Check {
                alg_id: binding.alg_id,
                key: &binding.pk,
                message: self.message,
                signature: self.pq,
                failure: Reject::BadPqSignature,
            });
        }
        Ok(())
    }

    /// The check of a payer of, or the target of, a registry transaction.
    fn check_party(
        &self,
        mode: Mode,
        binding: Option<&'a Binding>,
        checks: &mut Vec<Check<'a>>,
    ) -> Result<(), Reject> {
        let (classical, pq) = match mode {
            Mode::Legacy => (Need::Required, Need::Forbidden),
            Mode::LegacyOrDual => (Need::Required, Need::Optional),
            Mode::LegacyOrPq => (Need::Optional, Need::Optional),
            Mode::DualOnly => (Need::Required, Need::Required),
            // PINNED: SIP-5 says "Current PQ"; a classical signature beside
            // it is refused, as for an ordinary transaction, so that nothing
            // recovers a classical key after the cutoff.
            Mode::PqOnly => (Need::Forbidden, Need::Required),
            Mode::Invalid | Mode::AlgorithmDisabled => return Err(Reject::Mode(mode)),
        };
        if mode == Mode::LegacyOrPq && self.classical.is_empty() && self.pq.is_empty() {
            return Err(Reject::Signatures(mode));
        }
        self.check(mode, binding, classical, pq, checks)
    }
}

/// A post-quantum signature still to verify.
#[derive(Debug, Clone, Copy)]
pub struct Check<'a> {
    pub alg_id: u8,
    pub key: &'a [u8],
    pub message: B256,
    pub signature: &'a [u8],
    /// What the transaction is refused with if the signature is wrong.
    pub failure: Reject,
}

impl Check<'_> {
    pub fn verify(&self) -> Result<(), Reject> {
        if verify(self.alg_id, self.key, &self.message, self.signature) {
            Ok(())
        } else {
            Err(self.failure)
        }
    }
}

/// One account's post-quantum key and when it takes over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Binding {
    pub alg_id: u8,
    pub pk: Vec<u8>,
    pub migration_nonce: u64,
    pub activate_height: u64,
    pub transition_mode: u8,
}

/// How an account may authorize at some height.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Legacy,
    LegacyOrDual,
    LegacyOrPq,
    DualOnly,
    PqOnly,
    Invalid,
    AlgorithmDisabled,
}

impl Mode {
    /// SIP-5's mode table, first matching row first.
    pub fn at(binding: Option<&Binding>, height: u64, h_q: u64, disabled_at: u64) -> Self {
        let Some(binding) = binding else {
            return if height < h_q {
                Self::Legacy
            } else {
                Self::Invalid
            };
        };
        if !enabled(binding.alg_id, height, disabled_at) {
            return Self::AlgorithmDisabled;
        }
        if height >= h_q {
            return Self::PqOnly;
        }
        match (height < binding.activate_height, binding.transition_mode) {
            (true, DUAL) => Self::LegacyOrDual,
            (true, _) => Self::LegacyOrPq,
            (false, DUAL) => Self::DualOnly,
            (false, _) => Self::PqOnly,
        }
    }

    /// Whether a transaction signed only with the classical key is valid.
    pub fn permits_legacy(self) -> bool {
        matches!(self, Self::Legacy | Self::LegacyOrDual | Self::LegacyOrPq)
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Legacy => "LEGACY",
            Self::LegacyOrDual => "LEGACY_OR_DUAL",
            Self::LegacyOrPq => "LEGACY_OR_PQ",
            Self::DualOnly => "DUAL_ONLY",
            Self::PqOnly => "PQ_ONLY",
            Self::Invalid => "INVALID",
            Self::AlgorithmDisabled => "ALGORITHM_DISABLED",
        }
    }
}

/// `pq_address`: the address a key registers at without a classical key.
pub fn pq_address(alg_id: u8, pk: &[u8]) -> Address {
    let mut preimage = Vec::with_capacity(17 + pk.len());
    preimage.extend_from_slice(PQADDR_TAG);
    preimage.push(alg_id);
    preimage.extend_from_slice(pk);
    Address::from_slice(&keccak256(preimage)[12..])
}

/// The address a `y_parity || r || s` signature over `message` recovers,
/// unless it is malformed or its `s` is high.
pub fn recover(message: &B256, signature: &[u8]) -> Option<Address> {
    let (parity, rs) = signature.split_first()?;
    if rs.len() != 64 || *parity > 1 {
        return None;
    }
    let signature = Signature::from_bytes_and_parity(rs, *parity == 1);
    if signature.normalize_s().is_some() {
        return None;
    }
    signature.recover_address_from_prehash(message).ok()
}

/// Reads a post-quantum signature, of any allowed algorithm's length.
pub fn signature(buf: &mut &[u8]) -> alloy_rlp::Result<Bytes> {
    rlp::sized(buf, SIG_LENS)
}

/// The public key length of an allowed algorithm.
pub fn key_len(alg_id: u8) -> Option<usize> {
    match alg_id {
        ML_DSA_44_ID => Some(ml_dsa_44::PK_LEN),
        SLH_DSA_SHA2_128S_ID => Some(slh_dsa_sha2_128s::PK_LEN),
        _ => None,
    }
}

/// Whether bindings of the algorithm authorize at `height`, given the
/// height ML-DSA-44 is disabled at. PINNED: SLH-DSA has no such height.
fn enabled(alg_id: u8, height: u64, ml_dsa_44_disabled_at: u64) -> bool {
    match alg_id {
        ML_DSA_44_ID => height < ml_dsa_44_disabled_at,
        _ => key_len(alg_id).is_some(),
    }
}

/// Whether `signature` is `key`'s signature over `message` under the
/// algorithm.
pub fn verify(alg_id: u8, key: &[u8], message: &B256, signature: &[u8]) -> bool {
    match alg_id {
        ML_DSA_44_ID => {
            let (Ok(key), Ok(signature)) = (key.try_into(), signature.try_into()) else {
                return false;
            };
            ml_dsa_44::PublicKey::try_from_bytes(key)
                .is_ok_and(|key| key.verify(&message.0, signature, SIP5_ML_DSA_CONTEXT))
        }
        SLH_DSA_SHA2_128S_ID => {
            let (Ok(key), Ok(signature)) = (key.try_into(), signature.try_into()) else {
                return false;
            };
            slh_dsa_sha2_128s::PublicKey::try_from_bytes(key)
                .is_ok_and(|key| key.verify(&message.0, signature, SIP5_ML_DSA_CONTEXT))
        }
        _ => false,
    }
}

enum SigningKey {
    MlDsa44(Box<ml_dsa_44::PrivateKey>),
    SlhDsaSha2128s(Box<slh_dsa_sha2_128s::PrivateKey>),
}

/// A post-quantum key that signs SIP-5 messages.
pub struct PqSigner {
    key: SigningKey,
    pub alg_id: u8,
    pub pk: Vec<u8>,
}

impl PqSigner {
    /// An ML-DSA-44 key.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let (pk, key) = ml_dsa_44::KG::keygen_from_seed(seed);
        Self {
            key: SigningKey::MlDsa44(Box::new(key)),
            alg_id: ML_DSA_44_ID,
            pk: pk.into_bytes().to_vec(),
        }
    }

    /// An SLH-DSA-SHA2-128s key.
    pub fn slh_from_seed(seed: &[u8; 32]) -> Self {
        let part = |label: u8| -> [u8; slh_dsa_sha2_128s::N] {
            let mut preimage = seed.to_vec();
            preimage.push(label);
            keccak256(preimage)[..slh_dsa_sha2_128s::N]
                .try_into()
                .expect("a hash is longer than a seed part")
        };
        let (pk, key) = slh_dsa_sha2_128s::KG::keygen_from_seed(&part(0), &part(1), &part(2));
        Self {
            key: SigningKey::SlhDsaSha2128s(Box::new(key)),
            alg_id: SLH_DSA_SHA2_128S_ID,
            pk: pk.into_bytes().to_vec(),
        }
    }

    pub fn sign(&self, message: &B256) -> Bytes {
        const WHY: &str = "the context is short and the system has randomness";
        match &self.key {
            SigningKey::MlDsa44(key) => key
                .try_sign(&message.0, SIP5_ML_DSA_CONTEXT)
                .expect(WHY)
                .to_vec()
                .into(),
            SigningKey::SlhDsaSha2128s(key) => key
                .try_sign(&message.0, SIP5_ML_DSA_CONTEXT, true)
                .expect(WHY)
                .to_vec()
                .into(),
        }
    }

    /// The address the key registers at by derivation.
    pub fn address(&self) -> Address {
        pq_address(self.alg_id, &self.pk)
    }
}

/// The new binding a `SetPQKeyTx` or `CreatePQAccountTx` proposes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NewKey {
    pub alg_id: u8,
    pub pk: Bytes,
}

/// `SetPQKeyTx`: writes or replaces `address`'s binding at `payer`'s cost.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SetPqKeyTx {
    pub fees: Fees,
    pub payer: Address,
    pub address: Address,
    pub key: NewKey,
    pub migration_nonce: u64,
    /// PINNED: always on the wire. RLP cannot tell an omitted height from
    /// zero, so the wallet fills in SIP-5's defaults.
    pub activate_height: u64,
    pub transition_mode: u8,
    pub payer_alg_id: u8,
    pub payer_classical_signature: Bytes,
    pub payer_pq_signature: Bytes,
    pub auth_classical_signature: Bytes,
    pub auth_pq_signature: Bytes,
    pub pop: Bytes,
}

/// What the block-start state says about the accounts of a registry
/// transaction.
pub struct Parties<'a> {
    pub height: u64,
    pub h_q: u64,
    pub disabled_at: u64,
    pub payer: Option<&'a Binding>,
    pub target: Option<&'a Binding>,
    /// Whether the target has no nonce, balance or code.
    pub target_empty: bool,
    /// Whether the target is a native or precompile address.
    pub target_reserved: bool,
}

impl Parties<'_> {
    fn mode(&self, binding: Option<&Binding>) -> Mode {
        Mode::at(binding, self.height, self.h_q, self.disabled_at)
    }
}

impl SetPqKeyTx {
    fn body(&self) -> List {
        self.fees
            .push(List::default())
            .push(&self.payer)
            .push(&self.address)
            .push(&self.key.alg_id)
            .push(&self.key.pk)
            .push(&self.migration_nonce)
            .push(&self.activate_height)
            .push(&self.transition_mode)
            .push(&self.payer_alg_id)
    }

    /// `set_key_message`.
    pub fn message(&self) -> B256 {
        keccak256(self.body().finish(&[SET_PQ_KEY_TX_TYPE]))
    }

    fn auth_message(&self, kind: u8) -> B256 {
        let list = List::default()
            .push(&self.fees.chain_id)
            .push(&self.address)
            .push(&self.key.alg_id)
            .push(&self.key.pk)
            .push(&self.migration_nonce)
            .push(&self.activate_height)
            .push(&self.transition_mode);
        keccak256(list.finish(&auth_prefix(kind)))
    }

    /// `binding_message`.
    pub fn binding_message(&self) -> B256 {
        self.auth_message(AUTH_KIND_BIND)
    }

    /// `pop_message`.
    pub fn pop_message(&self) -> B256 {
        self.auth_message(AUTH_KIND_POP)
    }

    pub fn encode(&self) -> Vec<u8> {
        self.body()
            .push(&self.payer_classical_signature)
            .push(&self.payer_pq_signature)
            .push(&self.auth_classical_signature)
            .push(&self.auth_pq_signature)
            .push(&self.pop)
            .finish(&[SET_PQ_KEY_TX_TYPE])
    }

    pub fn decode(buf: &[u8]) -> Result<Self, Reject> {
        Self::decode_rlp(buf).map_err(|_| Reject::Malformed)
    }

    fn decode_rlp(buf: &[u8]) -> alloy_rlp::Result<Self> {
        let buf = &mut rlp::list(buf)?;
        let tx = Self {
            fees: Fees::decode(buf)?,
            payer: rlp::item(buf)?,
            address: rlp::item(buf)?,
            key: NewKey {
                alg_id: rlp::item(buf)?,
                pk: rlp::item(buf)?,
            },
            migration_nonce: rlp::item(buf)?,
            activate_height: rlp::item(buf)?,
            transition_mode: rlp::item(buf)?,
            payer_alg_id: rlp::item(buf)?,
            payer_classical_signature: rlp::optional(buf, CLASSICAL_SIG_LEN)?,
            payer_pq_signature: rlp::sized(buf, OPTIONAL_SIG_LENS)?,
            auth_classical_signature: rlp::optional(buf, CLASSICAL_SIG_LEN)?,
            auth_pq_signature: rlp::sized(buf, OPTIONAL_SIG_LENS)?,
            pop: rlp::sized(buf, SIG_LENS)?,
        };
        rlp::end(buf)?;
        Ok(tx)
    }

    pub fn auth_bytes(&self) -> u64 {
        rlp::len(&self.key.alg_id)
            + rlp::len(&self.key.pk)
            + rlp::len(&self.payer_alg_id)
            + rlp::len(&self.payer_classical_signature)
            + rlp::len(&self.payer_pq_signature)
            + rlp::len(&self.auth_classical_signature)
            + rlp::len(&self.auth_pq_signature)
            + rlp::len(&self.pop)
    }

    /// The least gas limit, given whether a binding is replaced.
    pub fn gas_floor(&self, replaces: bool) -> u64 {
        let verifies = 1
            + u64::from(!self.payer_pq_signature.is_empty())
            + u64::from(!self.auth_pq_signature.is_empty());
        let recoveries = u64::from(!self.payer_classical_signature.is_empty())
            + u64::from(!self.auth_classical_signature.is_empty());
        let write = if replaces {
            G_BINDING_REPLACE
        } else {
            G_BINDING_CREATE
        };
        G_TX + self.auth_bytes() * G_AUTH_BYTE
            + verifies * G_PQ_VERIFY
            + recoveries.saturating_sub(1) * G_ADDITIONAL_ECDSA
            + 2 * G_BINDING_READ
            + write
    }

    /// SIP-5's binding validation, cheap checks first. The post-quantum
    /// signatures are left in `checks`, the proof of possession last.
    pub fn validate<'a>(
        &'a self,
        parties: &Parties<'a>,
        checks: &mut Vec<Check<'a>>,
    ) -> Result<Binding, Reject> {
        let Parties { height, h_q, .. } = *parties;
        check_new_key(&self.key, parties)?;
        if self.transition_mode != SOLO && self.transition_mode != DUAL {
            return Err(Reject::TransitionMode);
        }
        let target_mode = parties.mode(parties.target);
        let derived = match parties.target {
            None => {
                if self.migration_nonce != 0 {
                    return Err(Reject::MigrationNonce);
                }
                let derived = self.auth_classical_signature.is_empty()
                    && self.auth_pq_signature.is_empty()
                    && self.address == pq_address(self.key.alg_id, &self.key.pk);
                if height >= h_q {
                    // PINNED: after the cutoff only the derived path binds an
                    // unbound address; SIP-5 implies it.
                    if !derived {
                        return Err(Reject::Mode(Mode::Invalid));
                    }
                    if self.activate_height != h_q || self.transition_mode != SOLO {
                        return Err(Reject::ActivationHeight);
                    }
                } else {
                    let latest = if self.transition_mode == DUAL {
                        h_q.saturating_sub(1)
                    } else {
                        h_q
                    };
                    if self.activate_height < height || self.activate_height > latest {
                        return Err(Reject::ActivationHeight);
                    }
                }
                derived
            }
            Some(old) => {
                if target_mode == Mode::AlgorithmDisabled {
                    return Err(Reject::Mode(target_mode));
                }
                if Some(self.migration_nonce) != old.migration_nonce.checked_add(1) {
                    return Err(Reject::MigrationNonce);
                }
                // PINNED: SIP-5 gives a replacement no lower bound, so one
                // may activate in the past, which is at once.
                if self.activate_height > old.activate_height.min(h_q) {
                    return Err(Reject::ActivationHeight);
                }
                if height >= h_q && self.transition_mode != SOLO {
                    return Err(Reject::TransitionMode);
                }
                false
            }
        };
        let payer = Signed {
            who: self.payer,
            alg_id: self.payer_alg_id,
            message: self.message(),
            classical: &self.payer_classical_signature,
            pq: &self.payer_pq_signature,
        };
        payer.check_party(parties.mode(parties.payer), parties.payer, checks)?;
        let no_target_auth =
            self.auth_classical_signature.is_empty() && self.auth_pq_signature.is_empty();
        if derived {
            if !parties.target_empty || parties.target_reserved {
                return Err(Reject::NotDerivable);
            }
        } else if self.payer == self.address && no_target_auth {
            // The payer's authorization is the target's.
        } else if self.payer == self.address {
            return Err(Reject::Signatures(target_mode));
        } else {
            let target = Signed {
                who: self.address,
                alg_id: parties.target.map_or(0, |b| b.alg_id),
                message: self.binding_message(),
                classical: &self.auth_classical_signature,
                pq: &self.auth_pq_signature,
            };
            target.check_party(target_mode, parties.target, checks)?;
        }
        checks.push(Check {
            alg_id: self.key.alg_id,
            key: &self.key.pk,
            message: self.pop_message(),
            signature: &self.pop,
            failure: Reject::BadProofOfPossession,
        });
        Ok(Binding {
            alg_id: self.key.alg_id,
            pk: self.key.pk.to_vec(),
            migration_nonce: self.migration_nonce,
            activate_height: self.activate_height,
            transition_mode: self.transition_mode,
        })
    }
}

/// The new key's algorithm accepts new bindings and the key is well formed.
fn check_new_key(key: &NewKey, parties: &Parties<'_>) -> Result<(), Reject> {
    // An algorithm with an announced deprecation takes no new bindings.
    let Some(len) = key_len(key.alg_id) else {
        return Err(Reject::Algorithm);
    };
    if key.alg_id == ML_DSA_44_ID && parties.disabled_at != NO_CUTOFF {
        return Err(Reject::Algorithm);
    }
    if key.pk.len() != len {
        return Err(Reject::Malformed);
    }
    Ok(())
}

/// `CreatePQAccountTx`: binds a key at an address the protocol assigns and
/// funds it from `payer`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CreatePqAccountTx {
    pub fees: Fees,
    pub payer: Address,
    pub key: NewKey,
    pub creation_salt: B256,
    pub initial_value: U256,
    pub payer_alg_id: u8,
    pub payer_classical_signature: Bytes,
    pub payer_pq_signature: Bytes,
    pub pop: Bytes,
}

impl CreatePqAccountTx {
    fn body(&self) -> List {
        self.fees
            .push(List::default())
            .push(&self.payer)
            .push(&self.key.alg_id)
            .push(&self.key.pk)
            .push(&self.creation_salt)
            .push(&self.initial_value)
            .push(&self.payer_alg_id)
    }

    /// `create_tx_message`.
    pub fn message(&self) -> B256 {
        keccak256(self.body().finish(&[CREATE_PQ_ACCOUNT_TX_TYPE]))
    }

    /// `create_pop_message`.
    pub fn pop_message(&self) -> B256 {
        let list = List::default()
            .push(&self.fees.chain_id)
            .push(&self.payer)
            .push(&self.fees.nonce)
            .push(&self.key.alg_id)
            .push(&self.key.pk)
            .push(&self.creation_salt)
            .push(&self.initial_value);
        keccak256(list.finish(&auth_prefix(AUTH_KIND_CREATE_POP)))
    }

    /// `create_address(i)`.
    pub fn candidate(&self, i: u64) -> Address {
        let mut preimage = Vec::with_capacity(56);
        preimage.extend_from_slice(PQCREATE_TAG);
        preimage.extend_from_slice(self.pop_message().as_slice());
        preimage.extend_from_slice(&i.to_be_bytes());
        Address::from_slice(&keccak256(preimage)[12..])
    }

    pub fn encode(&self) -> Vec<u8> {
        self.body()
            .push(&self.payer_classical_signature)
            .push(&self.payer_pq_signature)
            .push(&self.pop)
            .finish(&[CREATE_PQ_ACCOUNT_TX_TYPE])
    }

    pub fn decode(buf: &[u8]) -> Result<Self, Reject> {
        Self::decode_rlp(buf).map_err(|_| Reject::Malformed)
    }

    fn decode_rlp(buf: &[u8]) -> alloy_rlp::Result<Self> {
        let buf = &mut rlp::list(buf)?;
        let tx = Self {
            fees: Fees::decode(buf)?,
            payer: rlp::item(buf)?,
            key: NewKey {
                alg_id: rlp::item(buf)?,
                pk: rlp::item(buf)?,
            },
            creation_salt: rlp::item(buf)?,
            initial_value: rlp::item(buf)?,
            payer_alg_id: rlp::item(buf)?,
            payer_classical_signature: rlp::optional(buf, CLASSICAL_SIG_LEN)?,
            payer_pq_signature: rlp::sized(buf, OPTIONAL_SIG_LENS)?,
            pop: rlp::sized(buf, SIG_LENS)?,
        };
        rlp::end(buf)?;
        Ok(tx)
    }

    pub fn auth_bytes(&self) -> u64 {
        rlp::len(&self.key.alg_id)
            + rlp::len(&self.key.pk)
            + rlp::len(&self.payer_alg_id)
            + rlp::len(&self.payer_classical_signature)
            + rlp::len(&self.payer_pq_signature)
            + rlp::len(&self.pop)
    }

    /// The least gas limit of a creation that examines `probes` candidates.
    pub fn gas_floor(&self, probes: u64) -> u64 {
        let verifies = 1 + u64::from(!self.payer_pq_signature.is_empty());
        G_TX + self.auth_bytes() * G_AUTH_BYTE
            + verifies * G_PQ_VERIFY
            + G_BINDING_READ
            + probes * G_CREATE_PROBE
            + G_BINDING_CREATE
    }

    /// Validates the creation against `parties`, whose target is unused.
    /// The caller has chosen the address among the candidates.
    pub fn validate<'a>(
        &'a self,
        parties: &Parties<'a>,
        checks: &mut Vec<Check<'a>>,
    ) -> Result<Binding, Reject> {
        check_new_key(&self.key, parties)?;
        let payer = Signed {
            who: self.payer,
            alg_id: self.payer_alg_id,
            message: self.message(),
            classical: &self.payer_classical_signature,
            pq: &self.payer_pq_signature,
        };
        payer.check_party(parties.mode(parties.payer), parties.payer, checks)?;
        checks.push(Check {
            alg_id: self.key.alg_id,
            key: &self.key.pk,
            message: self.pop_message(),
            signature: &self.pop,
            failure: Reject::BadProofOfPossession,
        });
        Ok(Binding {
            alg_id: self.key.alg_id,
            pk: self.key.pk.to_vec(),
            migration_nonce: 0,
            activate_height: parties.height.min(parties.h_q),
            transition_mode: SOLO,
        })
    }
}
