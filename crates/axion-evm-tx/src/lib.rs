//! Decodes raw EIP-2718 Ethereum transactions and recovers their senders for
//! the Giga node executor (chapter 03 §3.1).

use std::cell::Cell;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::Instant;

use alloy_consensus::crypto::{secp256k1::recover_signer, RecoveryError};
use alloy_consensus::{transaction::SignerRecoverable, Transaction, TxEnvelope};
use alloy_eips::{eip2718::Decodable2718, eip2930::AccessList, eip7702::SignedAuthorization};
use alloy_primitives::{keccak256, Address, B256, U256};

#[cfg(feature = "pq")]
mod pq;
#[cfg(feature = "pq")]
use axion_pq_auth::tx::{Authorization, Tx as PqTx};
#[cfg(feature = "pq")]
pub use pq::*;

#[cfg(not(feature = "pq"))]
pub const PQ_REGISTRY: Address = Address::ZERO;

#[cfg(not(feature = "pq"))]
pub fn batch_of(_: &DecodedTx) -> Option<u64> {
    None
}

#[cfg(not(feature = "pq"))]
pub fn pq_active<E>(_: impl FnMut(U256) -> Result<U256, E>) -> Result<bool, E> {
    Ok(false)
}

#[cfg(not(feature = "pq"))]
pub fn live_authorization<E>(
    _: &DecodedTx,
    _: u64,
    _: impl FnMut(U256, bool) -> Result<Option<U256>, E>,
    _: impl FnMut(U256) -> Result<U256, E>,
) -> Result<Result<(), &'static str>, E> {
    Ok(Ok(()))
}

/// Why a raw transaction failed to decode or is invalid at every height.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TxError {
    /// The bytes are malformed or carry an unknown type byte.
    Rlp(String),
    /// Type 0x03; chapter 03 §3.2.1 step 7: invalid at every height.
    BlobTransaction,
    /// Chapter 03 §3.2.3: v in {0, 1, 27, 28}, no EIP-155 chain id.
    UnprotectedLegacy,
    /// Chapter 01 §1.6 / chapter 03 §3.2.3: chain id is not the network's.
    ChainIdMismatch { expected: u64, actual: u64 },
    /// Sender recovery failed, including EIP-2 high-s signatures.
    Signature(String),
    /// The cost at the fee cap needs more than 256 bits, which no balance covers.
    Cost,
}

impl std::fmt::Display for TxError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Rlp(e) => write!(f, "malformed transaction: {e}"),
            Self::BlobTransaction => write!(f, "blob transactions are invalid at every height"),
            Self::UnprotectedLegacy => write!(f, "unprotected Ethereum transaction"),
            Self::ChainIdMismatch { expected, actual } => {
                write!(f, "chain id {actual} does not match expected {expected}")
            }
            Self::Signature(e) => write!(f, "signature recovery failed: {e}"),
            Self::Cost => write!(f, "gas * fee cap + value exceeds 256 bits"),
        }
    }
}

impl std::error::Error for TxError {}

/// A decoded Ethereum transaction with its hash and recovered sender.
#[derive(Debug, Clone)]
pub struct DecodedTx {
    /// keccak256 of the raw EIP-2718 bytes.
    pub hash: [u8; 32],
    /// The recovered signer address.
    pub sender: [u8; 20],
    /// The decoded envelope. For a SIP-5 transaction it is the EIP-1559
    /// transaction that the engines run in its place, see `stand_in`.
    pub tx: TxEnvelope,
    /// The fees of a transaction with one that needs more than 128 bits.
    /// `tx` then holds the largest 128-bit value in its place.
    pub wide: Option<Box<WideFees>>,
    /// The SIP-5 transaction, whose signatures are not yet verified:
    /// that needs the sender's binding.
    #[cfg(feature = "pq")]
    pub pq: Option<Box<PqTx>>,
}

/// The fee caps per gas of a classical transaction, one of them above 128 bits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WideFees {
    pub fee_cap: U256,
    /// `None` for a transaction without a priority fee cap.
    pub tip_cap: Option<U256>,
}

/// Decodes `raw` as an EIP-2718 transaction.
///
/// Rejects trailing bytes, blob transactions, and signatures that fail
/// recovery (including EIP-2 high-s, which `alloy` enforces inside
/// `recover_signer`). It does not check replay protection or the chain id;
/// [`check_chain_id`] does.
pub fn decode(raw: &[u8]) -> Result<DecodedTx, TxError> {
    decode_with(raw, Path::Admission, |_| None)
}

/// Where a transaction's sender is recovered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Path {
    /// Taking a submitted transaction.
    Admission,
    /// Decoding a road the follower executes.
    Follow,
    /// Decoding a block executed on its own.
    Block,
    /// Serving a stored transaction over RPC.
    Rpc,
}

/// Sender recoveries on a [`Path`], failed ones included, and the time they took.
#[derive(Debug)]
pub struct Recovered {
    pub count: AtomicU64,
    pub nanos: AtomicU64,
}

impl Recovered {
    const fn new() -> Self {
        Self {
            count: AtomicU64::new(0),
            nanos: AtomicU64::new(0),
        }
    }
}

/// [`Recovered`] for each [`Path`], in declaration order.
pub static RECOVERED: [Recovered; 4] = [
    Recovered::new(),
    Recovered::new(),
    Recovered::new(),
    Recovered::new(),
];

// Keep a small signing buffer per decoder thread. Large calldata must not
// determine the amount of memory retained by each worker.
const MAX_SIGNING_BUFFER: usize = 4096;
thread_local! {
    static SIGNING_BUFFER: Cell<Vec<u8>> = const { Cell::new(Vec::new()) };
}

fn recover_envelope(tx: &TxEnvelope, raw_len: usize) -> Result<Address, RecoveryError> {
    if raw_len > MAX_SIGNING_BUFFER {
        return tx.recover_signer();
    }
    let mut buf = SIGNING_BUFFER.take();
    buf.reserve_exact(raw_len);
    // Alloy's checked recovery re-encodes this transaction and enforces EIP-2.
    let sender = tx.recover_with_buf(&mut buf);
    buf.clear();
    if buf.capacity() <= MAX_SIGNING_BUFFER {
        SIGNING_BUFFER.set(buf);
    }
    sender
}

/// [`decode`], taking the sender from `known` by transaction hash instead
/// of recovering it when `known` has one. A sender `known` returns must be
/// the one recovered from the transaction with that hash.
pub fn decode_with(
    raw: &[u8],
    path: Path,
    known: impl FnOnce(&[u8; 32]) -> Option<[u8; 20]>,
) -> Result<DecodedTx, TxError> {
    #[cfg(feature = "pq")]
    if is_pq(raw) {
        let pq = PqTx::decode(raw).map_err(|e| TxError::Rlp(e.to_string()))?;
        let hash = keccak256(raw);
        return Ok(DecodedTx {
            hash: hash.0,
            sender: pq.origin().into_array(),
            tx: stand_in(&pq, raw, hash),
            wide: None,
            pq: Some(Box::new(pq)),
        });
    }
    #[cfg(not(feature = "pq"))]
    if matches!(raw.first(), Some(0x70..=0x76)) {
        return Err(TxError::Rlp("SIP-5 requires --features pq".into()));
    }
    let recover = |sender: &dyn Fn() -> Result<Address, RecoveryError>| {
        let started = Instant::now();
        let sender = sender();
        let recovered = &RECOVERED[path as usize];
        recovered.count.fetch_add(1, Relaxed);
        let nanos = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
        recovered.nanos.fetch_add(nanos, Relaxed);
        sender
            .map(Address::into_array)
            .map_err(|e| TxError::Signature(e.to_string()))
    };
    let tx = match envelope(raw) {
        Ok(envelope) => {
            let mut tx = DecodedTx::classical(envelope.tx_hash().0, [0; 20], envelope);
            tx.check_cost()?;
            tx.sender = match known(&tx.hash) {
                Some(sender) => sender,
                None => recover(&|| recover_envelope(&tx.tx, raw.len()))?,
            };
            tx
        }
        Err(error) => {
            let (mut tx, signed) = wide(raw).ok_or(error)?;
            tx.check_cost()?;
            tx.sender = match known(&tx.hash) {
                Some(sender) => sender,
                None => recover(&|| recover_signer(tx.tx.signature(), signed))?,
            };
            tx
        }
    };
    Ok(tx)
}

/// Decodes a transaction that [`envelope`] refuses only for fees above 128
/// bits, without its sender, and the hash its signature signs. The Ethereum
/// types hold a fee in 128 bits, so they decode it with the largest such fee.
fn wide(raw: &[u8]) -> Option<(DecodedTx, B256)> {
    let (ty, body) = match raw.first()? {
        0xc0.. => (&raw[..0], raw),
        1 | 2 | 4 => raw.split_at(1),
        _ => return None,
    };
    let (true, mut rest, []) = item(body)? else {
        return None;
    };
    let mut fields = Vec::new();
    while !rest.is_empty() {
        // A type 4 transaction has the most fields.
        if fields.len() == 13 {
            return None;
        }
        let (_, _, after) = item(rest)?;
        fields.push(&rest[..rest.len() - after.len()]);
        rest = after;
    }
    let encode = |fields: &[&[u8]]| {
        let payload = fields.concat();
        let mut out = ty.to_vec();
        alloy_rlp::Header {
            list: true,
            payload_length: payload.len(),
        }
        .encode(&mut out);
        out.extend(payload);
        out
    };
    // `item` takes a list framed with more bytes than it needs; no decoder does.
    if encode(&fields) != raw {
        return None;
    }
    // The fee cap, and the tip cap of the types that have one.
    let (fee_cap, tip_cap) = match ty {
        [] => (1, None),
        [1] => (2, None),
        _ => (3, Some(2)),
    };
    let signed_fields = fields.len().checked_sub(3)?;
    let mut signed: Vec<_> = fields.get(..signed_fields)?.to_vec();
    let mut narrow = |field: usize| -> Option<Option<U256>> {
        let encoded = *fields.get(field)?;
        // An integer of 17 to 32 bytes, whose first is not zero.
        let wide = matches!(encoded, [0x91..=0xa0, first, ..] if *first != 0);
        Some(wide.then(|| {
            fields[field] = &WIDEST;
            U256::from_be_slice(&encoded[1..])
        }))
    };
    let wide_fee = narrow(fee_cap)?;
    let wide_tip = tip_cap.map_or(Some(None), narrow)?;
    if wide_fee.is_none() && wide_tip.is_none() {
        return None;
    }
    let envelope = envelope(&encode(&fields)).ok()?;
    let chain_id = envelope.chain_id().filter(|_| ty.is_empty());
    let chain_id = chain_id.map(alloy_rlp::encode);
    if let Some(chain_id) = &chain_id {
        signed.extend([&chain_id[..], &[0x80], &[0x80]]);
    }
    let signed = keccak256(encode(&signed));
    let mut tx = DecodedTx::classical(keccak256(raw).0, [0; 20], envelope);
    tx.wide = Some(Box::new(WideFees {
        fee_cap: wide_fee.unwrap_or_else(|| U256::from(tx.max_fee_per_gas())),
        tip_cap: wide_tip.or(tx.max_priority_fee_per_gas().map(U256::from)),
    }));
    Some((tx, signed))
}

/// The RLP of the largest 128-bit integer.
const WIDEST: [u8; 17] = {
    let mut encoded = [0xff; 17];
    encoded[0] = 0x90;
    encoded
};

/// The destination of the EIP-2718 transaction `raw`, `None` for a contract
/// creation or a blob transaction. It is for a transaction [`decode`] has
/// accepted: it checks only that the fields up to the destination are framed
/// within one list that ends `raw`, so it may answer either way for bytes
/// that [`decode`] rejects.
pub fn recipient(raw: &[u8]) -> Option<[u8; 20]> {
    #[cfg(feature = "pq")]
    if is_pq(raw) {
        return match PqTx::decode(raw).ok()? {
            PqTx::Auth(tx) => tx.to.to().map(|address| address.into_array()),
            _ => Some(axion_pq_auth::REGISTRY.into_array()),
        };
    }
    // The fields ahead of the destination, by transaction type.
    let (ahead, body) = match *raw.first()? {
        0xc0.. => (3, raw),
        1 => (4, &raw[1..]),
        2 | 4 => (5, &raw[1..]),
        _ => return None,
    };
    let (list, mut fields, rest) = item(body)?;
    if !list || !rest.is_empty() {
        return None;
    }
    for _ in 0..ahead {
        let (list, _, rest) = item(fields)?;
        if list {
            return None;
        }
        fields = rest;
    }
    let (list, to, _) = item(fields)?;
    if list {
        return None;
    }
    to.try_into().ok()
}

/// The RLP item `buf` starts with: whether it is a list, its payload and
/// what follows it.
fn item(buf: &[u8]) -> Option<(bool, &[u8], &[u8])> {
    let first = *buf.first()?;
    let (list, short) = match first {
        ..0x80 => return Some((false, &buf[..1], &buf[1..])),
        0x80..0xc0 => (false, first - 0x80),
        0xc0.. => (true, first - 0xc0),
    };
    let short = usize::from(short);
    let (len, rest) = if short <= 55 {
        (short, &buf[1..])
    } else {
        let (len, rest) = buf[1..].split_at_checked(short - 55)?;
        let mut be = [0; 8];
        be[8 - len.len()..].copy_from_slice(len);
        (usize::try_from(u64::from_be_bytes(be)).ok()?, rest)
    };
    let (payload, rest) = rest.split_at_checked(len)?;
    Some((list, payload, rest))
}

fn envelope(raw: &[u8]) -> Result<TxEnvelope, TxError> {
    let mut buf = raw;
    let envelope = TxEnvelope::decode_2718(&mut buf).map_err(|e| TxError::Rlp(e.to_string()))?;
    if !buf.is_empty() {
        return Err(TxError::Rlp("trailing bytes after transaction".to_owned()));
    }
    if let TxEnvelope::Eip4844(_) = envelope {
        return Err(TxError::BlobTransaction);
    }
    Ok(envelope)
}

/// Raw EIP-2718 bytes and their decoding, which only [`Signed::decode`] builds.
///
/// ```compile_fail
/// fn forge(raw: Vec<u8>, tx: axion_evm_tx::DecodedTx) -> axion_evm_tx::Signed {
///     axion_evm_tx::Signed { raw, tx }
/// }
/// ```
#[derive(Debug)]
pub struct Signed {
    raw: Vec<u8>,
    tx: DecodedTx,
}

impl Signed {
    /// [`decode`]s `raw`, or gives it back with why it does not decode.
    pub fn decode(raw: Vec<u8>) -> Result<Self, (Vec<u8>, TxError)> {
        match decode(&raw) {
            Ok(tx) => Ok(Self { raw, tx }),
            Err(e) => Err((raw, e)),
        }
    }

    pub fn raw(&self) -> &[u8] {
        &self.raw
    }

    pub fn tx(&self) -> &DecodedTx {
        &self.tx
    }

    pub fn into_parts(self) -> (Vec<u8>, DecodedTx) {
        (self.raw, self.tx)
    }
}

/// Checks the chain ID rule of a block (chapter 03 §3.1): a legacy
/// transaction MUST have EIP-155 replay protection and every chain ID MUST be
/// the network's.
pub fn check_chain_id(tx: &DecodedTx, evm_chain_id: u64) -> Result<(), TxError> {
    if !tx.is_protected() {
        return Err(TxError::UnprotectedLegacy);
    }
    if let Some(actual) = tx.chain_id() {
        if actual != evm_chain_id {
            return Err(TxError::ChainIdMismatch {
                expected: evm_chain_id,
                actual,
            });
        }
    }
    Ok(())
}

impl DecodedTx {
    /// A classical envelope with its transaction hash and recovered signer.
    pub fn classical(hash: [u8; 32], sender: [u8; 20], tx: TxEnvelope) -> Self {
        Self {
            hash,
            sender,
            tx,
            wide: None,
            #[cfg(feature = "pq")]
            pq: None,
        }
    }

    /// The maximum cost at the fee cap (`gas_limit * fee_cap + value`), or
    /// `None` if it exceeds 256 bits.
    pub fn cost(&self) -> Option<U256> {
        self.fee_cap()
            .checked_mul(U256::from(self.gas_limit()))
            .and_then(|fee| fee.checked_add(self.value()))
    }

    /// Whether the transaction's fees or gas cost exceed 128 bits, so an
    /// engine whose fee arithmetic is 128-bit cannot execute it.
    pub fn needs_wide_fees(&self) -> bool {
        self.wide.is_some()
            || u128::from(self.gas_limit())
                .checked_mul(self.max_fee_per_gas())
                .is_none()
    }

    /// Checks that the cost at the fee cap fits in 256 bits.
    fn check_cost(&self) -> Result<(), TxError> {
        self.cost().map(|_| ()).ok_or(TxError::Cost)
    }

    /// Whether the transaction is replay protected: false only for a legacy
    /// transaction whose chain id is `None` or `0`; true for every typed
    /// transaction.
    pub fn is_protected(&self) -> bool {
        match &self.tx {
            TxEnvelope::Legacy(signed) => !matches!(signed.tx().chain_id, None | Some(0)),
            _ => true,
        }
    }

    #[cfg(not(feature = "pq"))]
    pub fn is_registry(&self) -> bool {
        false
    }

    /// Whether this is a `SetPQKeyTx` or a `CreatePQAccountTx`, which the
    /// engines run as a call to the registry carrying its bytes.
    #[cfg(feature = "pq")]
    pub fn is_registry(&self) -> bool {
        matches!(self.pq.as_deref(), Some(PqTx::SetKey(_) | PqTx::Create(_)))
    }

    /// The EIP-2718 transaction type byte (0 for legacy).
    pub fn tx_type(&self) -> u8 {
        #[cfg(not(feature = "pq"))]
        {
            self.evm_type()
        }
        #[cfg(feature = "pq")]
        match self.pq.as_deref() {
            Some(PqTx::Auth(auth)) => auth.ty(),
            Some(PqTx::SetKey(_)) => axion_pq_auth::SET_PQ_KEY_TX_TYPE,
            Some(PqTx::Create(_)) => axion_pq_auth::CREATE_PQ_ACCOUNT_TX_TYPE,
            None => self.evm_type(),
        }
    }

    /// The type of the transaction the engines run: [`Self::tx_type`],
    /// except 2 for a SIP-5 transaction.
    pub fn evm_type(&self) -> u8 {
        self.tx.tx_type() as u8
    }

    /// The transaction nonce.
    pub fn nonce(&self) -> u64 {
        self.tx.nonce()
    }

    /// The gas SIP-5 adds to the transaction's intrinsic gas.
    pub fn surcharge(&self) -> u64 {
        #[cfg(not(feature = "pq"))]
        {
            0
        }
        #[cfg(feature = "pq")]
        match self.pq.as_deref() {
            Some(PqTx::Auth(tx)) => tx.surcharge(),
            _ => 0,
        }
    }

    /// The gas limit.
    pub fn gas_limit(&self) -> u64 {
        self.tx.gas_limit()
    }

    /// The signed fee cap per gas, which [`Self::max_fee_per_gas`] caps at
    /// 128 bits.
    pub fn fee_cap(&self) -> U256 {
        match &self.wide {
            Some(wide) => wide.fee_cap,
            None => U256::from(self.max_fee_per_gas()),
        }
    }

    /// The signed priority fee cap per gas, which
    /// [`Self::max_priority_fee_per_gas`] caps at 128 bits.
    pub fn tip_cap(&self) -> Option<U256> {
        match &self.wide {
            Some(wide) => wide.tip_cap,
            None => self.max_priority_fee_per_gas().map(U256::from),
        }
    }

    /// The fee cap per gas (`gas_price` for legacy transactions).
    pub fn max_fee_per_gas(&self) -> u128 {
        self.tx.max_fee_per_gas()
    }

    /// The priority fee cap per gas, `None` for legacy transactions.
    pub fn max_priority_fee_per_gas(&self) -> Option<u128> {
        self.tx.max_priority_fee_per_gas()
    }

    /// The destination address, `None` for contract creation.
    pub fn to(&self) -> Option<[u8; 20]> {
        self.tx.to().map(|address| address.into_array())
    }

    /// The wei value transferred.
    pub fn value(&self) -> U256 {
        self.tx.value()
    }

    /// The calldata or initcode.
    pub fn input(&self) -> &[u8] {
        self.tx.input()
    }

    /// The EIP-2930 access list, `None` for legacy transactions.
    pub fn access_list(&self) -> Option<&AccessList> {
        self.tx.access_list()
    }

    /// The EIP-7702 authorization list, `None` for other types.
    pub fn authorization_list(&self) -> Option<&[SignedAuthorization]> {
        self.tx.authorization_list()
    }

    #[cfg(not(feature = "pq"))]
    pub fn authorities(&self) -> Option<Vec<Option<Address>>> {
        None
    }

    /// The authority of each entry of [`Self::authorization_list`] of a
    /// `PQAuthTx`, `None` for one whose signature recovers none. It is for a
    /// transaction that is authorized: the authority of a tuple a bound key
    /// signs is the one the tuple names. `None` for every other
    /// transaction, whose authorities recover from its tuples.
    #[cfg(feature = "pq")]
    pub fn authorities(&self) -> Option<Vec<Option<Address>>> {
        let Some(PqTx::Auth(tx)) = self.pq.as_deref() else {
            return None;
        };
        let authority = |entry: &Authorization| match entry {
            Authorization::Classical(tuple) => tuple.recover_authority().ok(),
            Authorization::Pq(tuple) => Some(tuple.authority),
        };
        let list = &tx.authorization_list;
        (!list.is_empty()).then(|| list.iter().map(authority).collect())
    }

    /// The chain id carried by the transaction, `None` for unprotected legacy.
    pub fn chain_id(&self) -> Option<u64> {
        self.tx.chain_id()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_consensus::{
        SignableTransaction, Signed, TxEip1559, TxEip2930, TxEip4844, TxEip4844Variant, TxEip7702,
        TxLegacy,
    };
    use alloy_eips::{eip2718::Encodable2718, eip7702::Authorization};
    use alloy_primitives::{address, b256, Address, Bytes, Signature, TxKind};
    use k256::ecdsa::SigningKey;

    pub(super) const CHAIN_ID: u64 = 1329;

    pub(super) fn key(byte: u8) -> SigningKey {
        SigningKey::from_slice(&[byte; 32]).expect("key")
    }

    pub(super) fn ecdsa(key: &SigningKey, hash: alloy_primitives::B256) -> Signature {
        let (sig, recid) = key.sign_prehash_recoverable(hash.as_slice()).expect("sign");
        let bytes = sig.to_bytes();
        Signature::new(
            U256::from_be_slice(&bytes[..32]),
            U256::from_be_slice(&bytes[32..]),
            recid.is_y_odd(),
        )
    }

    fn sender_of(key: &SigningKey) -> [u8; 20] {
        let point = key.verifying_key().to_encoded_point(false);
        let uncompressed: [u8; 65] = point.as_bytes().try_into().expect("65-byte key");
        axion_crypto::evm_address(&uncompressed)
    }

    fn roundtrip(envelope: TxEnvelope) -> (Vec<u8>, DecodedTx) {
        let mut raw = Vec::new();
        envelope.encode_2718(&mut raw);
        let decoded = decode(&raw).expect("decode");
        assert_eq!(recipient(&raw), decoded.to());
        (raw, decoded)
    }

    #[cfg(not(feature = "pq"))]
    #[test]
    fn sip5_types_are_disabled() {
        for ty in 0x70..=0x76 {
            assert!(decode(&[ty])
                .unwrap_err()
                .to_string()
                .contains("--features pq"));
        }
    }

    #[cfg(feature = "pq")]
    #[test]
    fn a_batch_is_authorized_from_h_batch_on() {
        for (h_batch, height, authorized) in [
            (None, 0, false),
            (None, u64::MAX, false),
            (Some(0), 0, true),
            (Some(9), 8, false),
            (Some(9), 9, true),
            (Some(9), 10, true),
        ] {
            assert_eq!(
                batches_at(h_batch, height),
                authorized,
                "{h_batch:?} at {height}"
            );
        }
    }

    #[test]
    fn legacy_eip155() {
        let signer = key(0x01);
        let tx = TxLegacy {
            chain_id: Some(CHAIN_ID),
            nonce: 7,
            gas_price: 1_000_000_000,
            gas_limit: 21_000,
            to: address!("1111111111111111111111111111111111111111").into(),
            value: U256::from(1000u64),
            input: Bytes::new(),
        };
        let hash = tx.signature_hash();
        let signed = tx.into_signed(ecdsa(&signer, hash));
        let (raw, decoded) = roundtrip(TxEnvelope::Legacy(signed));
        assert_eq!(decoded.tx_type(), 0);
        assert_eq!(decoded.sender, sender_of(&signer));
        assert_eq!(decoded.hash, *alloy_primitives::keccak256(&raw));
        assert_eq!(decoded.nonce(), 7);
        assert_eq!(decoded.gas_limit(), 21_000);
        assert_eq!(decoded.max_fee_per_gas(), 1_000_000_000);
        assert_eq!(decoded.max_priority_fee_per_gas(), None);
        assert_eq!(
            decoded.to(),
            Some(address!("1111111111111111111111111111111111111111").into_array())
        );
        assert_eq!(recipient(&raw), decoded.to());
        assert_eq!(decoded.value(), U256::from(1000u64));
        assert!(decoded.input().is_empty());
        assert!(decoded.access_list().is_none());
        assert!(decoded.authorization_list().is_none());
        assert_eq!(decoded.chain_id(), Some(CHAIN_ID));
    }

    #[test]
    fn eip2930() {
        let signer = key(0x02);
        let access: AccessList = vec![alloy_eips::eip2930::AccessListItem {
            address: address!("2222222222222222222222222222222222222222"),
            storage_keys: vec![b256!(
                "0000000000000000000000000000000000000000000000000000000000000001"
            )],
        }]
        .into();
        let tx = TxEip2930 {
            chain_id: CHAIN_ID,
            nonce: 3,
            gas_price: 2_000_000_000,
            gas_limit: 50_000,
            to: TxKind::Create,
            value: U256::ZERO,
            access_list: access,
            input: Bytes::from_static(&[0x60, 0x80]),
        };
        let hash = tx.signature_hash();
        let signed = tx.into_signed(ecdsa(&signer, hash));
        let (raw, decoded) = roundtrip(TxEnvelope::Eip2930(signed));
        assert_eq!(decoded.tx_type(), 1);
        assert_eq!(decoded.sender, sender_of(&signer));
        assert_eq!(decoded.hash, *alloy_primitives::keccak256(&raw));
        assert_eq!(decoded.nonce(), 3);
        assert_eq!(decoded.to(), None);
        assert_eq!(recipient(&raw), None);
        assert_eq!(decoded.input(), &[0x60, 0x80]);
        assert_eq!(decoded.access_list().map(|l| l.len()), Some(1));
        assert_eq!(decoded.chain_id(), Some(CHAIN_ID));
    }

    #[test]
    fn eip1559() {
        let signer = key(0x03);
        let tx = TxEip1559 {
            chain_id: CHAIN_ID,
            nonce: 9,
            gas_limit: 100_000,
            max_fee_per_gas: 30_000_000_000,
            max_priority_fee_per_gas: 1_500_000_000,
            to: address!("3333333333333333333333333333333333333333").into(),
            value: U256::from(5u64),
            access_list: AccessList::default(),
            input: Bytes::from_static(&[0xaa]),
        };
        let hash = tx.signature_hash();
        let signed = tx.into_signed(ecdsa(&signer, hash));
        let (_raw, decoded) = roundtrip(TxEnvelope::Eip1559(signed));
        assert_eq!(decoded.tx_type(), 2);
        assert_eq!(decoded.sender, sender_of(&signer));
        assert_eq!(decoded.nonce(), 9);
        assert_eq!(decoded.max_fee_per_gas(), 30_000_000_000);
        assert_eq!(decoded.max_priority_fee_per_gas(), Some(1_500_000_000));
        assert_eq!(
            decoded.to(),
            Some(address!("3333333333333333333333333333333333333333").into_array())
        );
        assert_eq!(decoded.value(), U256::from(5u64));
        assert_eq!(decoded.access_list().map(|l| l.len()), Some(0));
        assert_eq!(decoded.chain_id(), Some(CHAIN_ID));
        assert!(decoded.is_protected());
        assert_eq!(check_chain_id(&decoded, CHAIN_ID), Ok(()));
    }

    #[test]
    fn signing_buffer_reuse_preserves_senders_across_calldata_sizes() {
        SIGNING_BUFFER.set(Vec::new());
        for (byte, len) in [(1, 512), (2, 1), (3, MAX_SIGNING_BUFFER + 1), (4, 0)] {
            let signer = key(byte);
            let tx = TxLegacy {
                chain_id: Some(CHAIN_ID),
                gas_limit: 100_000,
                input: Bytes::from(vec![byte; len]),
                ..TxLegacy::default()
            };
            let hash = tx.signature_hash();
            let signed = TxEnvelope::Legacy(tx.into_signed(ecdsa(&signer, hash)));
            let (raw, decoded) = roundtrip(signed);
            assert_eq!(decoded.sender, sender_of(&signer));
            assert_eq!(decoded.hash, keccak256(&raw).0);
            let buf = SIGNING_BUFFER.take();
            assert!(buf.is_empty());
            assert!((512..=MAX_SIGNING_BUFFER).contains(&buf.capacity()));
            SIGNING_BUFFER.set(buf);
        }
    }

    #[test]
    fn eip7702() {
        let signer = key(0x04);
        let authorizer = key(0x05);
        let auth = Authorization {
            chain_id: U256::from(CHAIN_ID),
            address: address!("4444444444444444444444444444444444444444"),
            nonce: 1,
        };
        let auth_hash = auth.signature_hash();
        let auth = auth.into_signed(ecdsa(&authorizer, auth_hash));
        let tx = TxEip7702 {
            chain_id: CHAIN_ID,
            nonce: 2,
            gas_limit: 200_000,
            max_fee_per_gas: 10_000_000_000,
            max_priority_fee_per_gas: 100_000_000,
            to: Address::ZERO,
            value: U256::ZERO,
            access_list: AccessList::default(),
            authorization_list: vec![auth],
            input: Bytes::new(),
        };
        let hash = tx.signature_hash();
        let signed = tx.into_signed(ecdsa(&signer, hash));
        let (_raw, decoded) = roundtrip(TxEnvelope::Eip7702(signed));
        assert_eq!(decoded.tx_type(), 4);
        assert_eq!(decoded.sender, sender_of(&signer));
        assert_eq!(decoded.authorization_list().map(|a| a.len()), Some(1));
        assert_eq!(decoded.chain_id(), Some(CHAIN_ID));
    }

    #[test]
    fn blob_transaction_rejected() {
        let tx = TxEip4844 {
            chain_id: CHAIN_ID,
            nonce: 0,
            gas_limit: 21_000,
            max_fee_per_gas: 1_000_000_000,
            max_priority_fee_per_gas: 0,
            to: Address::ZERO,
            value: U256::ZERO,
            access_list: AccessList::default(),
            blob_versioned_hashes: vec![b256!(
                "0111111111111111111111111111111111111111111111111111111111111111"
            )],
            max_fee_per_blob_gas: 1,
            input: Bytes::new(),
        };
        let signed = Signed::new_unchecked(
            TxEip4844Variant::TxEip4844(tx),
            Signature::new(U256::from(1u64), U256::from(1u64), false),
            b256!("0000000000000000000000000000000000000000000000000000000000000000"),
        );
        let mut raw = Vec::new();
        TxEnvelope::Eip4844(signed).encode_2718(&mut raw);
        assert_eq!(decode(&raw).unwrap_err(), TxError::BlobTransaction);
        assert_eq!(recipient(&raw), None);
    }

    #[test]
    fn unprotected_legacy_rejected() {
        let signer = key(0x06);
        let tx = TxLegacy {
            chain_id: None,
            nonce: 0,
            gas_price: 1_000_000_000,
            gas_limit: 21_000,
            to: Address::ZERO.into(),
            value: U256::ZERO,
            input: Bytes::new(),
        };
        let hash = tx.signature_hash();
        let signed = tx.into_signed(ecdsa(&signer, hash));
        let mut raw = Vec::new();
        TxEnvelope::Legacy(signed).encode_2718(&mut raw);
        let decoded = decode(&raw).expect("decode");
        assert!(!decoded.is_protected());
        assert_eq!(decoded.sender, sender_of(&signer));
        assert_eq!(
            check_chain_id(&decoded, CHAIN_ID),
            Err(TxError::UnprotectedLegacy)
        );
    }

    #[test]
    fn legacy_wrong_chain_rejected() {
        let signer = key(0x07);
        let tx = TxLegacy {
            chain_id: Some(1),
            nonce: 0,
            gas_price: 1_000_000_000,
            gas_limit: 21_000,
            to: Address::ZERO.into(),
            value: U256::ZERO,
            input: Bytes::new(),
        };
        let hash = tx.signature_hash();
        let signed = tx.into_signed(ecdsa(&signer, hash));
        let mut raw = Vec::new();
        TxEnvelope::Legacy(signed).encode_2718(&mut raw);
        let decoded = decode(&raw).expect("decode");
        assert!(decoded.is_protected());
        assert_eq!(
            check_chain_id(&decoded, CHAIN_ID),
            Err(TxError::ChainIdMismatch {
                expected: CHAIN_ID,
                actual: 1
            })
        );
    }

    #[test]
    fn eip1559_wrong_chain_rejected() {
        let signer = key(0x08);
        let tx = TxEip1559 {
            chain_id: 1,
            nonce: 0,
            gas_limit: 21_000,
            max_fee_per_gas: 1_000_000_000,
            max_priority_fee_per_gas: 0,
            to: Address::ZERO.into(),
            value: U256::ZERO,
            access_list: AccessList::default(),
            input: Bytes::new(),
        };
        let hash = tx.signature_hash();
        let signed = tx.into_signed(ecdsa(&signer, hash));
        let mut raw = Vec::new();
        TxEnvelope::Eip1559(signed).encode_2718(&mut raw);
        let decoded = decode(&raw).expect("decode");
        assert_eq!(
            check_chain_id(&decoded, CHAIN_ID),
            Err(TxError::ChainIdMismatch {
                expected: CHAIN_ID,
                actual: 1
            })
        );
    }

    #[test]
    fn high_s_rejected() {
        let signer = key(0x09);
        let tx = TxEip1559 {
            chain_id: CHAIN_ID,
            nonce: 0,
            gas_limit: 21_000,
            max_fee_per_gas: 1_000_000_000,
            max_priority_fee_per_gas: 0,
            to: Address::ZERO.into(),
            value: U256::ZERO,
            access_list: AccessList::default(),
            input: Bytes::new(),
        };
        let hash = tx.signature_hash();
        let sig = ecdsa(&signer, hash);
        // k256 always produces a low-s signature; mirror it across the
        // secp256k1 group order to get the EIP-2-invalid high-s form.
        let order = U256::from_be_bytes(alloy_primitives::hex!(
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141"
        ));
        let high = Signature::new(sig.r(), order - sig.s(), !sig.v());
        let signed = tx.into_signed(high);
        let mut raw = Vec::new();
        TxEnvelope::Eip1559(signed).encode_2718(&mut raw);
        assert!(matches!(decode(&raw), Err(TxError::Signature(_))));
    }

    #[test]
    fn trailing_bytes_rejected() {
        let signer = key(0x0a);
        let tx = TxEip1559 {
            chain_id: CHAIN_ID,
            nonce: 0,
            gas_limit: 21_000,
            max_fee_per_gas: 1_000_000_000,
            max_priority_fee_per_gas: 0,
            to: Address::ZERO.into(),
            value: U256::ZERO,
            access_list: AccessList::default(),
            input: Bytes::new(),
        };
        let hash = tx.signature_hash();
        let signed = tx.into_signed(ecdsa(&signer, hash));
        let mut raw = Vec::new();
        TxEnvelope::Eip1559(signed).encode_2718(&mut raw);
        assert_eq!(recipient(&raw), Some([0; 20]));
        raw.push(0);
        assert!(matches!(decode(&raw), Err(TxError::Rlp(_))));
        assert_eq!(recipient(&raw), None);
    }

    #[test]
    fn signed_keeps_the_bytes_it_decoded() {
        let signer = key(0x01);
        let tx = TxLegacy {
            chain_id: Some(CHAIN_ID),
            gas_limit: 21_000,
            ..TxLegacy::default()
        };
        let hash = tx.signature_hash();
        let (raw, decoded) = roundtrip(TxEnvelope::Legacy(tx.into_signed(ecdsa(&signer, hash))));
        let signed = crate::Signed::decode(raw.clone()).expect("decode");
        assert_eq!(signed.raw(), &raw[..]);
        assert_eq!(signed.tx().hash, decoded.hash);
        assert_eq!(signed.tx().sender, sender_of(&signer));
        assert_eq!(signed.into_parts().0, raw);
        let (back, e) = crate::Signed::decode(vec![0xc0]).unwrap_err();
        assert_eq!(back, [0xc0]);
        assert!(matches!(e, TxError::Rlp(_)));
    }

    #[test]
    fn malformed_rejected() {
        assert!(matches!(decode(&[0x06, 0x01]), Err(TxError::Rlp(_))));
        assert!(matches!(decode(&[0xc0]), Err(TxError::Rlp(_))));
        assert_eq!(recipient(&[0xc0]), None);
    }

    #[test]
    fn no_recipient_in_bytes_framed_wrongly_up_to_it() {
        let to = [7; 20];
        // A legacy transaction's nonce, gas price and gas limit, then `to`.
        let framed = |fields: &[u8]| [&[0xc0 + fields.len() as u8][..], fields].concat();
        let fields = [&[1, 2, 3, 0x94][..], &to].concat();
        assert_eq!(recipient(&framed(&fields)), Some(to));
        let typed = [&[2][..], &framed(&[&[1, 1][..], &fields].concat())].concat();
        assert_eq!(recipient(&typed), Some(to));
        for (raw, why) in [
            (vec![], "empty"),
            (vec![2], "a type alone"),
            (vec![5, 0xc0], "an unknown type"),
            (vec![0x80], "a string for the list"),
            (vec![0xf8], "a list without its length"),
            (vec![0xf9, 0x01], "a list with half its length"),
            (vec![0xf8, 0x40, 1, 2, 3], "a list longer than the bytes"),
            (framed(&[1, 2]), "too few fields"),
            (framed(&[1, 2, 3]), "no destination"),
            (framed(&[1, 2, 0xb8]), "a field without its length"),
            (framed(&[1, 2, 0x82, 0]), "a field longer than the list"),
            (
                framed(&[&[1, 0xc0, 3, 0x94][..], &to].concat()),
                "a list for a field",
            ),
            (
                framed(&[&[1, 2, 3, 0xd4][..], &to].concat()),
                "a list for the destination",
            ),
            (
                framed(&[&[1, 2, 3, 0x93][..], &to[1..]].concat()),
                "a short destination",
            ),
            ([framed(&fields), vec![0]].concat(), "bytes after the list"),
        ] {
            assert_eq!(recipient(&raw), None, "{why}");
        }
    }

    #[test]
    #[cfg(feature = "pq")]
    fn a_decoded_sip5_transaction_keeps_its_surcharge() {
        // The first transaction of a batch carries an SLH-DSA signature.
        let tx = axion_pq_auth::tx::PqAuthTx {
            hash_id: axion_pq_auth::tx::KECCAK_256,
            leaves: Bytes::from(vec![0; 64]),
            relay: None,
            fees: axion_pq_auth::tx::Fees {
                chain_id: CHAIN_ID,
                nonce: 1,
                max_priority_fee_per_gas: 1,
                max_fee_per_gas: 1,
                gas_limit: 3_000_000,
            },
            to: TxKind::Call(Address::ZERO),
            value: U256::ZERO,
            data: Bytes::new(),
            access_list: AccessList::default(),
            authorization_list: Vec::new(),
            sender: Address::repeat_byte(7),
            alg_id: axion_pq_auth::SLH_DSA_SHAKE_192F,
            batch: Some(axion_pq_auth::tx::Batch {
                first_nonce: 1,
                count: 2,
            }),
            classical_signature: Bytes::new(),
            pq_signature: Bytes::from(vec![
                0;
                axion_pq_auth::lengths(
                    axion_pq_auth::SLH_DSA_SHAKE_192F
                )
                .unwrap()
                .1
            ]),
        };
        let decoded = decode(&tx.encode()).unwrap();
        assert_eq!(decoded.access_list().map(|list| list.len()), Some(0));
        assert_eq!(decoded.surcharge(), tx.surcharge());
    }

    #[test]
    fn counts_recoveries_on_their_path() {
        let signer = key(0x09);
        let tx = TxLegacy {
            chain_id: Some(CHAIN_ID),
            gas_price: 1,
            gas_limit: 21_000,
            ..TxLegacy::default()
        };
        let hash = tx.signature_hash();
        let (raw, decoded) = roundtrip(TxEnvelope::Legacy(tx.into_signed(ecdsa(&signer, hash))));
        let block = &RECOVERED[Path::Block as usize];
        let (count, nanos) = (block.count.load(Relaxed), block.nanos.load(Relaxed));
        decode_with(&raw, Path::Block, |_| None).expect("decode");
        assert_eq!(block.count.load(Relaxed), count + 1);
        assert!(block.nanos.load(Relaxed) > nanos);
        decode_with(&raw, Path::Block, |_| Some(decoded.sender)).expect("decode");
        assert_eq!(block.count.load(Relaxed), count + 1);
    }
}
