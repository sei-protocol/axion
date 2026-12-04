//! Decodes raw EIP-2718 Ethereum transactions and recovers their senders for
//! the Giga node executor (chapter 03 §3.1).

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::Instant;

use alloy_consensus::{
    transaction::SignerRecoverable, Signed as SignedTx, Transaction, TxEip1559, TxEnvelope,
};
use alloy_eips::{eip2718::Decodable2718, eip2930::AccessList, eip7702::SignedAuthorization};
use alloy_primitives::{keccak256, Address, Bytes, Signature, TxKind, B256, U256};
use seth_pq::mac::{MacSetupTx, MacTx, MAC_SETUP_TX_TYPE, MAC_TX_TYPE};
use seth_pq::registry::REGISTRY;
use seth_pq::session::{
    self, Commit, Reveal, SESSION_BODY_TX_TYPE, SESSION_COMMIT_TX_TYPE, SESSION_REVEAL_TX_TYPE,
};
use seth_pq::sip5::{
    CreatePqAccountTx, Fees, PqAuthTx, Reject, SetPqKeyTx, CREATE_PQ_ACCOUNT_TX_TYPE,
    PQ_AUTH_TX_TYPE, SET_PQ_KEY_TX_TYPE,
};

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
        }
    }
}

impl std::error::Error for TxError {}

/// What authorizes a transaction.
#[derive(Debug, Clone)]
pub enum Auth {
    /// The secp256k1 signature its sender was recovered from.
    Classical,
    /// SIP-5 `PQAuthTx`: the signatures of its sender's binding.
    Pq(Box<PqAuthTx>),
    /// SIP-5 `SetPQKeyTx`, paid by its sender.
    SetKey(Box<SetPqKeyTx>),
    /// SIP-5 `CreatePQAccountTx`, paid by its sender.
    Create(Box<CreatePqAccountTx>),
    /// The setup of its sender's MAC keys.
    MacSetup(Box<MacSetupTx>),
    /// The validators that checked its sender's tags.
    Mac(Box<MacTx>),
    /// A session commitment, which executes nothing.
    Commit(Box<Commit>),
    /// A session reveal: the executor runs the bodies it reveals instead.
    Reveal(Box<Reveal>),
    /// A body a session reveal ran, of the session and sequence number given.
    Session(u32, u32),
}

/// A decoded transaction with its hash and sender.
#[derive(Debug, Clone)]
pub struct DecodedTx {
    /// keccak256 of the raw EIP-2718 bytes; of a MAC transaction, of those
    /// without its tags.
    pub hash: [u8; 32],
    /// The recovered signer address; of a SIP-5 or MAC transaction the
    /// sender or payer it names, which the executor authorizes.
    pub sender: [u8; 20],
    /// The decoded envelope; of a SIP-5 or MAC transaction the EIP-1559
    /// transaction it executes as.
    pub tx: TxEnvelope,
    pub auth: Auth,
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

/// [`decode`], taking the sender from `known` by transaction hash instead
/// of recovering it when `known` has one. A sender `known` returns must be
/// the one recovered from the transaction with that hash.
pub fn decode_with(
    raw: &[u8],
    path: Path,
    known: impl FnOnce(&[u8; 32]) -> Option<[u8; 20]>,
) -> Result<DecodedTx, TxError> {
    if let Some(tx) = decode_pq(raw) {
        return tx;
    }
    let envelope = envelope(raw)?;
    let hash = envelope.tx_hash().0;
    let sender = match known(&hash) {
        Some(sender) => sender,
        None => {
            let started = Instant::now();
            let sender = envelope.recover_signer();
            let recovered = &RECOVERED[path as usize];
            recovered.count.fetch_add(1, Relaxed);
            let nanos = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
            recovered.nanos.fetch_add(nanos, Relaxed);
            sender
                .map_err(|e| TxError::Signature(e.to_string()))?
                .into_array()
        }
    };
    Ok(DecodedTx {
        hash,
        sender,
        tx: envelope,
        auth: Auth::Classical,
    })
}

/// Whether `raw` has the type byte of a SIP-5 or MAC transaction.
pub fn is_pq(raw: &[u8]) -> bool {
    matches!(raw.first(), Some(PQ_AUTH_TX_TYPE..=SESSION_BODY_TX_TYPE))
}

/// Decodes a SIP-5 or MAC transaction, `None` for any other type. It checks
/// the encoding only: the executor checks signatures against the state.
fn decode_pq(raw: &[u8]) -> Option<Result<DecodedTx, TxError>> {
    let (&ty, body) = raw.split_first()?;
    let malformed = |_| TxError::Rlp(format!("malformed type {ty:#04x} transaction"));
    // What the transaction executes as: its fees, sender, destination,
    // value, calldata and access list.
    type Parts = (Fees, Address, TxKind, U256, Bytes, AccessList);
    let registry = |fees, payer| {
        (
            fees,
            payer,
            REGISTRY.into(),
            U256::ZERO,
            Bytes::new(),
            AccessList::default(),
        )
    };
    let decoded: Result<(Parts, Auth, B256), TxError> = match ty {
        PQ_AUTH_TX_TYPE => PqAuthTx::decode(body).map_err(malformed).map(|tx| {
            let parts = (
                tx.fees,
                tx.sender,
                tx.to,
                tx.value,
                tx.data.clone(),
                tx.access_list.clone(),
            );
            (parts, Auth::Pq(Box::new(tx)), keccak256(raw))
        }),
        SET_PQ_KEY_TX_TYPE => SetPqKeyTx::decode(body).map_err(malformed).map(|tx| {
            (
                registry(tx.fees, tx.payer),
                Auth::SetKey(Box::new(tx)),
                keccak256(raw),
            )
        }),
        // The executor sends the value to the address it assigns.
        CREATE_PQ_ACCOUNT_TX_TYPE => CreatePqAccountTx::decode(body)
            .map_err(malformed)
            .map(|tx| {
                (
                    registry(tx.fees, tx.payer),
                    Auth::Create(Box::new(tx)),
                    keccak256(raw),
                )
            }),
        MAC_SETUP_TX_TYPE => MacSetupTx::decode(body).map_err(malformed).map(|tx| {
            (
                registry(tx.fees, tx.address),
                Auth::MacSetup(Box::new(tx)),
                keccak256(raw),
            )
        }),
        MAC_TX_TYPE => MacTx::decode(body).map_err(malformed).map(|tx| {
            let parts = (
                tx.fees,
                tx.sender,
                tx.to,
                tx.value,
                tx.data.clone(),
                tx.access_list.clone(),
            );
            let hash = tx.transcript();
            (parts, Auth::Mac(Box::new(tx)), hash)
        }),
        // Neither pays nor runs: the executor takes them out of the block.
        SESSION_COMMIT_TX_TYPE => Commit::decode(body)
            .map_err(|_| malformed(Reject::Malformed))
            .map(|tx| {
                let parts = registry(Fees::default(), tx.sender);
                (parts, Auth::Commit(Box::new(tx)), keccak256(raw))
            }),
        SESSION_REVEAL_TX_TYPE => Reveal::decode(body)
            .map_err(|_| malformed(Reject::Malformed))
            .map(|tx| {
                let parts = registry(Fees::default(), tx.sender);
                (parts, Auth::Reveal(Box::new(tx)), keccak256(raw))
            }),
        SESSION_BODY_TX_TYPE => session::executed_parts(body)
            .ok_or(Reject::Malformed)
            .map_err(malformed)
            .map(|(sender, sid, seq, tx)| {
                let parts = (tx.fees, sender, tx.to, tx.value, tx.data, tx.access_list);
                (parts, Auth::Session(sid, seq), keccak256(raw))
            }),
        _ => return None,
    };
    Some(decoded.map(
        |((fees, sender, to, value, input, access_list), auth, hash)| {
            let tx = TxEip1559 {
                chain_id: fees.chain_id,
                nonce: fees.nonce,
                gas_limit: fees.gas_limit,
                max_fee_per_gas: fees.max_fee_per_gas,
                max_priority_fee_per_gas: fees.max_priority_fee_per_gas,
                to,
                value,
                access_list,
                input,
            };
            // The envelope's signature is never read: `auth` authorizes.
            let unsigned = Signature::new(U256::ZERO, U256::ZERO, false);
            DecodedTx {
                hash: hash.0,
                sender: sender.into_array(),
                tx: TxEnvelope::Eip1559(SignedTx::new_unchecked(tx, unsigned, hash)),
                auth,
            }
        },
    ))
}

/// Sets where and how much a `CreatePQAccountTx` transfers once the executor
/// has assigned its address.
pub fn fund_created(tx: &mut DecodedTx, created: Address) {
    let (Auth::Create(create), TxEnvelope::Eip1559(signed)) = (&tx.auth, &tx.tx) else {
        return;
    };
    let mut inner = signed.tx().clone();
    (inner.to, inner.value) = (created.into(), create.initial_value);
    tx.tx = TxEnvelope::Eip1559(SignedTx::new_unchecked(
        inner,
        *signed.signature(),
        *signed.hash(),
    ));
}

/// The destination of the EIP-2718 transaction `raw`, `None` for a contract
/// creation, malformed bytes or a blob transaction. Unlike [`decode_with`], it
/// neither hashes nor recovers the transaction, most of what decoding costs.
pub fn recipient(raw: &[u8]) -> Option<[u8; 20]> {
    if let Some(tx) = decode_pq(raw) {
        return tx.ok()?.to();
    }
    envelope(raw).ok()?.to().map(|address| address.into_array())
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
/// fn forge(raw: Vec<u8>, tx: seth_evm_tx::DecodedTx) -> seth_evm_tx::Signed {
///     seth_evm_tx::Signed { raw, tx }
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
    /// Whether the transaction is replay protected: false only for a legacy
    /// transaction whose chain id is `None` or `0`; true for every typed
    /// transaction.
    pub fn is_protected(&self) -> bool {
        match &self.tx {
            TxEnvelope::Legacy(signed) => !matches!(signed.tx().chain_id, None | Some(0)),
            _ => true,
        }
    }

    /// The EIP-2718 transaction type byte it executes as (0 for legacy).
    pub fn tx_type(&self) -> u8 {
        self.tx.tx_type() as u8
    }

    /// The EIP-2718 transaction type byte it was submitted with.
    pub fn wire_type(&self) -> u8 {
        match &self.auth {
            Auth::Classical => self.tx_type(),
            Auth::Pq(_) => PQ_AUTH_TX_TYPE,
            Auth::SetKey(_) => SET_PQ_KEY_TX_TYPE,
            Auth::Create(_) => CREATE_PQ_ACCOUNT_TX_TYPE,
            Auth::MacSetup(_) => MAC_SETUP_TX_TYPE,
            Auth::Mac(_) => MAC_TX_TYPE,
            Auth::Commit(_) => SESSION_COMMIT_TX_TYPE,
            Auth::Reveal(_) => SESSION_REVEAL_TX_TYPE,
            Auth::Session(..) => SESSION_BODY_TX_TYPE,
        }
    }

    /// The transaction nonce.
    pub fn nonce(&self) -> u64 {
        self.tx.nonce()
    }

    /// The gas limit.
    pub fn gas_limit(&self) -> u64 {
        self.tx.gas_limit()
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

    const CHAIN_ID: u64 = 1329;

    fn key(byte: u8) -> SigningKey {
        SigningKey::from_slice(&[byte; 32]).expect("key")
    }

    fn ecdsa(key: &SigningKey, hash: alloy_primitives::B256) -> Signature {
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
        seth_crypto::evm_address(&uncompressed)
    }

    fn roundtrip(envelope: TxEnvelope) -> (Vec<u8>, DecodedTx) {
        let mut raw = Vec::new();
        envelope.encode_2718(&mut raw);
        let decoded = decode(&raw).expect("decode");
        (raw, decoded)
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
