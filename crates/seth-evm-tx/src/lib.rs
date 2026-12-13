//! Decodes raw EIP-2718 Ethereum transactions and recovers their senders for
//! the Giga node executor (chapter 03 §3.1).

use std::borrow::Borrow;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::Arc;
use std::time::Instant;

use alloy_consensus::{
    transaction::SignerRecoverable, Signed as SignedTx, Transaction, TxEip1559, TxEip7702,
    TxEnvelope,
};
use alloy_eips::{
    eip2718::Decodable2718,
    eip2930::AccessList,
    eip7702::{Authorization as Eip7702Authorization, SignedAuthorization},
};
use alloy_primitives::{keccak256, Address, Bytes, Signature, TxKind, B256, U256};
use once_cell::sync::OnceCell;
use seth_sip5::{
    auth,
    mode::Mode,
    state::{Binding, Params},
    tx::{Authorization, PqAuthTx, PqTuple, Tx as PqTx},
    REGISTRY,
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

/// A decoded Ethereum transaction with its hash and recovered sender.
#[derive(Debug, Clone)]
pub struct DecodedTx {
    /// keccak256 of the raw EIP-2718 bytes.
    pub hash: [u8; 32],
    /// The recovered signer address.
    pub sender: [u8; 20],
    /// The decoded envelope. For a SIP-5 transaction it is the EIP-1559
    /// transaction that the engines run in its place, see [`stand_in`].
    pub tx: TxEnvelope,
    /// The SIP-5 transaction, whose signatures are not yet verified:
    /// that needs the sender's binding.
    pub pq: Option<Box<PqTx>>,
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
    if is_pq(raw) {
        let pq = PqTx::decode(raw).map_err(|e| TxError::Rlp(e.to_string()))?;
        let hash = keccak256(raw);
        return Ok(DecodedTx {
            hash: hash.0,
            sender: pq.origin().into_array(),
            tx: stand_in(&pq, raw, hash),
            pq: Some(Box::new(pq)),
        });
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
        pq: None,
    })
}

/// Whether SIP-5 lets `tx` originate at `height` under `params`, reading
/// the registry through `slot`: its sender's mode permits the signatures
/// it carries and each verifies. `Ok(Ok(n))` permits it with `n`
/// authentication bytes; `Ok(Err(why))` refuses. An EIP-7702 tuple is part
/// of the transaction that carries it: one whose authority's mode refuses
/// it, or whose signature under a binding does not verify, refuses the
/// transaction whole.
pub fn authorize<E>(
    tx: &DecodedTx,
    params: &Params,
    height: u64,
    mut slot: impl FnMut(U256) -> Result<U256, E>,
) -> Result<Result<u64, &'static str>, E> {
    let checked = match check(tx, params, height, &mut slot)? {
        Ok(checked) => checked,
        Err(why) => return Ok(Err(why)),
    };
    Ok(checked
        .verify(params, height, slot)?
        .map(|()| checked.auth_bytes()))
}

/// The first half of [`authorize`]: every check that verifies no signature.
/// A block counts the authentication bytes of what passes, and only then
/// has [`Checked::verify`] do the rest.
pub fn check<'a, E>(
    tx: &'a DecodedTx,
    params: &Params,
    height: u64,
    mut slot: impl FnMut(U256) -> Result<U256, E>,
) -> Result<Result<Checked<'a>, &'static str>, E> {
    let origin = Address::from(tx.sender);
    let binding = Binding::read(origin, &mut slot)?;
    let mode = Mode::at(params, binding.as_ref(), height);
    let Some(pq) = tx.pq.as_deref() else {
        if !mode.permits_legacy() {
            return Ok(Err("the sender's mode refuses a classical signature"));
        }
        for tuple in tx.authorization_list().unwrap_or_default() {
            let Ok(authority) = tuple.recover_authority() else {
                continue;
            };
            let binding = Binding::read(authority, &mut slot)?;
            if !Mode::at(params, binding.as_ref(), height).permits_legacy() {
                return Ok(Err("an authority's mode refuses a classical tuple"));
            }
        }
        return Ok(Ok(Checked {
            origin,
            binding,
            mode,
            signed: None,
            tuples: Vec::new(),
            auth_bytes: 0,
        }));
    };
    if height < params.h_reg {
        return Ok(Err("SIP-5 transaction before H_reg"));
    }
    if pq.hash_id() != seth_sip5::tx::KECCAK_256 {
        return Ok(Err("unsupported message hash"));
    }
    let (alg, message, classical, signature) = match pq {
        PqTx::Auth(tx) if tx.relay.is_some() => {
            return Ok(Err("relayed transactions are not active"));
        }
        PqTx::Auth(tx) if tx.batch.is_some() => {
            return Ok(Err("batched transaction outside its whole batch"));
        }
        PqTx::Auth(tx) => (
            tx.alg_id,
            tx.message(),
            &tx.classical_signature,
            &tx.pq_signature,
        ),
        PqTx::SetKey(tx) => (
            tx.payer_alg_id,
            tx.message(),
            &tx.payer_classical_signature,
            &tx.payer_pq_signature,
        ),
        PqTx::Create(tx) => (
            tx.payer_alg_id,
            tx.message(),
            &tx.payer_classical_signature,
            &tx.payer_pq_signature,
        ),
    };
    let signed = Signed5 {
        alg,
        message,
        classical,
        signature,
        // Only a `PQAuthTx` carries one signer's signatures and no others.
        tx: matches!(pq, PqTx::Auth(_)).then_some(B256::from(tx.hash)),
    };
    let mut checked = match signed.checked(origin, binding, mode, pq.auth_bytes()) {
        Ok(checked) => checked,
        Err(why) => return Ok(Err(why)),
    };
    if let PqTx::Auth(auth) = pq {
        match member_checks(auth, params, height, &mut slot)? {
            Ok(member) => checked.tuples.extend(member.tuples),
            Err(why) => return Ok(Err(why)),
        }
    }
    Ok(Ok(checked))
}

/// An authorization its authority's bound key signs, which passed every
/// check that verifies no signature.
enum Tuple<'a> {
    Pq(&'a PqTuple, Binding),
    Classical(&'a SignedAuthorization),
}

const CLASSICAL_TUPLE: &str = "an authority's mode refuses a classical tuple";
const PQ_TUPLE: &str = "an authority's mode refuses a post-quantum tuple";
const TUPLE_SIGNATURE: &str = "an authorization's signature does not verify";

/// Several leaders can refer to the same member. Prepare its fields only once.
#[derive(Clone)]
struct Member<'a> {
    auth_bytes: u64,
    tuples: Option<Arc<MemberTuples<'a>>>,
}

/// One member in one cut. Only an authorized signer starts these checks.
/// A failed state read aborts the cut and is not a signature verdict.
#[derive(Default)]
struct MemberTuples<'a> {
    entries: Vec<Tuple<'a>>,
    verdict: OnceCell<Result<(), &'static str>>,
}

fn member_checks<'a, E>(
    tx: &'a PqAuthTx,
    params: &Params,
    height: u64,
    mut slot: impl FnMut(U256) -> Result<U256, E>,
) -> Result<Result<Member<'a>, &'static str>, E> {
    let mut signed = Vec::new();
    for entry in &tx.authorization_list {
        match entry {
            Authorization::Classical(tuple) => {
                signed.push(Tuple::Classical(tuple));
            }
            Authorization::Pq(tuple) => {
                // The transaction's chain is the network's: zero, which
                // EIP-7702 takes for any chain, is not.
                if tuple.chain_id == 0 || tuple.chain_id != tx.fees.chain_id {
                    return Ok(Err("an authorization for another chain"));
                }
                let binding = Binding::read(tuple.authority, &mut slot)?;
                let mode = Mode::at(params, binding.as_ref(), height);
                let Some(binding) = binding.filter(|_| mode.permits_pq_tuple()) else {
                    return Ok(Err(PQ_TUPLE));
                };
                if tuple.alg_id != binding.alg {
                    return Ok(Err("an authorization's algorithm is not the binding's"));
                }
                signed.push(Tuple::Pq(tuple, binding));
            }
        }
    }
    Ok(Ok(Member {
        auth_bytes: tx.auth_bytes(),
        tuples: (!signed.is_empty()).then(|| {
            Arc::new(MemberTuples {
                entries: signed,
                verdict: OnceCell::new(),
            })
        }),
    }))
}

/// What an origin signed in a SIP-5 transaction, or in a batch of them.
struct Signed5<'a> {
    alg: u8,
    message: B256,
    classical: &'a [u8],
    signature: &'a [u8],
    tx: Option<B256>,
}

impl<'a> Signed5<'a> {
    /// Whether `origin`, bound to `binding` and in `mode`, may sign with
    /// this algorithm and this set of signatures at all.
    fn checked(
        self,
        origin: Address,
        binding: Option<Binding>,
        mode: Mode,
        auth_bytes: u64,
    ) -> Result<Checked<'a>, &'static str> {
        if self.alg != binding.map_or(0, |b| b.alg) {
            return Err("algorithm is not the binding's");
        }
        if !mode.permits_authorization(!self.classical.is_empty(), !self.signature.is_empty()) {
            return Err(UNSIGNED);
        }
        Ok(Checked {
            origin,
            binding,
            mode,
            signed: Some(self),
            tuples: Vec::new(),
            auth_bytes,
        })
    }
}

const UNSIGNED: &str = "signatures do not authorize the sender in its mode";

/// A transaction, or a whole batch of them, that [`check`] or
/// [`check_batch`] passed.
pub struct Checked<'a> {
    origin: Address,
    binding: Option<Binding>,
    mode: Mode,
    /// `None` for a classical transaction, which the decoder verified.
    signed: Option<Signed5<'a>>,
    tuples: Vec<Arc<MemberTuples<'a>>>,
    auth_bytes: u64,
}

impl Checked<'_> {
    /// The authentication bytes [`verify`](Self::verify) reads: none for a
    /// classical transaction.
    pub fn auth_bytes(&self) -> u64 {
        self.auth_bytes
    }

    /// Whether every signature verifies, reading the origin's key through
    /// `slot`. Use the same block-start registry and height as in [`check`].
    pub fn verify<E>(
        &self,
        params: &Params,
        height: u64,
        mut slot: impl FnMut(U256) -> Result<U256, E>,
    ) -> Result<Result<(), &'static str>, E> {
        let Some(signed) = &self.signed else {
            return Ok(Ok(()));
        };
        let key = match &self.binding {
            Some(binding) if !signed.signature.is_empty() => binding.key(self.origin, &mut slot)?,
            _ => None,
        };
        let bound = self
            .binding
            .as_ref()
            .zip(key.as_ref().map(|key| key.as_slice()));
        let authorized = auth::authorized(
            self.mode,
            bound,
            self.origin,
            &signed.message,
            signed.classical,
            signed.signature,
            signed.tx.as_ref(),
        );
        if !authorized {
            return Ok(Err(UNSIGNED));
        }
        for member in &self.tuples {
            if let Err(why) = member.verify(params, height, &mut slot)? {
                return Ok(Err(why));
            }
        }
        Ok(Ok(()))
    }
}

impl MemberTuples<'_> {
    fn verify<E>(
        &self,
        params: &Params,
        height: u64,
        slot: impl FnMut(U256) -> Result<U256, E>,
    ) -> Result<Result<(), &'static str>, E> {
        self.verdict
            .get_or_try_init(|| self.check(params, height, slot))
            .copied()
    }

    fn check<E>(
        &self,
        params: &Params,
        height: u64,
        mut slot: impl FnMut(U256) -> Result<U256, E>,
    ) -> Result<Result<(), &'static str>, E> {
        for entry in &self.entries {
            let (tuple, binding) = match entry {
                Tuple::Pq(tuple, binding) => (tuple, binding),
                Tuple::Classical(tuple) => {
                    let Ok(authority) = tuple.recover_authority() else {
                        continue;
                    };
                    let binding = Binding::read(authority, &mut slot)?;
                    if !Mode::at(params, binding.as_ref(), height).permits_legacy() {
                        return Ok(Err(CLASSICAL_TUPLE));
                    }
                    continue;
                }
            };
            let key = binding.key(tuple.authority, &mut slot)?;
            let verifies = key.is_some_and(|key| {
                auth::verify(binding.alg, &key, &tuple.message(), &tuple.pq_signature)
            });
            if !verifies {
                return Ok(Err(TUPLE_SIGNATURE));
            }
        }
        Ok(Ok(()))
    }
}

/// Why a batch below the height that authorizes batches is refused.
pub const BEFORE_BATCHES: &str = "a batch before batches are authorized";

/// Whether a batch is authorized at `height`: from `h_batch` on, and never
/// on a chain that sets none.
pub fn batches_at(h_batch: Option<u64>, height: u64) -> bool {
    h_batch.is_some_and(|h_batch| height >= h_batch)
}

/// The first nonce of the batch `tx` belongs to, if it belongs to one.
pub fn batch_of(tx: &DecodedTx) -> Option<u64> {
    match tx.pq.as_deref() {
        Some(PqTx::Auth(auth)) => Some(auth.batch?.first_nonce),
        _ => None,
    }
}

/// The unsigned fields of a batch member include the full batch identity.
pub fn batch_member(tx: &DecodedTx) -> Option<&PqAuthTx> {
    match tx.pq.as_deref() {
        Some(PqTx::Auth(auth)) if auth.batch.is_some() => Some(auth),
        _ => None,
    }
}

/// How many transactions at the start of `txs` are one whole batch: its
/// first transaction and every one after it, in nonce order. Zero when
/// `txs` starts with anything else, an incomplete batch included.
pub fn batch_len<T: Borrow<DecodedTx>>(txs: &[T]) -> usize {
    let auth = |tx: &DecodedTx| match tx.pq.as_deref() {
        Some(PqTx::Auth(auth)) => Some((auth.sender, auth.alg_id, auth.batch?, auth.fees.nonce)),
        _ => None,
    };
    let auth = |tx: &T| auth(tx.borrow());
    let Some((sender, alg, batch, nonce)) = txs.first().and_then(auth) else {
        return 0;
    };
    let count = usize::from(batch.count);
    let whole = nonce == batch.first_nonce
        && txs.len() >= count
        && (1..count)
            .all(|i| auth(&txs[i]) == Some((sender, alg, batch, batch.first_nonce + i as u64)));
    if whole {
        count
    } else {
        0
    }
}

/// [`authorize`] for the whole batch `txs`, of [`batch_len`] transactions in
/// nonce order:
/// the one signature its first transaction carries covers them all, so they
/// are permitted or refused together. `Ok(Ok(n))` counts the `n`
/// authentication bytes of all of them.
pub fn authorize_batch<E, T: Borrow<DecodedTx>>(
    txs: &[T],
    params: &Params,
    height: u64,
    mut slot: impl FnMut(U256) -> Result<U256, E>,
) -> Result<Result<u64, &'static str>, E> {
    let checked = match check_batch(txs, params, height, &mut slot, None)? {
        Ok(checked) => checked,
        Err(why) => return Ok(Err(why)),
    };
    Ok(checked
        .verify(params, height, slot)?
        .map(|()| checked.auth_bytes()))
}

/// Index of the followers in one cut, after deduplication. The member
/// message includes the batch identity and nonce, but not any signatures.
pub struct Followers<'a> {
    txs: &'a [DecodedTx],
    by_message: std::collections::HashMap<B256, (usize, Result<Member<'a>, &'static str>)>,
}

impl<'a> Followers<'a> {
    pub fn new<E>(
        txs: &'a [DecodedTx],
        params: &Params,
        height: u64,
        mut slot: impl FnMut(U256) -> Result<U256, E>,
    ) -> Result<Self, E> {
        let mut by_message = std::collections::HashMap::new();
        for (i, tx) in txs.iter().enumerate() {
            if let Some(auth) =
                batch_member(tx).filter(|a| !a.leads() && a.hash_id == seth_sip5::tx::KECCAK_256)
            {
                let checks = member_checks(auth, params, height, &mut slot)?;
                by_message.entry(auth.message()).or_insert((i, checks));
            }
        }
        Ok(Self { txs, by_message })
    }

    pub fn indices<'b>(&'b self, lead: &'b PqAuthTx) -> impl Iterator<Item = usize> + 'b {
        lead.leaves
            .as_chunks::<32>()
            .0
            .iter()
            .skip(1)
            .map_while(|leaf| self.by_message.get(&B256::from(*leaf)).map(|(i, _)| *i))
    }

    pub fn check<E>(
        &self,
        txs: &'a [&'a DecodedTx],
        params: &Params,
        height: u64,
        slot: impl FnMut(U256) -> Result<U256, E>,
    ) -> Result<Result<Checked<'a>, &'static str>, E> {
        check_batch(txs, params, height, slot, Some(self))
    }
}

fn check_batch<'a, E, T: Borrow<DecodedTx>>(
    txs: &'a [T],
    params: &Params,
    height: u64,
    mut slot: impl FnMut(U256) -> Result<U256, E>,
    followers: Option<&Followers<'a>>,
) -> Result<Result<Checked<'a>, &'static str>, E> {
    let auths = txs.iter().map(|tx| match tx.borrow().pq.as_deref() {
        Some(PqTx::Auth(auth)) => Some(auth),
        _ => None,
    });
    let Some(auths) = auths.collect::<Option<Vec<_>>>() else {
        return Ok(Err("not a batch"));
    };
    if txs.is_empty() || batch_len(txs) != txs.len() {
        return Ok(Err("not a whole batch"));
    }
    if height < params.h_reg {
        return Ok(Err("SIP-5 transaction before H_reg"));
    }
    let (lead, origin) = (auths[0], auths[0].sender);
    if auths
        .iter()
        .any(|auth| auth.hash_id != seth_sip5::tx::KECCAK_256)
    {
        return Ok(Err("unsupported message hash"));
    }
    let binding = Binding::read(origin, &mut slot)?;
    let mode = Mode::at(params, binding.as_ref(), height);
    let (words, tail) = lead.leaves.as_chunks::<32>();
    if !tail.is_empty() || words.len() != auths.len() {
        return Ok(Err("batch leaves do not match"));
    }
    let mut tuples = Vec::new();
    let mut auth_bytes = 0;
    for (i, auth) in auths.iter().enumerate() {
        let leaf = B256::from(words[i]);
        let checks = if let Some(members) = followers.filter(|_| i != 0) {
            let Some((index, checks)) = members.by_message.get(&leaf) else {
                return Ok(Err("missing batch member"));
            };
            if txs[i].borrow().hash != members.txs[*index].hash {
                return Ok(Err("batch leaves do not match"));
            }
            checks.clone()
        } else {
            if auth.message() != leaf {
                return Ok(Err("batch leaves do not match"));
            }
            member_checks(auth, params, height, &mut slot)?
        };
        let member = match checks {
            Ok(member) => member,
            Err(why) => return Ok(Err(why)),
        };
        auth_bytes += member.auth_bytes;
        tuples.extend(member.tuples);
    }
    let leaves: Vec<_> = words.iter().copied().map(B256::from).collect();
    let Some(message) = seth_sip5::tx::batch_message(lead, &leaves) else {
        return Ok(Err("not a batch"));
    };
    let signed = Signed5 {
        alg: lead.alg_id,
        message,
        classical: &lead.classical_signature,
        signature: &lead.pq_signature,
        tx: Some(B256::from(txs[0].borrow().hash)),
    };
    let mut checked = match signed.checked(origin, binding, mode, auth_bytes) {
        Ok(checked) => checked,
        Err(why) => return Ok(Err(why)),
    };
    checked.tuples = tuples;
    Ok(Ok(checked))
}

fn is_pq(raw: &[u8]) -> bool {
    matches!(
        raw.first(),
        Some(
            &(seth_sip5::PQ_AUTH_TX_TYPE
                ..=seth_sip5::PQ_BATCH_TX_TYPE | seth_sip5::PQ_RELAY_TX_TYPE)
        )
    )
}

/// The EIP-1559 transaction the engines run for the SIP-5 transaction `pq`
/// with bytes `raw`, so nonce, fee and gas rules need no second
/// implementation. Its signature is a placeholder nothing recovers.
///
/// A `PQAuthTx` keeps its call, and with an authorization list it is the
/// EIP-7702 transaction of that list, see [`DecodedTx::authorities`]. The
/// engines add [`DecodedTx::surcharge`] to its intrinsic gas. The other two
/// become a call from the payer to the registry carrying `raw`, which the
/// registry decodes and applies; calldata gas stands for `G_auth_byte`.
fn stand_in(pq: &PqTx, raw: &[u8], hash: B256) -> TxEnvelope {
    let fees = pq.fees();
    let (to, value, input, access_list) = match pq {
        PqTx::Auth(tx) => (tx.to, tx.value, tx.data.clone(), tx.access_list.clone()),
        PqTx::SetKey(_) => (
            TxKind::Call(REGISTRY),
            U256::ZERO,
            Bytes::copy_from_slice(raw),
            AccessList::default(),
        ),
        PqTx::Create(tx) => (
            TxKind::Call(REGISTRY),
            tx.initial_value,
            Bytes::copy_from_slice(raw),
            AccessList::default(),
        ),
    };
    let placeholder = Signature::new(U256::from(1), U256::from(1), false);
    if let (PqTx::Auth(auth), TxKind::Call(to)) = (pq, to) {
        if !auth.authorization_list.is_empty() {
            let tx = TxEip7702 {
                chain_id: fees.chain_id,
                nonce: fees.nonce,
                gas_limit: fees.gas_limit,
                max_fee_per_gas: fees.max_fee_per_gas,
                max_priority_fee_per_gas: fees.max_priority_fee_per_gas,
                to,
                value,
                access_list,
                authorization_list: auth.authorization_list.iter().map(unrecovered).collect(),
                input,
            };
            return TxEnvelope::Eip7702(SignedTx::new_unchecked(tx, placeholder, hash));
        }
    }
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
    TxEnvelope::Eip1559(SignedTx::new_unchecked(tx, placeholder, hash))
}

/// The EIP-7702 tuple that stands for `entry` in a stand-in. For one a bound
/// key signs it carries a signature that recovers nothing: its authority is
/// the tuple's own, which [`DecodedTx::authorities`] gives.
fn unrecovered(entry: &Authorization) -> SignedAuthorization {
    match entry {
        Authorization::Classical(tuple) => tuple.clone(),
        Authorization::Pq(tuple) => SignedAuthorization::new_unchecked(
            Eip7702Authorization {
                chain_id: U256::from(tuple.chain_id),
                address: tuple.delegate,
                nonce: tuple.nonce,
            },
            0,
            U256::ZERO,
            U256::ZERO,
        ),
    }
}

/// The destination of the EIP-2718 transaction `raw`, `None` for a contract
/// creation or a blob transaction. It is for a transaction [`decode`] has
/// accepted: it checks only that the fields up to the destination are framed
/// within one list that ends `raw`, so it may answer either way for bytes
/// that [`decode`] rejects.
pub fn recipient(raw: &[u8]) -> Option<[u8; 20]> {
    if is_pq(raw) {
        return match PqTx::decode(raw).ok()? {
            PqTx::Auth(tx) => tx.to.to().map(|address| address.into_array()),
            _ => Some(REGISTRY.into_array()),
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

    /// Whether this is a `SetPQKeyTx` or a `CreatePQAccountTx`, which the
    /// engines run as a call to the registry carrying its bytes.
    pub fn is_registry(&self) -> bool {
        matches!(self.pq.as_deref(), Some(PqTx::SetKey(_) | PqTx::Create(_)))
    }

    /// The EIP-2718 transaction type byte (0 for legacy).
    pub fn tx_type(&self) -> u8 {
        match self.pq.as_deref() {
            Some(PqTx::Auth(auth)) => auth.ty(),
            Some(PqTx::SetKey(_)) => seth_sip5::SET_PQ_KEY_TX_TYPE,
            Some(PqTx::Create(_)) => seth_sip5::CREATE_PQ_ACCOUNT_TX_TYPE,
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
        match self.pq.as_deref() {
            Some(PqTx::Auth(tx)) => tx.surcharge(),
            _ => 0,
        }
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

    /// The authority of each entry of [`Self::authorization_list`] of a
    /// `PQAuthTx`, `None` for one whose signature recovers none. It is for a
    /// transaction that is authorized: the authority of a tuple a bound key
    /// signs is the one the tuple names. `None` for every other
    /// transaction, whose authorities recover from its tuples.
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
        assert_eq!(recipient(&raw), decoded.to());
        (raw, decoded)
    }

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
    fn leaders_share_one_tuple_verdict_per_member_and_cut() {
        let tuple = Authorization {
            chain_id: U256::from(CHAIN_ID),
            address: Address::ZERO,
            nonce: 0,
        };
        let signature = ecdsa(&key(5), tuple.signature_hash());
        let tuple = tuple.into_signed(signature);
        let params = Params::genesis(0, 10);
        for (height, expected) in [(9, Ok(())), (10, Err(CLASSICAL_TUPLE))] {
            let member = Arc::new(MemberTuples {
                entries: vec![Tuple::Classical(&tuple)],
                ..Default::default()
            });
            assert_eq!(member.verify(&params, height, |_| Err("read")), Err("read"));
            let reads = AtomicU64::new(0);
            std::thread::scope(|scope| {
                for _ in 0..8 {
                    let member = Arc::clone(&member);
                    let (params, reads) = (&params, &reads);
                    scope.spawn(move || {
                        let verdict = member.verify(params, height, |_| {
                            reads.fetch_add(1, Relaxed);
                            Ok::<_, ()>(U256::ZERO)
                        });
                        assert_eq!(verdict, Ok(expected));
                    });
                }
            });
            assert_eq!(reads.load(Relaxed), 1);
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
    fn a_decoded_sip5_transaction_keeps_its_surcharge() {
        // The first transaction of a batch carries an SLH-DSA signature.
        let tx = seth_sip5::tx::PqAuthTx {
            hash_id: seth_sip5::tx::KECCAK_256,
            leaves: Bytes::from(vec![0; 64]),
            relay: None,
            fees: seth_sip5::tx::Fees {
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
            alg_id: seth_sip5::SLH_DSA_SHAKE_192F,
            batch: Some(seth_sip5::tx::Batch {
                first_nonce: 1,
                count: 2,
            }),
            classical_signature: Bytes::new(),
            pq_signature: Bytes::from(vec![
                0;
                seth_sip5::lengths(seth_sip5::SLH_DSA_SHAKE_192F)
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
