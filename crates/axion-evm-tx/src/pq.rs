//! SIP-5 envelopes and authorization.
use alloy_consensus::{Signed as SignedTx, TxEip1559, TxEip7702, TxEnvelope};
use alloy_eips::{
    eip2930::AccessList,
    eip7702::{Authorization as Eip7702Authorization, SignedAuthorization},
};
use alloy_primitives::{Address, Bytes, Signature, TxKind, B256, U256};
pub use axion_pq_auth::REGISTRY as PQ_REGISTRY;
use axion_pq_auth::{
    auth,
    mode::Mode,
    state::{slot as binding_slot, Binding, Params, DEPRECATIONS},
    tx::{Authorization, PqAuthTx, PqTuple, Tx as PqTx},
    REGISTRY,
};
use once_cell::sync::OnceCell;
use std::borrow::Borrow;
use std::sync::Arc;

use super::DecodedTx;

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

/// Whether the SIP-5 registry is active at block start.
pub fn pq_active<E>(start_slot: impl FnMut(U256) -> Result<U256, E>) -> Result<bool, E> {
    Ok(Params::read(start_slot)? != Params::inactive())
}

fn check_pq_live<E>(
    addr: Address,
    alg: u8,
    height: u64,
    permits: impl FnOnce(Mode, Mode) -> bool,
    live: &mut impl FnMut(U256, bool) -> Result<Option<U256>, E>,
    start_slot: &mut impl FnMut(U256) -> Result<U256, E>,
) -> Result<Result<(), &'static str>, E> {
    let w0 = live(binding_slot(addr, 0), false)?;
    let w1 = live(binding_slot(addr, 1), false)?;
    let wdep = live(U256::from(DEPRECATIONS + u64::from(alg)), false)?;
    if w0.is_none() && w1.is_none() && wdep.is_none() {
        return Ok(Ok(()));
    }
    let Some(start) = Binding::read(addr, &mut *start_slot)? else {
        return Ok(Err("binding changed during block"));
    };
    let mut live_slot = |s| Ok(live(s, true)?.unwrap_or_default());
    let Some(live_b) = Binding::read(addr, &mut live_slot)? else {
        return Ok(Err("binding changed during block"));
    };
    if live_b.migration_nonce != start.migration_nonce
        || live_b.alg != start.alg
        || live_b.key_hash != start.key_hash
    {
        return Ok(Err("binding changed during block"));
    }
    let start_params = Params::read(start_slot)?;
    let live_params = Params::read(&mut live_slot)?;
    let start_mode = Mode::at(&start_params, Some(&start), height);
    let live_mode = Mode::at(&live_params, Some(&live_b), height);
    if !permits(start_mode, live_mode) {
        return Ok(Err("mode changed during block"));
    }
    Ok(Ok(()))
}

fn check_legacy_live<E>(
    addr: Address,
    height: u64,
    reason: &'static str,
    live: &mut impl FnMut(U256, bool) -> Result<Option<U256>, E>,
) -> Result<Result<(), &'static str>, E> {
    if live(binding_slot(addr, 0), false)?.is_some() {
        let mut live_slot = |s| Ok(live(s, true)?.unwrap_or_default());
        let live_b = Binding::read(addr, &mut live_slot)?;
        let params = Params::read(&mut live_slot)?;
        if !Mode::at(&params, live_b.as_ref(), height).permits_legacy() {
            return Ok(Err(reason));
        }
    }
    Ok(Ok(()))
}

/// Re-checks `tx`'s authorization against live registry state before
/// execution (SIP-8 live authorization).
///
/// `live(slot, need_value)`:
/// - when `need_value` is `false`, returns `Ok(None)` if `slot` of [`REGISTRY`]
///   has not been written by any earlier transaction in this block (recording
///   any speculative read dependency), or `Ok(Some(value))` if written;
/// - when `need_value` is `true`, returns `Ok(Some(value))` with the live
///   value of `slot` (recording the read dependency).
pub fn live_authorization<E>(
    tx: &DecodedTx,
    height: u64,
    mut live: impl FnMut(U256, bool) -> Result<Option<U256>, E>,
    mut start_slot: impl FnMut(U256) -> Result<U256, E>,
) -> Result<Result<(), &'static str>, E> {
    let Some(pq) = tx.pq.as_deref() else {
        if let Err(why) = check_legacy_live(
            Address::from(tx.sender),
            height,
            "the sender's mode refuses a classical signature",
            &mut live,
        )? {
            return Ok(Err(why));
        }
        for tuple in tx.authorization_list().unwrap_or_default() {
            let Ok(authority) = tuple.recover_authority() else {
                continue;
            };
            if let Err(why) = check_legacy_live(authority, height, CLASSICAL_TUPLE, &mut live)? {
                return Ok(Err(why));
            }
        }
        return Ok(Ok(()));
    };

    let (outer_alg, has_classical, has_pq, is_batch_follower) = match pq {
        PqTx::Auth(a) => (
            a.alg_id,
            !a.classical_signature.is_empty(),
            a.batch.is_some() || !a.pq_signature.is_empty(),
            a.batch.is_some_and(|b| a.fees.nonce != b.first_nonce),
        ),
        PqTx::SetKey(s) => (
            s.payer_alg_id,
            !s.payer_classical_signature.is_empty(),
            !s.payer_pq_signature.is_empty(),
            false,
        ),
        PqTx::Create(c) => (
            c.payer_alg_id,
            !c.payer_classical_signature.is_empty(),
            !c.payer_pq_signature.is_empty(),
            false,
        ),
    };
    if has_pq {
        if let Err(why) = check_pq_live(
            Address::from(tx.sender),
            outer_alg,
            height,
            |start_mode, live_mode| {
                if is_batch_follower {
                    live_mode == start_mode
                } else {
                    live_mode.permits_authorization(has_classical, true)
                }
            },
            &mut live,
            &mut start_slot,
        )? {
            return Ok(Err(why));
        }
    } else if has_classical {
        if let Err(why) = check_legacy_live(
            Address::from(tx.sender),
            height,
            "the sender's mode refuses a classical signature",
            &mut live,
        )? {
            return Ok(Err(why));
        }
    }
    if let PqTx::Auth(auth) = pq {
        for tuple in &auth.authorization_list {
            match tuple {
                Authorization::Pq(t) => {
                    if let Err(why) = check_pq_live(
                        t.authority,
                        t.alg_id,
                        height,
                        |_, live_mode| live_mode.permits_pq_tuple(),
                        &mut live,
                        &mut start_slot,
                    )? {
                        return Ok(Err(why));
                    }
                }
                Authorization::Classical(t) => {
                    let Ok(authority) = t.recover_authority() else {
                        continue;
                    };
                    if let Err(why) =
                        check_legacy_live(authority, height, CLASSICAL_TUPLE, &mut live)?
                    {
                        return Ok(Err(why));
                    }
                }
            }
        }
    }
    Ok(Ok(()))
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
    if pq.hash_id() != axion_pq_auth::tx::KECCAK_256 {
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
        if auth.authorization_list.is_empty() {
            return Ok(Ok(checked));
        }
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
                if !auth::tuple_chain_matches(tx.fees.chain_id, tuple.chain_id) {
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
        Some(PqTx::Auth(auth)) => Some((
            auth.sender,
            auth.alg_id,
            auth.hash_id,
            auth.batch?,
            auth.fees.nonce,
        )),
        _ => None,
    };
    let auth = |tx: &T| auth(tx.borrow());
    let Some((sender, alg, hash_id, batch, nonce)) = txs.first().and_then(auth) else {
        return 0;
    };
    let Some(nonces) = batch.nonces() else {
        return 0;
    };
    let count = usize::from(batch.count);
    let whole = nonce == batch.first_nonce
        && txs.len() >= count
        && nonces
            .enumerate()
            .skip(1)
            .all(|(i, nonce)| auth(&txs[i]) == Some((sender, alg, hash_id, batch, nonce)));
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
    by_message: alloy_primitives::map::HashMap<B256, (usize, Result<Member<'a>, &'static str>)>,
}

impl<'a> Followers<'a> {
    pub fn new<E: Send>(
        txs: &'a [DecodedTx],
        params: &Params,
        height: u64,
        slot: impl Fn(U256) -> Result<U256, E> + Sync,
    ) -> Result<Self, E> {
        use rayon::prelude::*;

        let entries: Vec<_> = txs
            .par_iter()
            .enumerate()
            .filter_map(|(i, tx)| {
                let auth = batch_member(tx)
                    .filter(|a| !a.leads() && a.hash_id == axion_pq_auth::tx::KECCAK_256)?;
                Some(
                    member_checks(auth, params, height, &slot)
                        .map(|checks| (auth.message(), i, checks)),
                )
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut by_message = alloy_primitives::map::HashMap::with_capacity_and_hasher(
            entries.len(),
            Default::default(),
        );
        for (message, i, checks) in entries {
            by_message.entry(message).or_insert((i, checks));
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
        .any(|auth| auth.hash_id != axion_pq_auth::tx::KECCAK_256)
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
    let Some(message) = axion_pq_auth::tx::batch_message(lead, &leaves) else {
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

pub(super) fn is_pq(raw: &[u8]) -> bool {
    raw.first()
        .copied()
        .is_some_and(axion_pq_auth::is_transaction_type)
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
pub(super) fn stand_in(pq: &PqTx, raw: &[u8], hash: B256) -> TxEnvelope {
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

#[cfg(test)]
mod tests {
    use super::super::tests::{ecdsa, key, CHAIN_ID};
    use super::*;
    use alloy_eips::eip7702::Authorization;
    use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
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
}
