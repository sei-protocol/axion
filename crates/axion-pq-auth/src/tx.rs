//! The three SIP-5 transactions: their canonical RLP encodings and the
//! messages their signatures cover. Decoding refuses trailing bytes,
//! non-minimal integers and every field whose length is not the one its
//! algorithm fixes.
//!
//! PIN: a field SIP-5 calls omitted is not representable in a fixed-length
//! RLP list, so `activate_height` and `transition_mode` are always explicit.

use alloy_eips::{eip2930::AccessList, eip7702::SignedAuthorization};
use alloy_primitives::{keccak256, Address, Bytes, Signature, TxKind, B256, U256};
use alloy_rlp::{Decodable, Encodable, Header};

use crate::{
    gas, lengths, AUTH_KIND_BIND, AUTH_KIND_CREATE_POP, AUTH_KIND_POP, AUTH_KIND_TUPLE,
    CREATE_PQ_ACCOUNT_TX_TYPE, MAX_BATCH, MAX_SIGNATURE, PQ_AUTH_TX_TYPE, PQ_BATCH_TX_TYPE,
    PQ_BATCH_TYPE, PQ_RELAY_TX_TYPE, PQ_RELAY_TYPE, SET_PQ_KEY_TX_TYPE,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(pub &'static str);

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

type Result<T> = std::result::Result<T, Error>;

/// The only message hash assigned in chapter 05.
pub const KECCAK_256: u8 = 1;

/// The fee fields every SIP-5 transaction starts with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fees {
    pub chain_id: u64,
    pub nonce: u64,
    pub max_priority_fee_per_gas: u128,
    pub max_fee_per_gas: u128,
    pub gas_limit: u64,
}

/// The batch a transaction belongs to: its sender's `count` transactions
/// with consecutive nonces from `first_nonce`, which one signature carried
/// by the first authorizes together.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Batch {
    pub first_nonce: u64,
    pub count: u16,
}

impl Batch {
    pub fn nonces(self) -> Option<std::ops::Range<u64>> {
        let end = self.first_nonce.checked_add(u64::from(self.count))?;
        (2..=MAX_BATCH)
            .contains(&self.count)
            .then_some(self.first_nonce..end)
    }
}

/// The five fields of a relayed transaction on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Relay {
    pub relayer: Address,
    pub id: u64,
    pub count: u16,
    pub index: u16,
    pub grant: u32,
}

impl Relay {
    fn fields(&self) -> [&dyn Encodable; 5] {
        [
            &self.relayer,
            &self.id,
            &self.count,
            &self.index,
            &self.grant,
        ]
    }
}

/// An EIP-7702 authorization that its authority's bound key signs: the
/// authority is a field, since no key recovers from the signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqTuple {
    pub chain_id: u64,
    pub delegate: Address,
    pub nonce: u64,
    pub authority: Address,
    pub alg_id: u8,
    pub pq_signature: Bytes,
}

/// An entry of a `PQAuthTx`'s authorization list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Authorization {
    /// The EIP-7702 tuple, whose authority recovers from its signature.
    Classical(SignedAuthorization),
    Pq(PqTuple),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqAuthTx {
    pub fees: Fees,
    pub to: TxKind,
    pub value: U256,
    pub data: Bytes,
    pub access_list: AccessList,
    pub authorization_list: Vec<Authorization>,
    pub sender: Address,
    pub alg_id: u8,
    /// `Some` for a `PQ_BATCH_TX_TYPE` transaction, whose signatures are
    /// empty unless it is its batch's first.
    pub batch: Option<Batch>,
    pub relay: Option<Relay>,
    pub hash_id: u8,
    pub classical_signature: Bytes,
    pub pq_signature: Bytes,
    /// Concatenated signing hashes in nonce order. Only the leader carries them.
    pub leaves: Bytes,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetPqKeyTx {
    pub fees: Fees,
    pub payer: Address,
    pub address: Address,
    pub alg_id: u8,
    pub pk_pq: Bytes,
    pub migration_nonce: u64,
    pub activate_height: u64,
    pub transition_mode: u8,
    pub payer_alg_id: u8,
    pub hash_id: u8,
    pub payer_classical_signature: Bytes,
    pub payer_pq_signature: Bytes,
    pub auth_classical_signature: Bytes,
    pub auth_pq_signature: Bytes,
    pub pop: Bytes,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreatePqAccountTx {
    pub fees: Fees,
    pub payer: Address,
    pub alg_id: u8,
    pub pk_pq: Bytes,
    pub creation_salt: B256,
    pub initial_value: U256,
    pub payer_alg_id: u8,
    pub hash_id: u8,
    pub payer_classical_signature: Bytes,
    pub payer_pq_signature: Bytes,
    pub pop: Bytes,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Tx {
    Auth(PqAuthTx),
    SetKey(SetPqKeyTx),
    Create(CreatePqAccountTx),
}

fn prefixed_list(prefix: &[u8], fields: &[&dyn Encodable]) -> Vec<u8> {
    let header = Header {
        list: true,
        payload_length: fields.iter().map(|f| f.length()).sum(),
    };
    let mut out = Vec::with_capacity(prefix.len() + header.length_with_payload());
    out.extend_from_slice(prefix);
    header.encode(&mut out);
    for f in fields {
        f.encode(&mut out);
    }
    out
}

fn list(fields: &[&dyn Encodable]) -> Vec<u8> {
    prefixed_list(&[], fields)
}

fn encoded(fields: &[&dyn Encodable]) -> u64 {
    fields.iter().map(|f| f.length() as u64).sum()
}

fn typed(ty: u8, fields: &[&dyn Encodable]) -> Vec<u8> {
    prefixed_list(&[ty], fields)
}

/// `keccak256(SIP5_AUTH_PREFIX || kind || rlp(fields))`.
fn auth_message(kind: u8, fields: &[&dyn Encodable]) -> B256 {
    let mut m = vec![0x19, 0x00];
    m.extend([0u8; 20]);
    m.extend(b"SEI_SIP_5_AUTH_V1");
    m.push(kind);
    m.extend(list(fields));
    keccak256(m)
}

/// The first item of a [`PqTuple`], which tells it from later forms.
const PQ_TUPLE: u8 = 1;

impl PqTuple {
    fn unsigned(&self) -> [&dyn Encodable; 6] {
        [
            &PQ_TUPLE,
            &self.chain_id,
            &self.delegate,
            &self.nonce,
            &self.authority,
            &self.alg_id,
        ]
    }

    /// SIP-5 `authorization_message`, which `pq_signature` covers.
    pub fn message(&self) -> B256 {
        let mut fields = self.unsigned().to_vec();
        fields.push(&KECCAK_256);
        auth_message(AUTH_KIND_TUPLE, &fields)
    }

    fn decode(buf: &mut &[u8]) -> Result<Self> {
        if field::<u8>(buf)? != PQ_TUPLE {
            return Err(Error("unknown authorization form"));
        }
        let (chain_id, delegate, nonce, authority) =
            (field(buf)?, field(buf)?, field(buf)?, field(buf)?);
        let alg_id: u8 = field(buf)?;
        Ok(Self {
            chain_id,
            delegate,
            nonce,
            authority,
            alg_id,
            pq_signature: exact(buf, profile(alg_id)?.1, "authorization signature length")?,
        })
    }
}

impl Encodable for PqTuple {
    fn encode(&self, out: &mut dyn alloy_rlp::BufMut) {
        let mut fields = self.unsigned().to_vec();
        fields.push(&self.pq_signature);
        out.put_slice(&list(&fields));
    }

    fn length(&self) -> usize {
        let payload = encoded(&self.unsigned()) as usize + self.pq_signature.length();
        payload + alloy_rlp::length_of_length(payload)
    }
}

impl Encodable for Authorization {
    fn encode(&self, out: &mut dyn alloy_rlp::BufMut) {
        match self {
            Self::Classical(tuple) => tuple.encode(out),
            Self::Pq(tuple) => tuple.encode(out),
        }
    }

    fn length(&self) -> usize {
        match self {
            Self::Classical(tuple) => tuple.length(),
            Self::Pq(tuple) => tuple.length(),
        }
    }
}

/// The payload of the RLP list `buf` starts with.
fn payload<'a>(buf: &mut &'a [u8]) -> Result<&'a [u8]> {
    Header::decode_bytes(buf, true).map_err(|_| Error("malformed field"))
}

impl Authorization {
    fn decode(buf: &mut &[u8]) -> Result<Self> {
        let mut fields = payload(buf)?;
        let tuple = PqTuple::decode(&mut fields)?;
        if !fields.is_empty() {
            return Err(Error("malformed field"));
        }
        Ok(Self::Pq(tuple))
    }
}

impl Fees {
    fn fields(&self) -> [&dyn Encodable; 5] {
        [
            &self.chain_id,
            &self.nonce,
            &self.max_priority_fee_per_gas,
            &self.max_fee_per_gas,
            &self.gas_limit,
        ]
    }

    fn decode(buf: &mut &[u8]) -> Result<Self> {
        Ok(Self {
            chain_id: field(buf)?,
            nonce: field(buf)?,
            max_priority_fee_per_gas: field(buf)?,
            max_fee_per_gas: field(buf)?,
            gas_limit: field(buf)?,
        })
    }
}

fn field<T: Decodable>(buf: &mut &[u8]) -> Result<T> {
    T::decode(buf).map_err(|_| Error("malformed field"))
}

fn checked_bytes(
    buf: &mut &[u8],
    accepts: impl FnOnce(usize) -> bool,
    what: &'static str,
) -> Result<Bytes> {
    let bytes = Header::decode_bytes(buf, false).map_err(|_| Error("malformed field"))?;
    if accepts(bytes.len()) {
        Ok(Bytes::copy_from_slice(bytes))
    } else {
        Err(Error(what))
    }
}

fn exact(buf: &mut &[u8], len: usize, what: &'static str) -> Result<Bytes> {
    checked_bytes(buf, |actual| actual == len, what)
}

/// The key and signature lengths of `alg`, which this client must implement.
fn profile(alg: u8) -> Result<(usize, usize)> {
    lengths(alg).ok_or(Error("unknown algorithm"))
}

fn payer_signature(buf: &mut &[u8], payer_alg_id: u8) -> Result<Bytes> {
    exact(buf, profile(payer_alg_id)?.1, "payer PQ signature length")
}

impl PqAuthTx {
    // Keep the field list for the common single-signer message on the stack.
    fn single_fields(&self) -> [&dyn Encodable; 13] {
        let [chain, nonce, priority, cap, gas] = self.fees.fields();
        [
            chain,
            nonce,
            priority,
            cap,
            gas,
            &self.to,
            &self.value,
            &self.data,
            &self.access_list,
            &self.authorization_list,
            &self.sender,
            &self.alg_id,
            &self.hash_id,
        ]
    }

    fn unsigned(&self) -> Vec<&dyn Encodable> {
        // Batch and relay fields precede the hash ID.
        let [common @ .., hash_id] = self.single_fields();
        let mut f = Vec::with_capacity(19); // Including a relay's signature.
        f.extend(common);
        if let Some(batch) = &self.batch {
            f.extend::<[&dyn Encodable; 2]>([&batch.first_nonce, &batch.count]);
        } else if let Some(relay) = &self.relay {
            f.extend(relay.fields());
        }
        f.push(hash_id);
        f
    }

    pub fn ty(&self) -> u8 {
        match self.batch {
            Some(_) => PQ_BATCH_TX_TYPE,
            None if self.relay.is_some() => PQ_RELAY_TX_TYPE,
            None => PQ_AUTH_TX_TYPE,
        }
    }

    /// SIP-5 `tx_message`. For a batched transaction it is the leaf of its
    /// batch's root, which no signature covers on its own.
    pub fn message(&self) -> B256 {
        let ty = self.ty();
        if ty == PQ_AUTH_TX_TYPE {
            return keccak256(typed(ty, &self.single_fields()));
        }
        keccak256(typed(ty, &self.unsigned()))
    }

    /// Whether the transaction is the one of its batch that carries the
    /// batch's signatures.
    pub fn leads(&self) -> bool {
        self.batch.is_some_and(|b| b.first_nonce == self.fees.nonce)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut f = self.unsigned();
        f.push(&self.pq_signature);
        if self.leads() {
            f.push(&self.leaves);
        }
        typed(self.ty(), &f)
    }

    /// The authorizations of the list that a bound key signs.
    pub fn pq_tuples(&self) -> impl Iterator<Item = &PqTuple> {
        self.authorization_list.iter().filter_map(|a| match a {
            Authorization::Pq(tuple) => Some(tuple),
            Authorization::Classical(_) => None,
        })
    }

    /// The bytes `G_auth_byte` and `MaxPQAuthBytesPerBlock` count: the
    /// encoded sender, algorithm, batch and signatures, and every
    /// authorization a bound key signs.
    pub fn auth_bytes(&self) -> u64 {
        let batch = self
            .batch
            .map_or(0, |b| encoded(&[&b.first_nonce, &b.count]));
        let tuples: u64 = self.pq_tuples().map(|t| t.length() as u64).sum();
        let proof = if self.leads() {
            self.leaves.length() as u64
        } else {
            0
        };
        batch
            + self.relay.as_ref().map_or(0, |r| encoded(&r.fields()))
            + proof
            + tuples
            + encoded(&[
                &self.sender,
                &self.alg_id,
                &self.hash_id,
                &self.pq_signature,
            ])
    }

    /// The gas SIP-5 adds to the transaction's intrinsic gas. The first
    /// transaction of a batch carries its whole verification and binding
    /// read; each member pays for its own authentication bytes and leaf,
    /// and for the verification and binding read of each authorization a
    /// bound key signs.
    pub fn surcharge(&self) -> u64 {
        let verify = gas::verify(self.alg_id) + gas::BINDING_READ;
        let bytes = self.auth_bytes();
        let verification = if self.batch.is_none() || self.leads() {
            verify
        } else {
            0
        };
        let tuples: u64 = self
            .pq_tuples()
            .map(|t| gas::verify(t.alg_id) + gas::BINDING_READ)
            .sum();
        if let Some(relay) = &self.relay {
            let signature_len = lengths(self.alg_id).expect("validated algorithm").1;
            let encoded_len = Header {
                list: false,
                payload_length: signature_len,
            }
            .length() as u64
                + signature_len as u64;
            let shared = verify + gas::AUTH_BYTE * (encoded_len - 1);
            gas::AUTH_BYTE * (bytes + 1 - self.pq_signature.length() as u64)
                + shared.div_ceil(u64::from(relay.count))
                + gas::BATCH_LEAF
                + gas::RELAY_READ
                + tuples
        } else {
            gas::AUTH_BYTE * bytes
                + if self.batch.is_some() {
                    gas::BATCH_LEAF
                } else {
                    0
                }
                + verification
                + tuples
        }
    }

    fn decode(buf: &mut &[u8], ty: u8) -> Result<Self> {
        let fees = Fees::decode(buf)?;
        let (to, value, data, access_list): (TxKind, _, _, _) =
            (field(buf)?, field(buf)?, field(buf)?, field(buf)?);
        let mut entries = payload(buf)?;
        let mut authorization_list = Vec::new();
        while !entries.is_empty() {
            authorization_list.push(Authorization::decode(&mut entries)?);
        }
        if !authorization_list.is_empty() && to.is_create() {
            return Err(Error("authorization list on a contract creation"));
        }
        let sender = field(buf)?;
        let alg_id: u8 = field(buf)?;
        let signature = profile(alg_id)?.1;
        let batch = if ty == PQ_BATCH_TX_TYPE {
            let (first_nonce, count): (u64, u16) = (field(buf)?, field(buf)?);
            let batch = Batch { first_nonce, count };
            let nonces = batch.nonces().ok_or(Error("batch size"))?;
            if !nonces.contains(&fees.nonce) {
                return Err(Error("nonce outside the batch"));
            }
            Some(batch)
        } else {
            None
        };
        let relay = if ty == PQ_RELAY_TX_TYPE {
            let relay = Relay {
                relayer: field(buf)?,
                id: field(buf)?,
                count: field(buf)?,
                index: field(buf)?,
                grant: field(buf)?,
            };
            if !(2..=MAX_BATCH).contains(&relay.count) || relay.index >= relay.count {
                return Err(Error("relayed batch index or count"));
            }
            Some(relay)
        } else {
            None
        };
        let hash_id = field(buf)?;
        let follows = batch.is_some_and(|b| b.first_nonce != fees.nonce)
            || relay.is_some_and(|r| r.index != 0);
        let pq_signature = if follows {
            exact(
                buf,
                0,
                "signature on a transaction that follows in its batch",
            )?
        } else {
            exact(buf, signature, "PQ signature length")?
        };
        let leaves = if let Some(b) = batch.filter(|_| !follows) {
            let raw = Header::decode_bytes(buf, false).map_err(|_| Error("batch leaves"))?;
            if raw.len() != usize::from(b.count) * 32 {
                return Err(Error("batch leaves length"));
            }
            Bytes::copy_from_slice(raw)
        } else {
            Bytes::new()
        };
        Ok(Self {
            fees,
            to,
            value,
            data,
            access_list,
            authorization_list,
            sender,
            alg_id,
            batch,
            relay,
            hash_id,
            classical_signature: Bytes::new(),
            pq_signature,
            leaves,
        })
    }
}

/// The root of the binary Merkle tree over `leaves`, a node without a
/// sibling rising unchanged. An inner node is hashed apart from a leaf, so
/// no leaf can stand for a subtree.
pub fn batch_root(leaves: &[B256]) -> B256 {
    let mut level = leaves.to_vec();
    while level.len() > 1 {
        level = level
            .chunks(2)
            .map(|pair| match pair {
                [left, right] => {
                    keccak256([&[PQ_BATCH_TYPE][..], left.as_slice(), right.as_slice()].concat())
                }
                _ => pair[0],
            })
            .collect();
    }
    level.first().copied().unwrap_or_default()
}

/// The message the one signature of a batch covers: `lead`'s chain, sender,
/// algorithm and batch, and the root of the batch's `leaves` in nonce order.
pub fn batch_message(lead: &PqAuthTx, leaves: &[B256]) -> Option<B256> {
    let batch = lead.batch?;
    let root = batch_root(leaves);
    Some(keccak256(typed(
        PQ_BATCH_TYPE,
        &[
            &lead.fees.chain_id,
            &lead.sender,
            &lead.alg_id,
            &batch.first_nonce,
            &batch.count,
            &lead.hash_id,
            &root,
        ],
    )))
}

pub fn relay_message(lead: &PqAuthTx, leaves: &[B256]) -> Option<B256> {
    let relay = lead.relay?;
    let root = batch_root(leaves);
    Some(keccak256(typed(
        PQ_RELAY_TYPE,
        &[
            &lead.fees.chain_id,
            &relay.relayer,
            &lead.alg_id,
            &relay.id,
            &relay.count,
            &lead.hash_id,
            &root,
        ],
    )))
}

/// Makes `txs`, one sender's calls with consecutive nonces, one batch that
/// the signature `sign` makes over its message authorizes. Any signatures
/// they had are dropped. `false` leaves them unchanged: `txs` holds fewer
/// than 2 or more than `MAX_BATCH`, which no batch can.
pub fn sign_batch(txs: &mut [PqAuthTx], sign: impl FnOnce(&B256) -> Vec<u8>) -> bool {
    let (Some(first), Ok(count)) = (txs.first(), u16::try_from(txs.len())) else {
        return false;
    };
    if !(2..=MAX_BATCH).contains(&count) {
        return false;
    }
    let first_nonce = first.fees.nonce;
    if first_nonce.checked_add(u64::from(count)).is_none()
        || txs.iter().enumerate().any(|(i, tx)| {
            tx.hash_id != KECCAK_256
                || tx.relay.is_some()
                || tx.sender != first.sender
                || tx.alg_id != first.alg_id
                || tx.fees.chain_id != first.fees.chain_id
                || tx.fees.nonce != first_nonce + i as u64
        })
    {
        return false;
    }
    for tx in txs.iter_mut() {
        tx.batch = Some(Batch { first_nonce, count });
        tx.classical_signature = Bytes::new();
        tx.pq_signature = Bytes::new();
        tx.leaves = Bytes::new();
    }
    let leaves: Vec<B256> = txs.iter().map(PqAuthTx::message).collect();
    let message = batch_message(&txs[0], &leaves).expect("a batch");
    txs[0].leaves = leaves
        .iter()
        .flat_map(|leaf| leaf.0)
        .collect::<Vec<_>>()
        .into();
    txs[0].pq_signature = sign(&message).into();
    true
}

/// The transactions of a batch a sender submits whole, each as it goes in a
/// block: `PQ_BATCH_TYPE || rlp([tx, ...])`.
pub fn encode_batch(txs: &[Vec<u8>]) -> Vec<u8> {
    let txs: Vec<&[u8]> = txs.iter().map(Vec::as_slice).collect();
    let mut out = vec![PQ_BATCH_TYPE];
    alloy_rlp::encode_list::<&[u8], [u8]>(&txs, &mut out);
    out
}

/// The transactions [`encode_batch`] encoded, `None` if `raw` is not one
/// list of 2 to `MAX_BATCH` byte strings.
pub fn decode_batch(raw: &[u8]) -> Option<Vec<Vec<u8>>> {
    let (&PQ_BATCH_TYPE, mut buf) = raw.split_first()? else {
        return None;
    };
    let header = alloy_rlp::Header::decode(&mut buf).ok()?;
    if !header.list || header.payload_length != buf.len() {
        return None;
    }
    let mut txs = Vec::new();
    while !buf.is_empty() {
        if txs.len() == usize::from(MAX_BATCH) {
            return None;
        }
        txs.push(Vec::from(Bytes::decode(&mut buf).ok()?));
    }
    (txs.len() >= 2).then_some(txs)
}

impl SetPqKeyTx {
    fn unsigned(&self) -> Vec<&dyn Encodable> {
        let mut f = self.fees.fields().to_vec();
        f.extend::<[&dyn Encodable; 7]>([
            &self.payer,
            &self.address,
            &self.alg_id,
            &self.pk_pq,
            &self.migration_nonce,
            &self.payer_alg_id,
            &self.hash_id,
        ]);
        f
    }

    fn binding(&self, kind: u8) -> B256 {
        auth_message(
            kind,
            &[
                &self.fees.chain_id,
                &self.address,
                &self.alg_id,
                &self.pk_pq,
                &self.migration_nonce,
                &self.hash_id,
            ],
        )
    }

    /// SIP-5 `set_key_message`, which the payer signs: every field but the
    /// payer's own signatures.
    pub fn message(&self) -> B256 {
        let mut f = self.unsigned();
        f.extend::<[&dyn Encodable; 2]>([&self.auth_pq_signature, &self.pop]);
        keccak256(typed(SET_PQ_KEY_TX_TYPE, &f))
    }

    /// SIP-5 `binding_message`, which the target's current keys sign.
    pub fn binding_message(&self) -> B256 {
        self.binding(AUTH_KIND_BIND)
    }

    /// SIP-5 `pop_message`, which the proposed key signs.
    pub fn pop_message(&self) -> B256 {
        self.binding(AUTH_KIND_POP)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut f = self.unsigned();
        f.extend::<[&dyn Encodable; 3]>([
            &self.payer_pq_signature,
            &self.auth_pq_signature,
            &self.pop,
        ]);
        typed(SET_PQ_KEY_TX_TYPE, &f)
    }

    fn decode(buf: &mut &[u8]) -> Result<Self> {
        let fees = Fees::decode(buf)?;
        let (payer, address) = (field(buf)?, field(buf)?);
        let alg_id: u8 = field(buf)?;
        let (pk_len, sig_len) = profile(alg_id)?;
        let pk_pq = exact(buf, pk_len, "public key length")?;
        let migration_nonce = field(buf)?;
        let payer_alg_id: u8 = field(buf)?;
        let hash_id = field(buf)?;
        let payer_pq_signature = payer_signature(buf, payer_alg_id)?;
        let auth_pq_signature = checked_bytes(
            buf,
            |len| len <= MAX_SIGNATURE,
            "authorization PQ signature length",
        )?;
        Ok(Self {
            fees,
            payer,
            address,
            alg_id,
            pk_pq,
            migration_nonce,
            activate_height: 0,
            transition_mode: crate::SOLO,
            payer_alg_id,
            hash_id,
            payer_classical_signature: Bytes::new(),
            payer_pq_signature,
            auth_classical_signature: Bytes::new(),
            auth_pq_signature,
            pop: exact(buf, sig_len, "proof of possession length")?,
        })
    }
}

impl CreatePqAccountTx {
    fn unsigned(&self) -> Vec<&dyn Encodable> {
        let mut f = self.fees.fields().to_vec();
        f.extend::<[&dyn Encodable; 7]>([
            &self.payer,
            &self.alg_id,
            &self.pk_pq,
            &self.creation_salt,
            &self.initial_value,
            &self.payer_alg_id,
            &self.hash_id,
        ]);
        f
    }

    /// SIP-5 `create_tx_message`, which the payer signs: every field but the
    /// payer's own signatures.
    pub fn message(&self) -> B256 {
        let mut f = self.unsigned();
        f.push(&self.pop);
        keccak256(typed(CREATE_PQ_ACCOUNT_TX_TYPE, &f))
    }

    /// SIP-5 `create_pop_message`, which the new key signs and the created
    /// address derives from.
    pub fn pop_message(&self) -> B256 {
        auth_message(
            AUTH_KIND_CREATE_POP,
            &[
                &self.fees.chain_id,
                &self.payer,
                &self.fees.nonce,
                &self.alg_id,
                &self.pk_pq,
                &self.creation_salt,
                &self.initial_value,
                &self.hash_id,
            ],
        )
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut f = self.unsigned();
        f.extend::<[&dyn Encodable; 2]>([&self.payer_pq_signature, &self.pop]);
        typed(CREATE_PQ_ACCOUNT_TX_TYPE, &f)
    }

    fn decode(buf: &mut &[u8]) -> Result<Self> {
        let fees = Fees::decode(buf)?;
        let payer = field(buf)?;
        let alg_id: u8 = field(buf)?;
        let (pk_len, sig_len) = profile(alg_id)?;
        let pk_pq = exact(buf, pk_len, "public key length")?;
        let (creation_salt, initial_value) = (field(buf)?, field(buf)?);
        let payer_alg_id: u8 = field(buf)?;
        Ok(Self {
            fees,
            payer,
            alg_id,
            pk_pq,
            creation_salt,
            initial_value,
            payer_alg_id,
            hash_id: field(buf)?,
            payer_classical_signature: Bytes::new(),
            payer_pq_signature: payer_signature(buf, payer_alg_id)?,
            pop: exact(buf, sig_len, "proof of possession length")?,
        })
    }
}

impl Tx {
    pub fn hash_id(&self) -> u8 {
        match self {
            Self::Auth(tx) => tx.hash_id,
            Self::SetKey(tx) => tx.hash_id,
            Self::Create(tx) => tx.hash_id,
        }
    }

    /// Decodes the EIP-2718 bytes of a SIP-5 transaction.
    pub fn decode(raw: &[u8]) -> Result<Self> {
        let (ty, mut buf) = raw.split_first().ok_or(Error("empty transaction"))?;
        let header = Header::decode(&mut buf).map_err(|_| Error("malformed list"))?;
        if !header.list || header.payload_length != buf.len() {
            return Err(Error("not one list of the transaction's length"));
        }
        let tx = match *ty {
            PQ_AUTH_TX_TYPE | PQ_BATCH_TX_TYPE | PQ_RELAY_TX_TYPE => {
                Self::Auth(PqAuthTx::decode(&mut buf, *ty)?)
            }
            SET_PQ_KEY_TX_TYPE => Self::SetKey(SetPqKeyTx::decode(&mut buf)?),
            CREATE_PQ_ACCOUNT_TX_TYPE => Self::Create(CreatePqAccountTx::decode(&mut buf)?),
            _ => return Err(Error("not a SIP-5 transaction type")),
        };
        if !buf.is_empty() {
            return Err(Error("list of the wrong length"));
        }
        Ok(tx)
    }

    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Auth(tx) => tx.encode(),
            Self::SetKey(tx) => tx.encode(),
            Self::Create(tx) => tx.encode(),
        }
    }

    /// The bytes `MaxPQAuthBytesPerBlock` counts: the encoded addresses,
    /// algorithms, public key and signatures SIP-5 adds.
    pub fn auth_bytes(&self) -> u64 {
        match self {
            Self::Auth(tx) => tx.auth_bytes(),
            Self::SetKey(tx) => encoded(&[
                &tx.payer,
                &tx.address,
                &tx.alg_id,
                &tx.pk_pq,
                &tx.payer_alg_id,
                &tx.hash_id,
                &tx.payer_pq_signature,
                &tx.auth_pq_signature,
                &tx.pop,
            ]),
            Self::Create(tx) => encoded(&[
                &tx.payer,
                &tx.alg_id,
                &tx.pk_pq,
                &tx.payer_alg_id,
                &tx.hash_id,
                &tx.payer_pq_signature,
                &tx.pop,
            ]),
        }
    }

    pub fn fees(&self) -> &Fees {
        match self {
            Self::Auth(tx) => &tx.fees,
            Self::SetKey(tx) => &tx.fees,
            Self::Create(tx) => &tx.fees,
        }
    }

    /// The account whose nonce orders the transaction and that pays for it.
    pub fn origin(&self) -> Address {
        match self {
            Self::Auth(tx) => tx.sender,
            Self::SetKey(tx) => tx.payer,
            Self::Create(tx) => tx.payer,
        }
    }
}

/// The address a 65-byte `y_parity || r || s` signature over `message`
/// recovers, `None` if it is malformed or has a high `s`.
pub fn recover(message: &B256, signature: &[u8]) -> Option<Address> {
    let (parity, rs) = signature.split_first()?;
    if rs.len() != 64 || *parity > 1 {
        return None;
    }
    let sig = Signature::from_bytes_and_parity(rs, *parity == 1);
    if sig.normalize_s().is_some() {
        return None;
    }
    sig.recover_address_from_prehash(message).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ML_DSA_87, SLH_DSA_SHAKE_192F, SOLO};

    fn fees() -> Fees {
        Fees {
            chain_id: 1329,
            nonce: 7,
            max_priority_fee_per_gas: 1,
            max_fee_per_gas: 2_000_000_000,
            gas_limit: 100_000,
        }
    }

    fn bytes(len: usize) -> Bytes {
        vec![0xab; len].into()
    }

    /// A classical signature of parity `parity`, as it decodes.
    fn parity(parity: u8) -> Bytes {
        let mut signature = vec![0xab; 65];
        signature[0] = parity;
        signature.into()
    }

    fn auth(alg: u8) -> PqAuthTx {
        PqAuthTx {
            fees: fees(),
            to: TxKind::Call(Address::repeat_byte(1)),
            value: U256::from(5),
            data: bytes(3),
            access_list: AccessList::default(),
            authorization_list: Vec::new(),
            sender: Address::repeat_byte(2),
            alg_id: alg,
            batch: None,
            hash_id: KECCAK_256,
            leaves: Bytes::new(),
            relay: None,
            classical_signature: Bytes::new(),
            pq_signature: bytes(lengths(alg).unwrap().1),
        }
    }

    fn set_key(alg: u8) -> SetPqKeyTx {
        let (pk, sig) = lengths(alg).unwrap();
        SetPqKeyTx {
            hash_id: KECCAK_256,
            fees: fees(),
            payer: Address::repeat_byte(3),
            address: Address::repeat_byte(4),
            alg_id: alg,
            pk_pq: bytes(pk),
            migration_nonce: 2,
            activate_height: 0,
            transition_mode: SOLO,
            payer_alg_id: alg,
            payer_classical_signature: Bytes::new(),
            payer_pq_signature: bytes(sig),
            auth_classical_signature: Bytes::new(),
            auth_pq_signature: Bytes::new(),
            pop: bytes(sig),
        }
    }

    fn create(alg: u8) -> CreatePqAccountTx {
        let (pk, sig) = lengths(alg).unwrap();
        CreatePqAccountTx {
            hash_id: KECCAK_256,
            fees: fees(),
            payer: Address::repeat_byte(5),
            alg_id: alg,
            pk_pq: bytes(pk),
            creation_salt: B256::repeat_byte(6),
            initial_value: U256::from(10),
            payer_alg_id: ML_DSA_87,
            payer_classical_signature: Bytes::new(),
            payer_pq_signature: bytes(lengths(ML_DSA_87).unwrap().1),
            pop: bytes(sig),
        }
    }

    fn all() -> Vec<Tx> {
        [ML_DSA_87, SLH_DSA_SHAKE_192F]
            .into_iter()
            .flat_map(|alg| {
                [
                    Tx::Auth(auth(alg)),
                    Tx::SetKey(set_key(alg)),
                    Tx::Create(create(alg)),
                ]
            })
            .collect()
    }

    #[test]
    fn relay_fields_and_signatures_follow_the_index() {
        // Neither the prototype leader's leaves nor the follower's leader
        // hash is a field in the type 0x76 list.
        let check = |tx: &PqAuthTx, proof: Bytes| {
            assert_eq!(Tx::decode(&tx.encode()), Ok(Tx::Auth(tx.clone())));
            let mut fields = tx.unsigned();
            fields.push(&tx.pq_signature);
            fields.push(&proof);
            assert_eq!(
                Tx::decode(&typed(tx.ty(), &fields)),
                Err(Error("list of the wrong length"))
            );
        };
        let mut tx = auth(ML_DSA_87);
        let relay = Relay {
            relayer: Address::repeat_byte(4),
            id: 5,
            count: 2,
            index: 0,
            grant: 6,
        };
        tx.relay = Some(relay);
        assert_eq!(tx.encode()[0], PQ_RELAY_TX_TYPE);
        check(&tx, bytes(64));
        let mut fields = tx.unsigned();
        let extra = parity(0);
        fields.extend::<[&dyn Encodable; 2]>([&extra, &tx.pq_signature]);
        assert!(Tx::decode(&typed(tx.ty(), &fields)).is_err());
        tx.relay = Some(Relay { index: 1, ..relay });
        assert!(Tx::decode(&tx.encode()).is_err());
        tx.pq_signature = Bytes::new();
        check(&tx, bytes(32));
        tx.relay = Some(Relay { index: 2, ..relay });
        assert!(Tx::decode(&tx.encode()).is_err());
    }

    #[test]
    fn a_batch_holds_2_to_max_batch_transactions() {
        let raw = |n: usize| encode_batch(&vec![vec![0x02, 0x01]; n]);
        assert_eq!(decode_batch(&raw(1)), None);
        assert_eq!(decode_batch(&raw(2)).map(|txs| txs.len()), Some(2));
        let most = usize::from(MAX_BATCH);
        assert_eq!(decode_batch(&raw(most)).map(|txs| txs.len()), Some(most));
        assert_eq!(decode_batch(&raw(most + 1)), None);
        let mut trailing = raw(2);
        trailing.push(0);
        assert_eq!(decode_batch(&trailing), None);
    }

    #[test]
    fn the_type_byte_stays_outside_the_rlp_list() {
        // The encoded field takes 55, 56, 255 or 256 bytes.
        for len in [54, 55, 253, 254] {
            let data = bytes(len);
            let mut expected = vec![PQ_AUTH_TX_TYPE];
            alloy_rlp::encode_list::<_, Bytes>(&[&data], &mut expected);
            assert_eq!(typed(PQ_AUTH_TX_TYPE, &[&data]), expected);
        }
    }

    #[test]
    fn every_type_and_profile_round_trips() {
        for tx in all() {
            let raw = tx.encode();
            assert_eq!(Tx::decode(&raw), Ok(tx.clone()));
            assert_eq!(Tx::decode(&raw).unwrap().encode(), raw);
            // What the block limit counts is most of a transaction, never
            // more than it.
            let counted = tx.auth_bytes() as usize;
            assert!(counted > raw.len() / 2 && counted < raw.len());
        }
    }

    /// The transaction of nonce `nonce` in a batch of `count` from nonce 7.
    fn batched(nonce: u64, count: u16) -> PqAuthTx {
        let mut tx = auth(ML_DSA_87);
        tx.fees.nonce = nonce;
        tx.batch = Some(Batch {
            first_nonce: 7,
            count,
        });
        if nonce != 7 {
            tx.pq_signature = Bytes::new();
        } else {
            tx.leaves = bytes(usize::from(count) * 32);
        }
        tx
    }

    #[test]
    fn leader_carries_exactly_one_hash_per_member() {
        for count in [2, MAX_BATCH] {
            let mut tx = batched(7, count);
            let len = usize::from(count) * 32;
            for size in [0, len - 1, len, len + 1] {
                tx.leaves = bytes(size);
                assert_eq!(Tx::decode(&tx.encode()).is_ok(), size == len);
            }
        }
    }

    #[test]
    fn a_batch_carries_one_signature() {
        let txs: Vec<PqAuthTx> = (7..10).map(|nonce| batched(nonce, 3)).collect();
        for tx in &txs {
            let raw = tx.encode();
            assert_eq!(raw[0], PQ_BATCH_TX_TYPE);
            assert_eq!(Tx::decode(&raw), Ok(Tx::Auth(tx.clone())));
            assert_eq!(tx.leads(), tx.fees.nonce == 7);
        }
        // The transactions after the first add under 30 bytes to their calls.
        assert!(txs[1].auth_bytes() < 30);
        assert!(txs[0].encode().len() - txs[1].encode().len() >= lengths(ML_DSA_87).unwrap().1);
        // Only the first transaction carries verification; every member
        // pays for its own bytes and leaf.
        let verify = gas::verify(ML_DSA_87) + gas::BINDING_READ;
        for (index, tx) in txs.iter().enumerate() {
            let verification = if index == 0 { verify } else { 0 };
            assert_eq!(
                tx.surcharge(),
                gas::AUTH_BYTE * tx.auth_bytes() + gas::BATCH_LEAF + verification
            );
        }

        let refused = |tx: &PqAuthTx| Tx::decode(&tx.encode()).is_err();
        let mut signed = batched(8, 3);
        signed.pq_signature = bytes(lengths(ML_DSA_87).unwrap().1);
        assert!(refused(&signed), "a signature after the first");
        let mut unsigned = batched(7, 3);
        unsigned.pq_signature = Bytes::new();
        assert!(refused(&unsigned), "a first without a signature");
        assert!(refused(&batched(10, 3)), "a nonce after the batch");
        assert!(refused(&batched(6, 3)), "a nonce before the batch");
        for (count, valid) in [
            (0, false),
            (1, false),
            (2, true),
            (MAX_BATCH, true),
            (MAX_BATCH + 1, false),
        ] {
            assert_eq!(!refused(&batched(7, count)), valid, "a batch of {count}");
        }
    }

    #[test]
    fn a_batch_message_covers_every_transaction_and_its_place() {
        let txs: Vec<PqAuthTx> = (7..12).map(|nonce| batched(nonce, 5)).collect();
        let leaves: Vec<B256> = txs.iter().map(PqAuthTx::message).collect();
        let message = batch_message(&txs[0], &leaves).unwrap();
        assert_eq!(batch_message(&auth(ML_DSA_87), &leaves), None);
        // A changed, moved, missing or added leaf is another message.
        for i in 0..leaves.len() {
            let mut other = leaves.clone();
            other[i].0[0] ^= 1;
            assert_ne!(batch_message(&txs[0], &other), Some(message));
            let mut other = leaves.clone();
            other.swap(i, (i + 1) % 5);
            assert_ne!(batch_message(&txs[0], &other), Some(message));
            let mut other = leaves.clone();
            other.remove(i);
            assert_ne!(batch_message(&txs[0], &other), Some(message));
        }
        // The same call outside the batch, or in another, is another leaf.
        let mut single = txs[1].clone();
        single.batch = None;
        assert_ne!(single.message(), leaves[1]);
        assert_ne!(batched(8, 6).message(), leaves[1]);
        // Two leaves are not the node above them.
        assert_eq!(batch_root(&[leaves[0]]), leaves[0]);
        assert_ne!(
            batch_root(&[leaves[0], leaves[1], leaves[2]]),
            batch_root(&[batch_root(&leaves[..2]), leaves[2], leaves[2]])
        );
    }

    #[test]
    fn batch_envelope_and_nonce_boundaries() {
        let mut tx = batched(8, 2);
        tx.fees.nonce = u64::MAX - 1;
        tx.batch.as_mut().unwrap().first_nonce = u64::MAX - 2;
        let raw = tx.encode();
        assert_eq!(raw[0], 0x74);
        assert_eq!(Tx::decode(&raw), Ok(Tx::Auth(tx.clone())));
        for ty in [0x19, 0x73, 0x75, 0x77] {
            let mut reserved = raw.clone();
            reserved[0] = ty;
            assert!(Tx::decode(&reserved).is_err());
        }
        tx.fees.nonce = u64::MAX;
        assert_eq!(
            Tx::decode(&tx.encode()),
            Err(Error("nonce outside the batch"))
        );
        tx.batch.as_mut().unwrap().first_nonce += 1;
        assert_eq!(Tx::decode(&tx.encode()), Err(Error("batch size")));
    }

    #[test]
    fn a_submitted_batch_round_trips() {
        let txs: Vec<Vec<u8>> = (7..10).map(|nonce| batched(nonce, 3).encode()).collect();
        let raw = encode_batch(&txs);
        assert_eq!(decode_batch(&raw), Some(txs.clone()));
        let mut trailing = raw.clone();
        trailing.push(0);
        assert_eq!(decode_batch(&trailing), None);
        assert_eq!(decode_batch(&encode_batch(&txs[..1])), None, "one alone");
        assert_eq!(decode_batch(&txs[0]), None);
    }

    #[test]
    fn only_the_canonical_encoding_decodes() {
        for tx in all() {
            let raw = tx.encode();
            let mut trailing = raw.clone();
            trailing.push(0);
            assert!(Tx::decode(&trailing).is_err(), "a byte after the list");
            assert!(Tx::decode(&raw[..raw.len() - 1]).is_err(), "a short list");
            let mut other = raw.clone();
            other[0] = 0x75;
            assert!(Tx::decode(&other).is_err(), "another type");
            // The same fields under another SIP-5 type are another shape.
            other[0] = if raw[0] == PQ_AUTH_TX_TYPE {
                SET_PQ_KEY_TX_TYPE
            } else {
                PQ_AUTH_TX_TYPE
            };
            assert!(Tx::decode(&other).is_err());
        }
        assert!(Tx::decode(&[]).is_err());
        assert!(Tx::decode(&[PQ_AUTH_TX_TYPE]).is_err());
        assert!(Tx::decode(&[PQ_AUTH_TX_TYPE, 0x80]).is_err(), "not a list");

        // An integer with a leading zero byte: the nonce 7 as 0x82 0x00 0x07.
        let tx = auth(ML_DSA_87);
        assert_eq!(with(&tx, 1, &[0x07]), Ok(Tx::Auth(tx.clone())));
        assert_eq!(
            with(&tx, 1, &[0x82, 0x00, 0x07]),
            Err(Error("malformed field"))
        );
        assert_eq!(with(&tx, 1, &[0x81, 0x07]), Err(Error("malformed field")));
    }

    /// `tx` decoded with its field `at` encoded as `bytes` instead.
    fn with(tx: &PqAuthTx, at: usize, bytes: &[u8]) -> Result<Tx> {
        let mut fields = tx.unsigned();
        fields.push(&tx.pq_signature);
        let mut payload = Vec::new();
        for (i, field) in fields.iter().enumerate() {
            match i == at {
                true => payload.extend(bytes),
                false => field.encode(&mut payload),
            }
        }
        let mut raw = vec![PQ_AUTH_TX_TYPE];
        Header {
            list: true,
            payload_length: payload.len(),
        }
        .encode(&mut raw);
        raw.extend(payload);
        Tx::decode(&raw)
    }

    fn pq_tuple(alg: u8) -> PqTuple {
        PqTuple {
            chain_id: 1329,
            delegate: Address::repeat_byte(4),
            nonce: 3,
            authority: Address::repeat_byte(5),
            alg_id: alg,
            pq_signature: bytes(lengths(alg).unwrap().1),
        }
    }

    fn classical_tuple() -> SignedAuthorization {
        let inner = alloy_eips::eip7702::Authorization {
            chain_id: U256::from(1329),
            address: Address::repeat_byte(4),
            nonce: 3,
        };
        SignedAuthorization::new_unchecked(inner, 1, U256::from(6), U256::from(7))
    }

    #[test]
    fn an_authorization_list_holds_only_pq_tuples() {
        let bare = auth(ML_DSA_87);
        for alg in [ML_DSA_87, SLH_DSA_SHAKE_192F] {
            let tuple = pq_tuple(alg);
            let mut tx = bare.clone();
            tx.authorization_list = vec![
                Authorization::Classical(classical_tuple()),
                Authorization::Pq(tuple.clone()),
            ];
            assert!(Tx::decode(&tx.encode()).is_err());
            tx.authorization_list.remove(0);
            assert_eq!(Tx::decode(&tx.encode()), Ok(Tx::Auth(tx.clone())));
            // Only the tuple a bound key signs adds to what the transaction
            // counts and pays for authentication, header included.
            let counted = alloy_rlp::encode(&tuple).len() as u64;
            assert_eq!(counted, tuple.length() as u64);
            assert_eq!(tx.auth_bytes(), bare.auth_bytes() + counted);
            let verify = gas::verify(alg) + gas::BINDING_READ;
            let added = gas::AUTH_BYTE * counted + verify;
            assert_eq!(tx.surcharge(), bare.surcharge() + added);
            // The sender signs for the list, signatures included.
            assert_ne!(tx.message(), bare.message());
            let mut other = tx.clone();
            other.authorization_list.pop();
            assert_ne!(tx.message(), other.message());
        }
        // A tuple's signature covers every other field of it, and is no
        // other message of SIP-5.
        let tuple = pq_tuple(ML_DSA_87);
        let message = tuple.message();
        let changed: [fn(&mut PqTuple); 6] = [
            |t| t.chain_id += 1,
            |t| t.delegate = Address::ZERO,
            |t| t.nonce += 1,
            |t| t.authority = Address::ZERO,
            |t| t.alg_id = SLH_DSA_SHAKE_192F,
            |t| t.pq_signature = Bytes::new(),
        ];
        for (i, change) in changed.into_iter().enumerate() {
            let mut other = tuple.clone();
            change(&mut other);
            assert_eq!(other.message() == message, i == 5, "field {i}");
        }
        let fields = tuple.unsigned();
        for kind in [AUTH_KIND_BIND, AUTH_KIND_POP, AUTH_KIND_CREATE_POP] {
            assert_ne!(auth_message(kind, &fields), message);
        }
    }

    #[test]
    fn only_a_whole_tuple_of_a_known_form_decodes() {
        let tx = auth(ML_DSA_87);
        let tuple = pq_tuple(ML_DSA_87);
        // The list holding one entry of `items`, each already encoded.
        let entry = |items: &[Vec<u8>]| {
            let entry = items.concat();
            let mut list = Vec::new();
            alloy_rlp::encode_list::<&[u8], [u8]>(&[&entry], &mut list);
            // `encode_list` wrote the entry as a string: make it a list.
            let mut out = Vec::new();
            let inner = Header {
                list: true,
                payload_length: entry.len(),
            };
            Header {
                list: true,
                payload_length: inner.length() + entry.len(),
            }
            .encode(&mut out);
            inner.encode(&mut out);
            out.extend(entry);
            out
        };
        let item = |field: &dyn Encodable| {
            let mut out = Vec::new();
            field.encode(&mut out);
            out
        };
        let pq: Vec<Vec<u8>> = tuple
            .unsigned()
            .iter()
            .map(|f| item(*f))
            .chain([item(&tuple.pq_signature)])
            .collect();
        let classical = classical_tuple();
        let old: Vec<Vec<u8>> = vec![
            item(&classical.chain_id),
            item(&classical.address),
            item(&classical.nonce),
            item(&classical.y_parity()),
            item(&classical.r()),
            item(&classical.s()),
        ];
        let mut want = tx.clone();
        want.authorization_list = vec![Authorization::Pq(tuple.clone())];
        assert_eq!(with(&tx, 9, &entry(&pq)), Ok(Tx::Auth(want.clone())));
        assert!(with(&tx, 9, &entry(&old)).is_err());

        let wide = item(&(U256::from(u64::MAX) + U256::from(1)));
        let short = item(&bytes(19));
        let long = item(&bytes(21));
        let signature = lengths(ML_DSA_87).unwrap().1;
        // The tuple with item `at` encoded as `bytes` instead.
        let change = |tuple: &[Vec<u8>], at: usize, bytes: Vec<u8>| {
            let mut items = tuple.to_vec();
            items[at] = bytes;
            entry(&items)
        };
        let refused: Vec<(&str, Vec<u8>)> = vec![
            ("an entry that is no list", vec![0xc1, 0x80]),
            ("five items", entry(&old[..5])),
            (
                "eight items",
                entry(&[pq.clone(), vec![vec![0x01]]].concat()),
            ),
            ("a dual tuple", change(&pq, 0, vec![0x02])),
            ("a form of zero", change(&pq, 0, vec![0x80])),
            (
                "a chain id with a zero byte",
                change(&pq, 1, vec![0x82, 0, 1]),
            ),
            ("a chain id over 64 bits", change(&pq, 1, wide.clone())),
            (
                "a classical chain id over 64 bits",
                change(&old, 0, wide.clone()),
            ),
            ("a nonce over 64 bits", change(&pq, 3, wide.clone())),
            ("a classical nonce over 64 bits", change(&old, 2, wide)),
            ("a short delegate", change(&pq, 2, short.clone())),
            ("a long delegate", change(&pq, 2, long.clone())),
            ("a short authority", change(&pq, 4, short)),
            ("a long authority", change(&pq, 4, long)),
            ("an unknown algorithm", change(&pq, 5, vec![0x03])),
            (
                "a short signature",
                change(&pq, 6, item(&bytes(signature - 1))),
            ),
            (
                "a long signature",
                change(&pq, 6, item(&bytes(signature + 1))),
            ),
            ("no signature", change(&pq, 6, vec![0x80])),
            ("a list for a signature", change(&pq, 6, vec![0xc0])),
        ];
        for (what, list) in refused {
            assert!(with(&tx, 9, &list).is_err(), "{what}");
        }
        // A contract creation delegates nothing.
        let mut creation = tx.clone();
        creation.to = TxKind::Create;
        assert!(Tx::decode(&creation.encode()).is_ok());
        creation.authorization_list = vec![Authorization::Pq(tuple)];
        assert_eq!(
            Tx::decode(&creation.encode()),
            Err(Error("authorization list on a contract creation"))
        );
    }

    #[test]
    fn keys_and_signatures_have_their_profiles_lengths() {
        let refused = |tx: Tx| Tx::decode(&tx.encode()).is_err();
        for alg in [ML_DSA_87, SLH_DSA_SHAKE_192F] {
            let (pk, sig) = lengths(alg).unwrap();
            for len in [0, sig - 1, sig + 1] {
                let mut tx = auth(alg);
                tx.pq_signature = bytes(len);
                assert!(refused(Tx::Auth(tx)));
                let mut tx = set_key(alg);
                tx.pop = bytes(len);
                assert!(refused(Tx::SetKey(tx)));
                let mut tx = create(alg);
                tx.pop = bytes(len);
                assert!(refused(Tx::Create(tx)));
            }
            for len in [0, pk - 1, pk + 1] {
                let mut tx = set_key(alg);
                tx.pk_pq = bytes(len);
                assert!(refused(Tx::SetKey(tx)));
                let mut tx = create(alg);
                tx.pk_pq = bytes(len);
                assert!(refused(Tx::Create(tx)));
            }
            for signature in [bytes(64), parity(0), parity(1), parity(2), parity(27)] {
                let tx = auth(alg);
                let mut fields = tx.unsigned();
                fields.extend::<[&dyn Encodable; 2]>([&signature, &tx.pq_signature]);
                assert!(Tx::decode(&typed(tx.ty(), &fields)).is_err());
                let tx = set_key(alg);
                let mut fields = tx.unsigned();
                fields.extend::<[&dyn Encodable; 4]>([
                    &tx.payer_pq_signature,
                    &signature,
                    &tx.auth_pq_signature,
                    &tx.pop,
                ]);
                assert!(Tx::decode(&typed(SET_PQ_KEY_TX_TYPE, &fields)).is_err());
            }
            // A payer without a binding carries no PQ signature.
            let mut tx = set_key(alg);
            tx.payer_alg_id = 0;
            tx.payer_pq_signature = bytes(lengths(ML_DSA_87).unwrap().1);
            assert!(refused(Tx::SetKey(tx)));
        }
        for unknown in [0, 3, 0xff] {
            let mut tx = auth(ML_DSA_87);
            tx.alg_id = unknown;
            assert!(refused(Tx::Auth(tx)));
        }
    }

    #[test]
    fn standalone_message_matches_wire_without_its_signature() {
        let mut tx = auth(crate::ML_DSA_65);
        for data_len in [0, 1, 55, 56, 256] {
            tx.data = bytes(data_len);
            if data_len == 256 {
                tx.authorization_list
                    .push(Authorization::Pq(pq_tuple(ML_DSA_87)));
            }
            let wire = tx.encode();
            let fields = payload(&mut &wire[1..]).unwrap();
            let unsigned = &fields[..fields.len() - tx.pq_signature.length()];
            let mut expected = vec![PQ_AUTH_TX_TYPE];
            Header {
                list: true,
                payload_length: unsigned.len(),
            }
            .encode(&mut expected);
            expected.extend_from_slice(unsigned);
            assert_eq!(tx.message(), keccak256(expected));
        }
    }

    #[test]
    fn each_signature_signs_its_own_message() {
        let (set, created) = (set_key(ML_DSA_87), create(ML_DSA_87));
        let messages = [
            auth(ML_DSA_87).message(),
            set.message(),
            set.binding_message(),
            set.pop_message(),
            created.message(),
            created.pop_message(),
        ];
        for (i, a) in messages.iter().enumerate() {
            for b in &messages[i + 1..] {
                assert_ne!(a, b);
            }
        }
        // A signature is not part of what it signs; every other field is.
        let mut tx = auth(ML_DSA_87);
        let message = tx.message();
        tx.pq_signature = bytes(1);
        assert_eq!(tx.message(), message);
        tx.fees.nonce += 1;
        assert_ne!(tx.message(), message);
        let mut other = auth(ML_DSA_87);
        other.fees.chain_id += 1;
        assert_ne!(other.message(), message);
    }
}
