//! The three SIP-5 transactions: their canonical RLP encodings and the
//! messages their signatures cover. Decoding refuses trailing bytes,
//! non-minimal integers and every field whose length is not the one its
//! algorithm fixes.
//!
//! PIN: a field SIP-5 calls omitted is not representable in a fixed-length
//! RLP list, so `activate_height` and `transition_mode` are always explicit.
//! PoC limit: `PQAuthTx.authorization_list` must be empty; the extended
//! EIP-7702 tuples are not implemented.

use alloy_eips::eip2930::AccessList;
use alloy_primitives::{keccak256, Address, Bytes, Signature, TxKind, B256, U256};
use alloy_rlp::{Decodable, Encodable, Header};

use crate::{
    gas, lengths, AUTH_KIND_BIND, AUTH_KIND_CREATE_POP, AUTH_KIND_POP, CREATE_PQ_ACCOUNT_TX_TYPE,
    PQ_AUTH_TX_TYPE, SET_PQ_KEY_TX_TYPE,
};

/// The longest signature of any profile, bounding a field whose algorithm
/// only state names.
const MAX_SIGNATURE: usize = 7856 + 2 + 32 * crate::batch::MAX_DEPTH;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(pub &'static str);

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

type Result<T> = std::result::Result<T, Error>;

/// The fee fields every SIP-5 transaction starts with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fees {
    pub chain_id: u64,
    pub nonce: u64,
    pub max_priority_fee_per_gas: u128,
    pub max_fee_per_gas: u128,
    pub gas_limit: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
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

fn list(fields: &[&dyn Encodable]) -> Vec<u8> {
    let payload_length = fields.iter().map(|f| f.length()).sum();
    let mut out = Vec::with_capacity(payload_length + 9);
    Header {
        list: true,
        payload_length,
    }
    .encode(&mut out);
    for f in fields {
        f.encode(&mut out);
    }
    out
}

fn encoded(fields: &[&dyn Encodable]) -> u64 {
    fields.iter().map(|f| f.length() as u64).sum()
}

fn typed(ty: u8, fields: &[&dyn Encodable]) -> Vec<u8> {
    let mut out = vec![ty];
    out.extend(list(fields));
    out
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

/// The empty `authorization_list`.
struct NoAuthorizations;

impl Encodable for NoAuthorizations {
    fn encode(&self, out: &mut dyn alloy_rlp::BufMut) {
        out.put_u8(0xc0);
    }

    fn length(&self) -> usize {
        1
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

/// A byte string that is empty or exactly `len` bytes.
fn optional(buf: &mut &[u8], len: usize, what: &'static str) -> Result<Bytes> {
    let bytes: Bytes = field(buf)?;
    if bytes.is_empty() || bytes.len() == len {
        Ok(bytes)
    } else {
        Err(Error(what))
    }
}

fn exact(buf: &mut &[u8], len: usize, what: &'static str) -> Result<Bytes> {
    let bytes = optional(buf, len, what)?;
    if bytes.is_empty() {
        return Err(Error(what));
    }
    Ok(bytes)
}

/// The key and signature lengths of `alg`, which this client must implement.
fn profile(alg: u8) -> Result<(usize, usize)> {
    lengths(alg).ok_or(Error("unknown algorithm"))
}

/// A payer's PQ signature: empty when `payer_alg_id` is zero.
fn payer_signature(buf: &mut &[u8], payer_alg_id: u8) -> Result<Bytes> {
    if payer_alg_id == 0 {
        return optional(buf, 0, "PQ signature of a payer without a binding");
    }
    optional(buf, profile(payer_alg_id)?.1, "payer PQ signature length")
}

impl PqAuthTx {
    fn unsigned(&self) -> Vec<&dyn Encodable> {
        let mut f = self.fees.fields().to_vec();
        f.extend::<[&dyn Encodable; 7]>([
            &self.to,
            &self.value,
            &self.data,
            &self.access_list,
            &NoAuthorizations,
            &self.sender,
            &self.alg_id,
        ]);
        f
    }

    /// SIP-5 `tx_message`.
    pub fn message(&self) -> B256 {
        keccak256(typed(PQ_AUTH_TX_TYPE, &self.unsigned()))
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut f = self.unsigned();
        f.extend::<[&dyn Encodable; 2]>([&self.classical_signature, &self.pq_signature]);
        typed(PQ_AUTH_TX_TYPE, &f)
    }

    /// The bytes `G_auth_byte` and `MaxPQAuthBytesPerBlock` count: the
    /// encoded sender, algorithm and signatures.
    pub fn auth_bytes(&self) -> u64 {
        encoded(&[
            &self.sender,
            &self.alg_id,
            &self.classical_signature,
            &self.pq_signature,
        ])
    }

    /// The gas SIP-5 adds to the transaction's intrinsic gas.
    pub fn surcharge(&self) -> u64 {
        let ecdsa = if self.classical_signature.is_empty() {
            0
        } else {
            gas::ADDITIONAL_ECDSA
        };
        gas::AUTH_BYTE * self.auth_bytes() + gas::verify(self.alg_id) + gas::BINDING_READ + ecdsa
    }

    fn decode(buf: &mut &[u8]) -> Result<Self> {
        let fees = Fees::decode(buf)?;
        let (to, value, data, access_list) = (field(buf)?, field(buf)?, field(buf)?, field(buf)?);
        match buf.split_first() {
            Some((0xc0, rest)) => *buf = rest,
            _ => return Err(Error("authorization list is not empty")),
        }
        let sender = field(buf)?;
        let alg_id: u8 = field(buf)?;
        Ok(Self {
            fees,
            to,
            value,
            data,
            access_list,
            sender,
            alg_id,
            classical_signature: optional(buf, 65, "classical signature length")?,
            pq_signature: {
                let field: Bytes = field(buf)?;
                // PIN: a batch member's proof may stand in for or follow it.
                crate::batch::split(&field, profile(alg_id)?.1)
                    .ok_or(Error("PQ signature length"))?;
                field
            },
        })
    }
}

impl SetPqKeyTx {
    fn unsigned(&self) -> Vec<&dyn Encodable> {
        let mut f = self.fees.fields().to_vec();
        f.extend::<[&dyn Encodable; 8]>([
            &self.payer,
            &self.address,
            &self.alg_id,
            &self.pk_pq,
            &self.migration_nonce,
            &self.activate_height,
            &self.transition_mode,
            &self.payer_alg_id,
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
                &self.activate_height,
                &self.transition_mode,
            ],
        )
    }

    /// SIP-5 `set_key_message`, which the payer signs.
    pub fn message(&self) -> B256 {
        keccak256(typed(SET_PQ_KEY_TX_TYPE, &self.unsigned()))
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
        f.extend::<[&dyn Encodable; 5]>([
            &self.payer_classical_signature,
            &self.payer_pq_signature,
            &self.auth_classical_signature,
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
        let (migration_nonce, activate_height, transition_mode) =
            (field(buf)?, field(buf)?, field(buf)?);
        let payer_alg_id: u8 = field(buf)?;
        let payer_classical_signature = optional(buf, 65, "classical signature length")?;
        let payer_pq_signature = payer_signature(buf, payer_alg_id)?;
        let auth_classical_signature = optional(buf, 65, "classical signature length")?;
        let auth_pq_signature: Bytes = field(buf)?;
        if auth_pq_signature.len() > MAX_SIGNATURE {
            return Err(Error("authorization PQ signature length"));
        }
        Ok(Self {
            fees,
            payer,
            address,
            alg_id,
            pk_pq,
            migration_nonce,
            activate_height,
            transition_mode,
            payer_alg_id,
            payer_classical_signature,
            payer_pq_signature,
            auth_classical_signature,
            auth_pq_signature,
            pop: exact(buf, sig_len, "proof of possession length")?,
        })
    }
}

impl CreatePqAccountTx {
    fn unsigned(&self) -> Vec<&dyn Encodable> {
        let mut f = self.fees.fields().to_vec();
        f.extend::<[&dyn Encodable; 6]>([
            &self.payer,
            &self.alg_id,
            &self.pk_pq,
            &self.creation_salt,
            &self.initial_value,
            &self.payer_alg_id,
        ]);
        f
    }

    /// SIP-5 `create_tx_message`, which the payer signs.
    pub fn message(&self) -> B256 {
        keccak256(typed(CREATE_PQ_ACCOUNT_TX_TYPE, &self.unsigned()))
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
            ],
        )
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut f = self.unsigned();
        f.extend::<[&dyn Encodable; 3]>([
            &self.payer_classical_signature,
            &self.payer_pq_signature,
            &self.pop,
        ]);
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
            payer_classical_signature: optional(buf, 65, "classical signature length")?,
            payer_pq_signature: payer_signature(buf, payer_alg_id)?,
            pop: exact(buf, sig_len, "proof of possession length")?,
        })
    }
}

impl Tx {
    /// Decodes the EIP-2718 bytes of a SIP-5 transaction.
    pub fn decode(raw: &[u8]) -> Result<Self> {
        let (ty, mut buf) = raw.split_first().ok_or(Error("empty transaction"))?;
        let header = Header::decode(&mut buf).map_err(|_| Error("malformed list"))?;
        if !header.list || header.payload_length != buf.len() {
            return Err(Error("not one list of the transaction's length"));
        }
        let tx = match *ty {
            PQ_AUTH_TX_TYPE => Self::Auth(PqAuthTx::decode(&mut buf)?),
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
                &tx.payer_classical_signature,
                &tx.payer_pq_signature,
                &tx.auth_classical_signature,
                &tx.auth_pq_signature,
                &tx.pop,
            ]),
            Self::Create(tx) => encoded(&[
                &tx.payer,
                &tx.alg_id,
                &tx.pk_pq,
                &tx.payer_alg_id,
                &tx.payer_classical_signature,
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
    use crate::{ML_DSA_44, SLH_DSA_SHA2_128S, SOLO};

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

    fn auth(alg: u8) -> PqAuthTx {
        PqAuthTx {
            fees: fees(),
            to: TxKind::Call(Address::repeat_byte(1)),
            value: U256::from(5),
            data: bytes(3),
            access_list: AccessList::default(),
            sender: Address::repeat_byte(2),
            alg_id: alg,
            classical_signature: Bytes::new(),
            pq_signature: bytes(lengths(alg).unwrap().1),
        }
    }

    fn set_key(alg: u8) -> SetPqKeyTx {
        let (pk, sig) = lengths(alg).unwrap();
        SetPqKeyTx {
            fees: fees(),
            payer: Address::repeat_byte(3),
            address: Address::repeat_byte(4),
            alg_id: alg,
            pk_pq: bytes(pk),
            migration_nonce: 2,
            activate_height: 900,
            transition_mode: SOLO,
            payer_alg_id: 0,
            payer_classical_signature: bytes(65),
            payer_pq_signature: Bytes::new(),
            auth_classical_signature: bytes(65),
            auth_pq_signature: Bytes::new(),
            pop: bytes(sig),
        }
    }

    fn create(alg: u8) -> CreatePqAccountTx {
        let (pk, sig) = lengths(alg).unwrap();
        CreatePqAccountTx {
            fees: fees(),
            payer: Address::repeat_byte(5),
            alg_id: alg,
            pk_pq: bytes(pk),
            creation_salt: B256::repeat_byte(6),
            initial_value: U256::from(10),
            payer_alg_id: ML_DSA_44,
            payer_classical_signature: Bytes::new(),
            payer_pq_signature: bytes(lengths(ML_DSA_44).unwrap().1),
            pop: bytes(sig),
        }
    }

    fn all() -> Vec<Tx> {
        [ML_DSA_44, SLH_DSA_SHA2_128S]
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

    #[test]
    fn only_the_canonical_encoding_decodes() {
        for tx in all() {
            let raw = tx.encode();
            let mut trailing = raw.clone();
            trailing.push(0);
            assert!(Tx::decode(&trailing).is_err(), "a byte after the list");
            assert!(Tx::decode(&raw[..raw.len() - 1]).is_err(), "a short list");
            let mut other = raw.clone();
            other[0] = 0x73;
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
        let tx = auth(ML_DSA_44);
        let mut fields = tx.unsigned();
        fields.extend::<[&dyn Encodable; 2]>([&tx.classical_signature, &tx.pq_signature]);
        // The transaction with field `at` encoded as `bytes` instead.
        let with = |at: usize, bytes: &[u8]| {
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
            raw
        };
        assert_eq!(Tx::decode(&with(1, &[0x07])), Ok(Tx::Auth(tx.clone())));
        assert_eq!(
            Tx::decode(&with(1, &[0x82, 0x00, 0x07])),
            Err(Error("malformed field"))
        );
        assert_eq!(
            Tx::decode(&with(1, &[0x81, 0x07])),
            Err(Error("malformed field"))
        );
        // The extended EIP-7702 tuples are not implemented: any
        // authorization is refused, not ignored.
        assert_eq!(
            Tx::decode(&with(9, &[0xc1, 0xc0])),
            Err(Error("authorization list is not empty"))
        );
    }

    #[test]
    fn keys_and_signatures_have_their_profiles_lengths() {
        let refused = |tx: Tx| Tx::decode(&tx.encode()).is_err();
        for alg in [ML_DSA_44, SLH_DSA_SHA2_128S] {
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
            let mut tx = auth(alg);
            tx.classical_signature = bytes(64);
            assert!(refused(Tx::Auth(tx)));
            let mut tx = auth(alg);
            tx.classical_signature = bytes(65);
            assert!(!refused(Tx::Auth(tx)), "a dual signature");
            // A payer without a binding carries no PQ signature.
            let mut tx = set_key(alg);
            tx.payer_pq_signature = bytes(lengths(ML_DSA_44).unwrap().1);
            assert!(refused(Tx::SetKey(tx)));
        }
        for unknown in [0, 3, 0xff] {
            let mut tx = auth(ML_DSA_44);
            tx.alg_id = unknown;
            assert!(refused(Tx::Auth(tx)));
        }
    }

    #[test]
    fn each_signature_signs_its_own_message() {
        let (set, created) = (set_key(ML_DSA_44), create(ML_DSA_44));
        let messages = [
            auth(ML_DSA_44).message(),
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
        let mut tx = auth(ML_DSA_44);
        let message = tx.message();
        tx.pq_signature = bytes(1);
        assert_eq!(tx.message(), message);
        tx.fees.nonce += 1;
        assert_ne!(tx.message(), message);
        let mut other = auth(ML_DSA_44);
        other.fees.chain_id += 1;
        assert_ne!(other.message(), message);
    }
}
