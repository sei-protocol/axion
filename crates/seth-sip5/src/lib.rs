//! SIP-5: post-quantum account authorization. This crate holds what needs no
//! execution engine: the constants, the three transaction encodings and
//! their signing messages ([`tx`]), the registry's storage layout
//! ([`state`]) and the authorization mode table ([`mode`]).
//!
//! Every value SIP-5 leaves open is marked `PIN` where it is chosen.

pub mod registry;

#[cfg(feature = "pq")]
pub mod auth;
#[cfg(feature = "pq")]
pub mod mode;
#[cfg(feature = "pq")]
pub mod state;
#[cfg(feature = "pq")]
pub mod tx;

pub use registry::REGISTRY;

#[cfg(feature = "pq")]
use alloy_primitives::{keccak256, Address};

#[cfg(feature = "pq")]
pub use seth_pq::account::{
    lengths, scheme, Scheme, MAX_SIGNATURE, ML_DSA_44, ML_DSA_65, ML_DSA_87, RETIRED, SCHEMES,
    SLH_DSA_SHAKE_192F,
};

#[cfg(feature = "pq")]
pub const PQ_AUTH_TX_TYPE: u8 = 0x70;
#[cfg(feature = "pq")]
pub const SET_PQ_KEY_TX_TYPE: u8 = 0x71;
/// PIN: SIP-5 names `CREATE_PQ_ACCOUNT_TX_TYPE` without a value.
#[cfg(feature = "pq")]
pub const CREATE_PQ_ACCOUNT_TX_TYPE: u8 = 0x72;
/// A `PQAuthTx` authorized with its sender's other transactions of one
/// batch by the one signature the batch's first transaction carries.
#[cfg(feature = "pq")]
pub const PQ_BATCH_TX_TYPE: u8 = 0x74;
/// The domain of the message a batch's signature covers, and the prefix of the list
/// of a batch's transactions that a sender submits whole.
#[cfg(feature = "pq")]
pub const PQ_BATCH_TYPE: u8 = 0x75;
/// Relayed transactions decode but cannot yet be authorized.
#[cfg(feature = "pq")]
pub const PQ_RELAY_TX_TYPE: u8 = 0x76;
#[cfg(feature = "pq")]
pub const PQ_RELAY_TYPE: u8 = 0x77;
/// PIN: the most transactions one signature authorizes.
#[cfg(feature = "pq")]
pub const MAX_BATCH: u16 = 256;

#[cfg(feature = "pq")]
pub fn is_transaction_type(ty: u8) -> bool {
    matches!(
        ty,
        PQ_AUTH_TX_TYPE
            | SET_PQ_KEY_TX_TYPE
            | CREATE_PQ_ACCOUNT_TX_TYPE
            | PQ_BATCH_TX_TYPE
            | PQ_RELAY_TX_TYPE
    )
}

#[cfg(feature = "pq")]
pub const SOLO: u8 = 0x00;
#[cfg(feature = "pq")]
pub const DUAL: u8 = 0x01;
#[cfg(feature = "pq")]
pub const NO_CUTOFF: u64 = u64::MAX;

#[cfg(feature = "pq")]
const PQADDR_TAG: &[u8; 16] = b"SEI_PQ_ADDR_V1__";
#[cfg(feature = "pq")]
const PQCREATE_TAG: &[u8; 16] = b"SEI_PQ_CREATE_V1";

#[cfg(feature = "pq")]
pub const AUTH_KIND_BIND: u8 = 0x01;
#[cfg(feature = "pq")]
pub const AUTH_KIND_POP: u8 = 0x02;
#[cfg(feature = "pq")]
pub const AUTH_KIND_TUPLE: u8 = 0x03;
#[cfg(feature = "pq")]
pub const AUTH_KIND_CREATE_POP: u8 = 0x04;

/// The gas schedule. SIP-5 gives draft values for the first four; the rest
/// are PIN. `G_binding_create` and `G_binding_replace` are not constants:
/// the registry pays the EVM's price for each storage word it writes.
#[cfg(feature = "pq")]
pub mod gas {
    pub const ADDITIONAL_ECDSA: u64 = 3_000;
    pub const BINDING_READ: u64 = 2_100;
    pub const AUTH_BYTE: u64 = 16;
    /// PIN: one account and binding lookup of `CreatePQAccountTx`.
    pub const CREATE_PROBE: u64 = 2 * BINDING_READ;
    /// PIN: hashing one batched transaction into its batch's root.
    pub const BATCH_LEAF: u64 = 100;
    pub const RELAY_READ: u64 = 8_400;

    /// `G_pq_verify`, which the scheme registry states.
    pub const fn verify(alg: u8) -> u64 {
        match super::scheme(alg) {
            Some(scheme) => scheme.verify_gas,
            None => u64::MAX,
        }
    }
}

/// SIP-5 `pq_address`.
#[cfg(feature = "pq")]
pub fn pq_address(alg: u8, pk: &[u8]) -> Address {
    let hash = keccak256([&PQADDR_TAG[..], &[alg], pk].concat());
    Address::from_slice(&hash[12..])
}

/// SIP-5 `create_address(i)`.
#[cfg(feature = "pq")]
pub fn create_address(create_pop_message: &[u8; 32], i: u64) -> Address {
    let hash = keccak256([&PQCREATE_TAG[..], create_pop_message, &i.to_be_bytes()].concat());
    Address::from_slice(&hash[12..])
}

/// Whether deterministic registration and assigned creation must skip
/// `address`: PIN, the precompile and native range below `0x1000000` (17
/// leading zero bytes) plus the registry itself. Networks with other native
/// addresses add them here.
#[cfg(feature = "pq")]
pub fn reserved(address: Address) -> bool {
    address[..17].iter().all(|b| *b == 0)
}
