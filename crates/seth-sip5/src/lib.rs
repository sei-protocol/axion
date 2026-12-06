//! SIP-5: post-quantum account authorization. This crate holds what needs no
//! execution engine: the constants, the three transaction encodings and
//! their signing messages ([`tx`]), the registry's storage layout
//! ([`state`]) and the authorization mode table ([`mode`]).
//!
//! Every value SIP-5 leaves open is marked `PIN` where it is chosen.

pub mod auth;
pub mod mode;
pub mod state;
pub mod tx;

use alloy_primitives::{address, keccak256, Address};

pub use seth_pq::account::{
    lengths, FN_DSA_512, ML_DSA_44, ML_DSA_87, SLH_DSA_SHA2_128S, SLH_DSA_SHA2_192F,
};

pub const PQ_AUTH_TX_TYPE: u8 = 0x70;
pub const SET_PQ_KEY_TX_TYPE: u8 = 0x71;
/// PIN: SIP-5 names `CREATE_PQ_ACCOUNT_TX_TYPE` without a value.
pub const CREATE_PQ_ACCOUNT_TX_TYPE: u8 = 0x72;
/// PIN: a `PQAuthTx` authorized with its sender's other transactions of one
/// batch by the one signature the batch's first transaction carries.
pub const PQ_BATCH_TX_TYPE: u8 = 0x73;
/// PIN: the type of the message a batch's signature covers, and of the list
/// of a batch's transactions that a sender submits whole.
pub const PQ_BATCH_TYPE: u8 = 0x74;
/// PIN: the most transactions one signature authorizes.
pub const MAX_BATCH: u16 = 256;
/// A transaction of a relayed batch: its sender let a relayer sign for it.
pub const PQ_RELAY_TX_TYPE: u8 = 0x75;
/// The message a relayer signs for a relayed batch, and the batch as its
/// relayer submits it.
pub const PQ_RELAY_TYPE: u8 = 0x76;

pub const SOLO: u8 = 0x00;
pub const DUAL: u8 = 0x01;
pub const NO_CUTOFF: u64 = u64::MAX;

const PQADDR_TAG: &[u8; 16] = b"SEI_PQ_ADDR_V1__";
const PQCREATE_TAG: &[u8; 16] = b"SEI_PQ_CREATE_V1";

pub const AUTH_KIND_BIND: u8 = 0x01;
pub const AUTH_KIND_POP: u8 = 0x02;
pub const AUTH_KIND_CREATE_POP: u8 = 0x04;

/// PIN: the native system address that holds the registry and the SIP-5
/// parameters as EVM storage, so the AppHash, snapshots and state sync cover
/// them without a new store.
pub const REGISTRY: Address = address!("0x0000000000000000000000000000000000005105");

/// The gas schedule. SIP-5 gives draft values for the first four; the rest
/// are PIN. `G_binding_create` and `G_binding_replace` are not constants:
/// the registry pays the EVM's price for each storage word it writes.
pub mod gas {
    use super::{FN_DSA_512, ML_DSA_44, ML_DSA_87, SLH_DSA_SHA2_128S, SLH_DSA_SHA2_192F};

    pub const ADDITIONAL_ECDSA: u64 = 3_000;
    pub const BINDING_READ: u64 = 2_100;
    pub const AUTH_BYTE: u64 = 16;
    /// PIN: one account and binding lookup of `CreatePQAccountTx`.
    pub const CREATE_PROBE: u64 = 2 * BINDING_READ;
    /// PIN: hashing one batched transaction into its batch's root.
    pub const BATCH_LEAF: u64 = 100;
    /// Reading a sender's grant to its relayer: four cold storage slots.
    pub const RELAY_READ: u64 = 4 * BINDING_READ;

    /// `G_pq_verify`. PIN for SLH-DSA-SHA2-128s: ML-DSA-44's 50,000 scaled
    /// by the measured verification time ratio of about 24, and for
    /// FN-DSA-512 by its ratio of about a fifth, for ML-DSA-87 of 2.6 and
    /// for SLH-DSA-SHA2-192f of 68.
    pub const fn verify(alg: u8) -> u64 {
        match alg {
            ML_DSA_44 => 50_000,
            SLH_DSA_SHA2_128S => 1_200_000,
            FN_DSA_512 => 10_000,
            ML_DSA_87 => 130_000,
            SLH_DSA_SHA2_192F => 3_400_000,
            _ => u64::MAX,
        }
    }
}

/// SIP-5 `pq_address`.
pub fn pq_address(alg: u8, pk: &[u8]) -> Address {
    let hash = keccak256([&PQADDR_TAG[..], &[alg], pk].concat());
    Address::from_slice(&hash[12..])
}

/// SIP-5 `create_address(i)`.
pub fn create_address(create_pop_message: &[u8; 32], i: u64) -> Address {
    let hash = keccak256([&PQCREATE_TAG[..], create_pop_message, &i.to_be_bytes()].concat());
    Address::from_slice(&hash[12..])
}

/// Whether deterministic registration and assigned creation must skip
/// `address`: PIN, the precompile and native range below `0x10000` plus the
/// registry itself. Networks with other native addresses add them here.
pub fn reserved(address: Address) -> bool {
    address[..17].iter().all(|b| *b == 0)
}
