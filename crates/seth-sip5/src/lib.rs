//! SIP-5: post-quantum account authorization. This crate holds what needs no
//! execution engine: the constants, the three transaction encodings and
//! their signing messages ([`tx`]), the registry's storage layout
//! ([`state`]) and the authorization mode table ([`mode`]).
//!
//! Every value SIP-5 leaves open is marked `PIN` where it is chosen.

pub mod mode;
pub mod state;
pub mod tx;

use alloy_primitives::{address, keccak256, Address};

pub use seth_pq::account::{lengths, ML_DSA_44, SLH_DSA_SHA2_128S};

pub const PQ_AUTH_TX_TYPE: u8 = 0x70;
pub const SET_PQ_KEY_TX_TYPE: u8 = 0x71;
/// PIN: SIP-5 names `CREATE_PQ_ACCOUNT_TX_TYPE` without a value.
pub const CREATE_PQ_ACCOUNT_TX_TYPE: u8 = 0x72;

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
/// are PIN.
pub mod gas {
    use super::{ML_DSA_44, SLH_DSA_SHA2_128S};

    pub const ADDITIONAL_ECDSA: u64 = 3_000;
    pub const BINDING_READ: u64 = 2_100;
    pub const AUTH_BYTE: u64 = 16;
    /// PIN: one account and binding lookup of `CreatePQAccountTx`.
    pub const CREATE_PROBE: u64 = 2 * BINDING_READ;

    /// `G_pq_verify`. PIN for SLH-DSA-SHA2-128s: ML-DSA-44's 50,000 scaled
    /// by the measured verification time ratio of about 24.
    pub const fn verify(alg: u8) -> u64 {
        match alg {
            ML_DSA_44 => 50_000,
            SLH_DSA_SHA2_128S => 1_200_000,
            _ => u64::MAX,
        }
    }

    /// PIN: `G_binding_create`, Sei's 72,000 gas per new storage slot over
    /// the slots a binding of `alg` fills.
    pub const fn binding_create(alg: u8) -> u64 {
        72_000 * super::state::slots(alg)
    }

    /// PIN: `G_binding_replace`, a quarter of creation: the slots exist.
    pub const fn binding_replace(alg: u8) -> u64 {
        binding_create(alg) / 4
    }
}

/// SIP-5 `pq_address`.
pub fn pq_address(alg: u8, pk: &[u8]) -> Address {
    let hash = keccak256([&PQADDR_TAG[..], &[alg], pk].concat());
    Address::from_slice(&hash[12..])
}

/// SIP-5 `create_address(i)`.
pub fn create_address(create_pop_message: &[u8; 32], i: u64) -> Address {
    let hash =
        keccak256([&PQCREATE_TAG[..], create_pop_message, &i.to_be_bytes()].concat());
    Address::from_slice(&hash[12..])
}

/// Whether deterministic registration and assigned creation must skip
/// `address`: PIN, the precompile and native range below `0x10000` plus the
/// registry itself. Networks with other native addresses add them here.
pub fn reserved(address: Address) -> bool {
    address[..17].iter().all(|b| *b == 0)
}
