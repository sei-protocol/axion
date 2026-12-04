//! The files of a local network: `init` writes them, `run` reads them.

use std::fs;
use std::path::Path;

use alloy_primitives::keccak256;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::{json, Map, Value};
use seth_p2p::ed25519;
use seth_pq::mac::KemKey;

use crate::account::Account;

pub const CHAIN_ID: u64 = 713_715;
/// What each account holds at genesis, in wei.
const FUNDS: &str = "0xd3c21bcecceda1000000";
const MAX_GAS: &str = "2000000000";

/// How transactions are authorized.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// secp256k1, as on Seth main.
    Classical,
    /// SIP-5 ML-DSA-44 signatures.
    Pq,
    /// MAC tags, rooted in a SIP-5 binding.
    Mac,
    /// Session commitments and reveals, rooted in a SIP-5 binding.
    D2,
}

impl Mode {
    pub fn parse(name: &str) -> Result<Self, String> {
        match name {
            "classical" => Ok(Self::Classical),
            "pq" => Ok(Self::Pq),
            "mac" => Ok(Self::Mac),
            "d2" => Ok(Self::D2),
            _ => Err(format!("unknown mode {name}")),
        }
    }
}

/// The 32 bytes `label` and `index` name.
pub fn seed(label: &str, index: u64) -> [u8; 32] {
    keccak256([label.as_bytes(), &index.to_be_bytes()].concat()).0
}

pub fn validator_seed(index: u64) -> [u8; 32] {
    seed("pqrace-val", index)
}

/// The ports of validator `index`, or of the follower when `index` is
/// `None`: its peers', its RPC's and its metrics'.
pub fn ports(base: u16, index: Option<u16>) -> (u16, u16, u16) {
    let offset = index.unwrap_or(99);
    (base + offset, base + 100 + offset, base + 200 + offset)
}

pub fn rpc_url(base: u16, index: Option<u16>) -> String {
    format!("http://127.0.0.1:{}", ports(base, index).1)
}

fn key_file(seed: &[u8; 32]) -> Value {
    let public = ed25519::public(seed);
    let secret = [&seed[..], &public[..]].concat();
    json!({
        "address": hex::encode_upper(&keccak256(public)[..20]),
        "pub_key": { "type": "tendermint/PubKeyEd25519", "value": STANDARD.encode(public) },
        "priv_key": { "type": "tendermint/PrivKeyEd25519", "value": STANDARD.encode(secret) },
    })
}

pub struct Init<'a> {
    pub dir: &'a Path,
    pub n: u16,
    pub base_port: u16,
    pub accounts: u64,
    pub mode: Mode,
    pub accept: u16,
    pub tag_bits: u16,
    pub epoch_blocks: u64,
    pub ratchet_epochs: u64,
    pub genesis_time: &'a str,
    /// The hash of the sessions: `blake3` or `sha3`.
    pub hash: &'a str,
}

/// Writes the keys of `n` validators and the network's files into `dir`.
pub fn init(init: &Init<'_>) -> Result<(), String> {
    let write = |path: &Path, value: &Value| {
        fs::write(path, value.to_string()).map_err(|e| format!("{}: {e}", path.display()))
    };
    let mut validators = Vec::new();
    let mut kem_keys = Map::new();
    for index in 0..init.n {
        let dir = init.dir.join(format!("v{index}"));
        fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let key = validator_seed(index.into());
        let node = seed("pqrace-node", index.into());
        write(&dir.join("priv_validator_key.json"), &key_file(&key))?;
        write(&dir.join("node_key.json"), &key_file(&node))?;
        let public = hex::encode(ed25519::public(&key));
        validators.push(json!({
            "validator_key": format!("validator:ed25519:public:{public}"),
            "node_key": format!("node:ed25519:public:{}", hex::encode(ed25519::public(&node))),
            "address": format!("127.0.0.1:{}", ports(init.base_port, Some(index)).0),
            "evmrpc": rpc_url(init.base_port, Some(index)),
        }));
        let kem = KemKey::from_validator_seed(&key).public();
        kem_keys.insert(public, json!(hex::encode(kem)));
    }
    let alloc: Map<String, Value> = (0..=init.accounts)
        .map(|index| (Account::new(index).address.to_string(), json!(FUNDS)))
        .collect();
    let autobahn = json!({
        "validators": validators,
        "evm_chain_id": CHAIN_ID,
        "evm_alloc": alloc,
    });
    write(&init.dir.join("autobahn.json"), &autobahn)?;
    let genesis = json!({
        "genesis_time": init.genesis_time,
        "initial_height": "1",
        "consensus_params": { "block": { "max_gas": MAX_GAS, "max_gas_wanted": MAX_GAS } },
    });
    write(&init.dir.join("genesis.json"), &genesis)?;
    let mac = json!({
        "accept": init.accept,
        "tag_bits": init.tag_bits,
        "epoch_blocks": init.epoch_blocks,
        "ratchet_epochs": init.ratchet_epochs,
        "kem_keys": kem_keys,
    });
    let pq = match init.mode {
        Mode::Classical => return Ok(()),
        Mode::Pq => json!({ "h_reg": 1 }),
        Mode::Mac => json!({ "h_reg": 1, "mac": mac }),
        Mode::D2 => json!({ "h_reg": 1, "session": { "hash": init.hash } }),
    };
    write(&init.dir.join("pq.json"), &pq)
}
