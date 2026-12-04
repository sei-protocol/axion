//! The network's SIP-5 and MAC parameters, which `--pq FILE` sets. They
//! stand in for what genesis and governance would carry.

use std::path::Path;
use std::sync::OnceLock;

use serde::Deserialize;
use seth_p2p::verify::Committee;
use seth_pq::mac::{self, Profile, Validator};
use seth_pq::{session, sip5, Spec};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    h_reg: u64,
    h_q: Option<u64>,
    cutoff_notice: Option<u64>,
    max_create_probes: Option<u64>,
    max_auth_bytes_per_block: Option<u64>,
    governor: Option<String>,
    mac: Option<Mac>,
    session: Option<Session>,
}

/// What differs from [`session::Params`]' defaults.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Session {
    /// `blake3` or `sha3`.
    hash: Option<String>,
    window: Option<u32>,
    ttl: Option<u64>,
    lane_budget: Option<u64>,
    max_steps_per_block: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Mac {
    accept: u16,
    tag_bits: u16,
    #[serde(default)]
    epoch_blocks: u64,
    #[serde(default)]
    ratchet_epochs: u64,
    /// Each validator's ML-KEM-768 key in hex, by its consensus key in hex.
    kem_keys: std::collections::BTreeMap<String, String>,
}

/// What `--pq` sets.
pub struct Config {
    pub spec: Spec,
    /// The MAC committee in the order tags and reports number it: by
    /// consensus key.
    pub committee: Vec<Validator>,
}

static CONFIG: OnceLock<Config> = OnceLock::new();

/// The parameters in force, once [`install`]ed.
pub fn config() -> Option<&'static Config> {
    CONFIG.get()
}

/// Reads `path` for a network whose validators are `committee`, and puts it
/// in force for the life of the process.
pub fn install(path: &Path, committee: &Committee) -> Result<Spec, String> {
    let text = std::fs::read(path).map_err(|e| e.to_string())?;
    let file: File = serde_json::from_slice(&text).map_err(|e| e.to_string())?;
    let mut spec = Spec {
        h_reg: file.h_reg,
        h_q: file.h_q.unwrap_or(sip5::NO_CUTOFF),
        ..Spec::default()
    };
    spec.cutoff_notice = file.cutoff_notice.unwrap_or(spec.cutoff_notice);
    spec.max_create_probes = file.max_create_probes.unwrap_or(spec.max_create_probes);
    spec.max_auth_bytes_per_block = file
        .max_auth_bytes_per_block
        .unwrap_or(spec.max_auth_bytes_per_block);
    if let Some(governor) = file.governor {
        let governor = governor.strip_prefix("0x").unwrap_or(&governor);
        hex::decode_to_slice(governor, &mut spec.governor).map_err(|e| format!("governor: {e}"))?;
    }
    if let Some(file) = file.session {
        let session = &mut spec.session;
        session.hash = match file.hash.as_deref() {
            None | Some("blake3") => session::Hash::Blake3,
            Some("sha3") => session::Hash::Sha3,
            Some(other) => return Err(format!("session: unknown hash {other}")),
        };
        session.window = file.window.unwrap_or(session.window);
        session.ttl = file.ttl.unwrap_or(session.ttl);
        session.lane_budget = file.lane_budget.unwrap_or(session.lane_budget);
        session.max_steps_per_block = file
            .max_steps_per_block
            .unwrap_or(session.max_steps_per_block);
        if session.window == 0 || session.ttl == 0 {
            return Err("session: window and ttl must be positive".into());
        }
    }
    let mut validators = Vec::new();
    if let Some(mac) = file.mac {
        for member in committee.members() {
            let kem = mac.kem_keys.get(&hex::encode(member.key));
            let kem = kem.ok_or("a validator has no kem key")?;
            let kem = hex::decode(kem).map_err(|e| format!("kem key: {e}"))?;
            validators.push(Validator {
                key: member.key,
                kem,
            });
        }
        let n = validators.len() as u16;
        if mac.accept == 0 || mac.accept > n || mac.tag_bits == 0 || mac.tag_bits > 256 {
            return Err("mac: accept or tag_bits out of range".into());
        }
        spec.mac = Profile {
            committee_id: mac::committee_id(&validators),
            n,
            accept: mac.accept,
            tag_bits: mac.tag_bits,
        };
        if mac.ratchet_epochs != 0 && mac.epoch_blocks == 0 {
            return Err("mac: ratchet_epochs needs epoch_blocks".into());
        }
        spec.mac_epoch_blocks = mac.epoch_blocks;
        spec.mac_ratchet_epochs = mac.ratchet_epochs;
    }
    let config = Config {
        spec,
        committee: validators,
    };
    CONFIG.set(config).map_err(|_| "set twice".to_string())?;
    Ok(spec)
}

/// The consensus keys of the MAC committee, in order.
pub fn committee_keys() -> Vec<[u8; 32]> {
    let validators = config().map(|config| config.committee.iter());
    validators.into_iter().flatten().map(|v| v.key).collect()
}

/// What the transactions a road orders execute as.
pub fn expand(txs: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    let profile = config().map(|config| config.spec.mac).unwrap_or_default();
    mac::expand(txs, &profile, &committee_keys())
}
