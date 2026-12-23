//! Loads network identity and hot-key configuration and persists the node seed.
//! With no process lock here, restart safety relies on syncing the temporary
//! seed before rename and syncing the directory afterwards.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{ErrorKind, Read, Result, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

#[cfg(feature = "pq")]
use axion_p2p::hot::{Cert, Schedule};
use axion_p2p::verify::{Committee, Member};
#[cfg(feature = "pq")]
use axion_pq::hot::Scheme;
use serde_json::Value;

use crate::failure::invalid;
use crate::following::Peer;
use crate::Routes;

/// The genesis committee, its addresses and EVM RPCs, from the network's
/// autobahn.json.
/// Every genesis validator has weight 1.
pub fn load(autobahn: &[u8], _chain_id: u64) -> Result<(Committee, Vec<Peer>, Routes)> {
    let doc = axion_giga::autobahn_json::read(autobahn).map_err(invalid)?;
    let config: Value = serde_json::from_str(&doc.text).map_err(invalid)?;
    #[cfg(not(feature = "pq"))]
    if !config["pq_consensus"].is_null() || !config["pq_consensus_schedule"].is_null() {
        return Err(invalid("pq_consensus requires --features pq"));
    }
    let validators = config["validators"]
        .as_array()
        .ok_or_else(|| invalid("no validators"))?;
    let mut members = Vec::new();
    let mut peers = Vec::new();
    let mut routes = HashMap::new();
    for v in validators {
        let member = key(&v["validator_key"], "validator:ed25519:public:")?;
        members.push(Member {
            key: member,
            joined: 0,
            weight: 1,
        });
        if let Some(url) = v["evmrpc"].as_str() {
            routes.insert(member, url.to_owned());
        }
        let tls_rpk = match &v["tls_rpk"] {
            Value::Null => None,
            Value::String(s) if !s.is_empty() => {
                Some(hex::decode(s).map_err(|_| invalid("bad tls_rpk hex"))?)
            }
            _ => return Err(invalid("tls_rpk must be a non-empty hex string")),
        };
        peers.push(Peer {
            validator_key: member,
            node_key: key(&v["node_key"], "node:ed25519:public:")?,
            address: v["address"]
                .as_str()
                .ok_or_else(|| invalid("validator without address"))?
                .to_owned(),
            tls_rpk,
        });
    }
    let committee = Committee::new(members).map_err(invalid)?;
    #[cfg(feature = "pq")]
    install_hot_keys(_chain_id, &config, validators)?;
    Ok((committee, peers, routes))
}

/// The height from which the network authorizes a batch, which its
/// `h_batch` sets: `None`, and so never, without one.
pub fn h_batch(autobahn: &[u8]) -> Result<Option<u64>> {
    let doc = axion_giga::autobahn_json::read(autobahn).map_err(invalid)?;
    let config: Value = serde_json::from_str(&doc.text).map_err(invalid)?;
    match &config["h_batch"] {
        Value::Null => Ok(None),
        #[cfg(not(feature = "pq"))]
        _ => Err(invalid("h_batch requires --features pq")),
        #[cfg(feature = "pq")]
        height => height
            .as_u64()
            .map(Some)
            .ok_or_else(|| invalid("h_batch is not a height")),
    }
}

/// `pq_consensus` supplies epoch zero. The schedule lists only changes.
#[cfg(feature = "pq")]
pub(super) fn schedule(initial: &Value, changes: &Value) -> Result<Schedule> {
    let scheme = |v: &Value| {
        v.as_str()
            .and_then(Scheme::parse)
            .ok_or_else(|| invalid("unknown pq_consensus scheme"))
    };
    let mut entries = vec![(0, scheme(initial)?)];
    let rows = match changes {
        Value::Null => return Schedule::new(entries).map_err(invalid),
        Value::Array(rows) => rows,
        _ => return Err(invalid("expected an array in pq_consensus_schedule")),
    };
    for row in rows {
        let Some([from, name]) = row.as_array().map(Vec::as_slice) else {
            return Err(invalid("expected [epoch, scheme] in pq_consensus_schedule"));
        };
        let epoch = from
            .as_u64()
            .ok_or_else(|| invalid("invalid pq_consensus epoch"))?;
        entries.push((epoch, scheme(name)?));
    }
    Schedule::new(entries).map_err(invalid)
}

#[cfg(feature = "pq")]
fn install_hot_keys(chain_id: u64, config: &Value, validators: &[Value]) -> Result<()> {
    let changes = &config["pq_consensus_schedule"];
    if config["pq_consensus"].is_null() && changes.is_null() {
        return Ok(());
    }
    let schedule = schedule(&config["pq_consensus"], changes)?;
    let limit = axion_p2p::giga::SHAKE_MEMBERS;
    if schedule.uses_shake() && validators.len() > limit {
        return Err(invalid(format!(
            "SHAKE committee messages support at most {limit} validators"
        )));
    }
    let mut keys = Vec::new();
    for v in validators {
        let member = key(&v["validator_key"], "validator:ed25519:public:")?;
        let field = |name: &str| {
            let hex = v[name]
                .as_str()
                .ok_or_else(|| invalid(format!("validator without {name}")));
            hex::decode(hex?).map_err(invalid)
        };
        let root: [u8; axion_pq::root::PUBLIC_LEN] = field("pq_root_key")?
            .try_into()
            .map_err(|_| invalid("pq_root_key is not 48 bytes"))?;
        // Select the highest valid serial per scheme from startup config.
        let certs: Vec<Cert> = match &v["pq_hot_cert"] {
            Value::Array(certs) => certs.iter().filter_map(Value::as_str).collect(),
            cert => cert.as_str().into_iter().collect::<Vec<_>>(),
        }
        .into_iter()
        .filter_map(|cert| Cert::decode(&hex::decode(cert).ok()?))
        .collect();
        for scheme in schedule.required() {
            let hot = Cert::newest(&certs, &root, &member, scheme).ok_or_else(|| {
                invalid(format!(
                    "no valid pq_hot_cert for {scheme:?} on {}",
                    hex::encode(member)
                ))
            })?;
            keys.push((member, hot));
        }
    }
    axion_p2p::hot::install(chain_id, schedule, keys).map_err(invalid)
}

pub(super) fn key(v: &Value, prefix: &str) -> Result<[u8; 32]> {
    let hex = v
        .as_str()
        .and_then(|s| s.strip_prefix(prefix))
        .ok_or_else(|| invalid(format!("want a {prefix}<hex> key, got {v}")))?;
    let mut key = [0; 32];
    hex::decode_to_slice(hex, &mut key).map_err(invalid)?;
    Ok(key)
}

/// The node key seed, kept in `dir/node_key` so the follower keeps its
/// identity across restarts; without a data directory each run gets a new one.
pub fn seed(dir: Option<&Path>) -> Result<[u8; 32]> {
    let Some(dir) = dir else {
        return random();
    };
    let file = dir.join("node_key");
    match fs::read(&file) {
        Ok(seed) => seed
            .try_into()
            .map_err(|_| invalid(format!("{} is not 32 bytes", file.display()))),
        Err(e) if e.kind() == ErrorKind::NotFound => {
            let seed = random()?;
            let tmp = dir.join("node_key.tmp");
            let mut w = File::options()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp)?;
            w.write_all(&seed)?;
            w.sync_all()?;
            fs::rename(&tmp, &file)?;
            File::open(dir)?.sync_all()?;
            Ok(seed)
        }
        Err(e) => Err(e),
    }
}

fn random() -> Result<[u8; 32]> {
    let mut seed = [0; 32];
    File::open("/dev/urandom")?.read_exact(&mut seed)?;
    Ok(seed)
}
