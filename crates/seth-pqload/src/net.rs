//! Writes a local network: `autobahn.json` with the committee and the
//! genesis accounts, `genesis.json`, each node's keys, and `nodes.tsv`
//! naming each node's ports.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use alloy_primitives::{keccak256, Address, TxKind, U256};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use rayon::prelude::*;
use serde_json::json;
use seth_p2p::hot::Cert;
use seth_pq::hot::Scheme;
use seth_pq::root;
use seth_sip5::state::{Binding, Params};
use seth_sip5::{NO_CUTOFF, REGISTRY, SOLO};

use crate::{auth, flag, Account, Auth, Call, CHAIN_ID};
use seth_pq::account::Key;

/// The ed25519 seed of validator `index`'s validator or node key.
pub(crate) fn seed(kind: &[u8], index: u64) -> [u8; 32] {
    keccak256([kind, &index.to_be_bytes()].concat()).0
}

/// A sei-tendermint key file for `seed`.
fn key_file(seed: &[u8; 32]) -> String {
    let public = seth_p2p::ed25519::public(seed);
    let secret = STANDARD.encode([&seed[..], &public].concat());
    json!({
        "pub_key": {"type": "tendermint/PubKeyEd25519", "value": STANDARD.encode(public)},
        "priv_key": {"type": "tendermint/PrivKeyEd25519", "value": secret},
    })
    .to_string()
}

pub fn write(flags: &HashMap<&str, &str>) -> Result<(), String> {
    let dir: String = flag(flags, "dir")?;
    let dir = Path::new(&dir);
    let validators: u64 = flag(flags, "validators")?;
    let accounts: u64 = flag(flags, "accounts")?;
    let auth = auth(flags)?;
    let base: u16 = flags
        .get("base-port")
        .map_or(Ok(26000), |p| p.parse())
        .map_err(|_| "--base-port is not a port")?;
    let io = |e: std::io::Error| e.to_string();
    let named = |name: &str| {
        Scheme::from_name(name).ok_or_else(|| format!("--consensus {name} is not valid"))
    };
    let scheme = match flags.get("consensus").copied() {
        None | Some("classical") => None,
        Some(name) => Some(named(name)?),
    };
    // `--consensus-switch 3:slh192f-shake,6:mldsa65`: the scheme from each
    // epoch on, each of `--epoch-length` roads.
    let mut switches = Vec::new();
    for switch in flags
        .get("consensus-switch")
        .into_iter()
        .flat_map(|s| s.split(','))
    {
        let (epoch, name) = switch
            .split_once(':')
            .ok_or("--consensus-switch is not epoch:scheme")?;
        let epoch: u64 = epoch
            .parse()
            .map_err(|_| "--consensus-switch is not epoch:scheme")?;
        switches.push((epoch, named(name)?));
    }
    // With `--hosts`, node `i` runs on the host named by the pattern with
    // `{i}` replaced, the follower on `--follower-host`, and all use the
    // base ports.
    let hosts = flags.get("hosts").copied();
    let host = |i: &str| hosts.map_or("127.0.0.1".to_owned(), |h| h.replace("{i}", i));
    let mut members = Vec::new();
    let mut nodes = String::new();
    for i in 0..validators {
        let (validator, node) = (seed(b"validator", i), seed(b"node", i));
        let home = dir.join(format!("v{i}"));
        fs::create_dir_all(&home).map_err(io)?;
        fs::write(home.join("priv_validator_key.json"), key_file(&validator)).map_err(io)?;
        fs::write(home.join("node_key.json"), key_file(&node)).map_err(io)?;
        let port = base + if hosts.is_some() { 0 } else { 10 * i as u16 };
        let at = host(&i.to_string());
        let mut member = json!({
            "validator_key": format!("validator:ed25519:public:{}", hex::encode(seth_p2p::ed25519::public(&validator))),
            "node_key": format!("node:ed25519:public:{}", hex::encode(seth_p2p::ed25519::public(&node))),
            "address": format!("{at}:{port}"),
            "evmrpc": format!("http://{at}:{}", port + 1),
        });
        if let Some(scheme) = scheme {
            let root = root::Key::from_seed(&seed(b"root", i));
            member["pq_root_key"] = hex::encode(root.public()).into();
            let mut schemes = vec![scheme];
            schemes.extend(switches.iter().map(|(_, s)| *s).filter(|s| *s != scheme));
            schemes.dedup();
            let certs: Vec<String> = schemes
                .into_iter()
                .map(|s| hex::encode(Cert::issue(&root, &validator, s, 0).encode()))
                .collect();
            member["pq_hot_cert"] = certs.into();
        }
        members.push(member);
        // name, p2p port, RPC port, metrics port.
        writeln!(nodes, "v{i}\t{port}\t{}\t{}\t{at}", port + 1, port + 2).unwrap();
    }
    let port = base
        + if hosts.is_some() {
            0
        } else {
            10 * validators as u16
        };
    let at = flags
        .get("follower-host")
        .map_or_else(|| host("f"), |h| (*h).to_owned());
    fs::create_dir_all(dir.join("follower")).map_err(io)?;
    writeln!(nodes, "follower\t{port}\t{}\t{}\t{at}", port + 1, port + 2).unwrap();
    fs::write(dir.join("nodes.tsv"), nodes).map_err(io)?;

    // Every load account is funded, and under a PQ profile bound at genesis.
    let keys: Vec<_> = (0..accounts)
        .into_par_iter()
        .map(|i| {
            let account = Account::new(i, auth);
            (account.address, account.public())
        })
        .collect();
    let mut alloc = serde_json::Map::new();
    let mut registry = serde_json::Map::new();
    let word = |w: U256| format!("{w:#066x}");
    if auth != Auth::Classical {
        for (slot, value) in Params::genesis(0, NO_CUTOFF).words() {
            registry.insert(word(slot), word(value).into());
        }
    }
    for (address, public) in keys {
        alloc.insert(
            format!("{address:#x}"),
            json!({"balance": "0x1000000000000000000000000"}),
        );
        let Some((alg, pk)) = public else { continue };
        let binding = Binding {
            alg,
            transition_mode: SOLO,
            migration_nonce: 0,
            activate_height: 0,
            key_hash: keccak256(&pk).0,
        };
        for (slot, value) in binding.words(address, &pk, None) {
            registry.insert(word(slot), word(value).into());
        }
    }
    if !registry.is_empty() {
        let account = json!({"balance": "0x0", "nonce": "0x1", "storage": registry});
        alloc.insert(format!("{REGISTRY:#x}"), account);
    }
    let mut autobahn = json!({"validators": members, "evm_chain_id": CHAIN_ID, "evm_alloc": alloc});
    if let Some(name) = flags.get("consensus").filter(|_| scheme.is_some()) {
        autobahn["pq_consensus"] = (*name).into();
        if scheme
            .into_iter()
            .chain(switches.iter().map(|(_, s)| *s))
            .any(|s| s == Scheme::MlDsa65)
        {
            autobahn["pq_allow_mldsa65"] = true.into();
        }
        if !switches.is_empty() {
            let rows: Vec<_> = switches.iter().map(|(e, s)| json!([e, s.name()])).collect();
            autobahn["pq_consensus_schedule"] = rows.into();
        }
    }
    fs::write(dir.join("autobahn.json"), autobahn.to_string()).map_err(io)?;

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("after 1970")
        .as_secs();
    let mut genesis = json!({
        "chain_id": "pq-race",
        "initial_height": "1",
        "genesis_time": rfc3339(now),
        "consensus_params": {"block": {"max_gas": "1000000000000", "max_gas_wanted": "-1"}},
    });
    if let Some(length) = flags.get("epoch-length") {
        let length: u64 = length
            .parse()
            .map_err(|_| "--epoch-length is not a number")?;
        genesis["autobahn"] = json!({"epoch_length": length.to_string()});
    }
    fs::write(dir.join("genesis.json"), genesis.to_string()).map_err(io)?;
    fs::write(dir.join("calibration.json"), calibration(auth).to_string()).map_err(io)
}

/// What checking one transaction's signature costs one idle core, in
/// microseconds: recovering a classical sender as a node does, and
/// verifying a signature of `auth`'s algorithm. The network is not up yet.
fn calibration(auth: Auth) -> serde_json::Value {
    const SAMPLES: u64 = 200;
    let call = |nonce| Call {
        nonce,
        to: TxKind::Call(Address::ZERO),
        data: Default::default(),
        gas_limit: 21_000,
        max_fee: 1,
    };
    let micros = |started: Instant| started.elapsed().as_secs_f64() * 1e6 / SAMPLES as f64;
    let classical = Account::new(0, Auth::Classical);
    let txs: Vec<Vec<u8>> = (0..SAMPLES).map(|n| classical.sign(&call(n))).collect();
    let started = Instant::now();
    for raw in &txs {
        seth_evm_tx::decode(raw).expect("a signed transaction decodes");
    }
    let recover = micros(started);
    let Auth::Pq(alg) = auth else {
        return json!({"classical_recover_micros": recover});
    };
    let (key, message) = (
        Key::from_seed(alg, &[1; 32]).expect("implemented"),
        [2u8; 32],
    );
    let (public, signature) = (key.public(), key.sign(&message));
    let started = Instant::now();
    for _ in 0..SAMPLES {
        assert!(seth_pq::account::verify(alg, &public, &message, &signature));
    }
    json!({"classical_recover_micros": recover, "pq_verify_micros": micros(started)})
}

/// `secs` since 1970 as an RFC 3339 UTC time.
fn rfc3339(secs: u64) -> String {
    let (days, rest) = (secs / 86_400, secs % 86_400);
    // Howard Hinnant's civil-from-days.
    let z = days + 719_468;
    let (era, doe) = (z / 146_097, z % 146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let (d, m) = (
        doy - (153 * mp + 2) / 5 + 1,
        if mp < 10 { mp + 3 } else { mp - 9 },
    );
    let y = yoe + era * 400 + u64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rest / 3_600,
        rest % 3_600 / 60,
        rest % 60
    )
}
