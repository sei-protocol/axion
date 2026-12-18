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
    let (auth, auth_name) = auth(flags, None)?;
    let account_seed = flags.get("account-seed").copied();
    let account_shards = flags
        .get("account-shards")
        .map(|_| flag::<u64>(flags, "account-shards"))
        .transpose()?;
    let total_accounts = match (account_seed, account_shards) {
        (None, None) => accounts,
        (Some(seed), Some(shards))
            if !seed.is_empty() && shards > 0 && accounts > 0 && accounts.is_multiple_of(2) =>
        {
            accounts.checked_mul(shards).ok_or("too many accounts")?
        }
        _ => return Err("--account-seed and --account-shards need a nonempty seed, positive shard count and positive even --accounts (per shard)".into()),
    };
    let base: u16 = flags
        .get("base-port")
        .map_or(Ok(26000), |p| p.parse())
        .map_err(|_| "--base-port is not a port")?;
    let io = |e: std::io::Error| e.to_string();
    let scheme = match flags.get("consensus").copied() {
        None | Some("classical") => None,
        Some(name) => {
            Some(Scheme::parse(name).ok_or_else(|| format!("--consensus {name} is not valid"))?)
        }
    };
    let fallback = flags
        .get("fallback-epoch")
        .map(|_| flag::<u64>(flags, "fallback-epoch"))
        .transpose()?;
    if fallback.is_some()
        && (fallback == Some(0) || matches!(scheme, None | Some(Scheme::Shake192f)))
    {
        return Err("--fallback-epoch requires ML-DSA consensus and a positive epoch".into());
    }
    let limit = seth_p2p::giga::SHAKE_MEMBERS;
    if validators > limit as u64 && (fallback.is_some() || scheme == Some(Scheme::Shake192f)) {
        return Err(format!(
            "SHAKE consensus supports at most {limit} validators"
        ));
    }

    let mut members = Vec::new();
    let mut nodes = String::new();
    for i in 0..validators {
        let (validator, node) = (seed(b"validator", i), seed(b"node", i));
        let home = dir.join(format!("v{i}"));
        fs::create_dir_all(&home).map_err(io)?;
        fs::write(home.join("priv_validator_key.json"), key_file(&validator)).map_err(io)?;
        fs::write(home.join("node_key.json"), key_file(&node)).map_err(io)?;
        let port = base + 10 * i as u16;
        let mut member = json!({
            "validator_key": format!("validator:ed25519:public:{}", hex::encode(seth_p2p::ed25519::public(&validator))),
            "node_key": format!("node:ed25519:public:{}", hex::encode(seth_p2p::ed25519::public(&node))),
            "address": format!("127.0.0.1:{port}"),
            "evmrpc": format!("http://127.0.0.1:{}", port + 1),
        });
        if let Some(scheme) = scheme {
            let root = root::Key::from_seed(&seed(b"root", i));
            member["pq_root_key"] = hex::encode(root.public()).into();
            let cert = |s| hex::encode(Cert::issue(&root, &validator, s, 0).encode());
            let mut certs = vec![cert(scheme)];
            if scheme != Scheme::Shake192f {
                certs.push(cert(Scheme::Shake192f));
            }
            member["pq_hot_cert"] = json!(certs);
        }
        members.push(member);
        // name, p2p port, RPC port, metrics port.
        writeln!(nodes, "v{i}\t{port}\t{}\t{}", port + 1, port + 2).unwrap();
    }
    let port = base + 10 * validators as u16;
    fs::create_dir_all(dir.join("follower")).map_err(io)?;
    writeln!(nodes, "follower\t{port}\t{}\t{}", port + 1, port + 2).unwrap();
    fs::write(dir.join("nodes.tsv"), nodes).map_err(io)?;

    // Every load account is funded, and under a PQ profile bound at genesis.
    let keys: Vec<_> = (0..total_accounts)
        .into_par_iter()
        .map(|i| {
            let account = match account_seed {
                // The benchmark profiles use a shared, non-disjoint pool. NextPair
                // advances twice, using odd indices as senders and even as receivers.
                Some(seed) => Account::sei_load(
                    seed,
                    i / accounts,
                    i % accounts,
                    if i % 2 == 0 { Auth::Classical } else { auth },
                ),
                None => Account::new(i, auth),
            };
            (account.address, account.public())
        })
        .collect();
    let mut alloc = serde_json::Map::new();
    let mut registry = serde_json::Map::new();
    let word = |w: U256| format!("{w:#066x}");
    if let Auth::Pq(alg) = auth {
        for (slot, value) in Params::genesis(0, NO_CUTOFF).allowing(alg).words() {
            registry.insert(word(slot), word(value).into());
        }
    }
    let balance = if account_seed.is_some() {
        "0x56bc75e2d63100000"
    } else {
        "0x1000000000000000000000000"
    };
    for (address, public) in keys {
        alloc.insert(format!("{address:#x}"), json!({"balance": balance}));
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
    if auth != Auth::Classical {
        // The load batches from the first block.
        autobahn["h_batch"] = 0.into();
    }
    if let Some(name) = flags.get("consensus").filter(|_| scheme.is_some()) {
        autobahn["pq_consensus"] = (*name).into();
        if let Some(epoch) = fallback {
            autobahn["pq_consensus_schedule"] = json!([[epoch, "shake192f"]]);
        }
    }
    fs::write(dir.join("autobahn.json"), autobahn.to_string()).map_err(io)?;

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("after 1970")
        .as_secs();
    let genesis = json!({
        "chain_id": "pq-race",
        "initial_height": "1",
        "genesis_time": rfc3339(now),
        "consensus_params": {"block": {"max_gas": "1000000000000", "max_gas_wanted": "-1"}},
    });
    fs::write(dir.join("genesis.json"), genesis.to_string()).map_err(io)?;
    let mut costs = calibration(auth);
    costs["auth"] = auth_name.into();
    fs::write(dir.join("calibration.json"), costs.to_string()).map_err(io)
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
