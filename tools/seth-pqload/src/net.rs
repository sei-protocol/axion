//! Writes a local network: `autobahn.json` with the committee and the
//! genesis accounts, `genesis.json`, each node's keys, and `nodes.tsv`
//! naming each node's ports.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::fs;
use std::io::{self, BufWriter, Write as _};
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
use seth_pq_auth::state::{Binding, Params};
use seth_pq_auth::{ML_DSA_44, ML_DSA_65, REGISTRY, SOLO};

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
    if account_seed.is_some() && !matches!(auth, Auth::Classical | Auth::Pq(ML_DSA_44 | ML_DSA_65))
    {
        return Err("--account-seed supports only --auth classical, mldsa44, or mldsa65".into());
    }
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
    let consensus = flags.get("consensus").copied().unwrap_or(match auth {
        Auth::Classical => "classical",
        Auth::Pq(_) => "mldsa65",
    });
    let scheme = match consensus {
        "classical" => None,
        name => {
            Some(Scheme::parse(name).ok_or_else(|| format!("--consensus {name} is not valid"))?)
        }
    };
    if scheme.is_some() != matches!(auth, Auth::Pq(_)) {
        return Err("Seth PQ requires both PQ accounts and a PQ committee".into());
    }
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

    let mut autobahn = json!({"validators": members, "evm_chain_id": CHAIN_ID});
    if auth != Auth::Classical {
        // The load batches from the first block.
        autobahn["h_batch"] = 0.into();
    }
    if scheme.is_some() {
        autobahn["pq_consensus"] = consensus.into();
        if let Some(epoch) = fallback {
            autobahn["pq_consensus_schedule"] = json!([[epoch, "shake192f"]]);
        }
    }
    write_autobahn(dir, &autobahn, total_accounts, accounts, account_seed, auth).map_err(io)?;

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
    if account_seed.is_some() {
        costs["seeded_accounts"] = true.into();
    }
    fs::write(dir.join("calibration.json"), costs.to_string()).map_err(io)
}

fn write_autobahn(
    dir: &Path,
    header: &serde_json::Value,
    total_accounts: u64,
    accounts: u64,
    account_seed: Option<&str>,
    auth: Auth,
) -> io::Result<()> {
    let tmp = dir.join("autobahn.json.tmp");
    let mut out = BufWriter::new(fs::File::create(&tmp)?);
    let written = write_autobahn_contents(
        &mut out,
        header,
        total_accounts,
        accounts,
        account_seed,
        auth,
    )
    .and_then(|()| out.flush());
    drop(out);
    let result = written.and_then(|()| fs::rename(&tmp, dir.join("autobahn.json")));
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

fn write_autobahn_contents(
    mut out: impl io::Write,
    header: &serde_json::Value,
    total_accounts: u64,
    accounts: u64,
    account_seed: Option<&str>,
    auth: Auth,
) -> io::Result<()> {
    let header = header.to_string();
    write!(out, "{},\"evm_alloc\":{{", &header[..header.len() - 1])?;
    if auth != Auth::Classical {
        write!(
            out,
            "\"{REGISTRY:#x}\":{{\"balance\":\"0x0\",\"nonce\":\"0x1\",\"storage\":{{"
        )?;
    }
    let mut addresses = Vec::new();
    let mut separator = "";
    let mut word = |slot: U256, value: U256| {
        write!(out, "{separator}\"{slot:#066x}\":\"{value:#066x}\"")?;
        separator = ",";
        Ok::<_, io::Error>(())
    };
    if let Auth::Pq(alg) = auth {
        for (slot, value) in Params::genesis(0, 0).allowing(alg).words() {
            word(slot, value)?;
        }
    }
    let balance = if account_seed.is_some() {
        "0x56bc75e2d63100000"
    } else {
        "0x1000000000000000000000000"
    };
    const CHUNK: u64 = 4096;
    for start in (0..total_accounts).step_by(CHUNK as usize) {
        let keys: Vec<_> = (start..start.saturating_add(CHUNK).min(total_accounts))
            .into_par_iter()
            .map(|i| {
                let account = match account_seed {
                    // NextPair advances twice in the shared pool and uses odd indices as senders.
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
        for (address, public) in keys {
            addresses.push(address);
            let Some((alg, pk)) = public else { continue };
            let binding = Binding {
                alg,
                transition_mode: SOLO,
                migration_nonce: 0,
                activate_height: 0,
                key_hash: keccak256(&pk).0,
            };
            for (slot, value) in binding.words(address, &pk, None) {
                word(slot, value)?;
            }
        }
    }
    let mut separator = if auth == Auth::Classical {
        ""
    } else {
        write!(out, "}}}}")?;
        ","
    };
    for address in addresses {
        write!(
            out,
            "{separator}\"{address:#x}\":{{\"balance\":\"{balance}\"}}"
        )?;
        separator = ",";
    }
    write!(out, "}}}}")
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::convert::Infallible;

    #[test]
    fn seeded_genesis_rejects_unsupported_pq_auth() {
        let dir = tempfile::tempdir().unwrap();
        let mut flags = HashMap::from([
            ("dir", dir.path().to_str().unwrap()),
            ("validators", "1"),
            ("accounts", "2"),
            ("account-seed", "parity-test"),
            ("account-shards", "1"),
        ]);
        for auth in ["mldsa87", "shake192f"] {
            flags.insert("auth", auth);
            assert_eq!(
                write(&flags).unwrap_err(),
                "--account-seed supports only --auth classical, mldsa44, or mldsa65"
            );
            assert!(!dir.path().join("autobahn.json").exists());
        }
        flags.insert("auth", "classical");
        write(&flags).unwrap();
        assert!(dir.path().join("autobahn.json").is_file());
    }

    #[test]
    fn failed_genesis_rename_removes_temporary_file() {
        let dir = tempfile::tempdir().unwrap();
        let destination = dir.path().join("autobahn.json");
        fs::create_dir(&destination).unwrap();
        assert!(write_autobahn(
            dir.path(),
            &json!({ "evm_chain_id": CHAIN_ID }),
            1,
            1,
            None,
            Auth::Classical
        )
        .is_err());
        assert!(destination.is_dir());
        assert!(!dir.path().join("autobahn.json.tmp").exists());
    }

    #[test]
    fn seeded_genesis_funds_each_shard_and_binds_only_senders() {
        for scheme in ["mldsa44", "mldsa65"] {
            check_seeded_genesis(scheme);
        }
    }

    fn check_seeded_genesis(scheme: &str) {
        let dir = tempfile::tempdir().unwrap();
        let flags = HashMap::from([
            ("dir", dir.path().to_str().unwrap()),
            ("validators", "1"),
            ("accounts", "2"),
            ("account-seed", "parity-test"),
            ("account-shards", "2"),
            ("auth", scheme),
        ]);
        write(&flags).unwrap();
        let calibration: serde_json::Value =
            serde_json::from_slice(&fs::read(dir.path().join("calibration.json")).unwrap())
                .unwrap();
        assert_eq!(calibration["seeded_accounts"], true);
        assert!(calibration.get("account_seed").is_none());
        assert!(!calibration.to_string().contains("parity-test"));
        let run_flags = HashMap::from([
            ("dir", dir.path().to_str().unwrap()),
            ("workload", "noop"),
            ("rates", "1"),
            ("first-account", "0"),
            ("accounts", "1"),
            ("step-secs", "1"),
            ("out", "unused.json"),
        ]);
        assert_eq!(
            crate::run::run(&run_flags).unwrap_err(),
            "seth-pqload run does not support seeded genesis directories; use seth-pqload sei-load"
        );
        let doc: serde_json::Value =
            serde_json::from_slice(&fs::read(dir.path().join("autobahn.json")).unwrap()).unwrap();
        let alloc = doc["evm_alloc"].as_object().unwrap();
        assert_eq!(alloc.len(), 5);
        let slot = |slot: U256| {
            Ok::<_, Infallible>(
                alloc[&format!("{REGISTRY:#x}")]["storage"][&format!("{slot:#066x}")]
                    .as_str()
                    .map_or(U256::ZERO, |value| {
                        U256::from_str_radix(&value[2..], 16).unwrap()
                    }),
            )
        };
        let receiver = "0x610d5415c13a2d864fdef60552ceab7b4feb6980";
        let sender = "0x366aa042911440686a87ba1ae5dd07c60ef1bc92";
        for address in [receiver, sender] {
            assert_eq!(alloc[address]["balance"], "0x56bc75e2d63100000");
        }
        assert!(Binding::read(receiver.parse().unwrap(), slot)
            .unwrap()
            .is_none());
        let binding = Binding::read(sender.parse().unwrap(), slot)
            .unwrap()
            .unwrap();
        let (auth, _) = auth(&flags, None).unwrap();
        let (alg, public) = Account::sei_load("parity-test", 1, 1, auth)
            .public()
            .unwrap();
        assert_eq!(binding.alg, alg);
        assert_eq!(
            binding
                .stored_key(sender.parse().unwrap(), slot)
                .unwrap()
                .unwrap(),
            public
        );
    }
}
