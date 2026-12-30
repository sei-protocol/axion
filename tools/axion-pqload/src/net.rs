//! Writes a local or chart network: native `genesis.json`, `axion.toml`
//! (with peer entries and PQ hot-key certificates), PKCS#8 PEM keys, and
//! `nodes.tsv` naming each local node's ports.

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::fs;
use std::io::{self, BufWriter, Read as _, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use alloy_primitives::{keccak256, Address, TxKind, B256, U256};
use axion_crypto::pem;
use axion_p2p::hot::Cert;
use axion_pq::account::Key;
use axion_pq::hot::Scheme;
use axion_pq::root;
use axion_pq_auth::state::{Binding, Params};
use axion_pq_auth::{ML_DSA_44, ML_DSA_65, ML_DSA_87, REGISTRY, SLH_DSA_SHAKE_192F, SOLO};
use rayon::prelude::*;
use serde_json::json;

use crate::{auth, flag, Account, Auth, Call, CHAIN_ID};

const BLOCK_GAS_LIMIT: u64 = 1_000_000_000_000;
const RESERVED_EVM_CHAIN_IDS: [u64; 4] = [1328, 1329, 713_715, 713_794];
const DEFAULT_FUNDER_BALANCE: &str = "0x1000000000000000000000000";

/// The ed25519 seed of validator `index`'s validator or node key.
pub(crate) fn seed(kind: &[u8], index: u64) -> [u8; 32] {
    keccak256([kind, &index.to_be_bytes()].concat()).0
}

struct PeerEntry {
    validator_key: String,
    node_key: String,
    address: String,
    evm_rpc: String,
}

pub fn write(flags: &HashMap<&str, &str>) -> Result<(), String> {
    match flags.get("format").copied().unwrap_or("local") {
        "local" => write_local(flags),
        "chart" => write_chart(flags),
        other => Err(format!(
            "--format {other} is not valid (use local or chart)"
        )),
    }
}

fn write_local(flags: &HashMap<&str, &str>) -> Result<(), String> {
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
        _ => {
            return Err(
                "--account-seed and --account-shards need a nonempty seed, positive shard count and positive even --accounts (per shard)"
                    .into(),
            )
        }
    };
    let base: u16 = flags
        .get("base-port")
        .map_or(Ok(26000), |p| p.parse())
        .map_err(|_| "--base-port is not a port")?;
    // The follower uses the last three ports. Check the range before writing files.
    let last_port = u128::from(base) + 10 * u128::from(validators) + 2;
    if last_port > u128::from(u16::MAX) {
        return Err(format!(
            "--base-port {base} leaves too few ports for {validators} validators and a follower"
        ));
    }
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
        return Err("Axion PQ requires both PQ accounts and a PQ committee".into());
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
    let limit = axion_p2p::giga::SHAKE_MEMBERS;
    if validators > limit as u64 && (fallback.is_some() || scheme == Some(Scheme::Shake192f)) {
        return Err(format!(
            "SHAKE consensus supports at most {limit} validators"
        ));
    }

    let mut genesis_validators = Vec::new();
    let mut peers = Vec::new();
    let mut hot_certs: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut nodes = String::new();

    for i in 0..validators {
        let (validator, node) = (seed(b"validator", i), seed(b"node", i));
        let keys_dir = dir.join(format!("v{i}")).join("keys");
        fs::create_dir_all(&keys_dir).map_err(io)?;
        write_secret(
            &keys_dir.join("validator.pem"),
            pem::encode_ed25519(&validator).as_bytes(),
        )
        .map_err(io)?;
        write_secret(
            &keys_dir.join("node.pem"),
            pem::encode_ed25519(&node).as_bytes(),
        )
        .map_err(io)?;

        let val_pub = hex::encode(axion_p2p::ed25519::public(&validator));
        let node_pub = hex::encode(axion_p2p::ed25519::public(&node));
        let port = base + 10 * i as u16;
        let address = format!("127.0.0.1:{port}");
        let evm_rpc = format!("ws://127.0.0.1:{}", port + 1);

        let mut gen_val = json!({
            "validator_key": format!("0x{val_pub}"),
        });
        if let Some(scheme) = scheme {
            let root = root::Key::from_seed(&seed(b"root", i));
            gen_val["pq_root_key"] = format!("0x{}", hex::encode(root.public())).into();
            let cert = |s| hex::encode(Cert::issue(&root, &validator, s, 0).encode());
            let mut certs = vec![cert(scheme)];
            if scheme != Scheme::Shake192f {
                certs.push(cert(Scheme::Shake192f));
            }
            hot_certs.insert(val_pub.clone(), certs);
        }
        genesis_validators.push(gen_val);
        peers.push(PeerEntry {
            validator_key: val_pub,
            node_key: node_pub,
            address,
            evm_rpc,
        });
        // name, p2p port, RPC port, metrics port.
        writeln!(nodes, "v{i}\t{port}\t{}\t{}", port + 1, port + 2).unwrap();
    }

    let follower_port = base + 10 * validators as u16;
    fs::create_dir_all(dir.join("follower")).map_err(io)?;
    writeln!(
        nodes,
        "follower\t{follower_port}\t{}\t{}",
        follower_port + 1,
        follower_port + 2
    )
    .unwrap();
    fs::write(dir.join("nodes.tsv"), nodes).map_err(io)?;

    // Shared axion.toml at the network root plus per-node configs.
    let root = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    let genesis_path = toml_string(&root.join("genesis.json").to_string_lossy());
    let hot_certs_dir = write_hot_certs_dir(dir, &hot_certs).map_err(io)?;
    let shared_toml = render_shared_toml(&peers, hot_certs_dir.as_deref());
    fs::write(dir.join("axion.toml"), &shared_toml).map_err(io)?;

    for (i, peer) in peers.iter().enumerate() {
        let port = base + 10 * i as u16;
        let node_dir = root.join(format!("v{i}"));
        let data_path = toml_string(&node_dir.join("data").to_string_lossy());
        let node_key_path = toml_string(&node_dir.join("keys/node.pem").to_string_lossy());
        let val_key_path = toml_string(&node_dir.join("keys/validator.pem").to_string_lossy());
        let mut toml = String::new();
        writeln!(toml, "[node]").unwrap();
        writeln!(toml, "role = \"validator\"").unwrap();
        writeln!(toml, "genesis = {genesis_path}").unwrap();
        writeln!(toml, "data = {data_path}").unwrap();
        writeln!(toml, "node_key = {node_key_path}").unwrap();
        writeln!(toml).unwrap();
        writeln!(toml, "[rpc]").unwrap();
        writeln!(toml, "listen = \"127.0.0.1:{}\"", port + 1).unwrap();
        writeln!(toml).unwrap();
        writeln!(toml, "[metrics]").unwrap();
        writeln!(toml, "listen = \"127.0.0.1:{}\"", port + 2).unwrap();
        writeln!(toml).unwrap();
        writeln!(toml, "[validator]").unwrap();
        writeln!(toml, "key = {val_key_path}").unwrap();
        writeln!(toml, "listen = \"{}\"", peer.address).unwrap();
        writeln!(toml, "addr = \"{}\"", peer.address).unwrap();
        writeln!(toml, "evm_rpc = \"{}\"", peer.evm_rpc).unwrap();
        writeln!(toml).unwrap();
        toml.push_str(&shared_toml);
        fs::write(dir.join(format!("v{i}")).join("axion.toml"), toml).map_err(io)?;
    }

    let follower_dir = root.join("follower");
    let follower_data = toml_string(&follower_dir.join("data").to_string_lossy());
    let mut follower_toml = String::new();
    writeln!(follower_toml, "[node]").unwrap();
    writeln!(follower_toml, "role = \"rpc\"").unwrap();
    writeln!(follower_toml, "genesis = {genesis_path}").unwrap();
    writeln!(follower_toml, "data = {follower_data}").unwrap();
    writeln!(follower_toml).unwrap();
    writeln!(follower_toml, "[rpc]").unwrap();
    writeln!(
        follower_toml,
        "listen = \"127.0.0.1:{}\"",
        follower_port + 1
    )
    .unwrap();
    if let Some(first) = peers.first() {
        writeln!(
            follower_toml,
            "forward = \"{}\"",
            first.evm_rpc.replacen("ws", "http", 1)
        )
        .unwrap();
    }
    writeln!(follower_toml).unwrap();
    writeln!(follower_toml, "[metrics]").unwrap();
    writeln!(
        follower_toml,
        "listen = \"127.0.0.1:{}\"",
        follower_port + 2
    )
    .unwrap();
    writeln!(follower_toml).unwrap();
    follower_toml.push_str(&shared_toml);
    fs::write(dir.join("follower").join("axion.toml"), follower_toml).map_err(io)?;

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("after 1970")
        .as_secs();
    let header = native_genesis_header(
        "pq-race",
        CHAIN_ID,
        &rfc3339(now),
        genesis_validators,
        auth != Auth::Classical,
        scheme.map(|_| consensus),
        fallback,
    );
    write_native_genesis(dir, &header, total_accounts, accounts, account_seed, auth).map_err(io)?;

    let mut costs = calibration(auth);
    costs["auth"] = auth_name.into();
    if account_seed.is_some() {
        costs["seeded_accounts"] = true.into();
    }
    fs::write(dir.join("calibration.json"), costs.to_string()).map_err(io)
}

fn native_genesis_header(
    chain_id: &str,
    evm_chain_id: u64,
    genesis_time: &str,
    validators: Vec<serde_json::Value>,
    has_h_batch: bool,
    consensus: Option<&str>,
    fallback: Option<u64>,
) -> serde_json::Value {
    let mut header = json!({
        "version": 1,
        "chain_id": chain_id,
        "evm_chain_id": evm_chain_id,
        "genesis_time": genesis_time,
        "initial_height": 1,
        "block_gas_limit": BLOCK_GAS_LIMIT,
        "epoch": {
            "max_gas": BLOCK_GAS_LIMIT,
        },
        "validators": validators,
    });
    if has_h_batch || consensus.is_some() {
        let mut pq = serde_json::Map::new();
        if has_h_batch {
            pq.insert("h_batch".into(), 0.into());
        }
        if let Some(scheme_name) = consensus {
            let mut schedule = vec![json!([0, scheme_name])];
            if let Some(epoch) = fallback {
                schedule.push(json!([epoch, "shake192f"]));
            }
            pq.insert(
                "consensus_schedule".into(),
                serde_json::Value::Array(schedule),
            );
        }
        header["pq"] = serde_json::Value::Object(pq);
    }
    header
}

fn toml_string(s: &str) -> String {
    serde_json::to_string(s).expect("string serializes as valid TOML basic string")
}

fn write_hot_certs_dir(
    dir: &Path,
    hot_certs: &BTreeMap<String, Vec<String>>,
) -> io::Result<Option<std::path::PathBuf>> {
    if hot_certs.is_empty() {
        return Ok(None);
    }
    let certs_dir = dir.join("hot_certs");
    fs::create_dir_all(&certs_dir)?;
    for (val_pub, certs) in hot_certs {
        let mut body = String::new();
        for cert in certs {
            writeln!(body, "{cert}").unwrap();
        }
        fs::write(certs_dir.join(format!("{val_pub}.hex")), body)?;
    }
    Ok(Some(fs::canonicalize(&certs_dir).unwrap_or(certs_dir)))
}

fn render_shared_toml(peers: &[PeerEntry], hot_certs_dir: Option<&Path>) -> String {
    let mut out = String::new();
    for peer in peers {
        writeln!(out, "[[p2p.peers]]").unwrap();
        writeln!(out, "validator_key = \"{}\"", peer.validator_key).unwrap();
        writeln!(out, "node_key = \"{}\"", peer.node_key).unwrap();
        writeln!(out, "address = \"{}\"", peer.address).unwrap();
        writeln!(out, "evm_rpc = \"{}\"", peer.evm_rpc).unwrap();
        writeln!(out).unwrap();
    }
    if let Some(dir) = hot_certs_dir {
        writeln!(out, "[pq]").unwrap();
        writeln!(
            out,
            "hot_certs_dir = {}",
            toml_string(&dir.to_string_lossy())
        )
        .unwrap();
    }
    out
}

fn chart_seed(master: &[u8; 32], kind: &[u8], index: u64) -> [u8; 32] {
    keccak256([&master[..], kind, &index.to_be_bytes()].concat()).0
}

fn random_master_seed() -> Result<[u8; 32], String> {
    let mut seed = [0u8; 32];
    fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut seed))
        .map_err(|e| format!("reading /dev/urandom: {e}"))?;
    Ok(seed)
}

fn parse_master_seed(hex_seed: &str) -> Result<[u8; 32], String> {
    let raw = hex_seed.strip_prefix("0x").unwrap_or(hex_seed);
    let bytes = hex::decode(raw).map_err(|_| "--seed must be 64 hex characters".to_string())?;
    bytes
        .try_into()
        .map_err(|_| "--seed must be 64 hex characters".to_string())
}

fn parse_funder_balance(raw: &str) -> Result<String, String> {
    let hex_part = raw
        .strip_prefix("0x")
        .ok_or_else(|| "--funder-balance must be a 0x-prefixed hex integer".to_string())?;
    let val = U256::from_str_radix(hex_part, 16)
        .map_err(|_| "--funder-balance must be a 0x-prefixed hex integer".to_string())?;
    if val.is_zero() {
        return Err("--funder-balance must be positive".into());
    }
    Ok(format!("{val:#x}"))
}

fn write_secret(path: &Path, content: &[u8]) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;

    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    file.write_all(content)?;
    file.sync_all()
}

fn alg_id(name: &str) -> Option<u8> {
    match name {
        "mldsa44" => Some(ML_DSA_44),
        "mldsa65" => Some(ML_DSA_65),
        "mldsa87" => Some(ML_DSA_87),
        "shake192f" => Some(SLH_DSA_SHAKE_192F),
        _ => None,
    }
}

fn write_chart(flags: &HashMap<&str, &str>) -> Result<(), String> {
    for forbidden in ["accounts", "account-seed", "account-shards", "base-port"] {
        if flags.contains_key(forbidden) {
            return Err(format!(
                "--{forbidden} is not used with --format chart (chart deployments create senders at setup)"
            ));
        }
    }
    let dir_str: String = flag(flags, "dir")?;
    let dir = Path::new(&dir_str);
    let validators: u64 = flag(flags, "validators")?;
    let limit = axion_p2p::giga::SHAKE_MEMBERS as u64;
    if validators == 0 || validators > limit {
        return Err(format!(
            "--validators must be between 1 and {limit} for chart deployments"
        ));
    }
    let chain_id: String = flag(flags, "chain-id")?;
    if chain_id.is_empty()
        || chain_id.len() > 64
        || !chain_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err("--chain-id must be 1..=64 ASCII [A-Za-z0-9._-] characters".into());
    }
    let evm_chain_id: u64 = flag(flags, "evm-chain-id")?;
    if evm_chain_id == 0 || RESERVED_EVM_CHAIN_IDS.contains(&evm_chain_id) {
        return Err(format!(
            "--evm-chain-id {evm_chain_id} is zero or reserved (1328, 1329, 713715, 713794)"
        ));
    }
    let (auth, auth_name) = auth(flags, None)?;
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
        return Err("Axion PQ requires both PQ accounts and a PQ committee".into());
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
    let funders: u64 = match flags.get("funders") {
        Some(_) => flag(flags, "funders")?,
        None => 1,
    };
    if !(1..=64).contains(&funders) {
        return Err("--funders must be between 1 and 64".into());
    }
    let funder_balance = match flags.get("funder-balance").copied() {
        Some(raw) => parse_funder_balance(raw)?,
        None => DEFAULT_FUNDER_BALANCE.to_string(),
    };
    let master = match flags.get("seed").copied() {
        Some(hex_seed) => parse_master_seed(hex_seed)?,
        None => random_master_seed()?,
    };

    let io = |e: io::Error| e.to_string();
    fs::create_dir_all(dir).map_err(io)?;

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("after 1970")
        .as_secs();
    let genesis_time = rfc3339(now);

    // Each funder signs from its own nonce stream, so load generators that
    // run setup at the same time each need their own.
    let mut funder_accounts = Vec::new();
    for i in 0..funders {
        let funder_seed = chart_seed(&master, b"funder", i);
        let funder = Account::from_seed(B256::from(funder_seed), auth);
        let funder_dir = dir.join("funders").join(i.to_string());
        fs::create_dir_all(&funder_dir).map_err(io)?;
        write_secret(&funder_dir.join("key"), hex::encode(funder_seed).as_bytes()).map_err(io)?;
        fs::write(
            funder_dir.join("address"),
            format!("{:#x}\n", funder.address),
        )
        .map_err(io)?;
        funder_accounts.push(funder);
    }

    let mut yaml = String::new();
    writeln!(yaml, "chain:").unwrap();
    writeln!(yaml, "  id: \"{chain_id}\"").unwrap();
    writeln!(yaml, "  evmChainId: {evm_chain_id}").unwrap();
    writeln!(yaml, "  genesisTime: \"{genesis_time}\"").unwrap();
    writeln!(yaml, "  evmAlloc:").unwrap();
    for funder in &funder_accounts {
        writeln!(yaml, "    \"{:#x}\": \"{funder_balance}\"", funder.address).unwrap();
    }
    writeln!(yaml, "validators:").unwrap();

    let mut genesis_validators = Vec::new();
    let mut hot_certs: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for i in 0..validators {
        let val_seed = chart_seed(&master, b"validator", i);
        let node_seed = chart_seed(&master, b"node", i);
        let key_dir = dir.join("keys").join(format!("validator-{i}"));
        fs::create_dir_all(&key_dir).map_err(io)?;
        write_secret(
            &key_dir.join("validator.pem"),
            pem::encode_ed25519(&val_seed).as_bytes(),
        )
        .map_err(io)?;
        write_secret(
            &key_dir.join("node.pem"),
            pem::encode_ed25519(&node_seed).as_bytes(),
        )
        .map_err(io)?;

        let node_pub = hex::encode(axion_p2p::ed25519::public(&node_seed));
        let val_pub = hex::encode(axion_p2p::ed25519::public(&val_seed));
        writeln!(yaml, "  - nodePubKey: \"{node_pub}\"").unwrap();
        writeln!(yaml, "    validatorPubKey: \"{val_pub}\"").unwrap();

        let mut gen_val = json!({
            "validator_key": format!("0x{val_pub}"),
        });

        if let Some(scheme) = scheme {
            let root_seed = chart_seed(&master, b"root", i);
            let root = root::Key::from_seed(&root_seed);
            let offline_dir = dir.join("offline").join(format!("validator-{i}"));
            fs::create_dir_all(&offline_dir).map_err(io)?;
            write_secret(
                &offline_dir.join("pq_root_key.pem"),
                pem::encode_slh_dsa_shake_192f(&root.secret_bytes()).as_bytes(),
            )
            .map_err(io)?;

            let cert = |s| hex::encode(Cert::issue(&root, &val_seed, s, 0).encode());
            let mut certs = vec![cert(scheme)];
            if scheme != Scheme::Shake192f {
                certs.push(cert(Scheme::Shake192f));
            }
            let root_pub = hex::encode(root.public());
            gen_val["pq_root_key"] = format!("0x{root_pub}").into();
            writeln!(yaml, "    pqRootKey: \"{root_pub}\"").unwrap();
            writeln!(yaml, "    pqHotCert:").unwrap();
            for c in &certs {
                writeln!(yaml, "      - \"{c}\"").unwrap();
            }
            hot_certs.insert(val_pub, certs);
        }
        genesis_validators.push(gen_val);
    }

    let mut evm_alloc = serde_json::Map::new();
    for funder in &funder_accounts {
        evm_alloc.insert(
            format!("{:#x}", funder.address),
            json!({ "balance": funder_balance }),
        );
    }

    if let Auth::Pq(_) = auth {
        let mut allowed = vec!["mldsa65", "shake192f"];
        if !allowed.contains(&auth_name) {
            allowed.push(auth_name);
        }
        let mut params = Params::genesis(0, 0);
        for name in &allowed {
            if let Some(id) = alg_id(name) {
                params = params.allowing(id);
            }
        }
        let mut reg_storage = serde_json::Map::new();
        for (slot, value) in params.words() {
            reg_storage.insert(format!("{slot:#066x}"), format!("{value:#066x}").into());
        }

        writeln!(yaml, "pq:").unwrap();
        writeln!(yaml, "  enabled: true").unwrap();
        writeln!(yaml, "  consensus: \"{consensus}\"").unwrap();
        writeln!(yaml, "  hBatch: 0").unwrap();
        writeln!(yaml, "  allowedAlgorithms:").unwrap();
        for name in allowed {
            writeln!(yaml, "    - \"{name}\"").unwrap();
        }
        if let Some(epoch) = fallback {
            writeln!(yaml, "  consensusSchedule:").unwrap();
            writeln!(yaml, "    - [{epoch}, \"shake192f\"]").unwrap();
        }
        writeln!(yaml, "  registryStorage:").unwrap();
        for funder in &funder_accounts {
            let (alg, pk) = funder.public().expect("PQ funders have a public key");
            let binding = Binding {
                alg,
                transition_mode: SOLO,
                migration_nonce: 0,
                activate_height: 0,
                key_hash: keccak256(&pk).0,
            };
            for (slot, value) in binding.words(funder.address, &pk, None) {
                writeln!(yaml, "    \"{slot:#066x}\": \"{value:#066x}\"").unwrap();
                reg_storage.insert(format!("{slot:#066x}"), format!("{value:#066x}").into());
            }
        }
        evm_alloc.insert(
            format!("{REGISTRY:#x}"),
            json!({
                "balance": "0x0",
                "nonce": 1,
                "storage": reg_storage,
            }),
        );
    }

    let mut genesis = native_genesis_header(
        &chain_id,
        evm_chain_id,
        &genesis_time,
        genesis_validators,
        auth != Auth::Classical,
        scheme.map(|_| consensus),
        fallback,
    );
    genesis["evm_alloc"] = serde_json::Value::Object(evm_alloc);
    fs::write(
        dir.join("genesis.json"),
        serde_json::to_string_pretty(&genesis).expect("serializes") + "\n",
    )
    .map_err(io)?;

    let hot_certs_dir = write_hot_certs_dir(dir, &hot_certs).map_err(io)?;
    fs::write(
        dir.join("axion.toml"),
        render_shared_toml(&[], hot_certs_dir.as_deref()),
    )
    .map_err(io)?;
    fs::write(dir.join("values.yaml"), yaml).map_err(io)
}

fn write_native_genesis(
    dir: &Path,
    header: &serde_json::Value,
    total_accounts: u64,
    accounts: u64,
    account_seed: Option<&str>,
    auth: Auth,
) -> io::Result<()> {
    let tmp = dir.join("genesis.json.tmp");
    let mut out = BufWriter::new(fs::File::create(&tmp)?);
    let written = write_native_genesis_contents(
        &mut out,
        header,
        total_accounts,
        accounts,
        account_seed,
        auth,
    )
    .and_then(|()| out.flush());
    drop(out);
    let result = written.and_then(|()| fs::rename(&tmp, dir.join("genesis.json")));
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

fn write_native_genesis_contents(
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
            "\"{REGISTRY:#x}\":{{\"balance\":\"0x0\",\"nonce\":1,\"storage\":{{"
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
        axion_evm_tx::decode(raw).expect("a signed transaction decodes");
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
        assert!(axion_pq::account::verify(
            alg, &public, &message, &signature
        ));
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
    use std::os::unix::fs::PermissionsExt as _;

    #[test]
    fn local_ports_must_fit_before_writing_any_files() {
        let dir = tempfile::tempdir().unwrap();
        let max = u64::MAX.to_string();
        let mut flags = HashMap::from([
            ("dir", dir.path().to_str().unwrap()),
            ("validators", "1"),
            ("accounts", "2"),
            ("auth", "classical"),
            ("base-port", "65524"),
        ]);
        assert!(write(&flags).unwrap_err().contains("--base-port"));
        flags.insert("base-port", "26000");
        flags.insert("validators", &max);
        assert!(write(&flags).unwrap_err().contains("--base-port"));
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);

        flags.insert("validators", "1");
        flags.insert("base-port", "65523");
        write(&flags).unwrap();
        let nodes = fs::read_to_string(dir.path().join("nodes.tsv")).unwrap();
        assert!(nodes.ends_with("follower\t65533\t65534\t65535\n"));
    }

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
            assert!(!dir.path().join("genesis.json").exists());
        }
        flags.insert("auth", "classical");
        write(&flags).unwrap();
        assert!(dir.path().join("genesis.json").is_file());
        assert!(!dir.path().join("autobahn.json").exists());
        let parsed = axion_giga::genesis::Genesis::from_path(&dir.path().join("genesis.json"))
            .expect("native genesis parses strictly");
        assert_eq!(parsed.evm_chain_id, CHAIN_ID);
        assert_eq!(parsed.validators.len(), 1);
        assert!(dir.path().join("axion.toml").is_file());
        let val_pem = fs::read_to_string(dir.path().join("v0/keys/validator.pem")).unwrap();
        assert_eq!(
            pem::decode_ed25519(&val_pem).unwrap(),
            seed(b"validator", 0)
        );
    }

    #[test]
    fn failed_genesis_rename_removes_temporary_file() {
        let dir = tempfile::tempdir().unwrap();
        let destination = dir.path().join("genesis.json");
        fs::create_dir(&destination).unwrap();
        assert!(write_native_genesis(
            dir.path(),
            &json!({ "evm_chain_id": CHAIN_ID }),
            1,
            1,
            None,
            Auth::Classical
        )
        .is_err());
        assert!(destination.is_dir());
        assert!(!dir.path().join("genesis.json.tmp").exists());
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
            "axion-pqload run does not support seeded genesis directories; run seiload directly with settings.auth"
        );

        let raw_genesis = fs::read(dir.path().join("genesis.json")).unwrap();
        let parsed = axion_giga::genesis::Genesis::from_bytes(&raw_genesis)
            .expect("PQ local genesis parses strictly");
        assert!(parsed.pq.is_some());
        assert!(parsed.validators[0].pq_root_key.is_some());

        let root = fs::canonicalize(dir.path()).unwrap();
        let expected_certs_dir = root.join("hot_certs");
        let shared_cfg = axion_follow::config::ConfigFile::load(&dir.path().join("axion.toml"))
            .expect("shared axion.toml loads strictly");
        assert_eq!(shared_cfg.p2p.peers.as_ref().unwrap().len(), 1);
        assert_eq!(
            shared_cfg.pq.as_ref().unwrap().hot_certs_dir.as_deref(),
            Some(expected_certs_dir.as_path())
        );

        let val_file = axion_follow::config::ConfigFile::load(&dir.path().join("v0/axion.toml"))
            .expect("validator axion.toml loads strictly");
        let val_cfg =
            axion_follow::config::resolve(None, val_file, Default::default(), Default::default())
                .expect("validator config resolves");
        assert_eq!(val_cfg.node.genesis, root.join("genesis.json"));
        assert!(val_cfg.node.genesis.is_file());
        assert_eq!(val_cfg.p2p.peers.len(), 1);
        assert_eq!(
            val_cfg.pq.as_ref().unwrap().hot_certs_dir.as_deref(),
            Some(expected_certs_dir.as_path())
        );
        let cert_files: Vec<_> = fs::read_dir(&expected_certs_dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        assert_eq!(cert_files.len(), 1);
        let cert_lines: Vec<String> = fs::read_to_string(&cert_files[0])
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect();
        assert_eq!(cert_lines.len(), 2);
        for line in &cert_lines {
            let bytes = hex::decode(line).expect("valid cert hex");
            Cert::decode(&bytes).expect("valid hot cert");
        }
        let node_key_path = val_cfg.node.node_key.as_ref().expect("node_key resolved");
        assert_eq!(node_key_path, &root.join("v0/keys/node.pem"));
        pem::decode_ed25519(&fs::read_to_string(node_key_path).unwrap())
            .expect("valid validator node.pem");
        let val_section = val_cfg.validator.as_ref().expect("validator section");
        assert_eq!(val_section.key, root.join("v0/keys/validator.pem"));
        pem::decode_ed25519(&fs::read_to_string(&val_section.key).unwrap())
            .expect("valid validator.pem");

        let fol_file =
            axion_follow::config::ConfigFile::load(&dir.path().join("follower/axion.toml"))
                .expect("follower axion.toml loads strictly");
        let fol_cfg =
            axion_follow::config::resolve(None, fol_file, Default::default(), Default::default())
                .expect("follower config resolves");
        assert_eq!(fol_cfg.node.genesis, root.join("genesis.json"));
        assert_eq!(fol_cfg.node.role, Some(axion_follow::config::Role::Rpc));
        assert!(fol_cfg.validator.is_none());
        assert_eq!(fol_cfg.p2p.peers.len(), 1);
        assert_eq!(
            fol_cfg.pq.as_ref().unwrap().hot_certs_dir.as_deref(),
            Some(expected_certs_dir.as_path())
        );

        let doc: serde_json::Value = serde_json::from_slice(&raw_genesis).unwrap();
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

    #[test]
    fn chart_mode_validates_inputs() {
        let dir = tempfile::tempdir().unwrap();
        let base = HashMap::from([
            ("format", "chart"),
            ("dir", dir.path().to_str().unwrap()),
            ("validators", "4"),
            ("chain-id", "axion-bench-0"),
            ("evm-chain-id", "713799"),
            ("auth", "classical"),
        ]);

        let mut bad = base.clone();
        bad.insert("accounts", "10");
        assert!(write(&bad).unwrap_err().contains("--accounts"));

        let mut bad = base.clone();
        bad.insert("validators", "41");
        assert!(write(&bad).unwrap_err().contains("--validators"));

        let mut bad = base.clone();
        bad.insert("evm-chain-id", "713715");
        assert!(write(&bad).unwrap_err().contains("reserved"));

        let mut bad = base.clone();
        bad.insert("chain-id", "bad chain!");
        assert!(write(&bad).unwrap_err().contains("--chain-id"));

        let mut bad = base.clone();
        bad.insert("format", "other");
        assert!(write(&bad).unwrap_err().contains("--format"));
    }

    #[test]
    fn chart_mode_generates_classical_deployment() {
        let dir = tempfile::tempdir().unwrap();
        let flags = HashMap::from([
            ("format", "chart"),
            ("dir", dir.path().to_str().unwrap()),
            ("validators", "2"),
            ("chain-id", "axion-classical-0"),
            ("evm-chain-id", "713799"),
            ("auth", "classical"),
            (
                "seed",
                "1111111111111111111111111111111111111111111111111111111111111111",
            ),
        ]);
        write(&flags).unwrap();

        let genesis = axion_giga::genesis::Genesis::from_path(&dir.path().join("genesis.json"))
            .expect("classical chart genesis parses strictly");
        assert_eq!(genesis.chain_id, "axion-classical-0");
        assert_eq!(genesis.evm_chain_id, 713799);
        assert_eq!(genesis.initial_height, 1);
        assert_eq!(genesis.validators.len(), 2);
        assert!(genesis.pq.is_none());

        let chart_cfg = axion_follow::config::ConfigFile::load(&dir.path().join("axion.toml"))
            .expect("classical chart axion.toml loads strictly");
        assert!(chart_cfg.pq.is_none());

        let values = fs::read_to_string(dir.path().join("values.yaml")).unwrap();
        assert!(values.contains("evmChainId: 713799"));
        assert!(!values.contains("\npq:\n"));
        assert!(!values.contains("pqRootKey"));
        assert!(!dir.path().join("offline").exists());

        for i in 0..2 {
            for name in ["node.pem", "validator.pem"] {
                let p = dir
                    .path()
                    .join("keys")
                    .join(format!("validator-{i}"))
                    .join(name);
                assert!(p.is_file());
                assert_eq!(
                    fs::metadata(&p).unwrap().permissions().mode() & 0o777,
                    0o600
                );
                let text = fs::read_to_string(&p).unwrap();
                pem::decode_ed25519(&text).expect("valid Ed25519 PKCS#8 PEM");
            }
        }
        let funder_key = dir.path().join("funders").join("0").join("key");
        assert_eq!(
            fs::metadata(&funder_key).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(fs::read_to_string(&funder_key).unwrap().len(), 64);
        let funder_addr = fs::read_to_string(dir.path().join("funders").join("0").join("address"))
            .unwrap()
            .trim()
            .to_string();
        assert!(values.contains(&format!("\"{funder_addr}\": \"{DEFAULT_FUNDER_BALANCE}\"")));
    }

    #[test]
    fn chart_mode_generates_pq_deployment_with_offline_roots_and_bound_funder() {
        let dir = tempfile::tempdir().unwrap();
        let flags = HashMap::from([
            ("format", "chart"),
            ("dir", dir.path().to_str().unwrap()),
            ("validators", "2"),
            ("chain-id", "axion-pq-0"),
            ("evm-chain-id", "713800"),
            ("auth", "mldsa44"),
            ("consensus", "mldsa65"),
            ("fallback-epoch", "10"),
            ("funders", "3"),
            (
                "seed",
                "2222222222222222222222222222222222222222222222222222222222222222",
            ),
        ]);
        write(&flags).unwrap();

        let genesis = axion_giga::genesis::Genesis::from_path(&dir.path().join("genesis.json"))
            .expect("PQ chart genesis parses strictly");
        assert_eq!(genesis.chain_id, "axion-pq-0");
        assert_eq!(genesis.evm_chain_id, 713800);
        let pq = genesis.pq.as_ref().expect("pq genesis section present");
        assert_eq!(pq.h_batch, Some(0));
        assert_eq!(
            pq.consensus_schedule,
            vec![(0, "mldsa65".to_string()), (10, "shake192f".to_string())]
        );

        let chart_cfg = axion_follow::config::ConfigFile::load(&dir.path().join("axion.toml"))
            .expect("PQ chart axion.toml loads strictly");
        let certs_dir = chart_cfg
            .pq
            .as_ref()
            .unwrap()
            .hot_certs_dir
            .as_ref()
            .expect("hot_certs_dir set");
        assert_eq!(fs::read_dir(certs_dir).unwrap().count(), 2);

        let values = fs::read_to_string(dir.path().join("values.yaml")).unwrap();
        assert!(values.contains("pq:\n  enabled: true\n  consensus: \"mldsa65\""));
        assert!(values.contains("    - \"mldsa44\"\n"));
        assert!(values.contains("  consensusSchedule:\n    - [10, \"shake192f\"]"));
        assert!(values.contains("pqRootKey:"));
        assert!(values.contains("pqHotCert:"));

        for i in 0..2 {
            let root_path = dir
                .path()
                .join("offline")
                .join(format!("validator-{i}"))
                .join("pq_root_key.pem");
            assert_eq!(
                fs::metadata(&root_path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            let root_pem = fs::read_to_string(&root_path).unwrap();
            let decoded = pem::decode_slh_dsa_shake_192f(&root_pem)
                .expect("valid SLH-DSA-SHAKE-192f PKCS#8 PEM");
            assert_eq!(decoded.len(), 96);
            assert!(!values.contains(root_pem.trim()));
        }

        // Verify registryStorage decodes back to each funder's exact ML-DSA-44 binding.
        let mut storage = HashMap::<U256, U256>::new();
        let mut in_storage = false;
        for line in values.lines() {
            if line == "  registryStorage:" {
                in_storage = true;
                continue;
            }
            if in_storage {
                let Some((k, v)) = line.trim().split_once(": ") else {
                    break;
                };
                let k = U256::from_str_radix(k.trim_matches('"').strip_prefix("0x").unwrap(), 16)
                    .unwrap();
                let v = U256::from_str_radix(v.trim_matches('"').strip_prefix("0x").unwrap(), 16)
                    .unwrap();
                storage.insert(k, v);
            }
        }
        let slot = |s: U256| Ok::<_, Infallible>(storage.get(&s).copied().unwrap_or(U256::ZERO));
        let mut addresses = std::collections::HashSet::new();
        for i in 0..3 {
            let funder_dir = dir.path().join("funders").join(i.to_string());
            let funder_seed: [u8; 32] =
                hex::decode(fs::read_to_string(funder_dir.join("key")).unwrap().trim())
                    .unwrap()
                    .try_into()
                    .unwrap();
            let funder = Account::from_seed(B256::from(funder_seed), Auth::Pq(ML_DSA_44));
            assert!(addresses.insert(funder.address));
            assert!(values.contains(&format!(
                "\"{:#x}\": \"{DEFAULT_FUNDER_BALANCE}\"",
                funder.address
            )));
            let (alg, pk) = funder.public().unwrap();
            let binding = Binding::read(funder.address, slot).unwrap().unwrap();
            assert_eq!(binding.alg, alg);
            assert_eq!(
                binding.stored_key(funder.address, slot).unwrap().unwrap(),
                pk
            );
        }
        assert!(!dir.path().join("funders").join("3").exists());
    }

    #[test]
    fn default_pq_genesis_is_mldsa65_and_mldsa44_remains_selectable() {
        for (explicit, expected_scheme, expected_alg) in [
            (None, "mldsa65", ML_DSA_65),
            (Some("mldsa44"), "mldsa44", ML_DSA_44),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let mut flags = HashMap::from([
                ("dir", dir.path().to_str().unwrap()),
                ("validators", "1"),
                ("accounts", "1"),
            ]);
            if let Some(scheme) = explicit {
                flags.insert("auth", scheme);
                flags.insert("consensus", scheme);
            }
            write(&flags).unwrap();
            let raw_genesis = fs::read(dir.path().join("genesis.json")).unwrap();
            let genesis: serde_json::Value = serde_json::from_slice(&raw_genesis).unwrap();
            assert_eq!(
                genesis["pq"]["consensus_schedule"],
                json!([[0, expected_scheme]])
            );
            let parsed = axion_giga::genesis::Genesis::from_bytes(&raw_genesis)
                .expect("PQ local genesis parses strictly");
            let reg = parsed
                .evm_alloc
                .accounts
                .iter()
                .find(|(addr, _)| *addr == axion_pq_auth::REGISTRY)
                .expect("SIP-5 registry present");
            let storage: HashMap<U256, U256> = reg.1.storage.iter().copied().collect();
            let slot =
                |s: U256| Ok::<_, Infallible>(storage.get(&s).copied().unwrap_or(U256::ZERO));
            let params = axion_pq_auth::state::Params::read(slot).unwrap();
            assert!(params.allowed(expected_alg));
            let funded: Vec<Address> = parsed
                .evm_alloc
                .accounts
                .iter()
                .map(|(addr, _)| *addr)
                .filter(|addr| *addr != axion_pq_auth::REGISTRY)
                .collect();
            assert!(!funded.is_empty());
            for addr in funded {
                let binding = Binding::read(addr, slot)
                    .unwrap()
                    .expect("funded account bound in SIP-5 registry");
                assert_eq!(binding.alg, expected_alg);
            }
        }
    }
}
