//! Operational utility subcommands for the `axion` CLI:
//! `init`, `dev`, `status`, `completions`, and `man`.

use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axion_crypto::pem;
use axion_node::Node;
use axion_rpc::{self as rpc, Chain, Rpc};
use clap::CommandFactory;
use clap_complete::Shell;

use crate::cli::{Cli, CliErr};
use crate::config::Role;
use crate::key::write_pem_0600;

/// Well-known Anvil / Hardhat dev account 0 (`0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266`).
const DEFAULT_DEV_ACCOUNT: &str = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";
/// 10,000 ETH/SEI in wei (`10^22`).
const DEFAULT_DEV_BALANCE_DEC: &str = "10000000000000000000000";
const DEFAULT_DEV_BALANCE_HEX: &str = "0x21e19e0c9bab2400000";

pub(crate) struct InitOpts {
    pub home: PathBuf,
    pub role: Role,
    pub chain_id: String,
    pub evm_chain_id: u64,
    pub dev_fund: bool,
    pub force: bool,
    pub json: bool,
}

pub(crate) fn run_init(opts: InitOpts) -> Result<ExitCode, CliErr> {
    if opts.chain_id.trim().is_empty() {
        return Err(CliErr::config("chain_id must not be empty"));
    }
    if opts.evm_chain_id == 0 {
        return Err(CliErr::config("evm_chain_id must be positive"));
    }

    let keys_dir = opts.home.join("keys");
    let data_dir = opts.home.join("data");
    let config_path = opts.home.join("axion.toml");
    let genesis_path = opts.home.join("genesis.json");
    let node_key_path = keys_dir.join("node.pem");
    let val_key_path = keys_dir.join("validator.pem");

    if !opts.force {
        for p in [&config_path, &genesis_path, &node_key_path] {
            if p.try_exists()
                .map_err(|e| CliErr::runtime(format!("{}: {e}", p.display())))?
            {
                return Err(CliErr::config(format!(
                    "{} already exists (pass --force to overwrite)",
                    p.display()
                )));
            }
        }
        if opts.role == Role::Validator
            && val_key_path
                .try_exists()
                .map_err(|e| CliErr::runtime(format!("{}: {e}", val_key_path.display())))?
        {
            return Err(CliErr::config(format!(
                "{} already exists (pass --force to overwrite)",
                val_key_path.display()
            )));
        }
    }

    fs::create_dir_all(&keys_dir)
        .map_err(|e| CliErr::runtime(format!("{}: {e}", keys_dir.display())))?;
    fs::create_dir_all(&data_dir)
        .map_err(|e| CliErr::runtime(format!("{}: {e}", data_dir.display())))?;
    let abs_keys_dir = fs::canonicalize(&keys_dir)
        .map_err(|e| CliErr::runtime(format!("{}: {e}", keys_dir.display())))?;
    let abs_node_key_path = abs_keys_dir.join("node.pem");

    let node_seed = random_seed()?;
    let node_pub = hex::encode(axion_crypto::ed25519_pubkey_from_seed(&node_seed));
    let node_pem = pem::encode_ed25519(&node_seed);

    let (val_pub, val_pem_opt, val_key_created) = if opts.role == Role::Validator {
        let val_seed = random_seed()?;
        let pub_hex = hex::encode(axion_crypto::ed25519_pubkey_from_seed(&val_seed));
        (
            pub_hex,
            Some(pem::encode_ed25519(&val_seed)),
            Some(val_key_path.clone()),
        )
    } else {
        // Fresh random placeholder committee key (never a well-known seed).
        let placeholder_seed = random_seed()?;
        let pub_hex = hex::encode(axion_crypto::ed25519_pubkey_from_seed(&placeholder_seed));
        (pub_hex, None, None)
    };

    let alloc_addr = if opts.dev_fund {
        DEFAULT_DEV_ACCOUNT.to_owned()
    } else {
        let rand_addr = random_seed()?;
        format!("0x{}", hex::encode(&rand_addr[..20]))
    };

    let genesis_json = serde_json::json!({
        "version": 1,
        "chain_id": opts.chain_id,
        "evm_chain_id": opts.evm_chain_id,
        "genesis_time": "2026-01-01T00:00:00Z",
        "initial_height": 1,
        "block_gas_limit": 100_000_000u64,
        "epoch": { "max_gas": 25_000_000u64 },
        "validators": [{ "validator_key": format!("0x{val_pub}") }],
        "evm_alloc": {
            alloc_addr: { "balance": DEFAULT_DEV_BALANCE_HEX }
        }
    });
    let genesis_str = serde_json::to_string_pretty(&genesis_json)
        .map_err(|e| CliErr::runtime(e.to_string()))?
        + "\n";
    let toml_str = render_init_toml(opts.role, &abs_node_key_path, &val_pub, &node_pub);

    // Stage every file with create_new(true) and a random suffix before renaming
    // into place so symlinks cannot be followed and write failures leave the
    // existing home untouched.
    let mut staged: Vec<(PathBuf, PathBuf)> = Vec::with_capacity(4);
    let stage_result = (|| -> Result<(), CliErr> {
        let node_tmp = stage_path(&node_key_path)?;
        write_pem_0600(&node_tmp, &node_pem)
            .map_err(|e| CliErr::runtime(format!("{}: {e}", node_tmp.display())))?;
        staged.push((node_tmp, node_key_path.clone()));

        if let Some(ref val_pem) = val_pem_opt {
            let val_tmp = stage_path(&val_key_path)?;
            write_pem_0600(&val_tmp, val_pem)
                .map_err(|e| CliErr::runtime(format!("{}: {e}", val_tmp.display())))?;
            staged.push((val_tmp, val_key_path.clone()));
        }

        let genesis_tmp = stage_path(&genesis_path)?;
        write_staged_text(&genesis_tmp, &genesis_str)?;
        staged.push((genesis_tmp, genesis_path.clone()));

        let config_tmp = stage_path(&config_path)?;
        write_staged_text(&config_tmp, &toml_str)?;
        staged.push((config_tmp, config_path.clone()));

        Ok(())
    })();
    if let Err(e) = stage_result {
        for (tmp, _) in &staged {
            let _ = fs::remove_file(tmp);
        }
        return Err(e);
    }
    for (tmp, dst) in staged {
        fs::rename(&tmp, &dst).map_err(|e| CliErr::runtime(format!("{}: {e}", dst.display())))?;
    }

    if opts.json {
        println!(
            "{}",
            serde_json::json!({
                "home": opts.home,
                "role": opts.role.as_str(),
                "config": config_path,
                "genesis": genesis_path,
                "data": data_dir,
                "node_key": node_key_path,
                "node_pubkey": node_pub,
                "validator_key": val_key_created,
                "validator_pubkey": val_pub,
            })
        );
    } else {
        println!(
            "initialized {} home at {}",
            opts.role.as_str(),
            opts.home.display()
        );
        println!("  config:   {}", config_path.display());
        println!("  genesis:  {}", genesis_path.display());
        println!("  data:     {}", data_dir.display());
        println!("  node key: {} ({node_pub})", node_key_path.display());
        if let Some(vk) = val_key_created {
            println!("  val key:  {} ({val_pub})", vk.display());
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn stage_path(dst: &Path) -> Result<PathBuf, CliErr> {
    let rand = random_seed()?;
    let suffix = hex::encode(&rand[..8]);
    let mut name = dst.file_name().map(ToOwned::to_owned).unwrap_or_default();
    name.push(format!(".tmp.{suffix}"));
    Ok(dst.with_file_name(name))
}

fn write_staged_text(tmp: &Path, content: &str) -> Result<(), CliErr> {
    use std::io::Write as _;
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(tmp)
        .map_err(|e| CliErr::runtime(format!("{}: {e}", tmp.display())))?;
    let res = f.write_all(content.as_bytes()).and_then(|()| f.sync_all());
    if let Err(e) = res {
        let _ = fs::remove_file(tmp);
        return Err(CliErr::runtime(format!("{}: {e}", tmp.display())));
    }
    Ok(())
}

fn render_init_toml(role: Role, node_key_path: &Path, val_pub: &str, node_pub: &str) -> String {
    let node_key_escaped = node_key_path
        .display()
        .to_string()
        .replace('\\', "\\\\")
        .replace('"', "\\\"");
    let mut out = format!(
        "[node]\nrole = \"{}\"\nnode_key = \"{node_key_escaped}\"\n\n[rpc]\nlisten = \"127.0.0.1:8545\"\n\n[metrics]\nlisten = \"127.0.0.1:9090\"\n\n[p2p]\ntransport = \"secret-connection\"\n\n[[p2p.peers]]\nvalidator_key = \"{val_pub}\"\nnode_key = \"{node_pub}\"\naddress = \"127.0.0.1:26656\"\nevm_rpc = \"http://127.0.0.1:8545\"\n",
        role.as_str(),
    );
    match role {
        Role::Validator => {
            out.push_str(
                "\n[validator]\nlisten = \"0.0.0.0:26656\"\naddr = \"127.0.0.1:26656\"\nevm_rpc = \"http://127.0.0.1:8545\"\n",
            );
        }
        Role::Rpc => {
            out.push_str("\n[storage]\nstore = \"changelog\"\nhistory = 256\n");
        }
        Role::Archive => {
            out.push_str("\n[storage]\nstore = \"changelog\"\nhistory = \"all\"\n");
        }
    }
    out
}

fn random_seed() -> Result<[u8; 32], CliErr> {
    use std::io::Read as _;
    let mut seed = [0u8; 32];
    fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut seed))
        .map_err(|e| CliErr::runtime(format!("reading /dev/urandom: {e}")))?;
    Ok(seed)
}

pub(crate) struct DevOpts {
    pub genesis: Option<PathBuf>,
    pub data: PathBuf,
    pub block_time_ms: u64,
    pub rpc: SocketAddr,
    pub ws: SocketAddr,
}

pub(crate) fn run_dev(opts: DevOpts) -> Result<ExitCode, CliErr> {
    if opts.block_time_ms == 0 {
        return Err(CliErr::config("block_time must be greater than 0"));
    }
    let genesis = match &opts.genesis {
        Some(path) => load_dev_genesis(path)?,
        None => default_dev_genesis(),
    };

    let node = Node::open(&genesis, &opts.data).map_err(CliErr::runtime)?;
    println!(
        "chain {} at block {}, state {}",
        node.chain_id(),
        node.head().number,
        hex::encode(node.state().checksum())
    );
    let rpc = Rpc::new(node);
    let runtime = tokio::runtime::Runtime::new().map_err(|e| CliErr::runtime(e.to_string()))?;

    runtime.block_on(async move {
        let mut servers = Vec::new();
        for (scheme, addr) in [("http", opts.rpc), ("ws", opts.ws)] {
            let (bound, server) = rpc::serve(rpc.clone(), addr)
                .await
                .map_err(|e| CliErr::runtime(format!("rpc {addr}: {e}")))?;
            println!("rpc on {scheme}://{bound}");
            servers.push((scheme, server));
        }

        let mut interval = tokio::time::interval(Duration::from_millis(opts.block_time_ms));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Consume the immediate first tick so block 1 waits one block_time.
        interval.tick().await;

        let shutdown = shutdown_signal();
        tokio::pin!(shutdown);

        loop {
            tokio::select! {
                _ = &mut shutdown => {
                    for (_, server) in servers {
                        let _ = server.stop();
                    }
                    return Ok(ExitCode::SUCCESS);
                }
                _ = interval.tick() => {
                    if let Some((scheme, _)) = servers.iter().find(|(_, s)| s.is_stopped()) {
                        return Err(CliErr::runtime(format!("the {scheme} rpc server stopped")));
                    }
                    let now = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map_or(0, |elapsed| elapsed.as_secs());
                    let produced = rpc.chain_mut().produce(now);
                    if produced.is_ok() {
                        rpc.announce();
                    }
                    match produced {
                        Ok(output) => println!(
                            "block {} txs {} gas {} state {}",
                            rpc.chain().head().number,
                            output.receipts.len(),
                            output.gas_used,
                            hex::encode(output.evm_lattice)
                        ),
                        Err(e) => return Err(CliErr::runtime(e)),
                    }
                }
            }
        }
    })
}

fn default_dev_genesis() -> serde_json::Value {
    serde_json::json!({
        "chain_id": 713715u64,
        "gas_limit": 100_000_000u64,
        "timestamp": 0u64,
        "alloc": [{
            "address": DEFAULT_DEV_ACCOUNT,
            "balance": DEFAULT_DEV_BALANCE_DEC,
            "nonce": 0u64,
            "code": ""
        }]
    })
}

/// Loads either an `axion-node` dev genesis JSON or an Axion-native v1 `genesis.json`,
/// translating the latter into the devnet format expected by `axion_node::Node::open`.
fn load_dev_genesis(path: &Path) -> Result<serde_json::Value, CliErr> {
    let raw = fs::read(path).map_err(|e| CliErr::config(format!("{}: {e}", path.display())))?;
    let val: serde_json::Value = serde_json::from_slice(&raw)
        .map_err(|e| CliErr::config(format!("{}: {e}", path.display())))?;
    if val.get("version").is_some() && val.get("evm_chain_id").is_some() {
        let native = axion_giga::genesis::Genesis::from_bytes(&raw)
            .map_err(|e| CliErr::config(format!("{}: {e}", path.display())))?;
        let mut alloc = Vec::with_capacity(native.evm_alloc.accounts.len());
        for (addr, acct) in &native.evm_alloc.accounts {
            if !acct.storage.is_empty() {
                return Err(CliErr::config(format!(
                    "{}: account {addr:#x} has initial storage slots, which `axion dev` does not support",
                    path.display()
                )));
            }
            alloc.push(serde_json::json!({
                "address": format!("{addr:#x}"),
                "balance": acct.balance.unwrap_or_default().to_string(),
                "nonce": acct.nonce,
                "code": hex::encode(&acct.code),
            }));
        }
        return Ok(serde_json::json!({
            "chain_id": native.evm_chain_id,
            "gas_limit": native.block_gas_limit,
            "timestamp": native.genesis_time.seconds.max(0) as u64,
            "alloc": alloc,
        }));
    }
    Ok(val)
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut term =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = term {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

pub(crate) fn run_completions(shell: Shell) -> Result<ExitCode, CliErr> {
    let mut cmd = Cli::command();
    let name = cmd.get_name().to_owned();
    clap_complete::generate(shell, &mut cmd, name, &mut io::stdout());
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn run_man(out_dir: &Path) -> Result<ExitCode, CliErr> {
    fs::create_dir_all(out_dir)
        .map_err(|e| CliErr::runtime(format!("{}: {e}", out_dir.display())))?;
    let cmd = Cli::command();
    clap_mangen::generate_to(cmd, out_dir)
        .map_err(|e| CliErr::runtime(format!("{}: {e}", out_dir.display())))?;
    Ok(ExitCode::SUCCESS)
}
