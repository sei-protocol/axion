//! Clap-based `axion` CLI entrypoint and subcommands.

use std::fs::File;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use axion_crypto::pem::{self, KeyKind};
use axion_giga::genesis::Genesis;
use clap::{Args, Parser, Subcommand, ValueEnum};

#[cfg(not(feature = "pq"))]
use crate::config::PQ_UNSUPPORTED_MSG;
use crate::config::{
    self, ConfigFile, HistorySpec, LogFormat, LogLevel, ResolvedConfig, Role, StoreBackend,
    TlsSigAlg, Transport, ValidatorLayer, CONFIG_EXIT_CODE,
};
use crate::key::{import_seid_json, write_pem_0600};

/// Version string printed by `axion --version`.
pub fn version_string() -> &'static str {
    const SHA: &str = match option_env!("GIT_SHA") {
        Some(s) if !s.is_empty() => s,
        _ => "dev",
    };
    static ONCE: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    #[cfg(feature = "pq")]
    {
        ONCE.get_or_init(|| format!("{} ({SHA}, pq)", env!("CARGO_PKG_VERSION")))
    }
    #[cfg(not(feature = "pq"))]
    {
        ONCE.get_or_init(|| format!("{} ({SHA})", env!("CARGO_PKG_VERSION")))
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "axion",
    version = version_string(),
    about = "Axion node and operator CLI",
    propagate_version = true
)]
pub struct Cli {
    /// Node home directory (default paths: <home>/axion.toml, genesis.json, data, keys/).
    #[arg(long, global = true, env = "AXION_HOME")]
    pub home: Option<PathBuf>,

    /// Path to axion.toml (defaults to <home>/axion.toml if present).
    #[arg(long, global = true, env = "AXION_CONFIG")]
    pub config: Option<PathBuf>,

    /// Base log level for Axion targets (overridden by RUST_LOG when set).
    #[arg(long, global = true)]
    pub log_level: Option<LogLevel>,

    /// Log output format (text or json).
    #[arg(long, global = true)]
    pub log_format: Option<LogFormat>,

    /// Emit machine-readable JSON for utility subcommands.
    #[arg(long, global = true)]
    pub json: bool,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run a production Axion node (validator, rpc, or archive).
    Node(Box<NodeArgs>),
    /// Inspect or validate effective axion.toml configuration.
    Config {
        #[command(subcommand)]
        cmd: ConfigCmd,
    },
    /// Validate or hash an Axion-native genesis.json file.
    Genesis {
        #[command(subcommand)]
        cmd: GenesisCmd,
    },
    /// Generate, inspect, import, or certify PKCS#8 PEM keys.
    Key {
        #[command(subcommand)]
        cmd: KeyCmd,
    },
}

#[derive(Debug, Args)]
pub struct NodeArgs {
    /// Node role: validator, rpc, or archive.
    #[arg(long)]
    pub role: Option<Role>,

    /// Path to genesis.json.
    #[arg(long)]
    pub genesis: Option<PathBuf>,

    /// Persistent data directory.
    #[arg(long)]
    pub data: Option<PathBuf>,

    /// Path to node identity key (PKCS#8 PEM).
    #[arg(long)]
    pub node_key: Option<PathBuf>,

    /// Follow a single validator peer address (host:port).
    #[arg(long)]
    pub peer: Option<String>,

    /// Peer transport: secret-connection or tls.
    #[arg(long)]
    pub transport: Option<Transport>,

    /// TLS raw-public-key signature algorithm: ml-dsa-65 or ml-dsa-87.
    #[arg(long)]
    pub tls_sig_alg: Option<TlsSigAlg>,

    /// JSON-RPC listen address (host:port).
    #[arg(long)]
    pub rpc: Option<SocketAddr>,

    /// Upstream EVM RPC URL to forward write methods to.
    #[arg(long)]
    pub forward: Option<String>,

    /// Receipt cache budget in MiB.
    #[arg(long)]
    pub receipts_mib: Option<usize>,

    /// Maximum concurrent eth_call / eth_estimateGas simulations.
    #[arg(long)]
    pub max_simulations: Option<usize>,

    /// Prometheus metrics listen address (host:port).
    #[arg(long)]
    pub metrics: Option<String>,

    /// Enable /debug/pprof/profile on loopback metrics callers.
    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    pub cpu_profile: Option<bool>,

    /// Durable state storage backend: redb or changelog.
    #[arg(long)]
    pub store: Option<StoreBackend>,

    /// Block history retention: positive road count, all, or none.
    #[arg(long)]
    pub history: Option<HistorySpec>,

    /// Minimum free disk space in GiB before halting saves.
    #[arg(long)]
    pub min_free_gib: Option<u64>,

    /// Directory for periodic full snapshots.
    #[arg(long)]
    pub snapshots_dir: Option<PathBuf>,

    /// Directory for state-sync snapshots.
    #[arg(long)]
    pub state_sync_dir: Option<PathBuf>,

    /// Roads between snapshots.
    #[arg(long)]
    pub snapshot_every: Option<u64>,

    /// Validator signing key (PKCS#8 PEM).
    #[arg(long)]
    pub validator_key: Option<PathBuf>,

    /// Validator P2P listen address (host:port).
    #[arg(long)]
    pub validator_listen: Option<String>,

    /// Validator advertised P2P address (host:port).
    #[arg(long)]
    pub validator_addr: Option<String>,

    /// Validator advertised EVM RPC URL.
    #[arg(long)]
    pub evm_rpc: Option<String>,

    /// Consensus tick interval in milliseconds.
    #[arg(long)]
    pub tick_ms: Option<u64>,

    /// Maximum transactions in validator mempool.
    #[arg(long)]
    pub mempool_txs: Option<usize>,

    /// Memory budget for served roads in MiB.
    #[arg(long)]
    pub served_mib: Option<usize>,

    /// Maximum served roads retained in memory.
    #[arg(long)]
    pub served_roads: Option<u64>,

    /// Disk budget for served roads in GiB.
    #[arg(long)]
    pub served_disk_gib: Option<u64>,

    /// File listing no-op upgrade names.
    #[arg(long)]
    pub upgrades: Option<PathBuf>,

    /// Comma-separated upgrade heights to skip.
    #[arg(long, value_delimiter = ',')]
    pub unsafe_skip_upgrades: Option<Vec<u64>>,

    /// Enable Giga test upgrades.
    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    pub giga_test_upgrades: Option<bool>,

    /// Run EVM execution sequentially instead of Block-STM.
    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    pub sequential: Option<bool>,

    /// First road height to execute.
    #[arg(long)]
    pub first_road: Option<u64>,
}

#[derive(Debug, Subcommand)]
pub enum ConfigCmd {
    /// Print the effective merged configuration (TOML by default, or JSON with --json).
    Show,
    /// Validate axion.toml, environment overrides, and role invariants (exit 3 on error).
    Validate,
}

#[derive(Debug, Subcommand)]
pub enum GenesisCmd {
    /// Validate an Axion-native genesis.json file (exit 3 on error).
    Validate {
        /// Path to genesis.json.
        path: PathBuf,
    },
    /// Compute and print the deterministic Genesis::hash (exit 3 on error).
    Hash {
        /// Path to genesis.json.
        path: PathBuf,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum KeyScheme {
    Ed25519,
    Mldsa44,
    Mldsa65,
    Mldsa87,
    Shake192f,
}

impl KeyScheme {
    fn as_str(self) -> &'static str {
        match self {
            Self::Ed25519 => "ed25519",
            Self::Mldsa44 => "mldsa44",
            Self::Mldsa65 => "mldsa65",
            Self::Mldsa87 => "mldsa87",
            Self::Shake192f => "shake192f",
        }
    }

    #[cfg(not(feature = "pq"))]
    fn is_pq(self) -> bool {
        !matches!(self, Self::Ed25519)
    }
}

#[derive(Debug, Subcommand)]
pub enum KeyCmd {
    /// Generate a new PKCS#8 PEM private key.
    Gen {
        /// Key scheme: ed25519, mldsa44, mldsa65, mldsa87, or shake192f.
        #[arg(long, value_enum, default_value_t = KeyScheme::Ed25519)]
        scheme: KeyScheme,
        /// Output file path (created atomically with mode 0600; prints to stdout if omitted).
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Display scheme and public key metadata for a PKCS#8 PEM key file.
    Show {
        /// Path to PKCS#8 PEM key file.
        path: PathBuf,
    },
    /// Print the raw hex public key for a PKCS#8 PEM key file.
    Pubkey {
        /// Path to PKCS#8 PEM key file.
        path: PathBuf,
    },
    /// Convert a legacy seid Ed25519 JSON key to PKCS#8 PEM.
    ImportSeid {
        /// Path to legacy priv_validator_key.json or node_key.json.
        path: PathBuf,
        /// Output file path (created atomically with mode 0600; prints to stdout if omitted).
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Sign a PQ hot-key certificate with the SLH-DSA root key and emit the [pq] TOML snippet.
    Cert {
        /// Path to SLH-DSA-SHAKE-192f root private key (PKCS#8 PEM).
        #[arg(long)]
        root_key: PathBuf,
        /// Path to hot private key (ML-DSA-44/65/87 or SLH-DSA-SHAKE-192f PKCS#8 PEM).
        #[arg(long)]
        hot_key: PathBuf,
        /// Validator Ed25519 identity: path to PKCS#8 PEM key or 64-char hex public key.
        #[arg(long)]
        validator_key: String,
        /// Monotonically increasing certificate serial number.
        #[arg(long, default_value_t = 1)]
        serial: u64,
    },
}

struct CliErr {
    code: u8,
    message: String,
}

impl CliErr {
    fn config(msg: impl Into<String>) -> Self {
        Self {
            code: CONFIG_EXIT_CODE,
            message: msg.into(),
        }
    }

    fn runtime(msg: impl Into<String>) -> Self {
        Self {
            code: 1,
            message: msg.into(),
        }
    }

    #[cfg(not(feature = "pq"))]
    fn pq_unsupported() -> Self {
        Self::config(PQ_UNSUPPORTED_MSG)
    }
}

/// Process entrypoint for the `axion` binary.
pub fn entrypoint() -> ExitCode {
    let cli = Cli::parse();
    match dispatch(cli) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("{}", err.message);
            ExitCode::from(err.code)
        }
    }
}

fn dispatch(cli: Cli) -> Result<ExitCode, CliErr> {
    match cli.command {
        Command::Config { cmd } => {
            let resolved = load_and_resolve(
                cli.home,
                cli.config,
                cli.log_level,
                cli.log_format,
                ConfigFile::default(),
            )?;
            match cmd {
                ConfigCmd::Show => {
                    let rendered = if cli.json {
                        resolved.to_json_pretty()
                    } else {
                        resolved.to_toml_pretty()
                    }
                    .map_err(|e| CliErr::config(e.to_string()))?;
                    println!("{rendered}");
                    Ok(ExitCode::SUCCESS)
                }
                ConfigCmd::Validate => {
                    if cli.json {
                        println!("{{\"valid\":true}}");
                    } else {
                        println!("ok");
                    }
                    Ok(ExitCode::SUCCESS)
                }
            }
        }
        Command::Genesis { cmd } => run_genesis(cmd, cli.json),
        Command::Key { cmd } => run_key(cmd, cli.json),
        Command::Node(args) => run_node(cli.home, cli.config, cli.log_level, cli.log_format, *args),
    }
}

fn load_and_resolve(
    home: Option<PathBuf>,
    config_path: Option<PathBuf>,
    log_level: Option<LogLevel>,
    log_format: Option<LogFormat>,
    mut cli_layer: ConfigFile,
) -> Result<ResolvedConfig, CliErr> {
    if log_level.is_some() {
        cli_layer.logging.level = log_level;
    }
    if log_format.is_some() {
        cli_layer.logging.format = log_format;
    }

    let file = match config_path {
        Some(path) => ConfigFile::load(&path).map_err(|e| CliErr::config(e.to_string()))?,
        None => match home.as_ref().map(|h| h.join("axion.toml")) {
            Some(default_path) => match default_path.try_exists() {
                Ok(true) => {
                    ConfigFile::load(&default_path).map_err(|e| CliErr::config(e.to_string()))?
                }
                Ok(false) => ConfigFile::default(),
                Err(e) => {
                    return Err(CliErr::config(format!("{}: {e}", default_path.display())));
                }
            },
            None => ConfigFile::default(),
        },
    };
    let env = ConfigFile::from_env().map_err(|e| CliErr::config(e.to_string()))?;
    config::resolve(home, file, env, cli_layer).map_err(|e| CliErr::config(e.to_string()))
}

fn run_node(
    home: Option<PathBuf>,
    config_path: Option<PathBuf>,
    log_level: Option<LogLevel>,
    log_format: Option<LogFormat>,
    args: NodeArgs,
) -> Result<ExitCode, CliErr> {
    let cli_layer = node_args_to_layer(args);
    let resolved = load_and_resolve(home, config_path, log_level, log_format, cli_layer)?;

    crate::init_logs_with(resolved.logging.level, resolved.logging.format)
        .map_err(CliErr::config)?;

    apply_process_config(&resolved)?;

    let wire_stats = resolved.runtime.wire_stats.as_deref();
    Ok(crate::run_runtime(
        wire_stats,
        crate::startup::run_resolved(&resolved),
    ))
}

fn apply_process_config(cfg: &ResolvedConfig) -> Result<(), CliErr> {
    let tls_enabled = matches!(cfg.p2p.transport, Transport::Tls);
    let sig_alg = match cfg.p2p.tls_sig_alg {
        TlsSigAlg::MlDsa65 => axion_p2p::tls::SigAlg::MlDsa65,
        TlsSigAlg::MlDsa87 => axion_p2p::tls::SigAlg::MlDsa87,
    };
    axion_p2p::tls::init(tls_enabled, sig_alg).map_err(CliErr::config)?;

    if let Some(cpus) = cfg.runtime.cpus {
        axion_pipeline::cpus::set_budget(cpus);
    }
    if let Some(seal) = cfg.runtime.seal_threads {
        axion_pipeline::pools::set_seal_threads(seal);
    }
    if let Some(recover) = cfg.runtime.recover_threads {
        axion_pipeline::pools::set_recover_threads(recover);
    }
    if let Some(sims) = cfg.rpc.max_simulations.or(cfg.runtime.cpus) {
        axion_rpc::set_max_simulations(sims);
    }
    #[cfg(feature = "pq")]
    if let Some(threads) = cfg.pq.as_ref().and_then(|pq| pq.slh_sign_threads) {
        axion_pq::set_sign_threads(threads);
    }
    Ok(())
}

fn node_args_to_layer(args: NodeArgs) -> ConfigFile {
    let mut cfg = ConfigFile::default();
    cfg.node.role = args.role;
    cfg.node.genesis = args.genesis;
    cfg.node.data = args.data;
    cfg.node.node_key = args.node_key;
    cfg.node.sequential = args.sequential;
    cfg.node.first_road = args.first_road;

    cfg.p2p.peer = args.peer;
    cfg.p2p.transport = args.transport;
    cfg.p2p.tls_sig_alg = args.tls_sig_alg;

    cfg.rpc.listen = args.rpc;
    cfg.rpc.forward = args.forward;
    cfg.rpc.receipts_mib = args.receipts_mib;
    cfg.rpc.max_simulations = args.max_simulations;

    cfg.metrics.listen = args.metrics;
    cfg.metrics.cpu_profile = args.cpu_profile;

    cfg.storage.store = args.store;
    cfg.storage.history = args.history;
    cfg.storage.min_free_gib = args.min_free_gib;
    cfg.storage.snapshots_dir = args.snapshots_dir;
    cfg.storage.state_sync_dir = args.state_sync_dir;
    cfg.storage.snapshot_every = args.snapshot_every;

    let v = ValidatorLayer {
        key: args.validator_key,
        listen: args.validator_listen,
        addr: args.validator_addr,
        evm_rpc: args.evm_rpc,
        tick_ms: args.tick_ms,
        mempool_txs: args.mempool_txs,
        served_mib: args.served_mib,
        served_roads: args.served_roads,
        served_disk_gib: args.served_disk_gib,
    };
    if v != ValidatorLayer::default() {
        cfg.validator = Some(v);
    }

    cfg.upgrades.names_file = args.upgrades;
    cfg.upgrades.unsafe_skip = args.unsafe_skip_upgrades;
    cfg.upgrades.giga_test = args.giga_test_upgrades;
    cfg
}

fn run_genesis(cmd: GenesisCmd, json: bool) -> Result<ExitCode, CliErr> {
    match cmd {
        GenesisCmd::Validate { path } => {
            let genesis = Genesis::from_path(&path).map_err(CliErr::config)?;
            let hash = format!("0x{}", hex::encode(genesis.hash()));
            if json {
                let out = serde_json::json!({
                    "valid": true,
                    "chain_id": genesis.chain_id,
                    "evm_chain_id": genesis.evm_chain_id,
                    "validators": genesis.validators.len(),
                    "hash": hash,
                });
                println!("{out}");
            } else {
                println!(
                    "ok chain_id={} evm_chain_id={} validators={} hash={hash}",
                    genesis.chain_id,
                    genesis.evm_chain_id,
                    genesis.validators.len()
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        GenesisCmd::Hash { path } => {
            let genesis = Genesis::from_path(&path).map_err(CliErr::config)?;
            let hash = format!("0x{}", hex::encode(genesis.hash()));
            if json {
                println!("{}", serde_json::json!({ "hash": hash }));
            } else {
                println!("{hash}");
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn run_key(cmd: KeyCmd, json: bool) -> Result<ExitCode, CliErr> {
    match cmd {
        KeyCmd::Gen { scheme, out } => {
            #[cfg(not(feature = "pq"))]
            if scheme.is_pq() {
                return Err(CliErr::pq_unsupported());
            }
            let pem = generate_key_pem(scheme)?;
            write_pem_or_stdout(out.as_deref(), &pem)?;
            Ok(ExitCode::SUCCESS)
        }
        KeyCmd::Show { path } => {
            let (scheme, pubkey) = inspect_pem_file(&path)?;
            let pub_hex = hex::encode(&pubkey);
            if json {
                println!(
                    "{}",
                    serde_json::json!({
                        "scheme": scheme.as_str(),
                        "public_key": pub_hex,
                    })
                );
            } else {
                println!("scheme: {}", scheme.as_str());
                println!("public_key: {pub_hex}");
            }
            Ok(ExitCode::SUCCESS)
        }
        KeyCmd::Pubkey { path } => {
            let (_scheme, pubkey) = inspect_pem_file(&path)?;
            let pub_hex = hex::encode(&pubkey);
            if json {
                println!("{}", serde_json::json!({ "public_key": pub_hex }));
            } else {
                println!("{pub_hex}");
            }
            Ok(ExitCode::SUCCESS)
        }
        KeyCmd::ImportSeid { path, out } => {
            let raw = read_bounded(&path, MAX_KEY_FILE_BYTES)?;
            let pem = import_seid_json(&raw)
                .map_err(|e| CliErr::config(format!("{}: {e}", path.display())))?;
            write_pem_or_stdout(out.as_deref(), &pem)?;
            Ok(ExitCode::SUCCESS)
        }
        KeyCmd::Cert {
            root_key,
            hot_key,
            validator_key,
            serial,
        } => run_key_cert(&root_key, &hot_key, &validator_key, serial, json),
    }
}

/// Maximum key file size accepted by `axion key` subcommands (64 KiB).
const MAX_KEY_FILE_BYTES: u64 = 64 * 1024;

fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>, CliErr> {
    let file = File::open(path).map_err(|e| CliErr::runtime(format!("{}: {e}", path.display())))?;
    let mut buf = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut buf)
        .map_err(|e| CliErr::runtime(format!("{}: {e}", path.display())))?;
    if buf.len() as u64 > limit {
        return Err(CliErr::config(format!(
            "{}: exceeds maximum size of {limit} bytes",
            path.display()
        )));
    }
    Ok(buf)
}

fn read_bounded_utf8(path: &Path, limit: u64) -> Result<String, CliErr> {
    let bytes = read_bounded(path, limit)?;
    String::from_utf8(bytes)
        .map_err(|e| CliErr::config(format!("{}: invalid UTF-8: {e}", path.display())))
}
fn random_seed() -> Result<[u8; 32], CliErr> {
    let mut seed = [0u8; 32];
    File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut seed))
        .map_err(|e| CliErr::runtime(format!("reading /dev/urandom: {e}")))?;
    Ok(seed)
}

fn generate_key_pem(scheme: KeyScheme) -> Result<String, CliErr> {
    let seed = random_seed()?;
    match scheme {
        KeyScheme::Ed25519 => Ok(pem::encode_ed25519(&seed)),
        #[cfg(not(feature = "pq"))]
        _ => Err(CliErr::pq_unsupported()),
        #[cfg(feature = "pq")]
        KeyScheme::Mldsa44 => pem::encode_mldsa(KeyKind::MlDsa44, &seed).map_err(CliErr::runtime),
        #[cfg(feature = "pq")]
        KeyScheme::Mldsa65 => pem::encode_mldsa(KeyKind::MlDsa65, &seed).map_err(CliErr::runtime),
        #[cfg(feature = "pq")]
        KeyScheme::Mldsa87 => pem::encode_mldsa(KeyKind::MlDsa87, &seed).map_err(CliErr::runtime),
        #[cfg(feature = "pq")]
        KeyScheme::Shake192f => {
            let key = axion_pq::root::Key::from_seed(&seed);
            Ok(pem::encode_slh_dsa_shake_192f(&key.secret_bytes()))
        }
    }
}

fn inspect_pem_file(path: &Path) -> Result<(KeyScheme, Vec<u8>), CliErr> {
    let raw = read_bounded_utf8(path, MAX_KEY_FILE_BYTES)?;
    let (kind, secret) =
        pem::decode(&raw).map_err(|e| CliErr::config(format!("{}: {e}", path.display())))?;
    match kind {
        KeyKind::Ed25519 => {
            let seed: [u8; 32] = secret
                .try_into()
                .map_err(|_| CliErr::config("Ed25519 PKCS#8 seed must be 32 bytes"))?;
            Ok((
                KeyScheme::Ed25519,
                axion_crypto::ed25519_pubkey_from_seed(&seed).to_vec(),
            ))
        }
        #[cfg(not(feature = "pq"))]
        KeyKind::MlDsa44 | KeyKind::MlDsa65 | KeyKind::MlDsa87 | KeyKind::SlhDsaShake192f => {
            Err(CliErr::pq_unsupported())
        }
        #[cfg(feature = "pq")]
        KeyKind::MlDsa44 => {
            let seed: [u8; 32] = secret
                .try_into()
                .map_err(|_| CliErr::config("ML-DSA-44 seed must be 32 bytes"))?;
            let key = axion_pq::hot::Key::from_seed(axion_pq::hot::Scheme::MlDsa44, &seed);
            Ok((KeyScheme::Mldsa44, key.public()))
        }
        #[cfg(feature = "pq")]
        KeyKind::MlDsa65 => {
            let seed: [u8; 32] = secret
                .try_into()
                .map_err(|_| CliErr::config("ML-DSA-65 seed must be 32 bytes"))?;
            let key = axion_pq::hot::Key::from_seed(axion_pq::hot::Scheme::MlDsa65, &seed);
            Ok((KeyScheme::Mldsa65, key.public()))
        }
        #[cfg(feature = "pq")]
        KeyKind::MlDsa87 => {
            let seed: [u8; 32] = secret
                .try_into()
                .map_err(|_| CliErr::config("ML-DSA-87 seed must be 32 bytes"))?;
            let key = axion_pq::hot::Key::from_seed(axion_pq::hot::Scheme::MlDsa87, &seed);
            Ok((KeyScheme::Mldsa87, key.public()))
        }
        #[cfg(feature = "pq")]
        KeyKind::SlhDsaShake192f => {
            let bytes: [u8; 96] = secret
                .try_into()
                .map_err(|_| CliErr::config("SLH-DSA-SHAKE-192f secret must be 96 bytes"))?;
            let key = axion_pq::root::Key::from_bytes(&bytes).map_err(CliErr::config)?;
            Ok((KeyScheme::Shake192f, key.public().to_vec()))
        }
    }
}

#[cfg(not(feature = "pq"))]
fn run_key_cert(
    _root_key: &Path,
    _hot_key: &Path,
    _validator_key: &str,
    _serial: u64,
    _json: bool,
) -> Result<ExitCode, CliErr> {
    Err(CliErr::pq_unsupported())
}

#[cfg(feature = "pq")]
fn run_key_cert(
    root_key_path: &Path,
    hot_key_path: &Path,
    validator_key_arg: &str,
    serial: u64,
    json: bool,
) -> Result<ExitCode, CliErr> {
    let root_raw = read_bounded_utf8(root_key_path, MAX_KEY_FILE_BYTES)?;
    let root_secret = pem::decode_slh_dsa_shake_192f(&root_raw)
        .map_err(|e| CliErr::config(format!("{}: {e}", root_key_path.display())))?;
    let root = axion_pq::root::Key::from_bytes(&root_secret).map_err(CliErr::config)?;

    let (hot_scheme, hot_pub) = inspect_pem_file(hot_key_path)?;
    let pq_scheme = match hot_scheme {
        KeyScheme::Mldsa44 => axion_pq::hot::Scheme::MlDsa44,
        KeyScheme::Mldsa65 => axion_pq::hot::Scheme::MlDsa65,
        KeyScheme::Mldsa87 => axion_pq::hot::Scheme::MlDsa87,
        KeyScheme::Shake192f => axion_pq::hot::Scheme::Shake192f,
        KeyScheme::Ed25519 => {
            return Err(CliErr::config(
                "hot key must be a PQ scheme (mldsa44, mldsa65, mldsa87, or shake192f), got ed25519",
            ));
        }
    };

    let validator_pub: [u8; 32] = if Path::new(validator_key_arg).exists() {
        let (scheme, pubkey) = inspect_pem_file(Path::new(validator_key_arg))?;
        if scheme != KeyScheme::Ed25519 {
            return Err(CliErr::config("validator key PEM must be Ed25519"));
        }
        pubkey
            .try_into()
            .map_err(|_| CliErr::config("validator Ed25519 public key must be 32 bytes"))?
    } else {
        let bytes = hex::decode(
            validator_key_arg
                .strip_prefix("0x")
                .unwrap_or(validator_key_arg),
        )
        .map_err(|e| {
            CliErr::config(format!(
                "validator_key must be a PEM path or 64-char hex public key: {e}"
            ))
        })?;
        bytes.try_into().map_err(|_| {
            CliErr::config("validator Ed25519 public key hex must be 32 bytes (64 hex chars)")
        })?
    };

    let cert = axion_p2p::hot::Cert::certify(&root, &validator_pub, pq_scheme, serial, hot_pub);
    let cert_hex = hex::encode(cert.encode());
    let validator_hex = hex::encode(validator_pub);

    if json {
        println!(
            "{}",
            serde_json::json!({
                "validator_key": validator_hex,
                "scheme": hot_scheme.as_str(),
                "serial": serial,
                "cert": cert_hex,
            })
        );
    } else {
        println!("[pq.hot_certs]");
        println!("\"{validator_hex}\" = [\"{cert_hex}\"]");
    }
    Ok(ExitCode::SUCCESS)
}

fn write_pem_or_stdout(out: Option<&Path>, pem: &str) -> Result<(), CliErr> {
    match out {
        Some(dst) => {
            write_pem_0600(dst, pem).map_err(|e| CliErr::runtime(format!("{}: {e}", dst.display())))
        }
        None => {
            let mut stdout = std::io::stdout().lock();
            stdout
                .write_all(pem.as_bytes())
                .map_err(|e| CliErr::runtime(format!("writing stdout: {e}")))
        }
    }
}
