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
use crate::key::{import_seid_json, write_pem_0600, MAX_KEY_FILE_BYTES};

/// Version string printed by `axion --version`.
pub fn version_string() -> &'static str {
    const SHA: &str = match option_env!("GIT_SHA") {
        Some(s) if !s.is_empty() => s,
        _ => "dev",
    };
    static ONCE: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    ONCE.get_or_init(|| {
        let legacy = if cfg!(feature = "legacy-fees") {
            ", legacy-fees"
        } else {
            ""
        };
        let weighted = if cfg!(feature = "weighted-fees") {
            ", weighted-fees"
        } else {
            ""
        };
        let affinity = if cfg!(feature = "cpu-pinning") {
            ", cpu-pinning"
        } else {
            ""
        };
        let pq = if cfg!(feature = "pq") { ", pq" } else { "" };
        let bud = if cfg!(feature = "bud-proofs") {
            ", bud-proofs"
        } else {
            ""
        };
        format!(
            "{} ({SHA}{legacy}{weighted}{bud}{affinity}{pq})",
            env!("CARGO_PKG_VERSION")
        )
    })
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
    /// Initialize a new Axion home directory (keys, native genesis.json, axion.toml).
    Init {
        /// Node role template: validator, rpc, or archive.
        #[arg(long, default_value = "validator")]
        role: Role,
        /// Consensus chain ID for the generated genesis.json.
        #[arg(long, default_value = "axion-local-1")]
        chain_id: String,
        /// Numeric EVM chain ID for the generated genesis.json.
        #[arg(long, default_value_t = 713715)]
        evm_chain_id: u64,
        /// Fund the well-known Anvil/Hardhat dev account (for local testing only).
        #[arg(long)]
        dev_fund: bool,
        /// Overwrite existing config, genesis, and key files in the home directory.
        #[arg(long)]
        force: bool,
    },
    /// Run a single-node local devnet without Autobahn consensus.
    Dev {
        /// Path to dev genesis JSON or native v1 genesis.json (built-in dev genesis if omitted).
        #[arg(long)]
        genesis: Option<PathBuf>,
        /// Directory for the devnet block log.
        #[arg(long)]
        data: Option<PathBuf>,
        /// Block production interval in milliseconds.
        #[arg(long, default_value_t = 500)]
        block_time: u64,
        /// Primary JSON-RPC listen address (serves both HTTP and WebSocket).
        #[arg(long, default_value = "127.0.0.1:8545")]
        rpc: SocketAddr,
        /// Secondary JSON-RPC listen address (also serves both HTTP and WebSocket).
        #[arg(long, default_value = "127.0.0.1:8546")]
        ws: SocketAddr,
    },
    /// Query a running Axion node's health, readiness, metrics, and optional RPC head.
    Status {
        /// Node metrics/health address (host:port; defaults to axion.toml metrics.listen or 127.0.0.1:9090).
        #[arg(long)]
        metrics: Option<String>,
        /// Optional JSON-RPC address (host:port) to query eth_chainId, eth_blockNumber, and syncing state.
        #[arg(long)]
        rpc: Option<String>,
        /// Stream live status in an interactive TUI dashboard (or plain lines/NDJSON when piped).
        #[arg(short, long)]
        watch: bool,
        /// Refresh interval for --watch (e.g. 500ms, 1s, 2s; minimum 250ms).
        #[arg(long, default_value = "1s")]
        interval: String,
        /// Per-request timeout in seconds.
        #[arg(long, default_value_t = 5)]
        timeout: u64,
        /// Inspect a stopped node's local data directory read-only instead of querying HTTP.
        #[arg(long)]
        offline: bool,
        /// Data directory for --offline (defaults to AXION_DATA, [node].data, then <home>/data).
        #[arg(long)]
        data: Option<PathBuf>,
    },
    /// Show connected validator P2P peers, quiet times, and message counts.
    Peers {
        /// Node metrics address (host:port; defaults to axion.toml metrics.listen or 127.0.0.1:9090).
        #[arg(long)]
        metrics: Option<String>,
        /// Per-request timeout in seconds.
        #[arg(long, default_value_t = 5)]
        timeout: u64,
    },
    /// Inspect an Axion road (EVM block) by height or tag, with optional receipts and AppHash.
    Road {
        /// Road height (decimal, 0x-hex, or latest).
        height: String,
        /// JSON-RPC address (host:port; defaults to axion.toml rpc.listen or 127.0.0.1:8545).
        #[arg(long)]
        rpc: Option<String>,
        /// Optional metrics address (host:port) to also fetch /apphash/<height>.
        #[arg(long)]
        metrics: Option<String>,
        /// Include per-transaction receipt summaries via eth_getBlockReceipts.
        #[arg(long)]
        receipts: bool,
        /// Per-request timeout in seconds.
        #[arg(long, default_value_t = 5)]
        timeout: u64,
    },
    /// Inspect an EVM transaction and its receipt by hash.
    Tx {
        /// 32-byte transaction hash (0x-prefixed or raw hex).
        hash: String,
        /// JSON-RPC address (host:port; defaults to axion.toml rpc.listen or 127.0.0.1:8545).
        #[arg(long)]
        rpc: Option<String>,
        /// Per-request timeout in seconds.
        #[arg(long, default_value_t = 5)]
        timeout: u64,
    },
    /// Show validator committee keys from genesis.json, enriched with live leader stats when reachable.
    Committee {
        /// Path to genesis.json (defaults to <home>/genesis.json or axion.toml node.genesis).
        #[arg(long)]
        genesis: Option<PathBuf>,
        /// Optional metrics address (host:port) for live epoch and leader commit/timeout counts.
        #[arg(long)]
        metrics: Option<String>,
        /// Per-request timeout in seconds.
        #[arg(long, default_value_t = 5)]
        timeout: u64,
    },
    /// Show live validator mempool depth, admission/refusal counters, and in-flight lanes.
    Mempool {
        /// Metrics address (host:port; defaults to axion.toml metrics.listen or 127.0.0.1:9090).
        #[arg(long)]
        metrics: Option<String>,
        /// Request timeout in seconds.
        #[arg(long, default_value_t = 5)]
        timeout: u64,
    },
    /// Dump or diff Prometheus metrics from /metrics with optional substring filtering.
    Metrics {
        /// Metrics address (host:port; defaults to axion.toml metrics.listen or 127.0.0.1:9090).
        #[arg(long)]
        metrics: Option<String>,
        /// Case-insensitive substring filter applied to metric series names.
        #[arg(long)]
        filter: Option<String>,
        /// Scrape twice separated by this duration (e.g. 5s, 500ms) and print deltas/rates.
        #[arg(long)]
        diff: Option<String>,
        /// Per-request timeout in seconds.
        #[arg(long, default_value_t = 5)]
        timeout: u64,
    },
    /// Live node debugging helpers (CPU profiling).
    Debug {
        #[command(subcommand)]
        cmd: DebugCmd,
    },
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
    /// Inspect or prune an offline Axion data directory.
    Db {
        #[command(subcommand)]
        cmd: DbCmd,
    },
    /// Verify local state hashes against a peer or recompute offline from disk.
    State {
        #[command(subcommand)]
        cmd: StateCmd,
    },
    /// Inspect, restore, or import Axion state snapshots and FlatKV dumps.
    Snapshot {
        #[command(subcommand)]
        cmd: SnapshotCmd,
    },
    /// Generate shell completion scripts for bash, zsh, fish, elvish, or powershell.
    Completions {
        /// Target shell.
        shell: clap_complete::Shell,
    },
    /// Generate man pages for axion and all subcommands into a directory.
    Man {
        /// Output directory for generated .1 man pages.
        #[arg(long)]
        out_dir: PathBuf,
    },
}

#[derive(Debug, Args)]
pub struct NodeArgs {
    /// Restrict this process to Linux logical CPUs (e.g. 0,2-4) before starting workers.
    #[arg(long, env = "AXION_CPU_AFFINITY", hide = !cfg!(feature = "cpu-pinning"))]
    pub cpu_affinity: Option<String>,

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

    /// Roads of BUD proof history kept in bud.redb beyond the last save (0 = disabled; followers only).
    #[cfg(feature = "bud-proofs")]
    #[arg(long)]
    pub bud_history: Option<u64>,
    /// Memory budget in MiB for the in-memory BUD Merkle tree LRU cache.
    #[cfg(feature = "bud-proofs")]
    #[arg(long)]
    pub bud_cache_mib: Option<usize>,

    /// Minimum free disk space in GiB before halting saves.
    #[arg(long)]
    pub min_free_gib: Option<u64>,

    /// Directory for state-sync snapshots.
    #[arg(long)]
    pub state_sync_dir: Option<PathBuf>,

    /// Roads between snapshots.
    #[arg(long)]
    pub snapshot_every: Option<u64>,

    /// HTTP/S3/CDN mirror base URL for chapter 04 state-sync restore on startup (repeatable).
    #[arg(long = "state-sync-mirror")]
    pub state_sync_mirrors: Vec<String>,

    /// Target snapshot road height for `--state-sync-mirror`.
    #[arg(long)]
    pub state_sync_road: Option<u64>,

    /// Optional pinned 32-byte manifest ID (64 hex chars) for `--state-sync-mirror`.
    #[arg(long)]
    pub state_sync_manifest_id: Option<String>,

    /// Optional pinned 32-byte app hash (64 hex chars) for `--state-sync-mirror`.
    #[arg(long)]
    pub state_sync_app_hash: Option<String>,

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
pub enum DebugCmd {
    /// Capture a folded-stack CPU profile (for flamegraph.pl/inferno/speedscope) from /debug/pprof/profile on loopback.
    Profile {
        /// Metrics address (host:port; defaults to axion.toml metrics.listen or 127.0.0.1:9090).
        #[arg(long)]
        metrics: Option<String>,
        /// Profile capture duration in seconds (1..=60).
        #[arg(long, default_value_t = 30)]
        seconds: u64,
        /// Output file path (defaults to axion-cpu-<timestamp>.folded; fails if file already exists).
        #[arg(long, short)]
        out: Option<PathBuf>,
        /// Extra HTTP timeout margin in seconds beyond --seconds.
        #[arg(long, default_value_t = 10)]
        timeout: u64,
    },
}

#[derive(Debug, Subcommand)]
pub enum StateCmd {
    /// Compare local AppHash/stateRoot against a peer, or recompute the state hash offline from disk.
    Verify {
        /// Recompute the full LtHash state commitment offline from the local DB to detect disk corruption.
        #[arg(long, conflicts_with_all = ["height", "peer_metrics", "peer_rpc"])]
        offline: bool,
        /// Local data directory for --offline verification (defaults to <home>/data or axion.toml).
        #[arg(long, requires = "offline")]
        data: Option<PathBuf>,
        /// Storage backend override for --offline: redb or changelog.
        #[arg(long, requires = "offline")]
        store: Option<StoreBackend>,
        /// Height to compare in live mode (defaults to local node's latest checked road / head).
        #[arg(long)]
        height: Option<u64>,
        /// Local metrics address (host:port; defaults to axion.toml metrics.listen or 127.0.0.1:9090).
        #[arg(long)]
        metrics: Option<String>,
        /// Loopback-tunneled peer metrics address (host:port) for /apphash/<height> comparison (e.g. via ssh -L; use --peer-rpc for direct remote peers).
        #[arg(long)]
        peer_metrics: Option<String>,
        /// Local JSON-RPC address (host:port; defaults to axion.toml rpc.listen or 127.0.0.1:8545).
        #[arg(long)]
        rpc: Option<String>,
        /// Peer JSON-RPC address (host:port) to compare block hash and stateRoot against.
        #[arg(long)]
        peer_rpc: Option<String>,
        /// Per-request timeout in seconds.
        #[arg(long, default_value_t = 5)]
        timeout: u64,
    },
}

#[derive(Debug, Subcommand)]
pub enum DbCmd {
    /// Inspect saved state tip, history range, and disk usage of a data directory.
    Inspect {
        /// Persistent data directory (defaults to resolved axion.toml/home data dir).
        #[arg(long)]
        data: Option<PathBuf>,
        /// Storage backend override (redb or changelog; auto-detected if omitted).
        #[arg(long)]
        store: Option<StoreBackend>,
    },
    /// Prune stored block history down to the latest N roads (0 removes all history).
    Prune {
        /// Number of latest roads of history to keep (0 drops all history).
        #[arg(long)]
        keep: u64,
        /// Persistent data directory (defaults to resolved axion.toml/home data dir).
        #[arg(long)]
        data: Option<PathBuf>,
        /// Storage backend override (redb or changelog; auto-detected if omitted).
        #[arg(long)]
        store: Option<StoreBackend>,
    },
}

#[derive(Debug, Subcommand)]
pub enum SnapshotCmd {
    /// Inspect a chapter 04 state-sync snapshot directory manifest.
    Inspect {
        /// Path to the chapter 04 state-sync snapshot directory.
        path: PathBuf,
    },
    /// Restore a chapter 04 snapshot directory or HTTP/S3 mirrors into a data directory.
    Restore {
        /// Path to a chapter 04 snapshot directory.
        /// Omit when restoring from `--mirror`.
        path: Option<PathBuf>,
        /// HTTP/S3/CDN mirror base URL for chapter 04 state-sync restore (repeatable).
        #[arg(long = "mirror")]
        mirrors: Vec<String>,
        /// Snapshot road height to fetch when using `--mirror`.
        #[arg(long)]
        road: Option<u64>,
        /// Staging directory for resumable `--mirror` downloads (defaults to `<data>/state-sync-stage`).
        #[arg(long)]
        stage_dir: Option<PathBuf>,
        /// Optional pinned 32-byte manifest ID (64 hex chars) for `--mirror`.
        #[arg(long)]
        manifest_id: Option<String>,
        /// Optional pinned 32-byte app hash (64 hex chars) for chapter 04 restore.
        #[arg(long)]
        app_hash: Option<String>,
        /// Path to native genesis.json.
        #[arg(long)]
        genesis: Option<PathBuf>,
        /// Target persistent data directory.
        #[arg(long)]
        data: Option<PathBuf>,
        /// Storage backend (redb or changelog).
        #[arg(long)]
        store: Option<StoreBackend>,
        /// Block history retention (positive road count, all, or none).
        #[arg(long)]
        history: Option<HistorySpec>,
    },
    /// Import a FlatKV state dump into a data directory with a pinned app hash.
    Import {
        /// Path to FlatKV dump file.
        path: PathBuf,
        /// Required pinned 32-byte app hash (64 hex chars).
        #[arg(long)]
        app_hash: String,
        /// Block hash of the dump's road (64 hex chars), the next road's parent.
        #[arg(long)]
        block_hash: String,
        /// Path to native genesis.json.
        #[arg(long)]
        genesis: Option<PathBuf>,
        /// Target persistent data directory.
        #[arg(long)]
        data: Option<PathBuf>,
        /// Storage backend (redb or changelog).
        #[arg(long)]
        store: Option<StoreBackend>,
        /// Block history retention (positive road count, all, or none).
        #[arg(long)]
        history: Option<HistorySpec>,
    },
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum PqScheme {
    Mldsa44,
    Mldsa65,
    Mldsa87,
    Shake192f,
}

#[cfg(feature = "pq")]
impl PqScheme {
    fn as_str(self) -> &'static str {
        match self {
            Self::Mldsa44 => "mldsa44",
            Self::Mldsa65 => "mldsa65",
            Self::Mldsa87 => "mldsa87",
            Self::Shake192f => "shake192f",
        }
    }

    fn to_hot_scheme(self) -> axion_pq::hot::Scheme {
        match self {
            Self::Mldsa44 => axion_pq::hot::Scheme::MlDsa44,
            Self::Mldsa65 => axion_pq::hot::Scheme::MlDsa65,
            Self::Mldsa87 => axion_pq::hot::Scheme::MlDsa87,
            Self::Shake192f => axion_pq::hot::Scheme::Shake192f,
        }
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
        /// Path to a PKCS#8 PEM key file. For ML-DSA, use the seed-only format.
        path: PathBuf,
    },
    /// Print the raw hex public key for a PKCS#8 PEM key file.
    Pubkey {
        /// Path to a PKCS#8 PEM key file. For ML-DSA, use the seed-only format.
        path: PathBuf,
    },
    /// Print a validator's seed-derived PQ hot public key for `axion key cert` (requires --features pq).
    HotPubkey {
        /// Path to validator Ed25519 PKCS#8 PEM key file.
        path: PathBuf,
        /// Target PQ hot-key scheme: mldsa44, mldsa65, mldsa87, or shake192f.
        #[arg(long, value_enum, default_value_t = PqScheme::Mldsa65)]
        scheme: PqScheme,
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
        /// Path to a PKCS#8 PEM hot key (seed-only ML-DSA-44/65/87 or SLH-DSA-SHAKE-192f).
        #[arg(long, conflicts_with_all = ["hot_scheme", "hot_pubkey"])]
        hot_key: Option<PathBuf>,
        /// Hot key PQ scheme for offline-root certification (requires --hot-pubkey).
        #[arg(long, requires = "hot_pubkey", conflicts_with = "hot_key")]
        hot_scheme: Option<KeyScheme>,
        /// Hot public key as hex for offline-root certification (requires --hot-scheme).
        #[arg(long, requires = "hot_scheme", conflicts_with = "hot_key")]
        hot_pubkey: Option<String>,
        /// Validator Ed25519 identity: path to PKCS#8 PEM key or 64-char hex public key.
        #[arg(long)]
        validator_key: String,
        /// Monotonically increasing certificate serial number.
        #[arg(long, default_value_t = 1)]
        serial: u64,
    },
}

#[derive(Debug)]
pub(crate) struct CliErr {
    code: u8,
    pub(crate) message: String,
}

impl CliErr {
    pub(crate) fn config(msg: impl Into<String>) -> Self {
        Self {
            code: CONFIG_EXIT_CODE,
            message: msg.into(),
        }
    }

    pub(crate) fn runtime(msg: impl Into<String>) -> Self {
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
                    crate::validate_rust_log().map_err(CliErr::config)?;
                    if cli.json {
                        println!("{{\"valid\":true}}");
                    } else {
                        println!("ok");
                    }
                    Ok(ExitCode::SUCCESS)
                }
            }
        }
        Command::Init {
            role,
            chain_id,
            evm_chain_id,
            dev_fund,
            force,
        } => crate::ops::run_init(crate::ops::InitOpts {
            home: cli.home.unwrap_or_else(|| PathBuf::from("axion-home")),
            role,
            chain_id,
            evm_chain_id,
            dev_fund,
            force,
            json: cli.json,
        }),
        Command::Dev {
            genesis,
            data,
            block_time,
            rpc,
            ws,
        } => {
            let data = data.unwrap_or_else(|| match &cli.home {
                Some(h) => h.join("dev-data"),
                None => PathBuf::from("axion-dev-data"),
            });
            crate::ops::run_dev(crate::ops::DevOpts {
                genesis,
                data,
                block_time_ms: block_time,
                rpc,
                ws,
            })
        }
        Command::Status {
            metrics,
            rpc,
            watch,
            interval,
            timeout,
            offline,
            data,
        } => {
            let interval_ms = crate::status::parse_interval_ms(&interval)?;
            if timeout == 0 {
                return Err(CliErr::config("timeout must be greater than 0"));
            }
            if offline {
                if watch {
                    return Err(CliErr::config("--offline cannot be combined with --watch"));
                }
                // Read the configured backend even with --data. An offline
                // inspection can run without a genesis or a complete node config.
                let (file, env) = load_config_layers(cli.home.as_deref(), cli.config.as_deref())?;
                let cfg = file.merge(env);
                let data = data
                    .or(cfg.node.data)
                    .or_else(|| cli.home.map(|h| h.join("data")))
                    .ok_or_else(|| {
                        CliErr::config(
                            "status --offline requires --data, AXION_DATA, [node].data or --home",
                        )
                    })?;
                return crate::db_snap::run_db_inspect(&data, cfg.storage.store, cli.json);
            }
            let need_cfg = cli.config.is_some()
                || (cli.home.is_some() && (metrics.is_none() || rpc.is_none()));
            let (cfg_metrics, cfg_rpc) = if need_cfg {
                let has_file = cli.config.is_some()
                    || cli
                        .home
                        .as_ref()
                        .map(|h| h.join("axion.toml").try_exists())
                        .transpose()
                        .map_err(|e| CliErr::config(e.to_string()))?
                        .unwrap_or(false);
                if has_file {
                    let resolved = load_and_resolve(
                        cli.home,
                        cli.config,
                        cli.log_level,
                        cli.log_format,
                        ConfigFile::default(),
                    )?;
                    (
                        resolved.metrics.listen,
                        resolved.rpc.listen.map(|a| a.to_string()),
                    )
                } else {
                    (None, None)
                }
            } else {
                (None, None)
            };
            let metrics = metrics
                .or(cfg_metrics)
                .unwrap_or_else(|| "127.0.0.1:9090".to_owned());
            let rpc = rpc.or(cfg_rpc);
            crate::status::run_status(crate::status::StatusOpts {
                metrics,
                rpc,
                watch,
                interval_ms,
                timeout_secs: timeout,
                json: cli.json,
            })
        }
        Command::Peers { metrics, timeout } => {
            let resolved =
                resolve_optional_config(cli.home, cli.config, cli.log_level, cli.log_format)?;
            let metrics = metrics
                .or_else(|| resolved.as_ref().and_then(|r| r.metrics.listen.clone()))
                .unwrap_or_else(|| "127.0.0.1:9090".to_owned());
            let configured_peers = resolved.map(|r| r.p2p.peers).unwrap_or_default();
            crate::inspect::run_peers(crate::inspect::PeersOpts {
                metrics,
                configured_peers,
                timeout_secs: timeout,
                json: cli.json,
            })
        }
        Command::Road {
            height,
            rpc,
            metrics,
            receipts,
            timeout,
        } => {
            let resolved =
                resolve_optional_config(cli.home, cli.config, cli.log_level, cli.log_format)?;
            let rpc_overridden = rpc.is_some();
            let rpc = rpc
                .or_else(|| {
                    resolved
                        .as_ref()
                        .and_then(|r| r.rpc.listen.map(|a| a.to_string()))
                })
                .unwrap_or_else(|| "127.0.0.1:8545".to_owned());
            let metrics = metrics.or_else(|| {
                if rpc_overridden {
                    None
                } else {
                    resolved.and_then(|r| r.metrics.listen)
                }
            });
            crate::inspect::run_road(crate::inspect::RoadOpts {
                height,
                rpc,
                metrics,
                receipts,
                timeout_secs: timeout,
                json: cli.json,
            })
        }
        Command::Tx { hash, rpc, timeout } => {
            let resolved =
                resolve_optional_config(cli.home, cli.config, cli.log_level, cli.log_format)?;
            let rpc = rpc
                .or_else(|| {
                    resolved
                        .as_ref()
                        .and_then(|r| r.rpc.listen.map(|a| a.to_string()))
                })
                .unwrap_or_else(|| "127.0.0.1:8545".to_owned());
            crate::inspect::run_tx(crate::inspect::TxOpts {
                hash,
                rpc,
                timeout_secs: timeout,
                json: cli.json,
            })
        }
        Command::Mempool { metrics, timeout } => {
            let resolved =
                resolve_optional_config(cli.home, cli.config, cli.log_level, cli.log_format)?;
            let metrics = metrics
                .or_else(|| resolved.as_ref().and_then(|r| r.metrics.listen.clone()))
                .unwrap_or_else(|| "127.0.0.1:9090".to_owned());
            crate::ops_extra::run_mempool(crate::ops_extra::MempoolOpts {
                metrics,
                timeout_secs: timeout,
                json: cli.json,
            })
        }
        Command::Metrics {
            metrics,
            filter,
            diff,
            timeout,
        } => {
            let resolved =
                resolve_optional_config(cli.home, cli.config, cli.log_level, cli.log_format)?;
            let metrics = metrics
                .or_else(|| resolved.as_ref().and_then(|r| r.metrics.listen.clone()))
                .unwrap_or_else(|| "127.0.0.1:9090".to_owned());
            crate::ops_extra::run_metrics(crate::ops_extra::MetricsOpts {
                metrics,
                filter,
                diff,
                timeout_secs: timeout,
                json: cli.json,
            })
        }
        Command::Debug { cmd } => match cmd {
            DebugCmd::Profile {
                metrics,
                seconds,
                out,
                timeout,
            } => {
                let resolved =
                    resolve_optional_config(cli.home, cli.config, cli.log_level, cli.log_format)?;
                let metrics = metrics
                    .or_else(|| resolved.as_ref().and_then(|r| r.metrics.listen.clone()))
                    .unwrap_or_else(|| "127.0.0.1:9090".to_owned());
                crate::ops_extra::run_debug_profile(crate::ops_extra::DebugProfileOpts {
                    metrics,
                    seconds,
                    out,
                    timeout_secs: timeout,
                    json: cli.json,
                })
            }
        },
        Command::Committee {
            genesis,
            metrics,
            timeout,
        } => {
            let home_genesis = cli.home.as_ref().map(|h| h.join("genesis.json"));
            let resolved =
                resolve_optional_config(cli.home, cli.config, cli.log_level, cli.log_format)?;
            let genesis_path = genesis
                .or_else(|| resolved.as_ref().map(|r| r.node.genesis.clone()))
                .or(home_genesis)
                .ok_or_else(|| {
                    CliErr::config(
                        "committee requires --genesis <path>, --home <dir>, or --config <file>",
                    )
                })?;
            let metrics = metrics.or_else(|| resolved.and_then(|r| r.metrics.listen));
            crate::inspect::run_committee(crate::inspect::CommitteeOpts {
                genesis: genesis_path,
                metrics,
                timeout_secs: timeout,
                json: cli.json,
            })
        }
        Command::Genesis { cmd } => run_genesis(cmd, cli.json),
        Command::Key { cmd } => run_key(cmd, cli.json),
        Command::Db { cmd } => run_db(
            cli.home,
            cli.config,
            cli.log_level,
            cli.log_format,
            cmd,
            cli.json,
        ),
        Command::State { cmd } => match cmd {
            StateCmd::Verify {
                offline,
                data,
                store,
                height,
                metrics,
                peer_metrics,
                rpc,
                peer_rpc,
                timeout,
            } => {
                let home_data = cli.home.as_ref().map(|h| h.join("data"));
                let resolved =
                    resolve_optional_config(cli.home, cli.config, cli.log_level, cli.log_format)?;
                let data = data
                    .or_else(|| resolved.as_ref().and_then(|r| r.node.data.clone()))
                    .or(home_data);
                let metrics = metrics
                    .or_else(|| resolved.as_ref().and_then(|r| r.metrics.listen.clone()))
                    .unwrap_or_else(|| "127.0.0.1:9090".to_owned());
                let rpc = rpc
                    .or_else(|| {
                        resolved
                            .as_ref()
                            .and_then(|r| r.rpc.listen.map(|a| a.to_string()))
                    })
                    .unwrap_or_else(|| "127.0.0.1:8545".to_owned());
                crate::state_verify::run_state_verify(crate::state_verify::StateVerifyOpts {
                    offline,
                    data,
                    store,
                    height,
                    metrics,
                    peer_metrics,
                    rpc,
                    peer_rpc,
                    timeout_secs: timeout,
                    json: cli.json,
                })
            }
        },
        Command::Snapshot { cmd } => run_snapshot(
            cli.home,
            cli.config,
            cli.log_level,
            cli.log_format,
            cmd,
            cli.json,
        ),
        Command::Node(args) => run_node(cli.home, cli.config, cli.log_level, cli.log_format, *args),
        Command::Completions { shell } => crate::ops::run_completions(shell),
        Command::Man { out_dir } => crate::ops::run_man(&out_dir),
    }
}

fn load_and_resolve(
    home: Option<PathBuf>,
    config_path: Option<PathBuf>,
    log_level: Option<LogLevel>,
    log_format: Option<LogFormat>,
    cli_layer: ConfigFile,
) -> Result<ResolvedConfig, CliErr> {
    load_and_resolve_with_store(home, config_path, log_level, log_format, cli_layer)
        .map(|(resolved, _)| resolved)
}

fn resolve_optional_config(
    home: Option<PathBuf>,
    config_path: Option<PathBuf>,
    log_level: Option<LogLevel>,
    log_format: Option<LogFormat>,
) -> Result<Option<ResolvedConfig>, CliErr> {
    let has_file = config_path.is_some()
        || home
            .as_ref()
            .map(|h| h.join("axion.toml").try_exists())
            .transpose()
            .map_err(|e| CliErr::config(e.to_string()))?
            .unwrap_or(false);
    if !has_file {
        return Ok(None);
    }
    load_and_resolve(
        home,
        config_path,
        log_level,
        log_format,
        ConfigFile::default(),
    )
    .map(Some)
}

fn load_config_layers(
    home: Option<&Path>,
    config_path: Option<&Path>,
) -> Result<(ConfigFile, ConfigFile), CliErr> {
    let file = match config_path {
        Some(path) => ConfigFile::load(path).map_err(|e| CliErr::config(e.to_string()))?,
        None => match home.map(|h| h.join("axion.toml")) {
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
    Ok((file, env))
}

/// Offline database commands auto-detect the store unless one was explicitly selected.
fn load_and_resolve_with_store(
    home: Option<PathBuf>,
    config_path: Option<PathBuf>,
    log_level: Option<LogLevel>,
    log_format: Option<LogFormat>,
    mut cli_layer: ConfigFile,
) -> Result<(ResolvedConfig, Option<StoreBackend>), CliErr> {
    if log_level.is_some() {
        cli_layer.logging.level = log_level;
    }
    if log_format.is_some() {
        cli_layer.logging.format = log_format;
    }

    let (file, env) = load_config_layers(home.as_deref(), config_path.as_deref())?;
    let explicit_store = cli_layer.storage.store.is_some()
        || env.storage.store.is_some()
        || file.storage.store.is_some();
    let resolved =
        config::resolve(home, file, env, cli_layer).map_err(|e| CliErr::config(e.to_string()))?;
    let store = explicit_store.then_some(resolved.storage.store);
    Ok((resolved, store))
}

fn run_node(
    home: Option<PathBuf>,
    config_path: Option<PathBuf>,
    log_level: Option<LogLevel>,
    log_format: Option<LogFormat>,
    args: NodeArgs,
) -> Result<ExitCode, CliErr> {
    if let Some(cpus) = args.cpu_affinity.as_deref() {
        #[cfg(feature = "cpu-pinning")]
        axion_affinity::apply(cpus).map_err(CliErr::config)?;
        #[cfg(not(feature = "cpu-pinning"))]
        return Err(CliErr::config(format!(
            "--cpu-affinity={cpus} requires a build with --features cpu-pinning"
        )));
    }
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
    cfg.storage.state_sync_dir = args.state_sync_dir;
    cfg.storage.snapshot_every = args.snapshot_every;
    if !args.state_sync_mirrors.is_empty() {
        cfg.storage.state_sync_mirrors = Some(args.state_sync_mirrors);
    }
    cfg.storage.state_sync_road = args.state_sync_road;
    cfg.storage.state_sync_manifest_id = args.state_sync_manifest_id;
    cfg.storage.state_sync_app_hash = args.state_sync_app_hash;
    #[cfg(feature = "bud-proofs")]
    {
        cfg.storage.bud_history = args.bud_history;
        cfg.storage.bud_cache_mib = args.bud_cache_mib;
    }

    let v = ValidatorLayer {
        key: args.validator_key,
        hot_keys: None,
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

fn run_db(
    home: Option<PathBuf>,
    config_path: Option<PathBuf>,
    log_level: Option<LogLevel>,
    log_format: Option<LogFormat>,
    cmd: DbCmd,
    json: bool,
) -> Result<ExitCode, CliErr> {
    let (data_arg, store_arg, keep_opt) = match cmd {
        DbCmd::Inspect { data, store } => (data, store, None),
        DbCmd::Prune { keep, data, store } => (data, store, Some(keep)),
    };
    let (data, store) = if let Some(d) = data_arg {
        (d, store_arg)
    } else if config_path.is_some() || home.is_some() {
        let (resolved, configured_store) = load_and_resolve_with_store(
            home,
            config_path,
            log_level,
            log_format,
            ConfigFile::default(),
        )?;
        let d = resolved
            .node
            .data
            .ok_or_else(|| CliErr::config("pass --data or set [node].data / --home"))?;
        (d, store_arg.or(configured_store))
    } else {
        return Err(CliErr::config(
            "pass --data <dir> (or --home / --config with [node].data)",
        ));
    };

    match keep_opt {
        None => crate::db_snap::run_db_inspect(&data, store, json),
        Some(keep) => crate::db_snap::run_db_prune(&data, store, keep, json),
    }
}

fn run_snapshot(
    home: Option<PathBuf>,
    config_path: Option<PathBuf>,
    log_level: Option<LogLevel>,
    log_format: Option<LogFormat>,
    cmd: SnapshotCmd,
    json: bool,
) -> Result<ExitCode, CliErr> {
    match cmd {
        SnapshotCmd::Inspect { path } => crate::db_snap::run_snapshot_inspect(&path, json),
        SnapshotCmd::Restore {
            path,
            mirrors,
            road,
            stage_dir,
            manifest_id,
            app_hash,
            genesis,
            data,
            store,
            history,
        } => {
            let mut layer = ConfigFile::default();
            layer.node.genesis = genesis;
            layer.node.data = data;
            layer.storage.store = store;
            layer.storage.history = history;
            let resolved = load_and_resolve(home, config_path, log_level, log_format, layer)?;
            if !mirrors.is_empty() {
                if path.is_some() {
                    return Err(CliErr::config(
                        "pass either a local snapshot path or --mirror, not both",
                    ));
                }
                let road = road.ok_or_else(|| {
                    CliErr::config("--road is required when restoring from --mirror")
                })?;
                crate::db_snap::run_snapshot_restore_mirrors(
                    &resolved,
                    mirrors,
                    road,
                    stage_dir,
                    manifest_id.as_deref(),
                    app_hash.as_deref(),
                    json,
                )
            } else {
                if road.is_some() || stage_dir.is_some() || manifest_id.is_some() {
                    return Err(CliErr::config(
                        "--road, --stage-dir, and --manifest-id require --mirror",
                    ));
                }
                let path = path.ok_or_else(|| {
                    CliErr::config("provide a snapshot path or one or more --mirror URLs")
                })?;
                crate::db_snap::run_snapshot_restore(&resolved, path, app_hash.as_deref(), json)
            }
        }
        SnapshotCmd::Import {
            path,
            app_hash,
            block_hash,
            genesis,
            data,
            store,
            history,
        } => {
            let mut layer = ConfigFile::default();
            layer.node.genesis = genesis;
            layer.node.data = data;
            layer.storage.store = store;
            layer.storage.history = history;
            let resolved = load_and_resolve(home, config_path, log_level, log_format, layer)?;
            crate::db_snap::run_snapshot_import(&resolved, path, &app_hash, &block_hash, json)
        }
    }
}

/// All native genesis consumers use this policy, including offline commands
/// and the devnet translator. Never rewrite the network's consensus rules.
pub(crate) fn parse_genesis(bytes: &[u8]) -> Result<Genesis, String> {
    let genesis = Genesis::from_bytes(bytes)?;
    if let Some(d) = &genesis.evm_distribution {
        // Networks without distribution have no fee split to select. Keep
        // both feature flags visible in --version even for a conflicting build.
        if cfg!(all(feature = "legacy-fees", feature = "weighted-fees")) {
            return Err(
                "legacy-fees and weighted-fees conflict. Rebuild with only one fee feature".into(),
            );
        }
        if cfg!(feature = "legacy-fees")
            && (d.track_collected_fees
                || d.settlement_offset.is_some()
                || d.production_window.is_some())
        {
            return Err(
                "this genesis requires tracked fees. Rebuild axion without legacy-fees".into(),
            );
        }
        // Genesis validation already checks the full profile and deadlines.
        if cfg!(feature = "weighted-fees") && d.participation.is_none() {
            return Err("weighted-fees requires evm_distribution.participation. Rebuild axion without weighted-fees for this genesis".into());
        }
    }
    Ok(genesis)
}

pub(crate) fn load_genesis(path: &Path) -> Result<Genesis, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    parse_genesis(&bytes).map_err(|e| format!("{}: {e}", path.display()))
}

fn run_genesis(cmd: GenesisCmd, json: bool) -> Result<ExitCode, CliErr> {
    match cmd {
        GenesisCmd::Validate { path } => {
            let genesis = load_genesis(&path).map_err(CliErr::config)?;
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
            let genesis = load_genesis(&path).map_err(CliErr::config)?;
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
        KeyCmd::HotPubkey { path, scheme } => run_key_hot_pubkey(&path, scheme, json),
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
            hot_scheme,
            hot_pubkey,
            validator_key,
            serial,
        } => run_key_cert(
            &root_key,
            hot_key.as_deref(),
            hot_scheme,
            hot_pubkey.as_deref(),
            &validator_key,
            serial,
            json,
        ),
    }
}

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
fn run_key_hot_pubkey(_path: &Path, _scheme: PqScheme, _json: bool) -> Result<ExitCode, CliErr> {
    Err(CliErr::pq_unsupported())
}

#[cfg(feature = "pq")]
fn run_key_hot_pubkey(path: &Path, scheme: PqScheme, json: bool) -> Result<ExitCode, CliErr> {
    let raw = read_bounded_utf8(path, MAX_KEY_FILE_BYTES)?;
    let seed = pem::decode_ed25519(&raw)
        .map_err(|e| CliErr::config(format!("{}: {e}", path.display())))?;
    let hot = axion_p2p::hot::hot_key(scheme.to_hot_scheme(), &seed);
    let hot_hex = hex::encode(hot.public());
    if json {
        let validator_hex = hex::encode(axion_crypto::ed25519_pubkey_from_seed(&seed));
        println!(
            "{}",
            serde_json::json!({
                "validator_key": validator_hex,
                "scheme": scheme.as_str(),
                "hot_pubkey": hot_hex,
            })
        );
    } else {
        println!("{hot_hex}");
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(not(feature = "pq"))]
fn run_key_cert(
    _root_key: &Path,
    _hot_key: Option<&Path>,
    _hot_scheme: Option<KeyScheme>,
    _hot_pubkey: Option<&str>,
    _validator_key: &str,
    _serial: u64,
    _json: bool,
) -> Result<ExitCode, CliErr> {
    Err(CliErr::pq_unsupported())
}

#[cfg(feature = "pq")]
fn run_key_cert(
    root_key_path: &Path,
    hot_key_path: Option<&Path>,
    hot_scheme_arg: Option<KeyScheme>,
    hot_pubkey_arg: Option<&str>,
    validator_key_arg: &str,
    serial: u64,
    json: bool,
) -> Result<ExitCode, CliErr> {
    let root_raw = read_bounded_utf8(root_key_path, MAX_KEY_FILE_BYTES)?;
    let root_secret = pem::decode_slh_dsa_shake_192f(&root_raw)
        .map_err(|e| CliErr::config(format!("{}: {e}", root_key_path.display())))?;
    let root = axion_pq::root::Key::from_bytes(&root_secret).map_err(CliErr::config)?;

    let (hot_scheme, hot_pub) = match (hot_key_path, hot_scheme_arg, hot_pubkey_arg) {
        (Some(path), None, None) => inspect_pem_file(path)?,
        (None, Some(scheme), Some(pub_hex)) => {
            let bytes = hex::decode(pub_hex.strip_prefix("0x").unwrap_or(pub_hex))
                .map_err(|e| CliErr::config(format!("hot_pubkey is not valid hex: {e}")))?;
            if bytes.is_empty() {
                return Err(CliErr::config("hot_pubkey must not be empty"));
            }
            (scheme, bytes)
        }
        _ => {
            return Err(CliErr::config(
                "pass either --hot-key <pem> or both --hot-scheme and --hot-pubkey",
            ));
        }
    };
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

    if axion_pq::hot::Public::new(pq_scheme, &hot_pub).is_none() {
        return Err(CliErr::config(format!(
            "invalid {} public key (expected {} bytes, got {})",
            hot_scheme.as_str(),
            pq_scheme.public_len(),
            hot_pub.len(),
        )));
    }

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
