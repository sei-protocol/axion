//! Node-local `axion.toml` configuration schema and layered resolution.
//!
//! Precedence from highest to lowest:
//! 1. CLI flags
//! 2. `AXION_*` environment variables
//! 3. `axion.toml` file (strict `deny_unknown_fields`)
//! 4. Built-in defaults (including `<home>`-derived paths)

use std::collections::BTreeMap;
use std::fmt;
use std::fs::File;
use std::io::Read;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;

use axion_pipeline::saves::SNAPSHOT_EVERY;
use axion_pipeline::{HISTORY, VALIDATOR_HISTORY};
use axion_storage::{store, Backend, Retention};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::validator;

/// Upper bound on `axion.toml` size to avoid unbounded allocation on bad input.
const MAX_CONFIG_BYTES: u64 = 4 * 1024 * 1024;

/// Error message returned on classical builds whenever PQ config is supplied.
pub const PQ_UNSUPPORTED_MSG: &str = "this build has no pq support; rebuild with --features pq";

/// Process exit code for configuration and genesis validation failures.
pub const CONFIG_EXIT_CODE: u8 = 3;

/// Configuration loading, parsing, or validation error.
#[derive(Debug)]
pub enum ConfigError {
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    Toml {
        path: Option<PathBuf>,
        message: String,
    },
    Env {
        name: &'static str,
        message: String,
    },
    Validation(String),
    PqUnsupported,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, source } => write!(f, "{}: {source}", path.display()),
            Self::Toml {
                path: Some(path),
                message,
            } => write!(f, "{}: {message}", path.display()),
            Self::Toml {
                path: None,
                message,
            } => write!(f, "axion.toml: {message}"),
            Self::Env { name, message } => write!(f, "{name}: {message}"),
            Self::Validation(msg) => f.write_str(msg),
            Self::PqUnsupported => f.write_str(PQ_UNSUPPORTED_MSG),
        }
    }
}

impl std::error::Error for ConfigError {}

/// Node responsibility; checks flag compatibility and selects default history.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Validator,
    Rpc,
    Archive,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Validator => "validator",
            Self::Rpc => "rpc",
            Self::Archive => "archive",
        }
    }
}

impl FromStr for Role {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "validator" => Ok(Self::Validator),
            "rpc" => Ok(Self::Rpc),
            "archive" => Ok(Self::Archive),
            _ => Err("expected validator, rpc, or archive"),
        }
    }
}

/// Peer transport protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Transport {
    #[default]
    SecretConnection,
    Tls,
}

impl FromStr for Transport {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "secret-connection" | "secret_connection" => Ok(Self::SecretConnection),
            "tls" => Ok(Self::Tls),
            _ => Err("expected secret-connection or tls"),
        }
    }
}

/// Post-quantum signature algorithm for TLS 1.3 raw public key mTLS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum TlsSigAlg {
    #[serde(rename = "ml-dsa-65")]
    MlDsa65,
    #[default]
    #[serde(rename = "ml-dsa-87")]
    MlDsa87,
}

impl TlsSigAlg {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MlDsa65 => "ml-dsa-65",
            Self::MlDsa87 => "ml-dsa-87",
        }
    }
}

impl FromStr for TlsSigAlg {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "ml-dsa-65" | "mldsa65" => Ok(Self::MlDsa65),
            "ml-dsa-87" | "mldsa87" => Ok(Self::MlDsa87),
            _ => Err("expected ml-dsa-65 or ml-dsa-87"),
        }
    }
}

/// Durable state storage backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StoreBackend {
    #[default]
    Redb,
    Changelog,
}

impl From<StoreBackend> for Backend {
    fn from(b: StoreBackend) -> Self {
        match b {
            StoreBackend::Redb => Backend::Redb,
            StoreBackend::Changelog => Backend::Changelog,
        }
    }
}

impl FromStr for StoreBackend {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "redb" => Ok(Self::Redb),
            "changelog" => Ok(Self::Changelog),
            _ => Err("expected redb or changelog"),
        }
    }
}

/// Block history retention: a positive road count, `all`, or `none`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HistorySpec {
    All,
    None,
    Roads(u64),
}

impl HistorySpec {
    pub fn into_roads(self) -> u64 {
        match self {
            Self::All => u64::MAX,
            Self::None => 0,
            Self::Roads(n) => n,
        }
    }
}

impl FromStr for HistorySpec {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "all" => Ok(Self::All),
            "none" => Ok(Self::None),
            other => other
                .parse::<u64>()
                .ok()
                .filter(|&n| n > 0 && n <= i64::MAX as u64)
                .map(Self::Roads)
                .ok_or("expected an integer in 1..=9223372036854775807, all, or none"),
        }
    }
}

impl Serialize for HistorySpec {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match *self {
            Self::All => s.serialize_str("all"),
            Self::None => s.serialize_str("none"),
            Self::Roads(n) => s.serialize_u64(n),
        }
    }
}

impl<'de> Deserialize<'de> for HistorySpec {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl serde::de::Visitor<'_> for Visitor {
            type Value = HistorySpec;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a positive integer, \"all\", or \"none\"")
            }

            fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Self::Value, E> {
                if v > 0 {
                    Ok(HistorySpec::Roads(v as u64))
                } else {
                    Err(E::custom("history road count must be above 0"))
                }
            }

            fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Self::Value, E> {
                if v > 0 && v <= i64::MAX as u64 {
                    Ok(HistorySpec::Roads(v))
                } else {
                    Err(E::custom(
                        "history road count must be in 1..=9223372036854775807",
                    ))
                }
            }

            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                v.parse().map_err(E::custom)
            }
        }
        d.deserialize_any(Visitor)
    }
}

/// Base log level for Axion targets (overridden by `RUST_LOG` when set).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Error,
    Warn,
    #[default]
    Info,
    Debug,
    Trace,
}

impl LogLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Debug => "debug",
            Self::Trace => "trace",
        }
    }
}

impl FromStr for LogLevel {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "error" => Ok(Self::Error),
            "warn" => Ok(Self::Warn),
            "info" => Ok(Self::Info),
            "debug" => Ok(Self::Debug),
            "trace" => Ok(Self::Trace),
            _ => Err("expected error, warn, info, debug, or trace"),
        }
    }
}

/// Log output format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    #[default]
    Text,
    Json,
}

impl FromStr for LogFormat {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "text" => Ok(Self::Text),
            "json" => Ok(Self::Json),
            _ => Err("expected text or json"),
        }
    }
}

// ---------------------------------------------------------------------------
// Raw TOML / overlay layer structs (strict deny_unknown_fields)
// ---------------------------------------------------------------------------

/// Node-local `axion.toml` file (also reused for CLI and env overlay layers).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConfigFile {
    pub node: NodeLayer,
    pub p2p: P2pLayer,
    pub rpc: RpcLayer,
    pub metrics: MetricsLayer,
    pub storage: StorageLayer,
    pub validator: Option<ValidatorLayer>,
    pub upgrades: UpgradesLayer,
    pub runtime: RuntimeLayer,
    pub logging: LoggingLayer,
    /// Post-quantum node config (hot certs, SLH signing threads).
    /// Parsed in all builds so classical builds fail with [`PQ_UNSUPPORTED_MSG`]
    /// instead of a generic unknown-field error.
    pub pq: Option<PqLayer>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NodeLayer {
    pub role: Option<Role>,
    pub genesis: Option<PathBuf>,
    pub data: Option<PathBuf>,
    pub node_key: Option<PathBuf>,
    pub sequential: Option<bool>,
    #[cfg(feature = "exact-repair")]
    pub exact_repair: Option<bool>,
    pub first_road: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerConfig {
    pub validator_key: String,
    pub node_key: String,
    pub address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evm_rpc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_rpk: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct P2pLayer {
    pub peer: Option<String>,
    pub transport: Option<Transport>,
    pub tls_sig_alg: Option<TlsSigAlg>,
    pub peers: Option<Vec<PeerConfig>>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RpcLayer {
    pub listen: Option<SocketAddr>,
    pub forward: Option<String>,
    pub receipts_mib: Option<usize>,
    pub max_simulations: Option<usize>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MetricsLayer {
    pub listen: Option<String>,
    pub cpu_profile: Option<bool>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StorageLayer {
    pub store: Option<StoreBackend>,
    pub history: Option<HistorySpec>,
    pub min_free_gib: Option<u64>,
    pub state_sync_dir: Option<PathBuf>,
    pub snapshot_every: Option<u64>,
    pub state_sync_mirrors: Option<Vec<String>>,
    pub state_sync_road: Option<u64>,
    pub state_sync_manifest_id: Option<String>,
    pub state_sync_app_hash: Option<String>,
    #[cfg(feature = "bud-proofs")]
    pub bud_history: Option<u64>,
    #[cfg(feature = "bud-proofs")]
    pub bud_cache_mib: Option<usize>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ValidatorLayer {
    pub key: Option<PathBuf>,
    /// Locally held PKCS#8 signing keys by PQ scheme.
    pub hot_keys: Option<BTreeMap<String, PathBuf>>,
    pub listen: Option<String>,
    pub addr: Option<String>,
    pub evm_rpc: Option<String>,
    pub tick_ms: Option<u64>,
    pub mempool_txs: Option<usize>,
    pub served_mib: Option<usize>,
    pub served_roads: Option<u64>,
    pub served_disk_gib: Option<u64>,
}

impl ValidatorLayer {
    fn is_empty(&self) -> bool {
        !self.has_identity_fields()
            && self.tick_ms.is_none()
            && self.mempool_txs.is_none()
            && self.served_mib.is_none()
            && self.served_roads.is_none()
            && self.served_disk_gib.is_none()
    }

    fn has_identity_fields(&self) -> bool {
        self.key.is_some()
            || self.hot_keys.is_some()
            || self.listen.is_some()
            || self.addr.is_some()
            || self.evm_rpc.is_some()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct UpgradesLayer {
    pub names_file: Option<PathBuf>,
    pub unsafe_skip: Option<Vec<u64>>,
    pub giga_test: Option<bool>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RuntimeLayer {
    pub cpus: Option<usize>,
    pub seal_threads: Option<usize>,
    pub recover_threads: Option<usize>,
    pub wire_stats: Option<PathBuf>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LoggingLayer {
    pub level: Option<LogLevel>,
    pub format: Option<LogFormat>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PqLayer {
    /// Validator Ed25519 public key hex (32 bytes) -> list of hex-encoded
    /// `axion_p2p::hot::Cert` payloads.
    pub hot_certs: BTreeMap<String, Vec<String>>,
    /// Optional directory containing hot-key certificate files (1-level walk).
    pub hot_certs_dir: Option<PathBuf>,
    pub slh_sign_threads: Option<usize>,
}

impl ConfigFile {
    /// Parses a TOML string strictly, rejecting unknown fields and duplicate keys.
    pub fn parse_toml(raw: &str) -> Result<Self, ConfigError> {
        toml::from_str(raw).map_err(|e| ConfigError::Toml {
            path: None,
            message: e.to_string(),
        })
    }

    /// Reads and parses an `axion.toml` file from disk.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let file = File::open(path).map_err(|source| ConfigError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        let mut raw = String::new();
        file.take(MAX_CONFIG_BYTES + 1)
            .read_to_string(&mut raw)
            .map_err(|source| ConfigError::Io {
                path: path.to_path_buf(),
                source,
            })?;
        if raw.len() as u64 > MAX_CONFIG_BYTES {
            return Err(ConfigError::Toml {
                path: Some(path.to_path_buf()),
                message: format!("file exceeds maximum size of {MAX_CONFIG_BYTES} bytes"),
            });
        }
        toml::from_str(&raw).map_err(|e| ConfigError::Toml {
            path: Some(path.to_path_buf()),
            message: e.to_string(),
        })
    }

    /// Merges `overlay` on top of `self` (any `Some` in `overlay` wins).
    pub fn merge(mut self, overlay: Self) -> Self {
        macro_rules! take {
            ($dst:expr, $src:expr) => {
                if $src.is_some() {
                    $dst = $src;
                }
            };
        }
        take!(self.node.role, overlay.node.role);
        take!(self.node.genesis, overlay.node.genesis);
        take!(self.node.data, overlay.node.data);
        take!(self.node.node_key, overlay.node.node_key);
        take!(self.node.sequential, overlay.node.sequential);
        #[cfg(feature = "exact-repair")]
        take!(self.node.exact_repair, overlay.node.exact_repair);
        take!(self.node.first_road, overlay.node.first_road);

        take!(self.p2p.peer, overlay.p2p.peer);
        take!(self.p2p.transport, overlay.p2p.transport);
        take!(self.p2p.tls_sig_alg, overlay.p2p.tls_sig_alg);
        take!(self.p2p.peers, overlay.p2p.peers);

        take!(self.rpc.listen, overlay.rpc.listen);
        take!(self.rpc.forward, overlay.rpc.forward);
        take!(self.rpc.receipts_mib, overlay.rpc.receipts_mib);
        take!(self.rpc.max_simulations, overlay.rpc.max_simulations);

        take!(self.metrics.listen, overlay.metrics.listen);
        take!(self.metrics.cpu_profile, overlay.metrics.cpu_profile);

        take!(self.storage.store, overlay.storage.store);
        take!(self.storage.history, overlay.storage.history);
        take!(self.storage.min_free_gib, overlay.storage.min_free_gib);
        take!(self.storage.state_sync_dir, overlay.storage.state_sync_dir);
        take!(self.storage.snapshot_every, overlay.storage.snapshot_every);
        take!(
            self.storage.state_sync_mirrors,
            overlay.storage.state_sync_mirrors
        );
        take!(
            self.storage.state_sync_road,
            overlay.storage.state_sync_road
        );
        take!(
            self.storage.state_sync_manifest_id,
            overlay.storage.state_sync_manifest_id
        );
        take!(
            self.storage.state_sync_app_hash,
            overlay.storage.state_sync_app_hash
        );
        #[cfg(feature = "bud-proofs")]
        {
            take!(self.storage.bud_history, overlay.storage.bud_history);
            take!(self.storage.bud_cache_mib, overlay.storage.bud_cache_mib);
        }

        if let Some(ov) = overlay.validator {
            let v = self.validator.get_or_insert_with(ValidatorLayer::default);
            take!(v.key, ov.key);
            if let Some(keys) = ov.hot_keys {
                v.hot_keys.get_or_insert_default().extend(keys);
            }
            take!(v.listen, ov.listen);
            take!(v.addr, ov.addr);
            take!(v.evm_rpc, ov.evm_rpc);
            take!(v.tick_ms, ov.tick_ms);
            take!(v.mempool_txs, ov.mempool_txs);
            take!(v.served_mib, ov.served_mib);
            take!(v.served_roads, ov.served_roads);
            take!(v.served_disk_gib, ov.served_disk_gib);
        }

        take!(self.upgrades.names_file, overlay.upgrades.names_file);
        take!(self.upgrades.unsafe_skip, overlay.upgrades.unsafe_skip);
        take!(self.upgrades.giga_test, overlay.upgrades.giga_test);

        take!(self.runtime.cpus, overlay.runtime.cpus);
        take!(self.runtime.seal_threads, overlay.runtime.seal_threads);
        take!(
            self.runtime.recover_threads,
            overlay.runtime.recover_threads
        );
        take!(self.runtime.wire_stats, overlay.runtime.wire_stats);

        take!(self.logging.level, overlay.logging.level);
        take!(self.logging.format, overlay.logging.format);

        if let Some(op) = overlay.pq {
            let p = self.pq.get_or_insert_with(PqLayer::default);
            for (k, certs) in op.hot_certs {
                p.hot_certs.insert(k, certs);
            }
            take!(p.hot_certs_dir, op.hot_certs_dir);
            take!(p.slh_sign_threads, op.slh_sign_threads);
        }

        self
    }

    /// Reads all `AXION_*` environment variables into an overlay layer.
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_env_lookup(|name| std::env::var(name).ok())
    }

    /// Reads `AXION_*` environment variables using `lookup` (for deterministic tests).
    pub fn from_env_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let get = |name: &'static str| -> Option<String> { lookup(name).filter(|v| !v.is_empty()) };

        fn parse_typed<T>(
            lookup: &impl Fn(&str) -> Option<String>,
            name: &'static str,
        ) -> Result<Option<T>, ConfigError>
        where
            T: FromStr,
            T::Err: fmt::Display,
        {
            match lookup(name).filter(|v| !v.is_empty()) {
                None => Ok(None),
                Some(raw) => raw.parse::<T>().map(Some).map_err(|e| ConfigError::Env {
                    name,
                    message: format!("invalid value {raw:?}: {e}"),
                }),
            }
        }

        fn parse_bool(
            lookup: &impl Fn(&str) -> Option<String>,
            name: &'static str,
        ) -> Result<Option<bool>, ConfigError> {
            match lookup(name).filter(|v| !v.is_empty()) {
                None => Ok(None),
                Some(raw) => match raw.trim().to_ascii_lowercase().as_str() {
                    "1" | "true" | "yes" => Ok(Some(true)),
                    "0" | "false" | "no" => Ok(Some(false)),
                    _ => Err(ConfigError::Env {
                        name,
                        message: format!("invalid boolean {raw:?}: expected true or false"),
                    }),
                },
            }
        }

        let mut cfg = Self::default();
        cfg.node.role = parse_typed(&lookup, "AXION_ROLE")?;
        cfg.node.genesis = get("AXION_GENESIS").map(PathBuf::from);
        cfg.node.data = get("AXION_DATA").map(PathBuf::from);
        cfg.node.node_key = get("AXION_NODE_KEY").map(PathBuf::from);
        cfg.node.sequential = parse_bool(&lookup, "AXION_SEQUENTIAL")?;
        #[cfg(feature = "exact-repair")]
        {
            cfg.node.exact_repair = parse_bool(&lookup, "AXION_EXACT_REPAIR")?;
        }
        cfg.node.first_road = parse_typed(&lookup, "AXION_FIRST_ROAD")?;

        cfg.p2p.peer = get("AXION_PEER");
        cfg.p2p.transport = parse_typed(&lookup, "AXION_TRANSPORT")?;
        cfg.p2p.tls_sig_alg = parse_typed(&lookup, "AXION_TLS_SIG_ALG")?;

        cfg.rpc.listen = parse_typed(&lookup, "AXION_RPC")?;
        cfg.rpc.forward = get("AXION_FORWARD");
        cfg.rpc.receipts_mib = parse_typed(&lookup, "AXION_RECEIPTS_MIB")?;
        cfg.rpc.max_simulations = parse_typed(&lookup, "AXION_MAX_SIMULATIONS")?;

        cfg.metrics.listen = get("AXION_METRICS");
        cfg.metrics.cpu_profile = parse_bool(&lookup, "AXION_CPU_PROFILE")?;

        cfg.storage.store = parse_typed(&lookup, "AXION_STORE")?;
        cfg.storage.history = parse_typed(&lookup, "AXION_HISTORY")?;
        cfg.storage.min_free_gib = parse_typed(&lookup, "AXION_MIN_FREE_GIB")?;
        if get("AXION_SNAPSHOTS_DIR").is_some() {
            return Err(ConfigError::Env {
                name: "AXION_SNAPSHOTS_DIR",
                message:
                    "removed along with legacy .tar.zst snapshots; use AXION_STATE_SYNC_DIR instead"
                        .into(),
            });
        }
        cfg.storage.state_sync_dir = get("AXION_STATE_SYNC_DIR").map(PathBuf::from);
        cfg.storage.snapshot_every = parse_typed(&lookup, "AXION_SNAPSHOT_EVERY")?;
        cfg.storage.state_sync_mirrors = get("AXION_STATE_SYNC_MIRRORS").map(|v| {
            v.split(',')
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .collect()
        });
        cfg.storage.state_sync_road = parse_typed(&lookup, "AXION_STATE_SYNC_ROAD")?;
        cfg.storage.state_sync_manifest_id = get("AXION_STATE_SYNC_MANIFEST_ID");
        cfg.storage.state_sync_app_hash = get("AXION_STATE_SYNC_APP_HASH");
        #[cfg(feature = "bud-proofs")]
        {
            cfg.storage.bud_history = parse_typed(&lookup, "AXION_BUD_HISTORY")?;
            cfg.storage.bud_cache_mib = parse_typed(&lookup, "AXION_BUD_CACHE_MIB")?;
        }

        let v = ValidatorLayer {
            key: get("AXION_VALIDATOR_KEY").map(PathBuf::from),
            hot_keys: None,
            listen: get("AXION_VALIDATOR_LISTEN"),
            addr: get("AXION_VALIDATOR_ADDR"),
            evm_rpc: get("AXION_EVM_RPC"),
            tick_ms: parse_typed(&lookup, "AXION_TICK_MS")?,
            mempool_txs: parse_typed(&lookup, "AXION_MEMPOOL_TXS")?,
            served_mib: parse_typed(&lookup, "AXION_SERVED_MIB")?,
            served_roads: parse_typed(&lookup, "AXION_SERVED_ROADS")?,
            served_disk_gib: parse_typed(&lookup, "AXION_SERVED_DISK_GIB")?,
        };
        if !v.is_empty() {
            cfg.validator = Some(v);
        }

        cfg.upgrades.names_file = get("AXION_UPGRADES").map(PathBuf::from);
        if let Some(raw) = get("AXION_UNSAFE_SKIP_UPGRADES") {
            let heights: Result<Vec<u64>, _> = raw.split(',').map(|s| s.trim().parse()).collect();
            cfg.upgrades.unsafe_skip = Some(heights.map_err(|e| ConfigError::Env {
                name: "AXION_UNSAFE_SKIP_UPGRADES",
                message: format!("expected comma-separated heights: {e}"),
            })?);
        }
        cfg.upgrades.giga_test = parse_bool(&lookup, "AXION_GIGA_TEST_UPGRADES")?;

        cfg.runtime.cpus = parse_typed(&lookup, "AXION_CPUS")?;
        cfg.runtime.seal_threads = parse_typed(&lookup, "AXION_SEAL_THREADS")?;
        cfg.runtime.recover_threads = parse_typed(&lookup, "AXION_RECOVER_THREADS")?;
        cfg.runtime.wire_stats = get("AXION_WIRE_STATS").map(PathBuf::from);

        cfg.logging.level = parse_typed(&lookup, "AXION_LOG_LEVEL")?;
        cfg.logging.format = parse_typed(&lookup, "AXION_LOG_FORMAT")?;

        if let Some(threads) = parse_typed(&lookup, "AXION_SLH_SIGN_THREADS")? {
            cfg.pq = Some(PqLayer {
                hot_certs: BTreeMap::new(),
                hot_certs_dir: None,
                slh_sign_threads: Some(threads),
            });
        }

        Ok(cfg)
    }
}

// ---------------------------------------------------------------------------
// Validated, effective configuration
// ---------------------------------------------------------------------------

/// Fully resolved and validated node configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ResolvedConfig {
    pub home: Option<PathBuf>,
    pub node: NodeConfig,
    pub p2p: P2pConfig,
    pub rpc: RpcConfig,
    pub metrics: MetricsConfig,
    pub storage: StorageConfig,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub validator: Option<ValidatorConfig>,
    pub upgrades: UpgradesConfig,
    pub runtime: RuntimeConfig,
    pub logging: LoggingConfig,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pq: Option<PqConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NodeConfig {
    pub role: Option<Role>,
    pub genesis: PathBuf,
    pub data: Option<PathBuf>,
    pub node_key: Option<PathBuf>,
    pub sequential: bool,
    #[cfg(feature = "exact-repair")]
    pub exact_repair: bool,
    pub first_road: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct P2pConfig {
    pub peer: Option<String>,
    pub transport: Transport,
    pub tls_sig_alg: TlsSigAlg,
    pub peers: Vec<PeerConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RpcConfig {
    pub listen: Option<SocketAddr>,
    pub forward: Option<String>,
    pub receipts_mib: usize,
    pub max_simulations: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MetricsConfig {
    pub listen: Option<String>,
    pub cpu_profile: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StorageConfig {
    pub store: StoreBackend,
    pub history: HistorySpec,
    /// True only when `history` was explicitly configured (TOML, env, or CLI).
    /// Defaults never prune longer history already on disk.
    pub prune_history: bool,
    pub min_free_gib: Option<u64>,
    pub state_sync_dir: Option<PathBuf>,
    pub snapshot_every: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub state_sync_mirrors: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state_sync_road: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state_sync_manifest_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state_sync_app_hash: Option<String>,
    #[cfg(feature = "bud-proofs")]
    pub bud_history: u64,
    #[cfg(feature = "bud-proofs")]
    pub bud_cache_mib: usize,
}

impl StorageConfig {
    pub fn retention(&self) -> Retention {
        Retention {
            roads: self.history.into_roads(),
            prune: self.prune_history,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ValidatorConfig {
    pub key: PathBuf,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub hot_keys: BTreeMap<String, PathBuf>,
    pub listen: String,
    pub addr: String,
    pub evm_rpc: String,
    pub tick_ms: u64,
    pub mempool_txs: usize,
    pub served_mib: usize,
    pub served_roads: u64,
    pub served_disk_gib: u64,
}

impl ValidatorConfig {
    pub fn tick(&self) -> Duration {
        Duration::from_millis(self.tick_ms)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UpgradesConfig {
    pub names_file: Option<PathBuf>,
    pub unsafe_skip: Vec<u64>,
    pub giga_test: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RuntimeConfig {
    pub cpus: Option<usize>,
    pub seal_threads: Option<usize>,
    pub recover_threads: Option<usize>,
    pub wire_stats: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LoggingConfig {
    pub level: LogLevel,
    pub format: LogFormat,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PqConfig {
    pub hot_certs: BTreeMap<String, Vec<String>>,
    pub hot_certs_dir: Option<PathBuf>,
    pub slh_sign_threads: Option<usize>,
}

fn require_positive_u64(name: &str, v: u64) -> Result<u64, ConfigError> {
    if v == 0 {
        return Err(ConfigError::Validation(format!("{name} must be above 0")));
    }
    Ok(v)
}

fn parse_hex32(name: &str, s: &str) -> Result<[u8; 32], ConfigError> {
    let raw = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    let bytes = hex::decode(raw)
        .map_err(|e| ConfigError::Validation(format!("{name} is not valid hex: {e}")))?;
    bytes
        .try_into()
        .map_err(|_| ConfigError::Validation(format!("{name} must be 32 bytes (64 hex chars)")))
}

fn require_positive_usize(name: &str, v: usize) -> Result<usize, ConfigError> {
    if v == 0 {
        return Err(ConfigError::Validation(format!("{name} must be above 0")));
    }
    Ok(v)
}

/// Resolves and validates configuration with precedence `CLI > env > file > defaults`.
pub fn resolve(
    home: Option<PathBuf>,
    file: ConfigFile,
    env: ConfigFile,
    cli: ConfigFile,
) -> Result<ResolvedConfig, ConfigError> {
    let merged = file.merge(env).merge(cli);
    let pq = resolve_pq(merged.pq)?;

    #[cfg(feature = "exact-repair")]
    if merged.node.sequential == Some(true) && merged.node.exact_repair == Some(true) {
        return Err(ConfigError::Validation(
            "node.exact_repair conflicts with node.sequential".into(),
        ));
    }

    let first_road = require_positive_u64("node.first_road", merged.node.first_road.unwrap_or(1))?;
    let genesis = merged
        .node
        .genesis
        .or_else(|| home.as_ref().map(|h| h.join("genesis.json")))
        .ok_or_else(|| {
            ConfigError::Validation(
                "node.genesis is required (set --genesis, AXION_GENESIS, or --home)".into(),
            )
        })?;
    let data = merged
        .node
        .data
        .or_else(|| home.as_ref().map(|h| h.join("data")));

    let receipts_mib = require_positive_usize(
        "rpc.receipts_mib",
        merged.rpc.receipts_mib.unwrap_or(axion_rpc::RECEIPTS_MIB),
    )?;
    let max_simulations = match merged.rpc.max_simulations {
        Some(n) => Some(require_positive_usize("rpc.max_simulations", n)?),
        None => None,
    };

    let cpu_profile = merged.metrics.cpu_profile.unwrap_or(false);
    if cpu_profile && merged.metrics.listen.is_none() {
        return Err(ConfigError::Validation(
            "metrics.cpu_profile requires metrics.listen".into(),
        ));
    }

    let store = merged.storage.store.unwrap_or_default();
    if merged.storage.state_sync_dir.is_some() {
        if data.is_none() {
            return Err(ConfigError::Validation(
                "storage.state_sync_dir requires node.data".into(),
            ));
        }
        if store == StoreBackend::Changelog {
            return Err(ConfigError::Validation(
                "storage.state_sync_dir requires storage.store = \"redb\"".into(),
            ));
        }
    }
    if merged.storage.min_free_gib.is_some() && data.is_none() {
        return Err(ConfigError::Validation(
            "storage.min_free_gib requires node.data".into(),
        ));
    }
    if merged.storage.history.is_some() && data.is_none() {
        return Err(ConfigError::Validation(
            "storage.history requires node.data".into(),
        ));
    }

    let state_sync_mirrors = merged.storage.state_sync_mirrors.unwrap_or_default();
    let state_sync_road = merged.storage.state_sync_road;
    let state_sync_manifest_id = merged.storage.state_sync_manifest_id;
    let state_sync_app_hash = merged.storage.state_sync_app_hash;
    if !state_sync_mirrors.is_empty() {
        if data.is_none() {
            return Err(ConfigError::Validation(
                "storage.state_sync_mirrors requires node.data".into(),
            ));
        }
        let road = state_sync_road.ok_or_else(|| {
            ConfigError::Validation(
                "storage.state_sync_mirrors requires storage.state_sync_road".into(),
            )
        })?;
        require_positive_u64("storage.state_sync_road", road)?;
    } else if state_sync_road.is_some()
        || state_sync_manifest_id.is_some()
        || state_sync_app_hash.is_some()
    {
        return Err(ConfigError::Validation(
            "storage.state_sync_road/manifest_id/app_hash require storage.state_sync_mirrors"
                .into(),
        ));
    }
    if let Some(ref h) = state_sync_manifest_id {
        parse_hex32("storage.state_sync_manifest_id", h)?;
    }
    if let Some(ref h) = state_sync_app_hash {
        parse_hex32("storage.state_sync_app_hash", h)?;
    }

    let snapshot_every = match merged.storage.snapshot_every {
        Some(n) => require_positive_u64("storage.snapshot_every", n)?,
        None if merged.storage.state_sync_dir.is_some() => axion_state_sync::SNAPSHOT_INTERVAL,
        None => SNAPSHOT_EVERY,
    };

    let validator_cfg = resolve_validator(
        merged.validator,
        merged.node.role,
        home.as_deref(),
        data.is_some(),
    )?;

    #[cfg(feature = "bud-proofs")]
    let bud_history = {
        let bud_history = merged.storage.bud_history.unwrap_or(0);
        if bud_history > 0 {
            if data.is_none() {
                return Err(ConfigError::Validation(
                    "storage.bud_history requires node.data".into(),
                ));
            }
            if merged.node.role == Some(Role::Validator) || validator_cfg.is_some() {
                return Err(ConfigError::Validation(
                    "storage.bud_history is not supported on validators".into(),
                ));
            }
        }
        bud_history
    };

    #[cfg(feature = "bud-proofs")]
    let bud_cache_mib = merged
        .storage
        .bud_cache_mib
        .unwrap_or(axion_pipeline::bud_cache::DEFAULT_BUD_CACHE_MIB);

    let explicit_history = merged.storage.history.is_some();
    let history = resolve_history(
        merged.node.role,
        merged.storage.history,
        data.is_some(),
        validator_cfg.is_some(),
        merged.rpc.forward.is_some(),
    )?;

    let cpus = match merged.runtime.cpus {
        Some(n) => Some(require_positive_usize("runtime.cpus", n)?),
        None => None,
    };
    let seal_threads = match merged.runtime.seal_threads {
        Some(n) => Some(require_positive_usize("runtime.seal_threads", n)?),
        None => None,
    };
    let recover_threads = match merged.runtime.recover_threads {
        Some(n) => Some(require_positive_usize("runtime.recover_threads", n)?),
        None => None,
    };

    let peers = resolve_peers(merged.p2p.peers.unwrap_or_default())?;
    if let Some(ref peer_addr) = merged.p2p.peer {
        if !peers.iter().any(|p| &p.address == peer_addr) {
            return Err(ConfigError::Validation(format!(
                "p2p.peer {peer_addr:?} matches no entry in p2p.peers"
            )));
        }
    }

    Ok(ResolvedConfig {
        home,
        node: NodeConfig {
            role: merged.node.role,
            genesis,
            data,
            node_key: merged.node.node_key,
            sequential: merged.node.sequential.unwrap_or(false),
            #[cfg(feature = "exact-repair")]
            exact_repair: merged.node.exact_repair.unwrap_or(false),
            first_road,
        },
        p2p: P2pConfig {
            peer: merged.p2p.peer,
            transport: merged.p2p.transport.unwrap_or_default(),
            tls_sig_alg: merged.p2p.tls_sig_alg.unwrap_or_default(),
            peers,
        },
        rpc: RpcConfig {
            listen: merged.rpc.listen,
            forward: merged.rpc.forward,
            receipts_mib,
            max_simulations,
        },
        metrics: MetricsConfig {
            listen: merged.metrics.listen,
            cpu_profile,
        },
        storage: StorageConfig {
            store,
            history,
            prune_history: explicit_history,
            min_free_gib: merged.storage.min_free_gib,
            state_sync_dir: merged.storage.state_sync_dir,
            snapshot_every,
            state_sync_mirrors,
            state_sync_road,
            state_sync_manifest_id,
            state_sync_app_hash,
            #[cfg(feature = "bud-proofs")]
            bud_history,
            #[cfg(feature = "bud-proofs")]
            bud_cache_mib,
        },
        validator: validator_cfg,
        upgrades: UpgradesConfig {
            names_file: merged.upgrades.names_file,
            unsafe_skip: merged.upgrades.unsafe_skip.unwrap_or_default(),
            giga_test: merged.upgrades.giga_test.unwrap_or(false),
        },
        runtime: RuntimeConfig {
            cpus,
            seal_threads,
            recover_threads,
            wire_stats: merged.runtime.wire_stats,
        },
        logging: LoggingConfig {
            level: merged.logging.level.unwrap_or_default(),
            format: merged.logging.format.unwrap_or_default(),
        },
        pq,
    })
}

fn resolve_peers(peers: Vec<PeerConfig>) -> Result<Vec<PeerConfig>, ConfigError> {
    let mut out = Vec::with_capacity(peers.len());
    let mut seen_addrs = std::collections::HashSet::with_capacity(peers.len());
    for (i, mut p) in peers.into_iter().enumerate() {
        let vk_raw = p
            .validator_key
            .strip_prefix("0x")
            .unwrap_or(&p.validator_key);
        let vk = hex::decode(vk_raw).map_err(|e| {
            ConfigError::Validation(format!(
                "p2p.peers[{i}].validator_key is not valid hex: {e}"
            ))
        })?;
        if vk.len() != 32 {
            return Err(ConfigError::Validation(format!(
                "p2p.peers[{i}].validator_key must be 32 bytes (64 hex chars)"
            )));
        }
        p.validator_key = hex::encode(vk);

        let nk_raw = p.node_key.strip_prefix("0x").unwrap_or(&p.node_key);
        let nk = hex::decode(nk_raw).map_err(|e| {
            ConfigError::Validation(format!("p2p.peers[{i}].node_key is not valid hex: {e}"))
        })?;
        if nk.len() != 32 {
            return Err(ConfigError::Validation(format!(
                "p2p.peers[{i}].node_key must be 32 bytes (64 hex chars)"
            )));
        }
        p.node_key = hex::encode(nk);

        if p.address.trim().is_empty() {
            return Err(ConfigError::Validation(format!(
                "p2p.peers[{i}].address must not be empty"
            )));
        }
        if !seen_addrs.insert(p.address.clone()) {
            return Err(ConfigError::Validation(format!(
                "p2p.peers[{i}].address {:?} is duplicated",
                p.address
            )));
        }
        if let Some(ref tls) = p.tls_rpk {
            let tls_raw = tls.strip_prefix("0x").unwrap_or(tls);
            let bytes = hex::decode(tls_raw).map_err(|e| {
                ConfigError::Validation(format!("p2p.peers[{i}].tls_rpk is not valid hex: {e}"))
            })?;
            if bytes.is_empty() {
                return Err(ConfigError::Validation(format!(
                    "p2p.peers[{i}].tls_rpk must not be empty"
                )));
            }
            p.tls_rpk = Some(hex::encode(bytes));
        }
        out.push(p);
    }
    Ok(out)
}

fn resolve_validator(
    layer: Option<ValidatorLayer>,
    role: Option<Role>,
    home: Option<&Path>,
    has_data: bool,
) -> Result<Option<ValidatorConfig>, ConfigError> {
    let Some(v) = layer else {
        return Ok(None);
    };
    #[cfg(not(feature = "pq"))]
    if v.hot_keys.is_some() {
        return Err(ConfigError::PqUnsupported);
    }
    #[cfg(feature = "pq")]
    if let Some(keys) = &v.hot_keys {
        for (name, path) in keys {
            if axion_pq::hot::Scheme::parse(name).is_none() {
                return Err(ConfigError::Validation(format!(
                    "unknown validator.hot_keys scheme {name:?}"
                )));
            }
            if path.as_os_str().is_empty() {
                return Err(ConfigError::Validation(format!(
                    "validator.hot_keys.{name} requires a PEM path"
                )));
            }
        }
    }
    let tick_ms = require_positive_u64(
        "validator.tick_ms",
        v.tick_ms.unwrap_or(validator::TICK.as_millis() as u64),
    )?;
    let mempool_txs = require_positive_usize(
        "validator.mempool_txs",
        v.mempool_txs.unwrap_or(validator::MEMPOOL),
    )?;
    let served_mib = require_positive_usize(
        "validator.served_mib",
        v.served_mib.unwrap_or(validator::SERVED_MIB),
    )?;
    let served_roads = require_positive_u64(
        "validator.served_roads",
        v.served_roads.unwrap_or(validator::SERVED_ROADS),
    )?;
    let served_disk_gib = require_positive_u64(
        "validator.served_disk_gib",
        v.served_disk_gib.unwrap_or(validator::SERVED_DISK_GIB),
    )?;
    if !v.has_identity_fields() && role != Some(Role::Validator) {
        return Ok(None);
    }
    let key = v
        .key
        .or_else(|| home.map(|h| h.join("keys").join("validator.pem")));
    let (Some(key), Some(listen), Some(addr), Some(evm_rpc)) = (key, v.listen, v.addr, v.evm_rpc)
    else {
        return Err(ConfigError::Validation(
            "validator.key, validator.listen, validator.addr, and validator.evm_rpc go together"
                .into(),
        ));
    };
    let host = axion_p2p::handshake::check_evm_rpc_url(&evm_rpc)
        .map_err(|e| ConfigError::Validation(format!("validator.evm_rpc: {e}")))?;
    if host.is_empty() {
        return Err(ConfigError::Validation(
            "validator.evm_rpc: missing host".into(),
        ));
    }
    if !has_data {
        return Err(ConfigError::Validation(
            "validator mode requires node.data".into(),
        ));
    }
    Ok(Some(ValidatorConfig {
        key,
        hot_keys: v.hot_keys.unwrap_or_default(),
        listen,
        addr,
        evm_rpc,
        tick_ms,
        mempool_txs,
        served_mib,
        served_roads,
        served_disk_gib,
    }))
}

fn resolve_history(
    role: Option<Role>,
    explicit: Option<HistorySpec>,
    has_data: bool,
    is_validator: bool,
    has_forward: bool,
) -> Result<HistorySpec, ConfigError> {
    let Some(role) = role else {
        return Ok(explicit.unwrap_or(HistorySpec::Roads(HISTORY)));
    };
    if !has_data {
        return Err(ConfigError::Validation(
            "node.role requires node.data".into(),
        ));
    }
    match role {
        Role::Validator => {
            if !is_validator {
                return Err(ConfigError::Validation(
                    "role validator requires [validator] configuration".into(),
                ));
            }
            if has_forward {
                return Err(ConfigError::Validation(
                    "role validator takes no rpc.forward".into(),
                ));
            }
            let spec = explicit.unwrap_or(HistorySpec::Roads(VALIDATOR_HISTORY));
            if spec.into_roads() > store::UNMERGED_ROADS {
                return Err(ConfigError::Validation(format!(
                    "role validator keeps at most {} roads of history",
                    store::UNMERGED_ROADS
                )));
            }
            Ok(spec)
        }
        Role::Rpc => {
            if is_validator {
                return Err(ConfigError::Validation(
                    "role rpc and archive take no [validator] configuration".into(),
                ));
            }
            if explicit == Some(HistorySpec::None) {
                return Err(ConfigError::Validation(
                    "role rpc keeps history (cannot be \"none\")".into(),
                ));
            }
            Ok(explicit.unwrap_or(HistorySpec::Roads(HISTORY)))
        }
        Role::Archive => {
            if is_validator {
                return Err(ConfigError::Validation(
                    "role rpc and archive take no [validator] configuration".into(),
                ));
            }
            match explicit {
                None | Some(HistorySpec::All) => Ok(HistorySpec::All),
                Some(_) => Err(ConfigError::Validation(
                    "role archive requires storage.history = \"all\"".into(),
                )),
            }
        }
    }
}

fn resolve_pq(layer: Option<PqLayer>) -> Result<Option<PqConfig>, ConfigError> {
    let Some(pq) = layer else {
        return Ok(None);
    };
    #[cfg(not(feature = "pq"))]
    {
        let _ = pq;
        Err(ConfigError::PqUnsupported)
    }
    #[cfg(feature = "pq")]
    {
        let mut normalized = BTreeMap::new();
        for (validator_hex, certs) in pq.hot_certs {
            let decoded = hex::decode(&validator_hex).map_err(|e| {
                ConfigError::Validation(format!(
                    "pq.hot_certs key {validator_hex:?} is not valid hex: {e}"
                ))
            })?;
            if decoded.len() != 32 {
                return Err(ConfigError::Validation(format!(
                    "pq.hot_certs key {validator_hex:?} must be 32 bytes (64 hex chars)"
                )));
            }
            if certs.is_empty() {
                return Err(ConfigError::Validation(format!(
                    "pq.hot_certs[{validator_hex:?}] must not be empty"
                )));
            }
            for (i, cert) in certs.iter().enumerate() {
                let bytes = hex::decode(cert).map_err(|e| {
                    ConfigError::Validation(format!(
                        "pq.hot_certs[{validator_hex:?}][{i}] is not valid hex: {e}"
                    ))
                })?;
                if axion_p2p::hot::Cert::decode(&bytes).is_none() {
                    return Err(ConfigError::Validation(format!(
                        "pq.hot_certs[{validator_hex:?}][{i}] is not a valid encoded hot-key certificate"
                    )));
                }
            }
            let key = hex::encode(decoded);
            if normalized.insert(key.clone(), certs).is_some() {
                return Err(ConfigError::Validation(format!(
                    "pq.hot_certs has duplicate validator key {key:?}"
                )));
            }
        }
        // `0` is valid: `axion_slh::sign_threads` treats 0 as signing on the caller's thread.
        Ok(Some(PqConfig {
            hot_certs: normalized,
            hot_certs_dir: pq.hot_certs_dir,
            slh_sign_threads: pq.slh_sign_threads,
        }))
    }
}

impl ResolvedConfig {
    /// Renders the effective configuration as pretty TOML (for `axion config show`).
    pub fn to_toml_pretty(&self) -> Result<String, ConfigError> {
        toml::to_string_pretty(self).map_err(|e| ConfigError::Validation(e.to_string()))
    }

    /// Renders the effective configuration as pretty JSON (for `axion config show --json`).
    pub fn to_json_pretty(&self) -> Result<String, ConfigError> {
        serde_json::to_string_pretty(self).map_err(|e| ConfigError::Validation(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn validator_toml() -> &'static str {
        r#"
[node]
role = "validator"
genesis = "/config/genesis.json"
data = "/data"

[rpc]
listen = "0.0.0.0:8545"

[metrics]
listen = "0.0.0.0:9464"

[validator]
key = "/keys/validator.pem"
listen = "0.0.0.0:26656"
addr = "validator-0:26656"
evm_rpc = "ws://validator-0:8545"
tick_ms = 10
mempool_txs = 120000
"#
    }

    #[test]
    fn parses_validator_toml_and_applies_defaults() {
        let file = ConfigFile::parse_toml(validator_toml()).unwrap();
        let cfg = resolve(None, file, ConfigFile::default(), ConfigFile::default()).unwrap();
        assert_eq!(cfg.node.role, Some(Role::Validator));
        assert_eq!(cfg.storage.history, HistorySpec::Roads(VALIDATOR_HISTORY));
        assert!(!cfg.storage.prune_history);
        let v = cfg.validator.unwrap();
        assert!(v.hot_keys.is_empty());
        assert_eq!(v.tick_ms, 10);
        assert_eq!(v.mempool_txs, 120_000);
        assert_eq!(v.served_mib, validator::SERVED_MIB);
        assert_eq!(cfg.rpc.receipts_mib, axion_rpc::RECEIPTS_MIB);
    }

    #[test]
    fn rejects_unknown_fields_and_duplicate_keys() {
        let err = ConfigFile::parse_toml("[node]\nunknown_key = 1\n").unwrap_err();
        assert!(matches!(err, ConfigError::Toml { .. }), "{err}");

        let err = ConfigFile::parse_toml("[node]\nfirst_road = 1\nfirst_road = 2\n").unwrap_err();
        assert!(matches!(err, ConfigError::Toml { .. }), "{err}");
    }

    #[test]
    fn precedence_is_cli_over_env_over_toml_over_defaults() {
        let file = ConfigFile::parse_toml(
            r#"
[node]
genesis = "/toml/genesis.json"
data = "/toml/data"

[rpc]
receipts_mib = 128

[logging]
level = "warn"
format = "text"
"#,
        )
        .unwrap();

        let env_map: HashMap<&str, &str> = [
            ("AXION_RECEIPTS_MIB", "512"),
            ("AXION_LOG_LEVEL", "debug"),
            ("AXION_LOG_FORMAT", "json"),
        ]
        .into_iter()
        .collect();
        let env = ConfigFile::from_env_lookup(|k| env_map.get(k).map(|v| (*v).to_owned())).unwrap();

        let mut cli = ConfigFile::default();
        cli.rpc.receipts_mib = Some(1024);

        let cfg = resolve(None, file, env, cli).unwrap();
        // CLI beats env & TOML
        assert_eq!(cfg.rpc.receipts_mib, 1024);
        // Env beats TOML
        assert_eq!(cfg.logging.level, LogLevel::Debug);
        assert_eq!(cfg.logging.format, LogFormat::Json);
        // TOML beats default
        assert_eq!(cfg.node.genesis, PathBuf::from("/toml/genesis.json"));
    }

    #[test]
    fn home_sets_default_paths_and_allows_overrides() {
        let cfg = resolve(
            Some(PathBuf::from("/var/lib/axion")),
            ConfigFile::default(),
            ConfigFile::default(),
            ConfigFile::default(),
        )
        .unwrap();
        assert_eq!(
            cfg.node.genesis,
            PathBuf::from("/var/lib/axion/genesis.json")
        );
        assert_eq!(cfg.node.data, Some(PathBuf::from("/var/lib/axion/data")));
    }

    #[test]
    fn role_invariants_are_enforced() {
        // Validator with --forward is rejected.
        let mut file = ConfigFile::parse_toml(validator_toml()).unwrap();
        file.rpc.forward = Some("http://127.0.0.1:8545".into());
        assert!(resolve(None, file, ConfigFile::default(), ConfigFile::default()).is_err());

        // A validator advertises a websocket URL that names a host.
        for url in ["http://v:8545", "ws://:8545", "ws://v:port"] {
            let mut file = ConfigFile::parse_toml(validator_toml()).unwrap();
            file.validator.as_mut().unwrap().evm_rpc = Some(url.into());
            let e = resolve(None, file, ConfigFile::default(), ConfigFile::default());
            assert!(e.unwrap_err().to_string().contains("evm_rpc"), "{url}");
        }

        // Archive with numeric history is rejected.
        let mut archive = ConfigFile::default();
        archive.node.role = Some(Role::Archive);
        archive.storage.history = Some(HistorySpec::Roads(100));
        assert!(resolve(
            Some(PathBuf::from("/h")),
            archive,
            ConfigFile::default(),
            ConfigFile::default()
        )
        .is_err());

        // RPC with history = "none" is rejected.
        let mut rpc = ConfigFile::default();
        rpc.node.role = Some(Role::Rpc);
        rpc.storage.history = Some(HistorySpec::None);
        assert!(resolve(
            Some(PathBuf::from("/h")),
            rpc,
            ConfigFile::default(),
            ConfigFile::default()
        )
        .is_err());
    }

    #[test]
    fn validator_hot_keys_follow_the_pq_feature_gate() {
        let file = ConfigFile::parse_toml(&format!(
            "{}\n[validator.hot_keys]\nmldsa65 = '/keys/hot.pem'",
            validator_toml()
        ))
        .unwrap();
        let overlay = ConfigFile::parse_toml("[validator]\ntick_ms = 20").unwrap();
        let result = resolve(None, file, overlay, ConfigFile::default());
        #[cfg(not(feature = "pq"))]
        assert!(matches!(result, Err(ConfigError::PqUnsupported)));
        #[cfg(feature = "pq")]
        {
            let v = result.unwrap().validator.unwrap();
            assert_eq!(v.tick_ms, 20);
            assert_eq!(v.hot_keys["mldsa65"], Path::new("/keys/hot.pem"));
        }
    }

    #[cfg(feature = "pq")]
    #[test]
    fn rejects_invalid_or_unattached_validator_hot_keys() {
        for entry in ["mldsa66 = '/key.pem'", "shake192f = ''"] {
            let raw = format!("{}\n[validator.hot_keys]\n{entry}", validator_toml());
            let file = ConfigFile::parse_toml(&raw).unwrap();
            let err =
                resolve(None, file, ConfigFile::default(), ConfigFile::default()).unwrap_err();
            assert!(err.to_string().contains("validator.hot_keys"), "{err}");
        }
        let file = ConfigFile::parse_toml("[validator.hot_keys]\nmldsa44 = '/key.pem'").unwrap();
        assert!(resolve(
            Some("/h".into()),
            file,
            ConfigFile::default(),
            ConfigFile::default()
        )
        .is_err());
    }

    #[test]
    fn pq_section_behavior_matches_feature_gate() {
        let pubkey_hex = "ab".repeat(32);
        #[cfg(feature = "pq")]
        let [primary, backup] = {
            use axion_pq::hot::Scheme;
            [Scheme::MlDsa44, Scheme::Shake192f].map(|scheme| {
                let cert = axion_p2p::hot::Cert {
                    scheme,
                    serial: 1,
                    hot: vec![0x11; scheme.public_len()],
                    sig: vec![0x22; axion_pq::root::SIGNATURE_LEN],
                };
                hex::encode(cert.encode())
            })
        };
        #[cfg(not(feature = "pq"))]
        let [primary, backup] = ["deadbeef", "cafef00d"];

        let raw = format!(
            r#"
[pq]
slh_sign_threads = 0
[pq.hot_certs]
"{pubkey_hex}" = ["{primary}", "{backup}"]
"#
        );
        let file = ConfigFile::parse_toml(&raw).unwrap();
        let res = resolve(
            Some(PathBuf::from("/h")),
            file,
            ConfigFile::default(),
            ConfigFile::default(),
        );
        #[cfg(not(feature = "pq"))]
        {
            let err = res.unwrap_err();
            assert!(matches!(err, ConfigError::PqUnsupported));
            assert_eq!(err.to_string(), PQ_UNSUPPORTED_MSG);
        }
        #[cfg(feature = "pq")]
        {
            let cfg = res.unwrap();
            let pq = cfg.pq.unwrap();
            assert_eq!(pq.slh_sign_threads, Some(0));
            assert_eq!(pq.hot_certs[&pubkey_hex], [primary, backup]);

            // Malformed hot-key certificate hex must fail validation, not be dropped silently.
            let bad = ConfigFile::parse_toml(&format!(
                "[pq.hot_certs]\n\"{pubkey_hex}\" = [\"deadbeef\"]\n"
            ))
            .unwrap();
            assert!(resolve(
                Some(PathBuf::from("/h")),
                bad,
                ConfigFile::default(),
                ConfigFile::default()
            )
            .is_err());
        }
    }

    #[test]
    fn classical_rejects_pq_env_var() {
        let env = ConfigFile::from_env_lookup(|k| {
            (k == "AXION_SLH_SIGN_THREADS").then(|| "2".to_owned())
        })
        .unwrap();
        let res = resolve(
            Some(PathBuf::from("/h")),
            ConfigFile::default(),
            env,
            ConfigFile::default(),
        );
        #[cfg(not(feature = "pq"))]
        assert!(matches!(res.unwrap_err(), ConfigError::PqUnsupported));
        #[cfg(feature = "pq")]
        assert_eq!(res.unwrap().pq.unwrap().slh_sign_threads, Some(2));
    }

    #[test]
    fn renders_effective_config_as_toml_and_json() {
        let file = ConfigFile::parse_toml(validator_toml()).unwrap();
        let cfg = resolve(None, file, ConfigFile::default(), ConfigFile::default()).unwrap();
        let toml_out = cfg.to_toml_pretty().unwrap();
        assert!(toml_out.contains("role = \"validator\""));
        let json_out = cfg.to_json_pretty().unwrap();
        assert!(json_out.contains("\"role\": \"validator\""));
    }

    #[test]
    fn rejects_zero_tuning_and_bad_env_values() {
        let file = ConfigFile::parse_toml("[validator]\ntick_ms = 0\n").unwrap();
        assert!(resolve(
            Some(PathBuf::from("/h")),
            file,
            ConfigFile::default(),
            ConfigFile::default()
        )
        .is_err());

        let err = ConfigFile::from_env_lookup(|k| (k == "AXION_ROLE").then(|| "bogus".to_owned()))
            .unwrap_err();
        assert!(matches!(
            err,
            ConfigError::Env {
                name: "AXION_ROLE",
                ..
            }
        ));
    }

    #[test]
    fn state_sync_mirror_config_validation() {
        let base = |toml: &str| {
            let file = ConfigFile::parse_toml(toml).unwrap();
            resolve(
                Some(PathBuf::from("/h")),
                file,
                ConfigFile::default(),
                ConfigFile::default(),
            )
        };
        let valid = base(&format!(
            "[storage]\nstate_sync_mirrors = ['http://m1', 'http://m2']\nstate_sync_road = 42\nstate_sync_manifest_id = '0x{}'\nstate_sync_app_hash = '{}'\n",
            "aa".repeat(32),
            "bb".repeat(32),
        ))
        .unwrap();
        assert_eq!(valid.storage.state_sync_mirrors.len(), 2);
        assert_eq!(valid.storage.state_sync_road, Some(42));

        for bad in [
            "[storage]\nstate_sync_mirrors = ['http://m1']\n",
            "[storage]\nstate_sync_mirrors = ['http://m1']\nstate_sync_road = 0\n",
            "[storage]\nstate_sync_road = 10\n",
            "[storage]\nstate_sync_mirrors = ['http://m1']\nstate_sync_road = 10\nstate_sync_manifest_id = 'abcd'\n",
            "[storage]\nstate_sync_mirrors = ['http://m1']\nstate_sync_road = 10\nstate_sync_app_hash = 'zzzz'\n",
        ] {
            assert!(base(bad).is_err(), "expected validation failure for:\n{bad}");
        }
    }

    #[test]
    fn rejects_retired_snapshots_dir_env_var() {
        let err = ConfigFile::from_env_lookup(|k| {
            (k == "AXION_SNAPSHOTS_DIR").then(|| "/tmp/legacy".to_owned())
        })
        .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("AXION_SNAPSHOTS_DIR"), "{msg}");
        assert!(msg.contains("AXION_STATE_SYNC_DIR"), "{msg}");
    }

    #[cfg(feature = "bud-proofs")]
    #[test]
    fn bud_history_defaults_and_validator_rejection() {
        let rpc_toml = "[node]\nrole = 'rpc'\ndata = '/tmp/data'\n";
        let rpc_cfg = resolve(
            Some(PathBuf::from("/h")),
            ConfigFile::parse_toml(rpc_toml).unwrap(),
            ConfigFile::default(),
            ConfigFile::default(),
        )
        .unwrap();
        assert_eq!(rpc_cfg.storage.bud_history, 0);
        assert_eq!(
            rpc_cfg.storage.bud_cache_mib,
            axion_pipeline::bud_cache::DEFAULT_BUD_CACHE_MIB
        );

        let rpc_on =
            "[node]\nrole = 'rpc'\ndata = '/tmp/data'\n[storage]\nbud_history = 1000\nbud_cache_mib = 128\n";
        let rpc_on_cfg = resolve(
            Some(PathBuf::from("/h")),
            ConfigFile::parse_toml(rpc_on).unwrap(),
            ConfigFile::default(),
            ConfigFile::default(),
        )
        .unwrap();
        assert_eq!(rpc_on_cfg.storage.bud_history, 1000);
        assert_eq!(rpc_on_cfg.storage.bud_cache_mib, 128);

        // Validators must reject bud_history > 0.
        let mut val_file = ConfigFile::parse_toml(validator_toml()).unwrap();
        val_file.storage.bud_history = Some(100);
        let err =
            resolve(None, val_file, ConfigFile::default(), ConfigFile::default()).unwrap_err();
        assert!(
            err.to_string().contains("not supported on validators"),
            "{err}"
        );

        // bud_history > 0 without node.data is rejected.
        let no_data = "[node]\ngenesis = '/tmp/g.json'\n[storage]\nbud_history = 100\n";
        let err = resolve(
            None,
            ConfigFile::parse_toml(no_data).unwrap(),
            ConfigFile::default(),
            ConfigFile::default(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("requires node.data"), "{err}");
    }
}
