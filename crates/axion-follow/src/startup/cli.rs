//! Resolved startup flags derived from `axion.toml` + CLI/env overrides.

use axion_pipeline::state_sync;
use axion_storage::{Backend, Retention};

use crate::validator;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The responsibility `--role` gives a node.
#[derive(Clone, Copy)]
pub(super) enum Role {
    Validator,
    Rpc,
    Archive,
}

impl Role {
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Validator => "validator",
            Self::Rpc => "rpc",
            Self::Archive => "archive",
        }
    }
}

/// The node's resolved runtime flags, derived from [`crate::config::ResolvedConfig`].
pub(super) struct Flags {
    pub(super) peer: Option<String>,
    pub(super) first_road: u64,
    pub(super) data: Option<PathBuf>,
    pub(super) metrics: Option<String>,
    pub(super) cpu_profile: bool,
    pub(super) sequential: bool,
    #[cfg(feature = "exact-repair")]
    pub(super) exact_repair: bool,
    pub(super) rpc_addr: Option<SocketAddr>,
    pub(super) forward: Option<String>,
    pub(super) backend: Backend,
    pub(super) dump: Option<PathBuf>,
    pub(super) app_hash: Option<[u8; 32]>,
    /// The history to keep. Only an explicit `--history` drops older roads
    /// found on opening; any default, including a role's, refuses them.
    pub(super) retention: Retention,
    #[cfg(feature = "bud-proofs")]
    pub(super) bud_history: u64,
    #[cfg(feature = "bud-proofs")]
    pub(super) bud_cache_mib: usize,
    pub(super) role: Option<Role>,
    /// Whether `--role` makes the node serve only the RPC, with no
    /// consensus for its recorder to keep below.
    pub(super) serving: bool,
    pub(super) restore: Option<PathBuf>,
    pub(super) state_sync_snapshots: Option<PathBuf>,
    pub(super) state_sync_mirrors: Vec<String>,
    pub(super) state_sync_road: Option<u64>,
    pub(super) state_sync_manifest_id: Option<[u8; 32]>,
    pub(super) snapshot_every: u64,
    pub(super) min_free_gib: Option<u64>,
    pub(super) skip_upgrades: Vec<u64>,
    pub(super) test_upgrades: bool,
    pub(super) release_names: Option<PathBuf>,
    pub(super) validator: Option<ValidatorFlags>,
    pub(super) genesis: PathBuf,
    pub(super) tick: Duration,
    pub(super) mempool: usize,
    pub(super) served_mib: usize,
    pub(super) served_roads: u64,
    pub(super) served_disk_gib: u64,
    pub(super) receipts_mib: usize,
    pub(super) node_key: Option<PathBuf>,
}

/// The flags that make the node a committee member.
pub(super) struct ValidatorFlags {
    pub(super) key: PathBuf,
    #[cfg(feature = "pq")]
    pub(super) hot_keys: std::collections::BTreeMap<String, PathBuf>,
    pub(super) listen: String,
    pub(super) addr: String,
    pub(super) evm_rpc: String,
}

impl Flags {
    pub(super) fn from_resolved(cfg: &crate::config::ResolvedConfig) -> Self {
        let role = cfg.node.role.map(|r| match r {
            crate::config::Role::Validator => Role::Validator,
            crate::config::Role::Rpc => Role::Rpc,
            crate::config::Role::Archive => Role::Archive,
        });
        let serving = matches!(
            cfg.node.role,
            Some(crate::config::Role::Rpc | crate::config::Role::Archive)
        );
        let (v_flags, tick, mempool, served_mib, served_roads, served_disk_gib) =
            match &cfg.validator {
                Some(v) => (
                    Some(ValidatorFlags {
                        key: v.key.clone(),
                        #[cfg(feature = "pq")]
                        hot_keys: v.hot_keys.clone(),
                        listen: v.listen.clone(),
                        addr: v.addr.clone(),
                        evm_rpc: v.evm_rpc.clone(),
                    }),
                    v.tick(),
                    v.mempool_txs,
                    v.served_mib,
                    v.served_roads,
                    v.served_disk_gib,
                ),
                None => (
                    None,
                    validator::TICK,
                    validator::MEMPOOL,
                    validator::SERVED_MIB,
                    validator::SERVED_ROADS,
                    validator::SERVED_DISK_GIB,
                ),
            };
        Self {
            peer: cfg.p2p.peer.clone(),
            first_road: cfg.node.first_road,
            data: cfg.node.data.clone(),
            metrics: cfg.metrics.listen.clone(),
            cpu_profile: cfg.metrics.cpu_profile,
            sequential: cfg.node.sequential,
            #[cfg(feature = "exact-repair")]
            exact_repair: cfg.node.exact_repair,
            rpc_addr: cfg.rpc.listen,
            forward: cfg.rpc.forward.clone(),
            backend: cfg.storage.store.into(),
            dump: None,
            app_hash: cfg
                .storage
                .state_sync_app_hash
                .as_deref()
                .and_then(decode_hex32),
            retention: cfg.storage.retention(),
            #[cfg(feature = "bud-proofs")]
            bud_history: cfg.storage.bud_history,
            #[cfg(feature = "bud-proofs")]
            bud_cache_mib: cfg.storage.bud_cache_mib,
            role,
            serving,
            restore: None,
            state_sync_snapshots: cfg.storage.state_sync_dir.clone(),
            state_sync_mirrors: cfg.storage.state_sync_mirrors.clone(),
            state_sync_road: cfg.storage.state_sync_road,
            state_sync_manifest_id: cfg
                .storage
                .state_sync_manifest_id
                .as_deref()
                .and_then(decode_hex32),
            snapshot_every: cfg.storage.snapshot_every,
            min_free_gib: cfg.storage.min_free_gib,
            skip_upgrades: cfg.upgrades.unsafe_skip.clone(),
            test_upgrades: cfg.upgrades.giga_test,
            release_names: cfg.upgrades.names_file.clone(),
            validator: v_flags,
            genesis: cfg.node.genesis.clone(),
            tick,
            mempool,
            served_mib,
            served_roads,
            served_disk_gib,
            receipts_mib: cfg.rpc.receipts_mib,
            node_key: cfg.node.node_key.clone(),
        }
    }
}

fn decode_hex32(s: &str) -> Option<[u8; 32]> {
    let raw = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    hex::decode(raw).ok()?.try_into().ok()
}

/// Refuses a `--restore` path that is not a chapter 04 state-sync snapshot directory.
pub(super) fn check_restore_path(restore: Option<&Path>) -> std::result::Result<(), String> {
    match restore {
        Some(path) if !state_sync::is_snapshot_dir(path) => Err(format!(
            "{}: expected a chapter 04 state-sync snapshot directory (containing manifest.id)",
            path.display()
        )),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn restore_rejects_non_chapter04_paths() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("not-a-snapshot");
        fs::write(&file, b"").unwrap();
        assert!(check_restore_path(Some(&file)).is_err());
        assert!(check_restore_path(Some(Path::new("-"))).is_err());
        assert!(check_restore_path(Some(dir.path())).is_err());
        fs::write(dir.path().join("manifest.id"), b"").unwrap();
        assert!(check_restore_path(Some(dir.path())).is_ok());
        assert!(check_restore_path(None).is_ok());
    }
}
