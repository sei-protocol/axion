//! Command-line parsing and role defaults, before opening the node.
use super::{HISTORY, VALIDATOR_HISTORY};
use axion_pipeline::saves::SNAPSHOT_EVERY;
use axion_pipeline::state_sync;
use axion_storage::{store, Backend, Retention};

use crate::validator;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[cfg(test)]
mod tests;

const USAGE: &str = "usage: axion-follow <autobahn.json> --genesis FILE [--peer host:port] [--first-road N] \
                     [--data DIR [--min-free-gib N]] [--metrics host:port [--cpu-profile]] \
                     [--store redb|changelog] [--role validator|rpc|archive] [--history ROADS|all|none] [--rpc host:port [--receipts-mib N]] [--forward URL] [--sequential] \
                     [--import DUMP --app-hash HEX | --restore SNAPSHOT|- [--app-hash HEX]] [--upgrades FILE] \
                     [--snapshots DIR] [--state-sync-snapshots DIR] [--snapshot-every ROADS] [--unsafe-skip-upgrades H[,H...]] \
                     [--giga-test-upgrades] [--node-key FILE] [--validator-key FILE --validator-listen host:port \
                     --validator-addr host:port --evm-rpc URL \
                     [--tick-ms MS] [--mempool-txs N] [--served-mib N] [--served-roads N] [--served-disk-gib N]]\n\n\
                     --upgrades FILE replaces the built-in upgrade names with those in FILE, one per line or \
                     comma-separated. Axion applies each as an upgrade that changes nothing it executes, so list only \
                     such upgrades. --cpu-profile answers CPU profiles to \
                     callers on a loopback address, so a proxy on the same host that forwards to 127.0.0.1 must \
                     not forward /debug/pprof/profile. Build with RUSTFLAGS=\"-C force-frame-pointers=yes\" \
                     cargo build --profile profiling for full frame-pointer stacks.";

/// A flag's value, which must be a number above 0.
fn positive<T: std::str::FromStr + PartialOrd + Default>(
    value: &str,
) -> std::result::Result<T, &'static str> {
    value
        .parse()
        .ok()
        .filter(|n| *n > T::default())
        .ok_or("takes a number above 0")
}

/// What is wrong with the command line, then how to use it.
fn usage(why: impl std::fmt::Display) -> String {
    format!("{why}\n{USAGE}")
}

/// The responsibility `--role` gives a node, which sets and checks its flags.
#[derive(Clone, Copy)]
pub(super) enum Role {
    Validator,
    Rpc,
    Archive,
}

impl Role {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "validator" => Some(Self::Validator),
            "rpc" => Some(Self::Rpc),
            "archive" => Some(Self::Archive),
            _ => None,
        }
    }

    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Validator => "validator",
            Self::Rpc => "rpc",
            Self::Archive => "archive",
        }
    }

    /// The roads of history the role keeps given `--history`, or why the
    /// other flags do not fit it.
    fn history(
        self,
        history: Option<u64>,
        member: bool,
        forward: bool,
    ) -> std::result::Result<Option<u64>, String> {
        match self {
            Self::Validator if !member => Err("--role validator needs the validator flags".into()),
            Self::Validator if forward => Err("--role validator takes no --forward".into()),
            Self::Validator => match history.unwrap_or(VALIDATOR_HISTORY) {
                roads if roads <= store::UNMERGED_ROADS => Ok(Some(roads)),
                _ => Err(format!(
                    "--role validator keeps at most {} roads of --history",
                    store::UNMERGED_ROADS
                )),
            },
            _ if member => Err("--role rpc and archive take no validator flags".into()),
            Self::Rpc if history == Some(0) => Err("--role rpc keeps history".into()),
            Self::Rpc => Ok(history),
            Self::Archive => match history {
                None | Some(u64::MAX) => Ok(Some(u64::MAX)),
                Some(_) => Err("--role archive keeps --history all".into()),
            },
        }
    }
}

/// The roads `--history` keeps: a positive count, every road for `all`, or 0
/// for `none`, which starts no recorder.
fn history_roads(value: &str) -> Option<u64> {
    match value {
        "all" => Some(u64::MAX),
        "none" => Some(0),
        roads => roads.parse().ok().filter(|&n| n > 0),
    }
}

/// The follower's command line, checked, before reading any file it names.
pub(super) struct Flags {
    pub(super) config: String,
    pub(super) peer: Option<String>,
    pub(super) first_road: u64,
    pub(super) data: Option<PathBuf>,
    pub(super) metrics: Option<String>,
    pub(super) cpu_profile: bool,
    pub(super) sequential: bool,
    pub(super) rpc_addr: Option<SocketAddr>,
    pub(super) forward: Option<String>,
    pub(super) backend: Backend,
    pub(super) dump: Option<PathBuf>,
    pub(super) app_hash: Option<[u8; 32]>,
    /// The history to keep. Only an explicit `--history` drops older roads
    /// found on opening; any default, including a role's, refuses them.
    pub(super) retention: Retention,
    pub(super) role: Option<Role>,
    /// Whether `--role` makes the node serve only the RPC, with no
    /// consensus for its recorder to keep below.
    pub(super) serving: bool,
    pub(super) restore: Option<PathBuf>,
    pub(super) snapshots: Option<PathBuf>,
    pub(super) state_sync_snapshots: Option<PathBuf>,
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

/// The flags that make the follower a committee member.
pub(super) struct ValidatorFlags {
    pub(super) key: PathBuf,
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
            config: String::new(),
            peer: cfg.p2p.peer.clone(),
            first_road: cfg.node.first_road,
            data: cfg.node.data.clone(),
            metrics: cfg.metrics.listen.clone(),
            cpu_profile: cfg.metrics.cpu_profile,
            sequential: cfg.node.sequential,
            rpc_addr: cfg.rpc.listen,
            forward: cfg.rpc.forward.clone(),
            backend: cfg.storage.store.into(),
            dump: None,
            app_hash: None,
            retention: cfg.storage.retention(),
            role,
            serving,
            restore: None,
            snapshots: cfg.storage.snapshots_dir.clone(),
            state_sync_snapshots: cfg.storage.state_sync_dir.clone(),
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

/// Parses the command line after the program name, refusing unknown flags,
/// bad values and flags that need or exclude others.
pub(super) fn parse(args: impl IntoIterator<Item = String>) -> std::result::Result<Flags, String> {
    let mut args = args.into_iter();
    let config = args
        .next()
        .ok_or_else(|| usage("missing <autobahn.json>"))?;
    let (mut peer, mut first_road, mut data, mut metrics, mut sequential) =
        (None, 1, None, None, false);
    let (mut rpc_addr, mut forward): (Option<SocketAddr>, Option<String>) = (None, None);
    let mut backend = Backend::Redb;
    let (mut dump, mut app_hash, mut history, mut role) = (None, None, None, None);
    let mut restore: Option<PathBuf> = None;
    let mut snapshots: Option<PathBuf> = None;
    let mut state_sync_snapshots: Option<PathBuf> = None;
    let mut snapshot_every: Option<u64> = None;
    let mut min_free_gib = None;
    let (mut skip_upgrades, mut test_upgrades) = (Vec::new(), false);
    let mut release_names = None;
    let (mut v_key, mut v_listen, mut v_addr, mut evm_rpc, mut genesis) =
        (None, None, None, None, None);
    let (mut tick, mut mempool) = (validator::TICK, validator::MEMPOOL);
    let mut cpu_profile = false;
    let mut served_mib = validator::SERVED_MIB;
    let mut served_roads = validator::SERVED_ROADS;
    let mut served_disk_gib = validator::SERVED_DISK_GIB;
    let mut receipts_mib = axion_rpc::RECEIPTS_MIB;
    let mut node_key = None;
    while let Some(arg) = args.next() {
        let mut value = || {
            args.next()
                .ok_or_else(|| usage(format!("{arg} takes a value")))
        };
        let bad = |why: &str| usage(format!("{arg} {why}"));
        match arg.as_str() {
            "--peer" => peer = Some(value()?),
            "--first-road" => {
                first_road = positive(&value()?).map_err(bad)?;
            }
            "--data" => data = Some(PathBuf::from(value()?)),
            "--metrics" => metrics = Some(value()?),
            "--store" => {
                backend = Backend::parse(&value()?).ok_or_else(|| bad("takes redb or changelog"))?
            }
            "--history" => {
                history = Some(
                    history_roads(&value()?)
                        .ok_or_else(|| bad("takes a number above 0, all or none"))?,
                )
            }
            "--role" => {
                role = Some(
                    Role::parse(&value()?).ok_or_else(|| bad("takes validator, rpc or archive"))?,
                )
            }
            "--rpc" => rpc_addr = Some(value()?.parse().map_err(|_| bad("takes host:port"))?),
            "--forward" => forward = Some(value()?),
            "--sequential" => sequential = true,
            "--cpu-profile" => cpu_profile = true,
            "--upgrades" => release_names = Some(PathBuf::from(value()?)),
            "--unsafe-skip-upgrades" => {
                let heights: std::result::Result<Vec<u64>, _> =
                    value()?.split(',').map(str::parse).collect();
                skip_upgrades = heights.map_err(|_| bad("takes heights separated by commas"))?;
            }
            "--giga-test-upgrades" => test_upgrades = true,
            "--import" => dump = Some(PathBuf::from(value()?)),
            "--restore" => restore = Some(PathBuf::from(value()?)),
            "--snapshots" => snapshots = Some(PathBuf::from(value()?)),
            "--state-sync-snapshots" => state_sync_snapshots = Some(PathBuf::from(value()?)),
            "--snapshot-every" => snapshot_every = Some(positive(&value()?).map_err(bad)?),
            "--min-free-gib" => {
                let gib = value()?
                    .parse()
                    .map_err(|_| bad("takes a whole number of GiB"))?;
                min_free_gib = Some(gib)
            }
            "--app-hash" => {
                let hash = hex::decode(value()?).ok().and_then(|h| h.try_into().ok());
                app_hash = Some(hash.ok_or_else(|| bad("takes 32 bytes in hex"))?);
            }
            "--node-key" => node_key = Some(PathBuf::from(value()?)),
            "--validator-key" => v_key = Some(PathBuf::from(value()?)),
            "--validator-listen" => v_listen = Some(value()?),
            "--validator-addr" => v_addr = Some(value()?),
            "--evm-rpc" => evm_rpc = Some(value()?),
            "--genesis" => genesis = Some(PathBuf::from(value()?)),
            "--tick-ms" => tick = Duration::from_millis(positive(&value()?).map_err(bad)?),
            "--mempool-txs" => mempool = positive(&value()?).map_err(bad)?,
            "--served-mib" => served_mib = positive(&value()?).map_err(bad)?,
            "--served-roads" => served_roads = positive(&value()?).map_err(bad)?,
            "--served-disk-gib" => served_disk_gib = positive(&value()?).map_err(bad)?,
            "--receipts-mib" => receipts_mib = positive(&value()?).map_err(bad)?,
            _ => return Err(usage(format!("unknown flag {arg}"))),
        }
    }
    let genesis = genesis.ok_or_else(|| usage("--genesis is required"))?;
    let validator = match (v_key, v_listen, v_addr, evm_rpc) {
        (Some(key), Some(listen), Some(addr), Some(evm_rpc)) if data.is_some() => {
            Some(ValidatorFlags {
                key,
                listen,
                addr,
                evm_rpc,
            })
        }
        (None, None, None, None) => None,
        _ => {
            return Err(usage(
                "--validator-key, --validator-listen, --validator-addr and --evm-rpc \
                 go together, with --data",
            ))
        }
    };
    let explicit_history = history.is_some();
    if let Some(role) = role {
        if data.is_none() {
            return Err(usage("--role needs --data"));
        }
        history = role
            .history(history, validator.is_some(), forward.is_some())
            .map_err(usage)?;
    }
    let conflict = if dump.is_some() && app_hash.is_none()
        || app_hash.is_some() && dump.is_none() && restore.is_none()
    {
        Some("--import and --app-hash go together")
    } else if (dump.is_some() || restore.is_some()) && data.is_none() {
        Some("--import and --restore need --data")
    } else if dump.is_some() && restore.is_some() {
        Some("--import and --restore exclude each other")
    } else if snapshots.is_some() && data.is_none() {
        Some("--snapshots needs --data")
    } else if state_sync_snapshots.is_some() && data.is_none() {
        Some("--state-sync-snapshots needs --data")
    } else if min_free_gib.is_some() && data.is_none() {
        Some("--min-free-gib needs --data")
    } else if history.is_some() && data.is_none() {
        Some("--history needs --data")
    } else if cpu_profile && metrics.is_none() {
        Some("--cpu-profile needs --metrics")
    } else if snapshots.is_some() && matches!(backend, Backend::Changelog) {
        Some("--snapshots needs --store redb")
    } else if state_sync_snapshots.is_some() && matches!(backend, Backend::Changelog) {
        Some("--state-sync-snapshots needs --store redb")
    } else {
        None
    };
    let snapshot_every = snapshot_every.unwrap_or_else(|| {
        if state_sync_snapshots.is_some() && snapshots.is_none() {
            axion_state_sync::SNAPSHOT_INTERVAL
        } else {
            SNAPSHOT_EVERY
        }
    });
    if let Some(conflict) = conflict {
        return Err(usage(conflict));
    }
    Ok(Flags {
        config,
        peer,
        first_road,
        data,
        metrics,
        cpu_profile,
        sequential,
        rpc_addr,
        forward,
        backend,
        dump,
        app_hash,
        role,
        serving: matches!(role, Some(Role::Rpc | Role::Archive)),
        retention: Retention {
            roads: history.unwrap_or(HISTORY),
            prune: explicit_history,
        },
        restore,
        snapshots,
        state_sync_snapshots,
        snapshot_every,
        min_free_gib,
        skip_upgrades,
        test_upgrades,
        release_names,
        validator,
        genesis,
        tick,
        mempool,
        served_mib,
        served_roads,
        served_disk_gib,
        receipts_mib,
        node_key,
    })
}

/// Refuses an `--app-hash` that a `--restore` would not check: only a state
/// sync snapshot directory is restored against it.
pub(super) fn check_restore_pin(
    restore: Option<&Path>,
    pinned: bool,
) -> std::result::Result<(), String> {
    match restore {
        Some(path) if pinned && !state_sync::is_snapshot_dir(path) => Err(usage(
            "--restore with --app-hash needs a state sync snapshot directory",
        )),
        _ => Ok(()),
    }
}
