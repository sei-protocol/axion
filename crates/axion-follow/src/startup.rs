//! Both roles execute the same roads. Only a committee member also runs consensus.
//!
//! | Cursor | Owner | Meaning at restart |
//! | --- | --- | --- |
//! | Executed | `Chain::next` | Exclusive; live execution can advance during a save. |
//! | Saved | Application store | Resume at saved `next`, one past the durable state. |
//! | Checked | AppHash tracker | Inclusive; a save can lower it if served AppQCs are not synced. |
//! | Committed | Validator CommitQC log | Resume after the last persisted CommitQC; restore votes separately. |
use std::io::Read;
#[cfg(feature = "pq")]
use std::io::Result;
use std::path::Path;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use std::{env, fs};

use alloy_primitives::U256;
use axion_admission::{Published, Routes, SenderRecovery};
use axion_blockstm::BlockStm;
use axion_engine::Sequential;
use axion_executor::FlatState;
use axion_giga::autobahn::Alloc;
use axion_giga::block::{Network, Tip};
use axion_giga::governance;
use axion_p2p::follow::Genesis;
use axion_p2p::tls;
use axion_pipeline::app_hash::{AppHashTracker, KEEP};
use axion_pipeline::chain::Chain;
use axion_pipeline::decoding::SavedRows;
use axion_pipeline::epochs::{Ahead, Registry};
#[cfg(feature = "pq")]
use axion_pipeline::failure::invalid;
use axion_pipeline::following::{follow_peers, Peer};
use axion_pipeline::genesis::{
    self, check_alloc_resume, check_alloc_start, epoch_params, fingerprint, Genesis as GenesisFile,
};
use axion_pipeline::keys::{h_batch, load, seed};
use axion_pipeline::metrics::{self, METRICS};
use axion_pipeline::pools::{recoverer, sealer};
#[cfg(target_os = "linux")]
use axion_pipeline::profile;
use axion_pipeline::recorder::Recorder;
use axion_pipeline::saves::{
    after_saving, save_for_stop, stop_outcome, SaveState, STOP_SAVE_WITHIN,
};
use axion_pipeline::snapshot::{self, OpenOnRead};
use axion_pipeline::{state_sync, HISTORY, VALIDATOR_HISTORY};
use axion_rpc::Rpc;
use axion_storage::{self as storage, disk, import, Store};
use tokio::task::{JoinHandle, JoinSet};
use tracing::info;
#[cfg(all(target_os = "linux", not(frame_pointers)))]
use tracing::warn;

use crate::validator;
use axion_giga::autobahn::evm_genesis;
use cli::{Flags, Role};
use tokio::net::TcpListener;
use tokio::signal::unix::{signal, SignalKind};

mod cli;

pub(super) async fn run() -> std::result::Result<(), String> {
    let flags = parse_flags()?;
    let Config {
        flags,
        chain,
        validator,
        peers,
    } = read_config(flags)?;
    run_with_config(flags, chain, validator, peers, false).await
}

pub(crate) async fn run_resolved(
    cfg: &crate::config::ResolvedConfig,
) -> std::result::Result<(), String> {
    let Config {
        flags,
        chain,
        validator,
        peers,
    } = read_native_config(cfg)?;
    run_with_config(flags, chain, validator, peers, true).await
}

async fn run_with_config(
    flags: Flags,
    chain: ChainConfig,
    validator: Option<validator::Options>,
    peers: Vec<Peer>,
    pem_keys: bool,
) -> std::result::Result<(), String> {
    let chain = open_chain(&flags, chain, validator.is_some())?;
    let seed = match &flags.node_key {
        Some(path) if pem_keys => axion_validator::key::load_pem(path),
        Some(path) => axion_validator::key::load_node(path),
        None => seed(flags.data.as_deref()),
    }
    .map_err(|e| format!("node key: {e}"))?;

    let services = start_services(chain, &flags, validator, &peers, seed).await?;
    run_until_stopped(services, &peers, &seed, flags.data.as_deref()).await
}

fn parse_flags() -> std::result::Result<Flags, String> {
    // Refuses an unknown `AXION_TRANSPORT` or `AXION_TLS_SIG_ALG` before anything starts.
    tls::enabled();
    tls::sig_alg();
    cli::parse(env::args().skip(1))
}

struct Config {
    flags: Flags,
    chain: ChainConfig,
    validator: Option<validator::Options>,
    peers: Vec<Peer>,
}

struct ChainConfig {
    network: Network,
    genesis: Genesis,
    expected: import::ChainParams,
    routes: Routes,
    alloc: Arc<Alloc>,
    snapshot_chain_id: Option<String>,
    genesis_time_secs: Option<u64>,
}

#[cfg(feature = "pq")]
fn hot_certificates(
    cfg: &crate::config::ResolvedConfig,
) -> std::result::Result<Vec<Vec<u8>>, String> {
    let mut certs = Vec::new();
    if let Some(pq) = &cfg.pq {
        for cert in pq.hot_certs.values().flatten() {
            certs.push(hex::decode(cert).map_err(|e| format!("pq.hot_certs hex decode: {e}"))?);
        }
        if let Some(dir) = &pq.hot_certs_dir {
            let from_dir = axion_pipeline::keys::load_hot_certs_dir(dir)
                .map_err(|e| format!("{}: {e}", dir.display()))?;
            certs.extend(from_dir);
        }
    }
    Ok(certs)
}

/// Check the local signer against genesis without installing keys or opening a store.
#[cfg(feature = "pq")]
pub(crate) fn check_signer(
    cfg: &crate::config::ResolvedConfig,
) -> std::result::Result<Vec<axion_pq::hot::Scheme>, String> {
    let validator = cfg
        .validator
        .as_ref()
        .ok_or("--check-signer requires [validator] configuration")?;
    let genesis = axion_giga::genesis::Genesis::from_path(&cfg.node.genesis)?;
    let seed = axion_validator::key::load_pem(&validator.key)
        .map_err(|e| format!("{}: {e}", validator.key.display()))?;
    let identity = axion_p2p::ed25519::public(&seed);
    if !genesis
        .validators
        .iter()
        .any(|v| v.validator_key == identity)
    {
        return Err(format!(
            "validator {} is not in the genesis committee",
            hex::encode(identity)
        ));
    }
    let hot = axion_pipeline::keys::resolve_hot_keys(&genesis, &hot_certificates(cfg)?)
        .map_err(|e| format!("{}: {e}", cfg.node.genesis.display()))?
        .ok_or("--check-signer requires PQ consensus in genesis")?;
    hot.check_signer(&seed).map_err(|scheme| {
        format!("validator key does not match certified PQ hot key for {scheme:?}")
    })?;
    Ok(hot.schedule().required().collect())
}

fn read_native_config(cfg: &crate::config::ResolvedConfig) -> std::result::Result<Config, String> {
    let mut flags = Flags::from_resolved(cfg);
    let genesis_path = &flags.genesis;
    let first_road = flags.first_road;
    let _ = METRICS.duty.set(metrics::Duty {
        role: flags.role.map_or("none", Role::name),
        history: if flags.data.is_some() {
            flags.retention.roads
        } else {
            0
        },
    });
    #[cfg(target_os = "linux")]
    if flags.cpu_profile {
        #[cfg(not(frame_pointers))]
        warn!(
            "--cpu-profile on a build without frame pointers: stacks may be cut short or wrong; \
             build with RUSTFLAGS=\"-C force-frame-pointers=yes\" and \
             CFLAGS=-fno-omit-frame-pointer, see README"
        );
        profile::check_temp_dir(&std::env::temp_dir())?;
    }

    let native = axion_giga::genesis::Genesis::from_path(genesis_path)?;
    #[cfg(feature = "pq")]
    axion_pipeline::keys::install_hot_keys_from_genesis(&native, &hot_certificates(cfg)?)
        .map_err(|e| format!("{}: {e}", genesis_path.display()))?;

    let names = flags
        .release_names
        .as_ref()
        .map(|file| fs::read_to_string(file).map_err(|e| format!("{}: {e}", file.display())))
        .transpose()?;
    let (network, committee, alloc) = axion_pipeline::genesis::network_from_genesis(
        &native,
        first_road,
        names.as_deref().unwrap_or(governance::RELEASE_NAMES),
        std::mem::take(&mut flags.skip_upgrades),
        flags.test_upgrades,
    )
    .map_err(|e| format!("{}: {e}", genesis_path.display()))?;

    let mut peers = Vec::with_capacity(cfg.p2p.peers.len());
    let mut routes = Routes::new();
    for p in &cfg.p2p.peers {
        let mut validator_key = [0u8; 32];
        hex::decode_to_slice(&p.validator_key, &mut validator_key)
            .map_err(|e| format!("p2p.peers validator_key: {e}"))?;
        let mut node_key = [0u8; 32];
        hex::decode_to_slice(&p.node_key, &mut node_key)
            .map_err(|e| format!("p2p.peers node_key: {e}"))?;
        if let Some(url) = &p.evm_rpc {
            routes.insert(validator_key, url.clone());
        }
        let tls_rpk = p
            .tls_rpk
            .as_deref()
            .map(|h| hex::decode(h).map_err(|e| format!("p2p.peers tls_rpk: {e}")))
            .transpose()?;
        peers.push(Peer {
            validator_key,
            node_key,
            address: p.address.clone(),
            tls_rpk,
        });
    }
    if let Some(address) = &flags.peer {
        peers.retain(|p| &p.address == address);
        if peers.is_empty() {
            return Err(format!("{address} is not in p2p.peers"));
        }
    }

    let params = native.epoch;
    let validator = flags.validator.take().map(|v| validator::Options {
        key: v.key,
        listen: v.listen,
        addr: v.addr,
        evm_rpc: v.evm_rpc,
        genesis: genesis_path.clone(),
        params,
        lane_votes_to_owner: false,
        tick: flags.tick,
        mempool: flags.mempool,
        served_mib: flags.served_mib,
        served_roads: flags.served_roads,
        served_disk_gib: flags.served_disk_gib,
        pem_keys: true,
        genesis_time: Some(axion_p2p::autobahn::Timestamp {
            seconds: Some(native.genesis_time.seconds),
            nanos: Some(native.genesis_time.nanos as i32),
        }),
    });

    let snapshot_chain_id = flags.snapshots.as_ref().map(|_| native.chain_id.clone());
    let genesis = Genesis {
        committee,
        first_road,
        length: params.epoch_length,
    };

    Ok(Config {
        flags,
        peers,
        validator,
        chain: ChainConfig {
            network,
            genesis,
            routes,
            alloc,
            snapshot_chain_id,
            genesis_time_secs: Some(native.genesis_time.seconds.max(0) as u64),
            expected: import::ChainParams {
                gas_limit: native.block_gas_limit,
                first_road,
                params,
            },
        },
    })
}

/// Summary of a completed offline `axion snapshot restore` or `axion snapshot import`.
pub(crate) struct RestoredSummary {
    pub next_road: u64,
    pub checked_road: u64,
    pub app_hash: [u8; 32],
    pub imported_app_hash: Option<[u8; 32]>,
}

/// Restores a snapshot (`restore = Some(path)`) or imports a FlatKV dump
/// (`dump = Some(path)`) into `cfg.node.data` using the native genesis and
/// storage backend from `cfg`, then closes the store cleanly without starting
/// consensus or RPC services.
pub(crate) fn restore_or_import_native(
    cfg: &crate::config::ResolvedConfig,
    restore: Option<std::path::PathBuf>,
    dump: Option<std::path::PathBuf>,
    app_hash: Option<[u8; 32]>,
) -> std::result::Result<RestoredSummary, String> {
    if restore.is_some() && dump.is_some() {
        return Err("cannot pass both restore and dump".into());
    }
    cli::check_restore_pin(restore.as_deref(), app_hash.is_some())?;
    let mut config = read_native_config(cfg)?;
    config.flags.restore = restore;
    config.flags.dump = dump;
    config.flags.app_hash = app_hash;
    config.flags.snapshots = None;
    config.flags.state_sync_snapshots = None;
    let dir = config
        .flags
        .data
        .clone()
        .ok_or_else(|| "a data directory is required for restore/import".to_owned())?;
    if store_has_existing_tip(&dir, config.flags.backend)? {
        return Err(format!(
            "{}: data directory already contains saved state; clear it before restoring or importing",
            dir.display()
        ));
    }
    let chain = open_chain(&config.flags, config.chain, false)?;
    let store = chain
        .store
        .as_ref()
        .ok_or_else(|| format!("{}: store was not opened", dir.display()))?;
    let imported_app_hash = store
        .imported()
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    Ok(RestoredSummary {
        next_road: chain.next,
        checked_road: chain.hashes.checked,
        app_hash: chain.tip.app_hash,
        imported_app_hash,
    })
}

fn store_has_existing_tip(
    dir: &Path,
    backend: axion_storage::Backend,
) -> std::result::Result<bool, String> {
    let has_store = dir.join("state.redb").is_file() || dir.join("state").is_dir();
    if !has_store {
        return Ok(false);
    }
    let store = backend
        .open(dir, axion_storage::Retention::ALL)
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    store
        .has_tip()
        .map_err(|e| format!("{}: {e}", dir.display()))
}

fn read_config(mut flags: Flags) -> std::result::Result<Config, String> {
    let genesis = &flags.genesis;
    let config = &flags.config;
    let first_road = flags.first_road;
    let _ = METRICS.duty.set(metrics::Duty {
        role: flags.role.map_or("none", Role::name),
        history: if flags.data.is_some() {
            flags.retention.roads
        } else {
            0
        },
    });
    #[cfg(target_os = "linux")]
    if flags.cpu_profile {
        #[cfg(not(frame_pointers))]
        warn!(
            "--cpu-profile on a build without frame pointers: stacks may be cut short or wrong; \
             build with RUSTFLAGS=\"-C force-frame-pointers=yes\" and \
             CFLAGS=-fno-omit-frame-pointer, see README"
        );
        profile::check_temp_dir(&std::env::temp_dir())?;
    }
    let GenesisFile {
        gas_limit,
        initial_height,
        autobahn,
    } = GenesisFile::read(genesis).map_err(|e| format!("{}: {e}", genesis.display()))?;
    let params = autobahn.epoch;
    let validator = flags.validator.take().map(|v| validator::Options {
        key: v.key,
        listen: v.listen,
        addr: v.addr,
        evm_rpc: v.evm_rpc,
        genesis: genesis.clone(),
        params,
        lane_votes_to_owner: autobahn.lane_votes_to_owner,
        tick: flags.tick,
        mempool: flags.mempool,
        served_mib: flags.served_mib,
        served_roads: flags.served_roads,
        served_disk_gib: flags.served_disk_gib,
        pem_keys: false,
        genesis_time: None,
    });
    let autobahn = fs::read(config).map_err(|e| format!("{config}: {e}"))?;
    let (chain_id, alloc) =
        evm_genesis(&autobahn, initial_height).map_err(|e| format!("{config}: {e}"))?;
    let (committee, mut peers, routes) =
        load(&autobahn, chain_id).map_err(|e| format!("{config}: {e}"))?;
    if let Some(address) = &flags.peer {
        peers.retain(|p| &p.address == address);
        if peers.is_empty() {
            return Err(format!("{address} is not a validator in {config}"));
        }
    }
    let snapshot_chain_id = flags
        .snapshots
        .as_ref()
        .map(|_| genesis::chain_id(genesis))
        .transpose()
        .map_err(|e| format!("{}: {e}", genesis.display()))?;
    cli::check_restore_pin(flags.restore.as_deref(), flags.app_hash.is_some())?;
    let genesis_time_secs = if flags
        .restore
        .as_deref()
        .is_some_and(state_sync::is_snapshot_dir)
        && flags.app_hash.is_none()
    {
        let t =
            validator::genesis_time(genesis).map_err(|e| format!("{}: {e}", genesis.display()))?;
        Some(t.seconds.and_then(|s| u64::try_from(s).ok()).unwrap_or(0))
    } else {
        None
    };
    let mut network = Network::giga_testnet_0(gas_limit);
    let alloc = alloc.ok_or_else(|| format!("{config}: sets no evm_alloc"))?;
    #[cfg(feature = "pq")]
    check_pq_genesis(&alloc, axion_p2p::hot::enabled()).map_err(|e| format!("{config}: {e}"))?;
    #[cfg(not(feature = "pq"))]
    check_classical_genesis(&alloc)?;
    network.evm.chain_id = chain_id;
    network.evm.h_batch = h_batch(&autobahn).map_err(|e| format!("{config}: {e}"))?;
    network.initial_height = Some(initial_height);
    let alloc = Arc::new(alloc);
    network.alloc = Some(alloc.clone());
    network.missing_account_balance = None;
    network.governance = {
        let names = flags
            .release_names
            .as_ref()
            .map(|file| fs::read_to_string(file).map_err(|e| format!("{}: {e}", file.display())))
            .transpose()?;
        governance::from_autobahn(
            &autobahn,
            names.as_deref().unwrap_or(governance::RELEASE_NAMES),
            std::mem::take(&mut flags.skip_upgrades),
            flags.test_upgrades,
        )
        .map_err(|e| format!("{config}: {e}"))?
        .map(|governance| {
            #[cfg(feature = "pq")]
            let governance = if axion_p2p::hot::enabled() {
                governance.without_validator_creation()
            } else {
                governance
            };
            Arc::new(governance)
        })
    };
    network.epochs = Some(Arc::new(epoch_params(first_road, params, &committee)));
    let genesis = Genesis {
        committee,
        first_road,
        length: params.epoch_length,
    };

    Ok(Config {
        flags,
        peers,
        validator,
        chain: ChainConfig {
            network,
            genesis,
            routes,
            alloc,
            snapshot_chain_id,
            genesis_time_secs,
            expected: import::ChainParams {
                gas_limit,
                first_road,
                params,
            },
        },
    })
}

fn registry_slot(alloc: &Alloc) -> impl Fn(U256) -> U256 + '_ {
    let registry = alloc
        .accounts
        .iter()
        .find(|(address, _)| *address == axion_executor::REGISTRY)
        .map(|(_, account)| &account.storage[..])
        .unwrap_or_default();
    move |slot| {
        registry
            .binary_search_by_key(&slot, |&(key, _)| key)
            .map_or(U256::ZERO, |index| registry[index].1)
    }
}

#[cfg(not(feature = "pq"))]
pub(crate) fn check_classical_genesis(alloc: &Alloc) -> std::result::Result<(), String> {
    let slot = registry_slot(alloc);
    let params = axion_executor::RegistryParameterWords::read(|key| {
        Ok::<_, std::convert::Infallible>(slot(key))
    })
    .unwrap();
    if params.active() {
        return Err("SIP-5 genesis requires --features pq".into());
    }
    Ok(())
}

#[cfg(feature = "pq")]
pub(crate) fn check_pq_genesis(alloc: &Alloc, pq_committee: bool) -> Result<()> {
    use axion_pq_auth::state::Params;

    let slot = registry_slot(alloc);
    let params = Params::read(|key| -> Result<_> { Ok(slot(key)) })?;
    match (params != Params::inactive(), pq_committee) {
        (true, false) => Err(invalid("Axion PQ genesis requires a PQ committee")),
        (false, true) => Err(invalid("Axion PQ genesis requires registry parameters")),
        _ => Ok(()),
    }
}

fn open_chain(
    flags: &Flags,
    config: ChainConfig,
    member: bool,
) -> std::result::Result<Chain, String> {
    let ChainConfig {
        network,
        genesis,
        routes,
        alloc,
        snapshot_chain_id,
        genesis_time_secs,
        expected,
    } = config;
    let import::ChainParams {
        first_road, params, ..
    } = expected;
    let followed = fingerprint(&genesis.committee, first_road, &network);
    let recoverer = recoverer(member)?;
    let mut hashes = AppHashTracker::default();
    hashes.checked = first_road - 1;
    let mut saves = SaveState::default();
    saves.saved = first_road - 1;
    saves.checked = first_road - 1;
    let mut chain = Chain {
        engine: if flags.sequential {
            Box::new(Sequential)
        } else {
            Box::new(BlockStm::default())
        },
        network,
        epochs: Registry::with_params(genesis.clone(), params, None).map_err(|e| e.to_string())?,
        state: FlatState::new(),
        tip: Tip::default(),
        head: None,
        head_gas_limited: std::collections::HashSet::new(),
        next: first_road,
        started: first_road,
        hashes,
        store: None,
        recorder: None,
        recent_roads: Arc::default(),
        saves,
        save_before_halt: false,
        history: flags.retention.roads,
        validator: None,
        routes: Arc::new(routes),
        published: Published::new(),
        senders: Arc::default(),
        snapshots: None,
        state_sync: None,
        sealer: sealer()?,
        recovering: SenderRecovery::new(recoverer.clone()),
        recoverer,
        saved_rows: SavedRows::default(),
    };

    let resumed = if let Some(dir) = &flags.data {
        let epoch_length = params.epoch_length;
        let snapshot_every = flags.snapshot_every;
        let at = |e: &dyn std::fmt::Display| format!("{}: {e}", dir.display());
        fs::create_dir_all(dir).map_err(|e| at(&e))?;
        disk::watch(
            dir.clone(),
            flags.snapshots.clone(),
            flags
                .min_free_gib
                .unwrap_or(disk::MIN_FREE_GIB)
                .saturating_mul(1 << 30),
        );
        let (store, fresh) = open_store(&chain, flags, dir, expected, &followed, genesis_time_secs)
            .map_err(|e| at(&e))?;
        store
            .check_committee(&followed, fresh)
            .map_err(|e| at(&e))?;
        chain.epochs = Registry::with_params(genesis, params, Some(dir)).map_err(|e| at(&e))?;
        let resumed = chain.resume(&*store).map_err(|e| at(&e))?;
        #[cfg(not(feature = "pq"))]
        axion_executor::require_classical_state(chain.state.view()).map_err(|e| e.to_string())?;
        chain.saved_rows = Arc::new(Mutex::new(chain.state.base().cloned()));
        chain.record_epochs().map_err(|e| at(&e))?;
        chain.saves.checked = chain.hashes.checked;
        chain
            .epochs
            .check(chain.hashes.checked + 1)
            .map_err(|e| at(&e))?;
        chain
            .epochs
            .reach(chain.next - 1, chain.hashes.checked + 1)
            .map_err(|e| at(&e))?;
        if let Some((dir, chain_id)) = flags.snapshots.as_ref().zip(snapshot_chain_id) {
            let producer = snapshot::Producer::new(
                dir.clone(),
                chain_id,
                snapshot_every,
                (first_road, epoch_length),
            );
            chain.snapshots = Some(producer.map_err(|e| format!("{}: {e}", dir.display()))?);
        }
        if let Some(dir) = &flags.state_sync_snapshots {
            let producer =
                state_sync::Producer::new(dir.clone(), snapshot_every, (first_road, epoch_length));
            chain.state_sync = Some(producer.map_err(|e| format!("{}: {e}", dir.display()))?);
        }
        let store: Arc<dyn Store> = Arc::from(store);
        if chain.history > 0 {
            let recorder = Arc::new(Recorder::spawn(store.clone(), !flags.serving));
            let _ = METRICS.recorder.set(Arc::downgrade(&recorder));
            chain.recorder = Some(recorder);
        }
        chain.store = Some(store);
        resumed
    } else {
        false
    };
    if resumed {
        check_alloc_resume(&chain.state, &alloc, chain.next)?;
    } else {
        check_alloc_start(&alloc, chain.next)?;
    }
    Ok(chain)
}

/// Choose the restore source before opening the on-disk epoch registry.
/// A snapshot may have to prove its epochs starting from genesis.
fn open_store(
    chain: &Chain,
    flags: &Flags,
    dir: &Path,
    expected: import::ChainParams,
    followed: &[u8],
    genesis_time_secs: Option<u64>,
) -> storage::Result<(Box<dyn Store>, bool)> {
    let backend = flags.backend;
    let retention = flags.retention;
    let app_hash = flags.app_hash;
    let dump = flags.dump.as_deref().zip(app_hash);
    match &flags.restore {
        Some(chapter04_dir) if state_sync::is_snapshot_dir(chapter04_dir) => {
            // On fresh import, a genesis anchor verifies the proof before
            // chunks; a pin defers proof verification to the imported registry.
            let anchor = match app_hash {
                Some(h) => axion_state_sync::TrustAnchor::AppHash(h),
                None => axion_state_sync::TrustAnchor::EpochRegistry {
                    epochs: chain.epochs.snapshot_epochs(),
                    source: axion_state_sync::AnchorSource::Genesis {
                        genesis_time_secs: genesis_time_secs.unwrap_or(0),
                    },
                },
            };
            let now_secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            state_sync::open_dir(
                backend,
                dir,
                retention,
                chapter04_dir,
                &anchor,
                now_secs,
                chain.network.evm.chain_id,
                expected,
                followed,
                &axion_state_sync::Params::PROTOCOL,
            )
        }
        Some(archive) => {
            // The legacy zstd/tar proof uses the startup epoch registry.
            let source: Box<dyn Read> = if archive.as_os_str() == "-" {
                Box::new(std::io::stdin().lock())
            } else {
                Box::new(OpenOnRead {
                    path: archive.clone(),
                    file: None,
                })
            };
            let epochs = Ahead(&chain.epochs);
            snapshot::open(backend, dir, retention, source, &epochs, expected, followed)
        }
        None => import::open(backend, dir, retention, dump, expected, followed),
    }
}

struct Services {
    rpc: Arc<Rpc<Chain>>,
    member: Option<JoinHandle<String>>,
    actors: JoinSet<String>,
}

async fn start_services(
    mut chain: Chain,
    flags: &Flags,
    validator: Option<validator::Options>,
    peers: &[Peer],
    seed: [u8; 32],
) -> std::result::Result<Services, String> {
    // Re-vote for the restored, unchecked suffix before exposing the RPC.
    let mut member = None;
    if let (Some(opts), Some(dir)) = (&validator, &flags.data) {
        let epochs = Arc::new(chain.epochs.clone());
        let dir = dir.join("validator");
        let (node, running) = validator::start(opts, &dir, seed, epochs, chain.next, peers).await?;
        let _ = METRICS.validator.set(node.clone());
        chain.validator = Some(node);
        chain.vote_unchecked();
        member = Some(running);
    }
    METRICS.next_road.store(chain.next, Relaxed);
    METRICS.checked_road.store(chain.hashes.checked, Relaxed);
    // Tasks that run until the process stops; any of them ending stops it.
    let mut actors = JoinSet::new();
    let rpc = match &flags.forward {
        Some(url) => Rpc::forwarding(chain, url)?,
        None => Rpc::new(chain),
    };
    if let Some(addr) = &flags.metrics {
        let listener = TcpListener::bind(addr).await;
        let listener = listener.map_err(|e| format!("metrics on {addr}: {e}"))?;
        let rpc = rpc.clone();
        let serving = tokio::spawn(metrics::serve(
            listener,
            KEEP / 2,
            flags.cpu_profile,
            move |road| {
                rpc.chain()
                    .hashes
                    .computed
                    .get(&road)
                    .map(|computed| computed.app)
            },
        ));
        actors.spawn(ended("the metrics server", serving));
    }
    rpc.hold_receipts(flags.receipts_mib.saturating_mul(1 << 20));
    if let Some(addr) = flags.rpc_addr {
        let (addr, server) = axion_rpc::serve(rpc.clone(), addr)
            .await
            .map_err(|e| format!("rpc on {addr}: {e}"))?;
        info!(%addr, "serving rpc over http and ws");
        actors.spawn(async move {
            server.stopped().await;
            "the rpc server stopped".to_string()
        });
    }
    Ok(Services {
        rpc,
        member,
        actors,
    })
}

async fn run_until_stopped(
    services: Services,
    peers: &[Peer],
    seed: &[u8; 32],
    data: Option<&Path>,
) -> std::result::Result<(), String> {
    let Services {
        rpc,
        member,
        mut actors,
    } = services;
    let mut terminate = signal(SignalKind::terminate()).map_err(|e| format!("SIGTERM: {e}"))?;
    let following = follow_peers(&rpc, peers, seed, data);
    tokio::pin!(following);
    // Stopping between roads, once a running save is done, closes the
    // databases cleanly, so the next start need not check them.
    let member_stopped = async {
        match member {
            Some(running) => running.await.unwrap_or_else(|e| format!("validator: {e}")),
            None => std::future::pending().await,
        }
    };
    // A signal requests a final save. A failed service only drains outstanding work.
    let stopped = tokio::select! {
        halted = &mut following => return after_saving(&rpc, halted).await,
        why = member_stopped => Err(why),
        Some(why) = actors.join_next() => Err(why.unwrap_or_else(|e| e.to_string())),
        _ = terminate.recv() => Ok(()),
        _ = tokio::signal::ctrl_c() => Ok(()),
    };
    // A stop during the save before a halt lets the halt end the run, so
    // that it is still reported.
    if rpc.chain().save_before_halt {
        info!("stopping once the save before the halt is done");
        return after_saving(&rpc, following.await).await;
    }
    info!(road = rpc.chain().next, "stopping");
    let deadline = Instant::now() + STOP_SAVE_WITHIN;
    let done = save_for_stop(&rpc, stopped.is_ok(), deadline).await;
    stop_outcome(stopped, done)
}

/// Why `task`, named `name`, ended, when it should run until the process
/// stops.
pub(super) async fn ended(name: &str, task: JoinHandle<()>) -> String {
    match task.await {
        Ok(()) => format!("{name} stopped"),
        Err(e) if e.is_panic() => format!("{name} panicked"),
        Err(e) => format!("{name}: {e}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(feature = "pq"))]
    #[test]
    fn classical_genesis_requires_inactive_registry_parameters() {
        use axion_giga::autobahn::Account;

        let mut alloc = Alloc::from_balances(1, []);
        assert!(check_classical_genesis(&alloc).is_ok());
        for slot in [0, 1, 2, 3, 4, 5, 6, 7, 0x101, 0x108, 0x109, 0x10b, 0x10c] {
            alloc.accounts = vec![(
                axion_executor::REGISTRY,
                Account {
                    storage: vec![(U256::from(slot), U256::ONE)],
                    ..Default::default()
                },
            )];
            let active = matches!(slot, 3..=7 | 0x101 | 0x108 | 0x109 | 0x10b);
            assert_eq!(
                check_classical_genesis(&alloc).is_err(),
                active,
                "slot {slot}"
            );
        }
    }

    #[tokio::test]
    async fn an_ended_task_says_why() {
        assert_eq!(ended("x", tokio::spawn(async {})).await, "x stopped");
        let panicked = tokio::spawn(async { panic!("p") });
        assert_eq!(ended("x", panicked).await, "x panicked");
    }

    #[test]
    fn read_native_config_loads_genesis_pem_peers_and_offset_timestamp() {
        let dir = tempfile::tempdir().unwrap();
        let val_seed = [9u8; 32];
        let val_pub = hex::encode(axion_crypto::ed25519_pubkey_from_seed(&val_seed));
        let node_pub = hex::encode(axion_crypto::ed25519_pubkey_from_seed(&[10u8; 32]));
        let val_pem = dir.path().join("validator.pem");
        fs::write(&val_pem, axion_crypto::pem::encode_ed25519(&val_seed)).unwrap();
        let genesis_path = dir.path().join("genesis.json");
        fs::write(
            &genesis_path,
            format!(
                r#"{{
  "version": 1,
  "chain_id": "axion-native-1",
  "evm_chain_id": 713715,
  "genesis_time": "2026-01-01T02:00:00+02:00",
  "initial_height": 1,
  "block_gas_limit": 100000000,
  "epoch": {{ "max_gas": 25000000 }},
  "validators": [{{ "validator_key": "0x{val_pub}" }}],
  "evm_alloc": {{ "0x0000000000000000000000000000000000000001": {{ "balance": "0x1000" }} }}
}}"#
            ),
        )
        .unwrap();
        let toml_str = format!(
            r#"
[node]
role = "validator"
genesis = "{}"
data = "{}"

[p2p]
peer = "127.0.0.1:26656"

[[p2p.peers]]
validator_key = "{val_pub}"
node_key = "{node_pub}"
address = "127.0.0.1:26656"
evm_rpc = "http://127.0.0.1:8545"

[validator]
key = "{}"
listen = "127.0.0.1:26656"
addr = "127.0.0.1:26656"
evm_rpc = "http://127.0.0.1:8545"
"#,
            genesis_path.display(),
            dir.path().join("data").display(),
            val_pem.display(),
        );
        let file = crate::config::ConfigFile::parse_toml(&toml_str).unwrap();
        let resolved = crate::config::resolve(
            None,
            file,
            crate::config::ConfigFile::default(),
            crate::config::ConfigFile::default(),
        )
        .unwrap();
        let cfg = read_native_config(&resolved).unwrap();
        assert_eq!(cfg.peers.len(), 1);
        assert_eq!(cfg.peers[0].address, "127.0.0.1:26656");
        let v = cfg.validator.expect("validator options");
        assert!(v.pem_keys);
        let ts = v.genesis_time.expect("pre-parsed genesis_time");
        assert_eq!(ts.seconds, Some(1_767_225_600));
        assert_eq!(ts.nanos, Some(0));
    }

    #[cfg(feature = "pq")]
    #[test]
    fn pq_genesis_requires_accounts_and_committee_to_agree() {
        use axion_giga::autobahn::Account;
        use axion_pq_auth::state::Params;

        let mut alloc = Alloc::from_balances(1, []);
        assert!(check_pq_genesis(&alloc, false).is_ok());
        assert!(check_pq_genesis(&alloc, true).is_err());

        let mut storage = Params::genesis(0, 0).words();
        storage.sort_by_key(|&(slot, _)| slot);
        alloc.accounts.push((
            axion_pq_auth::REGISTRY,
            Account {
                storage,
                ..Default::default()
            },
        ));
        assert!(check_pq_genesis(&alloc, false).is_err());
        assert!(check_pq_genesis(&alloc, true).is_ok());
    }
}
