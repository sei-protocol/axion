//! Both roles execute the same roads. Only a committee member also runs consensus.
//!
//! | Cursor | Owner | Meaning at restart |
//! | --- | --- | --- |
//! | Executed | `Chain::next` | Exclusive; live execution can advance during a save. |
//! | Saved | Application store | Resume at saved `next`, one past the durable state. |
//! | Checked | AppHash tracker | Inclusive; a save can lower it if served AppQCs are not synced. |
//! | Committed | Validator CommitQC log | Resume after the last persisted CommitQC; restore votes separately. |
use std::fs;
use std::path::Path;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use axion_admission::{Published, Routes, SenderRecovery};
use axion_blockstm::BlockStm;
use axion_engine::Sequential;
use axion_executor::FlatState;
use axion_giga::autobahn::Alloc;
use axion_giga::block::{Network, Tip};
use axion_giga::governance;
use axion_p2p::follow::Epochs as _;
use axion_p2p::follow::Genesis;
use axion_pipeline::app_hash::{AppHashTracker, KEEP};
use axion_pipeline::chain::Chain;
use axion_pipeline::decoding::SavedRows;
use axion_pipeline::epochs::Registry;
use axion_pipeline::following::{follow_peers, Peer};
use axion_pipeline::genesis::{check_alloc_resume, check_alloc_start, fingerprint};
use axion_pipeline::keys::seed;
use axion_pipeline::metrics::{self, METRICS};
use axion_pipeline::pools::{recoverer, sealer};
#[cfg(target_os = "linux")]
use axion_pipeline::profile;
use axion_pipeline::recorder::Recorder;
use axion_pipeline::saves::{
    after_saving, save_for_stop, stop_outcome, SaveState, STOP_SAVE_WITHIN,
};
use axion_pipeline::state_sync;
use axion_rpc::Rpc;
use axion_storage::{self as storage, disk, import, Store};
use tokio::task::{JoinHandle, JoinSet};
use tracing::info;
#[cfg(all(target_os = "linux", not(frame_pointers)))]
use tracing::warn;

use crate::validator;
use cli::{Flags, Role};
use tokio::net::TcpListener;
use tokio::signal::unix::{signal, SignalKind};

mod cli;

pub(crate) async fn run_resolved(
    cfg: &crate::config::ResolvedConfig,
) -> std::result::Result<(), String> {
    let Config {
        flags,
        chain,
        validator,
        peers,
    } = read_native_config(cfg)?;
    run_with_config(flags, chain, validator, peers).await
}

async fn run_with_config(
    mut flags: Flags,
    chain_cfg: ChainConfig,
    validator: Option<validator::Options>,
    peers: Vec<Peer>,
) -> std::result::Result<(), String> {
    let seed = match &flags.node_key {
        Some(path) => axion_validator::key::load_pem(path),
        None => seed(flags.data.as_deref()),
    }
    .map_err(|e| format!("node key: {e}"))?;

    let chain = if let (Some(road), Some(dir)) = (
        (!flags.state_sync_mirrors.is_empty())
            .then_some(flags.state_sync_road)
            .flatten(),
        flags.data.clone(),
    ) {
        if !store_has_existing_tip(&dir, flags.backend)? {
            let stage_dir = dir.join("state-sync-stage");
            let epochs = build_registry(&chain_cfg)?;
            let anchor = mirror_trust_anchor(&epochs, flags.app_hash, chain_cfg.genesis_time_secs);
            let now_secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            let mut mirror_cfg =
                axion_pipeline::mirror::MirrorConfig::new(flags.state_sync_mirrors.clone());
            if let Some(id) = flags.state_sync_manifest_id {
                mirror_cfg = mirror_cfg.with_pinned_manifest_id(id);
            }
            let report = axion_pipeline::mirror::fetch_snapshot(
                &mirror_cfg,
                &stage_dir,
                road,
                chain_cfg.network.evm.chain_id,
                &anchor,
                now_secs,
                &axion_state_sync::Params::PROTOCOL,
            )
            .await
            .map_err(|e| format!("state-sync mirror fetch at road {road}: {e}"))?;
            info!(
                road,
                chunks_total = report.chunks_total,
                chunks_reused = report.chunks_reused,
                chunks_downloaded = report.chunks_downloaded,
                bytes_downloaded = report.bytes_downloaded,
                "chapter 04 snapshot staged from mirrors"
            );

            flags.restore = Some(stage_dir.clone());
            let start_road = road
                .checked_add(1)
                .ok_or_else(|| "state-sync road overflow".to_owned())?;
            let member = validator.is_some();
            let (mut chain, mut flags, buffer) = if epochs.epoch(start_road).is_some() {
                let chain_id = chain_cfg.network.evm.chain_id;
                let participation = chain_cfg.network.participation().is_some();
                let (road_rx, qc_rx, prefetch) =
                    axion_pipeline::following::spawn_road_buffer_streams(
                        peers.clone(),
                        seed,
                        chain_id,
                        epochs,
                        start_road,
                        participation,
                    );
                let import_fut = async move {
                    tokio::task::spawn_blocking(move || {
                        open_chain(&flags, chain_cfg, member).map(|chain| (chain, flags))
                    })
                    .await
                    .map_err(|e| format!("snapshot import task failed: {e}"))?
                };
                let ((chain, flags), buffer) = axion_pipeline::road_buffer::buffer_during_import(
                    start_road,
                    axion_pipeline::road_buffer::RoadBufferConfig::default(),
                    import_fut,
                    road_rx,
                    qc_rx,
                )
                .await?;
                prefetch.abort();
                (chain, flags, Some(buffer))
            } else {
                let (chain, flags) = tokio::task::spawn_blocking(move || {
                    open_chain(&flags, chain_cfg, member).map(|chain| (chain, flags))
                })
                .await
                .map_err(|e| format!("snapshot import task failed: {e}"))??;
                (chain, flags, None)
            };
            flags.restore = None;
            flags.app_hash = None;
            let _ = fs::remove_dir_all(&stage_dir);
            if let Some(buffer) = buffer {
                let replayed =
                    axion_pipeline::following::replay_buffered_roads(&mut chain, buffer)?;
                if replayed > 0 {
                    info!(
                        replayed,
                        next_road = chain.next,
                        checked_road = chain.hashes.checked,
                        "replayed live roads buffered during snapshot import"
                    );
                }
            }
            let services = start_services(chain, &flags, validator, &peers, seed).await?;
            return run_until_stopped(services, &peers, &seed, Some(&dir)).await;
        } else {
            info!(
                road,
                "skipping state-sync mirror fetch; saved state already exists"
            );
            open_chain(&flags, chain_cfg, validator.is_some())?
        }
    } else {
        open_chain(&flags, chain_cfg, validator.is_some())?
    };

    let services = start_services(chain, &flags, validator, &peers, seed).await?;
    run_until_stopped(services, &peers, &seed, flags.data.as_deref()).await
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
    genesis_time_secs: Option<u64>,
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

    let native = crate::cli::load_genesis(genesis_path)?;
    #[cfg(feature = "pq")]
    {
        let mut hot_certs = axion_pipeline::keys::HotCerts::default();
        if let Some(pq) = &cfg.pq {
            for (validator, certs) in &pq.hot_certs {
                let mut owner = [0; 32];
                hex::decode_to_slice(validator, &mut owner)
                    .map_err(|e| format!("pq.hot_certs validator: {e}"))?;
                for cert_hex in certs {
                    let bytes = hex::decode(cert_hex)
                        .map_err(|e| format!("pq.hot_certs hex decode: {e}"))?;
                    hot_certs.add(Some(owner), &bytes);
                }
            }
            if let Some(dir) = &pq.hot_certs_dir {
                hot_certs
                    .load_dir(dir)
                    .map_err(|e| format!("{}: {e}", dir.display()))?;
            }
        }
        axion_pipeline::keys::install_configured_hot_keys(&native, hot_certs)
            .map_err(|e| format!("{}: {e}", genesis_path.display()))?;
    }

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
        #[cfg(feature = "pq")]
        hot_keys: v.hot_keys,
        #[cfg(feature = "pq")]
        pq_roots: native
            .validators
            .iter()
            .filter_map(|v| v.pq_root_key)
            .collect(),
        listen: v.listen,
        addr: v.addr,
        evm_rpc: v.evm_rpc,
        params,
        lane_votes_to_owner: false,
        production_window: network.production_window(),
        #[cfg(all(feature = "pq", feature = "sedna"))]
        sedna_height: network.sedna_height,
        rewards: network
            .reward_domain
            .zip(network.participation())
            .map(|(domain, p)| axion_validator::node::RewardConfig {
                domain,
                grace: p.evidence_grace,
            }),
        tick: flags.tick,
        mempool: flags.mempool,
        served_mib: flags.served_mib,
        served_roads: flags.served_roads,
        served_disk_gib: flags.served_disk_gib,
        genesis_time: axion_p2p::autobahn::Timestamp {
            seconds: Some(native.genesis_time.seconds),
            nanos: Some(native.genesis_time.nanos as i32),
        },
    });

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
            genesis_time_secs: Some(native.genesis_time.seconds.max(0) as u64),
            expected: import::ChainParams {
                chain_id: native.evm_chain_id,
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

/// Downloads a chapter 04 snapshot from HTTP/S3/CDN mirrors into `stage_dir`
/// (defaulting to `<data>/state-sync-stage` for crash-resumable retries) and
/// imports it into `cfg.node.data`.
pub(crate) async fn restore_from_mirrors_native(
    cfg: &crate::config::ResolvedConfig,
    mirrors: Vec<String>,
    road: u64,
    stage_dir: Option<std::path::PathBuf>,
    manifest_id: Option<[u8; 32]>,
    app_hash: Option<[u8; 32]>,
) -> std::result::Result<RestoredSummary, String> {
    let config = read_native_config(cfg)?;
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
    let default_stage = stage_dir.is_none();
    let stage = stage_dir.unwrap_or_else(|| dir.join("state-sync-stage"));
    let epochs = build_registry(&config.chain)?;
    let anchor = mirror_trust_anchor(&epochs, app_hash, config.chain.genesis_time_secs);
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let mut mirror_cfg = axion_pipeline::mirror::MirrorConfig::new(mirrors);
    if let Some(id) = manifest_id {
        mirror_cfg = mirror_cfg.with_pinned_manifest_id(id);
    }
    axion_pipeline::mirror::fetch_snapshot(
        &mirror_cfg,
        &stage,
        road,
        config.chain.network.evm.chain_id,
        &anchor,
        now_secs,
        &axion_state_sync::Params::PROTOCOL,
    )
    .await
    .map_err(|e| format!("state-sync mirror fetch at road {road}: {e}"))?;

    let summary = restore_or_import_native(cfg, Some(stage.clone()), None, app_hash)?;
    if default_stage {
        let _ = fs::remove_dir_all(&stage);
    }
    Ok(summary)
}

fn build_registry(chain_cfg: &ChainConfig) -> std::result::Result<Registry, String> {
    let params = chain_cfg.expected.params;
    #[cfg(feature = "zero-downtime-upgrades")]
    let epochs = Registry::with_params_and_protocol_version(
        chain_cfg.genesis.clone(),
        params,
        chain_cfg.network.genesis_protocol_version,
        chain_cfg.network.supported_protocol_versions.clone(),
        None,
    )
    .map_err(|e| e.to_string())?;
    #[cfg(not(feature = "zero-downtime-upgrades"))]
    let epochs = Registry::with_params(chain_cfg.genesis.clone(), params, None)
        .map_err(|e| e.to_string())?;
    Ok(epochs)
}

fn mirror_trust_anchor(
    epochs: &Registry,
    app_hash: Option<[u8; 32]>,
    genesis_time_secs: Option<u64>,
) -> axion_state_sync::TrustAnchor {
    match app_hash {
        Some(h) => axion_state_sync::TrustAnchor::AppHash(h),
        None => axion_state_sync::TrustAnchor::EpochRegistry {
            epochs: epochs.snapshot_epochs(),
            source: axion_state_sync::AnchorSource::Genesis {
                genesis_time_secs: genesis_time_secs.unwrap_or(0),
            },
        },
    }
}

/// Restores a snapshot (`restore = Some(path)`) or imports a FlatKV dump
/// (`dump = Some(path)`) into `cfg.node.data` using the native genesis and
/// storage backend from `cfg`, then closes the store cleanly without starting
/// consensus or RPC services.
pub(crate) fn restore_or_import_native(
    cfg: &crate::config::ResolvedConfig,
    restore: Option<std::path::PathBuf>,
    dump: Option<(std::path::PathBuf, [u8; 32])>,
    app_hash: Option<[u8; 32]>,
) -> std::result::Result<RestoredSummary, String> {
    if restore.is_some() && dump.is_some() {
        return Err("cannot pass both restore and dump".into());
    }
    cli::check_restore_path(restore.as_deref())?;
    let mut config = read_native_config(cfg)?;
    config.flags.restore = restore;
    config.flags.dump = dump;
    config.flags.app_hash = app_hash;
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

/// Backend checks may already have included the data directory.
fn store_error(dir: &Path, error: impl std::fmt::Display) -> String {
    let prefix = format!("{}: ", dir.display());
    let message = error.to_string();
    if message.starts_with(&prefix) {
        message
    } else {
        prefix + &message
    }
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
        .map_err(|e| store_error(dir, e))?;
    store
        .has_tip()
        .map_err(|e| format!("{}: {e}", dir.display()))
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
    #[cfg(feature = "zero-downtime-upgrades")]
    let epochs = Registry::with_params_and_protocol_version(
        genesis.clone(),
        params,
        network.genesis_protocol_version,
        network.supported_protocol_versions.clone(),
        None,
    )
    .map_err(|e| e.to_string())?;
    #[cfg(not(feature = "zero-downtime-upgrades"))]
    let epochs = Registry::with_params(genesis.clone(), params, None).map_err(|e| e.to_string())?;
    let mut chain = Chain {
        engine: if flags.sequential {
            Box::new(Sequential)
        } else {
            Box::new(BlockStm::default())
        },
        network,
        epochs,
        state: FlatState::new(),
        tip: Tip::default(),
        head: None,
        head_gas_limited: std::collections::HashSet::new(),
        head_epoch_written: false,
        next: first_road,
        started: first_road,
        hashes,
        store: None,
        recorder: None,
        recent_roads: Arc::default(),
        saves,
        save_before_halt: false,
        history: flags.retention.roads,
        #[cfg(feature = "bud-proofs")]
        bud_history: if member { 0 } else { flags.bud_history },
        #[cfg(feature = "bud-proofs")]
        bud_store: None,
        #[cfg(feature = "bud-proofs")]
        bud_recorder: None,
        #[cfg(feature = "bud-proofs")]
        bud_cache: None,
        #[cfg(feature = "bud-proofs")]
        head_bud: None,
        validator: None,
        routes: Arc::new(routes),
        published: Published::new(),
        senders: Arc::default(),
        #[cfg(feature = "sedna")]
        sedna_ingress: Arc::default(),
        state_sync: None,
        sealer: sealer()?,
        recovering: SenderRecovery::new(recoverer.clone()),
        recoverer,
        saved_rows: SavedRows::default(),
    };

    let resumed = if let Some(dir) = &flags.data {
        let snapshot_every = flags.snapshot_every;
        let at = |e: &dyn std::fmt::Display| format!("{}: {e}", dir.display());
        fs::create_dir_all(dir).map_err(|e| at(&e))?;
        disk::watch(
            dir.clone(),
            flags.state_sync_snapshots.clone(),
            flags
                .min_free_gib
                .unwrap_or(disk::MIN_FREE_GIB)
                .saturating_mul(1 << 30),
        );
        let (store, fresh) = open_store(&chain, flags, dir, expected, &followed, genesis_time_secs)
            .map_err(|e| store_error(dir, e))?;
        store
            .check_committee(&followed, fresh)
            .map_err(|e| at(&e))?;
        #[cfg(feature = "zero-downtime-upgrades")]
        {
            chain.epochs = Registry::with_params_and_protocol_version(
                genesis,
                params,
                chain.network.genesis_protocol_version,
                chain.network.supported_protocol_versions.clone(),
                Some(dir),
            )
            .map_err(|e| at(&e))?;
        }
        #[cfg(not(feature = "zero-downtime-upgrades"))]
        {
            chain.epochs = Registry::with_params(genesis, params, Some(dir)).map_err(|e| at(&e))?;
        }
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
        chain.reach_epochs(chain.next - 1).map_err(|e| at(&e))?;
        if let Some(dir) = &flags.state_sync_snapshots {
            let producer =
                state_sync::Producer::new(dir.clone(), snapshot_every, chain.epochs.clone());
            chain.state_sync = Some(producer.map_err(|e| format!("{}: {e}", dir.display()))?);
        }
        let store: Arc<dyn Store> = Arc::from(store);
        if chain.history > 0 {
            let recorder = Arc::new(Recorder::spawn(store.clone(), !flags.serving));
            let _ = METRICS.recorder.set(Arc::downgrade(&recorder));
            chain.recorder = Some(recorder);
        }
        #[cfg(feature = "bud-proofs")]
        if chain.bud_history > 0 && !member {
            let bud_store = Arc::new(axion_storage::bud::BudStore::open(dir).map_err(|e| at(&e))?);
            let _ = bud_store
                .truncate_after(chain.next.saturating_sub(1))
                .map_err(|e| at(&e))?;
            let bud_recorder = Arc::new(axion_pipeline::bud_recorder::BudRecorder::spawn(
                bud_store.clone(),
            ));
            let bud_cache = Arc::new(axion_pipeline::bud_cache::BudCache::new(
                flags.bud_cache_mib.saturating_mul(1 << 20),
            ));
            chain.bud_store = Some(bud_store);
            chain.bud_recorder = Some(bud_recorder);
            chain.bud_cache = Some(bud_cache);
        }
        chain.store = Some(store);
        resumed
    } else {
        false
    };
    chain.network.check_sedna_state(&chain.state, chain.next)?;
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
    let dump = flags.dump.as_ref().zip(app_hash);
    let dump = dump.map(|((dump, block_hash), app_hash)| {
        let tip = Tip {
            app_hash,
            block_hash: *block_hash,
        };
        (dump.as_path(), tip)
    });
    match &flags.restore {
        Some(chapter04_dir) if state_sync::is_snapshot_dir(chapter04_dir) => {
            // On fresh import, a genesis anchor verifies the proof before
            // chunks; a pin defers proof verification to the imported registry.
            let anchor = mirror_trust_anchor(&chain.epochs, app_hash, genesis_time_secs);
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
        Some(other) => Err(format!(
            "{}: expected a chapter 04 state-sync snapshot directory (containing manifest.id)",
            other.display()
        )
        .into()),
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
        let (node, running) = validator::start(
            opts,
            &dir,
            seed,
            epochs,
            chain.next,
            peers,
            chain.network.evm.chain_id.to_string(),
        )
        .await?;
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

    #[test]
    fn store_errors_name_the_data_directory_once() {
        let data = tempfile::tempdir().unwrap();
        let dir = data.path();
        let path = dir.display().to_string();
        let check = |backend, hint: &str| {
            let err = store_has_existing_tip(dir, backend).unwrap_err();
            assert_eq!(err.matches(&path).count(), 1, "{err}");
            assert!(err.contains(hint), "{err}");
        };

        let redb = dir.join("state.redb");
        fs::write(&redb, b"saved").unwrap();
        check(storage::Backend::Changelog, "pass --store redb");

        fs::create_dir(dir.join("state")).unwrap();
        for backend in [storage::Backend::Redb, storage::Backend::Changelog] {
            check(backend, "Both state.redb and state/");
        }

        fs::remove_file(redb).unwrap();
        check(storage::Backend::Redb, "pass --store changelog");
        assert_eq!(
            store_error(dir, "read failed"),
            format!("{path}: read failed")
        );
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
evm_rpc = "ws://127.0.0.1:8545"

[validator]
key = "{}"
listen = "127.0.0.1:26656"
addr = "127.0.0.1:26656"
evm_rpc = "ws://127.0.0.1:8545"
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
        assert_eq!(v.genesis_time.seconds, Some(1_767_225_600));
        assert_eq!(v.genesis_time.nanos, Some(0));
    }
}
