//! Offline database and snapshot subcommands: `axion db` and `axion snapshot`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use axion_pipeline::state_sync;
use axion_storage::{Backend, Retention};

use crate::cli::CliErr;
use crate::config::{ResolvedConfig, StoreBackend};

pub(crate) fn run_db_inspect(
    data: &Path,
    store_backend: Option<StoreBackend>,
    json: bool,
) -> Result<ExitCode, CliErr> {
    let (backend, backend_name) = resolve_existing_backend(data, store_backend)?;
    let store = backend
        .open(data, Retention::ALL)
        .map_err(|e| CliErr::runtime(format!("{}: {e}", data.display())))?;

    let first_history = store
        .first()
        .map_err(|e| CliErr::runtime(format!("{}: {e}", data.display())))?;
    let imported = store
        .imported()
        .map_err(|e| CliErr::runtime(format!("{}: {e}", data.display())))?;
    let loaded = store
        .load()
        .map_err(|e| CliErr::runtime(format!("{}: {e}", data.display())))?;
    let disk_bytes = dir_size_bytes(data)?;

    let (initialized, next_road, checked_road, app_hash, block_hash, state_checksum, unchecked) =
        match loaded {
            Some((next, checked, tip, unc, state)) => (
                true,
                Some(next),
                Some(checked),
                Some(hex::encode(tip.app_hash)),
                Some(hex::encode(tip.block_hash)),
                Some(hex::encode(state.checksum())),
                unc.len(),
            ),
            None => (false, None, None, None, None, None, 0),
        };
    let imported_hex = imported.map(hex::encode);

    if json {
        println!(
            "{}",
            serde_json::json!({
                "data": data,
                "store": backend_name,
                "initialized": initialized,
                "next_road": next_road,
                "checked_road": checked_road,
                "app_hash": app_hash,
                "block_hash": block_hash,
                "state_checksum": state_checksum,
                "unchecked_roads": unchecked,
                "first_history_road": first_history,
                "imported_app_hash": imported_hex,
                "disk_bytes": disk_bytes,
            })
        );
    } else {
        println!("data:              {}", data.display());
        println!("store:             {backend_name}");
        println!("initialized:       {initialized}");
        if let Some(n) = next_road {
            println!("next_road:         {n}");
        }
        if let Some(c) = checked_road {
            println!("checked_road:      {c}");
        }
        if let Some(ref a) = app_hash {
            println!("app_hash:          0x{a}");
        }
        if let Some(ref h) = block_hash {
            println!("block_hash:        0x{h}");
        }
        if let Some(ref s) = state_checksum {
            println!("state_checksum:    0x{s}");
        }
        println!("unchecked_roads:   {unchecked}");
        if let Some(f) = first_history {
            println!("first_history:     {f}");
        }
        if let Some(ref h) = imported_hex {
            println!("imported_app_hash: 0x{h}");
        }
        println!("disk_bytes:        {disk_bytes}");
    }
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn run_db_prune(
    data: &Path,
    store_backend: Option<StoreBackend>,
    keep_roads: u64,
    json: bool,
) -> Result<ExitCode, CliErr> {
    let (backend, _) = resolve_existing_backend(data, store_backend)?;
    let retention = Retention {
        roads: keep_roads,
        prune: true,
    };
    let store = backend
        .open(data, retention)
        .map_err(|e| CliErr::runtime(format!("{}: {e}", data.display())))?;
    if keep_roads > 0 {
        if let Some((next_road, _, _, _, _)) = store
            .load()
            .map_err(|e| CliErr::runtime(format!("{}: {e}", data.display())))?
        {
            let keep_from = next_road.saturating_sub(keep_roads);
            let mut prev_first = None;
            while let Some(first) = store
                .first()
                .map_err(|e| CliErr::runtime(format!("{}: {e}", data.display())))?
            {
                if first >= keep_from || prev_first == Some(first) {
                    break;
                }
                prev_first = Some(first);
                store
                    .record(&[], keep_from)
                    .map_err(|e| CliErr::runtime(format!("{}: {e}", data.display())))?;
            }
        }
    }
    store
        .sync()
        .map_err(|e| CliErr::runtime(format!("{}: {e}", data.display())))?;
    store
        .sync_index()
        .map_err(|e| CliErr::runtime(format!("{}: {e}", data.display())))?;
    let first_history = store
        .first()
        .map_err(|e| CliErr::runtime(format!("{}: {e}", data.display())))?;
    drop(store);
    let disk_bytes = dir_size_bytes(data)?;

    if json {
        println!(
            "{}",
            serde_json::json!({
                "data": data,
                "kept_roads": keep_roads,
                "first_history_road": first_history,
                "disk_bytes": disk_bytes,
            })
        );
    } else {
        println!("pruned {} (keep={keep_roads})", data.display());
        if let Some(f) = first_history {
            println!("first_history: {f}");
        }
        println!("disk_bytes:    {disk_bytes}");
    }
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn run_snapshot_inspect(path: &Path, json: bool) -> Result<ExitCode, CliErr> {
    if !state_sync::is_snapshot_dir(path) {
        return Err(CliErr::config(format!(
            "{}: not a chapter 04 state-sync snapshot directory (missing manifest-id)",
            path.display()
        )));
    }
    let (manifest_id, manifest, app_data) = state_sync::inspect_dir(path)
        .map_err(|e| CliErr::config(format!("{}: {e}", path.display())))?;
    let app_hash = hex::encode(app_data.hash());
    let manifest_hex = hex::encode(manifest_id);
    let total_chunks: usize = manifest.sections.iter().map(Vec::len).sum();
    let total_bytes: u64 = manifest
        .sections
        .iter()
        .flat_map(|s| s.iter())
        .map(|c| u64::from(c.length))
        .sum();
    let section_counts = [
        manifest.sections[0].len(),
        manifest.sections[1].len(),
        manifest.sections[2].len(),
        manifest.sections[3].len(),
    ];

    if json {
        println!(
            "{}",
            serde_json::json!({
                "path": path,
                "manifest_id": manifest_hex,
                "height": app_data.height,
                "app_hash": app_hash,
                "chunks": total_chunks,
                "uncompressed_bytes": total_bytes,
                "sections": {
                    "account": section_counts[0],
                    "code": section_counts[1],
                    "storage": section_counts[2],
                    "misc": section_counts[3],
                },
            })
        );
    } else {
        println!("path:        {}", path.display());
        println!("manifest_id: {manifest_hex}");
        println!("height:      {}", app_data.height);
        println!("app_hash:    0x{app_hash}");
        println!(
            "chunks:      {total_chunks} (account={}, code={}, storage={}, misc={})",
            section_counts[0], section_counts[1], section_counts[2], section_counts[3]
        );
        println!("bytes:       {total_bytes}");
    }
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn run_snapshot_restore(
    cfg: &ResolvedConfig,
    source: PathBuf,
    app_hash_hex: Option<&str>,
    json: bool,
) -> Result<ExitCode, CliErr> {
    let app_hash = app_hash_hex.map(parse_hash32).transpose()?;
    let summary = crate::startup::restore_or_import_native(cfg, Some(source), None, app_hash)
        .map_err(CliErr::runtime)?;
    print_restored("restored", &summary, json);
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn run_snapshot_restore_mirrors(
    cfg: &ResolvedConfig,
    mirrors: Vec<String>,
    road: u64,
    stage_dir: Option<PathBuf>,
    manifest_id_hex: Option<&str>,
    app_hash_hex: Option<&str>,
    json: bool,
) -> Result<ExitCode, CliErr> {
    let manifest_id = manifest_id_hex.map(parse_hash32).transpose()?;
    let app_hash = app_hash_hex.map(parse_hash32).transpose()?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| CliErr::runtime(format!("tokio runtime: {e}")))?;
    let summary = rt
        .block_on(crate::startup::restore_from_mirrors_native(
            cfg,
            mirrors,
            road,
            stage_dir,
            manifest_id,
            app_hash,
        ))
        .map_err(CliErr::runtime)?;
    print_restored("restored", &summary, json);
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn run_snapshot_import(
    cfg: &ResolvedConfig,
    dump: PathBuf,
    app_hash_hex: &str,
    block_hash_hex: &str,
    json: bool,
) -> Result<ExitCode, CliErr> {
    let app_hash = parse_hash32(app_hash_hex)?;
    let dump = (dump, parse_hash32(block_hash_hex)?);
    let summary = crate::startup::restore_or_import_native(cfg, None, Some(dump), Some(app_hash))
        .map_err(CliErr::runtime)?;
    print_restored("imported", &summary, json);
    Ok(ExitCode::SUCCESS)
}

fn print_restored(verb: &str, summary: &crate::startup::RestoredSummary, json: bool) {
    let tip_app_hash = hex::encode(summary.app_hash);
    let app_hash_hex = summary.imported_app_hash.map(hex::encode);
    if json {
        println!(
            "{}",
            serde_json::json!({
                "status": verb,
                "next_road": summary.next_road,
                "checked_road": summary.checked_road,
                "app_hash": tip_app_hash,
                "imported_app_hash": app_hash_hex,
            })
        );
    } else {
        println!("{verb}");
        println!("next_road:    {}", summary.next_road);
        println!("checked_road: {}", summary.checked_road);
        println!("app_hash:     0x{tip_app_hash}");
        if let Some(ref h) = app_hash_hex {
            println!("imported:     0x{h}");
        }
    }
}

fn parse_hash32(s: &str) -> Result<[u8; 32], CliErr> {
    let raw = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    let bytes =
        hex::decode(raw).map_err(|e| CliErr::config(format!("app_hash is not valid hex: {e}")))?;
    bytes
        .try_into()
        .map_err(|_| CliErr::config("app_hash must be 32 bytes (64 hex chars)"))
}

pub(crate) fn resolve_existing_backend(
    data: &Path,
    explicit: Option<StoreBackend>,
) -> Result<(Backend, &'static str), CliErr> {
    if !data.is_dir() {
        return Err(CliErr::config(format!(
            "{}: data directory does not exist",
            data.display()
        )));
    }
    let has_redb = data.join("state.redb").is_file();
    let has_changelog = data.join("state").is_dir();
    if has_redb && has_changelog {
        return Err(CliErr::config(format!(
            "Both state.redb and state/ exist in {}. Use --data to select a directory with one store.",
            data.display()
        )));
    }
    match explicit {
        Some(StoreBackend::Redb) => {
            if !has_redb {
                return Err(CliErr::config(format!(
                    "{}: no redb store found (missing state.redb)",
                    data.display()
                )));
            }
            Ok((Backend::Redb, "redb"))
        }
        Some(StoreBackend::Changelog) => {
            if !has_changelog {
                return Err(CliErr::config(format!(
                    "{}: no changelog store found (missing state/)",
                    data.display()
                )));
            }
            Ok((Backend::Changelog, "changelog"))
        }
        None if has_redb => Ok((Backend::Redb, "redb")),
        None if has_changelog => Ok((Backend::Changelog, "changelog")),
        None => Err(CliErr::config(format!(
            "{}: no axion store found (missing state/ or state.redb)",
            data.display()
        ))),
    }
}

fn dir_size_bytes(dir: &Path) -> Result<u64, CliErr> {
    let mut total = 0u64;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let entries =
            fs::read_dir(&cur).map_err(|e| CliErr::runtime(format!("{}: {e}", cur.display())))?;
        for entry in entries {
            let entry = entry.map_err(|e| CliErr::runtime(format!("{}: {e}", cur.display())))?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)
                .map_err(|e| CliErr::runtime(format!("{}: {e}", path.display())))?;
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                stack.push(path);
            } else if meta.is_file() {
                total = total.saturating_add(meta.len());
            }
        }
    }
    Ok(total)
}
