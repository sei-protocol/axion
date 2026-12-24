//! Chapter 04 state sync snapshot export, periodic production, and atomic
//! restore into a replaceable storage [`Backend`].
//!
//! On-disk layout of a chapter 04 snapshot store:
//! - `<root>/objects/<hex(id)[0..2]>/<hex(id)>`: raw or single-frame Zstandard
//!   encoded manifests and chunks, content-addressed by `Blake3-256` so
//!   unchanged chunks are deduplicated across snapshots.
//! - `<snapshot_dir>/manifest.id`: 64-character lowercase hex `manifest_id`.
//! - `<snapshot_dir>/proof.pb`: canonical `StateSyncProof` protobuf bytes.
//!
//! For periodic production via [`Producer`], `<snapshot_dir>` is
//! `<root>/snapshots/<road:020>` and objects live in `<root>/objects`.
//! A standalone snapshot directory can also place `objects/` directly inside
//! `<snapshot_dir>`.

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;

use axion_giga::apphash::AppHashData;
use axion_p2p::autobahn::{AppQc, Block, FullCommitQc, StateSyncProof};
use axion_state_sync::rows::DATABASES;
use axion_state_sync::{
    certify, chunk_jobs, decode_chunk, decode_manifest, encode_chunk, encode_manifest, object_id,
    row_at, verify_anchor, verify_chunk, verify_manifest_header, ChunkJob, ChunkTally, Manifest,
    ObjectId, Params, SnapshotWriter, TrustAnchor, VerifiedProof,
};
use axion_wal::log::create_dir;
use prost::Message;
use rayon::prelude::*;

use axion_storage::import::{database_of, open_with, Checker};
use axion_storage::{crash, Backend, Result, Retention, State, Store};

const MANIFEST_ID_FILE: &str = "manifest.id";
const MAX_MANIFEST_ID_BYTES: u64 = 256;
const PROOF_FILE: &str = "proof.pb";
const OBJECTS_DIR: &str = "objects";
const SNAPSHOTS_DIR: &str = "snapshots";
/// Maximum serialized `StateSyncProof` size read from disk: 16 MiB.
const MAX_PROOF_BYTES: u64 = 16 << 20;
/// Latest periodic snapshots kept by [`Producer`].
const KEPT: usize = 2;
/// Zstandard compression level for exported chapter 04 objects.
const ZSTD_LEVEL: i32 = 1;
/// The most chunks an export or a restore holds at once.
const MAX_BATCH: usize = 16;

/// Returns true when `path` looks like a chapter 04 snapshot directory.
pub fn is_snapshot_dir(path: &Path) -> bool {
    path.is_dir() && path.join(MANIFEST_ID_FILE).is_file()
}

/// Reads and parses the manifest from a chapter 04 snapshot directory without
/// restoring chunks or verifying an external trust anchor.
pub fn inspect_dir(snapshot_dir: &Path) -> Result<(ObjectId, Manifest, AppHashData)> {
    let objects_root = resolve_objects_root(snapshot_dir)?;
    inspect_manifest(snapshot_dir, &objects_root)
}

fn inspect_manifest(
    snapshot_dir: &Path,
    objects_root: &Path,
) -> Result<(ObjectId, Manifest, AppHashData)> {
    let id_raw = read_bounded(&snapshot_dir.join(MANIFEST_ID_FILE), MAX_MANIFEST_ID_BYTES)?;
    let id_hex = std::str::from_utf8(&id_raw)
        .map_err(|e| format!("{MANIFEST_ID_FILE}: invalid utf-8: {e}"))?;
    let id_bytes =
        hex::decode(id_hex.trim()).map_err(|e| format!("{MANIFEST_ID_FILE}: invalid hex: {e}"))?;
    let manifest_id: ObjectId = id_bytes
        .try_into()
        .map_err(|_| format!("{MANIFEST_ID_FILE}: expected 32-byte Blake3-256 hex"))?;
    let manifest_file = File::open(object_path(objects_root, &manifest_id))?;
    let manifest_bytes = decode_manifest(manifest_file).map_err(|e| e.to_string())?;
    let actual_id = object_id(&manifest_bytes);
    if actual_id != manifest_id {
        return Err(format!(
            "manifest content hash {} does not match {MANIFEST_ID_FILE} {}",
            hex::encode(actual_id),
            hex::encode(manifest_id),
        )
        .into());
    }
    let parsed = Manifest::parse(&manifest_bytes).map_err(|e| e.to_string())?;
    let app_data = parsed.app_data().map_err(|e| e.to_owned())?;
    Ok((manifest_id, parsed, app_data))
}

fn object_path(objects_root: &Path, id: &ObjectId) -> PathBuf {
    let hex_id = hex::encode(id);
    objects_root.join(&hex_id[..2]).join(&hex_id)
}

fn already_published(objects_root: &Path, snapshot_dir: &Path, marker: &Path) -> Result<bool> {
    if !marker.try_exists()? || !snapshot_dir.join(PROOF_FILE).try_exists()? {
        return Ok(false);
    }
    let mut bytes = Vec::new();
    File::open(marker)?
        .take(MAX_MANIFEST_ID_BYTES + 1)
        .read_to_end(&mut bytes)?;
    let mut id = ObjectId::default();
    if bytes.len() as u64 > MAX_MANIFEST_ID_BYTES
        || hex::decode_to_slice(bytes.trim_ascii(), &mut id).is_err()
    {
        return Ok(false);
    }
    let file = match File::open(object_path(objects_root, &id)) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    let Ok(manifest) = read_manifest(file) else {
        return Ok(false);
    };
    for (_, _, chunk) in manifest.iter_refs() {
        if !object_path(objects_root, &chunk.id).try_exists()? {
            return Ok(false);
        }
    }
    Ok(true)
}

fn read_manifest(file: File) -> Result<Manifest> {
    Ok(Manifest::parse(&decode_manifest(file)?)?)
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut tmp = path.as_os_str().to_os_string();
    tmp.push(format!(".{}.{seq}.tmp", std::process::id()));
    let tmp = PathBuf::from(tmp);
    let written = (|| -> Result<()> {
        let mut f = File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        fs::rename(&tmp, path)?;
        Ok(())
    })();
    if let Err(e) = written {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

fn write_object_if_absent(
    objects_root: &Path,
    id: &ObjectId,
    wire: impl FnOnce() -> Result<Vec<u8>>,
) -> Result<()> {
    let path = object_path(objects_root, id);
    if path.exists() {
        return Ok(());
    }
    write_atomic(&path, &wire()?)
}

/// Writes the chunks of `batch` in parallel, skipping those already stored.
fn write_chunks(objects_root: &Path, batch: &mut Vec<Vec<u8>>) -> Result<()> {
    batch.par_iter().try_for_each(|chunk| {
        write_object_if_absent(objects_root, &object_id(chunk), || {
            Ok(encode_chunk(chunk, ZSTD_LEVEL)?)
        })
    })?;
    batch.clear();
    Ok(())
}

fn batch_len() -> usize {
    rayon::current_num_threads().clamp(1, MAX_BATCH)
}

/// Exports `rows` at `app_data` with `proof` as a chapter 04 snapshot:
/// content-addressed objects under `objects_root`, and `manifest.id` +
/// `proof.pb` under `snapshot_dir`. Returns `None` if already published.
pub fn export_snapshot(
    objects_root: &Path,
    snapshot_dir: &Path,
    app_data: AppHashData,
    proof: &StateSyncProof,
    rows: &dyn axion_executor::Rows,
    params: &Params,
) -> Result<Option<ObjectId>> {
    let marker = snapshot_dir.join(MANIFEST_ID_FILE);
    if already_published(objects_root, snapshot_dir, &marker)? {
        File::open(snapshot_dir)?.sync_all()?;
        return Ok(None);
    }

    let mut proof_bytes = Vec::new();
    proof.encode(&mut proof_bytes).expect("Vec grows");
    if proof_bytes.len() as u64 > MAX_PROOF_BYTES {
        return Err(format!(
            "{PROOF_FILE} of {} bytes exceeds {MAX_PROOF_BYTES}",
            proof_bytes.len()
        )
        .into());
    }
    create_dir(objects_root)?;

    // `each` yields rows in key order, which interleaves the databases, so
    // one pass per database feeds the writer in manifest order.
    let expected_state_hash = app_data.state_hash;
    let mut writer = SnapshotWriter::new(*params);
    let (mut batch, most) = (Vec::new(), batch_len());
    for db in DATABASES {
        rows.each(&mut |key, (_, value)| {
            let Some(row_db) = axion_state_sync::database_of(key) else {
                return Err(format!("snapshot row under forbidden key {key:?}").into());
            };
            if row_db == db {
                batch.extend(writer.push(key, value)?);
                if batch.len() >= most {
                    write_chunks(objects_root, &mut batch)?;
                }
            }
            Ok(())
        })?;
    }
    let (last, built) = writer.finish(app_data)?;
    batch.extend(last);
    write_chunks(objects_root, &mut batch)?;
    if expected_state_hash != [0u8; 32] && built.state_hash != expected_state_hash {
        return Err(format!(
            "exported state hash {} != expected {}",
            hex::encode(built.state_hash),
            hex::encode(expected_state_hash)
        )
        .into());
    }

    write_atomic(
        &object_path(objects_root, &built.manifest_id),
        &encode_manifest(&built.manifest_bytes, ZSTD_LEVEL)?,
    )?;

    // Sync each referenced shard once, including objects reused from earlier exports.
    let mut synced = [false; 256];
    for id in std::iter::once(&built.manifest_id)
        .chain(built.manifest.iter_refs().map(|(_, _, chunk)| &chunk.id))
    {
        if !std::mem::replace(&mut synced[usize::from(id[0])], true) {
            File::open(objects_root.join(format!("{:02x}", id[0])))?.sync_all()?;
        }
    }
    File::open(objects_root)?.sync_all()?;

    // Publish the marker only after the objects and proof are durable.
    create_dir(snapshot_dir)?;
    write_atomic(&snapshot_dir.join(PROOF_FILE), &proof_bytes)?;
    let dir = File::open(snapshot_dir)?;
    dir.sync_all()?;
    write_atomic(&marker, hex::encode(built.manifest_id).as_bytes())?;
    dir.sync_all()?;
    Ok(Some(built.manifest_id))
}

/// Resolves the `objects/` directory for `snapshot_dir`: either
/// `<snapshot_dir>/objects` or `<snapshot_dir>/../../objects` (when inside
/// `<root>/snapshots/<road:020>`).
fn resolve_objects_root(snapshot_dir: &Path) -> Result<PathBuf> {
    let local = snapshot_dir.join(OBJECTS_DIR);
    if local.is_dir() {
        return Ok(local);
    }
    if let Some(root) = snapshot_dir.parent().and_then(Path::parent) {
        let shared = root.join(OBJECTS_DIR);
        if shared.is_dir() {
            return Ok(shared);
        }
    }
    Err(format!(
        "no {OBJECTS_DIR}/ directory found for {}",
        snapshot_dir.display()
    )
    .into())
}

/// Reads at most `max` bytes from `path`.
fn read_bounded(path: &Path, max: u64) -> Result<Vec<u8>> {
    let f = File::open(path)?;
    let mut out = Vec::new();
    f.take(max.saturating_add(1)).read_to_end(&mut out)?;
    if out.len() as u64 > max {
        return Err(format!("{} exceeds {max} bytes", path.display()).into());
    }
    Ok(out)
}

/// Opens `backend` in `data`, restoring the chapter 04 snapshot at
/// `snapshot_dir` into a temporary store and swapping it in atomically if
/// `data` is empty. Validation failure prevents promotion; staging cleanup
/// is best-effort. Reopening an installed restore does not read it again.
#[allow(clippy::too_many_arguments)]
pub fn open_dir(
    backend: Backend,
    data: &Path,
    keep: Retention,
    snapshot_dir: &Path,
    anchor: &TrustAnchor,
    now_secs: u64,
    chain_id: u64,
    expected: axion_storage::import::ChainParams,
    committee: &[u8],
    params: &Params,
) -> Result<(Box<dyn Store>, bool)> {
    let mut build = |store: &dyn State| {
        let snapshot = certify_directory(snapshot_dir, anchor, now_secs, chain_id, params)?;
        stage_snapshot(store, snapshot, anchor, expected, params)
    };
    let expected_app_hash = match anchor {
        TrustAnchor::AppHash(h) => Some(*h),
        TrustAnchor::EpochRegistry { .. } => None,
    };
    open_with(
        backend,
        data,
        keep,
        Some((expected_app_hash, &mut build)),
        committee,
    )
}

struct CertifiedManifest {
    objects_root: PathBuf,
    proof: StateSyncProof,
    manifest: Manifest,
    app_data: AppHashData,
    certified_app_hash: [u8; 32],
    proved: Option<VerifiedProof>,
}

fn certify_directory(
    snapshot_dir: &Path,
    anchor: &TrustAnchor,
    now_secs: u64,
    chain_id: u64,
    params: &Params,
) -> Result<CertifiedManifest> {
    // On fresh import, check anchor age before reading snapshot contents.
    anchor.check_age(now_secs).map_err(|e| e.to_string())?;

    let objects_root = resolve_objects_root(snapshot_dir)?;
    let id_raw = read_bounded(&snapshot_dir.join(MANIFEST_ID_FILE), MAX_MANIFEST_ID_BYTES)?;
    let id_hex = std::str::from_utf8(&id_raw)
        .map_err(|e| format!("{MANIFEST_ID_FILE}: invalid utf-8: {e}"))?;
    let id_bytes =
        hex::decode(id_hex.trim()).map_err(|e| format!("{MANIFEST_ID_FILE}: invalid hex: {e}"))?;
    let manifest_id: ObjectId = id_bytes
        .try_into()
        .map_err(|_| format!("{MANIFEST_ID_FILE}: expected 32-byte Blake3-256 hex"))?;

    let proof_bytes = read_bounded(&snapshot_dir.join(PROOF_FILE), MAX_PROOF_BYTES)?;
    let proof =
        StateSyncProof::decode(proof_bytes.as_slice()).map_err(|e| format!("{PROOF_FILE}: {e}"))?;

    let manifest_file = File::open(object_path(&objects_root, &manifest_id))?;
    let manifest_bytes = decode_manifest(manifest_file).map_err(|e| e.to_string())?;
    let parsed = Manifest::parse(&manifest_bytes).map_err(|e| e.to_string())?;
    let app_data = parsed.app_data().map_err(|e| e.to_owned())?;
    let road = app_data.height;

    // Validate proof (under epoch-registry anchor) and manifest M1..M5
    // before decoding any chunk objects from disk.
    let (certified_app_hash, proved) = certify(anchor, &proof, road)?;
    let (manifest, app_data) = verify_manifest_header(
        &manifest_bytes,
        manifest_id,
        chain_id,
        road,
        certified_app_hash,
        params,
    )?;
    Ok(CertifiedManifest {
        objects_root,
        proof,
        manifest,
        app_data,
        certified_app_hash,
        proved,
    })
}

fn stage_snapshot(
    store: &dyn State,
    snapshot: CertifiedManifest,
    anchor: &TrustAnchor,
    expected: axion_storage::import::ChainParams,
    params: &Params,
) -> Result<u64> {
    let CertifiedManifest {
        objects_root,
        proof,
        manifest,
        app_data,
        certified_app_hash,
        proved,
    } = snapshot;
    let road = app_data.height;
    // Verify and import chunks in bounded batches before promoting the store.
    let jobs = chunk_jobs(&manifest);
    let (mut tally, mut checker) = (ChunkTally::default(), Checker::new(road));
    store.import(&mut ChunkRows {
        objects_root: &objects_root,
        jobs: jobs.iter(),
        params,
        batch: Vec::new().into_iter(),
        chunk: Vec::new(),
        offset: 0,
        tally: &mut tally,
        checker: &mut checker,
    })?;
    crash::point("rows");
    let snapshot = tally.finish(manifest, app_data, certified_app_hash)?;
    let verified = verify_anchor(anchor, &proof, proved, snapshot, road)?;
    if checker.lattice.checksum() != verified.snapshot.app_data.state_hash {
        return Err("imported state hash does not match verified snapshot".into());
    }
    checker.start(
        store,
        verified.proof.app_hash,
        expected,
        Some(verified.proof.header_hash),
    )?;
    Ok(road)
}

/// Streams `(key, Row)` pairs for [`State::import`] out of chapter 04
/// chunks, which it reads, decodes and verifies at most [`MAX_BATCH`] at a
/// time.
struct ChunkRows<'a> {
    objects_root: &'a Path,
    jobs: std::slice::Iter<'a, ChunkJob<'a>>,
    params: &'a Params,
    batch: std::vec::IntoIter<Vec<u8>>,
    chunk: Vec<u8>,
    offset: usize,
    tally: &'a mut ChunkTally,
    checker: &'a mut Checker,
}

impl ChunkRows<'_> {
    /// Reads and verifies the next batch of chunks; false once none is left.
    fn refill(&mut self) -> Result<bool> {
        let jobs: Vec<_> = self.jobs.by_ref().take(batch_len()).collect();
        let (objects_root, params) = (self.objects_root, self.params);
        let verified = jobs
            .par_iter()
            .map(|job| -> Result<_> {
                let f = File::open(object_path(objects_root, &job.chunk_ref.id))?;
                let chunk = decode_chunk(f, job.chunk_ref.length as usize)?;
                let outcome = verify_chunk(job, &chunk, params)?;
                Ok((chunk, outcome))
            })
            .collect::<Result<Vec<_>>>()?;
        let mut chunks = Vec::with_capacity(verified.len());
        for (chunk, outcome) in verified {
            self.tally.add(outcome);
            chunks.push(chunk);
        }
        self.batch = chunks.into_iter();
        Ok(!jobs.is_empty())
    }
}

impl Iterator for ChunkRows<'_> {
    type Item = Result<(Vec<u8>, axion_executor::Row)>;

    fn next(&mut self) -> Option<Self::Item> {
        while self.offset == self.chunk.len() {
            if let Some(chunk) = self.batch.next() {
                (self.chunk, self.offset) = (chunk, 0);
                continue;
            }
            match self.refill() {
                Ok(true) => {}
                Ok(false) => return None,
                Err(e) => return Some(Err(e)),
            }
        }
        let row = match row_at(&self.chunk, self.offset) {
            Ok(row) => row,
            Err(e) => return Some(Err(e.into())),
        };
        self.offset += row.framed.len();
        let Some(db) = database_of(row.key) else {
            return Some(Err("row key of no database".into()));
        };
        Some(self.checker.row(db, row.key.to_vec(), row.value.to_vec()))
    }
}

/// Periodic chapter 04 state-sync snapshot producer, running off the execution
/// critical path.
pub struct Producer {
    root: PathBuf,
    every: u64,
    epochs: (u64, u64),
    pending: BTreeMap<u64, Pending>,
    writing: Option<thread::JoinHandle<()>>,
}

#[derive(Default)]
struct Pending {
    app_data: Option<AppHashData>,
    proof: StateSyncProof,
    rows: Option<Arc<dyn axion_executor::Rows>>,
}

impl Producer {
    pub fn new(root: PathBuf, every: u64, epochs: (u64, u64)) -> Result<Self> {
        // Every multiple of an `every` that the epoch length divides falls on
        // the same offset in its epoch; when that is the closing road, none
        // is wanted.
        let (first, length) = epochs;
        if every.is_multiple_of(length) && first % length == 1 % length {
            return Err(format!(
                "every multiple of {every} roads closes an epoch, so no snapshot would be written"
            )
            .into());
        }
        create_dir(&root.join(OBJECTS_DIR))?;
        create_dir(&root.join(SNAPSHOTS_DIR))?;
        for entry in fs::read_dir(root.join(SNAPSHOTS_DIR))? {
            let path = entry?.path();
            if path.extension().is_some_and(|e| e == "tmp") {
                let _ = fs::remove_dir_all(path);
            }
        }
        Ok(Self {
            root,
            every,
            epochs,
            pending: BTreeMap::new(),
            writing: None,
        })
    }

    pub fn every(&self) -> u64 {
        self.every
    }

    pub fn wants(&self, road: u64) -> bool {
        road.is_multiple_of(self.every)
            && road
                .checked_sub(self.epochs.0)
                .is_some_and(|r| !(r + 1).is_multiple_of(self.epochs.1))
    }

    pub fn executed(&mut self, road: u64, app_data: AppHashData) {
        if self.wants(road) {
            self.pending.entry(road).or_default().app_data = Some(app_data);
        }
    }

    pub fn verified(&mut self, road: u64, qc: FullCommitQc, blocks: Vec<Block>) {
        if self.wants(road) {
            let proof = &mut self.pending.entry(road).or_default().proof;
            (proof.commit_qc, proof.lane_blocks) = (Some(qc), blocks);
        }
    }

    pub fn signed(&mut self, road: u64, qc: &AppQc) {
        if self.wants(road) {
            self.pending.entry(road).or_default().proof.app_qc = Some(qc.clone());
        }
    }

    pub fn saved(&mut self, road: u64, rows: &Arc<dyn axion_executor::Rows>) {
        self.pending.retain(|&r, p| r >= road || p.rows.is_some());
        if let Some(p) = self.pending.get_mut(&road) {
            p.rows = Some(rows.clone());
        }
    }

    pub fn poll(&mut self, checked: u64) {
        self.pending.retain(|&road, p| {
            let kept = road > checked
                || (p.app_data.is_some()
                    && p.proof.commit_qc.is_some()
                    && p.proof.app_qc.is_some());
            if !kept {
                tracing::warn!(
                    road,
                    "no chapter 04 snapshot: road was checked without full proof/app_data"
                );
            }
            kept
        });
        let Some(road) = self
            .pending
            .range(..=checked)
            .rev()
            .filter(|(_, p)| p.rows.is_some() && p.app_data.is_some())
            .map(|(r, _)| *r)
            .next()
        else {
            return;
        };
        self.pending = self.pending.split_off(&road);
        if self.writing.as_ref().is_some_and(|w| !w.is_finished()) {
            return;
        }
        let later = self.pending.split_off(&(road + 1));
        let Pending {
            app_data,
            proof,
            rows,
        } = std::mem::replace(&mut self.pending, later)
            .remove(&road)
            .expect("ready road");
        let app_data = app_data.expect("app_data");
        let rows = rows.expect("rows");
        let root = self.root.clone();
        self.writing = Some(crate::priority::spawn(
            "state-sync",
            move || match publish_periodic(&root, road, app_data, &proof, &*rows) {
                Ok(Some(id)) => tracing::info!(
                    road,
                    manifest_id = %hex::encode(id),
                    "wrote chapter 04 snapshot"
                ),
                Ok(None) => tracing::debug!(road, "chapter 04 snapshot already published"),
                Err(e) => tracing::error!(road, error = %e, "writing chapter 04 snapshot"),
            },
        ));
    }

    #[cfg(test)]
    pub fn wait(&mut self) {
        if let Some(writing) = self.writing.take() {
            writing.join().unwrap();
        }
    }
}

fn publish_periodic(
    root: &Path,
    road: u64,
    app_data: AppHashData,
    proof: &StateSyncProof,
    rows: &dyn axion_executor::Rows,
) -> Result<Option<ObjectId>> {
    let objects_root = root.join(OBJECTS_DIR);
    let snapshots_root = root.join(SNAPSHOTS_DIR);
    let snap_dir = snapshots_root.join(format!("{road:020}"));
    let id = export_snapshot(
        &objects_root,
        &snap_dir,
        app_data,
        proof,
        rows,
        &Params::PROTOCOL,
    )?;
    prune_old_snapshots(&snapshots_root, &objects_root)?;
    Ok(id)
}

fn prune_old_snapshots(snapshots_root: &Path, objects_root: &Path) -> Result<()> {
    let mut dirs = Vec::new();
    for entry in fs::read_dir(snapshots_root)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(s) = name.to_str() else { continue };
        if s.len() != 20 || !s.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let path = entry.path();
        if !fs::metadata(&path)?.is_dir() {
            continue;
        }
        // Only a genuinely absent marker identifies an unfinished export.
        // An unreadable marker must not cost us a published snapshot.
        match fs::symlink_metadata(path.join(MANIFEST_ID_FILE)) {
            Ok(_) => dirs.push(name),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let _ = fs::remove_dir_all(path);
            }
            Err(e) => return Err(e.into()),
        }
    }
    dirs.sort();
    let drop_count = dirs.len().saturating_sub(KEPT);
    // Validate the retained manifests before retiring any recovery point.
    let kept = dirs[drop_count..]
        .iter()
        .map(|kept| snapshots_root.join(kept));
    let live = match live_objects(objects_root, kept) {
        Ok(live) => live,
        Err(e) => {
            tracing::warn!(error = %e, "not pruning chapter 04 snapshots or objects");
            return Ok(());
        }
    };
    for old in &dirs[..drop_count] {
        if let Err(e) = fs::remove_dir_all(snapshots_root.join(old)) {
            tracing::warn!(error = %e, "could not remove old snapshot, skipping object collection");
            return Ok(());
        }
    }
    for shard in fs::read_dir(objects_root)? {
        let shard_path = shard?.path();
        if !shard_path.is_dir() {
            continue;
        }
        for obj in fs::read_dir(&shard_path)? {
            let obj_path = obj?.path();
            let Some(name) = obj_path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            // Only this producer writes objects, so a temporary file is one a
            // crashed write left.
            let unused = name.ends_with(".tmp")
                || hex::decode(name)
                    .ok()
                    .and_then(|raw| ObjectId::try_from(raw).ok())
                    .is_some_and(|id| !live.contains(&id));
            if unused {
                let _ = fs::remove_file(&obj_path);
            }
        }
    }
    Ok(())
}

/// The manifests and chunks that the snapshots in `dirs` reference.
fn live_objects(
    objects_root: &Path,
    dirs: impl Iterator<Item = PathBuf>,
) -> Result<HashSet<ObjectId>> {
    let mut live = HashSet::new();
    for dir in dirs {
        let marker = dir.join(MANIFEST_ID_FILE);
        if !fs::metadata(&marker)?.is_file() {
            return Err(format!("{} is not a file", marker.display()).into());
        }
        let (manifest_id, manifest, _) = inspect_manifest(&dir, objects_root)?;
        live.insert(manifest_id);
        live.extend(manifest.iter_refs().map(|(_, _, r)| r.id));
    }
    Ok(live)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axion_executor::{Row, VisitError};
    use axion_giga::cursor::cursor_value;
    use axion_giga::epochs::Epoch;
    use axion_lthash::LtHash;
    use axion_state_layout::flat::Database;
    use axion_state_sync::{AnchorSource, MAX_ANCHOR_AGE};

    struct MemRows(Vec<(Vec<u8>, Row)>);

    impl axion_executor::Rows for MemRows {
        fn get(
            &self,
            key: &[u8],
        ) -> std::result::Result<Option<Row>, axion_engine::StateReadError> {
            Ok(self
                .0
                .iter()
                .find(|(k, _)| k == key)
                .map(|(_, r)| r.clone()))
        }

        fn prefixed(
            &self,
            prefix: &[u8],
        ) -> std::result::Result<Vec<(Vec<u8>, Row)>, axion_engine::StateReadError> {
            Ok(self
                .0
                .iter()
                .filter(|(k, _)| k.starts_with(prefix))
                .cloned()
                .collect())
        }

        fn each(
            &self,
            visit: &mut dyn FnMut(
                &[u8],
                &Row,
            ) -> std::result::Result<
                (),
                Box<dyn std::error::Error + Send + Sync>,
            >,
        ) -> std::result::Result<(), VisitError> {
            for (k, r) in &self.0 {
                visit(k, r).map_err(VisitError::Visitor)?;
            }
            Ok(())
        }
    }

    fn flat_row(db: Database, height: u64, payload: &[u8]) -> Row {
        let mut raw = Vec::with_capacity(9 + payload.len());
        raw.push(0);
        raw.extend_from_slice(&height.to_be_bytes());
        raw.extend_from_slice(payload);
        (db, raw)
    }

    fn signed_fixture(dir: &Path) -> (PathBuf, AppHashData, StateSyncProof, Vec<Epoch>, u64, u64) {
        use axion_p2p::autobahn::{
            msg_hash, AppProposal, CommitVote, FullCommitQc, MsgKind, PublicKey, RoadBlockHeader,
            Signature, Timestamp,
        };

        let seed = [7u8; 32];
        let pk: [u8; 32] = axion_p2p::ed25519::public(&seed);
        let road = 150u64;
        let chain_id = 1328u64;
        let gas_limit = 10_000_000u64;

        let header = RoadBlockHeader {
            index: Some(road),
            epoch_index: Some(0),
            timestamp: Some(Timestamp {
                seconds: Some(1_700_000_000),
                nanos: Some(0),
            }),
            parent_hash: Some(vec![0xaa; 32]),
            lane_ranges: Vec::new(),
        };
        let header_hash = axion_p2p::autobahn::hash(&header);

        let ep_params = axion_giga::epochs::EpochParams {
            first_road: 1,
            params: Default::default(),
            weights: vec![(pk, 1)],
        };
        let reg = ep_params.genesis().unwrap();
        let reg_bytes = reg.encode();
        let cursor_payload = cursor_value(
            road,
            &[0x11; 32],
            &header_hash,
            gas_limit,
            &[
                alloy_primitives::U256::from(1_000_000_000u64),
                alloy_primitives::U256::from(1_000_000_000u64),
            ],
        );

        let rows_vec = vec![
            (
                b"autobahn/epoch_registry".to_vec(),
                flat_row(Database::Misc, road, &reg_bytes),
            ),
            (
                b"evmonly/cursor".to_vec(),
                flat_row(Database::Misc, road, &cursor_payload),
            ),
        ];
        let mut acc = LtHash::new();
        for (k, (_, v)) in &rows_vec {
            acc.update(k, None, Some(v));
        }
        let app_data = AppHashData {
            chain_id,
            height: road,
            block_hash: header_hash,
            state_hash: acc.checksum(),
            bud_hash: [0x22; 32],
            receipt_hash: [0x33; 32],
            previous: [0x44; 32],
        };
        let app_hash = app_data.hash();

        let commit_vote = CommitVote {
            header: Some(header),
            view_number: Some(1),
        };
        let commit_sig = axion_p2p::ed25519::sign(
            &seed,
            Some(axion_p2p::verify::TAG),
            &msg_hash(MsgKind::CommitVote, &commit_vote),
        )
        .to_vec();
        let app_vote = AppProposal {
            road_index: Some(road),
            epoch_index: Some(0),
            app_hash: Some(app_hash.to_vec()),
        };
        let app_sig = axion_p2p::ed25519::sign(
            &seed,
            Some(axion_p2p::verify::TAG),
            &msg_hash(MsgKind::AppVote, &app_vote),
        )
        .to_vec();

        let pub_key = Some(PublicKey {
            ed25519: Some(pk.to_vec()),
        });
        let proof = StateSyncProof {
            commit_qc: Some(FullCommitQc {
                qc: Some(axion_p2p::autobahn::CommitQc {
                    vote: Some(commit_vote),
                    sigs: vec![Signature {
                        key: pub_key.clone(),
                        sig: Some(commit_sig),
                    }],
                }),
                headers: Vec::new(),
            }),
            lane_blocks: Vec::new(),
            app_qc: Some(AppQc {
                vote: Some(app_vote),
                sigs: vec![Signature {
                    key: pub_key,
                    sig: Some(app_sig),
                }],
            }),
        };

        let snap_dir = dir.join("snap");
        let objects_dir = snap_dir.join(OBJECTS_DIR);
        let rows = MemRows(rows_vec);
        assert!(export_snapshot(
            &objects_dir,
            &snap_dir,
            app_data,
            &proof,
            &rows,
            &Params::PROTOCOL,
        )
        .unwrap()
        .is_some());
        assert!(is_snapshot_dir(&snap_dir));
        (
            snap_dir,
            app_data,
            proof,
            reg.epochs().to_vec(),
            chain_id,
            gas_limit,
        )
    }

    #[test]
    fn keeps_an_already_published_snapshot() {
        let tmp = tempfile::tempdir().unwrap();
        let (snap_dir, app_data, _, _, _, _) = signed_fixture(tmp.path());
        let proof_path = snap_dir.join(PROOF_FILE);
        let marker_path = snap_dir.join(MANIFEST_ID_FILE);
        let proof_before = fs::read(&proof_path).unwrap();
        let marker_before = fs::read(&marker_path).unwrap();

        let exported = export_snapshot(
            &snap_dir.join(OBJECTS_DIR),
            &snap_dir,
            app_data,
            &StateSyncProof::default(),
            &MemRows(Vec::new()),
            &Params::PROTOCOL,
        )
        .unwrap();

        assert_eq!(exported, None);
        assert_eq!(fs::read(proof_path).unwrap(), proof_before);
        assert_eq!(fs::read(marker_path).unwrap(), marker_before);
    }

    fn periodic_fixture(road: u64) -> (AppHashData, StateSyncProof, MemRows) {
        let app_data = AppHashData {
            chain_id: 1,
            height: road,
            block_hash: [0; 32],
            state_hash: [0; 32],
            bud_hash: [0; 32],
            receipt_hash: [0; 32],
            previous: [0; 32],
        };
        let proof = StateSyncProof::default();
        let rows = MemRows(vec![(
            b"evmonly/cursor".to_vec(),
            flat_row(Database::Misc, road, b"cursor"),
        )]);
        (app_data, proof, rows)
    }

    #[test]
    fn repairs_incomplete_snapshots_and_prunes_on_retry() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let road = 3;
        let (app_data, proof, rows) = periodic_fixture(road);
        let publish = || publish_periodic(root, road, app_data, &proof, &rows).unwrap();
        let id = publish().unwrap();
        let snapshots = root.join(SNAPSHOTS_DIR);
        let snap = snapshots.join(format!("{road:020}"));
        let objects = root.join(OBJECTS_DIR);
        let manifest = object_path(&objects, &id);
        let parsed = read_manifest(File::open(&manifest).unwrap()).unwrap();
        let chunk = object_path(&objects, &parsed.iter_refs().next().unwrap().2.id);
        for missing in [snap.join(PROOF_FILE), manifest.clone(), chunk] {
            fs::remove_file(&missing).unwrap();
            assert_eq!(publish(), Some(id));
            assert!(missing.is_file());
        }
        fs::write(&manifest, encode_manifest(b"invalid", ZSTD_LEVEL).unwrap()).unwrap();
        assert_eq!(publish(), Some(id));
        assert!(read_manifest(File::open(&manifest).unwrap()).is_ok());

        for old in 1..road {
            let dir = snapshots.join(format!("{old:020}"));
            fs::create_dir(&dir).unwrap();
            for file in [MANIFEST_ID_FILE, PROOF_FILE] {
                fs::copy(snap.join(file), dir.join(file)).unwrap();
            }
        }
        assert_eq!(publish(), None);
        assert!(!snapshots.join(format!("{:020}", 1)).exists());
        assert!(snapshots.join(format!("{:020}", 2)).is_dir());
        assert!(snap.is_dir());
    }

    #[test]
    fn export_and_restore_under_both_anchors_and_atomic_rejection() {
        let tmp = tempfile::tempdir().unwrap();
        let (snap_dir, app_data, _proof, epochs, chain_id, gas_limit) = signed_fixture(tmp.path());
        let keep = Retention {
            roads: 0,
            prune: false,
        };

        // 1. Restore under EpochRegistry anchor within MAX_ANCHOR_AGE.
        let data1 = tmp.path().join("data-epoch");
        fs::create_dir_all(&data1).unwrap();
        let epoch_anchor = TrustAnchor::EpochRegistry {
            epochs: epochs.clone(),
            source: AnchorSource::Genesis {
                genesis_time_secs: 1_700_000_000,
            },
        };
        let (store1, fresh1) = open_dir(
            Backend::Redb,
            &data1,
            keep,
            &snap_dir,
            &epoch_anchor,
            1_700_000_000 + MAX_ANCHOR_AGE,
            chain_id,
            axion_storage::import::tests::chain(gas_limit),
            b"committee",
            &Params::PROTOCOL,
        )
        .unwrap();
        assert!(fresh1);
        assert_eq!(store1.load().unwrap().unwrap().0, app_data.height + 1);
        drop(store1);

        // 2. Restore under AppHash anchor (no age limit even at u64::MAX).
        let data2 = tmp.path().join("data-apphash");
        fs::create_dir_all(&data2).unwrap();
        let app_anchor = TrustAnchor::AppHash(app_data.hash());
        let mut changed = epochs[0].params;
        changed.max_txs -= 1;
        let err = open_dir(
            Backend::Redb,
            &data2,
            keep,
            &snap_dir,
            &app_anchor,
            u64::MAX,
            chain_id,
            axion_storage::import::ChainParams {
                first_road: 1,
                params: changed,
                gas_limit,
            },
            b"committee",
            &Params::PROTOCOL,
        )
        .err()
        .expect("a valid hash does not override genesis parameters");
        assert!(err.to_string().contains("differ from genesis"), "{err}");
        assert!(!Backend::Redb.open(&data2, keep).unwrap().has_tip().unwrap());
        let (store2, fresh2) = open_dir(
            Backend::Redb,
            &data2,
            keep,
            &snap_dir,
            &app_anchor,
            u64::MAX,
            chain_id,
            axion_storage::import::tests::chain(gas_limit),
            b"committee",
            &Params::PROTOCOL,
        )
        .unwrap();
        assert!(fresh2);
        assert_eq!(store2.load().unwrap().unwrap().0, app_data.height + 1);
        drop(store2);

        // 3. A fresh import checks age before opening the snapshot.
        let data3 = tmp.path().join("data-expired");
        fs::create_dir_all(&data3).unwrap();
        for snapshot in [&snap_dir, &tmp.path().join("missing-snapshot")] {
            let err = open_dir(
                Backend::Redb,
                &data3,
                keep,
                snapshot,
                &epoch_anchor,
                1_700_000_000 + MAX_ANCHOR_AGE + 1,
                chain_id,
                axion_storage::import::tests::chain(gas_limit),
                b"committee",
                &Params::PROTOCOL,
            )
            .err()
            .expect("expired anchor must fail");
            assert!(err.to_string().contains("ANCHOR_TOO_OLD"), "{err}");
        }
        // Atomicity check: the store must have no committed tip or state.
        let untouched = Backend::Redb.open(&data3, keep).unwrap();
        assert!(!untouched.has_tip().unwrap());
        assert!(untouched.load().unwrap().is_none());
    }

    #[test]
    fn producer_refuses_an_interval_that_only_hits_closing_roads() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        assert!(Producer::new(root.clone(), 10, (1, 10)).is_err());
        assert!(Producer::new(root.clone(), 20, (11, 10)).is_err());
        assert!(Producer::new(root.clone(), 1, (5, 1)).is_err());
        assert!(Producer::new(root.clone(), 5, (1, 10)).is_ok());
        assert!(Producer::new(root, 10, (0, 10)).is_ok());
    }

    #[test]
    fn pruning_skips_failed_exports_and_keeps_objects_of_unreadable_snapshots() {
        let dir = tempfile::tempdir().unwrap();
        let (snapshots, objects) = (dir.path().join(SNAPSHOTS_DIR), dir.path().join(OBJECTS_DIR));
        for road in [1u64, 2] {
            let snap = snapshots.join(format!("{road:020}"));
            fs::create_dir_all(&snap).unwrap();
            fs::write(snap.join(MANIFEST_ID_FILE), b"not hex").unwrap();
        }
        let failed = snapshots.join(format!("{:020}", 3));
        fs::create_dir_all(&failed).unwrap();
        fs::write(failed.join(PROOF_FILE), b"").unwrap();
        let object = object_path(&objects, &[7; 32]);
        fs::create_dir_all(object.parent().unwrap()).unwrap();
        fs::write(&object, b"chunk").unwrap();

        prune_old_snapshots(&snapshots, &objects).unwrap();

        assert!(snapshots.join(format!("{:020}", 1)).exists());
        assert!(snapshots.join(format!("{:020}", 2)).exists());
        assert!(!failed.exists());
        assert!(object.exists());
    }

    #[test]
    fn pruning_keeps_the_previous_snapshot_until_both_retained_manifests_validate() {
        let tmp = tempfile::tempdir().unwrap();
        let snapshots = tmp.path().join(SNAPSHOTS_DIR);
        let objects = tmp.path().join(OBJECTS_DIR);
        let snapshot = |road: u64| snapshots.join(format!("{road:020}"));
        let [old, middle, newest] = [1, 2, 3].map(|road| {
            let (app_data, proof, rows) = periodic_fixture(road);
            let id = export_snapshot(
                &objects,
                &snapshot(road),
                app_data,
                &proof,
                &rows,
                &Params::PROTOCOL,
            )
            .unwrap()
            .unwrap();
            object_path(&objects, &id)
        });
        let prune = || prune_old_snapshots(&snapshots, &objects).unwrap();
        let marker = snapshot(2).join(MANIFEST_ID_FILE);
        let id = fs::read(&marker).unwrap();
        fs::remove_file(&marker).unwrap();
        fs::create_dir(&marker).unwrap();
        prune();
        assert!(marker.is_dir());
        assert!(snapshot(1).exists());
        fs::remove_dir(&marker).unwrap();
        let mut oversized = id.clone();
        oversized.resize(MAX_MANIFEST_ID_BYTES as usize + 1, b' ');
        fs::write(&marker, oversized).unwrap();
        prune();
        assert!(snapshot(1).exists());
        fs::write(&marker, id).unwrap();

        // A missing object and a parseable manifest stored under the wrong ID
        // must both preserve the old directory and its unique objects.
        let original = fs::read(&middle).unwrap();
        fs::remove_file(&middle).unwrap();
        prune();
        assert!(inspect_dir(&snapshot(1)).is_ok());
        fs::copy(&newest, &middle).unwrap();
        prune();
        assert!(inspect_dir(&snapshot(1)).is_ok());

        fs::write(&middle, original).unwrap();
        prune();
        assert!(!snapshot(1).exists());
        assert!(!old.exists());
        assert!(inspect_dir(&snapshot(2)).is_ok());
        assert!(inspect_dir(&snapshot(3)).is_ok());
    }

    #[test]
    fn producer_writes_and_restores_periodic_snapshot() {
        let tmp = tempfile::tempdir().unwrap();
        let (snap_dir, app_data, proof, epochs, chain_id, gas_limit) = signed_fixture(tmp.path());
        // Reuse the fixture rows by reading them back from the exported snapshot.
        let root = tmp.path().join("periodic");
        let mut producer = Producer::new(root.clone(), 50, (1, 108_000)).unwrap();
        assert!(producer.wants(150));
        assert!(!producer.wants(151));
        assert!(!producer.wants(108_000));

        // Build MemRows from the fixture's restored store.
        let seed_data = tmp.path().join("seed");
        fs::create_dir_all(&seed_data).unwrap();
        let keep = Retention {
            roads: 0,
            prune: false,
        };
        let (seed_store, _) = open_dir(
            Backend::Redb,
            &seed_data,
            keep,
            &snap_dir,
            &TrustAnchor::AppHash(app_data.hash()),
            0,
            chain_id,
            axion_storage::import::tests::chain(gas_limit),
            b"committee",
            &Params::PROTOCOL,
        )
        .unwrap();
        let (_, _, _, _, state) = seed_store.load().unwrap().unwrap();
        let rows: Arc<dyn axion_executor::Rows> = state.base().unwrap().clone();

        producer.executed(150, app_data);
        producer.verified(150, proof.commit_qc.unwrap(), proof.lane_blocks);
        producer.signed(150, proof.app_qc.as_ref().unwrap());
        producer.saved(150, &rows);
        producer.poll(150);
        producer.wait();

        let produced_dir = root.join(SNAPSHOTS_DIR).join("00000000000000000150");
        assert!(is_snapshot_dir(&produced_dir));

        let restored_data = tmp.path().join("restored");
        fs::create_dir_all(&restored_data).unwrap();
        let (restored, fresh) = open_dir(
            Backend::Redb,
            &restored_data,
            keep,
            &produced_dir,
            &TrustAnchor::EpochRegistry {
                epochs,
                source: AnchorSource::Unchecked,
            },
            0,
            chain_id,
            axion_storage::import::tests::chain(gas_limit),
            b"committee",
            &Params::PROTOCOL,
        )
        .unwrap();
        assert!(fresh);
        assert_eq!(restored.load().unwrap().unwrap().0, 151);
    }
}
