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

use prost::Message;
use rayon::prelude::*;
use seth_giga::apphash::AppHashData;
use seth_p2p::autobahn::{AppQc, Block, FullCommitQc, StateSyncProof};
use seth_state_sync::{
    build_snapshot, decode_chunk, decode_manifest, encode_chunk, encode_manifest, object_id,
    parse_chunk_rows, verify_full_import, Manifest, ObjectId, Params, TrustAnchor,
};

use crate::import::{database_of, open_with, Checker};
use crate::storage::{crash, Backend, Result, Retention, State, Store};

const MANIFEST_ID_FILE: &str = "manifest.id";
const PROOF_FILE: &str = "proof.pb";
const OBJECTS_DIR: &str = "objects";
const SNAPSHOTS_DIR: &str = "snapshots";
/// Maximum serialized `StateSyncProof` size read from disk: 16 MiB.
const MAX_PROOF_BYTES: u64 = 16 << 20;
/// Latest periodic snapshots kept by [`Producer`].
const KEPT: usize = 2;
/// Zstandard compression level for exported chapter 04 objects.
const ZSTD_LEVEL: i32 = 1;

/// Returns true when `path` looks like a chapter 04 snapshot directory.
pub fn is_snapshot_dir(path: &Path) -> bool {
    path.is_dir() && path.join(MANIFEST_ID_FILE).is_file()
}

fn object_path(objects_root: &Path, id: &ObjectId) -> PathBuf {
    let hex_id = hex::encode(id);
    objects_root.join(&hex_id[..2]).join(&hex_id)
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

fn write_object_if_absent(objects_root: &Path, id: &ObjectId, wire: &[u8]) -> Result<()> {
    let path = object_path(objects_root, id);
    if path.exists() {
        return Ok(());
    }
    write_atomic(&path, wire)
}

/// Exports `rows` at `app_data` with `proof` as a chapter 04 snapshot:
/// content-addressed objects under `objects_root`, and `manifest.id` +
/// `proof.pb` under `snapshot_dir`.
pub fn export_snapshot(
    objects_root: &Path,
    snapshot_dir: &Path,
    app_data: AppHashData,
    proof: &StateSyncProof,
    rows: &dyn seth_executor::Rows,
    params: &Params,
) -> Result<ObjectId> {
    let mut by_db: [Vec<(Vec<u8>, Vec<u8>)>; 4] = Default::default();
    rows.each(&mut |key, (_, value)| {
        let Some(db) = seth_state_sync::database_of(key) else {
            return Err(format!("snapshot row under forbidden key {:?}", key).into());
        };
        let idx = seth_state_sync::rows::db_index(db);
        by_db[idx].push((key.to_vec(), value.to_vec()));
        Ok(())
    })?;
    for db_rows in &mut by_db {
        db_rows.sort_by(|a, b| a.0.cmp(&b.0));
    }
    let refs: [Vec<(&[u8], &[u8])>; 4] = std::array::from_fn(|i| {
        by_db[i]
            .iter()
            .map(|(k, v)| (k.as_slice(), v.as_slice()))
            .collect()
    });
    let expected_state_hash = app_data.state_hash;
    let built = build_snapshot(app_data, [&refs[0], &refs[1], &refs[2], &refs[3]], params)
        .map_err(|e| e.to_string())?;
    if expected_state_hash != [0u8; 32] && built.state_hash != expected_state_hash {
        return Err(format!(
            "exported state hash {} != expected {}",
            hex::encode(built.state_hash),
            hex::encode(expected_state_hash)
        )
        .into());
    }

    // Encode and write chunks in parallel; existing identical chunks are skipped.
    built
        .chunks
        .par_iter()
        .try_for_each(|chunk| -> Result<()> {
            let id = object_id(chunk);
            let wire = encode_chunk(chunk, ZSTD_LEVEL).map_err(|e| e.to_string())?;
            write_object_if_absent(objects_root, &id, &wire)
        })?;

    let manifest_wire =
        encode_manifest(&built.manifest_bytes, ZSTD_LEVEL).map_err(|e| e.to_string())?;
    write_object_if_absent(objects_root, &built.manifest_id, &manifest_wire)?;

    // Publish proof.pb first, then manifest.id atomically last so
    // is_snapshot_dir() only sees a complete snapshot (and never removes a
    // co-located objects/ subdirectory).
    fs::create_dir_all(snapshot_dir)?;
    let mut proof_bytes = Vec::new();
    proof.encode(&mut proof_bytes).expect("Vec grows");
    write_atomic(&snapshot_dir.join(PROOF_FILE), &proof_bytes)?;
    write_atomic(
        &snapshot_dir.join(MANIFEST_ID_FILE),
        hex::encode(built.manifest_id).as_bytes(),
    )?;
    Ok(built.manifest_id)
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
/// `data` is empty. Any verification failure discards all temporary state and
/// leaves `data` untouched.
#[allow(clippy::too_many_arguments)]
pub fn open_dir(
    backend: Backend,
    data: &Path,
    keep: Retention,
    snapshot_dir: &Path,
    anchor: &TrustAnchor,
    now_secs: u64,
    chain_id: u64,
    gas_limit: u64,
    committee: &[u8],
    params: &Params,
) -> Result<(Box<dyn Store>, bool)> {
    let mut build = |store: &dyn State| -> Result<u64> {
        // Enforce trust-anchor age before reading any untrusted snapshot files.
        anchor.check_age(now_secs).map_err(|e| e.to_string())?;

        let objects_root = resolve_objects_root(snapshot_dir)?;
        let id_raw = read_bounded(&snapshot_dir.join(MANIFEST_ID_FILE), 256)?;
        let id_hex = std::str::from_utf8(&id_raw)
            .map_err(|e| format!("{MANIFEST_ID_FILE}: invalid utf-8: {e}"))?;
        let id_bytes = hex::decode(id_hex.trim())
            .map_err(|e| format!("{MANIFEST_ID_FILE}: invalid hex: {e}"))?;
        let manifest_id: ObjectId = id_bytes
            .try_into()
            .map_err(|_| format!("{MANIFEST_ID_FILE}: expected 32-byte Blake3-256 hex"))?;

        let proof_bytes = read_bounded(&snapshot_dir.join(PROOF_FILE), MAX_PROOF_BYTES)?;
        let proof = StateSyncProof::decode(proof_bytes.as_slice())
            .map_err(|e| format!("{PROOF_FILE}: {e}"))?;

        let manifest_file = File::open(object_path(&objects_root, &manifest_id))?;
        let manifest_bytes = decode_manifest(manifest_file).map_err(|e| e.to_string())?;
        let parsed = Manifest::parse(&manifest_bytes).map_err(|e| e.to_string())?;
        let app_data = parsed.app_data().map_err(|e| e.to_owned())?;
        let road = app_data.height;

        // Validate proof (under epoch-registry anchor) and manifest M1..M5
        // before decoding any chunk objects from disk.
        let certified_app_hash = match anchor {
            TrustAnchor::EpochRegistry { epochs, .. } => {
                seth_state_sync::verify_proof(&proof, epochs, road, None)
                    .map_err(|e| e.to_string())?
                    .app_hash
            }
            TrustAnchor::AppHash(h) => *h,
        };
        let (parsed, _) = seth_state_sync::verify_manifest_header(
            &manifest_bytes,
            manifest_id,
            chain_id,
            road,
            certified_app_hash,
            params,
        )
        .map_err(|e| e.to_string())?;

        // Decode all chunks referenced by the manifest in parallel, enforcing
        // chapter 04 §4.6 transport bounds on every object.
        let refs: Vec<(ObjectId, usize)> = parsed
            .iter_refs()
            .map(|(_, _, r)| (r.id, r.length as usize))
            .collect();
        let chunks: Vec<Vec<u8>> = refs
            .par_iter()
            .map(|&(id, len)| -> Result<Vec<u8>> {
                let f = File::open(object_path(&objects_root, &id))?;
                decode_chunk(f, len).map_err(|e| e.to_string().into())
            })
            .collect::<Result<Vec<_>>>()?;

        let verified = verify_full_import(
            anchor,
            now_secs,
            &proof,
            &manifest_bytes,
            manifest_id,
            &chunks,
            chain_id,
            road,
            params,
        )
        .map_err(|e| e.to_string())?;

        // Stream all verified rows into the replaceable storage backend.
        let mut checker = Checker::new(road);
        let mut iter = ChunkRows::new(&chunks, &mut checker);
        store.import(&mut iter)?;
        crash::point("rows");
        if checker.lattice.checksum() != verified.snapshot.app_data.state_hash {
            return Err("imported state hash does not match verified snapshot".into());
        }
        checker.start(
            store,
            verified.proof.app_hash,
            gas_limit,
            Some(verified.proof.header_hash),
        )?;
        Ok(road)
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

/// Streams `(key, Row)` pairs out of verified chapter 04 chunks for
/// [`State::import`].
struct ChunkRows<'a> {
    chunks: &'a [Vec<u8>],
    chunk_idx: usize,
    row_idx: usize,
    current_rows: Vec<seth_state_sync::RowSlice<'a>>,
    checker: &'a mut Checker,
}

impl<'a> ChunkRows<'a> {
    fn new(chunks: &'a [Vec<u8>], checker: &'a mut Checker) -> Self {
        Self {
            chunks,
            chunk_idx: 0,
            row_idx: 0,
            current_rows: Vec::new(),
            checker,
        }
    }
}

impl Iterator for ChunkRows<'_> {
    type Item = Result<(Vec<u8>, seth_executor::Row)>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if let Some(row) = self.current_rows.get(self.row_idx) {
                self.row_idx += 1;
                let Some(db) = database_of(row.key) else {
                    return Some(Err("row key of no database".into()));
                };
                return Some(self.checker.row(db, row.key.to_vec(), row.value.to_vec()));
            }
            if self.chunk_idx >= self.chunks.len() {
                return None;
            }
            let chunk = &self.chunks[self.chunk_idx];
            self.chunk_idx += 1;
            self.row_idx = 0;
            match parse_chunk_rows(chunk) {
                Ok(rows) => self.current_rows = rows,
                Err(e) => return Some(Err(e.to_string().into())),
            }
        }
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
    rows: Option<Arc<dyn seth_executor::Rows>>,
}

impl Producer {
    pub fn new(root: PathBuf, every: u64, epochs: (u64, u64)) -> Result<Self> {
        fs::create_dir_all(root.join(OBJECTS_DIR))?;
        fs::create_dir_all(root.join(SNAPSHOTS_DIR))?;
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

    pub fn saved(&mut self, road: u64, rows: &Arc<dyn seth_executor::Rows>) {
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
                Ok(id) => tracing::info!(
                    road,
                    manifest_id = %hex::encode(id),
                    "wrote chapter 04 snapshot"
                ),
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
    rows: &dyn seth_executor::Rows,
) -> Result<ObjectId> {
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
        if let Some(s) = name.to_str() {
            if s.len() == 20 && s.bytes().all(|b| b.is_ascii_digit()) {
                dirs.push(name);
            }
        }
    }
    dirs.sort();
    let drop_count = dirs.len().saturating_sub(KEPT);
    for old in &dirs[..drop_count] {
        let _ = fs::remove_dir_all(snapshots_root.join(old));
    }

    // Collect every object still referenced by kept snapshots, then GC the rest.
    let mut live: HashSet<ObjectId> = HashSet::new();
    for kept in &dirs[drop_count..] {
        let id_path = snapshots_root.join(kept).join(MANIFEST_ID_FILE);
        let Ok(hex_id) = fs::read_to_string(&id_path) else {
            continue;
        };
        let Ok(raw_id) = hex::decode(hex_id.trim()) else {
            continue;
        };
        let Ok(manifest_id): std::result::Result<ObjectId, _> = raw_id.try_into() else {
            continue;
        };
        live.insert(manifest_id);
        if let Ok(f) = File::open(object_path(objects_root, &manifest_id)) {
            if let Ok(m_bytes) = decode_manifest(f) {
                if let Ok(m) = Manifest::parse(&m_bytes) {
                    for (_, _, r) in m.iter_refs() {
                        live.insert(r.id);
                    }
                }
            }
        }
    }
    if live.is_empty() {
        return Ok(());
    }
    for shard in fs::read_dir(objects_root)? {
        let shard_path = shard?.path();
        if !shard_path.is_dir() {
            continue;
        }
        for obj in fs::read_dir(&shard_path)? {
            let obj_path = obj?.path();
            if let Some(name) = obj_path.file_name().and_then(|n| n.to_str()) {
                if let Ok(raw) = hex::decode(name) {
                    if let Ok(id) = ObjectId::try_from(raw) {
                        if !live.contains(&id) {
                            let _ = fs::remove_file(&obj_path);
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use seth_executor::{Row, VisitError};
    use seth_giga::cursor::cursor_value;
    use seth_giga::epochs::Epoch;
    use seth_lthash::LtHash;
    use seth_state_layout::flat::Database;
    use seth_state_sync::{AnchorSource, MAX_ANCHOR_AGE};

    struct MemRows(Vec<(Vec<u8>, Row)>);

    impl seth_executor::Rows for MemRows {
        fn get(&self, key: &[u8]) -> std::result::Result<Option<Row>, seth_engine::StateReadError> {
            Ok(self
                .0
                .iter()
                .find(|(k, _)| k == key)
                .map(|(_, r)| r.clone()))
        }

        fn prefixed(
            &self,
            prefix: &[u8],
        ) -> std::result::Result<Vec<(Vec<u8>, Row)>, seth_engine::StateReadError> {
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
        use seth_p2p::autobahn::{
            msg_hash, AppProposal, CommitVote, FullCommitQc, MsgKind, PublicKey, RoadBlockHeader,
            Signature, Timestamp,
        };

        let seed = [7u8; 32];
        let pk: [u8; 32] = seth_p2p::ed25519::public(&seed);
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
        let header_hash = seth_p2p::autobahn::hash(&header);

        let ep_params = seth_giga::epochs::EpochParams {
            first_road: 1,
            length: 108_000,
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
        let commit_sig = seth_p2p::ed25519::sign(
            &seed,
            Some(seth_p2p::verify::TAG),
            &msg_hash(MsgKind::CommitVote, &commit_vote),
        )
        .to_vec();
        let app_vote = AppProposal {
            road_index: Some(road),
            epoch_index: Some(0),
            app_hash: Some(app_hash.to_vec()),
        };
        let app_sig = seth_p2p::ed25519::sign(
            &seed,
            Some(seth_p2p::verify::TAG),
            &msg_hash(MsgKind::AppVote, &app_vote),
        )
        .to_vec();

        let pub_key = Some(PublicKey {
            ed25519: Some(pk.to_vec()),
        });
        let proof = StateSyncProof {
            commit_qc: Some(FullCommitQc {
                qc: Some(seth_p2p::autobahn::CommitQc {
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
        export_snapshot(
            &objects_dir,
            &snap_dir,
            app_data,
            &proof,
            &rows,
            &Params::PROTOCOL,
        )
        .unwrap();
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
            gas_limit,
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
        let (store2, fresh2) = open_dir(
            Backend::Redb,
            &data2,
            keep,
            &snap_dir,
            &app_anchor,
            u64::MAX,
            chain_id,
            gas_limit,
            b"committee",
            &Params::PROTOCOL,
        )
        .unwrap();
        assert!(fresh2);
        assert_eq!(store2.load().unwrap().unwrap().0, app_data.height + 1);
        drop(store2);

        // 3. Expired genesis anchor (> MAX_ANCHOR_AGE) is rejected atomically.
        let data3 = tmp.path().join("data-expired");
        fs::create_dir_all(&data3).unwrap();
        let err = open_dir(
            Backend::Redb,
            &data3,
            keep,
            &snap_dir,
            &epoch_anchor,
            1_700_000_000 + MAX_ANCHOR_AGE + 1,
            chain_id,
            gas_limit,
            b"committee",
            &Params::PROTOCOL,
        )
        .err()
        .expect("expired anchor must fail");
        assert!(err.to_string().contains("ANCHOR_TOO_OLD"), "{err}");
        // Atomicity check: the store must have no committed tip or state.
        let untouched = Backend::Redb.open(&data3, keep).unwrap();
        assert!(!untouched.has_tip().unwrap());
        assert!(untouched.load().unwrap().is_none());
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
            gas_limit,
            b"committee",
            &Params::PROTOCOL,
        )
        .unwrap();
        let (_, _, _, _, state) = seed_store.load().unwrap().unwrap();
        let rows: Arc<dyn seth_executor::Rows> = state.base().unwrap().clone();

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
            gas_limit,
            b"committee",
            &Params::PROTOCOL,
        )
        .unwrap();
        assert!(fresh);
        assert_eq!(restored.load().unwrap().unwrap().0, 151);
    }
}
