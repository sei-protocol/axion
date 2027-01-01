//! Parallel HTTP/S3/CDN mirror downloader for chapter 04 state-sync snapshots.
//!
//! Follows the object-store path layout in specs chapter 04 §4.6:
//! - `<mirror>/snapshots/<road:020>/manifest.id`
//! - `<mirror>/snapshots/<road:020>/proof.pb`
//! - `<mirror>/objects/<hex[0..2]>/<hex>`
//!
//! Before downloading any chunks, the downloader requires at least
//! `min_agreement` mirrors to return the same `manifest_id` (unless the caller
//! pins `manifest_id` explicitly), verifies the `StateSyncProof` and manifest
//! header against the caller's [`TrustAnchor`], and then fetches missing chunks
//! in parallel with bounded streaming reads, per-chunk `Blake3-256` verification,
//! mirror failover, and crash-resumable local staging.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axion_p2p::autobahn::StateSyncProof;
use axion_state_sync::{
    certify, decode_chunk, decode_manifest, max_compressed_len, object_id, verify_manifest_header,
    ChunkRef, Manifest, ObjectId, Params, TrustAnchor,
};
use axion_storage::Result;
use axion_wal::log::create_dir;
use bytes::Bytes;
use http::StatusCode;
use http_body_util::{BodyExt, Empty};
use hyper_rustls::HttpsConnector;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use prost::Message;
use rustls_platform_verifier::BuilderVerifierExt;
use tokio::task::JoinSet;

const MANIFEST_ID_FILE: &str = "manifest.id";
const PROOF_FILE: &str = "proof.pb";
const OBJECTS_DIR: &str = "objects";
const SNAPSHOTS_DIR: &str = "snapshots";

/// Maximum `manifest.id` file size read from a mirror.
const MAX_MANIFEST_ID_BYTES: usize = 256;
/// Maximum serialized `StateSyncProof` size read from a mirror: 16 MiB (PQ-safe).
const MAX_PROOF_BYTES: usize = 16 << 20;
/// Default parallel chunk downloads.
const DEFAULT_CONCURRENCY: usize = 8;
/// Hard upper bound on parallel chunk downloads.
const MAX_CONCURRENCY: usize = 64;
/// Default per-request HTTP timeout.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

type HttpClient = Client<HttpsConnector<HttpConnector>, Empty<Bytes>>;

/// Configuration for fetching a chapter 04 snapshot from HTTP/S3/CDN mirrors.
#[derive(Debug, Clone)]
pub struct MirrorConfig {
    /// Base URLs of mirrors (e.g. `https://snapshots.example.com`).
    pub mirrors: Vec<String>,
    /// Minimum number of distinct mirrors that must return the same
    /// `manifest.id` before downloading chunks. Defaults to `2` when two or
    /// more mirrors are configured, or `1` when a single mirror is given.
    pub min_agreement: usize,
    /// Optional caller-pinned `manifest_id`. When set, `manifest.id` discovery
    /// is skipped and any mirror can serve the content-addressed objects.
    pub pinned_manifest_id: Option<ObjectId>,
    /// Maximum concurrent chunk downloads (`1..=64`).
    pub concurrency: usize,
    /// Timeout per HTTP request (headers + body).
    pub request_timeout: Duration,
}

impl MirrorConfig {
    pub fn new(mirrors: Vec<String>) -> Self {
        let min_agreement = if mirrors.len() >= 2 { 2 } else { 1 };
        Self {
            mirrors,
            min_agreement,
            pinned_manifest_id: None,
            concurrency: DEFAULT_CONCURRENCY,
            request_timeout: DEFAULT_TIMEOUT,
        }
    }

    pub fn with_min_agreement(mut self, min_agreement: usize) -> Self {
        self.min_agreement = min_agreement;
        self
    }

    pub fn with_pinned_manifest_id(mut self, id: ObjectId) -> Self {
        self.pinned_manifest_id = Some(id);
        self
    }

    pub fn with_concurrency(mut self, concurrency: usize) -> Self {
        self.concurrency = concurrency.clamp(1, MAX_CONCURRENCY);
        self
    }

    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }
}

/// Summary of a completed mirror fetch into a local staging directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchReport {
    pub manifest_id: ObjectId,
    pub chunks_total: usize,
    pub chunks_reused: usize,
    pub chunks_downloaded: usize,
    pub bytes_downloaded: u64,
}

/// Downloads and verifies a chapter 04 snapshot for `road` from HTTP/S3/CDN
/// mirrors into `staging_dir`.
///
/// The resulting `staging_dir` is a valid chapter 04 snapshot directory
/// (`objects/`, `proof.pb`, `manifest.id`) ready for
/// [`crate::state_sync::open_dir`]. Re-running after a crash skips chunks
/// already present and content-hash verified in `staging_dir/objects/`.
#[allow(clippy::too_many_arguments)]
pub async fn fetch_snapshot(
    config: &MirrorConfig,
    staging_dir: &Path,
    road: u64,
    chain_id: u64,
    anchor: &TrustAnchor,
    now_secs: u64,
    params: &Params,
) -> Result<FetchReport> {
    let mut seen = std::collections::HashSet::new();
    let mut mirrors = Vec::new();
    for raw in &config.mirrors {
        let trimmed = raw.trim().trim_end_matches('/');
        if trimmed.is_empty() {
            continue;
        }
        let key = mirror_dedup_key(trimmed)?;
        if seen.insert(key) {
            mirrors.push(trimmed.to_owned());
        }
    }
    if mirrors.is_empty() {
        return Err("at least one mirror URL is required".into());
    }
    if config.pinned_manifest_id.is_none()
        && (config.min_agreement == 0 || config.min_agreement > mirrors.len())
    {
        return Err(format!(
            "min_agreement ({}) must be in 1..={} for {} configured mirror(s)",
            config.min_agreement,
            mirrors.len(),
            mirrors.len()
        )
        .into());
    }

    // Fail fast on expired trust anchors before making any network calls.
    anchor.check_age(now_secs)?;

    let client = build_client()?;
    let timeout = config.request_timeout;

    // 1. Agree on manifest_id across mirrors (or use caller-pinned ID).
    let (manifest_id, preferred_mirrors, primary_count) = match config.pinned_manifest_id {
        Some(id) => (id, mirrors.clone(), mirrors.len()),
        None => agree_manifest_id(&client, &mirrors, road, config.min_agreement, timeout).await?,
    };

    // 2. Fetch, decode, and certify proof.pb, trying agreeing mirrors first and failing over.
    let (proof_bytes, certified_app_hash) =
        fetch_proof(&client, &preferred_mirrors, chain_id, road, anchor, timeout).await?;

    // 3. Fetch, verify, and parse the manifest BEFORE downloading any chunks.
    let manifest_max_wire = max_compressed_len(params.max_manifest);
    let (manifest_wire, manifest_bytes) = fetch_manifest_object(
        &client,
        &preferred_mirrors,
        &manifest_id,
        manifest_max_wire,
        timeout,
    )
    .await?;
    let (manifest, _app_data) = verify_manifest_header(
        &manifest_bytes,
        manifest_id,
        chain_id,
        road,
        certified_app_hash,
        params,
    )?;

    // 4. Prepare staging directory and download missing chunks in parallel.
    let objects_root = staging_dir.join(OBJECTS_DIR);
    create_dir(&objects_root)?;

    let chunks: Vec<ChunkRef> = manifest
        .iter_refs()
        .map(|(_, _, chunk_ref)| chunk_ref.clone())
        .collect();
    let chunks_total = chunks.len();

    let concurrency = config.concurrency.clamp(1, MAX_CONCURRENCY);
    let client = Arc::new(client);
    let mirrors_arc = Arc::new(preferred_mirrors);
    let objects_arc = Arc::new(objects_root.clone());
    let reused = Arc::new(AtomicU64::new(0));
    let downloaded = Arc::new(AtomicU64::new(0));
    let bytes_downloaded = Arc::new(AtomicU64::new(0));

    let mut set = JoinSet::new();
    for (idx, chunk_ref) in chunks.into_iter().enumerate() {
        // Bound in-flight tasks and abort immediately if an earlier chunk failed.
        while set.len() >= concurrency {
            if let Some(res) = set.join_next().await {
                check_task_result(res, &mut set)?;
            }
        }
        while let Some(res) = set.try_join_next() {
            check_task_result(res, &mut set)?;
        }

        let client = client.clone();
        let mirrors = mirrors_arc.clone();
        let objects = objects_arc.clone();
        let reused = reused.clone();
        let downloaded = downloaded.clone();
        let bytes_downloaded = bytes_downloaded.clone();

        set.spawn(async move {
            let path = object_path(&objects, &chunk_ref.id);
            let check_path = path.clone();
            let check_ref = chunk_ref.clone();
            let local_ok =
                tokio::task::spawn_blocking(move || verify_local_chunk(&check_path, &check_ref))
                    .await
                    .map_err(|e| format!("local chunk check panicked: {e}"))??;
            if local_ok {
                reused.fetch_add(1, Ordering::Relaxed);
                return Ok::<(), String>(());
            }
            let wire =
                fetch_chunk_object(&client, &mirrors, primary_count, idx, &chunk_ref, timeout)
                    .await
                    .map_err(|e| e.to_string())?;
            let wire_len = wire.len() as u64;
            tokio::task::spawn_blocking(move || -> std::result::Result<(), String> {
                if path.exists() {
                    let _ = fs::remove_file(&path);
                }
                write_atomic(&path, &wire).map_err(|e| e.to_string())
            })
            .await
            .map_err(|e| format!("chunk write panicked: {e}"))??;
            downloaded.fetch_add(1, Ordering::Relaxed);
            bytes_downloaded.fetch_add(wire_len, Ordering::Relaxed);
            Ok(())
        });
    }

    while let Some(res) = set.join_next().await {
        check_task_result(res, &mut set)?;
    }

    // 5. Write verified manifest object, remove any stale marker, then proof.pb and manifest.id.
    write_atomic(&object_path(&objects_root, &manifest_id), &manifest_wire)?;
    sync_object_shards(&objects_root, &manifest_id, &manifest)?;
    create_dir(staging_dir)?;
    let dir = File::open(staging_dir)?;
    let marker_path = staging_dir.join(MANIFEST_ID_FILE);
    match fs::remove_file(&marker_path) {
        Ok(()) => dir.sync_all()?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    write_atomic(&staging_dir.join(PROOF_FILE), &proof_bytes)?;
    dir.sync_all()?;
    write_atomic(&marker_path, hex::encode(manifest_id).as_bytes())?;
    dir.sync_all()?;

    Ok(FetchReport {
        manifest_id,
        chunks_total,
        chunks_reused: reused.load(Ordering::Relaxed) as usize,
        chunks_downloaded: downloaded.load(Ordering::Relaxed) as usize,
        bytes_downloaded: bytes_downloaded.load(Ordering::Relaxed),
    })
}

fn build_client() -> Result<HttpClient> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("failed to configure TLS versions: {e}"))?
        .with_platform_verifier()
        .with_no_client_auth();
    let mut http = HttpConnector::new();
    http.enforce_http(false);
    let https = hyper_rustls::HttpsConnectorBuilder::new()
        .with_tls_config(tls)
        .https_or_http()
        .enable_http1()
        .enable_http2()
        .wrap_connector(http);
    Ok(Client::builder(TokioExecutor::new()).build(https))
}

async fn agree_manifest_id(
    client: &HttpClient,
    mirrors: &[String],
    road: u64,
    min_agreement: usize,
    timeout: Duration,
) -> Result<(ObjectId, Vec<String>, usize)> {
    let mut set = JoinSet::new();
    for (idx, mirror) in mirrors.iter().enumerate() {
        let client = client.clone();
        let url = format!("{mirror}/{SNAPSHOTS_DIR}/{road:020}/{MANIFEST_ID_FILE}");
        set.spawn(async move {
            let res = get_bounded(&client, &url, MAX_MANIFEST_ID_BYTES, timeout)
                .await
                .and_then(|bytes| parse_manifest_id(&bytes));
            (idx, res)
        });
    }

    let mut by_id: HashMap<ObjectId, Vec<usize>> = HashMap::new();
    let mut errors = Vec::new();
    while let Some(joined) = set.join_next().await {
        let (idx, res) = joined.map_err(|e| format!("manifest.id task failed: {e}"))?;
        match res {
            Ok(id) => by_id.entry(id).or_default().push(idx),
            Err(e) => errors.push(format!("{}: {e}", mirrors[idx])),
        }
    }

    let mut winner: Option<(ObjectId, Vec<usize>)> = None;
    for (id, mut idxs) in by_id {
        if idxs.len() >= min_agreement {
            idxs.sort_unstable();
            if let Some((other_id, _)) = &winner {
                return Err(format!(
                    "conflicting manifest_id quorum: {} vs {}",
                    hex::encode(other_id),
                    hex::encode(id)
                )
                .into());
            }
            winner = Some((id, idxs));
        }
    }

    match winner {
        Some((id, idxs)) => {
            let primary_count = idxs.len();
            let mut ordered: Vec<String> = idxs.iter().map(|&i| mirrors[i].clone()).collect();
            for (i, m) in mirrors.iter().enumerate() {
                if !idxs.contains(&i) {
                    ordered.push(m.clone());
                }
            }
            Ok((id, ordered, primary_count))
        }
        None => Err(format!(
            "fewer than {min_agreement} mirror(s) agreed on manifest.id for road {road} (errors: {})",
            if errors.is_empty() {
                "mirrors disagreed".to_owned()
            } else {
                errors.join("; ")
            }
        )
        .into()),
    }
}

fn check_task_result(
    res: std::result::Result<std::result::Result<(), String>, tokio::task::JoinError>,
    set: &mut JoinSet<std::result::Result<(), String>>,
) -> Result<()> {
    match res {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => {
            set.abort_all();
            Err(e.into())
        }
        Err(e) => {
            set.abort_all();
            Err(format!("chunk download task failed: {e}").into())
        }
    }
}

fn mirror_dedup_key(url: &str) -> Result<(String, String, u16, String)> {
    let uri: http::Uri = url
        .parse()
        .map_err(|e| format!("invalid mirror URL {url}: {e}"))?;
    let scheme = uri
        .scheme_str()
        .map(|s| s.to_ascii_lowercase())
        .filter(|s| s == "http" || s == "https")
        .ok_or_else(|| format!("mirror URL must use http:// or https://: {url}"))?;
    let host = uri
        .host()
        .ok_or_else(|| format!("mirror URL missing host: {url}"))?
        .to_ascii_lowercase();
    let default_port = if scheme == "https" { 443 } else { 80 };
    let port = uri.port_u16().unwrap_or(default_port);
    let mut segments: Vec<&str> = Vec::new();
    for seg in uri.path().split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            other => segments.push(other),
        }
    }
    let path = if segments.is_empty() {
        String::new()
    } else {
        format!("/{}", segments.join("/"))
    };
    Ok((scheme, host, port, path))
}

async fn fetch_proof(
    client: &HttpClient,
    mirrors: &[String],
    chain_id: u64,
    road: u64,
    anchor: &TrustAnchor,
    timeout: Duration,
) -> Result<(Vec<u8>, [u8; 32])> {
    let mut last_err = None;
    for mirror in mirrors {
        let url = format!("{mirror}/{SNAPSHOTS_DIR}/{road:020}/{PROOF_FILE}");
        match get_bounded(client, &url, MAX_PROOF_BYTES, timeout).await {
            Ok(bytes) => match StateSyncProof::decode(bytes.as_slice()) {
                Ok(proof) => match certify(anchor, &proof, chain_id, road) {
                    Ok((certified_app_hash, _proved)) => return Ok((bytes, certified_app_hash)),
                    Err(e) => last_err = Some(format!("{mirror}: proof failed certification: {e}")),
                },
                Err(e) => last_err = Some(format!("{mirror}: invalid proof.pb: {e}")),
            },
            Err(e) => last_err = Some(format!("{mirror}: {e}")),
        }
    }
    Err(last_err
        .unwrap_or_else(|| "no mirror served a valid proof.pb".to_owned())
        .into())
}

async fn fetch_manifest_object(
    client: &HttpClient,
    mirrors: &[String],
    manifest_id: &ObjectId,
    max_wire: usize,
    timeout: Duration,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let hex_id = hex::encode(manifest_id);
    let rel = format!("{OBJECTS_DIR}/{}/{hex_id}", &hex_id[..2]);
    let mut last_err = None;
    for mirror in mirrors {
        let url = format!("{mirror}/{rel}");
        match get_bounded(client, &url, max_wire, timeout).await {
            Ok(wire) => match decode_manifest(wire.as_slice()) {
                Ok(raw) if object_id(&raw) == *manifest_id => return Ok((wire, raw)),
                Ok(_) => last_err = Some(format!("{mirror}: manifest object hash mismatch")),
                Err(e) => last_err = Some(format!("{mirror}: invalid manifest encoding: {e}")),
            },
            Err(e) => last_err = Some(format!("{mirror}: {e}")),
        }
    }
    Err(last_err
        .unwrap_or_else(|| "no mirror served valid manifest object".to_owned())
        .into())
}

async fn fetch_chunk_object(
    client: &HttpClient,
    mirrors: &[String],
    primary_count: usize,
    start_idx: usize,
    chunk_ref: &ChunkRef,
    timeout: Duration,
) -> Result<Vec<u8>> {
    let hex_id = hex::encode(chunk_ref.id);
    let rel = format!("{OBJECTS_DIR}/{}/{hex_id}", &hex_id[..2]);
    let max_wire = max_compressed_len(chunk_ref.length as usize);
    let mut last_err = None;
    let primary = primary_count.clamp(1, mirrors.len());
    let attempt_order = (0..primary)
        .map(|i| (start_idx + i) % primary)
        .chain(primary..mirrors.len());
    for idx in attempt_order {
        let mirror = &mirrors[idx];
        let url = format!("{mirror}/{rel}");
        match get_bounded(client, &url, max_wire, timeout).await {
            Ok(wire) => match decode_chunk(wire.as_slice(), chunk_ref.length as usize) {
                Ok(raw) if object_id(&raw) == chunk_ref.id => return Ok(wire),
                Ok(_) => last_err = Some(format!("{mirror}: chunk {hex_id} hash mismatch")),
                Err(e) => last_err = Some(format!("{mirror}: chunk {hex_id} decode error: {e}")),
            },
            Err(e) => last_err = Some(format!("{mirror}: {e}")),
        }
    }
    Err(last_err
        .unwrap_or_else(|| format!("no mirror served valid chunk {hex_id}"))
        .into())
}

async fn get_bounded(
    client: &HttpClient,
    url: &str,
    max_bytes: usize,
    timeout: Duration,
) -> Result<Vec<u8>> {
    let uri: http::Uri = url.parse().map_err(|e| format!("invalid URL {url}: {e}"))?;
    let fut = async {
        let resp = client
            .get(uri)
            .await
            .map_err(|e| format!("GET {url}: {e}"))?;
        if resp.status() != StatusCode::OK {
            return Err(format!("GET {url}: HTTP {}", resp.status()).into());
        }
        if let Some(len) = resp
            .headers()
            .get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<usize>().ok())
        {
            if len > max_bytes {
                return Err(format!(
                    "GET {url}: Content-Length {len} exceeds {max_bytes}-byte limit"
                )
                .into());
            }
        }
        let mut body = resp.into_body();
        let mut out = Vec::new();
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|e| format!("GET {url}: read body: {e}"))?;
            if let Ok(data) = frame.into_data() {
                if out.len().saturating_add(data.len()) > max_bytes {
                    return Err(
                        format!("GET {url}: response exceeds {max_bytes}-byte limit").into(),
                    );
                }
                out.extend_from_slice(&data);
            }
        }
        Ok::<Vec<u8>, Box<dyn std::error::Error + Send + Sync>>(out)
    };
    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| format!("GET {url}: timed out after {}s", timeout.as_secs()))?
}

fn parse_manifest_id(raw: &[u8]) -> Result<ObjectId> {
    let s =
        std::str::from_utf8(raw).map_err(|e| format!("{MANIFEST_ID_FILE}: invalid utf-8: {e}"))?;
    let bytes =
        hex::decode(s.trim()).map_err(|e| format!("{MANIFEST_ID_FILE}: invalid hex: {e}"))?;
    bytes
        .try_into()
        .map_err(|_| format!("{MANIFEST_ID_FILE}: expected 32-byte Blake3-256 hex").into())
}

fn object_path(objects_root: &Path, id: &ObjectId) -> PathBuf {
    let hex_id = hex::encode(id);
    objects_root.join(&hex_id[..2]).join(&hex_id)
}

fn verify_local_chunk(path: &Path, chunk_ref: &ChunkRef) -> std::result::Result<bool, String> {
    if !path.is_file() {
        return Ok(false);
    }
    let Ok(file) = File::open(path) else {
        return Ok(false);
    };
    match decode_chunk(file, chunk_ref.length as usize) {
        Ok(raw) => Ok(object_id(&raw) == chunk_ref.id),
        Err(_) => Ok(false),
    }
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_extension(format!("tmp.{}.{seq}", std::process::id()));
    let mut f = File::create(&tmp)?;
    if let Err(e) = f.write_all(bytes).and_then(|()| f.sync_all()) {
        drop(f);
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    drop(f);
    fs::rename(&tmp, path)?;
    Ok(())
}

fn sync_object_shards(
    objects_root: &Path,
    manifest_id: &ObjectId,
    manifest: &Manifest,
) -> Result<()> {
    let mut synced = [false; 256];
    for id in
        std::iter::once(manifest_id).chain(manifest.iter_refs().map(|(_, _, chunk)| &chunk.id))
    {
        if !std::mem::replace(&mut synced[usize::from(id[0])], true) {
            File::open(objects_root.join(format!("{:02x}", id[0])))?.sync_all()?;
        }
    }
    File::open(objects_root)?.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    use alloy_primitives::U256;
    use axion_giga::apphash::AppHashData;
    use axion_giga::block_info::{encode_base_fee, encode_gas, encode_scheduled_base_fees};
    use axion_giga::epochs::EpochParams;
    use axion_lthash::LtHash;
    use axion_p2p::autobahn::{
        msg_hash, AppProposal, AppQc, CommitVote, MsgKind, PublicKey, RoadBlockHeader, Signature,
        Timestamp,
    };
    use axion_state_layout::flat::Database;
    use axion_state_sync::AnchorSource;
    use axion_storage::{Backend, Retention};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    type Row = (Database, Vec<u8>);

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
        ) -> std::result::Result<(), axion_executor::VisitError> {
            for (k, r) in &self.0 {
                visit(k, r).map_err(axion_executor::VisitError::Visitor)?;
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

    struct Fixture {
        root: PathBuf,
        road: u64,
        chain_id: u64,
        gas_limit: u64,
        manifest_id: ObjectId,
        manifest: Manifest,
        anchor: TrustAnchor,
    }

    fn build_fixture(dir: &Path) -> Fixture {
        let seed = [9u8; 32];
        let pk: [u8; 32] = axion_p2p::ed25519::public(&seed);
        let road = 42u64;
        let chain_id = 1328u64;
        let gas_limit = 10_000_000u64;

        let header = RoadBlockHeader {
            chain_id: Some(chain_id),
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
        let ep_params = EpochParams {
            chain_id,
            first_road: 1,
            params: Default::default(),
            weights: vec![(pk, 1)],
        };
        let reg = ep_params.genesis().unwrap();
        let gwei = U256::from(1_000_000_000u64);
        let mut stor_k = b"evm/\x03".to_vec();
        stor_k.extend_from_slice(&[1u8; 52]);
        let mut acct_k = b"evm/\x0a".to_vec();
        acct_k.extend_from_slice(&[2u8; 20]);
        let mut rows_vec = vec![
            (
                b"autobahn/epoch_registry".to_vec(),
                flat_row(Database::Misc, road, &reg.encode()),
            ),
            (stor_k, flat_row(Database::Storage, road, &[0x22; 32])),
            (acct_k, flat_row(Database::Account, road, &[0x11; 40])),
            (
                b"block_info/base_fee".to_vec(),
                flat_row(Database::Misc, road, &encode_base_fee(&gwei)),
            ),
            (
                b"block_info/gas_limit".to_vec(),
                flat_row(Database::Misc, road, &encode_gas(gas_limit)),
            ),
            (
                b"block_info/gas_used".to_vec(),
                flat_row(Database::Misc, road, &encode_gas(0)),
            ),
            (
                b"block_info/scheduled_base_fees".to_vec(),
                flat_row(Database::Misc, road, &encode_scheduled_base_fees(&[gwei])),
            ),
        ];
        rows_vec.sort_by(|a, b| a.0.cmp(&b.0));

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
            chain_id: Some(chain_id),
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
            app_qc: Some(AppQc {
                vote: Some(app_vote),
                sigs: vec![Signature {
                    key: pub_key.clone(),
                    sig: Some(app_sig),
                }],
            }),
            app_hash_data: Some(app_data.encode().to_vec()),
            commit_qc_v2: Some(axion_p2p::autobahn::CommitQc {
                vote: Some(commit_vote),
                sigs: vec![Signature {
                    key: pub_key,
                    sig: Some(commit_sig),
                }],
            }),
        };

        let root = dir.join("mirror-root");
        let snap_dir = root.join(SNAPSHOTS_DIR).join(format!("{road:020}"));
        let objects_dir = root.join(OBJECTS_DIR);
        let manifest_id = crate::state_sync::export_snapshot(
            &objects_dir,
            &snap_dir,
            app_data,
            &proof,
            &MemRows(rows_vec),
            &Params::PROTOCOL,
        )
        .unwrap()
        .unwrap();
        let (_, manifest, _) = crate::state_sync::inspect_dir(&snap_dir).unwrap();
        let anchor = TrustAnchor::EpochRegistry {
            epochs: reg.epochs().to_vec(),
            source: AnchorSource::Genesis {
                genesis_time_secs: 1_700_000_000,
            },
        };
        Fixture {
            root,
            road,
            chain_id,
            gas_limit,
            manifest_id,
            manifest,
            anchor,
        }
    }

    type PathOverride = Arc<dyn Fn(&str) -> Option<(u16, Vec<u8>)> + Send + Sync>;

    /// Minimal local HTTP/1.1 server serving files from `root` with an optional
    /// per-path override closure for fault injection.
    async fn start_mirror(
        root: PathBuf,
        override_fn: Option<PathOverride>,
    ) -> (String, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = hits.clone();
        let handle = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let root = root.clone();
                let override_fn = override_fn.clone();
                let hits = hits_clone.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let Ok(n) = stream.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    hits.fetch_add(1, Ordering::Relaxed);
                    let (status, body) =
                        if let Some(resp) = override_fn.as_ref().and_then(|f| f(path)) {
                            resp
                        } else {
                            let rel = path.trim_start_matches('/');
                            match fs::read(root.join(rel)) {
                                Ok(bytes) => (200, bytes),
                                Err(_) => (404, b"not found".to_vec()),
                            }
                        };
                    let header = format!(
                        "HTTP/1.1 {status} OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(header.as_bytes()).await;
                    let _ = stream.write_all(&body).await;
                });
            }
        });
        (format!("http://{addr}"), hits, handle)
    }

    #[tokio::test]
    async fn fetches_resumes_and_restores_across_two_agreeing_mirrors() {
        let tmp = tempfile::tempdir().unwrap();
        let fx = build_fixture(tmp.path());
        let (url1, _, h1) = start_mirror(fx.root.clone(), None).await;
        let (url2, _, h2) = start_mirror(fx.root.clone(), None).await;

        let staging = tmp.path().join("staging");
        let cfg = MirrorConfig::new(vec![url1.clone(), url2.clone()]).with_concurrency(4);
        let report = fetch_snapshot(
            &cfg,
            &staging,
            fx.road,
            fx.chain_id,
            &fx.anchor,
            1_700_000_100,
            &Params::PROTOCOL,
        )
        .await
        .unwrap();
        assert_eq!(report.manifest_id, fx.manifest_id);
        assert_eq!(report.chunks_total, 3);
        assert_eq!(report.chunks_reused, 0);
        assert_eq!(report.chunks_downloaded, 3);
        assert!(report.bytes_downloaded > 0);

        // Restore staged directory through open_dir.
        let data_dir = tmp.path().join("data");
        fs::create_dir_all(&data_dir).unwrap();
        let (store, fresh) = crate::state_sync::open_dir(
            Backend::Redb,
            &data_dir,
            Retention {
                roads: 0,
                prune: false,
            },
            &staging,
            &fx.anchor,
            1_700_000_100,
            fx.chain_id,
            axion_storage::import::tests::chain(fx.gas_limit),
            b"committee",
            &Params::PROTOCOL,
        )
        .unwrap();
        assert!(fresh);
        assert_eq!(store.load().unwrap().unwrap().0, fx.road + 1);

        // Simulate a crash: remove manifest.id, corrupt one chunk, keep two intact.
        fs::remove_file(staging.join(MANIFEST_ID_FILE)).unwrap();
        let first_chunk = fx.manifest.iter_refs().next().unwrap().2.id;
        fs::write(
            object_path(&staging.join(OBJECTS_DIR), &first_chunk),
            b"bad",
        )
        .unwrap();

        let resumed = fetch_snapshot(
            &cfg,
            &staging,
            fx.road,
            fx.chain_id,
            &fx.anchor,
            1_700_000_100,
            &Params::PROTOCOL,
        )
        .await
        .unwrap();
        assert_eq!(resumed.chunks_total, 3);
        assert_eq!(resumed.chunks_reused, 2);
        assert_eq!(resumed.chunks_downloaded, 1);

        h1.abort();
        h2.abort();
    }

    #[tokio::test]
    async fn rejects_manifest_id_disagreement_before_downloading_chunks() {
        let tmp = tempfile::tempdir().unwrap();
        let fx = build_fixture(tmp.path());
        let bad_id = hex::encode([0xabu8; 32]).into_bytes();
        let bad_override = Arc::new(move |path: &str| {
            if path.ends_with(MANIFEST_ID_FILE) {
                Some((200, bad_id.clone()))
            } else {
                None
            }
        });
        let (url1, hits1, h1) = start_mirror(fx.root.clone(), None).await;
        let (url2, hits2, h2) = start_mirror(fx.root.clone(), Some(bad_override)).await;

        let staging = tmp.path().join("staging-disagree");
        let cfg = MirrorConfig::new(vec![url1, url2]);
        let err = fetch_snapshot(
            &cfg,
            &staging,
            fx.road,
            fx.chain_id,
            &fx.anchor,
            1_700_000_100,
            &Params::PROTOCOL,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("agreed on manifest.id"), "{err}");
        // Only manifest.id was fetched (1 hit per mirror); zero chunk requests.
        assert_eq!(hits1.load(Ordering::Relaxed), 1);
        assert_eq!(hits2.load(Ordering::Relaxed), 1);

        h1.abort();
        h2.abort();
    }

    #[tokio::test]
    async fn fails_over_when_one_mirror_serves_corrupt_chunk() {
        let tmp = tempfile::tempdir().unwrap();
        let fx = build_fixture(tmp.path());
        let corrupt_chunk_hex = hex::encode(fx.manifest.iter_refs().next().unwrap().2.id);
        let corrupt_override = Arc::new(move |path: &str| {
            if path.contains(&corrupt_chunk_hex) {
                Some((200, b"corrupted chunk bytes".to_vec()))
            } else {
                None
            }
        });
        let (url1, _, h1) = start_mirror(fx.root.clone(), Some(corrupt_override)).await;
        let (url2, _, h2) = start_mirror(fx.root.clone(), None).await;

        let staging = tmp.path().join("staging-failover");
        let cfg = MirrorConfig::new(vec![url1, url2]).with_concurrency(2);
        let report = fetch_snapshot(
            &cfg,
            &staging,
            fx.road,
            fx.chain_id,
            &fx.anchor,
            1_700_000_100,
            &Params::PROTOCOL,
        )
        .await
        .unwrap();
        assert_eq!(report.chunks_downloaded, 3);

        h1.abort();
        h2.abort();
    }

    #[tokio::test]
    async fn rejects_oversized_response_stream() {
        let tmp = tempfile::tempdir().unwrap();
        let fx = build_fixture(tmp.path());
        let big = Arc::new(|path: &str| {
            if path.ends_with(MANIFEST_ID_FILE) {
                Some((200, vec![b'a'; MAX_MANIFEST_ID_BYTES + 64]))
            } else {
                None
            }
        });
        let (url1, _, h1) = start_mirror(fx.root.clone(), Some(big)).await;

        let staging = tmp.path().join("staging-big");
        let cfg = MirrorConfig::new(vec![url1]);
        let err = fetch_snapshot(
            &cfg,
            &staging,
            fx.road,
            fx.chain_id,
            &fx.anchor,
            1_700_000_100,
            &Params::PROTOCOL,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("exceeds"), "{err}");

        h1.abort();
    }

    #[tokio::test]
    async fn rejects_oversized_chunked_response_stream() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let tmp = tempfile::tempdir().unwrap();
        let fx = build_fixture(tmp.path());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut req = [0u8; 1024];
                let _ = sock.read(&mut req).await;
                let chunk = vec![b'a'; MAX_MANIFEST_ID_BYTES + 64];
                let header = format!(
                    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n",
                    chunk.len()
                );
                let _ = sock.write_all(header.as_bytes()).await;
                let _ = sock.write_all(&chunk).await;
                let _ = sock.write_all(b"\r\n0\r\n\r\n").await;
            }
        });

        let staging = tmp.path().join("staging-chunked");
        let cfg = MirrorConfig::new(vec![format!("http://{addr}")]);
        let err = fetch_snapshot(
            &cfg,
            &staging,
            fx.road,
            fx.chain_id,
            &fx.anchor,
            1_700_000_100,
            &Params::PROTOCOL,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("exceeds"), "{err}");

        server.abort();
    }
}
