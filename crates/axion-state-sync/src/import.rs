//! Snapshot import verification (chapter 04 §4.4 and §4.5).

use axion_giga::apphash::{hash_data, AppHashData, Hash};
use axion_giga::block_info::{decode_base_fee, decode_gas, decode_scheduled_base_fees};
use axion_giga::epochs;
use axion_lthash::{framed_entry_hash, LtHash};
use axion_p2p::autobahn::StateSyncProof;
use axion_state_layout::flat::Database;
use rayon::prelude::*;

use crate::chunk::{is_boundary, object_id};
use crate::manifest::{ChunkRef, Manifest};
use crate::rows::{database_of, parse_chunk_rows, DATABASES};
use crate::trust::{verify_proof, TrustAnchor, VerifiedProof};
use crate::{Error, ObjectId, Params, Step};

/// FlatKV 9-byte row value prefix (`version: u8 || height: u64_be`).
const ROW_HEADER_LEN: usize = 9;
/// Physical keys of the four `block_info` rows (chapter 02 §2.6.1, chapter 04 §4.5 A1).
pub const BLOCK_INFO_BASE_FEE_KEY: &[u8] = b"block_info/base_fee";
pub const BLOCK_INFO_GAS_USED_KEY: &[u8] = b"block_info/gas_used";
pub const BLOCK_INFO_GAS_LIMIT_KEY: &[u8] = b"block_info/gas_limit";
pub const BLOCK_INFO_SCHEDULED_BASE_FEES_KEY: &[u8] = b"block_info/scheduled_base_fees";
/// Physical key of the epoch registry row (chapter 02 §2.4.1, chapter 04 §4.5 A2).
pub const EPOCH_REGISTRY_PHYSICAL_KEY: &[u8] = b"autobahn/epoch_registry";

/// Raw FlatKV values of the four `block_info/*` misc rows collected from a snapshot.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct BlockInfoRows {
    pub base_fee: Option<Vec<u8>>,
    pub gas_used: Option<Vec<u8>>,
    pub gas_limit: Option<Vec<u8>>,
    pub scheduled_base_fees: Option<Vec<u8>>,
}

impl BlockInfoRows {
    pub fn record(&mut self, key: &[u8], value: &[u8]) {
        if key == BLOCK_INFO_BASE_FEE_KEY {
            self.base_fee = Some(value.to_vec());
        } else if key == BLOCK_INFO_GAS_USED_KEY {
            self.gas_used = Some(value.to_vec());
        } else if key == BLOCK_INFO_GAS_LIMIT_KEY {
            self.gas_limit = Some(value.to_vec());
        } else if key == BLOCK_INFO_SCHEDULED_BASE_FEES_KEY {
            self.scheduled_base_fees = Some(value.to_vec());
        }
    }

    fn merge(&mut self, other: Self) {
        if other.base_fee.is_some() {
            self.base_fee = other.base_fee;
        }
        if other.gas_used.is_some() {
            self.gas_used = other.gas_used;
        }
        if other.gas_limit.is_some() {
            self.gas_limit = other.gas_limit;
        }
        if other.scheduled_base_fees.is_some() {
            self.scheduled_base_fees = other.scheduled_base_fees;
        }
    }
}

/// Verified fields from the four `block_info/*` rows at `road`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedBlockInfo {
    pub height: u64,
    pub base_fee: [u8; 32],
    pub gas_used: u64,
    pub gas_limit: u64,
    pub scheduled_base_fees: Vec<[u8; 32]>,
}

impl ParsedBlockInfo {
    /// Decodes and validates all four `block_info/*` rows, requiring each to
    /// carry `0x00 || be64(road)` in its 9-byte FlatKV header.
    pub fn from_rows(rows: &BlockInfoRows, road: u64) -> Option<Self> {
        fn strip(raw: Option<&[u8]>, road: u64) -> Option<&[u8]> {
            let v = raw?;
            let hdr = v.get(..ROW_HEADER_LEN)?;
            if hdr[0] != 0 || u64::from_be_bytes(hdr[1..9].try_into().ok()?) != road {
                return None;
            }
            Some(&v[ROW_HEADER_LEN..])
        }
        let base_fee = decode_base_fee(strip(rows.base_fee.as_deref(), road)?)?.to_be_bytes();
        let gas_used = decode_gas(strip(rows.gas_used.as_deref(), road)?)?;
        let gas_limit = decode_gas(strip(rows.gas_limit.as_deref(), road)?)?;
        let scheduled_base_fees =
            decode_scheduled_base_fees(strip(rows.scheduled_base_fees.as_deref(), road)?)?
                .into_iter()
                .map(|f| f.to_be_bytes())
                .collect();
        Some(Self {
            height: road,
            base_fee,
            gas_used,
            gas_limit,
            scheduled_base_fees,
        })
    }
}

/// Result of steps M1..M5, C1..C5, and F1.
#[derive(Debug, Clone)]
pub struct VerifiedSnapshot {
    pub manifest: Manifest,
    pub app_data: AppHashData,
    pub app_hash: Hash,
    pub lattice: LtHash,
    /// Raw FlatKV values of the four `block_info/*` rows if present in `misc`.
    pub block_info_rows: BlockInfoRows,
    /// Raw FlatKV value of `autobahn/epoch_registry` if present in `misc`.
    pub epoch_registry_row: Option<Vec<u8>>,
}

/// Result of a complete chapter 04 import (steps R, P1..P6, M1..M5, C1..C5, F1, A1..A3).
#[derive(Debug, Clone)]
pub struct VerifiedImport {
    pub snapshot: VerifiedSnapshot,
    pub proof: VerifiedProof,
    pub block_info: ParsedBlockInfo,
}

/// Verifies manifest steps M1..M5 before fetching or decoding any chunks
/// (chapter 04 §4.5).
pub fn verify_manifest_header(
    manifest_bytes: &[u8],
    manifest_id: ObjectId,
    chain_id: u64,
    road: u64,
    certified_app_hash: Hash,
    params: &Params,
) -> Result<(Manifest, AppHashData), Error> {
    // M1. Length <= max_manifest and Blake3-256 == manifest_id.
    if manifest_bytes.len() > params.max_manifest || object_id(manifest_bytes) != manifest_id {
        return Err(Error::new(
            Step::M1,
            "manifest exceeds max_manifest or does not match manifest_id",
        ));
    }

    // M2 & M3. Magic and structure (no trailing bytes).
    let manifest = Manifest::parse(manifest_bytes)?;

    // M4. Version 1, chain_id, road, and SHA-256("sei-apphash" || data) == certified.
    let app_data = manifest.app_data().map_err(|e| Error::new(Step::M4, e))?;
    if app_data.chain_id != chain_id
        || app_data.height != road
        || hash_data(&manifest.data) != certified_app_hash
    {
        return Err(Error::new(
            Step::M4,
            "manifest app hash data does not match chain_id, road, or certified app_hash",
        ));
    }

    // M5. Chunk reference bounds, database classification, and strictly ascending first keys.
    for (&db, refs) in DATABASES.iter().zip(manifest.sections.iter()) {
        for (j, r) in refs.iter().enumerate() {
            let len = r.length as usize;
            if len == 0 || len > params.max_chunk {
                return Err(Error::new(
                    Step::M5,
                    format!("chunk length {len} outside 1..={}", params.max_chunk),
                ));
            }
            if r.first_key.is_empty() || database_of(&r.first_key) != Some(db) {
                return Err(Error::new(
                    Step::M5,
                    "chunk first_key is empty or belongs to another database",
                ));
            }
            if j > 0 && refs[j - 1].first_key.as_slice() >= r.first_key.as_slice() {
                return Err(Error::new(
                    Step::M5,
                    "chunk first_keys are not strictly ascending",
                ));
            }
        }
    }

    Ok((manifest, app_data))
}

/// Verifies a manifest and its chunks (chapter 04 §4.5, steps M1..M5, C1..C5, F1).
///
/// Chunks are verified in parallel across CPU cores while preserving the exact
/// first-failing step order defined by chapter 04 §4.5.
pub fn verify_manifest_and_chunks<C: AsRef<[u8]> + Sync>(
    manifest_bytes: &[u8],
    manifest_id: ObjectId,
    chunks: &[C],
    chain_id: u64,
    road: u64,
    certified_app_hash: Hash,
    params: &Params,
) -> Result<VerifiedSnapshot, Error> {
    let (manifest, app_data) = verify_manifest_header(
        manifest_bytes,
        manifest_id,
        chain_id,
        road,
        certified_app_hash,
        params,
    )?;

    let jobs = chunk_jobs(&manifest);
    if chunks.len() != jobs.len() {
        return Err(Error::new(
            Step::C1,
            format!(
                "got {} chunks, manifest references {}",
                chunks.len(),
                jobs.len()
            ),
        ));
    }

    let results: Vec<Result<ChunkOutcome, Error>> = jobs
        .par_iter()
        .zip(chunks)
        .map(|(job, bytes)| verify_chunk(job, bytes.as_ref(), params))
        .collect();

    // Combine in canonical order so any error reported is the earliest chunk's error.
    let mut tally = ChunkTally::default();
    for outcome in results {
        tally.add(outcome?);
    }
    tally.finish(manifest, app_data, certified_app_hash)
}

/// What the checks of one chunk need from its manifest (chapter 04 §4.5).
#[derive(Debug, Clone, Copy)]
pub struct ChunkJob<'m> {
    pub db: Database,
    pub chunk_ref: &'m ChunkRef,
    prev_len: Option<usize>,
    next_first_key: Option<&'m [u8]>,
}

/// The chunks that `manifest` references, in canonical order.
pub fn chunk_jobs(manifest: &Manifest) -> Vec<ChunkJob<'_>> {
    let mut jobs = Vec::with_capacity(manifest.chunk_count());
    for (&db, refs) in DATABASES.iter().zip(manifest.sections.iter()) {
        for (j, chunk_ref) in refs.iter().enumerate() {
            jobs.push(ChunkJob {
                db,
                chunk_ref,
                prev_len: j.checked_sub(1).map(|p| refs[p].length as usize),
                next_first_key: refs.get(j + 1).map(|r| r.first_key.as_slice()),
            });
        }
    }
    jobs
}

/// What steps C1..C5 found in one chunk.
#[derive(Debug)]
pub struct ChunkOutcome {
    lthash: LtHash,
    block_info_rows: BlockInfoRows,
    epoch_registry_row: Option<Vec<u8>>,
}

/// Runs steps C1..C5 on `bytes`, the chunk of `job`, and hashes its rows.
pub fn verify_chunk(
    job: &ChunkJob<'_>,
    bytes: &[u8],
    params: &Params,
) -> Result<ChunkOutcome, Error> {
    // C1. Byte length and Blake3-256 id.
    if bytes.len() != job.chunk_ref.length as usize || object_id(bytes) != job.chunk_ref.id {
        return Err(Error::new(
            Step::C1,
            "chunk bytes do not match manifest length or id",
        ));
    }

    // C2. Row framing.
    let rows = parse_chunk_rows(bytes)?;

    // C3. First key matches ref, strictly ascending keys, last key < next chunk's first key.
    if rows[0].key != job.chunk_ref.first_key.as_slice() {
        return Err(Error::new(
            Step::C3,
            "chunk first row key does not match manifest first_key",
        ));
    }
    for pair in rows.windows(2) {
        if pair[0].key >= pair[1].key {
            return Err(Error::new(
                Step::C3,
                "chunk rows are not in strictly ascending key order",
            ));
        }
    }
    if let Some(next_first) = job.next_first_key {
        if rows.last().expect("non-empty chunk").key >= next_first {
            return Err(Error::new(
                Step::C3,
                "chunk last row key is not less than next chunk first_key",
            ));
        }
    }

    // C4. Every row belongs to this database (and not `_meta/`).
    for row in &rows {
        if database_of(row.key) != Some(job.db) {
            return Err(Error::new(
                Step::C4,
                "chunk contains row from another database or _meta/",
            ));
        }
    }

    // C5. Boundary-key and chunk-cut validity.
    for row in &rows[1..] {
        if row.offset >= params.min_chunk && is_boundary(row.key, params.boundary_bits) {
            return Err(Error::new(
                Step::C5,
                "boundary key at or after min_chunk inside a chunk",
            ));
        }
    }
    if let Some(prev_len) = job.prev_len {
        let first_len = rows.get(1).map_or(bytes.len(), |r| r.offset);
        let cut_by_boundary =
            prev_len >= params.min_chunk && is_boundary(rows[0].key, params.boundary_bits);
        let cut_by_size = prev_len.saturating_add(first_len) > params.max_chunk;
        if !cut_by_boundary && !cut_by_size {
            return Err(Error::new(Step::C5, "chunk cut where no cut is due"));
        }
    }

    let mut outcome = ChunkOutcome {
        lthash: LtHash::new(),
        block_info_rows: BlockInfoRows::default(),
        epoch_registry_row: None,
    };
    for row in &rows {
        outcome.lthash.add(&framed_entry_hash(row.framed));
        if job.db == Database::Misc {
            if row.key == EPOCH_REGISTRY_PHYSICAL_KEY {
                outcome.epoch_registry_row = Some(row.value.to_vec());
            } else {
                outcome.block_info_rows.record(row.key, row.value);
            }
        }
    }
    Ok(outcome)
}

/// Folds the outcomes of every chunk, in canonical order, into a verified
/// snapshot.
#[derive(Debug, Default)]
pub struct ChunkTally {
    lattice: LtHash,
    block_info_rows: BlockInfoRows,
    epoch_registry_row: Option<Vec<u8>>,
}

impl ChunkTally {
    pub fn add(&mut self, outcome: ChunkOutcome) {
        self.lattice.merge(&outcome.lthash);
        self.block_info_rows.merge(outcome.block_info_rows);
        if outcome.epoch_registry_row.is_some() {
            self.epoch_registry_row = outcome.epoch_registry_row;
        }
    }

    /// Runs step F1 once every chunk of `manifest` was added.
    pub fn finish(
        self,
        manifest: Manifest,
        app_data: AppHashData,
        certified_app_hash: Hash,
    ) -> Result<VerifiedSnapshot, Error> {
        // F1. LtHash checksum equals state_hash in data(S).
        if self.lattice.checksum() != app_data.state_hash {
            return Err(Error::new(
                Step::F1,
                "LtHash checksum of snapshot rows does not match manifest state_hash",
            ));
        }
        Ok(VerifiedSnapshot {
            manifest,
            app_data,
            app_hash: certified_app_hash,
            lattice: self.lattice,
            block_info_rows: self.block_info_rows,
            epoch_registry_row: self.epoch_registry_row,
        })
    }
}

/// Runs the complete chapter 04 §4.4 + §4.5 import verification against `anchor`.
///
/// `now_secs` is the current Unix timestamp in seconds, used to enforce
/// [`crate::MAX_ANCHOR_AGE`] for genesis and state-row epoch-registry anchors.
#[allow(clippy::too_many_arguments)]
pub fn verify_full_import<C: AsRef<[u8]> + Sync>(
    anchor: &TrustAnchor,
    now_secs: u64,
    proof: &StateSyncProof,
    manifest_bytes: &[u8],
    manifest_id: ObjectId,
    chunks: &[C],
    chain_id: u64,
    road: u64,
    params: &Params,
) -> Result<VerifiedImport, Error> {
    anchor.check_age(now_secs)?;
    let (certified_app_hash, proved) = certify(anchor, proof, chain_id, road)?;
    let snapshot = verify_manifest_and_chunks(
        manifest_bytes,
        manifest_id,
        chunks,
        chain_id,
        road,
        certified_app_hash,
        params,
    )?;
    verify_anchor(anchor, proof, proved, snapshot, road)
}

/// The application hash that `anchor` certifies for `road`: the one `proof`
/// proves under an epoch-registry anchor (steps R, P1..P6), with its proof,
/// or the anchor itself.
pub fn certify(
    anchor: &TrustAnchor,
    proof: &StateSyncProof,
    chain_id: u64,
    road: u64,
) -> Result<(Hash, Option<VerifiedProof>), Error> {
    match anchor {
        TrustAnchor::EpochRegistry { epochs, .. } => {
            let proved = verify_proof(proof, epochs, chain_id, road, None)?;
            Ok((proved.app_hash, Some(proved)))
        }
        TrustAnchor::AppHash(h) => Ok((*h, None)),
    }
}

/// Runs steps A1..A3 on a verified `snapshot`, after verifying `proof`
/// against its epoch registry row when [`certify`] did not.
pub fn verify_anchor(
    anchor: &TrustAnchor,
    proof: &StateSyncProof,
    proved: Option<VerifiedProof>,
    snapshot: VerifiedSnapshot,
    road: u64,
) -> Result<VerifiedImport, Error> {
    let certified_app_hash = snapshot.app_hash;
    let registry = snapshot
        .epoch_registry_row
        .as_deref()
        .and_then(|v| v.get(ROW_HEADER_LEN..))
        .and_then(|payload| epochs::Registry::decode(payload).ok());
    let row_epochs = registry.as_ref().map_or(&[][..], epochs::Registry::epochs);

    let verified_proof = match proved {
        Some(vp) => vp,
        None => verify_proof(
            proof,
            row_epochs,
            snapshot.app_data.chain_id,
            road,
            Some(certified_app_hash),
        )?,
    };

    // A1. Snapshot holds the four valid `block_info/*` rows, each stamped at `road`.
    let block_info =
        ParsedBlockInfo::from_rows(&snapshot.block_info_rows, road).ok_or_else(|| {
            Error::new(
                Step::A1,
                format!("block_info rows missing, malformed, or not stamped at {road}"),
            )
        })?;

    // A2. Under an epoch-registry anchor, epoch E in the anchor equals epoch E in
    // the snapshot's `autobahn/epoch_registry` row.
    let registry =
        registry.ok_or_else(|| Error::new(Step::A2, "missing or invalid epoch registry"))?;
    if let TrustAnchor::EpochRegistry {
        epochs: anchor_epochs,
        ..
    } = anchor
    {
        let anchor_ep: Vec<&epochs::Epoch> = anchor_epochs
            .iter()
            .filter(|e| e.index == verified_proof.epoch_index)
            .collect();
        let row_ep: Vec<&epochs::Epoch> = registry
            .epochs()
            .iter()
            .filter(|e| e.index == verified_proof.epoch_index)
            .collect();
        if anchor_ep != row_ep {
            return Err(Error::new(
                Step::A2,
                "snapshot autobahn/epoch_registry does not match anchor epoch",
            ));
        }
    }

    // A3. Block hash in `data(S)` equals the commit QC header's hash.
    if snapshot.app_data.block_hash != verified_proof.header_hash {
        return Err(Error::new(
            Step::A3,
            "data(S) block_hash does not match commit QC header hash",
        ));
    }

    Ok(VerifiedImport {
        snapshot,
        proof: verified_proof,
        block_info,
    })
}
