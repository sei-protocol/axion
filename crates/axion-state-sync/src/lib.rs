//! Giga state sync (specs chapter 04): snapshot row framing, content-defined
//! chunking, manifests, trust-anchor proof verification, atomic import checks,
//! and bounded Zstandard transport encoding.

pub mod chunk;
pub mod import;
pub mod manifest;
pub mod rows;
pub mod transport;
pub mod trust;

use std::fmt;

pub use chunk::{cut_database, is_boundary, object_id, Cutter};
pub use import::{
    certify, chunk_jobs, verify_anchor, verify_chunk, verify_full_import,
    verify_manifest_and_chunks, verify_manifest_header, BlockInfoRows, ChunkJob, ChunkOutcome,
    ChunkTally, ParsedBlockInfo, VerifiedImport, VerifiedSnapshot,
};
pub use manifest::{
    build_snapshot, BuiltManifest, BuiltSnapshot, ChunkRef, Manifest, RawChunk, SealedChunk,
    SnapshotWriter,
};
pub use rows::{database_of, frame_row, parse_chunk_rows, row_at, RowSlice};
pub use transport::{
    decode_chunk, decode_manifest, decode_object, encode_chunk, encode_manifest, encode_object,
    max_compressed_len, ZSTD_MAGIC,
};
pub use trust::{verify_proof, AnchorSource, TrustAnchor, VerifiedProof};

/// Content-addressed object identifier: `Blake3-256` of raw chunk or manifest
/// bytes (chapter 04 §4.3).
pub type ObjectId = [u8; 32];

/// Manifest magic prefix `"SEISYNC" || 0x01` (chapter 04 §4.3).
pub const MAGIC: [u8; 8] = *b"SEISYNC\x01";
/// Minimum chunk length before a boundary key cuts it: 4 MiB (chapter 04 §4.2).
pub const MIN_CHUNK: usize = 4 << 20;
/// Maximum chunk length: 16 MiB (chapter 04 §4.2).
pub const MAX_CHUNK: usize = 16 << 20;
/// Low-bit count tested on `Blake3-256(key)` for boundary keys (chapter 04 §4.2).
pub const BOUNDARY_BITS: u32 = 15;
/// Maximum manifest length: 64 MiB (chapter 04 §4.3).
pub const MAX_MANIFEST: usize = 64 << 20;
/// Maximum age of a genesis or state-row epoch-registry anchor: 7 days
/// (chapter 04 §4.4).
pub const MAX_ANCHOR_AGE: u64 = 604_800;
/// Recommended road interval between periodic snapshots (chapter 04 §4.3).
pub const SNAPSHOT_INTERVAL: u64 = 32_768;

/// Chunking and manifest size parameters. Production uses [`Params::PROTOCOL`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Params {
    pub min_chunk: usize,
    pub max_chunk: usize,
    pub boundary_bits: u32,
    pub max_manifest: usize,
}

impl Params {
    pub const PROTOCOL: Self = Self {
        min_chunk: MIN_CHUNK,
        max_chunk: MAX_CHUNK,
        boundary_bits: BOUNDARY_BITS,
        max_manifest: MAX_MANIFEST,
    };
}

impl Default for Params {
    fn default() -> Self {
        Self::PROTOCOL
    }
}

/// Exact chapter 04 failure step, matching the conformance error codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    W1,
    R,
    P1,
    P2,
    P3,
    P4,
    P5,
    P6,
    M1,
    M2,
    M3,
    M4,
    M5,
    C1,
    C2,
    C3,
    C4,
    C5,
    F1,
    A1,
    A2,
    A3,
    AnchorTooOld,
    ManifestTooLarge,
    Transport,
    InvalidRow,
}

impl Step {
    pub fn code(self) -> &'static str {
        match self {
            Self::W1 => "W1",
            Self::R => "R",
            Self::P1 => "P1",
            Self::P2 => "P2",
            Self::P3 => "P3",
            Self::P4 => "P4",
            Self::P5 => "P5",
            Self::P6 => "P6",
            Self::M1 => "M1",
            Self::M2 => "M2",
            Self::M3 => "M3",
            Self::M4 => "M4",
            Self::M5 => "M5",
            Self::C1 => "C1",
            Self::C2 => "C2",
            Self::C3 => "C3",
            Self::C4 => "C4",
            Self::C5 => "C5",
            Self::F1 => "F1",
            Self::A1 => "A1",
            Self::A2 => "A2",
            Self::A3 => "A3",
            Self::AnchorTooOld => "ANCHOR_TOO_OLD",
            Self::ManifestTooLarge => "MANIFEST_TOO_LARGE",
            Self::Transport => "TRANSPORT",
            Self::InvalidRow => "INVALID_ROW",
        }
    }
}

impl fmt::Display for Step {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    pub step: Step,
    pub detail: String,
}

impl Error {
    pub fn new(step: Step, detail: impl Into<String>) -> Self {
        Self {
            step,
            detail: detail.into(),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.step, self.detail)
    }
}

impl std::error::Error for Error {}
