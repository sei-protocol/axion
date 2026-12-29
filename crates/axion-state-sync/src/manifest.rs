//! Snapshot manifest encoding, decoding, and construction (chapter 04 §4.3).

use axion_giga::apphash::{AppHashData, Hash, DATA_LEN};
use axion_lthash::{framed_entry_hash, LtHash};
use axion_state_layout::flat::Database;
use rayon::prelude::*;

use crate::chunk::{cut_database, object_id, Cutter};
use crate::rows::{database_of, db_index, parse_chunk_rows, DATABASES};
use crate::{Error, ObjectId, Params, Step, MAGIC};

/// One chunk reference in a manifest (chapter 04 §4.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunkRef {
    pub id: ObjectId,
    pub length: u32,
    pub first_key: Vec<u8>,
}

/// Decoded snapshot manifest (chapter 04 §4.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    /// Raw 177-byte `data(S)` payload (chapter 02 §2.6).
    pub data: [u8; DATA_LEN],
    /// Chunk lists in canonical order: `[Account, Code, Storage, Misc]`.
    pub sections: [Vec<ChunkRef>; 4],
}

impl Manifest {
    /// Encodes this manifest and enforces `len <= params.max_manifest`.
    pub fn encode(&self, params: &Params) -> Result<Vec<u8>, Error> {
        let mut out = Vec::with_capacity(MAGIC.len() + DATA_LEN + 16);
        out.extend_from_slice(&MAGIC);
        out.extend_from_slice(&self.data);
        for refs in &self.sections {
            let count = u32::try_from(refs.len())
                .map_err(|_| Error::new(Step::ManifestTooLarge, "chunk count exceeds u32::MAX"))?;
            out.extend_from_slice(&count.to_le_bytes());
            for r in refs {
                let klen = u32::try_from(r.first_key.len()).map_err(|_| {
                    Error::new(Step::ManifestTooLarge, "first_key length exceeds u32::MAX")
                })?;
                out.extend_from_slice(&r.id);
                out.extend_from_slice(&r.length.to_le_bytes());
                out.extend_from_slice(&klen.to_le_bytes());
                out.extend_from_slice(&r.first_key);
                if out.len() > params.max_manifest {
                    return Err(Error::new(
                        Step::ManifestTooLarge,
                        format!("manifest exceeds max_manifest {}", params.max_manifest),
                    ));
                }
            }
        }
        if out.len() > params.max_manifest {
            return Err(Error::new(
                Step::ManifestTooLarge,
                format!("manifest exceeds max_manifest {}", params.max_manifest),
            ));
        }
        Ok(out)
    }

    /// Parses a manifest from raw bytes (chapter 04 §4.3, §4.5 steps M2 and M3).
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() < MAGIC.len() || bytes[..MAGIC.len()] != MAGIC {
            return Err(Error::new(Step::M2, "bad manifest magic"));
        }
        let mut i = MAGIC.len();
        let data: [u8; DATA_LEN] = bytes
            .get(i..i + DATA_LEN)
            .ok_or_else(|| Error::new(Step::M3, "truncated manifest app hash data"))?
            .try_into()
            .expect("DATA_LEN bytes");
        i += DATA_LEN;

        let mut sections: [Vec<ChunkRef>; 4] = Default::default();
        for section in &mut sections {
            let count = read_u32_le(bytes, &mut i)?;
            // Each ChunkRef is at least 40 bytes (32 id + 4 len + 4 klen); avoid
            // pre-allocating on an adversarial count.
            let remaining = bytes.len() - i;
            if (count as usize) > remaining / 40 {
                return Err(Error::new(Step::M3, "truncated chunk reference list"));
            }
            section.reserve(count as usize);
            for _ in 0..count {
                let id: ObjectId = bytes
                    .get(i..i + 32)
                    .ok_or_else(|| Error::new(Step::M3, "truncated chunk id"))?
                    .try_into()
                    .expect("32 bytes");
                i += 32;
                let length = read_u32_le(bytes, &mut i)?;
                let klen = read_u32_le(bytes, &mut i)? as usize;
                let key_end = i
                    .checked_add(klen)
                    .ok_or_else(|| Error::new(Step::M3, "first_key length overflow"))?;
                let first_key = bytes
                    .get(i..key_end)
                    .ok_or_else(|| Error::new(Step::M3, "truncated chunk first_key"))?
                    .to_vec();
                i = key_end;
                section.push(ChunkRef {
                    id,
                    length,
                    first_key,
                });
            }
        }
        if i != bytes.len() {
            return Err(Error::new(Step::M3, "trailing bytes after manifest"));
        }
        Ok(Self { data, sections })
    }

    /// Parses the 177-byte `data(S)` payload as [`AppHashData`].
    pub fn app_data(&self) -> Result<AppHashData, &'static str> {
        AppHashData::decode(&self.data)
    }

    /// Total uncompressed bytes across all referenced chunks (for disk-space
    /// pre-checks, chapter 04 §4.7).
    pub fn total_chunk_bytes(&self) -> u64 {
        self.sections
            .iter()
            .flat_map(|s| s.iter())
            .map(|r| u64::from(r.length))
            .sum()
    }

    /// Total number of chunks across all four databases.
    pub fn chunk_count(&self) -> usize {
        self.sections.iter().map(Vec::len).sum()
    }

    /// Iterates `(database, chunk_index_in_db, &ChunkRef)` in canonical order.
    pub fn iter_refs(&self) -> impl Iterator<Item = (Database, usize, &ChunkRef)> {
        DATABASES
            .into_iter()
            .zip(self.sections.iter())
            .flat_map(|(db, refs)| refs.iter().enumerate().map(move |(idx, r)| (db, idx, r)))
    }
}

fn read_u32_le(bytes: &[u8], i: &mut usize) -> Result<u32, Error> {
    let raw: [u8; 4] = bytes
        .get(*i..*i + 4)
        .ok_or_else(|| Error::new(Step::M3, "truncated u32 in manifest"))?
        .try_into()
        .expect("4 bytes");
    *i += 4;
    Ok(u32::from_le_bytes(raw))
}

/// Output of [`build_snapshot`].
#[derive(Debug, Clone)]
pub struct BuiltSnapshot {
    pub manifest: Manifest,
    pub manifest_bytes: Vec<u8>,
    pub manifest_id: ObjectId,
    /// Chunks in canonical order (account, code, storage, misc).
    pub chunks: Vec<Vec<u8>>,
    pub state_hash: Hash,
    pub app_hash: Hash,
}

/// The manifest of a snapshot that [`SnapshotWriter`] wrote.
#[derive(Debug, Clone)]
pub struct BuiltManifest {
    pub manifest: Manifest,
    pub manifest_bytes: Vec<u8>,
    pub manifest_id: ObjectId,
    pub state_hash: Hash,
    pub app_hash: Hash,
}

/// Builds a chapter 04 snapshot from per-database strictly ascending row slices.
///
/// `app_data.state_hash` is overwritten with the LtHash checksum computed from
/// the rows so callers can pass a template `AppHashData` (or pass the already
/// known state hash and verify equality).
pub fn build_snapshot<'a>(
    app_data: AppHashData,
    by_db: [&[(&'a [u8], &'a [u8])]; 4],
    params: &Params,
) -> Result<BuiltSnapshot, Error> {
    let mut writer = SnapshotWriter::new(*params);
    let mut raw = Vec::new();
    for (db_idx, (&db, rows)) in DATABASES.iter().zip(by_db.iter()).enumerate() {
        for bytes in cut_database(db, rows.iter().copied(), params)? {
            let seq = writer.pushed_seq[db_idx];
            writer.pushed_seq[db_idx] = seq + 1;
            raw.push(RawChunk {
                db: db_idx,
                seq,
                bytes,
            });
        }
    }
    let chunks = writer
        .seal_batch(raw)?
        .into_iter()
        .map(|chunk| chunk.bytes)
        .collect();
    let built = writer.manifest(app_data)?;
    Ok(BuiltSnapshot {
        manifest: built.manifest,
        manifest_bytes: built.manifest_bytes,
        manifest_id: built.manifest_id,
        chunks,
        state_hash: built.state_hash,
        app_hash: built.app_hash,
    })
}

/// A sealed chunk with its content-addressed `Blake3-256` ID and raw bytes.
pub struct SealedChunk {
    pub id: ObjectId,
    pub bytes: Vec<u8>,
}

/// An unsealed chunk closed by [`SnapshotWriter::push`], ready to be hashed
/// and indexed by [`SnapshotWriter::seal_batch`].
pub struct RawChunk {
    db: usize,
    seq: u64,
    bytes: Vec<u8>,
}

/// Builds a chapter 04 snapshot from rows that arrive in any database
/// interleaving, provided each database's rows arrive in strictly ascending
/// key order. Holds at most one open chunk per database.
pub struct SnapshotWriter {
    params: Params,
    cutters: [Cutter; 4],
    pushed_seq: [u64; 4],
    sealed_seq: [u64; 4],
    lattice: LtHash,
    sections: [Vec<ChunkRef>; 4],
}

impl SnapshotWriter {
    pub fn new(params: Params) -> Self {
        Self {
            params,
            cutters: std::array::from_fn(|i| Cutter::new(DATABASES[i], params)),
            pushed_seq: [0; 4],
            sealed_seq: [0; 4],
            lattice: LtHash::new(),
            sections: Default::default(),
        }
    }

    /// Adds a row and returns the chunk that it closes, if any.
    pub fn push(&mut self, key: &[u8], value: &[u8]) -> Result<Option<RawChunk>, Error> {
        let db = database_of(key).map(db_index).ok_or_else(|| {
            Error::new(
                Step::C4,
                "row key is empty or under forbidden _meta/ prefix",
            )
        })?;
        Ok(self.cutters[db].push(key, value)?.map(|bytes| {
            let seq = self.pushed_seq[db];
            self.pushed_seq[db] = seq + 1;
            RawChunk { db, seq, bytes }
        }))
    }

    /// Seals `chunks` in parallel (LtHash, object ID, and first key), folds
    /// them into the manifest in order, and returns the sealed chunks.
    pub fn seal_batch(&mut self, chunks: Vec<RawChunk>) -> Result<Vec<SealedChunk>, Error> {
        let mut expected = self.sealed_seq;
        for raw in &chunks {
            if raw.seq != expected[raw.db] {
                return Err(Error::new(
                    Step::W1,
                    "unsealed chunks dropped or passed to seal_batch out of order",
                ));
            }
            expected[raw.db] += 1;
        }

        let sealed = chunks
            .into_par_iter()
            .map(|raw| -> Result<_, Error> {
                let parsed = parse_chunk_rows(&raw.bytes)?;
                let mut lattice = LtHash::new();
                for row in &parsed {
                    lattice.add(&framed_entry_hash(row.framed));
                }
                let first_key = parsed[0].key.to_vec();
                let length = u32::try_from(raw.bytes.len())
                    .map_err(|_| Error::new(Step::W1, "chunk length exceeds u32::MAX"))?;
                let id = object_id(&raw.bytes);
                Ok((
                    raw.db,
                    lattice,
                    ChunkRef {
                        id,
                        length,
                        first_key,
                    },
                    raw.bytes,
                ))
            })
            .collect::<Result<Vec<_>, Error>>()?;

        let mut out = Vec::with_capacity(sealed.len());
        for (db, lattice, chunk_ref, bytes) in sealed {
            let id = chunk_ref.id;
            self.lattice.merge(&lattice);
            self.sections[db].push(chunk_ref);
            self.sealed_seq[db] += 1;
            out.push(SealedChunk { id, bytes });
        }
        Ok(out)
    }

    /// Closes any remaining open chunks across all four databases and builds
    /// the manifest over every sealed chunk.
    pub fn finish(
        mut self,
        app_data: AppHashData,
    ) -> Result<(Vec<SealedChunk>, BuiltManifest), Error> {
        if self.sealed_seq != self.pushed_seq {
            return Err(Error::new(
                Step::W1,
                "SnapshotWriter::finish called with unsealed chunks from push",
            ));
        }
        let mut raw = Vec::new();
        for (db, cutter) in self.cutters.iter_mut().enumerate() {
            let next = Cutter::new(DATABASES[db], self.params);
            if let Some(bytes) = std::mem::replace(cutter, next).finish() {
                let seq = self.pushed_seq[db];
                self.pushed_seq[db] = seq + 1;
                raw.push(RawChunk { db, seq, bytes });
            }
        }
        let last = self.seal_batch(raw)?;
        Ok((last, self.manifest(app_data)?))
    }

    fn manifest(self, mut app_data: AppHashData) -> Result<BuiltManifest, Error> {
        let state_hash = self.lattice.checksum();
        app_data.state_hash = state_hash;
        let data = app_data.encode();
        let app_hash = app_data.hash();
        let manifest = Manifest {
            data,
            sections: self.sections,
        };
        let manifest_bytes = manifest.encode(&self.params)?;
        let manifest_id = object_id(&manifest_bytes);
        Ok(BuiltManifest {
            manifest,
            manifest_bytes,
            manifest_id,
            state_hash,
            app_hash,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Params;

    #[test]
    fn streaming_interleaved_multi_chunk_matches_build_snapshot() {
        let params = Params {
            min_chunk: 64,
            max_chunk: 256,
            boundary_bits: 1,
            max_manifest: 1 << 20,
        };
        let mut rows: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        for i in 0u16..40 {
            let mut acc_key = b"evm/\x0a".to_vec();
            acc_key.extend_from_slice(&[0u8; 18]);
            acc_key.extend_from_slice(&i.to_be_bytes());
            rows.push((acc_key, vec![0x11; 49]));

            let mut sto_key = b"evm/\x03".to_vec();
            sto_key.extend_from_slice(&[0u8; 50]);
            sto_key.extend_from_slice(&i.to_be_bytes());
            rows.push((sto_key, vec![0x22; 40]));

            let misc_key = format!("misc/{i:04}").into_bytes();
            rows.push((misc_key, vec![0x33; 32]));
        }
        rows.sort_by(|a, b| a.0.cmp(&b.0));

        let app_data = AppHashData {
            chain_id: 1,
            height: 10,
            block_hash: [0u8; 32],
            state_hash: [0u8; 32],
            bud_hash: [0u8; 32],
            receipt_hash: [0u8; 32],
            previous: [0u8; 32],
        };
        let mut by_db_vecs: [Vec<(&[u8], &[u8])>; 4] = Default::default();
        for (k, v) in &rows {
            let idx = db_index(database_of(k).unwrap());
            by_db_vecs[idx].push((k.as_slice(), v.as_slice()));
        }
        let expected_built = build_snapshot(
            app_data,
            [
                by_db_vecs[0].as_slice(),
                by_db_vecs[1].as_slice(),
                by_db_vecs[2].as_slice(),
                by_db_vecs[3].as_slice(),
            ],
            &params,
        )
        .unwrap();

        let mut writer = SnapshotWriter::new(params);
        let mut batch = Vec::new();
        let mut sealed_ids = Vec::new();
        let mut flushes = 0usize;
        for (k, v) in &rows {
            if let Some(raw) = writer.push(k, v).unwrap() {
                batch.push(raw);
                if batch.len() >= 2 {
                    for chunk in writer.seal_batch(std::mem::take(&mut batch)).unwrap() {
                        sealed_ids.push(chunk.id);
                    }
                    flushes += 1;
                }
            }
        }
        if !batch.is_empty() {
            for chunk in writer.seal_batch(batch).unwrap() {
                sealed_ids.push(chunk.id);
            }
        }
        let (last, built) = writer.finish(app_data).unwrap();
        for chunk in last {
            sealed_ids.push(chunk.id);
        }

        assert!(flushes >= 1, "test should exercise mid-stream seal_batch");
        assert_eq!(built.manifest_id, expected_built.manifest_id);
        assert_eq!(built.manifest_bytes, expected_built.manifest_bytes);
        let mut expected_ids: Vec<ObjectId> =
            expected_built.chunks.iter().map(|c| object_id(c)).collect();
        expected_ids.sort_unstable();
        sealed_ids.sort_unstable();
        assert_eq!(sealed_ids, expected_ids);
    }

    #[test]
    fn finish_rejects_dropped_unsealed_chunk() {
        let params = Params {
            min_chunk: 32,
            max_chunk: 96,
            boundary_bits: 1,
            max_manifest: 1 << 20,
        };
        let mut writer = SnapshotWriter::new(params);
        let mut closed = 0;
        for i in 0u16..20 {
            let key = format!("misc/{i:04}").into_bytes();
            if writer.push(&key, &[0x44; 40]).unwrap().is_some() {
                closed += 1;
            }
        }
        assert!(closed > 0);
        let app_data = AppHashData {
            chain_id: 1,
            height: 1,
            block_hash: [0u8; 32],
            state_hash: [0u8; 32],
            bud_hash: [0u8; 32],
            receipt_hash: [0u8; 32],
            previous: [0u8; 32],
        };
        assert!(writer.finish(app_data).is_err());
    }
}
