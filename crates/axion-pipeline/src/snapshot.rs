//! Writes and restores the state sync snapshots of sei-chain's `seid
//! state-sync-snapshot`: a zstd-compressed tar of a manifest, the state sync
//! proof of the snapshot's road and its FlatKV rows in key order. The proof
//! must verify against the committee of the road, and its AppQC signs the
//! app hash the restored state starts from. That app hash is the previous
//! app hash of the next road, whose AppQC then commits to the rows.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use axion_giga::apphash::Hash;
use axion_lthash::LtHash;
use axion_p2p::autobahn::{AppQc, Block, FullCommitQc, StateSyncProof};
use axion_p2p::follow::Epochs;
use axion_p2p::verify::verify_state_sync_proof;
use axion_state_layout::snapshot::{
    chunk_name, put_uvarint, Manifest, RowReader, FORMAT, MAX_KEY, MAX_VALUE,
};
use prost::Message;

#[cfg(test)]
use axion_state_layout::snapshot::field;

#[cfg(test)]
use axion_storage::import::tests::chain;
pub use axion_storage::import::ChainParams;
use axion_storage::import::{database_of, open_with, Checker};
use axion_storage::{crash, Backend, Result, Retention, State, Store};

const MANIFEST: &str = "manifest.json";

/// A file opened on its first read, so that a restart that does not read it
/// does not need it.
pub struct OpenOnRead {
    pub path: PathBuf,
    pub file: Option<std::io::BufReader<File>>,
}

impl Read for OpenOnRead {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let file = match &mut self.file {
            Some(file) => file,
            None => {
                let file = File::open(&self.path).map_err(|e| {
                    std::io::Error::new(e.kind(), format!("{}: {e}", self.path.display()))
                })?;
                self.file.insert(std::io::BufReader::new(file))
            }
        };
        file.read(buf)
    }
}
const PROOF_MAGIC: &[u8] = b"SEISSP";
const PROOF_VERSION: u8 = 1;
const MAX_MANIFEST: u64 = 16 << 20;
// Snapshot I/O budget, not a consensus limit. Add room for one 288 KiB
// evidence allocation per lane across 100 lanes, plus framing. A proof
// contains every certified block before execution's per-lane selection.
// A multi-block cut can exceed this budget and skip a snapshot.
pub(super) const MAX_PROOF: u64 = (16 + 30) << 20;
const MAX_CHUNK: u64 = 128 << 20;
/// The largest zstd window, 8 MiB, as a power of two.
const WINDOW_LOG: u32 = 23;
/// Snapshots a snapshots directory keeps.
const KEPT: usize = 2;
const SUFFIX: &str = ".tar.zst";

fn proof_name(road: u64) -> String {
    format!("proof/{road:020}.bin")
}

/// The file a snapshots directory holds the snapshot of `road` in.
pub fn file_name(road: u64) -> String {
    format!("{road:020}{SUFFIX}")
}

/// Writes the snapshot of the state after every `every`th road into a
/// directory of its own, keeping the latest [`KEPT`]. A snapshot needs the
/// road's FullCommitQC and lane blocks, the rows of a save at the road and
/// the road's AppQC, which come in any order.
pub struct Producer {
    dir: PathBuf,
    chain_id: String,
    every: u64,
    epochs: crate::epochs::Registry,
    pending: BTreeMap<u64, Pending>,
    writing: Option<thread::JoinHandle<()>>,
}

#[derive(Default)]
struct Pending {
    proof: StateSyncProof,
    rows: Option<Arc<dyn axion_executor::Rows>>,
}

impl Producer {
    /// Use the chain's live registry to skip closing roads. Remove files
    /// left in `dir` by an unfinished write.
    pub fn new(
        dir: PathBuf,
        chain_id: String,
        every: u64,
        epochs: crate::epochs::Registry,
    ) -> Result<Self> {
        fs::create_dir_all(&dir)?;
        for entry in fs::read_dir(&dir)? {
            let path = entry?.path();
            if path.extension().is_some_and(|e| e == "tmp") {
                fs::remove_file(path)?;
            }
        }
        Ok(Self {
            dir,
            chain_id,
            every,
            epochs,
            pending: BTreeMap::new(),
            writing: None,
        })
    }

    pub fn every(&self) -> u64 {
        self.every
    }

    /// Whether the state after `road` is snapshotted: that of every
    /// `every`th road but one that closes an epoch, which sei-chain cannot
    /// restore.
    pub fn wants(&self, road: u64) -> bool {
        self.epochs.wants_snapshot(road, self.every)
    }

    /// Keeps the `data(S)` app hash record of `road`.
    pub fn executed(&mut self, road: u64, app_hash_data: Vec<u8>) {
        if self.wants(road) {
            self.pending.entry(road).or_default().proof.app_hash_data = Some(app_hash_data);
        }
    }

    /// Keeps the CommitQC verified for `road`.
    pub fn verified(&mut self, road: u64, qc: FullCommitQc, _blocks: Vec<Block>) {
        if self.wants(road) {
            self.pending.entry(road).or_default().proof.commit_qc_v2 = qc.qc;
        }
    }

    /// Keeps the AppQC of `road`.
    pub fn signed(&mut self, road: u64, qc: &AppQc) {
        if self.wants(road) {
            self.pending.entry(road).or_default().proof.app_qc = Some(qc.clone());
        }
    }

    /// Keeps the `rows` a save at `road` wrote, and forgets the earlier
    /// roads no save wrote.
    pub fn saved(&mut self, road: u64, rows: &Arc<dyn axion_executor::Rows>) {
        self.pending.retain(|&r, p| r >= road || p.rows.is_some());
        if let Some(p) = self.pending.get_mut(&road) {
            p.rows = Some(rows.clone());
        }
    }

    /// Starts writing the latest snapshot whose parts are all kept, if its
    /// AppQC has checked it and no other is being written, and forgets the
    /// earlier ones and the checked roads without an AppQC.
    pub fn poll(&mut self, checked: u64) {
        self.pending.retain(|&road, p| {
            let kept = road > checked
                || p.proof.commit_qc_v2.is_some()
                    && p.proof.app_qc.is_some()
                    && p.proof.app_hash_data.is_some();
            if !kept {
                tracing::warn!(road, "no snapshot: the road was checked without its AppQC");
            }
            kept
        });
        let ready = self.pending.range(..=checked).rev();
        let Some(road) = ready
            .filter(|(_, p)| p.rows.is_some())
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
        let Pending { proof, rows } = std::mem::replace(&mut self.pending, later)
            .remove(&road)
            .expect("a ready road");
        let rows = rows.expect("a ready road");
        let (dir, chain_id) = (self.dir.clone(), self.chain_id.clone());
        self.writing = Some(crate::priority::spawn("snapshot", move || {
            match publish(&dir, &chain_id, road, &proof, &*rows) {
                Ok(()) => tracing::info!(road, "wrote the snapshot"),
                Err(e) => tracing::error!(road, error = %e, "writing the snapshot"),
            }
        }));
    }

    /// Waits for the snapshot being written, if any.
    #[cfg(test)]
    pub fn wait(&mut self) {
        if let Some(writing) = self.writing.take() {
            writing.join().unwrap();
        }
    }
}

/// Writes the snapshot of `road` into `dir` as [`write`] does, in place only
/// once whole, and removes all but the latest [`KEPT`].
fn publish(
    dir: &Path,
    chain_id: &str,
    road: u64,
    proof: &StateSyncProof,
    rows: &dyn axion_executor::Rows,
) -> Result<()> {
    let path = dir.join(file_name(road));
    let tmp = path.with_extension("tmp");
    let written = (|| -> Result<()> {
        let mut file = BufWriter::new(File::create(&tmp)?);
        write(&mut file, chain_id, road, proof, rows)?;
        file.into_inner().map_err(|e| e.into_error())?.sync_all()?;
        Ok(fs::rename(&tmp, &path)?)
    })();
    if let Err(e) = written {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    File::open(dir)?.sync_all()?;
    let mut held = Vec::new();
    for entry in fs::read_dir(dir)? {
        let name = entry?.file_name();
        let road = name.to_str().and_then(|n| n.strip_suffix(SUFFIX));
        if road.is_some_and(|r| r.len() == 20 && r.bytes().all(|b| b.is_ascii_digit())) {
            held.push(name);
        }
    }
    held.sort();
    for old in &held[..held.len().saturating_sub(KEPT)] {
        fs::remove_file(dir.join(old))?;
    }
    Ok(())
}

/// The state sync proof file of `proof`.
fn proof_file(proof: &StateSyncProof) -> Vec<u8> {
    let mut file = PROOF_MAGIC.to_vec();
    file.push(PROOF_VERSION);
    proof.encode(&mut file).expect("a Vec grows");
    file
}

/// Writes to `out` the snapshot of `rows`, the state after the road that
/// `proof` proves, of the network `chain_id`.
pub fn write(
    out: impl Write,
    chain_id: &str,
    road: u64,
    proof: &StateSyncProof,
    rows: &dyn axion_executor::Rows,
) -> Result<()> {
    if (proof.encoded_len() + PROOF_MAGIC.len() + 1) as u64 > MAX_PROOF {
        return Err("snapshot proof exceeds the restore limit".into());
    }
    let (mut lattice, mut row_count, mut state_bytes) = (LtHash::new(), 0u64, 0u64);
    rows.each(&mut |key, (_, value)| {
        lattice.update(key, None, Some(value));
        row_count += 1;
        state_bytes += (key.len() + value.len()) as u64;
        Ok(())
    })?;
    let manifest = Manifest {
        format_version: FORMAT,
        chain_id: chain_id.to_owned(),
        checkpoint_height: road,
        created_at: rfc3339(SystemTime::now()),
        producer_version: concat!("axion-follow ", env!("CARGO_PKG_VERSION")).to_owned(),
        row_count,
        state_bytes,
        state_hash: hex::encode(lattice.checksum()),
    };
    let mut encoder = zstd::stream::write::Encoder::new(out, 0)?;
    encoder.window_log(WINDOW_LOG)?;
    encoder.include_checksum(true)?;
    let mut tar = tar::Builder::new(encoder);
    append(&mut tar, MANIFEST, &serde_json::to_vec(&manifest)?)?;
    append(&mut tar, &proof_name(road), &proof_file(proof))?;
    let (mut chunk, mut chunks, mut record) = (Vec::new(), 0, Vec::new());
    let mut flush = |tar: &mut tar::Builder<_>, chunk: &mut Vec<u8>| {
        append(tar, &chunk_name(chunks), chunk)?;
        chunks += 1;
        chunk.clear();
        Ok::<_, String>(())
    };
    rows.each(&mut |key, (_, value)| {
        if key.len() as u64 > MAX_KEY || value.len() as u64 > MAX_VALUE {
            return Err(
                format!("a row of {} bytes, more than a restore takes", value.len()).into(),
            );
        }
        record.clear();
        for bytes in [key, value] {
            put_uvarint(&mut record, bytes.len() as u64);
            record.extend_from_slice(bytes);
        }
        if chunk.len() + record.len() > MAX_CHUNK as usize {
            flush(&mut tar, &mut chunk)?;
        }
        chunk.extend_from_slice(&record);
        Ok(())
    })?;
    if !chunk.is_empty() {
        flush(&mut tar, &mut chunk)?;
    }
    tar.into_inner()?.finish()?;
    Ok(())
}

/// Appends the regular file `name` holding `data`.
fn append<W: Write>(
    tar: &mut tar::Builder<W>,
    name: &str,
    data: &[u8],
) -> std::result::Result<(), String> {
    let mut header = tar::Header::new_ustar();
    header.set_size(data.len() as u64);
    header.set_mode(0o600);
    header.set_entry_type(tar::EntryType::Regular);
    tar.append_data(&mut header, name, data)
        .map_err(|e| format!("{name}: {e}"))
}

/// `at` in UTC to the second, as RFC 3339.
fn rfc3339(at: SystemTime) -> String {
    let secs = at.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let (days, secs) = (secs / 86_400, secs % 86_400);
    // Days to the civil date, from Howard Hinnant's `civil_from_days`.
    let z = days + 719_468;
    let (era, doe) = (z / 146_097, z % 146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        secs / 60 % 60,
        secs % 60
    )
}

/// Opens the `backend` store in `data`, first restoring into it the snapshot
/// `source` reads if `data` is empty, as [`open_with`] does. A store that
/// holds a restored or imported state resumes without reading `source`. The
/// snapshot's proof is verified against `epochs` before any row is read.
pub fn open(
    backend: Backend,
    data: &Path,
    keep: Retention,
    source: impl Read,
    epochs: &impl Epochs,
    chain: ChainParams,
    committee: &[u8],
) -> Result<(Box<dyn Store>, bool)> {
    let mut source = Some(source);
    let mut build = |store: &dyn State| {
        let source = source.take().ok_or("the snapshot was read already")?;
        let mut decoder = zstd::stream::read::Decoder::new(source)?;
        decoder.window_log_max(WINDOW_LOG)?;
        let mut archive = tar::Archive::new(decoder);
        // Raw, so that no GNU or PAX extension entry is read into memory.
        let mut entries = archive.entries()?.raw(true);
        let manifest = Manifest::parse(&read(&mut entries, MANIFEST, MAX_MANIFEST)?)
            .map_err(|e| format!("{MANIFEST}: {e}"))?;
        let road = manifest.checkpoint_height;
        let name = proof_name(road);
        let proof = read(&mut entries, &name, MAX_PROOF)?;
        let (app_hash, road_hash) =
            verify_proof(&proof, road, epochs).map_err(|e| format!("{name}: {e}"))?;
        let mut rows = Rows {
            entries: &mut entries,
            chunk: None,
            chunks: 0,
            order: RowReader::default(),
            checker: Checker::new(road),
        };
        store.import(&mut rows)?;
        crash::point("rows");
        let checker = rows.checker;
        let state_hash = hex::encode(checker.lattice.checksum());
        if (checker.rows, checker.bytes, &state_hash)
            != (
                manifest.row_count,
                manifest.state_bytes,
                &manifest.state_hash,
            )
        {
            return Err("the rows do not match the manifest".into());
        }
        checker.start(store, app_hash, chain, Some(road_hash))?;
        Ok(road)
    };
    open_with(backend, data, keep, Some((None, &mut build)), committee)
}

/// The app hash the AppQC of a state sync proof file signs after `road`,
/// and the hash of `road`.
fn verify_proof(file: &[u8], road: u64, epochs: &impl Epochs) -> Result<(Hash, Hash)> {
    let body = file
        .strip_prefix(PROOF_MAGIC)
        .and_then(|rest| rest.strip_prefix(&[PROOF_VERSION]))
        .ok_or("not a version 1 state sync proof")?;
    let proof = StateSyncProof::decode(body)?;
    let epoch = epochs
        .epoch(road)
        .ok_or(format!("no committee for road {road}"))?;
    let (verified, app_hash) =
        verify_state_sync_proof(&proof, &epoch).map_err(|e| e.to_string())?;
    if verified.index() != road {
        return Err(format!("proof of road {}", verified.index()).into());
    }
    Ok((app_hash, verified.hash))
}

/// Reads the next entry, which must be the regular file `name` of at most
/// `max` bytes.
fn read<R: Read>(entries: &mut tar::Entries<'_, R>, name: &str, max: u64) -> Result<Vec<u8>> {
    let mut entry = entry(entries, name, max)?.ok_or(format!("no {name}"))?;
    let mut data = Vec::new();
    entry.read_to_end(&mut data)?;
    Ok(data)
}

/// The next entry, if any, which must be the regular file `name` of at most
/// `max` bytes.
fn entry<'a, R: Read>(
    entries: &mut tar::Entries<'a, R>,
    name: &str,
    max: u64,
) -> Result<Option<tar::Entry<'a, R>>> {
    let Some(entry) = entries.next() else {
        return Ok(None);
    };
    let entry = entry?;
    let header = entry.header();
    if &*entry.path_bytes() != name.as_bytes() || !header.entry_type().is_file() {
        let got = String::from_utf8_lossy(&entry.path_bytes()).into_owned();
        return Err(format!("entry {got:?}, not the file {name}").into());
    }
    if entry.size() > max {
        return Err(format!("{name} is {} bytes, more than {max}", entry.size()).into());
    }
    Ok(Some(entry))
}

/// The rows of a snapshot's chunks, checked as they are read.
struct Rows<'e, 'a, R: Read> {
    entries: &'e mut tar::Entries<'a, R>,
    chunk: Option<BufReader<tar::Entry<'a, R>>>,
    chunks: u64,
    order: RowReader,
    checker: Checker,
}

impl<R: Read> Rows<'_, '_, R> {
    fn row(&mut self) -> Result<Option<(Vec<u8>, axion_executor::Row)>> {
        loop {
            if let Some(chunk) = &mut self.chunk {
                if !chunk.fill_buf()?.is_empty() {
                    let (key, value) = self.order.row(chunk)?;
                    let database = database_of(&key).ok_or("key of no database")?;
                    return self.checker.row(database, key, value).map(Some);
                }
                self.chunk = None;
            }
            let name = chunk_name(self.chunks);
            let Some(entry) = entry(self.entries, &name, MAX_CHUNK)? else {
                return Ok(None);
            };
            self.chunks += 1;
            self.chunk = Some(BufReader::with_capacity(1 << 20, entry));
        }
    }
}

impl<R: Read> Iterator for Rows<'_, '_, R> {
    type Item = Result<(Vec<u8>, axion_executor::Row)>;

    fn next(&mut self) -> Option<Self::Item> {
        let name = chunk_name(self.chunks.saturating_sub(1));
        self.row()
            .map_err(|e| format!("{name}: {e}").into())
            .transpose()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::{env, fs};

    use axion_executor::FlatState;
    use axion_giga::cursor::{cursor_value, CURSOR_KEY, CURSOR_STORE};
    use axion_lthash::LtHash;
    use axion_p2p::autobahn::{
        msg_hash, AppProposal, AppQc, CommitQc, CommitVote, FullCommitQc, MsgKind, PublicKey,
        RoadBlockHeader, Signature, Timestamp,
    };
    use axion_p2p::verify::{Committee, Epoch, Member};
    use axion_state_layout::flat::{self, Write};
    use axion_state_layout::{balance_key, code_key, nonce_key, storage_key};
    use serde_json::{json, Value};

    use super::*;

    const GAS: u64 = 35_000_000;
    const COMMITTEE: &[u8] = b"committee";
    const ROAD: u64 = 150;

    pub(crate) fn registry(first_road: u64, length: u64) -> crate::epochs::Registry {
        let genesis = axion_p2p::follow::Genesis {
            first_road,
            length,
            committee: Committee::new(vec![Member {
                key: [1; 32],
                weight: 1,
                joined: 0,
            }])
            .unwrap(),
        };
        crate::epochs::Registry::open(genesis, None).unwrap()
    }

    /// The one epoch of a committee.
    pub(crate) struct Fixed(pub Epoch);

    impl Epochs for Fixed {
        fn epoch(&self, road: u64) -> Option<Epoch> {
            (self.0.first_road..self.0.next_road)
                .contains(&road)
                .then(|| self.0.clone())
        }
    }

    /// Rows that cannot be read.
    struct Unreadable;

    impl axion_executor::Rows for Unreadable {
        fn get(
            &self,
            _: &[u8],
        ) -> std::result::Result<Option<axion_executor::Row>, axion_executor::StateReadError>
        {
            Ok(None)
        }
        fn prefixed(
            &self,
            _: &[u8],
        ) -> std::result::Result<Vec<(Vec<u8>, axion_executor::Row)>, axion_executor::StateReadError>
        {
            Ok(Vec::new())
        }
        fn each(
            &self,
            _: axion_executor::Visit<'_>,
        ) -> std::result::Result<(), axion_executor::VisitError> {
            Err(axion_executor::VisitError::Read(
                axion_executor::StateReadError::new(std::io::Error::other("unreadable")),
            ))
        }
    }

    #[test]
    fn leaves_nothing_behind_when_a_write_fails() {
        let dir = env::temp_dir().join(format!("axion-follow-unwritten-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let (_, proof, _) = golden();
        assert!(publish(&dir, "test", 150, &proof, &Unreadable).is_err());
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn keeps_only_the_latest_snapshot_while_one_is_written() {
        let dir = env::temp_dir().join(format!("axion-follow-busy-{}", std::process::id()));
        let mut producer =
            Producer::new(dir.clone(), "test".into(), 10, registry(1, 108_000)).unwrap();
        let rows: Arc<dyn axion_executor::Rows> = Arc::new(Unreadable);
        for road in [10, 20] {
            producer.executed(road, vec![0; 177]);
            producer.verified(
                road,
                FullCommitQc {
                    qc: Some(CommitQc::default()),
                    headers: Vec::new(),
                },
                Vec::new(),
            );
            producer.signed(road, &AppQc::default());
            producer.saved(road, &rows);
        }
        let (done, busy) = std::sync::mpsc::channel::<()>();
        producer.writing = Some(thread::spawn(move || busy.recv().unwrap_or(())));
        producer.poll(20);
        assert_eq!(producer.pending.keys().collect::<Vec<_>>(), [&20]);
        done.send(()).unwrap();
        producer.wait();
        fs::remove_dir_all(&dir).unwrap();
    }

    /// The hash of road 150, which [`golden`] proves.
    pub(crate) fn golden_road_hash() -> Hash {
        let (epochs, proof, _) = golden();
        verify_state_sync_proof(&proof, &epochs.0).unwrap().0.hash
    }

    /// The state sync proof of road 150 signed by a 4-validator committee for
    /// epoch 3 (roads [100, 200)), with a valid 177-byte `data(150)`.
    pub(crate) fn golden() -> (Fixed, StateSyncProof, Hash) {
        let seeds: [[u8; 32]; 4] = [[1u8; 32], [2u8; 32], [3u8; 32], [4u8; 32]];
        let members: Vec<Member> = seeds
            .iter()
            .map(|s| Member {
                key: axion_p2p::ed25519::public(s),
                joined: 0,
                weight: 1,
            })
            .collect();
        let epoch = Epoch {
            index: 3,
            first_road: 100,
            next_road: 200,
            committee: Committee::new(members.clone()).unwrap(),
        };
        let header = RoadBlockHeader {
            index: Some(150),
            epoch_index: Some(3),
            lane_ranges: Vec::new(),
            timestamp: Some(Timestamp {
                seconds: Some(1_700_000_150),
                nanos: Some(0),
            }),
            parent_hash: Some(vec![0u8; 32]),
        };
        let header_hash = axion_p2p::autobahn::hash(&header);
        let app_data = axion_giga::apphash::AppHashData {
            chain_id: 1,
            height: 150,
            block_hash: header_hash,
            state_hash: [0u8; 32],
            previous: [0u8; 32],
            receipt_hash: [0u8; 32],
            bud_hash: [0u8; 32],
        };
        let app_hash = app_data.hash();
        let commit_vote = CommitVote {
            header: Some(header),
            view_number: Some(1),
        };
        let commit_digest = msg_hash(MsgKind::CommitVote, &commit_vote);
        let app_vote = AppProposal {
            road_index: Some(150),
            epoch_index: Some(3),
            app_hash: Some(app_hash.to_vec()),
        };
        let app_digest = msg_hash(MsgKind::AppVote, &app_vote);
        let sign = |digest: &[u8; 32]| -> Vec<Signature> {
            seeds[..3]
                .iter()
                .zip(&members[..3])
                .map(|(s, m)| Signature {
                    key: Some(PublicKey {
                        ed25519: Some(m.key.to_vec()),
                    }),
                    sig: Some(
                        axion_p2p::ed25519::sign(s, Some(axion_p2p::verify::TAG), digest).to_vec(),
                    ),
                })
                .collect()
        };
        let proof = StateSyncProof {
            app_qc: Some(AppQc {
                vote: Some(app_vote),
                sigs: sign(&app_digest),
            }),
            app_hash_data: Some(app_data.encode().to_vec()),
            commit_qc_v2: Some(CommitQc {
                vote: Some(commit_vote),
                sigs: sign(&commit_digest),
            }),
        };
        (Fixed(epoch), proof, app_hash)
    }

    /// The parts of a snapshot, as `seid state-sync-snapshot create` packs
    /// them.
    pub(crate) struct Archive {
        manifest: Value,
        proof: Vec<u8>,
        rows: Vec<(Vec<u8>, Vec<u8>)>,
        rows_per_chunk: usize,
        /// Bytes packed as one more chunk after the rows.
        extra: Option<Vec<u8>>,
        /// Whether a file other than a chunk follows the chunks.
        trailing: bool,
        /// Whether a GNU long name entry names the manifest.
        long_name: bool,
    }

    impl Archive {
        pub(crate) fn new(state: &FlatState, road: u64, proof: &StateSyncProof) -> Self {
            let file = proof_file(proof);
            let rows = state.entries();
            let mut archive = Self {
                manifest: json!({
                    "format_version": FORMAT,
                    "chain_id": "test",
                    "checkpoint_height": road,
                    "created_at": "2026-11-16T00:00:00Z",
                    "producer_version": "test",
                }),
                proof: file,
                rows: rows.into_iter().map(|(k, (_, v))| (k, v)).collect(),
                rows_per_chunk: 2,
                extra: None,
                trailing: false,
                long_name: false,
            };
            archive.sum();
            archive
        }

        /// Writes the sums of the rows into the manifest.
        fn sum(&mut self) {
            let mut lattice = LtHash::new();
            for (key, value) in &self.rows {
                lattice.update(key, None, Some(value));
            }
            let bytes: usize = self.rows.iter().map(|(k, v)| k.len() + v.len()).sum();
            self.manifest["row_count"] = json!(self.rows.len());
            self.manifest["state_bytes"] = json!(bytes);
            self.manifest["state_hash"] = json!(hex::encode(lattice.checksum()));
        }

        pub(crate) fn pack(&self) -> Vec<u8> {
            let road = self.manifest["checkpoint_height"].as_u64().unwrap_or(ROAD);
            let mut files = vec![
                (
                    MANIFEST.to_owned(),
                    serde_json::to_vec(&self.manifest).unwrap(),
                ),
                (proof_name(road), self.proof.clone()),
            ];
            let chunks = self.rows.chunks(self.rows_per_chunk).map(|rows| {
                let mut chunk = Vec::new();
                for (key, value) in rows {
                    for bytes in [key, value] {
                        put_uvarint(&mut chunk, bytes.len() as u64);
                        chunk.extend_from_slice(bytes);
                    }
                }
                chunk
            });
            let chunks = chunks.chain(self.extra.clone());
            files.extend(chunks.enumerate().map(|(i, c)| (chunk_name(i as u64), c)));
            if self.trailing {
                files.push(("flatkv/extra".to_owned(), vec![0]));
            }
            let mut tar = tar::Builder::new(Vec::new());
            if self.long_name {
                let name = format!("{MANIFEST}\0");
                let mut header = tar::Header::new_gnu();
                header.set_size(name.len() as u64);
                header.set_entry_type(tar::EntryType::GNULongName);
                header.set_path("././@LongLink").unwrap();
                header.set_cksum();
                tar.append(&header, name.as_bytes()).unwrap();
            }
            for (name, data) in files {
                let mut header = tar::Header::new_ustar();
                header.set_size(data.len() as u64);
                header.set_mode(0o600);
                header.set_entry_type(tar::EntryType::Regular);
                tar.append_data(&mut header, name, &data[..]).unwrap();
            }
            zstd::encode_all(&tar.into_inner().unwrap()[..], 0).unwrap()
        }
    }

    /// A state at road 150 with rows of every database.
    fn state() -> FlatState {
        let write = |key: &[u8], value: &[u8]| Write {
            key: key.to_vec(),
            value: Some(value.to_vec()),
        };
        let mut state = FlatState::new();
        axion_storage::import::tests::add_registry(&mut state);
        let (a, b) = ([1; 20], [2; 20]);
        let writes = [
            write(&balance_key(&a), &[1; 32]),
            write(&nonce_key(&b), &[1; 8]),
            write(&code_key(&a), &[0x5b; 4]),
            write(&storage_key(&a, &[1; 32]), &[2; 32]),
        ];
        state.apply(ROAD - 1, &writes).unwrap();
        let cursor = cursor_value(
            ROAD,
            &[3; 32],
            &golden_road_hash(),
            GAS,
            &axion_giga::base_fee::Rules::genesis_schedule(),
        );
        state
            .apply_store(CURSOR_STORE, ROAD, &[write(CURSOR_KEY, &cursor)])
            .unwrap();
        state
    }

    fn dir(name: &str) -> std::path::PathBuf {
        let dir = env::temp_dir().join(format!("axion-snapshot-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn restore(backend: Backend, dir: &Path, archive: &[u8]) -> Result<(Box<dyn Store>, bool)> {
        let (epochs, ..) = golden();
        open(
            backend,
            dir,
            Retention::ALL,
            archive,
            &epochs,
            chain(GAS),
            COMMITTEE,
        )
    }

    #[test]
    fn imports_the_fuzz_seed() {
        let seed = include_bytes!("../../../fuzz/corpus/snapshot_import/seed.tar.zst");
        let dir = tempfile::tempdir().unwrap();
        let (store, fresh) = restore(Backend::Redb, dir.path(), seed).unwrap();
        assert!(fresh);
        assert!(store.load().unwrap().is_some());
    }

    #[cfg(feature = "fuzzing")]
    #[test]
    fn imports_the_fuzz_seed_in_memory() {
        let seed = include_bytes!("../../../fuzz/corpus/snapshot_import/seed.tar.zst");
        let (store, fresh) = restore(Backend::Memory, Path::new(""), seed).unwrap();
        assert!(fresh);
        assert!(store.load().unwrap().is_some());
    }

    /// `dir` holds no state, and no restore waits to finish.
    fn assert_empty(backend: Backend, dir: &Path, name: &str) {
        assert!(!backend.importing(dir), "{name}");
        let store = backend.open(dir, Retention::ALL).unwrap();
        assert!(!store.has_tip().unwrap(), "{name}");
    }

    #[test]
    fn snapshots_the_roads_asked_for_but_those_that_close_an_epoch() {
        let p = Producer::new(dir("every"), "test".into(), 4, registry(1, 108_000)).unwrap();
        let wanted: Vec<u64> = (0..=12).filter(|&r| p.wants(r)).collect();
        assert_eq!(wanted, [4, 8, 12]);
        assert!(!p.wants(108_000) && p.wants(108_004));
        let p = Producer::new(dir("short"), "test".into(), 4, registry(1, 8)).unwrap();
        assert!(!p.wants(8) && !p.wants(16) && p.wants(12));
        let leap_day = UNIX_EPOCH + std::time::Duration::from_secs(951_782_400);
        assert_eq!(rfc3339(leap_day), "2000-02-29T00:00:00Z");
    }

    #[test]
    fn restores_a_snapshot_as_the_checked_state_of_its_road() {
        let (_, proof, app_hash) = golden();
        let want = state();
        let mut packed = Archive::new(&want, ROAD, &proof);
        packed.rows_per_chunk = 1;
        let mut written = Vec::new();
        write(&mut written, "test", ROAD, &proof, &want.entries()).unwrap();
        for (backend, archive) in [
            (Backend::Redb, packed.pack()),
            (Backend::Changelog, written),
        ] {
            let dir = dir(&format!("ok-{backend:?}"));
            for fresh in [true, false] {
                // A restart resumes without reading the snapshot again.
                let source: &[u8] = if fresh { &archive } else { &[] };
                let (store, was) = restore(backend, &dir, source).unwrap();
                assert_eq!(was, fresh);
                store.check_committee(COMMITTEE, false).unwrap();
                let (next, checked, tip, computed, state) = store.load().unwrap().unwrap();
                assert_eq!((next, checked), (ROAD + 1, ROAD));
                assert!(computed.is_empty());
                assert_eq!(
                    (tip.app_hash, tip.legacy_hash, tip.block_hash),
                    (app_hash, [3; 32], golden_road_hash())
                );
                assert_eq!(state.checksum(), want.checksum());
                for (key, row) in &want.entries() {
                    assert_eq!(state.row(key).unwrap().as_deref(), Some(row));
                }
            }
            fs::remove_dir_all(&dir).unwrap();
        }
    }

    #[test]
    fn rejects_lengths_that_overflow_64_bits() {
        let mut row = vec![0x81];
        row.extend([0x80; 8]);
        row.extend([0x02, b'k']);
        assert!(field(&mut &row[..], MAX_KEY).is_err());
    }

    #[test]
    fn rejects_snapshots_that_do_not_verify() {
        type Tamper = fn(&mut Archive);
        let cases: [(&str, Tamper); 18] = [
            ("long name", |a| a.long_name = true),
            ("block hash", |a| {
                let (_, cursor) = flat::physical_key(CURSOR_STORE, CURSOR_KEY);
                let row = a.rows.iter_mut().find(|(key, _)| *key == cursor).unwrap();
                row.1[9 + 40] ^= 1;
                a.sum();
            }),
            ("format", |a| a.manifest["format_version"] = json!(3)),
            ("unknown field", |a| a.manifest["extra"] = json!(1)),
            ("row count", |a| a.manifest["row_count"] = json!(4)),
            ("state bytes", |a| a.manifest["state_bytes"] = json!(1)),
            ("state hash", |a| {
                a.manifest["state_hash"] = json!(hex::encode([0; 32]))
            }),
            ("road", |a| {
                a.manifest["checkpoint_height"] = json!(ROAD + 1)
            }),
            ("magic", |a| a.proof[0] ^= 1),
            ("app hash", |a| {
                let mut proof = StateSyncProof::decode(&a.proof[7..]).unwrap();
                let vote = proof.app_qc.as_mut().unwrap().vote.as_mut().unwrap();
                vote.app_hash.as_mut().unwrap()[0] ^= 1;
                a.proof.truncate(7);
                proof.encode(&mut a.proof).unwrap();
            }),
            ("order", |a| {
                a.rows.swap(0, 1);
                a.sum();
            }),
            ("duplicate", |a| {
                a.rows.insert(1, a.rows[0].clone());
                a.sum();
            }),
            ("height", |a| {
                a.rows[0].1[1..9].copy_from_slice(&(ROAD + 1).to_be_bytes());
                a.sum();
            }),
            ("cursor", |a| {
                let (_, cursor) = flat::physical_key(CURSOR_STORE, CURSOR_KEY);
                a.rows.retain(|(key, _)| *key != cursor);
                a.sum();
            }),
            ("overlong field", |a| a.extra = Some(vec![0xff; 11])),
            ("truncated field", |a| a.extra = Some(vec![5, 1])),
            ("oversized key", |a| {
                let mut chunk = Vec::new();
                put_uvarint(&mut chunk, MAX_KEY + 1);
                a.extra = Some(chunk);
            }),
            ("trailing entry", |a| a.trailing = true),
        ];
        let (_, proof, _) = golden();
        for (name, tamper) in cases {
            let dir = dir(&name.replace(' ', "-"));
            let mut archive = Archive::new(&state(), ROAD, &proof);
            tamper(&mut archive);
            assert!(
                restore(Backend::Redb, &dir, &archive.pack()).is_err(),
                "{name}"
            );
            assert_empty(Backend::Redb, &dir, name);
            fs::remove_dir_all(&dir).unwrap();
        }
    }

    #[test]
    fn rejects_snapshots_the_committee_did_not_sign_or_of_another_gas_limit() {
        let (epochs, proof, _) = golden();
        let archive = Archive::new(&state(), ROAD, &proof).pack();
        let dir = dir("unsigned");
        let other = Fixed(Epoch {
            first_road: 0,
            next_road: 100,
            ..epochs.0.clone()
        });
        let open = |epochs: &Fixed, params| {
            open(
                Backend::Redb,
                &dir,
                Retention::ALL,
                &archive[..],
                epochs,
                params,
                COMMITTEE,
            )
        };
        assert!(open(&other, chain(GAS)).is_err());
        assert!(open(&epochs, chain(GAS + 1)).is_err());
        let mut changed = chain(GAS);
        changed.params.max_gas -= 1;
        assert!(open(&epochs, changed)
            .err()
            .unwrap()
            .to_string()
            .contains("differ from genesis"));
        assert_empty(Backend::Redb, &dir, "epoch mismatch");
        assert!(open(&epochs, chain(GAS)).is_ok());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn resumes_after_a_crash_at_any_step_of_a_restore() {
        let steps: [(Backend, &[&str]); 2] = [
            (
                Backend::Redb,
                &["rows", "built", "history", "moved", "imported"],
            ),
            (
                Backend::Changelog,
                &["rows", "built", "removed", "moved", "imported"],
            ),
        ];
        let (_, proof, app_hash) = golden();
        let want = state();
        let archive = Archive::new(&want, ROAD, &proof).pack();
        for (backend, steps) in steps {
            for &step in steps {
                let dir = dir(&format!("crash-{backend:?}-{step}"));
                crash::AT.set(Some(step));
                let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let _ = restore(backend, &dir, &archive);
                }));
                crash::AT.set(None);
                assert!(crashed.is_err(), "{backend:?} {step}: no crash");
                let finished = matches!(step, "moved" | "imported");
                let resumed = axion_storage::import::open(
                    backend,
                    &dir,
                    Retention::ALL,
                    None,
                    chain(GAS),
                    COMMITTEE,
                );
                assert_eq!(resumed.is_ok(), finished, "{backend:?} {step}");
                drop(resumed);
                for _ in 0..2 {
                    let (store, _) = restore(backend, &dir, &archive).unwrap();
                    let (next, checked, tip, _, state) = store.load().unwrap().unwrap();
                    assert_eq!((next, checked, tip.app_hash), (ROAD + 1, ROAD, app_hash));
                    assert_eq!(state.checksum(), want.checksum(), "{backend:?} {step}");
                }
                assert!(!backend.importing(&dir), "{backend:?} {step}");
                fs::remove_dir_all(&dir).unwrap();
            }
        }
    }
}
