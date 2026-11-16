//! Restores the state sync snapshots of sei-chain's `seid
//! state-sync-snapshot`: a zstd-compressed tar of a manifest, the state sync
//! proof of the snapshot's road and its FlatKV rows in key order. The proof
//! must verify against the committee of the road, and its AppQC signs the
//! app hash the restored state starts from. That app hash is the previous
//! app hash of the next road, whose AppQC then commits to the rows.

use std::io::{BufRead, BufReader, Read};
use std::path::Path;

use prost::Message;
use serde::{Deserialize, Serialize};
use seth_giga::apphash::Hash;
use seth_p2p::autobahn::StateSyncProof;
use seth_p2p::follow::Epochs;
use seth_p2p::verify::verify_state_sync_proof;

use crate::import::{database_of, open_with, Checker};
use crate::storage::{crash, Backend, Result, Retention, State, Store};

const FORMAT: u64 = 2;
const MANIFEST: &str = "manifest.json";
const PROOF_MAGIC: &[u8] = b"SEISSP";
const PROOF_VERSION: u8 = 1;
const MAX_MANIFEST: u64 = 16 << 20;
const MAX_PROOF: u64 = 16 << 20;
const MAX_CHUNK: u64 = 128 << 20;
const MAX_KEY: u64 = 64 << 10;
const MAX_VALUE: u64 = 64 << 20;
/// The largest zstd window, 8 MiB, as a power of two.
const WINDOW_LOG: u32 = 23;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    format_version: u64,
    chain_id: String,
    checkpoint_height: u64,
    created_at: String,
    producer_version: String,
    row_count: u64,
    state_bytes: u64,
    state_hash: String,
}

fn proof_name(road: u64) -> String {
    format!("proof/{road:020}.bin")
}

fn chunk_name(index: u64) -> String {
    format!("flatkv/rows/{index:08}")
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
    gas_limit: u64,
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
        let manifest: Manifest =
            serde_json::from_slice(&read(&mut entries, MANIFEST, MAX_MANIFEST)?)
                .map_err(|e| format!("{MANIFEST}: {e}"))?;
        if manifest.format_version != FORMAT {
            return Err(format!("format version {}, not {FORMAT}", manifest.format_version).into());
        }
        let road = manifest.checkpoint_height;
        let name = proof_name(road);
        let proof = read(&mut entries, &name, MAX_PROOF)?;
        let (app_hash, road_hash) =
            verify_proof(&proof, road, epochs).map_err(|e| format!("{name}: {e}"))?;
        let mut rows = Rows {
            entries: &mut entries,
            chunk: None,
            chunks: 0,
            last: None,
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
        checker.start(store, app_hash, gas_limit, Some(road_hash))?;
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
    last: Option<Vec<u8>>,
    checker: Checker,
}

impl<R: Read> Rows<'_, '_, R> {
    fn row(&mut self) -> Result<Option<(Vec<u8>, seth_executor::Row)>> {
        loop {
            if let Some(chunk) = &mut self.chunk {
                if !chunk.fill_buf()?.is_empty() {
                    let key = field(chunk, MAX_KEY)?;
                    let value = field(chunk, MAX_VALUE)?;
                    if self.last.as_ref().is_some_and(|last| *last >= key) {
                        return Err("key out of order".into());
                    }
                    self.last = Some(key.clone());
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
    type Item = Result<(Vec<u8>, seth_executor::Row)>;

    fn next(&mut self) -> Option<Self::Item> {
        let name = chunk_name(self.chunks.saturating_sub(1));
        self.row()
            .map_err(|e| format!("{name}: {e}").into())
            .transpose()
    }
}

/// A field of a row: its length as a uvarint, then its bytes.
fn field(r: &mut impl BufRead, max: u64) -> Result<Vec<u8>> {
    let mut len = 0u64;
    for shift in (0..64).step_by(7) {
        let mut byte = [0];
        r.read_exact(&mut byte).map_err(|_| "truncated row")?;
        if shift == 63 && byte[0] > 1 {
            break;
        }
        len |= u64::from(byte[0] & 0x7f) << shift;
        if byte[0] & 0x80 == 0 {
            if len > max {
                return Err(format!("field of {len} bytes, more than {max}").into());
            }
            let mut out = Vec::new();
            r.take(len).read_to_end(&mut out)?;
            if out.len() as u64 != len {
                return Err("truncated row".into());
            }
            return Ok(out);
        }
    }
    Err("field length overflows".into())
}

#[cfg(test)]
pub(crate) mod tests {
    use std::{env, fs};

    use serde_json::{json, Value};
    use seth_executor::FlatState;
    use seth_giga::cursor::{cursor_value, CURSOR_KEY, CURSOR_STORE};
    use seth_lthash::LtHash;
    use seth_p2p::autobahn::{AppQc, Block, FullCommitQc};
    use seth_p2p::verify::{Committee, Epoch, Member};
    use seth_state_layout::flat::{self, Write};
    use seth_state_layout::{balance_key, code_key, nonce_key, storage_key};

    use super::*;

    const GAS: u64 = 35_000_000;
    const COMMITTEE: &[u8] = b"committee";
    const ROAD: u64 = 150;

    /// The one epoch of a committee.
    pub(crate) struct Fixed(pub Epoch);

    impl Epochs for Fixed {
        fn epoch(&self, road: u64) -> Option<Epoch> {
            (self.0.first_road..self.0.next_road)
                .contains(&road)
                .then(|| self.0.clone())
        }
    }

    /// The hash of road 150, which [`golden`] proves.
    pub(crate) fn golden_road_hash() -> Hash {
        let (epochs, proof, _) = golden();
        verify_state_sync_proof(&proof, &epochs.0).unwrap().0.hash
    }

    /// The state sync proof of road 150 from certificates sei-tendermint
    /// signed, the epoch they verify against and the app hash they sign.
    pub(crate) fn golden() -> (Fixed, StateSyncProof, Hash) {
        let v: Value =
            serde_json::from_str(include_str!("../../seth-p2p/testdata/autobahn_golden.json"))
                .unwrap();
        let raw = |v: &Value| hex::decode(v.as_str().unwrap()).unwrap();
        let members = v["members"].as_array().unwrap().iter().map(|m| Member {
            key: raw(&m["key"]).try_into().unwrap(),
            joined: m["joined"].as_u64().unwrap(),
            weight: m["weight"].as_u64().unwrap(),
        });
        let epoch = Epoch {
            index: 3,
            first_road: 100,
            next_road: 200,
            committee: Committee::new(members.collect()).unwrap(),
        };
        let app_qc = AppQc::decode(&raw(&v["app_qc"])[..]).unwrap();
        let app_hash = app_qc.vote.as_ref().unwrap().app_hash.clone().unwrap();
        let proof = StateSyncProof {
            commit_qc: Some(FullCommitQc::decode(&raw(&v["fqc"])[..]).unwrap()),
            lane_blocks: v["blocks"]
                .as_array()
                .unwrap()
                .iter()
                .map(|b| Block::decode(&raw(b)[..]).unwrap())
                .collect(),
            app_qc: Some(app_qc),
        };
        (Fixed(epoch), proof, app_hash.try_into().unwrap())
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
            let mut file = PROOF_MAGIC.to_vec();
            file.push(PROOF_VERSION);
            proof.encode(&mut file).unwrap();
            let rows = state.entries().iter();
            let mut archive = Self {
                manifest: json!({
                    "format_version": FORMAT,
                    "chain_id": "test",
                    "checkpoint_height": road,
                    "created_at": "2026-11-16T00:00:00Z",
                    "producer_version": "test",
                }),
                proof: file,
                rows: rows.map(|(k, (_, v))| (k.clone(), v.clone())).collect(),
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

    fn put_uvarint(out: &mut Vec<u8>, mut v: u64) {
        while v >= 0x80 {
            out.push(v as u8 | 0x80);
            v >>= 7;
        }
        out.push(v as u8);
    }

    /// A state at road 150 with rows of every database.
    fn state() -> FlatState {
        let write = |key: &[u8], value: &[u8]| Write {
            key: key.to_vec(),
            value: Some(value.to_vec()),
        };
        let mut state = FlatState::new();
        let (a, b) = ([1; 20], [2; 20]);
        let writes = [
            write(&balance_key(&a), &[1; 32]),
            write(&nonce_key(&b), &[1; 8]),
            write(&code_key(&a), &[0x5b; 4]),
            write(&storage_key(&a, &[1; 32]), &[2; 32]),
        ];
        state.apply(ROAD - 1, &writes).unwrap();
        let cursor = cursor_value(ROAD, &[3; 32], &golden_road_hash(), GAS);
        state
            .apply_store(CURSOR_STORE, ROAD, &[write(CURSOR_KEY, &cursor)])
            .unwrap();
        state
    }

    fn dir(name: &str) -> std::path::PathBuf {
        let dir = env::temp_dir().join(format!("seth-snapshot-{name}-{}", std::process::id()));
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
            GAS,
            COMMITTEE,
        )
    }

    /// `dir` holds no state, and no restore waits to finish.
    fn assert_empty(backend: Backend, dir: &Path, name: &str) {
        assert!(!backend.importing(dir), "{name}");
        let store = backend.open(dir, Retention::ALL).unwrap();
        assert!(!store.has_tip().unwrap(), "{name}");
    }

    #[test]
    fn restores_a_snapshot_as_the_checked_state_of_its_road() {
        let (_, proof, app_hash) = golden();
        let want = state();
        for (backend, rows_per_chunk) in [(Backend::Redb, 1), (Backend::Changelog, 10)] {
            let dir = dir(&format!("ok-{backend:?}"));
            let mut archive = Archive::new(&want, ROAD, &proof);
            archive.rows_per_chunk = rows_per_chunk;
            let archive = archive.pack();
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
                for (key, row) in want.entries() {
                    assert_eq!(state.row(key).as_deref(), Some(row));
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
        let open = |epochs: &Fixed, gas| {
            open(
                Backend::Redb,
                &dir,
                Retention::ALL,
                &archive[..],
                epochs,
                gas,
                COMMITTEE,
            )
        };
        assert!(open(&other, GAS).is_err());
        assert!(open(&epochs, GAS + 1).is_err());
        assert!(open(&epochs, GAS).is_ok());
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
                let resumed =
                    crate::import::open(backend, &dir, Retention::ALL, None, GAS, COMMITTEE);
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
