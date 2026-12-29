//! Imports the FlatKV state of a road from a dump by sei-chain's
//! `seidb dump-flatkv`: a file per database, each a `Bucket <name> at version
//! <road>` line and then `Key: <HEX>, Value: <HEX>` lines in key order. The
//! state is not checked here: the next road's AppQC commits to it.

use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::path::Path;

use axion_flat_state::Row;
use axion_giga::apphash::Hash;
use axion_giga::block::Tip;
use axion_giga::cursor::cursor_base_fees;
use axion_giga::epochs::{ConsensusParams, Registry};
use axion_lthash::LtHash;
use axion_state_layout::flat::{self, database_name, Database, Kind};

use crate::storage::{crash, valid_row_length, Backend, Result, Retention, State, Store};

#[derive(Clone, Copy)]
pub struct ChainParams {
    pub chain_id: u64,
    pub gas_limit: u64,
    pub first_road: u64,
    pub params: ConsensusParams,
}

/// Longer than any row's line: a key and a value of contract code, in hex.
const MAX_LINE: u64 = 1 << 20;

const DATABASES: [Database; 4] = [
    Database::Account,
    Database::Code,
    Database::Storage,
    Database::Misc,
];

/// Opens the `backend` store in `data`, first importing the dump in `dump`,
/// whose AppQC signed its app hash, if `data` is empty. Returns the store and
/// whether it was empty. See [`open_with`].
pub fn open(
    backend: Backend,
    data: &Path,
    keep: Retention,
    dump: Option<(&Path, Hash)>,
    chain: ChainParams,
    committee: &[u8],
) -> Result<(Box<dyn Store>, bool)> {
    let mut build = dump.map(|(dump, app_hash)| {
        let build = move |store: &dyn State| {
            import_into(store, dump, app_hash, chain)
                .map_err(|e| format!("{}: {e}", dump.display()).into())
        };
        (app_hash, build)
    });
    let build = build
        .as_mut()
        .map(|(app_hash, build)| (Some(*app_hash), build as Build<'_>));
    open_with(backend, data, keep, build, committee)
}

/// Builds into a store the state of a road and returns the road.
pub type Build<'a> = &'a mut dyn FnMut(&dyn State) -> Result<u64>;

/// Opens the `backend` store in `data`, first building in it with `build`
/// the state of a road whose AppQC signed the app hash it comes with, if
/// `data` is empty. Returns the store and whether it was empty. A store that
/// holds the state built with that app hash resumes, so a node restarts with
/// the options it was started with; without `build`, a build that did not
/// finish is refused rather than followed from an empty state.
pub fn open_with(
    backend: Backend,
    data: &Path,
    keep: Retention,
    build: Option<(Option<Hash>, Build<'_>)>,
    committee: &[u8],
) -> Result<(Box<dyn Store>, bool)> {
    let store = backend.open(data, keep)?;
    let fresh = !store.has_tip()?;
    let Some((app_hash, build)) = build else {
        if backend.importing(data) {
            return Err("an import did not finish; run it again with --import or --restore".into());
        }
        return Ok((store, fresh));
    };
    if !fresh {
        let imported = store.imported()?;
        if imported.is_none() || app_hash.is_some_and(|want| imported != Some(want)) {
            return Err("holds state already; import into an empty directory".into());
        }
        return Ok((store, fresh));
    }
    #[cfg(feature = "fuzzing")]
    if matches!(backend, Backend::Memory) {
        let road = build(store.as_ref())?;
        store.check_committee(committee, true)?;
        crash::point("imported");
        tracing::info!(road, "imported the state");
        return Ok((store, fresh));
    }
    // The open store keeps other followers out of `data` until the import
    // is in place.
    let mut road = 0;
    backend.build(data, |store| {
        road = build(store)?;
        store.check_committee(committee, true)
    })?;
    crash::point("imported");
    tracing::info!(road, "imported the state");
    drop(store);
    Ok((backend.open(data, keep)?, fresh))
}

fn import_into(store: &dyn State, dir: &Path, app_hash: Hash, chain: ChainParams) -> Result<u64> {
    let mut dump = Dump::open(dir)?;
    store.import(&mut dump)?;
    crash::point("rows");
    dump.checker.start(store, app_hash, chain, None)?;
    Ok(dump.checker.road)
}

/// Checks the rows of the state of a road as they are read, and sums them.
pub struct Checker {
    pub road: u64,
    pub lattice: LtHash,
    pub rows: u64,
    /// The bytes of the keys and values of the rows.
    pub bytes: u64,
    cursor: Option<Vec<u8>>,
    registry: Option<Registry>,
}

impl Checker {
    pub fn new(road: u64) -> Self {
        Self {
            road,
            lattice: LtHash::new(),
            rows: 0,
            bytes: 0,
            cursor: None,
            registry: None,
        }
    }

    /// Checks the row at `key` of `database` and folds it into `self.lattice`.
    pub fn row(
        &mut self,
        database: Database,
        key: Vec<u8>,
        value: Vec<u8>,
    ) -> Result<(Vec<u8>, Row)> {
        let (key, (database, value)) = self.check_row(database, key, value)?;
        self.lattice.update(&key, None, Some(&value));
        Ok((key, (database, value)))
    }

    /// Checks the row at `key` of `database` without updating `self.lattice`.
    /// Callers that already verified the LtHash in parallel (such as chapter 04
    /// chunk verification) must populate `self.lattice` before calling
    /// [`Checker::start`].
    pub fn check_row(
        &mut self,
        database: Database,
        key: Vec<u8>,
        value: Vec<u8>,
    ) -> Result<(Vec<u8>, Row)> {
        if database_of(&key) != Some(database) {
            return Err("key of another database".into());
        }
        let height = value
            .get(..9)
            .filter(|header| header[0] == 0)
            .map(|header| u64::from_be_bytes(header[1..].try_into().unwrap()))
            .ok_or("no value header")?;
        if height > self.road {
            return Err(format!("written at height {height}, after road {}", self.road).into());
        }
        if !valid_row_length(database, value.len()) {
            return Err(format!("malformed {} row", database_name(database)).into());
        }
        if key == axion_state_sync::import::CURSOR_PHYSICAL_KEY {
            cursor_base_fees(&value[9..]).ok_or("malformed cursor row")?;
            self.cursor = Some(value[9..].to_vec());
        } else if key == axion_state_sync::import::EPOCH_REGISTRY_PHYSICAL_KEY {
            self.registry = Some(Registry::decode(&value[9..])?);
        }
        self.rows += 1;
        self.bytes += (key.len() + value.len()) as u64;
        Ok((key, (database, value)))
    }

    /// Starts `store`, which holds the rows checked, at their road, whose
    /// AppQC signed `app_hash`.
    pub fn start(
        &self,
        store: &dyn State,
        app_hash: Hash,
        chain: ChainParams,
        block_hash: Option<Hash>,
    ) -> Result<()> {
        let road = self.road;
        let cursor = self.cursor.as_deref().ok_or("no cursor row")?;
        let field = |at: usize| u64::from_be_bytes(cursor[at..at + 8].try_into().unwrap());
        if field(0) != road {
            return Err(format!("cursor at height {}, state at road {road}", field(0)).into());
        }
        let ChainParams {
            chain_id,
            gas_limit,
            first_road,
            params,
        } = chain;
        let registry = self.registry.as_ref().ok_or("no epoch registry row")?;
        registry.check_genesis(chain_id, first_road, params)?;
        if !registry
            .epochs()
            .iter()
            .any(|e| (e.first_road..e.next_road).contains(&road))
        {
            return Err("epoch registry does not cover the imported road".into());
        }
        if field(72) != gas_limit {
            return Err(format!("cursor gas limit {}, not {gas_limit}", field(72)).into());
        }
        let tip = Tip {
            app_hash,
            legacy_hash: cursor[8..40].try_into().unwrap(),
            block_hash: cursor[40..72].try_into().unwrap(),
        };
        if block_hash.is_some_and(|want| want != tip.block_hash) {
            return Err("cursor block hash is not that of the road the proof commits".into());
        }
        store.start_at(road, &tip, &self.lattice)
    }
}

/// The rows of a dump, checked one file at a time as they are read.
struct Dump {
    files: Vec<(Database, BufReader<File>)>,
    last: Option<Vec<u8>>,
    checker: Checker,
}

impl Dump {
    fn open(dir: &Path) -> Result<Self> {
        let mut road = None;
        let mut files = Vec::new();
        for database in DATABASES {
            let name = database_name(database);
            let file = File::open(dir.join(name)).map_err(|e| format!("{name}: {e}"))?;
            let mut lines = BufReader::new(file);
            let header = line(&mut lines)?.ok_or(format!("{name}: empty"))?;
            let version = header
                .strip_prefix(&format!("Bucket {name} at version "))
                .and_then(|v| v.parse::<u64>().ok())
                .ok_or(format!("{name}: header {header:?}"))?;
            if *road.get_or_insert(version) != version {
                return Err(format!("{name}: version {version}, not {}", road.unwrap()).into());
            }
            files.push((database, lines));
        }
        files.reverse();
        Ok(Self {
            files,
            last: None,
            checker: Checker::new(road.unwrap()),
        })
    }

    fn row(&mut self, database: Database, line: &str) -> Result<(Vec<u8>, Row)> {
        let (key, value) = line
            .strip_prefix("Key: ")
            .and_then(|line| line.split_once(", Value: "))
            .ok_or("not a row")?;
        let (key, value) = (hex::decode(key)?, hex::decode(value)?);
        if self.last.as_ref().is_some_and(|last| *last >= key) {
            return Err("key out of order".into());
        }
        self.last = Some(key.clone());
        self.checker.row(database, key, value)
    }
}

impl Iterator for Dump {
    type Item = Result<(Vec<u8>, Row)>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let (database, lines) = self.files.last_mut()?;
            let database = *database;
            let row = match line(lines) {
                Ok(None) => {
                    self.files.pop();
                    self.last = None;
                    continue;
                }
                Ok(Some(line)) => self.row(database, &line),
                Err(e) => Err(e),
            };
            let name = database_name(database);
            return Some(row.map_err(|e| format!("{name}: {e}").into()));
        }
    }
}

/// The next line, without its newline, or `None` at the end.
fn line(reader: &mut BufReader<File>) -> Result<Option<String>> {
    let mut line = String::new();
    reader.take(MAX_LINE).read_line(&mut line)?;
    match line.pop() {
        None => Ok(None),
        Some('\n') => Ok(Some(line)),
        Some(_) => Err("line too long or not ended".into()),
    }
}

/// The database a physical key belongs to, or `None` for a balance or code
/// hash key: those fields live in the account row under the nonce key.
pub fn database_of(key: &[u8]) -> Option<Database> {
    match key.strip_prefix(b"evm/").map(flat::kind) {
        Some(Kind::Nonce) => Some(Database::Account),
        Some(Kind::CodeHash | Kind::Balance) => None,
        Some(Kind::Code) => Some(Database::Code),
        Some(Kind::Storage) => Some(Database::Storage),
        _ => Some(Database::Misc),
    }
}

#[cfg(any(test, feature = "test-support"))]
pub mod tests {
    #[cfg(test)]
    use std::{env, fs};

    use axion_flat_state::FlatState;
    #[cfg(test)]
    use axion_giga::cursor::{cursor_value, CURSOR_KEY, CURSOR_STORE};
    use axion_state_layout::flat::Write;
    #[cfg(test)]
    use axion_state_layout::{balance_key, code_key, nonce_key, storage_key};

    use super::*;
    #[cfg(test)]
    use crate::store::RedbStore;

    #[cfg(test)]
    const GAS: u64 = 35_000_000;
    #[cfg(test)]
    const COMMITTEE: &[u8] = b"committee";

    pub fn chain(gas_limit: u64) -> ChainParams {
        ChainParams {
            chain_id: 1328,
            gas_limit,
            first_road: 1,
            params: ConsensusParams::default(),
        }
    }

    pub fn add_registry(state: &mut FlatState) {
        use axion_giga::epochs::{EpochParams, EPOCH_KEY, EPOCH_STORE};
        let epochs = EpochParams {
            chain_id: 1328,
            first_road: 1,
            params: ConsensusParams::default(),
            weights: vec![([1; 32], 1)],
        };
        let row = Write {
            key: EPOCH_KEY.to_vec(),
            value: Some(epochs.genesis().unwrap().encode()),
        };
        state.apply_store(EPOCH_STORE, 1, &[row]).unwrap();
    }

    /// A state at road 2 and its dump, as `seidb dump-flatkv` writes it.
    #[cfg(test)]
    fn dumped(dir: &Path) -> FlatState {
        let write = |key: &[u8], value: &[u8]| Write {
            key: key.to_vec(),
            value: Some(value.to_vec()),
        };
        let mut state = FlatState::new();
        add_registry(&mut state);
        let (a, b) = ([1; 20], [2; 20]);
        state
            .apply(
                1,
                &[
                    write(&balance_key(&a), &[1; 32]),
                    write(&nonce_key(&b), &[1; 8]),
                ],
            )
            .unwrap();
        state
            .apply(2, &[write(&storage_key(&a, &[1; 32]), &[2; 32])])
            .unwrap();
        let cursor = cursor_value(
            2,
            &[3; 32],
            &[4; 32],
            GAS,
            &axion_giga::base_fee::Rules::genesis_schedule(),
        );
        state
            .apply_store(CURSOR_STORE, 2, &[write(CURSOR_KEY, &cursor)])
            .unwrap();
        fs::create_dir_all(dir).unwrap();
        for database in DATABASES {
            let name = database_name(database);
            let mut text = format!("Bucket {name} at version 2\n");
            for (key, (_, value)) in state.entries().iter().filter(|(_, r)| r.0 == database) {
                text += &format!(
                    "Key: {}, Value: {}\n",
                    hex::encode_upper(key),
                    hex::encode_upper(value)
                );
            }
            fs::write(dir.join(name), text).unwrap();
        }
        state
    }

    /// Imports the dump in `dump` into a `backend` store in `data`, replacing it, as the
    /// checked state of its road, whose AppQC signed `app_hash`. Returns the
    /// road. The store records `committee` with it. A failed import leaves
    /// `data` as it was.
    #[cfg(test)]
    fn import(
        backend: Backend,
        dump: &Path,
        data: &Path,
        app_hash: Hash,
        gas_limit: u64,
        committee: &[u8],
    ) -> Result<u64> {
        let mut road = 0;
        backend.build(data, |store| {
            road = import_into(store, dump, app_hash, chain(gas_limit))?;
            store.check_committee(committee, true)
        })?;
        crash::point("imported");
        Ok(road)
    }

    #[cfg(test)]
    fn dir(name: &str) -> std::path::PathBuf {
        let dir = env::temp_dir().join(format!("axion-import-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    /// A failed import leaves no file behind, so `dir` holds what it held:
    /// nothing.
    #[cfg(test)]
    fn assert_untouched(dir: &Path, name: &str) {
        for file in ["state.redb", "importing.redb"] {
            assert!(!dir.join(file).exists(), "{name}: {file}");
        }
    }

    #[test]
    fn imports_a_dump_as_the_checked_state_of_its_road() {
        let dir = dir("ok");
        let want = dumped(&dir.join("dump"));
        assert_eq!(
            import(
                Backend::Redb,
                &dir.join("dump"),
                &dir,
                [5; 32],
                GAS,
                COMMITTEE
            )
            .unwrap(),
            2
        );
        assert!(!dir.join("importing.redb").exists());
        let store = RedbStore::open(&dir, crate::storage::Retention::ALL).unwrap();
        store.check_committee(COMMITTEE, false).unwrap();
        let (next, checked, tip, computed, state) = store.load().unwrap().unwrap();
        assert_eq!((next, checked), (3, 2));
        assert!(computed.is_empty());
        assert_eq!(
            (tip.app_hash, tip.legacy_hash, tip.block_hash),
            ([5; 32], [3; 32], [4; 32])
        );
        assert_eq!(state.checksum(), want.checksum());
        for (key, row) in &want.entries() {
            assert_eq!(state.row(key).unwrap().as_deref(), Some(row));
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn rejects_malformed_dumps() {
        type Edit = fn(&mut [Vec<String>; 4]);
        const ACCOUNT: usize = 0;
        const CODE: usize = 1;
        const STORAGE: usize = 2;
        const MISC: usize = 3;
        let cases: [(&str, Edit); 15] = [
            ("header", |f| f[CODE][0] = "Bucket code at height 2".into()),
            ("version", |f| {
                f[CODE][0] = "Bucket code at version 3".into()
            }),
            ("order", |f| f[ACCOUNT].swap(1, 2)),
            ("duplicate", |f| f[ACCOUNT].push(f[ACCOUNT][1].clone())),
            ("database", |f| {
                let key = hex::encode(b"evmonly/x");
                f[ACCOUNT].push(format!("Key: {key}, Value: 00"));
            }),
            ("account key", |f| {
                let key = hex::encode_upper([&b"evm/"[..], &[0x21], &[9; 20]].concat());
                let (_, value) = f[ACCOUNT][1].split_once(", Value: ").unwrap();
                f[ACCOUNT].push(format!("Key: {key}, Value: {value}"));
            }),
            ("hex", |f| f[STORAGE].push("Key: ZZ, Value: 00".into())),
            ("truncated", |f| f[STORAGE].push("Key: 657666".into())),
            ("long", |f| {
                let (_, key) = flat::physical_key("evm", &code_key(&[9; 20]));
                let value = [&[0; 9][..], &[0x5b; MAX_LINE as usize / 2]].concat();
                let (key, value) = (hex::encode(key), hex::encode(value));
                f[CODE].push(format!("Key: {key}, Value: {value}"));
            }),
            ("cursor", |f| f[MISC].truncate(1)),
            ("cursor height", |f| {
                for file in f {
                    file[0] = file[0].replace("version 2", "version 4");
                }
            }),
            ("value", |f| {
                let (key, value) = f[STORAGE][1].split_once(", Value: ").unwrap();
                f[STORAGE][1] = format!("{key}, Value: 01{}", &value[2..]);
            }),
            ("empty code", |f| {
                let key = flat::code_row_key(&[9; 20]);
                f[CODE].push(format!(
                    "Key: {}, Value: {}",
                    hex::encode(key),
                    "00".repeat(9)
                ));
            }),
            ("short storage", |f| {
                let line = &mut f[STORAGE][1];
                line.truncate(line.len() - 2);
            }),
            ("missing", |f| f[MISC].clear()),
        ];
        for (name, edit) in cases {
            let dir = dir(&name.replace(' ', "-"));
            let dump = dir.join("dump");
            dumped(&dump);
            let path = |database| dump.join(database_name(database));
            let mut files = DATABASES.map(|database| {
                let text = fs::read_to_string(path(database)).unwrap();
                text.lines().map(Into::into).collect::<Vec<String>>()
            });
            edit(&mut files);
            for (database, lines) in DATABASES.into_iter().zip(files) {
                match lines.is_empty() {
                    true => fs::remove_file(path(database)).unwrap(),
                    false => fs::write(path(database), lines.join("\n") + "\n").unwrap(),
                }
            }
            assert!(
                import(Backend::Redb, &dump, &dir, [5; 32], GAS, COMMITTEE).is_err(),
                "{name}"
            );
            assert_untouched(&dir, name);
            fs::remove_dir_all(&dir).unwrap();
        }
    }

    #[test]
    fn resumes_after_a_crash_at_any_step_of_an_import() {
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
        for (backend, steps) in steps {
            for &step in steps {
                let dir = dir(&format!("crash-{backend:?}-{step}"));
                let want = dumped(&dir.join("dump"));
                let data = dir.join("data");
                fs::create_dir_all(&data).unwrap();
                let open = |dump: Option<Hash>| {
                    let dump = dump.map(|hash| (dir.join("dump"), hash));
                    let dump = dump.as_ref().map(|(path, hash)| (path.as_path(), *hash));
                    open(backend, &data, Retention::ALL, dump, chain(GAS), COMMITTEE)
                };
                crash::AT.set(Some(step));
                let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let _ = open(Some([5; 32]));
                }));
                crash::AT.set(None);
                assert!(crashed.is_err(), "{backend:?} {step}: no crash");
                let finished = matches!(step, "moved" | "imported");
                assert_eq!(open(None).is_ok(), finished, "{backend:?} {step}");
                for _ in 0..2 {
                    let (store, _) = open(Some([5; 32])).unwrap();
                    store.check_committee(COMMITTEE, false).unwrap();
                    let (next, checked, tip, _, state) = store.load().unwrap().unwrap();
                    assert_eq!((next, checked, tip.app_hash), (3, 2, [5; 32]), "{step}");
                    assert_eq!(state.checksum(), want.checksum(), "{backend:?} {step}");
                }
                assert!(open(Some([6; 32])).is_err(), "{backend:?} {step}");
                assert!(!backend.importing(&data), "{backend:?} {step}");
                fs::remove_dir_all(&dir).unwrap();
            }
        }
    }

    #[test]
    fn refuses_a_dump_from_another_epoch_schedule_before_installation() {
        let dir = dir("schedule");
        let dump = dir.join("dump");
        dumped(&dump);
        let mut other = chain(GAS);
        other.params.max_txs -= 1;
        let result = open(
            Backend::Redb,
            &dir,
            Retention::ALL,
            Some((&dump, [5; 32])),
            other,
            COMMITTEE,
        );
        assert!(result
            .err()
            .unwrap()
            .to_string()
            .contains("differ from genesis"));
        assert!(!Backend::Redb
            .open(&dir, Retention::ALL)
            .unwrap()
            .has_tip()
            .unwrap());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn rejects_another_gas_limit() {
        let dir = dir("gas");
        dumped(&dir.join("dump"));
        assert!(import(
            Backend::Redb,
            &dir.join("dump"),
            &dir,
            [5; 32],
            GAS + 1,
            COMMITTEE
        )
        .is_err());
        assert_untouched(&dir, "gas");
        fs::remove_dir_all(&dir).unwrap();
    }
}
