//! Loads PQ hot-key certificates and persists the node seed.
//! With no process lock here, restart safety relies on syncing the temporary
//! seed before rename and syncing the directory afterwards.

#[cfg(feature = "pq")]
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{ErrorKind, Read, Result, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

#[cfg(feature = "pq")]
use axion_giga::genesis::Genesis as NativeGenesis;
#[cfg(feature = "pq")]
use axion_p2p::hot::{Cert, Schedule};
#[cfg(feature = "pq")]
use axion_pq::hot::{Public, Scheme};

use crate::failure::invalid;

/// Reads hot-key certificates from a 1-level directory walk over `dir`,
/// skipping dotfiles and Kubernetes ConfigMap/Secret `..*` entries.
/// Each file may contain raw certificate bytes or one hex-encoded certificate
/// per non-empty line (optional `0x` prefix).
#[cfg(feature = "pq")]
pub fn load_hot_certs_dir(dir: &Path) -> Result<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    read_hot_certs_dir(dir, |_, raw| out.push(raw))?;
    Ok(out)
}

#[cfg(feature = "pq")]
fn read_hot_certs_dir(dir: &Path, mut add: impl FnMut(Option<[u8; 32]>, Vec<u8>)) -> Result<()> {
    let mut entries: Vec<_> = fs::read_dir(dir)?.collect::<Result<_>>()?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let name = entry.file_name();
        if name.to_string_lossy().starts_with('.') {
            continue;
        }
        let path = entry.path();
        if !fs::metadata(&path)?.is_file() {
            continue;
        }
        // A validator ID before the first dot is only a lookup hint.
        let owner = name
            .to_str()
            .and_then(|s| s.split('.').next())
            .and_then(|id| <[u8; 32] as hex::FromHex>::from_hex(id).ok());
        let raw = fs::read(&path)?;
        if let Ok(text) = std::str::from_utf8(&raw) {
            for (line_no, raw_line) in text.lines().enumerate() {
                let line = raw_line.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                let h = line.strip_prefix("0x").unwrap_or(line);
                if h.is_empty() || h.len() % 2 != 0 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(invalid(format!(
                        "{}:{}: invalid hex hot-key certificate",
                        path.display(),
                        line_no + 1
                    )));
                }
                add(
                    owner,
                    hex::decode(h)
                        .map_err(|e| invalid(format!("{}:{}: {e}", path.display(), line_no + 1)))?,
                );
            }
            continue;
        }
        add(owner, raw);
    }
    Ok(())
}

#[cfg(feature = "pq")]
#[derive(Default)]
pub struct HotCerts {
    certs: Vec<Cert>,
    hints: Vec<Option<[u8; 32]>>,
}

#[cfg(feature = "pq")]
impl HotCerts {
    /// A hint never substitutes for checking a certificate against genesis.
    pub fn add(&mut self, owner: Option<[u8; 32]>, raw: &[u8]) {
        if let Some(cert) = Cert::decode(raw) {
            self.certs.push(cert);
            self.hints.push(owner);
        }
    }

    pub fn load_dir(&mut self, dir: &Path) -> Result<()> {
        read_hot_certs_dir(dir, |owner, raw| self.add(owner, &raw))
    }

    /// Resolve each labelled certificate once. Unlabelled or misplaced entries
    /// still compete at their actual owner's serial, even if a hint already
    /// supplied that member's key. Delegate ambiguous or incomplete sets to
    /// the general selector so they receive exactly the same diagnostics.
    fn indexed_keys(
        &self,
        validators: &[axion_giga::genesis::GenesisValidator],
        schedule: &Schedule,
    ) -> Option<Vec<([u8; 32], Public)>> {
        if self.hints.iter().all(Option::is_none) {
            return None;
        }
        let mut roots = HashMap::with_capacity(validators.len());
        for member in validators {
            roots.insert(member.validator_key, member.pq_root_key?);
        }
        let mut best: HashMap<_, (u64, Public)> = HashMap::new();
        for (cert, hint) in self.certs.iter().zip(&self.hints) {
            if !schedule.required().any(|scheme| scheme == cert.scheme) {
                continue;
            }
            let verify = |id: &[u8; 32]| cert.verify(roots.get(id)?, id).map(|key| (*id, key));
            let matched = hint.as_ref().and_then(verify).or_else(|| {
                validators
                    .iter()
                    .map(|v| &v.validator_key)
                    .filter(|id| Some(*id) != hint.as_ref())
                    .find_map(verify)
            });
            let Some((id, key)) = matched else {
                continue;
            };
            let slot = (id, cert.scheme);
            if let Some((serial, previous)) = best.get(&slot) {
                if *serial == cert.serial && previous.bytes() != key.bytes() {
                    return None;
                }
                if *serial >= cert.serial {
                    continue;
                }
            }
            best.insert(slot, (cert.serial, key));
        }
        let mut keys = Vec::with_capacity(best.len());
        for v in validators {
            for scheme in schedule.required() {
                let (_, key) = best.remove(&(v.validator_key, scheme))?;
                keys.push((v.validator_key, key));
            }
        }
        Some(keys)
    }
}

/// Installs PQ consensus hot keys from a validated native [`NativeGenesis`]
/// and node-local hot-key certificates (loaded from `axion.toml` / `hot_certs_dir`).
#[cfg(feature = "pq")]
pub fn install_hot_keys_from_genesis(genesis: &NativeGenesis, hot_certs: &[Vec<u8>]) -> Result<()> {
    let mut input = HotCerts::default();
    for raw in hot_certs {
        input.add(None, raw);
    }
    install_configured_hot_keys(genesis, input)
}

/// Install certificates loaded from the TOML map and optional directory.
#[cfg(feature = "pq")]
pub fn install_configured_hot_keys(genesis: &NativeGenesis, input: HotCerts) -> Result<()> {
    let Some(pq) = genesis.pq.as_ref() else {
        return Ok(());
    };
    if pq.consensus_schedule.is_empty() {
        return Ok(());
    }
    let mut entries = Vec::with_capacity(pq.consensus_schedule.len());
    for (epoch, name) in &pq.consensus_schedule {
        let scheme = Scheme::parse(name)
            .ok_or_else(|| invalid(format!("unknown pq consensus scheme {name:?}")))?;
        entries.push((*epoch, scheme));
    }
    let schedule = Schedule::new(entries).map_err(invalid)?;
    let limit = axion_p2p::giga::SHAKE_MEMBERS;
    if schedule.uses_shake() && genesis.validators.len() > limit {
        return Err(invalid(format!(
            "SHAKE committee messages support at most {limit} validators"
        )));
    }
    if let Some(keys) = input.indexed_keys(&genesis.validators, &schedule) {
        return axion_p2p::hot::install(genesis.evm_chain_id, schedule, keys).map_err(invalid);
    }
    let certs = input.certs;
    let mut keys = Vec::new();
    for v in &genesis.validators {
        let root = v.pq_root_key.ok_or_else(|| {
            invalid(format!(
                "validator {} has no pq_root_key",
                hex::encode(v.validator_key)
            ))
        })?;
        for scheme in schedule.required() {
            let hot = Cert::try_newest(&certs, &root, &v.validator_key, scheme)
                .map_err(|serial| {
                    invalid(format!(
                        "conflicting pq_hot_cert keys for {scheme:?} on {} at serial {serial}",
                        hex::encode(v.validator_key)
                    ))
                })?
                .ok_or_else(|| {
                    invalid(format!(
                        "no valid pq_hot_cert for {scheme:?} on {}",
                        hex::encode(v.validator_key)
                    ))
                })?;
            keys.push((v.validator_key, hot));
        }
    }
    axion_p2p::hot::install(genesis.evm_chain_id, schedule, keys).map_err(invalid)
}

/// The node key seed, kept in `dir/node_key` so the follower keeps its
/// identity across restarts; without a data directory each run gets a new one.
pub fn seed(dir: Option<&Path>) -> Result<[u8; 32]> {
    let Some(dir) = dir else {
        return random();
    };
    let file = dir.join("node_key");
    match fs::read(&file) {
        Ok(seed) => seed
            .try_into()
            .map_err(|_| invalid(format!("{} is not 32 bytes", file.display()))),
        Err(e) if e.kind() == ErrorKind::NotFound => {
            let seed = random()?;
            let tmp = dir.join("node_key.tmp");
            let mut w = File::options()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp)?;
            w.write_all(&seed)?;
            w.sync_all()?;
            fs::rename(&tmp, &file)?;
            File::open(dir)?.sync_all()?;
            Ok(seed)
        }
        Err(e) => Err(e),
    }
}

fn random() -> Result<[u8; 32]> {
    let mut seed = [0; 32];
    File::open("/dev/urandom")?.read_exact(&mut seed)?;
    Ok(seed)
}

#[cfg(all(test, feature = "pq"))]
mod tests {
    use super::*;

    #[test]
    fn load_hot_certs_dir_skips_dotfiles_and_parses_hex_and_raw() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(".hidden"), "deadbeef").unwrap();
        fs::create_dir(dir.path().join("..data")).unwrap();
        fs::write(dir.path().join("..data").join("ignored.hex"), "aabb").unwrap();
        fs::write(
            dir.path().join("01-hex.cert"),
            "# comment\n0x010203\n0405\n",
        )
        .unwrap();
        fs::write(dir.path().join("02-raw.bin"), [0xffu8, 0x00, 0xaa]).unwrap();

        let certs = load_hot_certs_dir(dir.path()).unwrap();
        assert_eq!(
            certs,
            vec![vec![1, 2, 3], vec![4, 5], vec![0xff, 0x00, 0xaa]]
        );

        let bad = dir.path().join("03-bad.cert");
        fs::write(&bad, "0102\nnot-hex\n").unwrap();
        let err = load_hot_certs_dir(dir.path()).unwrap_err().to_string();
        assert!(err.contains("03-bad.cert"), "expected path in error: {err}");
    }

    #[test]
    fn certificate_hints_preserve_selection_across_files_and_inline_entries() {
        use axion_giga::genesis::GenesisValidator;
        use axion_p2p::{ed25519, hot::hot_key};
        use axion_pq::root;

        let scheme = Scheme::Shake192f;
        let schedule = Schedule::new(vec![(0, scheme)]).unwrap();
        let root = root::Key::from_seed(&[1; 32]);
        let other = root::Key::from_seed(&[2; 32]);
        let a = ed25519::public(&[3; 32]);
        let b = ed25519::public(&[4; 32]);
        let member = |id, pk| GenesisValidator {
            validator_key: id,
            pq_root_key: Some(pk),
            evm_voter: None,
            evm_stake: None,
        };
        let validators = [member(a, root.public()), member(b, other.public())];
        let mut input = HotCerts::default();
        let old = Cert::issue(&root, &[3; 32], scheme, 1);
        let current = Cert::issue(&other, &[4; 32], scheme, 1);
        let mut raw = HotCerts::default();
        raw.add(None, &old.encode());
        assert!(raw.indexed_keys(&validators, &schedule).is_none());

        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join(format!("{}.hex", hex::encode(a)));
        fs::write(file, hex::encode(old.encode())).unwrap();
        input.load_dir(dir.path()).unwrap();
        assert_eq!(input.hints, [Some(a)]);
        assert!(input.indexed_keys(&validators, &schedule).is_none());
        input.add(Some(b), &current.encode());
        let check = |input: &HotCerts, expected: &[u8]| {
            let keys = input.indexed_keys(&validators, &schedule).unwrap();
            assert_eq!(keys.len(), 2);
            assert_eq!((keys[0].0, keys[0].1.bytes()), (a, expected));
            assert_eq!((keys[1].0, keys[1].1.bytes()), (b, current.hot.as_slice()));
        };
        check(&input, &old.hot);

        // A misplaced or unlabelled newer key must still win. An invalid
        // higher serial must never supersede a valid one.
        let rotated = Cert::certify(&root, &a, scheme, 2, hot_key(scheme, &[5; 32]).public());
        input.add(Some(b), &rotated.encode());
        check(&input, &rotated.hot);
        let latest = Cert::certify(&root, &a, scheme, 3, hot_key(scheme, &[6; 32]).public());
        input.add(None, &latest.encode());
        input.add(
            Some(a),
            &Cert {
                serial: 4,
                ..old.clone()
            }
            .encode(),
        );
        input.add(Some(a), &latest.encode());
        check(&input, &latest.hot);

        // Delegate a real tie to the same selector as unlabelled input.
        let conflict = Cert::certify(&root, &a, scheme, 3, old.hot);
        input.add(Some(a), &conflict.encode());
        assert!(input.indexed_keys(&validators, &schedule).is_none());
    }
}
