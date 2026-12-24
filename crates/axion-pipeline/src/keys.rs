//! Loads PQ hot-key certificates and persists the node seed.
//! With no process lock here, restart safety relies on syncing the temporary
//! seed before rename and syncing the directory afterwards.

use std::fs::{self, File};
use std::io::{ErrorKind, Read, Result, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

#[cfg(feature = "pq")]
use axion_giga::genesis::Genesis as NativeGenesis;
#[cfg(feature = "pq")]
use axion_p2p::hot::{Cert, Schedule};
#[cfg(feature = "pq")]
use axion_pq::hot::Scheme;

use crate::failure::invalid;

/// Reads hot-key certificates from a 1-level directory walk over `dir`,
/// skipping dotfiles and Kubernetes ConfigMap/Secret `..*` entries.
/// Each file may contain raw certificate bytes or one hex-encoded certificate
/// per non-empty line (optional `0x` prefix).
#[cfg(feature = "pq")]
pub fn load_hot_certs_dir(dir: &Path) -> Result<Vec<Vec<u8>>> {
    let mut entries: Vec<_> = fs::read_dir(dir)?.collect::<Result<_>>()?;
    entries.sort_by_key(|e| e.file_name());
    let mut out = Vec::new();
    for entry in entries {
        let name = entry.file_name();
        if name.to_string_lossy().starts_with('.') {
            continue;
        }
        let path = entry.path();
        if !fs::metadata(&path)?.is_file() {
            continue;
        }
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
                out.push(
                    hex::decode(h)
                        .map_err(|e| invalid(format!("{}:{}: {e}", path.display(), line_no + 1)))?,
                );
            }
            continue;
        }
        out.push(raw);
    }
    Ok(out)
}

/// Installs PQ consensus hot keys from a validated native [`NativeGenesis`]
/// and node-local hot-key certificates (loaded from `axion.toml` / `hot_certs_dir`).
#[cfg(feature = "pq")]
pub fn install_hot_keys_from_genesis(genesis: &NativeGenesis, hot_certs: &[Vec<u8>]) -> Result<()> {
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
    let certs: Vec<Cert> = hot_certs
        .iter()
        .filter_map(|raw| Cert::decode(raw))
        .collect();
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
}
