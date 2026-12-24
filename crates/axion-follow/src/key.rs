//! Validator hot keys and legacy Ed25519 key import.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;

const PRIV_KEY_TYPE: &str = "tendermint/PrivKeyEd25519";
const PUB_KEY_TYPE: &str = "tendermint/PubKeyEd25519";

/// Maximum size of a key file read by the CLI or validator.
pub(crate) const MAX_KEY_FILE_BYTES: u64 = 64 * 1024;

/// Read only explicitly configured keys. The signer derives omitted schemes.
#[cfg(feature = "pq")]
pub(crate) fn load_hot_keys(
    paths: &std::collections::BTreeMap<String, std::path::PathBuf>,
    pq_roots: &[[u8; axion_pq::root::PUBLIC_LEN]],
) -> Result<std::collections::HashMap<axion_pq::hot::Scheme, axion_pq::hot::Key>, String> {
    use axion_pq::hot::Scheme;

    let mut keys = std::collections::HashMap::new();
    for (name, path) in paths {
        let scheme = Scheme::parse(name)
            .ok_or_else(|| format!("unknown validator.hot_keys scheme {name:?}"))?;
        let key = load_hot_key(path)
            .map_err(|e| format!("validator.hot_keys.{name} ({}): {e}", path.display()))?;
        if key.scheme() != scheme {
            return Err(format!(
                "validator.hot_keys.{name}: wrong key scheme in {}",
                path.display()
            ));
        }
        if scheme == Scheme::Shake192f {
            let public = key.public();
            if pq_roots.iter().any(|root| public == *root) {
                return Err(
                    "validator.hot_keys.shake192f must not reuse a genesis PQ root key".into(),
                );
            }
        }
        keys.insert(scheme, key);
    }
    Ok(keys)
}

#[cfg(feature = "pq")]
fn load_hot_key(path: &Path) -> Result<axion_pq::hot::Key, String> {
    use axion_crypto::pem::{self, KeyKind};
    use axion_pq::hot::{Key, Scheme};
    use std::io::Read;

    let mut raw = String::new();
    fs::File::open(path)
        .and_then(|file| file.take(MAX_KEY_FILE_BYTES + 1).read_to_string(&mut raw))
        .map_err(|e| e.to_string())?;
    if raw.len() as u64 > MAX_KEY_FILE_BYTES {
        return Err("hot key file exceeds 64 KiB".into());
    }
    let (kind, secret) = pem::decode(&raw)?;
    let scheme = match kind {
        KeyKind::Ed25519 => return Err("expected a PQ hot key, got Ed25519".into()),
        KeyKind::MlDsa44 => Scheme::MlDsa44,
        KeyKind::MlDsa65 => Scheme::MlDsa65,
        KeyKind::MlDsa87 => Scheme::MlDsa87,
        KeyKind::SlhDsaShake192f => {
            let secret = secret
                .as_slice()
                .try_into()
                .map_err(|_| "invalid SHAKE-192f key length")?;
            return Key::from_shake192f_bytes(secret).map_err(String::from);
        }
    };
    // ML-DSA PEMs already contain the signing seed.
    let seed = secret
        .as_slice()
        .try_into()
        .map_err(|_| "invalid ML-DSA seed length")?;
    Ok(Key::from_seed(scheme, seed))
}

/// Converts a legacy seid Ed25519 JSON key (`priv_validator_key.json` or
/// `node_key.json`) into PKCS#8 PEM, verifying key consistency.
pub fn import_seid_json(bytes: &[u8]) -> Result<String, String> {
    let doc: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|e| format!("invalid JSON: {e}"))?;
    let priv_obj = doc
        .get("priv_key")
        .and_then(|v| v.as_object())
        .ok_or_else(|| "missing priv_key object".to_string())?;
    if priv_obj.get("type").and_then(|v| v.as_str()) != Some(PRIV_KEY_TYPE) {
        return Err(format!("expected priv_key.type {PRIV_KEY_TYPE:?}"));
    }
    let priv_b64 = priv_obj
        .get("value")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "missing priv_key.value".to_string())?;
    let raw = STANDARD
        .decode(priv_b64)
        .map_err(|e| format!("invalid priv_key base64: {e}"))?;
    if raw.len() != 64 {
        return Err(format!(
            "expected 64-byte Ed25519 private key, got {} bytes",
            raw.len()
        ));
    }
    let seed: [u8; 32] = raw[..32].try_into().expect("checked 64 bytes");
    let derived = axion_crypto::ed25519_pubkey_from_seed(&seed);
    if raw[32..64] != derived {
        return Err("priv_key embedded public key does not match seed".into());
    }
    if let Some(pub_val) = doc.get("pub_key") {
        if !pub_val.is_null() {
            let pub_obj = pub_val
                .as_object()
                .ok_or_else(|| "pub_key must be an object".to_string())?;
            if pub_obj.get("type").and_then(|v| v.as_str()) != Some(PUB_KEY_TYPE) {
                return Err(format!("expected pub_key.type {PUB_KEY_TYPE:?}"));
            }
            let pub_b64 = pub_obj
                .get("value")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing pub_key.value".to_string())?;
            let pub_raw = STANDARD
                .decode(pub_b64)
                .map_err(|e| format!("invalid pub_key base64: {e}"))?;
            if pub_raw.as_slice() != derived {
                return Err("pub_key does not match priv_key".into());
            }
        }
    }
    Ok(axion_crypto::pem::encode_ed25519(&seed))
}

/// Atomically creates a new file with mode `0600` (`O_CREAT | O_EXCL`),
/// refusing existing files and symlinks. Removes the file on partial write failure.
pub(crate) fn write_pem_0600(path: &Path, pem: &str) -> Result<(), String> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| e.to_string())?;
    let write_res = file
        .write_all(pem.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|e| e.to_string());
    if write_res.is_err() {
        let _ = fs::remove_file(path);
    }
    write_res
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[cfg(feature = "pq")]
    #[test]
    fn validator_hot_keys_use_the_pem_signing_material() {
        use axion_crypto::pem::{self, KeyKind};
        use axion_pq::hot::{Key, Scheme};
        use std::collections::BTreeMap;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hot.pem");
        let root = axion_pq::root::Key::from_seed(&[8; 32]).public();
        let load =
            |name: &str| load_hot_keys(&BTreeMap::from([(name.to_owned(), path.clone())]), &[root]);
        assert!(load("mldsa65").is_err());
        let seed = [7; 32];
        fs::write(&path, pem::encode_ed25519(&seed)).unwrap();
        assert!(load("mldsa65").is_err());
        for (name, kind, scheme) in [
            ("mldsa44", KeyKind::MlDsa44, Scheme::MlDsa44),
            ("mldsa65", KeyKind::MlDsa65, Scheme::MlDsa65),
            ("mldsa87", KeyKind::MlDsa87, Scheme::MlDsa87),
        ] {
            fs::write(&path, pem::encode_mldsa(kind, &seed).unwrap()).unwrap();
            assert_eq!(
                load(name).unwrap()[&scheme].public(),
                Key::from_seed(scheme, &seed).public()
            );
        }
        assert!(load("mldsa44").is_err());
        let shake = axion_pq::root::Key::from_seed(&seed);
        fs::write(&path, pem::encode_slh_dsa_shake_192f(&shake.secret_bytes())).unwrap();
        assert_eq!(
            load("shake192f").unwrap()[&Scheme::Shake192f].public(),
            shake.public()
        );
        let paths = BTreeMap::from([("shake192f".to_owned(), path)]);
        assert!(load_hot_keys(&paths, &[root, shake.public()])
            .is_err_and(|e| e.contains("genesis PQ root")));
    }

    fn seid_key_json(
        seed: &[u8; 32],
        pub_override: Option<[u8; 32]>,
        include_pub: bool,
    ) -> Vec<u8> {
        let derived = axion_crypto::ed25519_pubkey_from_seed(seed);
        let mut raw = Vec::with_capacity(64);
        raw.extend_from_slice(seed);
        raw.extend_from_slice(&derived);
        let mut doc = serde_json::json!({
            "priv_key": {
                "type": PRIV_KEY_TYPE,
                "value": STANDARD.encode(&raw),
            }
        });
        if include_pub {
            let pk = pub_override.unwrap_or(derived);
            doc["pub_key"] = serde_json::json!({
                "type": PUB_KEY_TYPE,
                "value": STANDARD.encode(pk),
            });
        }
        serde_json::to_vec(&doc).unwrap()
    }

    #[test]
    fn imports_validator_and_node_keys() {
        let seed = [0x42u8; 32];
        let pem = import_seid_json(&seid_key_json(&seed, None, true)).unwrap();
        assert_eq!(axion_crypto::pem::decode_ed25519(&pem).unwrap(), seed);

        let node_pem = import_seid_json(&seid_key_json(&seed, None, false)).unwrap();
        assert_eq!(node_pem, pem);
    }

    #[test]
    fn rejects_mismatched_pub_key() {
        let seed = [0x42u8; 32];
        let bad = seid_key_json(&seed, Some([0x99u8; 32]), true);
        assert!(import_seid_json(&bad)
            .unwrap_err()
            .contains("pub_key does not match"));
    }

    #[test]
    fn writes_0600_and_refuses_overwrite_or_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let dst = dir.path().join("validator.pem");
        let seed = [0x11u8; 32];
        let pem = import_seid_json(&seid_key_json(&seed, None, true)).unwrap();

        write_pem_0600(&dst, &pem).unwrap();

        let mode = fs::metadata(&dst).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let written = fs::read_to_string(&dst).unwrap();
        assert_eq!(axion_crypto::pem::decode_ed25519(&written).unwrap(), seed);

        // Second write must refuse to overwrite existing file.
        assert!(write_pem_0600(&dst, &pem).is_err());

        // Symlink target must also be refused by create_new (O_EXCL).
        let link = dir.path().join("link.pem");
        std::os::unix::fs::symlink(dir.path().join("target.pem"), &link).unwrap();
        assert!(write_pem_0600(&link, &pem).is_err());
    }
}
