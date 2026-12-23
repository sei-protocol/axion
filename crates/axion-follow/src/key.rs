//! Key management subcommands (`axion-follow key ...`).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;

const PRIV_KEY_TYPE: &str = "tendermint/PrivKeyEd25519";
const PUB_KEY_TYPE: &str = "tendermint/PubKeyEd25519";

/// Runs `key <subcommand> ...`.
pub fn run(args: &[String]) -> Result<(), String> {
    match args {
        [sub, rest @ ..] if sub == "import-seid" => run_import_seid(rest),
        _ => Err("usage: axion-follow key import-seid <seid-key.json> [--out <out.pem>]".into()),
    }
}

fn run_import_seid(args: &[String]) -> Result<(), String> {
    let mut src: Option<&str> = None;
    let mut out: Option<&str> = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--out" {
            let Some(path) = args.get(i + 1) else {
                return Err("--out requires a file path".into());
            };
            if out.replace(path.as_str()).is_some() {
                return Err("--out specified more than once".into());
            }
            i += 2;
        } else if args[i].starts_with('-') {
            return Err(format!("unknown flag {}", args[i]));
        } else {
            if src.replace(args[i].as_str()).is_some() {
                return Err("expected a single input key file".into());
            }
            i += 1;
        }
    }
    let Some(src) = src else {
        return Err("usage: axion-follow key import-seid <seid-key.json> [--out <out.pem>]".into());
    };
    let raw = fs::read(src).map_err(|e| format!("{src}: {e}"))?;
    let pem = import_seid_json(&raw).map_err(|e| format!("{src}: {e}"))?;
    match out {
        Some(dst) => write_pem_0600(Path::new(dst), &pem).map_err(|e| format!("{dst}: {e}")),
        None => {
            let mut stdout = std::io::stdout().lock();
            stdout
                .write_all(pem.as_bytes())
                .map_err(|e| format!("writing stdout: {e}"))
        }
    }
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
        let src = dir.path().join("priv_validator_key.json");
        let dst = dir.path().join("validator.pem");
        let seed = [0x11u8; 32];
        fs::write(&src, seid_key_json(&seed, None, true)).unwrap();

        run(&[
            "import-seid".into(),
            src.to_string_lossy().into_owned(),
            "--out".into(),
            dst.to_string_lossy().into_owned(),
        ])
        .unwrap();

        let mode = fs::metadata(&dst).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let pem = fs::read_to_string(&dst).unwrap();
        assert_eq!(axion_crypto::pem::decode_ed25519(&pem).unwrap(), seed);

        // Second run must refuse to overwrite existing file.
        assert!(run(&[
            "import-seid".into(),
            src.to_string_lossy().into_owned(),
            "--out".into(),
            dst.to_string_lossy().into_owned(),
        ])
        .is_err());

        // Symlink target must also be refused by create_new (O_EXCL).
        let link = dir.path().join("link.pem");
        std::os::unix::fs::symlink(dir.path().join("target.pem"), &link).unwrap();
        assert!(run(&[
            "import-seid".into(),
            src.to_string_lossy().into_owned(),
            "--out".into(),
            link.to_string_lossy().into_owned(),
        ])
        .is_err());
    }
}
