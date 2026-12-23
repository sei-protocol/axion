//! The validator key, read from sei-tendermint's `priv_validator_key.json`
//! so one key can move between the two clients.

use std::io::{Error, ErrorKind, Result};
use std::path::Path;

use axion_p2p::ed25519;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;

const SECRET_KEY: &str = "tendermint/PrivKeyEd25519";
const PUBLIC_KEY: &str = "tendermint/PubKeyEd25519";

/// Reads the 32-byte Ed25519 seed from a PKCS#8 PEM file at `path`.
pub fn load_pem(path: &Path) -> Result<[u8; 32]> {
    let pem = std::fs::read_to_string(path)?;
    axion_crypto::pem::decode_ed25519(&pem)
        .map_err(|e| Error::new(ErrorKind::InvalidData, format!("{}: {e}", path.display())))
}

/// Reads the ed25519 seed from the key file at `path`, checking that the
/// public key it records is the seed's.
pub fn load(path: &Path) -> Result<[u8; 32]> {
    read(path, true)
}

/// Reads the ed25519 seed from a sei-tendermint `node_key.json`, which
/// records no public key.
pub fn load_node(path: &Path) -> Result<[u8; 32]> {
    read(path, false)
}

fn read(path: &Path, with_public: bool) -> Result<[u8; 32]> {
    let bad = |what: &str| {
        Error::new(
            ErrorKind::InvalidData,
            format!("{}: {what}", path.display()),
        )
    };
    let file: serde_json::Value =
        serde_json::from_slice(&std::fs::read(path)?).map_err(|e| bad(&e.to_string()))?;
    let bytes = |field: &str, kind: &str| -> Result<Vec<u8>> {
        let key = &file[field];
        if key["type"] != kind {
            return Err(bad(&format!("{field} is not a {kind}")));
        }
        let value = key["value"]
            .as_str()
            .ok_or_else(|| bad(&format!("{field} has no value")))?;
        STANDARD
            .decode(value)
            .map_err(|e| bad(&format!("{field}: {e}")))
    };
    let secret = bytes("priv_key", SECRET_KEY)?;
    let public = match with_public {
        true => bytes("pub_key", PUBLIC_KEY)?,
        false => secret.get(32..).unwrap_or_default().to_vec(),
    };
    let (Ok(seed), Ok(public)) = (
        <[u8; 32]>::try_from(secret.get(..32).unwrap_or_default()),
        <[u8; 32]>::try_from(public.as_slice()),
    ) else {
        return Err(bad("keys of the wrong length"));
    };
    if secret.len() != 64 || secret[32..] != public || ed25519::public(&seed) != public {
        return Err(bad("pub_key is not priv_key's"));
    }
    Ok(seed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(seed: [u8; 32], public: [u8; 32]) -> String {
        let secret = [seed, ed25519::public(&seed)].concat();
        format!(
            r#"{{"address":"A1","pub_key":{{"type":"{PUBLIC_KEY}","value":"{}"}},"priv_key":{{"type":"{SECRET_KEY}","value":"{}"}}}}"#,
            STANDARD.encode(public),
            STANDARD.encode(secret),
        )
    }

    #[test]
    fn loads_a_sei_tendermint_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("priv_validator_key.json");
        let seed = [7; 32];
        std::fs::write(&path, file(seed, ed25519::public(&seed))).unwrap();
        assert_eq!(load(&path).unwrap(), seed);
        std::fs::write(&path, file(seed, ed25519::public(&[8; 32]))).unwrap();
        assert!(load(&path).is_err());
    }

    #[test]
    fn loads_a_sei_tendermint_node_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node_key.json");
        let seed = [7; 32];
        let secret = |public: [u8; 32]| [seed, public].concat();
        let file = |public| {
            format!(
                r#"{{"priv_key":{{"type":"{SECRET_KEY}","value":"{}"}}}}"#,
                STANDARD.encode(secret(public))
            )
        };
        std::fs::write(&path, file(ed25519::public(&seed))).unwrap();
        assert_eq!(load_node(&path).unwrap(), seed);
        std::fs::write(&path, file(ed25519::public(&[8; 32]))).unwrap();
        assert!(load_node(&path).is_err());
    }

    #[test]
    fn loads_ed25519_pkcs8_pem() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("validator.pem");
        let seed = [42u8; 32];
        let pem = axion_crypto::pem::encode_ed25519(&seed);
        std::fs::write(&path, pem).unwrap();
        assert_eq!(load_pem(&path).unwrap(), seed);

        // Wrong key scheme (ML-DSA-65) must be rejected.
        let mldsa =
            axion_crypto::pem::encode_mldsa(axion_crypto::pem::KeyKind::MlDsa65, &seed).unwrap();
        std::fs::write(&path, mldsa).unwrap();
        assert_eq!(load_pem(&path).unwrap_err().kind(), ErrorKind::InvalidData);

        // Malformed PEM must be rejected.
        std::fs::write(&path, "not a pem file").unwrap();
        assert_eq!(load_pem(&path).unwrap_err().kind(), ErrorKind::InvalidData);
    }
}
