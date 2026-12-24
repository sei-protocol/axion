//! Validator and node Ed25519 key loading from PKCS#8 PEM files.

use std::io::{Error, ErrorKind, Result};
use std::path::Path;

/// Reads the 32-byte Ed25519 seed from a PKCS#8 PEM file at `path`.
pub fn load_pem(path: &Path) -> Result<[u8; 32]> {
    let pem = std::fs::read_to_string(path)?;
    axion_crypto::pem::decode_ed25519(&pem)
        .map_err(|e| Error::new(ErrorKind::InvalidData, format!("{}: {e}", path.display())))
}

#[cfg(test)]
mod tests {
    use super::*;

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
