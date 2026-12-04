//! ML-KEM-768, the post-quantum half of the hybrid transport handshake.

use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768};

pub const PUBLIC_LEN: usize = 1184;
pub const CIPHERTEXT_LEN: usize = 1088;

/// An ephemeral decapsulation key.
pub struct Secret(DecapsulationKey);

impl Secret {
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        Self(DecapsulationKey::generate(&ML_KEM_768).expect("ML-KEM key generation"))
    }

    pub fn public(&self) -> Vec<u8> {
        let key = self.0.encapsulation_key().and_then(|k| k.key_bytes());
        key.expect("an ML-KEM key encodes").as_ref().to_vec()
    }

    /// The shared secret `ciphertext` carries, or `None` if it is not
    /// [`CIPHERTEXT_LEN`] bytes.
    pub fn decapsulate(&self, ciphertext: &[u8]) -> Option<[u8; 32]> {
        if ciphertext.len() != CIPHERTEXT_LEN {
            return None;
        }
        let secret = self.0.decapsulate(Ciphertext::from(ciphertext)).ok()?;
        secret.as_ref().try_into().ok()
    }
}

/// Encapsulates to `public`; returns the ciphertext and the shared secret, or
/// `None` if `public` is not a valid encapsulation key.
pub fn encapsulate(public: &[u8]) -> Option<(Vec<u8>, [u8; 32])> {
    if public.len() != PUBLIC_LEN {
        return None;
    }
    let key = EncapsulationKey::new(&ML_KEM_768, public).ok()?;
    let (ciphertext, secret) = key.encapsulate().ok()?;
    Some((
        ciphertext.as_ref().to_vec(),
        secret.as_ref().try_into().ok()?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_sides_derive_one_secret() {
        let secret = Secret::new();
        let (ciphertext, sent) = encapsulate(&secret.public()).unwrap();
        assert_eq!(ciphertext.len(), CIPHERTEXT_LEN);
        assert_eq!(secret.decapsulate(&ciphertext), Some(sent));
        assert_eq!(secret.decapsulate(&ciphertext[1..]), None);
        assert!(encapsulate(&secret.public()[1..]).is_none());
    }
}
