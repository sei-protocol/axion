//! The validator hot key uses primary ML-DSA-65 or optional ML-DSA-87.
//! AWS-LC signs under the empty FIPS 204 context, so the domain tag is the
//! head of the signed message instead: `len(tag) || tag || msg`.

use crate::account::{ML_DSA_65 as ML_DSA_65_ID, ML_DSA_87 as ML_DSA_87_ID};
use aws_lc_rs::signature::{KeyPair as _, ParsedPublicKey};
use aws_lc_rs::signature::{
    PqdsaKeyPair, PqdsaSigningAlgorithm, PqdsaVerificationAlgorithm, ML_DSA_65, ML_DSA_65_SIGNING,
    ML_DSA_87, ML_DSA_87_SIGNING,
};

/// Which ML-DSA parameter set a hot key uses; the byte is its wire id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Scheme {
    MlDsa65 = ML_DSA_65_ID,
    MlDsa87 = ML_DSA_87_ID,
}

impl Scheme {
    pub fn from_id(id: u8) -> Option<Self> {
        match id {
            ML_DSA_65_ID => Some(Self::MlDsa65),
            ML_DSA_87_ID => Some(Self::MlDsa87),
            _ => None,
        }
    }

    pub const fn public_len(self) -> usize {
        match self {
            Self::MlDsa65 => 1952,
            Self::MlDsa87 => 2592,
        }
    }

    pub const fn signature_len(self) -> usize {
        match self {
            Self::MlDsa65 => 3309,
            Self::MlDsa87 => 4627,
        }
    }

    fn signing(self) -> &'static PqdsaSigningAlgorithm {
        match self {
            Self::MlDsa65 => &ML_DSA_65_SIGNING,
            Self::MlDsa87 => &ML_DSA_87_SIGNING,
        }
    }

    fn verification(self) -> &'static PqdsaVerificationAlgorithm {
        match self {
            Self::MlDsa65 => &ML_DSA_65,
            Self::MlDsa87 => &ML_DSA_87,
        }
    }
}

fn tagged(tag: &[u8], msg: &[u8]) -> Vec<u8> {
    let len = u8::try_from(tag.len()).expect("a tag is under 256 bytes");
    [&[len], tag, msg].concat()
}

/// A hot signing key.
pub struct Key {
    scheme: Scheme,
    pair: PqdsaKeyPair,
}

impl Key {
    pub fn from_seed(scheme: Scheme, seed: &[u8; 32]) -> Self {
        let pair =
            PqdsaKeyPair::from_seed(scheme.signing(), seed).expect("an ML-DSA seed is 32 bytes");
        Self { scheme, pair }
    }

    pub fn scheme(&self) -> Scheme {
        self.scheme
    }

    pub fn public(&self) -> Vec<u8> {
        self.pair.public_key().as_ref().to_vec()
    }

    pub fn sign(&self, tag: &[u8], msg: &[u8]) -> Vec<u8> {
        let mut sig = vec![0; self.scheme.signature_len()];
        let n = self
            .pair
            .sign(&tagged(tag, msg), &mut sig)
            .expect("the buffer holds a signature");
        debug_assert_eq!(n, sig.len());
        sig
    }
}

/// A hot public key, parsed once.
#[derive(Clone)]
pub struct Public {
    scheme: Scheme,
    bytes: Vec<u8>,
    parsed: ParsedPublicKey,
}

impl Public {
    /// Parses `bytes`, refusing any length but `scheme`'s.
    pub fn new(scheme: Scheme, bytes: &[u8]) -> Option<Self> {
        if bytes.len() != scheme.public_len() {
            return None;
        }
        let parsed = ParsedPublicKey::new(scheme.verification(), bytes).ok()?;
        Some(Self {
            scheme,
            bytes: bytes.to_vec(),
            parsed,
        })
    }

    pub fn scheme(&self) -> Scheme {
        self.scheme
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn verify(&self, tag: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        sig.len() == self.scheme.signature_len()
            && self.parsed.verify_sig(&tagged(tag, msg), sig).is_ok()
    }
}

impl std::fmt::Debug for Public {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}({} bytes)", self.scheme, self.bytes.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signs_under_a_tag_at_the_exact_lengths() {
        for scheme in [Scheme::MlDsa65, Scheme::MlDsa87] {
            let key = Key::from_seed(scheme, &[1; 32]);
            let public = Public::new(scheme, &key.public()).unwrap();
            let sig = key.sign(b"tag", b"msg");
            assert_eq!(sig.len(), scheme.signature_len());
            assert!(public.verify(b"tag", b"msg", &sig));
            assert!(!public.verify(b"ta", b"gmsg", &sig));
            assert!(!public.verify(b"tag", b"msh", &sig));
            assert!(!public.verify(b"tag", b"msg", &sig[1..]));
            assert!(Public::new(scheme, &key.public()[1..]).is_none());
            assert_eq!(Scheme::from_id(scheme as u8), Some(scheme));
        }
        assert_eq!(Scheme::from_id(0x44), None);
        for id in [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x0a, 0x0b, 0x0c] {
            assert_eq!(Scheme::from_id(id), None);
        }
    }
}
