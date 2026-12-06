//! The validator hot key, which signs every consensus message: ML-DSA
//! (44, 65 or 87) or, if lattices fall, SLH-DSA-192f over SHA2 or SHAKE.
//! AWS-LC signs ML-DSA under the empty FIPS 204 context, so the domain tag
//! is the head of the signed message instead: `len(tag) || tag || msg`.
//! SLH-DSA signs the same bytes, under the empty context too.

use std::sync::OnceLock;

use aws_lc_rs::signature::{KeyPair as _, ParsedPublicKey};
use aws_lc_rs::signature::{
    PqdsaKeyPair, PqdsaSigningAlgorithm, PqdsaVerificationAlgorithm, ML_DSA_44, ML_DSA_44_SIGNING,
    ML_DSA_65, ML_DSA_65_SIGNING, ML_DSA_87, ML_DSA_87_SIGNING,
};
use slh_dsa::{Sha2_192f, Shake192f, Shake256f};

use crate::slh_par;

/// Which signature scheme a hot key uses; the byte is its wire id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Scheme {
    MlDsa44 = 0x44,
    MlDsa65 = 0x65,
    MlDsa87 = 0x87,
    Slh192fSha2 = 0xa1,
    Slh192fShake = 0xa2,
    /// An experiment: the largest signature a committee can be given.
    Slh256fShake = 0xa3,
}

impl Scheme {
    pub const ALL: [Self; 6] = [
        Self::MlDsa44,
        Self::MlDsa65,
        Self::MlDsa87,
        Self::Slh192fSha2,
        Self::Slh192fShake,
        Self::Slh256fShake,
    ];

    pub fn from_id(id: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|s| *s as u8 == id)
    }

    /// The name a network's configuration gives the scheme.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.name() == name)
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::MlDsa44 => "mldsa44",
            Self::MlDsa65 => "mldsa65",
            Self::MlDsa87 => "mldsa87",
            Self::Slh192fSha2 => "slh192f-sha2",
            Self::Slh192fShake => "slh192f-shake",
            Self::Slh256fShake => "slh256f-shake",
        }
    }

    pub const fn public_len(self) -> usize {
        match self {
            Self::MlDsa44 => 1312,
            Self::MlDsa65 => 1952,
            Self::MlDsa87 => 2592,
            Self::Slh192fSha2 | Self::Slh192fShake => 48,
            Self::Slh256fShake => 64,
        }
    }

    pub const fn signature_len(self) -> usize {
        match self {
            Self::MlDsa44 => 2420,
            Self::MlDsa65 => 3309,
            Self::MlDsa87 => 4627,
            Self::Slh192fSha2 | Self::Slh192fShake => 35_664,
            Self::Slh256fShake => 49_856,
        }
    }

    fn ml_dsa(
        self,
    ) -> Option<(
        &'static PqdsaSigningAlgorithm,
        &'static PqdsaVerificationAlgorithm,
    )> {
        match self {
            Self::MlDsa44 => Some((&ML_DSA_44_SIGNING, &ML_DSA_44)),
            Self::MlDsa65 => Some((&ML_DSA_65_SIGNING, &ML_DSA_65)),
            Self::MlDsa87 => Some((&ML_DSA_87_SIGNING, &ML_DSA_87)),
            Self::Slh192fSha2 | Self::Slh192fShake | Self::Slh256fShake => None,
        }
    }
}

fn tagged(tag: &[u8], msg: &[u8]) -> Vec<u8> {
    let len = u8::try_from(tag.len()).expect("a tag is under 256 bytes");
    [&[len], tag, msg].concat()
}

enum Secret {
    MlDsa(PqdsaKeyPair),
    Sha2(Box<slh_dsa::SigningKey<Sha2_192f>>),
    Shake(Box<slh_dsa::SigningKey<Shake192f>>),
    Shake256(Box<slh_dsa::SigningKey<Shake256f>>),
    /// A SHAKE key that signs on `threads` threads.
    Threaded(Box<slh_par::Key>, usize),
}

/// The most threads a signature may use.
pub const MAX_SIGN_THREADS: usize = 8;

/// How many threads an SLH-DSA SHAKE key signs on, from
/// `SETH_SLH_SIGN_THREADS`, at most `MAX_SIGN_THREADS`. Unset or 0 leaves
/// signing to the library, on the caller's thread.
///
/// # Panics
///
/// When `SETH_SLH_SIGN_THREADS` is set and is not a number.
fn sign_threads() -> usize {
    static THREADS: OnceLock<usize> = OnceLock::new();
    *THREADS.get_or_init(|| match std::env::var("SETH_SLH_SIGN_THREADS") {
        Ok(v) => {
            let n: usize = v.parse().expect("SETH_SLH_SIGN_THREADS is a number");
            n.min(MAX_SIGN_THREADS)
        }
        Err(_) => 0,
    })
}

/// A hot signing key.
pub struct Key {
    scheme: Scheme,
    secret: Secret,
}

impl Key {
    pub fn from_seed(scheme: Scheme, seed: &[u8; 32]) -> Self {
        Self::from_seed_on(scheme, seed, sign_threads())
    }

    /// The key of `seed` that, when its scheme is SLH-DSA with SHAKE, signs
    /// on `threads` threads, or with the library when `threads` is 0. The
    /// signature is the same either way.
    pub fn from_seed_on(scheme: Scheme, seed: &[u8; 32], threads: usize) -> Self {
        let n = scheme.public_len() / 2;
        let part = |l: &[u8]| crate::expand(seed, l, n);
        let parts = || (part(b"sk_seed"), part(b"sk_prf"), part(b"pk_seed"));
        let secret = match (scheme, scheme.ml_dsa()) {
            (_, Some((signing, _))) => Secret::MlDsa(
                PqdsaKeyPair::from_seed(signing, seed).expect("an ML-DSA seed is 32 bytes"),
            ),
            (Scheme::Slh192fSha2, _) => {
                let (a, b, c) = parts();
                Secret::Sha2(Box::new(slh_dsa::SigningKey::slh_keygen_internal(
                    &a, &b, &c,
                )))
            }
            _ if threads > 0 => {
                let (a, b, c) = parts();
                let params = match scheme {
                    Scheme::Slh256fShake => slh_par::SHAKE_256F,
                    _ => slh_par::SHAKE_192F,
                };
                let key = slh_par::Key::generate(params, &a, &b, &c);
                Secret::Threaded(Box::new(key), threads)
            }
            (Scheme::Slh256fShake, _) => {
                let (a, b, c) = parts();
                Secret::Shake256(Box::new(slh_dsa::SigningKey::slh_keygen_internal(
                    &a, &b, &c,
                )))
            }
            _ => {
                let (a, b, c) = parts();
                Secret::Shake(Box::new(slh_dsa::SigningKey::slh_keygen_internal(
                    &a, &b, &c,
                )))
            }
        };
        Self { scheme, secret }
    }

    pub fn scheme(&self) -> Scheme {
        self.scheme
    }

    pub fn public(&self) -> Vec<u8> {
        match &self.secret {
            Secret::MlDsa(pair) => pair.public_key().as_ref().to_vec(),
            Secret::Sha2(sk) => {
                let vk: &slh_dsa::VerifyingKey<Sha2_192f> = (**sk).as_ref();
                vk.to_vec()
            }
            Secret::Shake(sk) => {
                let vk: &slh_dsa::VerifyingKey<Shake192f> = (**sk).as_ref();
                vk.to_vec()
            }
            Secret::Shake256(sk) => {
                let vk: &slh_dsa::VerifyingKey<Shake256f> = (**sk).as_ref();
                vk.to_vec()
            }
            Secret::Threaded(key, _) => key.public(),
        }
    }

    pub fn sign(&self, tag: &[u8], msg: &[u8]) -> Vec<u8> {
        let msg = tagged(tag, msg);
        match &self.secret {
            Secret::MlDsa(pair) => {
                let mut sig = vec![0; self.scheme.signature_len()];
                let n = pair
                    .sign(&msg, &mut sig)
                    .expect("the buffer holds a signature");
                debug_assert_eq!(n, sig.len());
                sig
            }
            Secret::Sha2(sk) => sk
                .try_sign_with_context(&msg, &[], None)
                .expect("the context is empty")
                .to_vec(),
            Secret::Shake(sk) => sk
                .try_sign_with_context(&msg, &[], None)
                .expect("the context is empty")
                .to_vec(),
            Secret::Shake256(sk) => sk
                .try_sign_with_context(&msg, &[], None)
                .expect("the context is empty")
                .to_vec(),
            Secret::Threaded(key, threads) => key.sign(&msg, *threads),
        }
    }
}

#[derive(Clone)]
enum Parsed {
    MlDsa(ParsedPublicKey),
    Sha2(Box<slh_dsa::VerifyingKey<Sha2_192f>>),
    Shake(Box<slh_dsa::VerifyingKey<Shake192f>>),
    Shake256(Box<slh_dsa::VerifyingKey<Shake256f>>),
}

/// A hot public key, parsed once.
#[derive(Clone)]
pub struct Public {
    scheme: Scheme,
    bytes: Vec<u8>,
    parsed: Parsed,
}

impl Public {
    /// Parses `bytes`, refusing any length but `scheme`'s.
    pub fn new(scheme: Scheme, bytes: &[u8]) -> Option<Self> {
        if bytes.len() != scheme.public_len() {
            return None;
        }
        let parsed = match (scheme, scheme.ml_dsa()) {
            (_, Some((_, verification))) => {
                Parsed::MlDsa(ParsedPublicKey::new(verification, bytes).ok()?)
            }
            (Scheme::Slh192fSha2, _) => Parsed::Sha2(Box::new(bytes.try_into().ok()?)),
            (Scheme::Slh256fShake, _) => Parsed::Shake256(Box::new(bytes.try_into().ok()?)),
            _ => Parsed::Shake(Box::new(bytes.try_into().ok()?)),
        };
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
        if sig.len() != self.scheme.signature_len() {
            return false;
        }
        let msg = tagged(tag, msg);
        match &self.parsed {
            Parsed::MlDsa(key) => key.verify_sig(&msg, sig).is_ok(),
            Parsed::Sha2(key) => slh_dsa::Signature::<Sha2_192f>::try_from(sig)
                .is_ok_and(|sig| key.try_verify_with_context(&msg, &[], &sig).is_ok()),
            Parsed::Shake(key) => slh_dsa::Signature::<Shake192f>::try_from(sig)
                .is_ok_and(|sig| key.try_verify_with_context(&msg, &[], &sig).is_ok()),
            Parsed::Shake256(key) => slh_dsa::Signature::<Shake256f>::try_from(sig)
                .is_ok_and(|sig| key.try_verify_with_context(&msg, &[], &sig).is_ok()),
        }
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
    fn every_scheme_signs_and_verifies_at_its_lengths() {
        for scheme in Scheme::ALL {
            let key = Key::from_seed(scheme, &[9; 32]);
            let (pk, sig) = (key.public(), key.sign(b"tag", b"msg"));
            assert_eq!(
                (pk.len(), sig.len()),
                (scheme.public_len(), scheme.signature_len())
            );
            let public = Public::new(scheme, &pk).unwrap();
            assert!(public.verify(b"tag", b"msg", &sig), "{scheme:?}");
            assert!(!public.verify(b"tag", b"msh", &sig), "{scheme:?}");
            assert_eq!(Scheme::from_id(scheme as u8), Some(scheme));
            assert_eq!(Scheme::from_name(scheme.name()), Some(scheme));
        }
    }

    #[test]
    fn a_threaded_key_is_the_library_s_key() {
        for scheme in [Scheme::Slh192fShake, Scheme::Slh256fShake] {
            let library = Key::from_seed_on(scheme, &[9; 32], 0);
            let threaded = Key::from_seed_on(scheme, &[9; 32], 4);
            assert_eq!(threaded.public(), library.public());
            assert!(threaded.sign(b"tag", b"msg") == library.sign(b"tag", b"msg"));
        }
    }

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
        assert_eq!(Scheme::from_id(0x43), None);
    }
}
