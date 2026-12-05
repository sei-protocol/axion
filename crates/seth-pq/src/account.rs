//! SIP-5 account signature profiles. Every operation is the pure variant
//! under [`CONTEXT`]; a key or signature of any other length is refused
//! before any cryptographic work.

use fips204::traits::{KeyGen as _, SerDes as _, Signer as _};
use fips204::{ml_dsa_44, ml_dsa_87};
use fn_dsa::{
    KeyPairGenerator as _, SigningKey as _, VerifyingKey as _, FN_DSA_LOGN_512, HASH_ID_RAW,
};
use sha2::{Digest as _, Sha256};
use slh_dsa::{Sha2_128s, Sha2_192f};
use std::sync::Mutex;

/// SIP-5 `SIP5_ML_DSA_CONTEXT`. PIN: also `PQ_TX_CONTEXT`, which SIP-5 uses
/// without defining, and the context of the SLH-DSA profile.
pub const CONTEXT: &[u8] = b"SEI_SIP_5_V1";

/// SIP-5 `ML_DSA_44_ID`.
pub const ML_DSA_44: u8 = 0x01;
/// PIN: SLH-DSA-SHA2-128s, the hash-based profile SIP-5 leaves room for.
pub const SLH_DSA_SHA2_128S: u8 = 0x02;
/// PIN: FN-DSA-512 as the `fn-dsa` crate drafts it, ahead of FIPS 206: the
/// padded 666-byte signature, over the raw message under [`CONTEXT`].
pub const FN_DSA_512: u8 = 0x03;
/// PIN: ML-DSA-87, the signature CNSA 2.0 names, at category 5.
pub const ML_DSA_87: u8 = 0x04;
/// PIN: SLH-DSA-SHA2-192f, the hash-based profile at category 3.
pub const SLH_DSA_SHA2_192F: u8 = 0x05;

/// The exact public key and signature lengths of `alg`, if it is a profile.
pub const fn lengths(alg: u8) -> Option<(usize, usize)> {
    match alg {
        ML_DSA_44 => Some((1312, 2420)),
        SLH_DSA_SHA2_128S => Some((32, 7856)),
        FN_DSA_512 => Some((897, 666)),
        ML_DSA_87 => Some((2592, 4627)),
        SLH_DSA_SHA2_192F => Some((48, 35664)),
        _ => None,
    }
}

/// Whether `sig` is `alg`'s signature by `pk` over `msg`.
pub fn verify(alg: u8, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    if lengths(alg) != Some((pk.len(), sig.len())) {
        return false;
    }
    match alg {
        ML_DSA_44 => {
            // libcrux verifies in under half the time fips204 takes, with
            // AVX2 or NEON where the processor has it.
            use libcrux_ml_dsa::ml_dsa_44::{verify, MLDSA44Signature, MLDSA44VerificationKey};
            let (Ok(pk), Ok(sig)) = (<[u8; 1312]>::try_from(pk), <[u8; 2420]>::try_from(sig))
            else {
                return false;
            };
            let (pk, sig) = (MLDSA44VerificationKey::new(pk), MLDSA44Signature::new(sig));
            verify(&pk, msg, CONTEXT, &sig).is_ok()
        }
        SLH_DSA_SHA2_128S => {
            let (Ok(pk), Ok(sig)) = (
                slh_dsa::VerifyingKey::<Sha2_128s>::try_from(pk),
                slh_dsa::Signature::<Sha2_128s>::try_from(sig),
            ) else {
                return false;
            };
            pk.try_verify_with_context(msg, CONTEXT, &sig).is_ok()
        }
        ML_DSA_87 => {
            use libcrux_ml_dsa::ml_dsa_87::{verify, MLDSA87Signature, MLDSA87VerificationKey};
            let (Ok(pk), Ok(sig)) = (<[u8; 2592]>::try_from(pk), <[u8; 4627]>::try_from(sig))
            else {
                return false;
            };
            let (pk, sig) = (MLDSA87VerificationKey::new(pk), MLDSA87Signature::new(sig));
            verify(&pk, msg, CONTEXT, &sig).is_ok()
        }
        SLH_DSA_SHA2_192F => {
            let (Ok(pk), Ok(sig)) = (
                slh_dsa::VerifyingKey::<Sha2_192f>::try_from(pk),
                slh_dsa::Signature::<Sha2_192f>::try_from(sig),
            ) else {
                return false;
            };
            pk.try_verify_with_context(msg, CONTEXT, &sig).is_ok()
        }
        FN_DSA_512 => fn_dsa::VerifyingKeyStandard::decode(pk)
            .is_some_and(|pk| pk.verify(sig, &fn_dsa::DomainContext(CONTEXT), &HASH_ID_RAW, msg)),
        _ => false,
    }
}

/// SHA-256 of a seed and a counter: the randomness FN-DSA takes, made
/// repeatable so that a key signs a message the same way each time.
struct Stream([u8; 32], u64);

impl rand_core::CryptoRng for Stream {}
impl rand_core::RngCore for Stream {
    fn next_u32(&mut self) -> u32 {
        self.next_u64() as u32
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0; 8];
        self.fill_bytes(&mut b);
        u64::from_be_bytes(b)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for chunk in dest.chunks_mut(32) {
            self.1 += 1;
            let block = Sha256::new()
                .chain_update(self.0)
                .chain_update(self.1.to_be_bytes());
            chunk.copy_from_slice(&block.finalize()[..chunk.len()]);
        }
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

/// An account signing key, for tests and the load generator.
pub enum Key {
    MlDsa44(Box<ml_dsa_44::PrivateKey>, Vec<u8>),
    Slh128s(Box<slh_dsa::SigningKey<Sha2_128s>>),
    FnDsa512(Mutex<Box<fn_dsa::SigningKeyStandard>>, Vec<u8>, [u8; 32]),
    MlDsa87(Box<ml_dsa_87::PrivateKey>, Vec<u8>),
    Slh192f(Box<slh_dsa::SigningKey<Sha2_192f>>),
}

impl Key {
    /// The key `seed` determines under `alg`, or `None` for an unknown `alg`.
    pub fn from_seed(alg: u8, seed: &[u8; 32]) -> Option<Self> {
        match alg {
            ML_DSA_44 => {
                let (pk, sk) = ml_dsa_44::KG::keygen_from_seed(seed);
                Some(Self::MlDsa44(Box::new(sk), pk.into_bytes().to_vec()))
            }
            SLH_DSA_SHA2_128S => {
                let part = |l: &[u8]| crate::expand(seed, l, 16);
                Some(Self::Slh128s(Box::new(
                    slh_dsa::SigningKey::slh_keygen_internal(
                        &part(b"sk_seed"),
                        &part(b"sk_prf"),
                        &part(b"pk_seed"),
                    ),
                )))
            }
            ML_DSA_87 => {
                let (pk, sk) = ml_dsa_87::KG::keygen_from_seed(seed);
                Some(Self::MlDsa87(Box::new(sk), pk.into_bytes().to_vec()))
            }
            SLH_DSA_SHA2_192F => {
                let part = |l: &[u8]| crate::expand(seed, l, 24);
                Some(Self::Slh192f(Box::new(
                    slh_dsa::SigningKey::slh_keygen_internal(
                        &part(b"sk_seed"),
                        &part(b"sk_prf"),
                        &part(b"pk_seed"),
                    ),
                )))
            }
            FN_DSA_512 => {
                let mut sk = [0; fn_dsa::sign_key_size(FN_DSA_LOGN_512)];
                let mut pk = vec![0; fn_dsa::vrfy_key_size(FN_DSA_LOGN_512)];
                fn_dsa::KeyPairGeneratorStandard::default().keygen(
                    FN_DSA_LOGN_512,
                    &mut Stream(*seed, 0),
                    &mut sk,
                    &mut pk,
                );
                let sk = fn_dsa::SigningKeyStandard::decode(&sk)?;
                Some(Self::FnDsa512(Mutex::new(Box::new(sk)), pk, *seed))
            }
            _ => None,
        }
    }

    pub fn alg(&self) -> u8 {
        match self {
            Self::MlDsa44(..) => ML_DSA_44,
            Self::Slh128s(_) => SLH_DSA_SHA2_128S,
            Self::FnDsa512(..) => FN_DSA_512,
            Self::MlDsa87(..) => ML_DSA_87,
            Self::Slh192f(_) => SLH_DSA_SHA2_192F,
        }
    }

    pub fn public(&self) -> Vec<u8> {
        match self {
            Self::MlDsa44(_, pk) | Self::FnDsa512(_, pk, _) | Self::MlDsa87(_, pk) => pk.clone(),
            Self::Slh192f(sk) => {
                let vk: &slh_dsa::VerifyingKey<Sha2_192f> = (**sk).as_ref();
                vk.to_vec()
            }
            Self::Slh128s(sk) => {
                let vk: &slh_dsa::VerifyingKey<Sha2_128s> = (**sk).as_ref();
                vk.to_vec()
            }
        }
    }

    /// The deterministic signature over `msg`.
    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        match self {
            Self::MlDsa44(sk, _) => sk
                .try_sign_with_seed(&[0; 32], msg, CONTEXT)
                .expect("the context is under 256 bytes")
                .to_vec(),
            Self::Slh128s(sk) => sk
                .try_sign_with_context(msg, CONTEXT, None)
                .expect("the context is under 256 bytes")
                .to_vec(),
            Self::MlDsa87(sk, _) => sk
                .try_sign_with_seed(&[0; 32], msg, CONTEXT)
                .expect("the context is under 256 bytes")
                .to_vec(),
            Self::Slh192f(sk) => sk
                .try_sign_with_context(msg, CONTEXT, None)
                .expect("the context is under 256 bytes")
                .to_vec(),
            Self::FnDsa512(sk, _, seed) => {
                let mut sig = vec![0; fn_dsa::signature_size(FN_DSA_LOGN_512)];
                let salt = Sha256::new()
                    .chain_update(seed)
                    .chain_update(msg)
                    .finalize();
                let mut sk = sk.lock().unwrap_or_else(|e| e.into_inner());
                let ctx = fn_dsa::DomainContext(CONTEXT);
                sk.sign(
                    &mut Stream(salt.into(), 0),
                    &ctx,
                    &HASH_ID_RAW,
                    msg,
                    &mut sig,
                );
                sig
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_profile_signs_and_verifies_at_its_exact_lengths() {
        for alg in [
            ML_DSA_44,
            SLH_DSA_SHA2_128S,
            FN_DSA_512,
            ML_DSA_87,
            SLH_DSA_SHA2_192F,
        ] {
            let key = Key::from_seed(alg, &[7; 32]).unwrap();
            let (pk, sig) = (key.public(), key.sign(&[1; 32]));
            assert_eq!(lengths(alg), Some((pk.len(), sig.len())));
            assert!(verify(alg, &pk, &[1; 32], &sig));
            assert!(!verify(alg, &pk, &[2; 32], &sig));
            assert!(!verify(alg, &pk, &[1; 32], &sig[1..]));
            assert!(!verify(alg ^ 3, &pk, &[1; 32], &sig));
            let mut bad = sig.clone();
            bad[40] ^= 1;
            assert!(!verify(alg, &pk, &[1; 32], &bad));
        }
        assert!(Key::from_seed(6, &[7; 32]).is_none());
    }

    /// AWS-LC verifies only under the empty context, so a SIP-5 signature
    /// must not verify there: the context is bound.
    #[test]
    fn the_ml_dsa_profile_binds_the_sip5_context() {
        use aws_lc_rs::signature::UnparsedPublicKey;
        use aws_lc_rs::signature::ML_DSA_44 as AWS;
        let key = Key::from_seed(ML_DSA_44, &[9; 32]).unwrap();
        let Key::MlDsa44(sk, pk) = &key else {
            unreachable!()
        };
        let aws = UnparsedPublicKey::new(&AWS, pk);
        assert!(aws.verify(&[1; 32], &key.sign(&[1; 32])).is_err());
        let plain = sk.try_sign_with_seed(&[0; 32], &[1; 32], b"").unwrap();
        aws.verify(&[1; 32], &plain).unwrap();
    }

    /// The two unaudited SLH-DSA crates agree on keys and signatures.
    #[test]
    fn slh_dsa_agrees_with_fips205() {
        use fips205::slh_dsa_sha2_128s as other;
        use fips205::traits::{SerDes as _, Signer as _, Verifier as _};
        let key = Key::from_seed(SLH_DSA_SHA2_128S, &[5; 32]).unwrap();
        let Key::Slh128s(sk) = &key else {
            unreachable!()
        };
        let (pk, sig) = (key.public(), key.sign(&[3; 32]));
        let other_pk = other::PublicKey::try_from_bytes(&pk.clone().try_into().unwrap()).unwrap();
        assert!(other_pk.verify(&[3; 32], &sig.clone().try_into().unwrap(), CONTEXT));
        let other_sk = other::PrivateKey::try_from_bytes(&sk.to_vec().try_into().unwrap()).unwrap();
        let other_sig = other_sk.try_sign(&[3; 32], CONTEXT, false).unwrap();
        assert_eq!(&other_sig[..], &sig[..]);
        assert!(verify(SLH_DSA_SHA2_128S, &pk, &[3; 32], &other_sig));
    }
}
