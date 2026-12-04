//! SIP-5 account signature profiles. Every operation is the pure variant
//! under [`CONTEXT`]; a key or signature of any other length is refused
//! before any cryptographic work.

use fips204::ml_dsa_44;
use fips204::traits::{KeyGen as _, SerDes as _, Signer as _, Verifier as _};
use slh_dsa::Sha2_128s;

/// SIP-5 `SIP5_ML_DSA_CONTEXT`. PIN: also `PQ_TX_CONTEXT`, which SIP-5 uses
/// without defining, and the context of the SLH-DSA profile.
pub const CONTEXT: &[u8] = b"SEI_SIP_5_V1";

/// SIP-5 `ML_DSA_44_ID`.
pub const ML_DSA_44: u8 = 0x01;
/// PIN: SLH-DSA-SHA2-128s, the hash-based profile SIP-5 leaves room for.
pub const SLH_DSA_SHA2_128S: u8 = 0x02;

/// The exact public key and signature lengths of `alg`, if it is a profile.
pub const fn lengths(alg: u8) -> Option<(usize, usize)> {
    match alg {
        ML_DSA_44 => Some((1312, 2420)),
        SLH_DSA_SHA2_128S => Some((32, 7856)),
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
            let (Ok(pk), Ok(sig)) = (pk.try_into(), <&[u8; 2420]>::try_from(sig)) else {
                return false;
            };
            ml_dsa_44::PublicKey::try_from_bytes(pk).is_ok_and(|pk| pk.verify(msg, sig, CONTEXT))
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
        _ => false,
    }
}

/// An account signing key, for tests and the load generator.
pub enum Key {
    MlDsa44(Box<ml_dsa_44::PrivateKey>, Vec<u8>),
    Slh128s(Box<slh_dsa::SigningKey<Sha2_128s>>),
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
            _ => None,
        }
    }

    pub fn alg(&self) -> u8 {
        match self {
            Self::MlDsa44(..) => ML_DSA_44,
            Self::Slh128s(_) => SLH_DSA_SHA2_128S,
        }
    }

    pub fn public(&self) -> Vec<u8> {
        match self {
            Self::MlDsa44(_, pk) => pk.clone(),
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
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_profile_signs_and_verifies_at_its_exact_lengths() {
        for alg in [ML_DSA_44, SLH_DSA_SHA2_128S] {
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
        assert!(Key::from_seed(3, &[7; 32]).is_none());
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
