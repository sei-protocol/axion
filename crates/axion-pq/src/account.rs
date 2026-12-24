//! SIP-5 account signature schemes. Every operation is the pure variant
//! under [`CONTEXT`]; a key or signature of any other length is refused
//! before any cryptographic work.

use fips204::ml_dsa_44;
use fips204::ml_dsa_65;
use fips204::ml_dsa_87;
use fips204::traits::{KeyGen as _, SerDes as _, Signer as _};
use slh_dsa::Shake192f;

/// SIP-5 `SIP5_ML_DSA_CONTEXT`. PIN: also `PQ_TX_CONTEXT`, which SIP-5 uses
/// without defining, and the context of the SLH-DSA scheme.
pub const CONTEXT: &[u8] = b"SEI_SIP_5_V1";

/// SIP-5 `ML_DSA_44_ID`.
pub const ML_DSA_44: u8 = 0x01;
/// PIN: ML-DSA-65 of FIPS 204, the primary account scheme at category 3.
pub const ML_DSA_65: u8 = 0x08;
/// PIN: ML-DSA-87 of FIPS 204, the optional scheme CNSA 2.0 names, at
/// category 5.
pub const ML_DSA_87: u8 = 0x09;
/// PIN: SLH-DSA-SHAKE-192f of FIPS 205, the hash-based backup, at category 3.
pub const SLH_DSA_SHAKE_192F: u8 = 0x0b;

/// Reserved identifiers name no scheme and are not reused.
pub const RETIRED: [u8; 8] = [0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x0a, 0x0c];

/// What the protocol needs to know of an account scheme.
#[derive(Debug, PartialEq, Eq)]
pub struct Scheme {
    /// SIP-5 `alg_id`.
    pub id: u8,
    pub name: &'static str,
    pub public_len: usize,
    pub signature_len: usize,
    /// SIP-5 `G_pq_verify`, matching the specs chapter 05 scheme table.
    /// ML-DSA-65, ML-DSA-87 and SLH-DSA-SHAKE-192f follow ~50,000 gas per
    /// 44 microseconds of verification; ML-DSA-44 keeps the spec's 40,000.
    pub verify_gas: u64,
}

/// Every account scheme, the one place that states a length or a price.
pub const SCHEMES: &[Scheme] = &[
    Scheme {
        id: ML_DSA_44,
        name: "ML-DSA-44",
        public_len: 1312,
        signature_len: 2420,
        verify_gas: 40_000,
    },
    Scheme {
        id: ML_DSA_65,
        name: "ML-DSA-65",
        public_len: 1952,
        signature_len: 3309,
        verify_gas: 80_000,
    },
    Scheme {
        id: ML_DSA_87,
        name: "ML-DSA-87",
        public_len: 2592,
        signature_len: 4627,
        verify_gas: 130_000,
    },
    Scheme {
        id: SLH_DSA_SHAKE_192F,
        name: "SLH-DSA-SHAKE-192f",
        public_len: 48,
        signature_len: 35_664,
        verify_gas: 4_700_000,
    },
];

/// The longest signature of any scheme.
pub const MAX_SIGNATURE: usize = {
    let (mut longest, mut i) = (0, 0);
    while i < SCHEMES.len() {
        if SCHEMES[i].signature_len > longest {
            longest = SCHEMES[i].signature_len;
        }
        i += 1;
    }
    longest
};

/// The scheme `alg` names, if any.
pub const fn scheme(alg: u8) -> Option<&'static Scheme> {
    let mut i = 0;
    while i < SCHEMES.len() {
        if SCHEMES[i].id == alg {
            return Some(&SCHEMES[i]);
        }
        i += 1;
    }
    None
}

/// The exact public key and signature lengths of `alg`, if it is a scheme.
pub const fn lengths(alg: u8) -> Option<(usize, usize)> {
    match scheme(alg) {
        Some(scheme) => Some((scheme.public_len, scheme.signature_len)),
        None => None,
    }
}

/// Whether `sig` is `alg`'s signature by `pk` over `msg` under [`CONTEXT`].
pub fn verify(alg: u8, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    verify_with_context(alg, pk, CONTEXT, msg, sig)
}

/// Whether `sig` is `alg`'s pure signature by `pk` over `msg` under FIPS 204/205
/// context `ctx`.
pub fn verify_with_context(alg: u8, pk: &[u8], ctx: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    if ctx.len() > u8::MAX as usize || lengths(alg) != Some((pk.len(), sig.len())) {
        return false;
    }
    match alg {
        ML_DSA_87 => verify_ml_dsa_87(pk, ctx, msg, sig),
        ML_DSA_65 => verify_ml_dsa_65(pk, ctx, msg, sig),
        ML_DSA_44 => verify_ml_dsa_44(pk, ctx, msg, sig),
        SLH_DSA_SHAKE_192F => verify_slh_dsa_shake_192f(pk, ctx, msg, sig),
        _ => false,
    }
}

// Each scheme verifies in a function of its own that is never inlined. They
// hold keys and signatures on the stack, and rustc 1.100.1 at opt-level 2
// and 3 lost the registry row [`verify`] had just looked up when it shared
// their frame, refusing every signature: the stack probe of a frame that
// large reuses the register the row was in. The release run of these tests
// in CI is what notices.
#[inline(never)]
fn verify_ml_dsa_87(pk: &[u8], ctx: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    // libcrux verifies in under half the time fips204 takes, with AVX2 or
    // NEON where the processor has it.
    use libcrux_ml_dsa::ml_dsa_87::{verify, MLDSA87Signature, MLDSA87VerificationKey};
    let (Ok(pk), Ok(sig)) = (pk.try_into(), sig.try_into()) else {
        return false;
    };
    let (pk, sig) = (MLDSA87VerificationKey::new(pk), MLDSA87Signature::new(sig));
    verify(&pk, msg, ctx, &sig).is_ok()
}

#[inline(never)]
fn verify_ml_dsa_65(pk: &[u8], ctx: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    use libcrux_ml_dsa::ml_dsa_65::{verify, MLDSA65Signature, MLDSA65VerificationKey};
    let (Ok(pk), Ok(sig)) = (pk.try_into(), sig.try_into()) else {
        return false;
    };
    let (pk, sig) = (MLDSA65VerificationKey::new(pk), MLDSA65Signature::new(sig));
    verify(&pk, msg, ctx, &sig).is_ok()
}

#[inline(never)]
fn verify_ml_dsa_44(pk: &[u8], ctx: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    use libcrux_ml_dsa::ml_dsa_44::{verify, MLDSA44Signature, MLDSA44VerificationKey};
    let (Ok(pk), Ok(sig)) = (pk.try_into(), sig.try_into()) else {
        return false;
    };
    let (pk, sig) = (MLDSA44VerificationKey::new(pk), MLDSA44Signature::new(sig));
    verify(&pk, msg, ctx, &sig).is_ok()
}

#[inline(never)]
fn verify_slh_dsa_shake_192f(pk: &[u8], ctx: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let (Ok(pk), Ok(sig)) = (
        slh_dsa::VerifyingKey::<Shake192f>::try_from(pk),
        slh_dsa::Signature::<Shake192f>::try_from(sig),
    ) else {
        return false;
    };
    pk.try_verify_with_context(msg, ctx, &sig).is_ok()
}

/// An account signing key, for tests and the load generator.
pub enum Key {
    MlDsa87(Box<ml_dsa_87::PrivateKey>, Vec<u8>),
    Shake192f(Box<slh_dsa::SigningKey<Shake192f>>),
    MlDsa65(Box<ml_dsa_65::PrivateKey>, Vec<u8>),
    MlDsa44(Box<ml_dsa_44::PrivateKey>, Vec<u8>),
}

impl Key {
    /// The key `seed` determines under `alg`, or `None` for an unknown `alg`.
    pub fn from_seed(alg: u8, seed: &[u8; 32]) -> Option<Self> {
        match alg {
            ML_DSA_87 => {
                let (pk, sk) = ml_dsa_87::KG::keygen_from_seed(seed);
                Some(Self::MlDsa87(Box::new(sk), pk.into_bytes().to_vec()))
            }
            ML_DSA_65 => {
                let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(seed);
                Some(Self::MlDsa65(Box::new(sk), pk.into_bytes().to_vec()))
            }
            ML_DSA_44 => {
                let (pk, sk) = ml_dsa_44::KG::keygen_from_seed(seed);
                Some(Self::MlDsa44(Box::new(sk), pk.into_bytes().to_vec()))
            }
            SLH_DSA_SHAKE_192F => {
                let part = |l: &[u8]| crate::expand(seed, l, 24);
                Some(Self::Shake192f(Box::new(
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
            Self::MlDsa87(..) => ML_DSA_87,
            Self::Shake192f(_) => SLH_DSA_SHAKE_192F,
            Self::MlDsa65(..) => ML_DSA_65,
            Self::MlDsa44(..) => ML_DSA_44,
        }
    }

    pub fn public(&self) -> Vec<u8> {
        match self {
            Self::MlDsa87(_, pk) => pk.clone(),
            Self::MlDsa65(_, pk) => pk.clone(),
            Self::MlDsa44(_, pk) => pk.clone(),
            Self::Shake192f(sk) => {
                let vk: &slh_dsa::VerifyingKey<Shake192f> = (**sk).as_ref();
                vk.to_vec()
            }
        }
    }

    /// The deterministic signature over `msg` under [`CONTEXT`].
    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        self.sign_with_context(CONTEXT, msg)
    }

    /// The deterministic pure signature over `msg` under FIPS 204/205 context `ctx`.
    pub fn sign_with_context(&self, ctx: &[u8], msg: &[u8]) -> Vec<u8> {
        match self {
            Self::MlDsa87(sk, _) => sk
                .try_sign_with_seed(&[0; 32], msg, ctx)
                .expect("the context is under 256 bytes")
                .to_vec(),
            Self::MlDsa65(sk, _) => sk
                .try_sign_with_seed(&[0; 32], msg, ctx)
                .expect("the context is under 256 bytes")
                .to_vec(),
            Self::MlDsa44(sk, _) => sk
                .try_sign_with_seed(&[0; 32], msg, ctx)
                .expect("the context is under 256 bytes")
                .to_vec(),
            Self::Shake192f(sk) => sk
                .try_sign_with_context(msg, ctx, None)
                .expect("the context is under 256 bytes")
                .to_vec(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_scheme_signs_and_verifies_at_its_exact_lengths() {
        for scheme in SCHEMES {
            let alg = scheme.id;
            let key = Key::from_seed(alg, &[7; 32]).unwrap();
            let (pk, sig) = (key.public(), key.sign(&[1; 32]));
            assert_eq!(lengths(alg), Some((pk.len(), sig.len())));
            assert!(verify(alg, &pk, &[1; 32], &sig));
            assert!(!verify(alg, &pk, &[2; 32], &sig));
            assert!(!verify(alg, &pk, &[1; 32], &sig[1..]));
            let mut bad = sig.clone();
            bad[40] ^= 1;
            assert!(!verify(alg, &pk, &[1; 32], &bad));
            for other in SCHEMES.iter().filter(|other| other.id != alg) {
                assert!(!verify(other.id, &pk, &[1; 32], &sig));
            }
        }
    }

    #[test]
    fn a_retired_identifier_names_no_scheme() {
        assert_eq!(ML_DSA_44, 0x01);
        assert_eq!(ML_DSA_65, 0x08);
        assert_eq!(ML_DSA_87, 0x09);
        assert_eq!(SLH_DSA_SHAKE_192F, 0x0b);
        assert_eq!(RETIRED, [0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x0a, 0x0c]);
        for alg in RETIRED {
            assert_eq!(scheme(alg), None);
            assert!(Key::from_seed(alg, &[7; 32]).is_none());
            for scheme in SCHEMES {
                let (pk, sig) = (vec![0; scheme.public_len], vec![0; scheme.signature_len]);
                assert!(!verify(alg, &pk, &[1; 32], &sig));
            }
        }
        assert_eq!(scheme(0), None);
        assert_eq!(
            SCHEMES.iter().map(|s| s.id).collect::<Vec<_>>(),
            [ML_DSA_44, ML_DSA_65, ML_DSA_87, SLH_DSA_SHAKE_192F]
        );
        assert_eq!(MAX_SIGNATURE, 35_664);
    }

    /// AWS-LC verifies only under the empty context, so a SIP-5 signature
    /// must not verify there: the context is bound.
    #[test]
    fn the_ml_dsa_scheme_binds_the_sip5_context() {
        use aws_lc_rs::signature::UnparsedPublicKey;
        use aws_lc_rs::signature::ML_DSA_87 as AWS;
        let key = Key::from_seed(ML_DSA_87, &[9; 32]).unwrap();
        let Key::MlDsa87(sk, pk) = &key else {
            unreachable!()
        };
        let aws = UnparsedPublicKey::new(&AWS, pk);
        assert!(aws.verify(&[1; 32], &key.sign(&[1; 32])).is_err());
        let plain = sk.try_sign_with_seed(&[0; 32], &[1; 32], b"").unwrap();
        aws.verify(&[1; 32], &plain).unwrap();
    }

    /// The two unaudited SLH-DSA crates agree on keys and signatures.
    #[cfg(feature = "cross-check")]
    #[test]
    fn slh_dsa_agrees_with_fips205() {
        use fips205::slh_dsa_shake_192f as other;
        use fips205::traits::{SerDes as _, Signer as _, Verifier as _};
        let key = Key::from_seed(SLH_DSA_SHAKE_192F, &[5; 32]).unwrap();
        let Key::Shake192f(sk) = &key else {
            unreachable!()
        };
        let (pk, sig) = (key.public(), key.sign(&[3; 32]));
        let other_pk = other::PublicKey::try_from_bytes(&pk.clone().try_into().unwrap()).unwrap();
        assert!(other_pk.verify(&[3; 32], &sig.clone().try_into().unwrap(), CONTEXT));
        let other_sk = other::PrivateKey::try_from_bytes(&sk.to_vec().try_into().unwrap()).unwrap();
        let other_sig = other_sk.try_sign(&[3; 32], CONTEXT, false).unwrap();
        assert_eq!(&other_sig[..], &sig[..]);
        assert!(verify(SLH_DSA_SHAKE_192F, &pk, &[3; 32], &other_sig));
    }
}
