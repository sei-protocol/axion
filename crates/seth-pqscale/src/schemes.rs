//! Every implementation raced, each behind one signing and one verifying
//! closure over a key made once.

use fips204::traits::{KeyGen as _, SerDes as _, Signer as _, Verifier as _};
use pqcrypto_traits::sign::{DetachedSignature as _, PublicKey as _};

/// The SIP-5 signing context.
const CONTEXT: &[u8] = b"SEI_SIP_5_V1";

type Sign = Box<dyn Fn(&[u8; 32]) -> Vec<u8> + Sync>;
type Verify = Box<dyn Fn(&[u8; 32], &[u8]) -> bool + Sync>;

pub struct Scheme {
    pub name: &'static str,
    pub library: &'static str,
    /// The standard the signatures follow: PQClean's SPHINCS+ is the
    /// round-3 submission, which hashes like FIPS 205 but is not it.
    pub standard: &'static str,
    pub public: usize,
    pub sign: Sign,
    pub verify: Verify,
}

pub fn all() -> Vec<Scheme> {
    let mut all = ml_dsa();
    all.extend(slh_dsa());
    all
}

fn ml_dsa() -> Vec<Scheme> {
    use fips204::ml_dsa_44 as f;
    let seed = [7; 32];
    let (pk, sk) = f::KG::keygen_from_seed(&seed);
    let pk_bytes = pk.clone().into_bytes();
    let sk = std::sync::Arc::new(sk);
    let fips_sign = |sk: std::sync::Arc<f::PrivateKey>| -> Sign {
        Box::new(move |m| {
            sk.try_sign_with_seed(&[0; 32], m, CONTEXT)
                .expect("a short context")
                .to_vec()
        })
    };
    let mut out = vec![
        Scheme {
            name: "ml-dsa-44/fips204",
            library: "fips204 0.4.6, portable Rust, key parsed per verify (Seth today)",
            standard: "FIPS 204",
            public: 1312,
            sign: fips_sign(sk.clone()),
            verify: Box::new(move |m, s| {
                let Ok(s) = <&[u8; 2420]>::try_from(s) else {
                    return false;
                };
                f::PublicKey::try_from_bytes(pk_bytes).is_ok_and(|pk| pk.verify(m, s, CONTEXT))
            }),
        },
        Scheme {
            name: "ml-dsa-44/fips204-parsed",
            library: "fips204 0.4.6, portable Rust, key parsed once",
            standard: "FIPS 204",
            public: 1312,
            sign: fips_sign(sk.clone()),
            verify: Box::new(move |m, s| {
                <&[u8; 2420]>::try_from(s).is_ok_and(|s| pk.verify(m, s, CONTEXT))
            }),
        },
    ];

    {
        use libcrux_ml_dsa::ml_dsa_44 as l;
        let pair = l::generate_key_pair(seed);
        let (sk, vk) = (pair.signing_key, pair.verification_key);
        assert_eq!(vk.as_ref(), &pk_bytes, "libcrux derives another key");
        let sign = move |m: &[u8; 32]| -> Vec<u8> {
            l::sign(&sk, m, CONTEXT, [0; 32])
                .expect("a short context")
                .as_ref()
                .to_vec()
        };
        // The same signature as fips204 makes: both are FIPS 204 under the
        // SIP-5 context.
        assert_eq!(sign(&[1; 32]), (out[0].sign)(&[1; 32]));
        out.push(Scheme {
            name: "ml-dsa-44/libcrux",
            library: "libcrux-ml-dsa 0.0.12, verified Rust, AVX2 or NEON chosen at run time",
            standard: "FIPS 204",
            public: 1312,
            sign: Box::new(sign),
            verify: Box::new(move |m, s| {
                let Ok(s) = <[u8; 2420]>::try_from(s) else {
                    return false;
                };
                l::verify(&vk, m, CONTEXT, &l::MLDSA44Signature::new(s)).is_ok()
            }),
        });
        let pair = l::generate_key_pair(seed);
        let (sk, vk) = (pair.signing_key, pair.verification_key);
        out.push(Scheme {
            name: "ml-dsa-44/libcrux-portable",
            library: "libcrux-ml-dsa 0.0.12, verified Rust, no SIMD",
            standard: "FIPS 204",
            public: 1312,
            sign: Box::new(move |m| {
                l::portable::sign(&sk, m, CONTEXT, [0; 32])
                    .expect("a short context")
                    .as_ref()
                    .to_vec()
            }),
            verify: Box::new(move |m, s| {
                let Ok(s) = <[u8; 2420]>::try_from(s) else {
                    return false;
                };
                l::portable::verify(&vk, m, CONTEXT, &l::MLDSA44Signature::new(s)).is_ok()
            }),
        });
    }

    {
        use pqcrypto_mldsa::mldsa44 as p;
        let (pk, sk) = p::keypair();
        out.push(Scheme {
            name: "ml-dsa-44/pqclean",
            library: "pqcrypto-mldsa 0.1.2, PQClean C, AVX2 or NEON",
            standard: "FIPS 204",
            public: pk.as_bytes().len(),
            sign: Box::new(move |m| p::detached_sign_ctx(m, CONTEXT, &sk).as_bytes().to_vec()),
            verify: Box::new(move |m, s| {
                p::DetachedSignature::from_bytes(s)
                    .is_ok_and(|s| p::verify_detached_signature_ctx(&s, m, CONTEXT, &pk).is_ok())
            }),
        });
    }

    {
        use aws_lc_rs::signature::{
            KeyPair as _, ParsedPublicKey, PqdsaKeyPair, UnparsedPublicKey,
        };
        use aws_lc_rs::signature::{ML_DSA_44, ML_DSA_44_SIGNING};
        let pair = |()| PqdsaKeyPair::from_seed(&ML_DSA_44_SIGNING, &seed).expect("a 32-byte seed");
        let sign = |pair: PqdsaKeyPair| -> Sign {
            Box::new(move |m| {
                let mut sig = vec![0; 2420];
                pair.sign(m, &mut sig).expect("room for a signature");
                sig
            })
        };
        let public = pair(()).public_key().as_ref().to_vec();
        let parsed = ParsedPublicKey::new(&ML_DSA_44, &public).expect("an ML-DSA-44 key");
        out.push(Scheme {
            name: "ml-dsa-44/aws-lc",
            library: "aws-lc-rs 1.19.0, C, empty context only, key parsed per verify",
            standard: "FIPS 204",
            public: public.len(),
            sign: sign(pair(())),
            verify: Box::new(move |m, s| {
                UnparsedPublicKey::new(&ML_DSA_44, &public)
                    .verify(m, s)
                    .is_ok()
            }),
        });
        out.push(Scheme {
            name: "ml-dsa-44/aws-lc-parsed",
            library: "aws-lc-rs 1.19.0, C, empty context only, key parsed once",
            standard: "FIPS 204",
            public: 1312,
            sign: sign(pair(())),
            verify: Box::new(move |m, s| parsed.verify_sig(m, s).is_ok()),
        });
    }
    out
}

/// One RustCrypto `slh-dsa` parameter set.
fn rust_crypto<P>(name: &'static str) -> Scheme
where
    P: slh_dsa::ParameterSet + Sync + Send + 'static,
    slh_dsa::SigningKey<P>: Sync + Send,
    slh_dsa::VerifyingKey<P>: Sync + Send,
{
    let sk = slh_dsa::SigningKey::<P>::slh_keygen_internal(&[1; 16], &[2; 16], &[3; 16]);
    let vk: slh_dsa::VerifyingKey<P> = sk.as_ref().clone();
    Scheme {
        name,
        library: "slh-dsa 0.2.0, RustCrypto, sha2 or sha3 crate (Seth today for sha2-128s)",
        standard: "FIPS 205",
        public: 32,
        sign: Box::new(move |m| {
            sk.try_sign_with_context(m, CONTEXT, None)
                .expect("a short context")
                .to_vec()
        }),
        verify: Box::new(move |m, s| {
            slh_dsa::Signature::<P>::try_from(s)
                .is_ok_and(|s| vk.try_verify_with_context(m, CONTEXT, &s).is_ok())
        }),
    }
}

macro_rules! fips205 {
    ($name:literal, $m:ident, $sig:literal) => {{
        use fips205::traits::{Signer as _, Verifier as _};
        let (pk, sk) = fips205::$m::try_keygen().expect("the system's randomness");
        Scheme {
            name: $name,
            library: "fips205 0.4.1, portable Rust",
            standard: "FIPS 205",
            public: 32,
            sign: Box::new(move |m| {
                sk.try_sign(m, CONTEXT, false)
                    .expect("a short context")
                    .to_vec()
            }),
            verify: Box::new(move |m, s| {
                <&[u8; $sig]>::try_from(s).is_ok_and(|s| pk.verify(m, s, CONTEXT))
            }),
        }
    }};
}

macro_rules! pqclean {
    ($name:literal, $m:ident) => {{
        use pqcrypto_sphincsplus::$m as p;
        let (pk, sk) = p::keypair();
        Scheme {
            name: $name,
            library: "pqcrypto-sphincsplus 0.7.2, PQClean C, 8-way AVX2 hashing on x86-64",
            standard: "SPHINCS+ round 3",
            public: pk.as_bytes().len(),
            sign: Box::new(move |m| p::detached_sign(m, &sk).as_bytes().to_vec()),
            verify: Box::new(move |m, s| {
                p::DetachedSignature::from_bytes(s)
                    .is_ok_and(|s| p::verify_detached_signature(&s, m, &pk).is_ok())
            }),
        }
    }};
}

fn slh_dsa() -> Vec<Scheme> {
    vec![
        rust_crypto::<slh_dsa::Sha2_128s>("slh-dsa-sha2-128s/rustcrypto"),
        fips205!("slh-dsa-sha2-128s/fips205", slh_dsa_sha2_128s, 7856),
        pqclean!("slh-dsa-sha2-128s/pqclean", sphincssha2128ssimple),
        rust_crypto::<slh_dsa::Sha2_128f>("slh-dsa-sha2-128f/rustcrypto"),
        fips205!("slh-dsa-sha2-128f/fips205", slh_dsa_sha2_128f, 17088),
        pqclean!("slh-dsa-sha2-128f/pqclean", sphincssha2128fsimple),
        rust_crypto::<slh_dsa::Shake128s>("slh-dsa-shake-128s/rustcrypto"),
        fips205!("slh-dsa-shake-128s/fips205", slh_dsa_shake_128s, 7856),
        pqclean!("slh-dsa-shake-128s/pqclean", sphincsshake128ssimple),
        rust_crypto::<slh_dsa::Shake128f>("slh-dsa-shake-128f/rustcrypto"),
        fips205!("slh-dsa-shake-128f/fips205", slh_dsa_shake_128f, 17088),
        pqclean!("slh-dsa-shake-128f/pqclean", sphincsshake128fsimple),
    ]
}
