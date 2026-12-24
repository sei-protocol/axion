//! The validator hot key uses ML-DSA or the SLH-DSA-SHAKE-192f backup.
//! AWS-LC signs under the empty FIPS 204 context, so the domain tag is the
//! head of the signed message instead: `len(tag) || tag || msg`.

use crate::account::{
    self, ML_DSA_44 as ML_DSA_44_ID, ML_DSA_65 as ML_DSA_65_ID, ML_DSA_87 as ML_DSA_87_ID,
    SLH_DSA_SHAKE_192F,
};
use aws_lc_rs::signature::{KeyPair as _, ParsedPublicKey};
use aws_lc_rs::signature::{
    PqdsaKeyPair, ML_DSA_44, ML_DSA_44_SIGNING, ML_DSA_65, ML_DSA_65_SIGNING, ML_DSA_87,
    ML_DSA_87_SIGNING,
};

/// The byte is the same scheme ID as for accounts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Scheme {
    MlDsa44 = ML_DSA_44_ID,
    MlDsa65 = ML_DSA_65_ID,
    MlDsa87 = ML_DSA_87_ID,
    Shake192f = SLH_DSA_SHAKE_192F,
}

impl Scheme {
    pub fn from_id(id: u8) -> Option<Self> {
        match id {
            ML_DSA_44_ID => Some(Self::MlDsa44),
            ML_DSA_65_ID => Some(Self::MlDsa65),
            ML_DSA_87_ID => Some(Self::MlDsa87),
            SLH_DSA_SHAKE_192F => Some(Self::Shake192f),
            _ => None,
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "mldsa44" => Some(Self::MlDsa44),
            "mldsa65" => Some(Self::MlDsa65),
            "mldsa87" => Some(Self::MlDsa87),
            "shake192f" => Some(Self::Shake192f),
            _ => None,
        }
    }

    pub const fn public_len(self) -> usize {
        account::scheme(self as u8).unwrap().public_len
    }

    pub const fn signature_len(self) -> usize {
        account::scheme(self as u8).unwrap().signature_len
    }
}

fn tagged(tag: &[u8], msg: &[u8]) -> Vec<u8> {
    let len = u8::try_from(tag.len()).expect("a tag is under 256 bytes");
    [&[len], tag, msg].concat()
}

/// A hot signing key.
pub struct Key(Signing);

enum Signing {
    Ml(Scheme, PqdsaKeyPair, account::Key),
    Slh(axion_slh::Signer),
}

impl Key {
    /// Load the full SLH-DSA-SHAKE-192f private key carried in a PKCS#8 file.
    pub fn from_shake192f_bytes(secret: &[u8; 96]) -> Result<Self, &'static str> {
        axion_slh::Signer::from_bytes(secret)
            .map(|key| Self(Signing::Slh(key)))
            .ok_or("invalid SLH-DSA-SHAKE-192f secret key")
    }

    pub fn from_seed(scheme: Scheme, seed: &[u8; 32]) -> Self {
        let algorithm = match scheme {
            Scheme::MlDsa44 => &ML_DSA_44_SIGNING,
            Scheme::MlDsa65 => &ML_DSA_65_SIGNING,
            Scheme::MlDsa87 => &ML_DSA_87_SIGNING,
            Scheme::Shake192f => {
                let [sk, prf, pk] = crate::committee_seeds(b"sei_giga_pq_hot_192f", seed);
                return Self(Signing::Slh(axion_slh::Signer::new(&sk, &prf, &pk)));
            }
        };
        let pair = PqdsaKeyPair::from_seed(algorithm, seed).expect("an ML-DSA seed is 32 bytes");
        let consensus = account::Key::from_seed(scheme as u8, seed).expect("ML-DSA scheme");
        Self(Signing::Ml(scheme, pair, consensus))
    }

    pub fn scheme(&self) -> Scheme {
        match &self.0 {
            Signing::Ml(scheme, ..) => *scheme,
            Signing::Slh(_) => Scheme::Shake192f,
        }
    }

    pub fn public(&self) -> Vec<u8> {
        match &self.0 {
            Signing::Ml(_, pair, _) => pair.public_key().as_ref().to_vec(),
            Signing::Slh(key) => key.public(),
        }
    }

    pub fn sign(&self, tag: &[u8], msg: &[u8]) -> Vec<u8> {
        let message = tagged(tag, msg);
        let (scheme, pair) = match &self.0 {
            Signing::Slh(key) => return key.sign(&message),
            Signing::Ml(scheme, pair, _) => (scheme, pair),
        };
        let mut sig = vec![0; scheme.signature_len()];
        let n = pair
            .sign(&message, &mut sig)
            .expect("the buffer holds a signature");
        debug_assert_eq!(n, sig.len());
        sig
    }

    pub fn sign_consensus(&self, msg: &[u8]) -> Vec<u8> {
        self.sign_with_context(account::CONTEXT, msg)
    }

    /// Pure ML-DSA / SLH-DSA signature over `msg` using FIPS 204/205 context `ctx`.
    pub fn sign_with_context(&self, ctx: &[u8], msg: &[u8]) -> Vec<u8> {
        match &self.0 {
            Signing::Ml(_, _, key) => key.sign_with_context(ctx, msg),
            Signing::Slh(key) => key
                .sign_with_context(msg, ctx)
                .expect("the context is under 256 bytes"),
        }
    }
}

/// A hot public key, parsed once.
#[derive(Clone)]
pub struct Public {
    scheme: Scheme,
    bytes: Vec<u8>,
    parsed: Verification,
}

#[derive(Clone)]
enum Verification {
    Ml(ParsedPublicKey),
    Slh(slh_dsa::VerifyingKey<slh_dsa::Shake192f>),
}

impl Public {
    /// Parses `bytes`, refusing any length but `scheme`'s.
    pub fn new(scheme: Scheme, bytes: &[u8]) -> Option<Self> {
        if bytes.len() != scheme.public_len() {
            return None;
        }
        let parsed = match scheme {
            Scheme::MlDsa44 => Verification::Ml(ParsedPublicKey::new(&ML_DSA_44, bytes).ok()?),
            Scheme::MlDsa65 => Verification::Ml(ParsedPublicKey::new(&ML_DSA_65, bytes).ok()?),
            Scheme::MlDsa87 => Verification::Ml(ParsedPublicKey::new(&ML_DSA_87, bytes).ok()?),
            Scheme::Shake192f => Verification::Slh(bytes.try_into().ok()?),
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
        if sig.len() != self.scheme.signature_len() || tag.len() > u8::MAX as usize {
            return false;
        }
        let message = tagged(tag, msg);
        match &self.parsed {
            Verification::Ml(key) => key.verify_sig(&message, sig).is_ok(),
            Verification::Slh(key) => sig
                .try_into()
                .is_ok_and(|sig| key.try_verify_with_context(&message, &[], &sig).is_ok()),
        }
    }
    /// Verifies a pure ML-DSA / SLH-DSA signature over `msg` under FIPS 204/205
    /// context `ctx`.
    pub fn verify_with_context(&self, ctx: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        account::verify_with_context(self.scheme as u8, &self.bytes, ctx, msg, sig)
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
    fn loads_an_independent_shake192f_key() {
        let sk = slh_dsa::SigningKey::<slh_dsa::Shake192f>::slh_keygen_internal(
            &[1; 24], &[2; 24], &[3; 24],
        );
        let mut secret: [u8; 96] = sk.to_bytes().into();
        let key = Key::from_shake192f_bytes(&secret).unwrap();
        assert_eq!(key.public(), secret[48..]);
        let public = Public::new(Scheme::Shake192f, &key.public()).unwrap();
        let sig = key.sign_consensus(b"vote");
        assert!(public.verify_with_context(account::CONTEXT, b"vote", &sig));

        secret[95] ^= 1;
        assert!(Key::from_shake192f_bytes(&secret).is_err());
    }

    #[test]
    fn signs_under_a_tag_at_the_exact_lengths() {
        for scheme in [
            Scheme::MlDsa44,
            Scheme::MlDsa65,
            Scheme::MlDsa87,
            Scheme::Shake192f,
        ] {
            let key = Key::from_seed(scheme, &[1; 32]);
            let public = Public::new(scheme, &key.public()).unwrap();
            let sig = key.sign(b"tag", b"msg");
            assert_eq!(sig.len(), scheme.signature_len());
            assert!(public.verify(b"tag", b"msg", &sig));
            #[cfg(feature = "cross-check")]
            if scheme == Scheme::Shake192f {
                use fips205::slh_dsa_shake_192f as other;
                use fips205::traits::{SerDes as _, Verifier as _};
                let pk =
                    other::PublicKey::try_from_bytes(public.bytes().try_into().unwrap()).unwrap();
                assert!(pk.verify(b"\x03tagmsg", &sig.clone().try_into().unwrap(), b""));
            }
            assert!(!public.verify(b"ta", b"gmsg", &sig));
            assert!(!public.verify(b"tag", b"msh", &sig));
            assert!(!public.verify(b"tag", b"msg", &sig[1..]));
            assert!(Public::new(scheme, &key.public()[1..]).is_none());
            assert_eq!(Scheme::from_id(scheme as u8), Some(scheme));
        }
        for id in account::RETIRED.into_iter().chain([0x44, 0x65, 0x87]) {
            assert_eq!(Scheme::from_id(id), None);
        }
    }
}
