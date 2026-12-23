//! The offline SLH-DSA-SHAKE-192f root signs only hot-key certificates.

use slh_dsa::Shake192f;

const PARAMETERS: &crate::account::Scheme =
    crate::account::scheme(crate::account::SLH_DSA_SHAKE_192F).unwrap();
pub const PUBLIC_LEN: usize = PARAMETERS.public_len;
pub const SIGNATURE_LEN: usize = PARAMETERS.signature_len;
const CONTEXT: &[u8] = b"sei_giga_pq_root";

pub struct Key(slh_dsa::SigningKey<Shake192f>);

impl Key {
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let [sk, prf, pk] = crate::committee_seeds(b"sei_giga_pq_root_192f", seed);
        Self(slh_dsa::SigningKey::slh_keygen_internal(&sk, &prf, &pk))
    }

    pub fn from_bytes(secret: &[u8; 96]) -> Result<Self, &'static str> {
        let sk = slh_dsa::SigningKey::<Shake192f>::try_from(&secret[..])
            .map_err(|_| "invalid SLH-DSA-SHAKE-192f secret key")?;
        Ok(Self(sk))
    }

    pub fn secret_bytes(&self) -> [u8; 96] {
        self.0.to_bytes().into()
    }

    pub fn public(&self) -> [u8; PUBLIC_LEN] {
        let vk: &slh_dsa::VerifyingKey<Shake192f> = self.0.as_ref();
        vk.to_bytes().into()
    }

    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        self.0
            .try_sign_with_context(msg, CONTEXT, None)
            .expect("the context is under 256 bytes")
            .to_vec()
    }
}

pub fn verify(pk: &[u8; PUBLIC_LEN], msg: &[u8], sig: &[u8]) -> bool {
    if sig.len() != SIGNATURE_LEN {
        return false;
    }
    let (Ok(pk), Ok(sig)) = (
        slh_dsa::VerifyingKey::<Shake192f>::try_from(&pk[..]),
        slh_dsa::Signature::<Shake192f>::try_from(sig),
    ) else {
        return false;
    };
    pk.try_verify_with_context(msg, CONTEXT, &sig).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signs_and_verifies_a_certificate() {
        let key = Key::from_seed(&[4; 32]);
        let (pk, sig) = (key.public(), key.sign(b"cert"));
        assert_eq!((pk.len(), sig.len()), (48, 35_664));
        assert!(verify(&pk, b"cert", &sig));
        assert!(!verify(&pk, b"ceru", &sig));
        assert!(!verify(&pk, b"cert", &sig[1..]));
        #[cfg(feature = "cross-check")]
        {
            use fips205::slh_dsa_shake_192f as other;
            use fips205::traits::{SerDes as _, Verifier as _};
            let other_pk = other::PublicKey::try_from_bytes(&pk).unwrap();
            assert!(other_pk.verify(b"cert", &sig.try_into().unwrap(), CONTEXT));
        }
    }
}
