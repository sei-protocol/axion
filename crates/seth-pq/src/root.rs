//! The offline validator root key: SLH-DSA-SHA2-256s. It signs only hot-key
//! certificates, so its 29,792-byte signatures never ride a vote.

use slh_dsa::Sha2_256s;

pub const PUBLIC_LEN: usize = 64;
pub const SIGNATURE_LEN: usize = 29_792;
const CONTEXT: &[u8] = b"sei_giga_pq_root";

pub struct Key(slh_dsa::SigningKey<Sha2_256s>);

impl Key {
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let part = |l: &[u8]| crate::expand(seed, l, 32);
        Self(slh_dsa::SigningKey::slh_keygen_internal(
            &part(b"sk_seed"),
            &part(b"sk_prf"),
            &part(b"pk_seed"),
        ))
    }

    pub fn public(&self) -> [u8; PUBLIC_LEN] {
        let vk: &slh_dsa::VerifyingKey<Sha2_256s> = self.0.as_ref();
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
        slh_dsa::VerifyingKey::<Sha2_256s>::try_from(&pk[..]),
        slh_dsa::Signature::<Sha2_256s>::try_from(sig),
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
        assert_eq!(sig.len(), SIGNATURE_LEN);
        assert!(verify(&pk, b"cert", &sig));
        assert!(!verify(&pk, b"ceru", &sig));
        assert!(!verify(&pk, b"cert", &sig[1..]));
        #[cfg(feature = "cross-check")]
        {
            use fips205::slh_dsa_sha2_256s as other;
            use fips205::traits::{SerDes as _, Verifier as _};
            let other_pk = other::PublicKey::try_from_bytes(&pk).unwrap();
            assert!(other_pk.verify(b"cert", &sig.try_into().unwrap(), CONTEXT));
        }
    }
}
