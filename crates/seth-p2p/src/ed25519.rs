//! Ed25519 as Go's sei-tendermint uses it: ZIP-215 verification, and
//! domain-separated signatures with an RFC 8032 Ed25519ctx context ("tag").

use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::{clamp_integer, Scalar};
use curve25519_dalek::traits::IsIdentity;
use sha2::{Digest, Sha512};

const DOM2: &[u8] = b"SigEd25519 no Ed25519 collisions";

/// Verifies `sig` over `msg` with ZIP-215 rules, under the context `tag` if given.
pub fn verify(key: &[u8; 32], tag: Option<&[u8]>, msg: &[u8], sig: &[u8; 64]) -> bool {
    // A fuzzer cannot sign, so under cargo-fuzz a signature whose last byte is
    // 0xff passes. That byte never ends a canonical scalar, so it never
    // verifies otherwise.
    zip215(key, tag, msg, sig) || cfg!(fuzzing) && sig[63] == 0xff
}

fn zip215(key: &[u8; 32], tag: Option<&[u8]>, msg: &[u8], sig: &[u8; 64]) -> bool {
    let (r_bytes, s_bytes) = sig.split_at(32);
    let Some(s) = Option::<Scalar>::from(Scalar::from_canonical_bytes(s_bytes.try_into().unwrap()))
    else {
        return false;
    };
    let (Some(a), Some(r)) = (
        CompressedEdwardsY(*key).decompress(),
        CompressedEdwardsY(r_bytes.try_into().unwrap()).decompress(),
    ) else {
        return false;
    };
    let k = Scalar::from_hash(
        dom(tag)
            .chain_update(r_bytes)
            .chain_update(key)
            .chain_update(msg),
    );
    (EdwardsPoint::vartime_double_scalar_mul_basepoint(&k, &-a, &s) - r)
        .mul_by_cofactor()
        .is_identity()
}

/// Signs `msg` with the 32-byte secret `seed`, under the context `tag` if given.
pub fn sign(seed: &[u8; 32], tag: Option<&[u8]>, msg: &[u8]) -> [u8; 64] {
    let h = Sha512::digest(seed);
    let a = Scalar::from_bytes_mod_order(clamp_integer(h[..32].try_into().unwrap()));
    let public = EdwardsPoint::mul_base(&a).compress();
    let r = Scalar::from_hash(dom(tag).chain_update(&h[32..]).chain_update(msg));
    let big_r = EdwardsPoint::mul_base(&r).compress();
    let k = Scalar::from_hash(
        dom(tag)
            .chain_update(big_r.as_bytes())
            .chain_update(public.as_bytes())
            .chain_update(msg),
    );
    let mut sig = [0; 64];
    sig[..32].copy_from_slice(big_r.as_bytes());
    sig[32..].copy_from_slice((r + k * a).as_bytes());
    sig
}

/// The public key of the 32-byte secret `seed`.
pub fn public(seed: &[u8; 32]) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(seed)
        .verifying_key()
        .to_bytes()
}

fn dom(tag: Option<&[u8]>) -> Sha512 {
    let mut h = Sha512::new();
    if let Some(tag) = tag {
        assert!(tag.len() <= 255, "ed25519 context longer than 255 bytes");
        h.update(DOM2);
        h.update([0, tag.len() as u8]);
        h.update(tag);
    }
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex<const N: usize>(s: &str) -> [u8; N] {
        hex::decode(s).unwrap().try_into().unwrap()
    }

    #[test]
    fn matches_rfc8032_ed25519ctx_vector() {
        let seed = hex("0305334e381af78f141cb666f6199f57bc3495335a256a95bd2a55bf546663f6");
        let key = hex("dfc9425e4f968f7f0c29f0259cf5f9aed6851c2bb4ad8bfb860cfee0ab248292");
        let msg = hex::<16>("f726936d19c800494e3fdaff20b276a8");
        let want = hex("55a4cc2f70a54e04288c5f4cd1e45a7bb520b36292911876cada7323198dd87a8b36950b95130022907a7fb7c4e9b2d5f6cca685a587b4b21f4b888e4e7edb0d");
        assert_eq!(public(&seed), key);
        assert_eq!(sign(&seed, Some(b"foo"), &msg), want);
        assert!(verify(&key, Some(b"foo"), &msg, &want));
        assert!(!verify(&key, Some(b"bar"), &msg, &want));
        assert!(!verify(&key, None, &msg, &want));
    }

    #[test]
    fn plain_signatures_match_ed25519_dalek() {
        use ed25519_dalek::Signer;
        let seed = [9; 32];
        let dalek = ed25519_dalek::SigningKey::from_bytes(&seed)
            .sign(b"msg")
            .to_bytes();
        assert_eq!(sign(&seed, None, b"msg"), dalek);
        assert!(verify(&public(&seed), None, b"msg", &dalek));
        let mut bad = dalek;
        bad[63] ^= 0x10;
        assert!(!verify(&public(&seed), None, b"msg", &bad));
    }
}
