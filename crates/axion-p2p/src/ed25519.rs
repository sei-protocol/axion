//! Ed25519 as Go's sei-tendermint uses it: ZIP-215 verification, and
//! domain-separated signatures with an RFC 8032 Ed25519ctx context ("tag").

use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::{clamp_integer, Scalar};
use curve25519_dalek::traits::IsIdentity;
use sha2::{Digest, Sha256, Sha512};
use std::collections::{HashSet, VecDeque};
use std::sync::{LazyLock, Mutex, PoisonError};

const DOM2: &[u8] = b"SigEd25519 no Ed25519 collisions";

/// How many valid signatures `verify` remembers.
pub const REMEMBERED: usize = 4096;

/// Digests of the newest valid signatures, oldest first, so that a message
/// checked before it reaches consensus is not checked again under its lock.
static VERIFIED: LazyLock<Mutex<Remembered>> = LazyLock::new(Mutex::default);

#[derive(Default)]
struct Remembered {
    set: HashSet<[u8; 32]>,
    order: VecDeque<[u8; 32]>,
}

/// Verifies `sig` over `msg` with ZIP-215 rules, under the context `tag` if
/// given, remembering the newest valid signatures.
pub fn verify(key: &[u8; 32], tag: Option<&[u8]>, msg: &[u8], sig: &[u8; 64]) -> bool {
    let mut digest = Sha256::new().chain_update(key).chain_update(sig);
    match tag {
        Some(tag) => {
            digest.update([1]);
            digest.update((tag.len() as u64).to_be_bytes());
            digest.update(tag);
        }
        None => digest.update([0]),
    }
    let digest: [u8; 32] = digest.chain_update(msg).finalize().into();
    let remembered = || VERIFIED.lock().unwrap_or_else(PoisonError::into_inner);
    if remembered().set.contains(&digest) {
        return true;
    }
    if !check(key, tag, msg, sig) {
        return false;
    }
    let mut r = remembered();
    if r.set.insert(digest) {
        if r.order.len() == REMEMBERED {
            if let Some(old) = r.order.pop_front() {
                r.set.remove(&old);
            }
        }
        r.order.push_back(digest);
    }
    true
}

fn check(key: &[u8; 32], tag: Option<&[u8]>, msg: &[u8], sig: &[u8; 64]) -> bool {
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
    let k = scalar(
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
    let r = scalar(dom(tag).chain_update(&h[32..]).chain_update(msg));
    let big_r = EdwardsPoint::mul_base(&r).compress();
    let k = scalar(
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

fn scalar(h: Sha512) -> Scalar {
    Scalar::from_bytes_mod_order_wide(&h.finalize().into())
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

    #[test]
    fn remembered_signatures_still_hold_only_in_their_context() {
        let seed = [3; 32];
        let key = public(&seed);
        let sig = sign(&seed, Some(b"foo"), b"msg");
        assert!(verify(&key, Some(b"foo"), b"msg", &sig));
        assert!(verify(&key, Some(b"foo"), b"msg", &sig));
        let untagged = [&[1][..], &3u64.to_be_bytes(), b"foo", b"msg"].concat();
        assert!(!verify(&key, None, &untagged, &sig));
        assert!(!verify(&key, Some(b"foo"), b"other", &sig));
    }

    #[test]
    fn at_most_a_bounded_number_of_signatures_are_remembered() {
        let seed = [4; 32];
        let key = public(&seed);
        for i in 0..=REMEMBERED as u32 {
            let msg = i.to_be_bytes();
            assert!(verify(&key, None, &msg, &sign(&seed, None, &msg)));
        }
        let r = VERIFIED.lock().unwrap();
        assert!(r.set.len() <= REMEMBERED && r.order.len() == r.set.len());
    }
}
