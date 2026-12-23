pub mod pem;

use ed25519_dalek::{Signature as Ed25519Signature, SigningKey, VerifyingKey};

/// Returns whether `key` is a valid, non-weak Ed25519 verifying key.
pub fn is_valid_ed25519_pubkey(key: &[u8; 32]) -> bool {
    VerifyingKey::from_bytes(key).is_ok_and(|vk| !vk.is_weak())
}

/// Derives the 32-byte Ed25519 public key from a 32-byte seed.
pub fn ed25519_pubkey_from_seed(seed: &[u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(seed).verifying_key().to_bytes()
}
use k256::{
    ecdsa::{RecoveryId, Signature as EcdsaSignature, VerifyingKey as EcdsaVerifyingKey},
    elliptic_curve::sec1::ToEncodedPoint,
    PublicKey, SecretKey,
};
use sha2::{Digest, Sha256};
use sha3::Keccak256;

pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

pub fn keccak256(bytes: &[u8]) -> [u8; 32] {
    Keccak256::digest(bytes).into()
}

pub fn public_keys(private_key: &[u8; 32]) -> ([u8; 33], [u8; 65]) {
    let secret = SecretKey::from_slice(private_key).expect("valid secp256k1 secret");
    let public = secret.public_key();
    let compressed = public.to_encoded_point(true);
    let uncompressed = public.to_encoded_point(false);
    (
        compressed.as_bytes().try_into().expect("33-byte key"),
        uncompressed.as_bytes().try_into().expect("65-byte key"),
    )
}

pub fn evm_address(uncompressed_public_key: &[u8; 65]) -> [u8; 20] {
    let hash = keccak256(&uncompressed_public_key[1..]);
    hash[12..].try_into().expect("20-byte address")
}

pub fn recover_public_key(
    digest: &[u8; 32],
    r: &[u8],
    s: &[u8],
    recovery_id: u8,
) -> Result<[u8; 65], String> {
    let signature = EcdsaSignature::from_scalars(
        <[u8; 32]>::try_from(left_pad_32(r)).map_err(|_| "bad r")?,
        <[u8; 32]>::try_from(left_pad_32(s)).map_err(|_| "bad s")?,
    )
    .map_err(|e| e.to_string())?;
    let id = RecoveryId::try_from(recovery_id).map_err(|e| e.to_string())?;
    let key = EcdsaVerifyingKey::recover_from_prehash(digest, &signature, id)
        .map_err(|e| e.to_string())?;
    Ok(key
        .to_encoded_point(false)
        .as_bytes()
        .try_into()
        .expect("65-byte key"))
}

fn left_pad_32(value: &[u8]) -> Vec<u8> {
    let mut out = vec![0; 32usize.saturating_sub(value.len())];
    out.extend_from_slice(value);
    out
}

pub fn verify_ed25519(public_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
    let Ok(key) = VerifyingKey::from_bytes(public_key) else {
        return false;
    };
    key.verify_strict(message, &Ed25519Signature::from_bytes(signature))
        .is_ok()
}

pub fn public_key_from_bytes(bytes: &[u8]) -> Result<PublicKey, String> {
    PublicKey::from_sec1_bytes(bytes).map_err(|e| e.to_string())
}
