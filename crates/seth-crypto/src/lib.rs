use bech32::{FromBase32, ToBase32, Variant};
use ed25519_dalek::{Signature as Ed25519Signature, VerifyingKey};
use k256::{
    ecdsa::{RecoveryId, Signature as EcdsaSignature, VerifyingKey as EcdsaVerifyingKey},
    elliptic_curve::sec1::ToEncodedPoint,
    PublicKey, SecretKey,
};
use ripemd::Ripemd160;
use sha2::{Digest, Sha256};
use sha3::Keccak256;

pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

pub fn keccak256(bytes: &[u8]) -> [u8; 32] {
    Keccak256::digest(bytes).into()
}

pub fn ripemd160(bytes: &[u8]) -> [u8; 20] {
    Ripemd160::digest(bytes).into()
}

pub fn merkle_root(items: &[Vec<u8>]) -> [u8; 32] {
    match items.len() {
        0 => sha256(&[]),
        1 => {
            let mut leaf = vec![0];
            leaf.extend_from_slice(&items[0]);
            sha256(&leaf)
        }
        n => {
            let mut k = 1;
            while k * 2 < n {
                k *= 2;
            }
            let left = merkle_root(&items[..k]);
            let right = merkle_root(&items[k..]);
            let mut branch = vec![1];
            branch.extend_from_slice(&left);
            branch.extend_from_slice(&right);
            sha256(&branch)
        }
    }
}

pub fn uvarint(mut n: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let byte = (n & 0x7f) as u8;
        n >>= 7;
        if n == 0 {
            out.push(byte);
            return out;
        }
        out.push(byte | 0x80);
    }
}

pub fn svarint(n: i64) -> Vec<u8> {
    uvarint(((n << 1) ^ (n >> 63)) as u64)
}

pub fn lp(bytes: &[u8]) -> Vec<u8> {
    let mut out = uvarint(bytes.len() as u64);
    out.extend_from_slice(bytes);
    out
}

pub fn pb_varint(field: u32, n: i64) -> Vec<u8> {
    if n == 0 {
        return Vec::new();
    }
    let mut out = uvarint((field << 3) as u64);
    out.extend_from_slice(&uvarint(n as u64));
    out
}

pub fn pb_uvarint(field: u32, n: u64) -> Vec<u8> {
    if n == 0 {
        return Vec::new();
    }
    let mut out = uvarint((field << 3) as u64);
    out.extend_from_slice(&uvarint(n));
    out
}

pub fn pb_bytes(field: u32, bytes: &[u8]) -> Vec<u8> {
    if bytes.is_empty() {
        return Vec::new();
    }
    let mut out = uvarint(((field << 3) | 2) as u64);
    out.extend_from_slice(&lp(bytes));
    out
}

pub fn pb_msg(field: u32, message: &[u8], always: bool) -> Vec<u8> {
    if message.is_empty() && !always {
        return Vec::new();
    }
    pb_bytes(field, message)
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

pub fn sei_address(compressed_public_key: &[u8; 33]) -> [u8; 20] {
    ripemd160(&sha256(compressed_public_key))
}

pub fn sei_bech32(address: &[u8; 20]) -> String {
    bech32::encode("sei", address.to_base32(), Variant::Bech32).expect("valid bech32")
}

pub fn decode_sei(value: &str) -> Result<[u8; 20], String> {
    let (hrp, data, variant) = bech32::decode(value).map_err(|e| e.to_string())?;
    if hrp != "sei" || variant != Variant::Bech32 {
        return Err("invalid sei address".to_owned());
    }
    let bytes = Vec::<u8>::from_base32(&data).map_err(|e| e.to_string())?;
    bytes
        .try_into()
        .map_err(|_| "wrong address length".to_owned())
}

pub fn validator_address(public_key: &[u8; 32]) -> [u8; 20] {
    sha256(public_key)[..20]
        .try_into()
        .expect("20-byte address")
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
