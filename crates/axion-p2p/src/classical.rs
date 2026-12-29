//! Committee signatures when only Ed25519 is compiled.
use crate::{ed25519, verify::TAG};

pub const fn enabled() -> bool {
    false
}

pub fn sign_tagged(_epoch: u64, seed: &[u8; 32], tag: &[u8], msg: &[u8]) -> Vec<u8> {
    ed25519::sign(seed, Some(tag), msg).to_vec()
}

pub fn sign(epoch: u64, seed: &[u8; 32], msg: &[u8]) -> Vec<u8> {
    sign_tagged(epoch, seed, TAG, msg)
}

pub fn verify_tagged(
    _epoch: u64,
    validator: &[u8; 32],
    tag: &[u8],
    msg: &[u8],
    sig: &[u8],
) -> bool {
    sig.try_into()
        .is_ok_and(|sig| ed25519::verify(validator, Some(tag), msg, sig))
}

pub fn sign_context(epoch: u64, seed: &[u8; 32], ctx: &[u8], msg: &[u8]) -> Vec<u8> {
    sign_tagged(epoch, seed, ctx, msg)
}

pub fn verify_context(
    epoch: u64,
    validator: &[u8; 32],
    ctx: &[u8],
    msg: &[u8],
    sig: &[u8],
) -> bool {
    verify_tagged(epoch, validator, ctx, msg, sig)
}

pub const fn signature_len(_epoch: u64) -> usize {
    64
}

pub fn verify(epoch: u64, validator: &[u8; 32], msg: &[u8], sig: &[u8]) -> bool {
    verify_tagged(epoch, validator, TAG, msg, sig)
}
