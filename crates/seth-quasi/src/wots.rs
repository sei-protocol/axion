//! Winternitz one-time signatures with base-256 digits: the paper's QOTS
//! (Sec. 3), which for words of three bytes or more is plain WOTS. Each
//! byte of the word, and of its checksum, has a chain of 255 hash steps; a
//! signature reveals chain `i` at step `digit_i`, and the verifier walks
//! each chain to its end. Raising a word byte moves that chain forward
//! but lowers the checksum, which would need a checksum chain walked
//! backward, so one signature never verifies for a second word.

use crate::hash::{tweak, Address, Use};

const STEPS: u32 = 255;

/// The longest word a one-time key signs: past the statement's length a
/// validator would do better to sign the statement itself.
pub const MAX_WORD: usize = crate::STATEMENT_LEN;

/// The checksum of a word of `len` bytes is at most `255 * len`.
const fn checksum_chains(len: usize) -> usize {
    if len <= 1 {
        1
    } else {
        2
    }
}

/// The number of chains, and so of hash values in a signature, for a word
/// of `len` bytes.
pub const fn chains(len: usize) -> usize {
    len + checksum_chains(len)
}

fn digits(word: &[u8]) -> Vec<u8> {
    assert!(
        !word.is_empty() && word.len() <= MAX_WORD,
        "a word is 1 to {MAX_WORD} bytes"
    );
    let sum: u32 = word.iter().map(|&b| STEPS - u32::from(b)).sum();
    let mut d = word.to_vec();
    if checksum_chains(word.len()) == 2 {
        d.push((sum >> 8) as u8);
    }
    d.push(sum as u8);
    d
}

fn walk<const N: usize>(
    mut x: [u8; N],
    public_seed: &[u8; N],
    address: Address,
    chain: u32,
    from: u32,
    to: u32,
) -> [u8; N] {
    for step in from..to {
        x = tweak(public_seed, &address.with(Use::Chain, chain, step), &[&x]);
    }
    x
}

fn start<const N: usize>(
    secret_seed: &[u8; N],
    public_seed: &[u8; N],
    address: Address,
    chain: u32,
) -> [u8; N] {
    tweak(
        public_seed,
        &address.with(Use::Secret, chain, 0),
        &[secret_seed],
    )
}

fn compress<const N: usize>(public_seed: &[u8; N], address: Address, ends: &[[u8; N]]) -> [u8; N] {
    let parts: Vec<&[u8]> = ends.iter().map(|e| e.as_slice()).collect();
    tweak(public_seed, &address.with(Use::Leaf, 0, 0), &parts)
}

/// The Merkle leaf of the one-time key at `address`, for words of `len`
/// bytes: the compression of its chain ends.
pub fn leaf<const N: usize>(
    secret_seed: &[u8; N],
    public_seed: &[u8; N],
    address: Address,
    len: usize,
) -> [u8; N] {
    let ends: Vec<[u8; N]> = (0..chains(len) as u32)
        .map(|i| {
            let x = start(secret_seed, public_seed, address, i);
            walk(x, public_seed, address, i, 0, STEPS)
        })
        .collect();
    compress(public_seed, address, &ends)
}

pub fn sign<const N: usize>(
    secret_seed: &[u8; N],
    public_seed: &[u8; N],
    address: Address,
    word: &[u8],
) -> Vec<[u8; N]> {
    digits(word)
        .into_iter()
        .zip(0u32..)
        .map(|(digit, i)| {
            let x = start(secret_seed, public_seed, address, i);
            walk(x, public_seed, address, i, 0, u32::from(digit))
        })
        .collect()
}

/// The leaf `signature` implies for `word`, or `None` if it has the wrong
/// number of chains. The signature verifies if the leaf is in the tree.
pub fn leaf_from_signature<const N: usize>(
    public_seed: &[u8; N],
    address: Address,
    word: &[u8],
    signature: &[[u8; N]],
) -> Option<[u8; N]> {
    let digits = digits(word);
    if signature.len() != digits.len() {
        return None;
    }
    let ends: Vec<[u8; N]> = digits
        .iter()
        .zip(signature)
        .zip(0u32..)
        .map(|((&digit, &x), i)| walk(x, public_seed, address, i, u32::from(digit), STEPS))
        .collect();
    Some(compress(public_seed, address, &ends))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Kind;

    const SECRET: [u8; 24] = [7; 24];
    const PUBLIC: [u8; 24] = [9; 24];

    #[test]
    fn a_signature_implies_its_leaf_and_only_for_its_word() {
        let address = Address::new(Kind::App, 3).with_leaf(5);
        for word in [&[0u8][..], &[255], &[1, 2, 3], &[0, 255, 17, 200]] {
            let leaf = leaf(&SECRET, &PUBLIC, address, word.len());
            let sig = sign(&SECRET, &PUBLIC, address, word);
            assert_eq!(sig.len(), chains(word.len()));
            assert_eq!(
                leaf_from_signature(&PUBLIC, address, word, &sig),
                Some(leaf)
            );
            let mut other = word.to_vec();
            other[0] ^= 1;
            assert_ne!(
                leaf_from_signature(&PUBLIC, address, &other, &sig),
                Some(leaf)
            );
            let elsewhere = address.with_leaf(6);
            assert_ne!(
                leaf_from_signature(&PUBLIC, elsewhere, word, &sig),
                Some(leaf)
            );
        }
    }

    #[test]
    fn the_checksum_falls_as_a_word_byte_rises() {
        assert_eq!(digits(&[0]), [0, 255]);
        assert_eq!(digits(&[255, 255]), [255, 255, 0, 0]);
        assert_eq!(digits(&[1, 2, 3]), [1, 2, 3, 2, 247]);
    }
}
