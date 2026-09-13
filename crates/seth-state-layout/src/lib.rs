//! FlatKV `evm` store key and value layout. This layout is the domain of the
//! lattice commitment of chapter 02, Lattice state commitment (pending): a
//! parallel specs PR is pinning it, and this crate follows that PR, not
//! sei-chain.

/// Key prefix for account balances in the FlatKV `evm` store (chapter 02,
/// Lattice state commitment (pending)).
pub const BALANCE_PREFIX: u8 = 0x21;
/// Key prefix for account nonces (chapter 02, Lattice state commitment
/// (pending)).
pub const NONCE_PREFIX: u8 = 0x0a;
/// Key prefix for contract code (chapter 02, Lattice state commitment
/// (pending)).
pub const CODE_PREFIX: u8 = 0x07;
/// Key prefix for contract code hashes (chapter 02, Lattice state commitment
/// (pending)).
pub const CODE_HASH_PREFIX: u8 = 0x08;
/// Key prefix for storage slots (chapter 02, Lattice state commitment
/// (pending)).
pub const STORAGE_PREFIX: u8 = 0x03;

fn account_key(prefix: u8, addr: &[u8; 20]) -> [u8; 21] {
    let mut key = [0u8; 21];
    key[0] = prefix;
    key[1..].copy_from_slice(addr);
    key
}

/// `evm` store key of `addr`'s balance: `0x21 || addr` (chapter 02, Lattice
/// state commitment (pending)).
pub fn balance_key(addr: &[u8; 20]) -> [u8; 21] {
    account_key(BALANCE_PREFIX, addr)
}

/// `evm` store key of `addr`'s nonce: `0x0a || addr` (chapter 02, Lattice
/// state commitment (pending)).
pub fn nonce_key(addr: &[u8; 20]) -> [u8; 21] {
    account_key(NONCE_PREFIX, addr)
}

/// `evm` store key of `addr`'s code: `0x07 || addr` (chapter 02, Lattice
/// state commitment (pending)).
pub fn code_key(addr: &[u8; 20]) -> [u8; 21] {
    account_key(CODE_PREFIX, addr)
}

/// `evm` store key of `addr`'s code hash: `0x08 || addr` (chapter 02, Lattice
/// state commitment (pending)).
pub fn code_hash_key(addr: &[u8; 20]) -> [u8; 21] {
    account_key(CODE_HASH_PREFIX, addr)
}

/// `evm` store key of `addr`'s storage `slot`: `0x03 || addr || slot`
/// (chapter 02, Lattice state commitment (pending)).
pub fn storage_key(addr: &[u8; 20], slot: &[u8; 32]) -> [u8; 53] {
    let mut key = [0u8; 53];
    key[0] = STORAGE_PREFIX;
    key[1..21].copy_from_slice(addr);
    key[21..].copy_from_slice(slot);
    key
}

/// The stored balance value: the 32-byte big-endian wei amount, or `None`
/// when `wei` is all zero, in which case the key is deleted (chapter 02,
/// Lattice state commitment (pending)).
pub fn balance_value(wei: &[u8; 32]) -> Option<[u8; 32]> {
    if wei.iter().all(|byte| *byte == 0) {
        None
    } else {
        Some(*wei)
    }
}

/// The stored nonce value: `nonce` as 8 big-endian bytes (chapter 02,
/// Lattice state commitment (pending)).
pub fn nonce_value(nonce: u64) -> [u8; 8] {
    nonce.to_be_bytes()
}

/// The stored slot value: the 32-byte word, or `None` when `value` is all
/// zero, in which case the key is deleted (chapter 02, Lattice state
/// commitment (pending)).
pub fn storage_value(value: &[u8; 32]) -> Option<[u8; 32]> {
    if value.iter().all(|byte| *byte == 0) {
        None
    } else {
        Some(*value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ADDR: [u8; 20] = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        0x00, 0x01, 0x02, 0x03, 0x04,
    ];

    #[test]
    fn account_keys() {
        for (key, prefix) in [
            (balance_key(&ADDR), BALANCE_PREFIX),
            (nonce_key(&ADDR), NONCE_PREFIX),
            (code_key(&ADDR), CODE_PREFIX),
            (code_hash_key(&ADDR), CODE_HASH_PREFIX),
        ] {
            assert_eq!(key[0], prefix);
            assert_eq!(&key[1..], &ADDR);
        }
        let mut expected = [0u8; 21];
        expected[0] = 0x21;
        expected[1..].copy_from_slice(&ADDR);
        assert_eq!(balance_key(&ADDR), expected);
    }

    #[test]
    fn storage_key_layout() {
        let slot = [
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 5,
        ];
        let key = storage_key(&ADDR, &slot);
        assert_eq!(key[0], STORAGE_PREFIX);
        assert_eq!(&key[1..21], &ADDR);
        assert_eq!(&key[21..], &slot);
        assert_eq!(key.len(), 53);
    }

    #[test]
    fn zero_balance_deletes() {
        assert_eq!(balance_value(&[0; 32]), None);
        let mut wei = [0u8; 32];
        wei[31] = 1;
        assert_eq!(balance_value(&wei), Some(wei));
    }

    #[test]
    fn zero_slot_deletes() {
        assert_eq!(storage_value(&[0; 32]), None);
        let mut value = [0u8; 32];
        value[0] = 0xff;
        assert_eq!(storage_value(&value), Some(value));
    }

    #[test]
    fn nonce_big_endian() {
        assert_eq!(nonce_value(0x0102), [0, 0, 0, 0, 0, 0, 0x01, 0x02]);
        assert_eq!(
            nonce_value(u64::MAX),
            [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]
        );
    }
}
