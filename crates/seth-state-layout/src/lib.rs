//! FlatKV `evm` store key and value layout: the logical keys of this crate
//! and the physical flat-store mapping of chapter 02 §2.7.7, whose entries
//! are the domain of the lattice commitment of chapter 02 §2.7.6.

/// Key prefix for account balances in the FlatKV `evm` store (chapter 02
/// §2.7.7).
pub const BALANCE_PREFIX: u8 = 0x21;
/// Key prefix for account nonces (chapter 02 §2.7.7).
pub const NONCE_PREFIX: u8 = 0x0a;
/// Key prefix for contract code (chapter 02 §2.7.7).
pub const CODE_PREFIX: u8 = 0x07;
/// Key prefix for contract code hashes (chapter 02 §2.7.7).
pub const CODE_HASH_PREFIX: u8 = 0x08;
/// Key prefix for storage slots (chapter 02 §2.7.7).
pub const STORAGE_PREFIX: u8 = 0x03;

fn account_key(prefix: u8, addr: &[u8; 20]) -> [u8; 21] {
    let mut key = [0u8; 21];
    key[0] = prefix;
    key[1..].copy_from_slice(addr);
    key
}

/// `evm` store key of `addr`'s balance: `0x21 || addr` (chapter 02 §2.7.7).
pub fn balance_key(addr: &[u8; 20]) -> [u8; 21] {
    account_key(BALANCE_PREFIX, addr)
}

/// `evm` store key of `addr`'s nonce: `0x0a || addr` (chapter 02 §2.7.7).
pub fn nonce_key(addr: &[u8; 20]) -> [u8; 21] {
    account_key(NONCE_PREFIX, addr)
}

/// `evm` store key of `addr`'s code: `0x07 || addr` (chapter 02 §2.7.7).
pub fn code_key(addr: &[u8; 20]) -> [u8; 21] {
    account_key(CODE_PREFIX, addr)
}

/// `evm` store key of `addr`'s code hash: `0x08 || addr` (chapter 02 §2.7.7).
pub fn code_hash_key(addr: &[u8; 20]) -> [u8; 21] {
    account_key(CODE_HASH_PREFIX, addr)
}

/// `evm` store key of `addr`'s storage `slot`: `0x03 || addr || slot`
/// (chapter 02 §2.7.7).
pub fn storage_key(addr: &[u8; 20], slot: &[u8; 32]) -> [u8; 53] {
    let mut key = [0u8; 53];
    key[0] = STORAGE_PREFIX;
    key[1..21].copy_from_slice(addr);
    key[21..].copy_from_slice(slot);
    key
}

/// The stored balance value: the 32-byte big-endian wei amount, or `None`
/// when `wei` is all zero, in which case the key is deleted (chapter 02
/// §2.7.7).
pub fn balance_value(wei: &[u8; 32]) -> Option<[u8; 32]> {
    if wei.iter().all(|byte| *byte == 0) {
        None
    } else {
        Some(*wei)
    }
}

/// The stored nonce value: `nonce` as 8 big-endian bytes (chapter 02
/// §2.7.7).
pub fn nonce_value(nonce: u64) -> [u8; 8] {
    nonce.to_be_bytes()
}

/// The stored slot value: the 32-byte word, or `None` when `value` is all
/// zero, in which case the key is deleted (chapter 02 §2.7.7).
pub fn storage_value(value: &[u8; 32]) -> Option<[u8; 32]> {
    if value.iter().all(|byte| *byte == 0) {
        None
    } else {
        Some(*value)
    }
}

/// The physical layout of chapter 02 §2.7.7: the flat store's four
/// databases, the physical keys and stored values they hold, and the
/// per-block application of logical writes.
pub mod flat {
    use super::{BALANCE_PREFIX, CODE_HASH_PREFIX, CODE_PREFIX, NONCE_PREFIX, STORAGE_PREFIX};
    use std::collections::BTreeMap;

    /// One of the flat store's four databases (chapter 02 §2.7.7).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub enum Database {
        /// The `account` database: one account row per address.
        Account,
        /// The `code` database.
        Code,
        /// The `storage` database.
        Storage,
        /// The `misc` database.
        Misc,
    }

    /// The database's name as it appears in the specification and vectors.
    pub fn database_name(database: Database) -> &'static str {
        match database {
            Database::Account => "account",
            Database::Code => "code",
            Database::Storage => "storage",
            Database::Misc => "misc",
        }
    }

    /// The kind of a logical `evm` store key (chapter 02 §2.7.7).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub enum Kind {
        /// `0x0a || addr` (nonce, 8 bytes big-endian).
        Nonce,
        /// `0x08 || addr` (code hash, 32 bytes).
        CodeHash,
        /// `0x21 || addr` (balance, 32 bytes big-endian).
        Balance,
        /// `0x07 || addr` (code).
        Code,
        /// `0x03 || addr || slot` (storage, 32 bytes).
        Storage,
        /// Any other key, including a typed prefix at a wrong length.
        Misc,
    }

    /// The kind of a logical `evm` store key; a key with a typed prefix but
    /// the wrong length is [`Kind::Misc`] (chapter 02 §2.7.7).
    pub fn kind(key: &[u8]) -> Kind {
        match (key.first(), key.len()) {
            (Some(&NONCE_PREFIX), 21) => Kind::Nonce,
            (Some(&CODE_HASH_PREFIX), 21) => Kind::CodeHash,
            (Some(&BALANCE_PREFIX), 21) => Kind::Balance,
            (Some(&CODE_PREFIX), 21) => Kind::Code,
            (Some(&STORAGE_PREFIX), 53) => Kind::Storage,
            _ => Kind::Misc,
        }
    }

    /// Maps a logical `(store, key)` pair to its physical database and key
    /// (chapter 02 §2.7.7). The three account kinds share one physical key,
    /// `"evm/" || 0x0a || addr`; every key of a store other than `evm` is
    /// misc with physical key `bytes(store) || "/" || k`.
    pub fn physical_key(store: &str, key: &[u8]) -> (Database, Vec<u8>) {
        if store != "evm" {
            return (Database::Misc, [store.as_bytes(), b"/", key].concat());
        }
        let mut physical = b"evm/".to_vec();
        match kind(key) {
            Kind::Nonce | Kind::CodeHash | Kind::Balance => {
                physical.push(NONCE_PREFIX);
                physical.extend_from_slice(&key[1..]);
                (Database::Account, physical)
            }
            Kind::Code => {
                physical.extend_from_slice(key);
                (Database::Code, physical)
            }
            Kind::Storage => {
                physical.extend_from_slice(key);
                (Database::Storage, physical)
            }
            Kind::Misc => {
                physical.extend_from_slice(key);
                (Database::Misc, physical)
            }
        }
    }

    /// The value header `0x00 || h` of a block at `height`, `h` as 8 bytes
    /// big-endian (chapter 02 §2.7.7).
    pub fn value_header(height: u64) -> [u8; 9] {
        let mut header = [0u8; 9];
        header[1..].copy_from_slice(&height.to_be_bytes());
        header
    }

    /// The three fields of an account row (chapter 02 §2.7.7).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct AccountRow {
        /// 32-byte big-endian balance in wei.
        pub balance: [u8; 32],
        /// 8-byte big-endian nonce.
        pub nonce: [u8; 8],
        /// 32-byte code hash.
        pub code_hash: [u8; 32],
    }

    impl AccountRow {
        /// Whether all three fields are zero, in which case the row is
        /// deleted rather than stored.
        pub fn is_zero(&self) -> bool {
            self.balance == [0; 32] && self.nonce == [0; 8] && self.code_hash == [0; 32]
        }

        /// The stored row at `height`: `header || balance || nonce ||
        /// code_hash`, truncated to 49 bytes when `code_hash` is all zero.
        /// `None` when the row is all zero.
        pub fn encode(&self, height: u64) -> Option<Vec<u8>> {
            if self.is_zero() {
                return None;
            }
            let mut row = value_header(height).to_vec();
            row.extend_from_slice(&self.balance);
            row.extend_from_slice(&self.nonce);
            if self.code_hash != [0; 32] {
                row.extend_from_slice(&self.code_hash);
            }
            Some(row)
        }

        /// Reads the fields of a stored row; `None` unless `row` is exactly
        /// 49 or 81 bytes (header included).
        pub fn parse(row: &[u8]) -> Option<AccountRow> {
            if row.len() != 49 && row.len() != 81 {
                return None;
            }
            let body = &row[9..];
            let mut parsed = AccountRow {
                balance: body[..32].try_into().expect("32 bytes"),
                nonce: body[32..40].try_into().expect("8 bytes"),
                code_hash: [0; 32],
            };
            if body.len() > 40 {
                parsed.code_hash = body[40..72].try_into().expect("32 bytes");
            }
            Some(parsed)
        }
    }

    /// The stored storage value `header || value`, or `None` when `value`
    /// is all zero, in which case the entry is deleted (chapter 02 §2.7.7).
    pub fn storage_value(height: u64, value: &[u8; 32]) -> Option<Vec<u8>> {
        if *value == [0; 32] {
            return None;
        }
        Some([value_header(height).as_slice(), value].concat())
    }

    /// The stored code value `header || code`, or `None` when `code` is
    /// empty, in which case the entry is deleted (chapter 02 §2.7.7).
    pub fn code_value(height: u64, code: &[u8]) -> Option<Vec<u8>> {
        if code.is_empty() {
            return None;
        }
        Some([value_header(height).as_slice(), code].concat())
    }

    /// The stored misc value `header || value`; an empty `value` stores the
    /// 9-byte header alone (chapter 02 §2.7.7).
    pub fn misc_value(height: u64, value: &[u8]) -> Vec<u8> {
        [value_header(height).as_slice(), value].concat()
    }

    /// A logical write of one state-store key; `value: None` is a delete.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Write {
        /// The logical key.
        pub key: Vec<u8>,
        /// The new value, or `None` to delete.
        pub value: Option<Vec<u8>>,
    }

    /// The physical entries of the flat store: physical key to
    /// `(database, stored value)`.
    pub type Entries = BTreeMap<Vec<u8>, (Database, Vec<u8>)>;

    const ACCOUNT_FIELDS: usize = 3;
    const FIELD_NONCE: usize = 0;
    const FIELD_CODE_HASH: usize = 1;
    const FIELD_BALANCE: usize = 2;

    /// Applies the logical `writes` of one block of `store` at `height` to
    /// `entries` (chapter 02 §2.7.7). Account fields of one address merge
    /// into the account row; fields not written in the block come from the
    /// row stored before it.
    pub fn apply_block(
        entries: &mut Entries,
        store: &str,
        height: u64,
        writes: &[Write],
    ) -> Result<(), String> {
        // Per address, the fields written this block, in nonce, code_hash,
        // balance order; a delete or a zero write stores the zero field.
        let mut account_updates: BTreeMap<[u8; 20], [Option<Vec<u8>>; ACCOUNT_FIELDS]> =
            BTreeMap::new();
        for write in writes {
            let kind = if store == "evm" {
                kind(&write.key)
            } else {
                Kind::Misc
            };
            match kind {
                Kind::Nonce | Kind::CodeHash | Kind::Balance => {
                    let addr: [u8; 20] = write.key[1..].try_into().expect("21-byte key");
                    let update = account_updates.entry(addr).or_default();
                    let (field, len) = match kind {
                        Kind::Nonce => (FIELD_NONCE, 8),
                        Kind::CodeHash => (FIELD_CODE_HASH, 32),
                        _ => (FIELD_BALANCE, 32),
                    };
                    update[field] = Some(match &write.value {
                        Some(value) => value.clone(),
                        None => vec![0; len],
                    });
                }
                Kind::Code => {
                    let (database, pkey) = physical_key(store, &write.key);
                    match write
                        .value
                        .as_deref()
                        .and_then(|code| code_value(height, code))
                    {
                        Some(value) => entries.insert(pkey, (database, value)),
                        None => entries.remove(&pkey),
                    };
                }
                Kind::Storage => {
                    let (database, pkey) = physical_key(store, &write.key);
                    match write.value.as_deref() {
                        Some(value) if *value != [0; 32] => {
                            let slot: &[u8; 32] = value.try_into().map_err(|_| {
                                format!("storage value is not 32 bytes: {} bytes", value.len())
                            })?;
                            entries.insert(
                                pkey,
                                (database, storage_value(height, slot).expect("nonzero")),
                            );
                        }
                        _ => {
                            entries.remove(&pkey);
                        }
                    }
                }
                Kind::Misc => {
                    let (database, pkey) = physical_key(store, &write.key);
                    match &write.value {
                        Some(value) => entries.insert(pkey, (database, misc_value(height, value))),
                        None => entries.remove(&pkey),
                    };
                }
            }
        }
        for (addr, update) in account_updates {
            let mut physical = b"evm/".to_vec();
            physical.push(NONCE_PREFIX);
            physical.extend_from_slice(&addr);
            let mut row = entries
                .get(&physical)
                .map(|(_, stored)| AccountRow::parse(stored).unwrap_or_default())
                .unwrap_or_default();
            if let Some(nonce) = &update[FIELD_NONCE] {
                row.nonce = nonce
                    .clone()
                    .try_into()
                    .map_err(|_| format!("account field with a wrong length for {}", hex(&addr)))?;
            }
            if let Some(code_hash) = &update[FIELD_CODE_HASH] {
                row.code_hash = code_hash
                    .clone()
                    .try_into()
                    .map_err(|_| format!("account field with a wrong length for {}", hex(&addr)))?;
            }
            if let Some(balance) = &update[FIELD_BALANCE] {
                row.balance = balance
                    .clone()
                    .try_into()
                    .map_err(|_| format!("account field with a wrong length for {}", hex(&addr)))?;
            }
            match row.encode(height) {
                Some(encoded) => entries.insert(physical, (Database::Account, encoded)),
                None => entries.remove(&physical),
            };
        }
        Ok(())
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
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

    mod flat {
        use crate::flat::*;
        use crate::{balance_key, code_hash_key, code_key, nonce_key, storage_key};

        const ADDR: [u8; 20] = [0xaa; 20];
        const SLOT: [u8; 32] = [0xbb; 32];

        fn write(key: &[u8], value: &[u8]) -> Write {
            Write {
                key: key.to_vec(),
                value: Some(value.to_vec()),
            }
        }

        fn delete(key: &[u8]) -> Write {
            Write {
                key: key.to_vec(),
                value: None,
            }
        }

        #[test]
        fn key_kinds() {
            assert_eq!(kind(&nonce_key(&ADDR)), Kind::Nonce);
            assert_eq!(kind(&code_hash_key(&ADDR)), Kind::CodeHash);
            assert_eq!(kind(&balance_key(&ADDR)), Kind::Balance);
            assert_eq!(kind(&code_key(&ADDR)), Kind::Code);
            assert_eq!(kind(&storage_key(&ADDR, &SLOT)), Kind::Storage);
            // A typed prefix at the wrong length is misc.
            assert_eq!(kind(&[0x0a, 0x01]), Kind::Misc);
            assert_eq!(kind(&[0x21, 0x01, 0x02]), Kind::Misc);
            assert_eq!(kind(&[0x03; 20]), Kind::Misc);
            assert_eq!(kind(&[0x09, 0xaa]), Kind::Misc);
            assert_eq!(kind(&[]), Kind::Misc);
        }

        #[test]
        fn physical_keys() {
            let mut account = b"evm/".to_vec();
            account.push(0x0a);
            account.extend_from_slice(&ADDR);
            for key in [nonce_key(&ADDR), code_hash_key(&ADDR), balance_key(&ADDR)] {
                assert_eq!(
                    physical_key("evm", &key),
                    (Database::Account, account.clone())
                );
            }
            let mut code = b"evm/".to_vec();
            code.extend_from_slice(&code_key(&ADDR));
            assert_eq!(
                physical_key("evm", &code_key(&ADDR)),
                (Database::Code, code)
            );
            let mut storage = b"evm/".to_vec();
            storage.extend_from_slice(&storage_key(&ADDR, &SLOT));
            assert_eq!(
                physical_key("evm", &storage_key(&ADDR, &SLOT)),
                (Database::Storage, storage)
            );
            assert_eq!(
                physical_key("evm", &[0x09, 0xaa]),
                (Database::Misc, b"evm/\x09\xaa".to_vec())
            );
            assert_eq!(
                physical_key("bank", &[0x01, 0x02]),
                (Database::Misc, b"bank/\x01\x02".to_vec())
            );
        }

        #[test]
        fn account_row_encode_parse() {
            let mut balance = [0u8; 32];
            balance[31] = 7;
            let mut code_hash = [0u8; 32];
            code_hash[0] = 0x1c;
            let full = AccountRow {
                balance,
                nonce: 3u64.to_be_bytes(),
                code_hash,
            };
            let encoded = full.encode(2).expect("nonzero row");
            assert_eq!(encoded.len(), 81);
            assert_eq!(&encoded[..9], &value_header(2));
            assert_eq!(AccountRow::parse(&encoded), Some(full));
            let compact = AccountRow {
                balance,
                nonce: 3u64.to_be_bytes(),
                code_hash: [0; 32],
            };
            let encoded = compact.encode(2).expect("nonzero row");
            assert_eq!(encoded.len(), 49);
            assert_eq!(AccountRow::parse(&encoded), Some(compact));
            assert_eq!(AccountRow::parse(&encoded[..48]), None);
            assert_eq!(AccountRow::parse(&[0u8; 50]), None);
            assert_eq!(AccountRow::parse(&[0u8; 80]), None);
            assert_eq!(AccountRow::default().encode(2), None);
            assert!(AccountRow::default().is_zero());
        }

        #[test]
        fn write_then_zero_sequence_ends_empty() {
            let mut entries = Entries::new();
            let mut balance = [0u8; 32];
            balance[31] = 1;
            let mut slot_value = [0u8; 32];
            slot_value[31] = 42;
            apply_block(
                &mut entries,
                "evm",
                1,
                &[
                    write(&nonce_key(&ADDR), &7u64.to_be_bytes()),
                    write(&balance_key(&ADDR), &balance),
                    write(&code_key(&ADDR), &[0x60, 0x80]),
                    write(&storage_key(&ADDR, &SLOT), &slot_value),
                    write(&[0x09, 0xaa], &[5]),
                ],
            )
            .expect("apply");
            // The nonce and balance writes merge into one account row.
            assert_eq!(entries.len(), 4);
            apply_block(
                &mut entries,
                "evm",
                2,
                &[
                    write(&nonce_key(&ADDR), &[0; 8]),
                    write(&balance_key(&ADDR), &[0; 32]),
                    delete(&code_key(&ADDR)),
                    write(&storage_key(&ADDR, &SLOT), &[0; 32]),
                    delete(&[0x09, 0xaa]),
                ],
            )
            .expect("apply");
            assert!(entries.is_empty());
        }

        #[test]
        fn wrong_lengths_error() {
            let mut entries = Entries::new();
            assert!(
                apply_block(&mut entries, "evm", 1, &[write(&nonce_key(&ADDR), &[1])]).is_err()
            );
            let mut bad_slot = vec![0; 53];
            bad_slot[0] = 0x03;
            assert!(apply_block(
                &mut entries,
                "evm",
                1,
                &[write(&storage_key(&ADDR, &SLOT), &[1, 2, 3])]
            )
            .is_err());
            let _ = bad_slot;
        }
    }
}
