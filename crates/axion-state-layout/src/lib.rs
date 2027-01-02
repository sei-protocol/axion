//! FlatKV `evm` store key and value layout: the logical keys of this crate
//! and the physical flat-store mapping of chapter 02 §2.5, whose entries
//! are the domain of the lattice commitment of chapter 02 §2.5.1.

pub mod registry;
pub mod snapshot;

/// Key prefix for account balances in the FlatKV `evm` store (chapter 02
/// §2.5.2).
pub const BALANCE_PREFIX: u8 = 0x21;
/// Key prefix for account nonces (chapter 02 §2.5).
pub const NONCE_PREFIX: u8 = 0x0a;
/// Key prefix for contract code (chapter 02 §2.5).
pub const CODE_PREFIX: u8 = 0x07;
/// Key prefix for contract code hashes (chapter 02 §2.5).
pub const CODE_HASH_PREFIX: u8 = 0x08;
/// Key prefix for storage slots (chapter 02 §2.5).
pub const STORAGE_PREFIX: u8 = 0x03;

fn account_key(prefix: u8, addr: &[u8; 20]) -> [u8; 21] {
    let mut key = [0u8; 21];
    key[0] = prefix;
    key[1..].copy_from_slice(addr);
    key
}

/// `evm` store key of `addr`'s balance: `0x21 || addr` (chapter 02 §2.5).
pub fn balance_key(addr: &[u8; 20]) -> [u8; 21] {
    account_key(BALANCE_PREFIX, addr)
}

/// `evm` store key of `addr`'s nonce: `0x0a || addr` (chapter 02 §2.5).
pub fn nonce_key(addr: &[u8; 20]) -> [u8; 21] {
    account_key(NONCE_PREFIX, addr)
}

/// `evm` store key of `addr`'s code: `0x07 || addr` (chapter 02 §2.5).
pub fn code_key(addr: &[u8; 20]) -> [u8; 21] {
    account_key(CODE_PREFIX, addr)
}

/// `evm` store key of `addr`'s code hash: `0x08 || addr` (chapter 02 §2.5).
pub fn code_hash_key(addr: &[u8; 20]) -> [u8; 21] {
    account_key(CODE_HASH_PREFIX, addr)
}

/// `evm` store key of `addr`'s storage `slot`: `0x03 || addr || slot`
/// (chapter 02 §2.5).
pub fn storage_key(addr: &[u8; 20], slot: &[u8; 32]) -> [u8; 53] {
    let mut key = [0u8; 53];
    key[0] = STORAGE_PREFIX;
    key[1..21].copy_from_slice(addr);
    key[21..].copy_from_slice(slot);
    key
}

/// The stored balance value: the 32-byte big-endian wei amount, or `None`
/// when `wei` is all zero, in which case the key is deleted (chapter 02
/// §2.5.2).
pub fn balance_value(wei: &[u8; 32]) -> Option<[u8; 32]> {
    if wei.iter().all(|byte| *byte == 0) {
        None
    } else {
        Some(*wei)
    }
}

/// The stored nonce value: `nonce` as 8 big-endian bytes (chapter 02
/// §2.5.2).
pub fn nonce_value(nonce: u64) -> [u8; 8] {
    nonce.to_be_bytes()
}

/// The stored slot value: the 32-byte word, or `None` when `value` is all
/// zero, in which case the key is deleted (chapter 02 §2.5).
pub fn storage_value(value: &[u8; 32]) -> Option<[u8; 32]> {
    if value.iter().all(|byte| *byte == 0) {
        None
    } else {
        Some(*value)
    }
}

/// The physical layout of chapter 02 §2.5: the flat store's four
/// databases, the physical keys and stored values they hold, and the
/// per-block application of logical writes.
pub mod flat {
    use super::{
        code_key, nonce_key, storage_key, BALANCE_PREFIX, CODE_HASH_PREFIX, CODE_PREFIX,
        NONCE_PREFIX, STORAGE_PREFIX,
    };
    use std::collections::BTreeMap;

    const EVM_PREFIX: &[u8; 4] = b"evm/";

    /// One of the flat store's four databases (chapter 02 §2.5).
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

    /// The kind of a logical `evm` store key (chapter 02 §2.5).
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
    /// the wrong length is [`Kind::Misc`] (chapter 02 §2.5).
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
    /// (chapter 02 §2.5). The three account kinds share one physical key,
    /// `"evm/" || 0x0a || addr`; every key of a store other than `evm` is
    /// misc with physical key `bytes(store) || "/" || k`.
    pub fn physical_key(store: &str, key: &[u8]) -> (Database, Vec<u8>) {
        if store != "evm" {
            return (Database::Misc, [store.as_bytes(), b"/", key].concat());
        }
        let mut physical = Vec::with_capacity(EVM_PREFIX.len() + key.len());
        physical.extend_from_slice(EVM_PREFIX);
        physical.extend_from_slice(key);
        let database = match kind(key) {
            Kind::Nonce | Kind::CodeHash | Kind::Balance => {
                physical[EVM_PREFIX.len()] = NONCE_PREFIX;
                Database::Account
            }
            Kind::Code => Database::Code,
            Kind::Storage => Database::Storage,
            Kind::Misc => Database::Misc,
        };
        (database, physical)
    }

    /// The physical account row key for `addr`.
    #[inline]
    pub fn account_row_key(addr: &[u8; 20]) -> [u8; 25] {
        evm_row_key(&nonce_key(addr))
    }

    /// The physical bytecode row key for `addr`.
    #[inline]
    pub fn code_row_key(addr: &[u8; 20]) -> [u8; 25] {
        evm_row_key(&code_key(addr))
    }

    /// The physical storage row key for `slot` at `addr`.
    #[inline]
    pub fn storage_row_key(addr: &[u8; 20], slot: &[u8; 32]) -> [u8; 57] {
        evm_row_key(&storage_key(addr, slot))
    }

    fn evm_row_key<const N: usize>(logical: &[u8]) -> [u8; N] {
        let mut key = [0; N];
        let (prefix, suffix) = key.split_at_mut(EVM_PREFIX.len());
        prefix.copy_from_slice(EVM_PREFIX);
        suffix.copy_from_slice(logical);
        key
    }

    /// The value header `0x00 || h` of a block at `height`, `h` as 8 bytes
    /// big-endian (chapter 02 §2.5).
    pub fn value_header(height: u64) -> [u8; 9] {
        let mut header = [0u8; 9];
        header[1..].copy_from_slice(&height.to_be_bytes());
        header
    }

    /// The three fields of an account row (chapter 02 §2.5).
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
            self.encode_with(height, <[u8]>::to_vec)
        }

        /// Pass the canonical value directly to its destination. Deletions
        /// never invoke the destination.
        #[inline]
        pub fn encode_with<T>(&self, height: u64, store: impl FnOnce(&[u8]) -> T) -> Option<T> {
            if self.is_zero() {
                return None;
            }
            let mut row = [0; 81];
            row[..9].copy_from_slice(&value_header(height));
            row[9..41].copy_from_slice(&self.balance);
            row[41..49].copy_from_slice(&self.nonce);
            if self.code_hash == [0; 32] {
                Some(store(&row[..49]))
            } else {
                row[49..].copy_from_slice(&self.code_hash);
                Some(store(&row))
            }
        }

        /// Reads the fields of a stored row; `None` unless `row` is exactly
        /// 49 or 81 bytes (header included).
        #[inline]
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
    /// is all zero, in which case the entry is deleted (chapter 02 §2.5).
    pub fn storage_value(height: u64, value: &[u8; 32]) -> Option<Vec<u8>> {
        storage_value_with(height, value, <[u8]>::to_vec)
    }

    /// Encode a nonzero storage word into its final owner.
    #[inline]
    pub fn storage_value_with<T>(
        height: u64,
        value: &[u8; 32],
        store: impl FnOnce(&[u8]) -> T,
    ) -> Option<T> {
        if *value == [0; 32] {
            return None;
        }
        let mut row = [0; 41];
        row[..9].copy_from_slice(&value_header(height));
        row[9..].copy_from_slice(value);
        Some(store(&row))
    }

    /// The stored code value `header || code`, or `None` when `code` is
    /// empty, in which case the entry is deleted (chapter 02 §2.5).
    pub fn code_value(height: u64, code: &[u8]) -> Option<Vec<u8>> {
        if code.is_empty() {
            return None;
        }
        Some([value_header(height).as_slice(), code].concat())
    }

    /// The stored misc value `header || value`; an empty `value` stores the
    /// 9-byte header alone (chapter 02 §2.5).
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

    /// The new physical entry of a key, or `None` to remove it.
    pub type Change = (Vec<u8>, Option<(Database, Vec<u8>)>);

    const ZERO: [u8; 32] = [0; 32];

    /// One logical write placed at its physical key.
    #[derive(Debug)]
    pub struct Part<'a> {
        key: Vec<u8>,
        piece: Piece<'a>,
    }

    #[derive(Debug)]
    enum Piece<'a> {
        Field {
            addr: [u8; 20],
            field: usize,
            value: &'a [u8],
        },
        Other {
            kind: Kind,
            database: Database,
            value: Option<&'a [u8]>,
        },
    }

    impl<'a> Part<'a> {
        /// Places a single write into its own update. The caller must ensure
        /// that no other write in the block maps to this physical key.
        pub fn into_update(self) -> Update<'a> {
            Update {
                key: self.key,
                target: self.piece.into_target(),
            }
        }

        /// The physical key the write lands on.
        pub fn key(&self) -> &[u8] {
            &self.key
        }
    }

    /// Places one logical write of `store` at its physical key. A deleted
    /// account field becomes a zero field. A storage value must be 32 bytes.
    pub fn part<'a>(store: &str, write: &'a Write) -> Result<Part<'a>, String> {
        let kind = if store == "evm" {
            kind(&write.key)
        } else {
            Kind::Misc
        };
        let (database, key) = physical_key(store, &write.key);
        let (field, len) = match kind {
            Kind::Nonce => (FIELD_NONCE, 8),
            Kind::CodeHash => (FIELD_CODE_HASH, 32),
            Kind::Balance => (FIELD_BALANCE, 32),
            _ => {
                let value = write.value.as_deref();
                if let (Kind::Storage, Some(value)) = (kind, value) {
                    if value.len() != 32 {
                        return Err(format!(
                            "storage value is not 32 bytes: {} bytes",
                            value.len()
                        ));
                    }
                }
                let piece = Piece::Other {
                    kind,
                    database,
                    value,
                };
                return Ok(Part { key, piece });
            }
        };
        let addr = write.key[1..].try_into().expect("21-byte key");
        let value = write.value.as_deref().unwrap_or(&ZERO[..len]);
        let piece = Piece::Field { addr, field, value };
        Ok(Part { key, piece })
    }

    /// The writes of one block to a single physical key: every field written
    /// to one account row, or the last write to any other key.
    #[derive(Debug)]
    pub struct Update<'a> {
        key: Vec<u8>,
        target: Target<'a>,
    }

    #[derive(Debug)]
    enum Target<'a> {
        Account {
            addr: [u8; 20],
            fields: [Option<&'a [u8]>; ACCOUNT_FIELDS],
        },
        Other {
            kind: Kind,
            database: Database,
            value: Option<&'a [u8]>,
        },
    }

    impl<'a> Piece<'a> {
        fn into_target(self) -> Target<'a> {
            match self {
                Piece::Field { addr, field, value } => {
                    let mut fields = [None; ACCOUNT_FIELDS];
                    fields[field] = Some(value);
                    Target::Account { addr, fields }
                }
                Piece::Other {
                    kind,
                    database,
                    value,
                } => Target::Other {
                    kind,
                    database,
                    value,
                },
            }
        }
    }

    /// Merge the two sorted runs produced by a transfer-only EVM diff.
    /// Each address gets one physical key. Unsorted, repeated and other
    /// logical keys must use the general stable grouping path.
    pub fn account_updates(writes: &[Write]) -> Option<Vec<Update<'_>>> {
        const _: () = assert!(NONCE_PREFIX < BALANCE_PREFIX);
        if !writes
            .iter()
            .all(|w| matches!(kind(&w.key), Kind::Nonce | Kind::Balance))
            || !writes.is_sorted_by(|a, b| a.key < b.key)
        {
            return None;
        }
        let split = writes.partition_point(|w| w.key[0] == NONCE_PREFIX);
        let (mut nonces, mut balances) = writes.split_at(split);
        let mut updates = Vec::with_capacity(nonces.len().max(balances.len()));
        while let Some(next) = nonces
            .first()
            .into_iter()
            .chain(balances.first())
            .map(|w| &w.key[1..])
            .min()
        {
            let addr: [u8; 20] = next.try_into().expect("checked account key");
            let mut fields = [None; ACCOUNT_FIELDS];
            if let Some((w, rest)) = nonces.split_first().filter(|(w, _)| w.key[1..] == addr) {
                fields[FIELD_NONCE] = Some(w.value.as_deref().unwrap_or(&ZERO[..8]));
                nonces = rest;
            }
            if let Some((w, rest)) = balances.split_first().filter(|(w, _)| w.key[1..] == addr) {
                fields[FIELD_BALANCE] = Some(w.value.as_deref().unwrap_or(&ZERO));
                balances = rest;
            }
            updates.push(Update {
                key: account_row_key(&addr).to_vec(),
                target: Target::Account { addr, fields },
            });
        }
        Some(updates)
    }

    /// Groups `parts`, sorted by key with equal keys in write order, into
    /// one update per physical key, in key order.
    pub fn group(parts: Vec<Part<'_>>) -> Vec<Update<'_>> {
        let mut updates: Vec<Update> = Vec::new();
        for Part { key, piece } in parts {
            match (updates.last_mut(), piece) {
                (
                    Some(Update {
                        key: last,
                        target: Target::Account { fields, .. },
                    }),
                    Piece::Field { field, value, .. },
                ) if *last == key => fields[field] = Some(value),
                (Some(last), piece) if last.key == key => last.target = piece.into_target(),
                (_, piece) => updates.push(Update {
                    key,
                    target: piece.into_target(),
                }),
            }
        }
        updates
    }

    impl Update<'_> {
        /// The physical key this update changes.
        pub fn key(&self) -> &[u8] {
            &self.key
        }

        /// The change this update makes at `height`. `old` is the key's
        /// stored value before the block; only an account update reads it.
        pub fn into_change(self, height: u64, old: Option<&[u8]>) -> Result<Change, String> {
            let entry = match self.target {
                Target::Account { addr, fields } => {
                    let mut row = old
                        .map(|stored| AccountRow::parse(stored).unwrap_or_default())
                        .unwrap_or_default();
                    let field = |value: Option<&[u8]>, target: &mut [u8]| {
                        if let Some(value) = value {
                            if value.len() != target.len() {
                                return Err(format!(
                                    "account field with a wrong length for {}",
                                    hex(&addr)
                                ));
                            }
                            target.copy_from_slice(value);
                        }
                        Ok(())
                    };
                    field(fields[FIELD_NONCE], &mut row.nonce)?;
                    field(fields[FIELD_CODE_HASH], &mut row.code_hash)?;
                    field(fields[FIELD_BALANCE], &mut row.balance)?;
                    row.encode(height)
                        .map(|encoded| (Database::Account, encoded))
                }
                Target::Other {
                    kind,
                    database,
                    value,
                } => {
                    let stored = match (kind, value) {
                        (_, None) => None,
                        (Kind::Code, Some(code)) => code_value(height, code),
                        (Kind::Storage, Some(value)) if *value == ZERO => None,
                        (Kind::Storage, Some(value)) => {
                            let slot: &[u8; 32] = value.try_into().expect("checked by part");
                            Some(storage_value(height, slot).expect("nonzero"))
                        }
                        (_, Some(value)) => Some(misc_value(height, value)),
                    };
                    stored.map(|stored| (database, stored))
                }
            };
            Ok((self.key, entry))
        }
    }

    /// Stores each change in `entries`, in order.
    pub fn apply_changes(entries: &mut Entries, changes: Vec<Change>) {
        for (key, entry) in changes {
            match entry {
                Some(entry) => entries.insert(key, entry),
                None => entries.remove(&key),
            };
        }
    }

    /// Applies the logical `writes` of one block of `store` at `height` to
    /// `entries` (chapter 02 §2.5). Account fields of one address merge
    /// into the account row; fields not written in the block come from the
    /// row stored before it. On an error `entries` is unchanged.
    pub fn apply_block(
        entries: &mut Entries,
        store: &str,
        height: u64,
        writes: &[Write],
    ) -> Result<(), String> {
        let mut parts = writes
            .iter()
            .map(|write| part(store, write))
            .collect::<Result<Vec<_>, _>>()?;
        parts.sort_by(|left, right| left.key.cmp(&right.key));
        let changes = group(parts)
            .into_iter()
            .map(|update| {
                let old = entries
                    .get(&update.key)
                    .map(|(_, stored)| stored.as_slice());
                update.into_change(height, old)
            })
            .collect::<Result<Vec<_>, _>>()?;
        apply_changes(entries, changes);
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
        fn account_runs_match_stable_physical_grouping() {
            let old = AccountRow {
                nonce: [1; 8],
                balance: [2; 32],
                code_hash: [3; 32],
            }
            .encode(7)
            .unwrap();
            let writes = [
                delete(&nonce_key(&[1; 20])),
                write(&nonce_key(&[3; 20]), &[9; 8]),
                write(&nonce_key(&[4; 20]), &[9; 7]),
                write(&balance_key(&[0; 20]), &[7; 32]),
                delete(&balance_key(&[1; 20])),
                write(&balance_key(&[3; 20]), &[5; 32]),
                delete(&balance_key(&[5; 20])),
            ];
            for i in 0..=writes.len() {
                for j in i..=writes.len() {
                    let slice = &writes[i..j];
                    let mut parts: Vec<_> = slice.iter().map(|w| part("evm", w).unwrap()).collect();
                    parts.sort_by(|a, b| a.key().cmp(b.key()));
                    let merged = account_updates(slice).unwrap();
                    let reference = group(parts);
                    assert_eq!(merged.len(), reference.len());
                    for (actual, expected) in merged.into_iter().zip(reference) {
                        assert_eq!(actual.key(), expected.key());
                        assert_eq!(
                            actual.into_change(8, Some(&old)),
                            expected.into_change(8, Some(&old))
                        );
                    }
                }
            }
            let nonce = || delete(&nonce_key(&ADDR));
            assert!(account_updates(&[nonce(), nonce()]).is_none());
            assert!(account_updates(&[delete(&balance_key(&ADDR)), nonce()]).is_none());
            assert!(account_updates(&[delete(&code_hash_key(&ADDR))]).is_none());
            assert!(account_updates(&[delete(&[])]).is_none());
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
            assert_eq!(account, account_row_key(&ADDR));
            for key in [nonce_key(&ADDR), code_hash_key(&ADDR), balance_key(&ADDR)] {
                assert_eq!(
                    physical_key("evm", &key),
                    (Database::Account, account.clone())
                );
            }
            let mut code = b"evm/".to_vec();
            code.extend_from_slice(&code_key(&ADDR));
            assert_eq!(code, code_row_key(&ADDR));
            assert_eq!(
                physical_key("evm", &code_key(&ADDR)),
                (Database::Code, code)
            );
            let mut storage = b"evm/".to_vec();
            storage.extend_from_slice(&storage_key(&ADDR, &SLOT));
            assert_eq!(storage, storage_row_key(&ADDR, &SLOT));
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
        fn direct_encoding_has_canonical_bytes_and_skips_deletions() {
            let height = 0x0102_0304_0506_0708;
            let header = [0, 1, 2, 3, 4, 5, 6, 7, 8];
            let mut account = AccountRow::default();
            let unexpected = |_: &[u8]| panic!("deletion must skip the writer");
            assert!(account.encode_with(height, unexpected).is_none());
            assert!(storage_value_with(height, &[0; 32], unexpected).is_none());
            let mut expected = header.to_vec();
            expected.extend_from_slice(&SLOT);
            assert_eq!(
                storage_value_with(height, &SLOT, <[u8]>::to_vec).unwrap(),
                expected
            );
            account.balance = SLOT;
            account.nonce = [0x55; 8];
            expected.extend_from_slice(&account.nonce);
            assert_eq!(
                account.encode_with(height, <[u8]>::to_vec).unwrap(),
                expected
            );
            account.code_hash = [0xee; 32];
            expected.extend_from_slice(&account.code_hash);
            assert_eq!(
                account.encode_with(height, <[u8]>::to_vec).unwrap(),
                expected
            );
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
        fn repeated_writes_keep_the_last() {
            let mut entries = Entries::new();
            apply_block(
                &mut entries,
                "evm",
                1,
                &[
                    write(&nonce_key(&ADDR), &1u64.to_be_bytes()),
                    write(&storage_key(&ADDR, &SLOT), &[1; 32]),
                    write(&balance_key(&ADDR), &[2; 32]),
                    write(&storage_key(&ADDR, &SLOT), &[3; 32]),
                    write(&nonce_key(&ADDR), &4u64.to_be_bytes()),
                ],
            )
            .expect("apply");
            let row = AccountRow {
                balance: [2; 32],
                nonce: 4u64.to_be_bytes(),
                code_hash: [0; 32],
            };
            let (_, account) = physical_key("evm", &nonce_key(&ADDR));
            let (_, slot) = physical_key("evm", &storage_key(&ADDR, &SLOT));
            assert_eq!(entries.len(), 2);
            assert_eq!(entries[&account].1, row.encode(1).expect("nonzero"));
            assert_eq!(
                entries[&slot].1,
                storage_value(1, &[3; 32]).expect("nonzero")
            );
        }

        #[test]
        fn wrong_lengths_error() {
            let mut entries = Entries::new();
            assert!(
                apply_block(&mut entries, "evm", 1, &[write(&nonce_key(&ADDR), &[1])]).is_err()
            );
            assert!(apply_block(
                &mut entries,
                "evm",
                1,
                &[write(&storage_key(&ADDR, &SLOT), &[1, 2, 3])]
            )
            .is_err());
            assert!(apply_block(
                &mut entries,
                "evm",
                1,
                &[
                    write(&storage_key(&ADDR, &SLOT), &[1, 2, 3]),
                    write(&storage_key(&ADDR, &SLOT), &[1; 32])
                ]
            )
            .is_err());
            assert!(apply_block(
                &mut entries,
                "evm",
                1,
                &[
                    write(&storage_key(&ADDR, &SLOT), &[1; 32]),
                    write(&nonce_key(&ADDR), &[1])
                ]
            )
            .is_err());
            assert!(entries.is_empty());
        }
    }
}
