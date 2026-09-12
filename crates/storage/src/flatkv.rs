//! FlatKV snapshot reader.
//!
//! On-disk layout (sei-chain `sei-db/state_db/sc/flatkv/snapshot.go`):
//!
//! ```text
//! flatkv/
//!   current -> snapshot-NNNNNNNNNNNNNNNNNNNN
//!   snapshot-NNNN…/{account,code,storage,misc}/   # one PebbleDB each
//!   working/…                                    # live, do not read
//!   changelog/                                   # WAL, not consulted
//! ```
//!
//! Every sub-database stores its committed height under `_meta/version`; all four must agree.
//! Row encodings follow `sei-db/state_db/sc/flatkv/vtype`.

use std::path::{Path, PathBuf};

use crate::keys::{self, ADDRESS_LEN, SLOT_LEN};
use crate::{Error, KvReader, Result};

const VERSION_LEN: usize = 1;
const BLOCK_HEIGHT_LEN: usize = 8;
const BALANCE_LEN: usize = 32;
const NONCE_LEN: usize = 8;
const CODE_HASH_LEN: usize = 32;

const ACCOUNT_COMPACT_LEN: usize = VERSION_LEN + BLOCK_HEIGHT_LEN + BALANCE_LEN + NONCE_LEN;
const ACCOUNT_FULL_LEN: usize = ACCOUNT_COMPACT_LEN + CODE_HASH_LEN;
const CODE_HEADER_LEN: usize = VERSION_LEN + BLOCK_HEIGHT_LEN;
const STORAGE_LEN: usize = VERSION_LEN + BLOCK_HEIGHT_LEN + SLOT_LEN;

/// `keccak256("")`: the code hash of an existing account without code.
pub const EMPTY_CODE_HASH: [u8; 32] = [
    0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c, 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7, 0x03, 0xc0,
    0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82, 0x27, 0x3b, 0x7b, 0xfa, 0xd8, 0x04, 0x5d, 0x85, 0xa4, 0x70,
];

/// A decoded, non-deleted account row: the logical `balance(32) || nonce(8) || codeHash(32)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AccountData {
    /// Height of the block that last wrote this row.
    pub block_height: u64,
    pub balance: [u8; BALANCE_LEN],
    pub nonce: u64,
    pub code_hash: [u8; CODE_HASH_LEN],
}

impl AccountData {
    /// `vtype.DeserializeAccountData` followed by the `IsDelete` check: returns `None` for a
    /// tombstone row (all logical fields zero).
    pub fn decode(raw: &[u8]) -> Result<Option<Self>> {
        let corrupt = |detail: String| Error::Corrupt {
            what: "account row",
            detail,
        };
        let Some((&version, _)) = raw.split_first() else {
            return Err(corrupt("empty".into()));
        };
        if version != 0 {
            return Err(corrupt(format!("unsupported version {version}")));
        }
        if raw.len() != ACCOUNT_COMPACT_LEN && raw.len() != ACCOUNT_FULL_LEN {
            return Err(corrupt(format!(
                "length {} (want {ACCOUNT_COMPACT_LEN} or {ACCOUNT_FULL_LEN})",
                raw.len()
            )));
        }
        let mut full = [0u8; ACCOUNT_FULL_LEN];
        full[..raw.len()].copy_from_slice(raw);
        let logical = &full[VERSION_LEN + BLOCK_HEIGHT_LEN..];
        if logical.iter().all(|b| *b == 0) {
            return Ok(None);
        }
        let mut off = VERSION_LEN;
        let block_height = u64::from_be_bytes(full[off..off + 8].try_into().unwrap());
        off += BLOCK_HEIGHT_LEN;
        let balance: [u8; 32] = full[off..off + BALANCE_LEN].try_into().unwrap();
        off += BALANCE_LEN;
        let nonce = u64::from_be_bytes(full[off..off + NONCE_LEN].try_into().unwrap());
        off += NONCE_LEN;
        let code_hash: [u8; 32] = full[off..off + CODE_HASH_LEN].try_into().unwrap();
        Ok(Some(Self {
            block_height,
            balance,
            nonce,
            code_hash,
        }))
    }

    /// Balance projected the way `store_read.go::accountFieldValue` does: `None` when zero.
    pub fn balance_present(&self) -> Option<&[u8; 32]> {
        (self.balance != [0; 32]).then_some(&self.balance)
    }

    /// Code hash as `GetCodeHash` reports it: the empty-code hash when the row has none.
    pub fn effective_code_hash(&self) -> [u8; 32] {
        if self.code_hash == [0; 32] {
            EMPTY_CODE_HASH
        } else {
            self.code_hash
        }
    }
}

/// `vtype.DeserializeCodeData` + `IsDelete`: `None` for empty bytecode.
pub fn decode_code(raw: &[u8]) -> Result<Option<Vec<u8>>> {
    let corrupt = |detail: String| Error::Corrupt {
        what: "code row",
        detail,
    };
    let Some((&version, _)) = raw.split_first() else {
        return Err(corrupt("empty".into()));
    };
    if version != 0 {
        return Err(corrupt(format!("unsupported version {version}")));
    }
    if raw.len() < CODE_HEADER_LEN {
        return Err(corrupt(format!("length {} < {CODE_HEADER_LEN}", raw.len())));
    }
    let code = &raw[CODE_HEADER_LEN..];
    Ok((!code.is_empty()).then(|| code.to_vec()))
}

/// `vtype.DeserializeStorageData` + `IsDelete`: `None` for an all-zero value.
pub fn decode_storage(raw: &[u8]) -> Result<Option<[u8; SLOT_LEN]>> {
    let corrupt = |detail: String| Error::Corrupt {
        what: "storage row",
        detail,
    };
    let Some((&version, _)) = raw.split_first() else {
        return Err(corrupt("empty".into()));
    };
    if version != 0 {
        return Err(corrupt(format!("unsupported version {version}")));
    }
    if raw.len() != STORAGE_LEN {
        return Err(corrupt(format!(
            "length {} (want {STORAGE_LEN})",
            raw.len()
        )));
    }
    let value: [u8; SLOT_LEN] = raw[CODE_HEADER_LEN..].try_into().unwrap();
    Ok((value != [0; SLOT_LEN]).then_some(value))
}

fn read_version<K: KvReader>(db: &K, name: &'static str) -> Result<u64> {
    match db.get(keys::META_VERSION_KEY)? {
        None => Ok(0),
        Some(v) if v.len() == 8 => Ok(u64::from_be_bytes(v.try_into().unwrap())),
        Some(v) => Err(Error::Corrupt {
            what: "_meta/version",
            detail: format!("{name}: length {} (want 8)", v.len()),
        }),
    }
}

/// The four sub-databases of one FlatKV snapshot, anchored at a single committed height.
pub struct FlatKv<K: KvReader> {
    account: K,
    code: K,
    storage: K,
    misc: K,
    height: u64,
}

impl<K: KvReader> FlatKv<K> {
    /// Assembles a reader from already-open sub-databases, checking their versions agree.
    pub fn from_parts(account: K, code: K, storage: K, misc: K) -> Result<Self> {
        let height = read_version(&account, "account")?;
        for (db, name) in [(&code, "code"), (&storage, "storage"), (&misc, "misc")] {
            let v = read_version(db, name)?;
            if v != height {
                return Err(Error::Corrupt {
                    what: "_meta/version",
                    detail: format!("{name} at {v} but account at {height}"),
                });
            }
        }
        Ok(Self {
            account,
            code,
            storage,
            misc,
            height,
        })
    }

    /// The committed block height every read is served at.
    pub fn height(&self) -> u64 {
        self.height
    }

    /// The account row for `addr`, or `None` when the account does not exist at this height.
    pub fn account(&self, addr: &[u8; ADDRESS_LEN]) -> Result<Option<AccountData>> {
        match self.account.get(&keys::account_key(addr))? {
            None => Ok(None),
            Some(raw) => AccountData::decode(&raw),
        }
    }

    /// Contract bytecode for `addr`, or `None` when it has none.
    pub fn code(&self, addr: &[u8; ADDRESS_LEN]) -> Result<Option<Vec<u8>>> {
        match self.code.get(&keys::code_key(addr))? {
            None => Ok(None),
            Some(raw) => decode_code(&raw),
        }
    }

    /// The storage slot value, or `None` when unset (which the EVM reads as zero).
    pub fn storage(
        &self,
        addr: &[u8; ADDRESS_LEN],
        slot: &[u8; SLOT_LEN],
    ) -> Result<Option<[u8; SLOT_LEN]>> {
        match self.storage.get(&keys::storage_key(addr, slot))? {
            None => Ok(None),
            Some(raw) => decode_storage(&raw),
        }
    }

    /// Raw lookup in the `misc/` database (non-EVM modules and unrecognised EVM keys).
    pub fn misc(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.misc.get(key)
    }
}

/// Resolves the directory a FlatKV root's `current` link points at.
pub fn current_snapshot_dir(flatkv_root: &Path) -> Result<PathBuf> {
    let current = flatkv_root.join("current");
    let target = std::fs::read_link(&current)?;
    Ok(if target.is_absolute() {
        target
    } else {
        flatkv_root.join(target)
    })
}

/// Parses the height out of a `snapshot-NNNN…` directory name.
pub fn snapshot_dir_height(dir: &Path) -> Option<u64> {
    dir.file_name()?
        .to_str()?
        .strip_prefix("snapshot-")?
        .parse()
        .ok()
}

#[cfg(feature = "pebble")]
impl FlatKv<crate::pebble::PebbleDb> {
    /// Opens the four PebbleDB sub-databases under `snapshot_dir`.
    ///
    /// `snapshot_dir` may be a `snapshot-N` directory or any directory with the same layout (e.g. a
    /// copy of `working/` taken while the node was stopped). Sealed snapshots keep a stale pebble
    /// `LOCK`, so the lock is ignored.
    pub fn open(snapshot_dir: &Path) -> Result<Self> {
        use crate::pebble::PebbleDb;
        let open = |sub: &str| PebbleDb::open(&snapshot_dir.join(sub), true);
        Self::from_parts(
            open("account")?,
            open("code")?,
            open("storage")?,
            open("misc")?,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MemKv;

    fn account_row(
        height: u64,
        balance: [u8; 32],
        nonce: u64,
        code_hash: Option<[u8; 32]>,
    ) -> Vec<u8> {
        let mut v = vec![0u8];
        v.extend_from_slice(&height.to_be_bytes());
        v.extend_from_slice(&balance);
        v.extend_from_slice(&nonce.to_be_bytes());
        if let Some(h) = code_hash {
            v.extend_from_slice(&h);
        }
        v
    }

    #[test]
    fn decodes_full_and_compact_rows() {
        let mut bal = [0u8; 32];
        bal[31] = 5;
        let compact = AccountData::decode(&account_row(3, bal, 7, None))
            .unwrap()
            .unwrap();
        assert_eq!(compact.nonce, 7);
        assert_eq!(compact.block_height, 3);
        assert_eq!(compact.code_hash, [0; 32]);
        assert_eq!(compact.effective_code_hash(), EMPTY_CODE_HASH);
        let full = AccountData::decode(&account_row(3, bal, 7, Some([9; 32])))
            .unwrap()
            .unwrap();
        assert_eq!(full.code_hash, [9; 32]);
        assert_eq!(full.balance_present(), Some(&bal));
    }

    #[test]
    fn tombstone_and_zero_fields() {
        assert!(AccountData::decode(&account_row(1, [0; 32], 0, None))
            .unwrap()
            .is_none());
        // nonce-only row exists, balance reports absent
        let a = AccountData::decode(&account_row(1, [0; 32], 1, None))
            .unwrap()
            .unwrap();
        assert!(a.balance_present().is_none());
        assert!(AccountData::decode(&[1u8; 49]).is_err());
        assert!(AccountData::decode(&[0u8; 50]).is_err());
    }

    #[test]
    fn code_and_storage_presence() {
        let mut code = vec![0u8; 9];
        assert!(decode_code(&code).unwrap().is_none());
        code.push(0x60);
        assert_eq!(decode_code(&code).unwrap().unwrap(), vec![0x60]);
        let mut st = vec![0u8; 41];
        assert!(decode_storage(&st).unwrap().is_none());
        st[40] = 1;
        assert_eq!(decode_storage(&st).unwrap().unwrap()[31], 1);
        assert!(decode_storage(&st[..40]).is_err());
    }

    #[test]
    fn flatkv_reads_through_physical_keys() {
        let mk = |h: u64| {
            let m = MemKv::new();
            m.insert(keys::META_VERSION_KEY, h.to_be_bytes());
            m
        };
        let (account, code, storage, misc) = (mk(42), mk(42), mk(42), mk(42));
        let addr = [0xabu8; 20];
        account.insert(keys::account_key(&addr), account_row(40, [0; 32], 3, None));
        code.insert(keys::code_key(&addr), [vec![0u8; 9], vec![0xfe]].concat());
        let slot = [1u8; 32];
        let mut row = vec![0u8; 41];
        row[40] = 0x2a;
        storage.insert(keys::storage_key(&addr, &slot), row);

        let kv = FlatKv::from_parts(account, code, storage, misc).unwrap();
        assert_eq!(kv.height(), 42);
        assert_eq!(kv.account(&addr).unwrap().unwrap().nonce, 3);
        assert_eq!(kv.code(&addr).unwrap().unwrap(), vec![0xfe]);
        assert_eq!(kv.storage(&addr, &slot).unwrap().unwrap()[31], 0x2a);
        assert!(kv.account(&[0; 20]).unwrap().is_none());

        let bad = FlatKv::from_parts(mk(1), mk(2), mk(1), mk(1));
        assert!(bad.is_err());
    }

    #[test]
    fn snapshot_dir_name_height() {
        assert_eq!(
            snapshot_dir_height(Path::new("/x/snapshot-00000000000000010000")),
            Some(10000)
        );
        assert_eq!(snapshot_dir_height(Path::new("/x/working")), None);
    }
}
