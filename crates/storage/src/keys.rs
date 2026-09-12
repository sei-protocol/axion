//! EVM key layout, mirroring sei-chain `sei-db/common/keys/evm.go` and
//! `sei-db/state_db/sc/flatkv/ktype`.
//!
//! Logical keys are `prefix || stripped`; FlatKV stores them under the physical key
//! `"evm/" || prefix || stripped`, and canonicalises the balance and code-hash prefixes onto the
//! account row keyed by the nonce prefix.

pub const ADDRESS_LEN: usize = 20;
pub const SLOT_LEN: usize = 32;

pub const STORAGE_PREFIX: u8 = 0x03;
pub const CODE_PREFIX: u8 = 0x07;
pub const CODE_HASH_PREFIX: u8 = 0x08;
pub const NONCE_PREFIX: u8 = 0x0a;
pub const BALANCE_PREFIX: u8 = 0x21;

/// The module name FlatKV files EVM state under.
pub const EVM_MODULE: &str = "evm";

/// `_meta/version`: the committed block height of a FlatKV database (stored in `misc/`).
pub const META_VERSION_KEY: &[u8] = b"_meta/version";

/// Kinds of EVM key, as `keys.EVMKeyKind`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvmKeyKind {
    Nonce,
    Code,
    CodeHash,
    Storage,
    Balance,
    Misc,
}

impl EvmKeyKind {
    pub fn prefix(self) -> Option<u8> {
        Some(match self {
            EvmKeyKind::Nonce => NONCE_PREFIX,
            EvmKeyKind::Code => CODE_PREFIX,
            EvmKeyKind::CodeHash => CODE_HASH_PREFIX,
            EvmKeyKind::Storage => STORAGE_PREFIX,
            EvmKeyKind::Balance => BALANCE_PREFIX,
            EvmKeyKind::Misc => return None,
        })
    }
}

/// `keys.ParseEVMKey`: splits a logical EVM key into its kind and stripped key. Fixed-prefix keys
/// of the wrong length fall back to [`EvmKeyKind::Misc`] with the whole key.
pub fn parse_evm_key(key: &[u8]) -> (EvmKeyKind, &[u8]) {
    let Some((&p, rest)) = key.split_first() else {
        return (EvmKeyKind::Misc, key);
    };
    let kind = match p {
        NONCE_PREFIX if rest.len() == ADDRESS_LEN => EvmKeyKind::Nonce,
        CODE_HASH_PREFIX if rest.len() == ADDRESS_LEN => EvmKeyKind::CodeHash,
        CODE_PREFIX if rest.len() == ADDRESS_LEN => EvmKeyKind::Code,
        STORAGE_PREFIX if rest.len() == ADDRESS_LEN + SLOT_LEN => EvmKeyKind::Storage,
        BALANCE_PREFIX if rest.len() == ADDRESS_LEN => EvmKeyKind::Balance,
        _ => return (EvmKeyKind::Misc, key),
    };
    (kind, rest)
}

/// `ktype.ModulePhysicalKey`: `module || '/' || key`.
pub fn module_physical_key(module: &str, key: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(module.len() + 1 + key.len());
    out.extend_from_slice(module.as_bytes());
    out.push(b'/');
    out.extend_from_slice(key);
    out
}

/// `ktype.EVMPhysicalKey`: balance and code-hash lookups are served from the account row.
pub fn evm_physical_key(kind: EvmKeyKind, stripped: &[u8]) -> Vec<u8> {
    let kind = match kind {
        EvmKeyKind::CodeHash | EvmKeyKind::Balance => EvmKeyKind::Nonce,
        k => k,
    };
    let prefix = kind.prefix().expect("misc keys have no fixed prefix");
    let mut out = Vec::with_capacity(EVM_MODULE.len() + 2 + stripped.len());
    out.extend_from_slice(EVM_MODULE.as_bytes());
    out.push(b'/');
    out.push(prefix);
    out.extend_from_slice(stripped);
    out
}

/// Physical account row key for `addr`.
pub fn account_key(addr: &[u8; ADDRESS_LEN]) -> Vec<u8> {
    evm_physical_key(EvmKeyKind::Nonce, addr)
}

/// Physical code row key for `addr`.
pub fn code_key(addr: &[u8; ADDRESS_LEN]) -> Vec<u8> {
    evm_physical_key(EvmKeyKind::Code, addr)
}

/// Physical storage row key for `addr || slot`.
pub fn storage_key(addr: &[u8; ADDRESS_LEN], slot: &[u8; SLOT_LEN]) -> Vec<u8> {
    let mut stripped = [0u8; ADDRESS_LEN + SLOT_LEN];
    stripped[..ADDRESS_LEN].copy_from_slice(addr);
    stripped[ADDRESS_LEN..].copy_from_slice(slot);
    evm_physical_key(EvmKeyKind::Storage, &stripped)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn physical_keys_match_go_layout() {
        let addr = [0x11u8; 20];
        let k = account_key(&addr);
        assert_eq!(&k[..5], b"evm/\x0a");
        assert_eq!(&k[5..], &addr);
        assert_eq!(code_key(&addr)[4], CODE_PREFIX);
        let s = storage_key(&addr, &[0x22; 32]);
        assert_eq!(s.len(), 4 + 1 + 52);
        assert_eq!(s[4], STORAGE_PREFIX);
        // balance / codeHash canonicalise onto the account row
        assert_eq!(evm_physical_key(EvmKeyKind::Balance, &addr), k);
        assert_eq!(evm_physical_key(EvmKeyKind::CodeHash, &addr), k);
    }

    #[test]
    fn parse_falls_back_to_misc_on_bad_length() {
        let mut key = vec![NONCE_PREFIX];
        key.extend_from_slice(&[0u8; 19]);
        assert_eq!(parse_evm_key(&key).0, EvmKeyKind::Misc);
        key.push(0);
        assert_eq!(parse_evm_key(&key), (EvmKeyKind::Nonce, &key[1..]));
        let mut st = vec![STORAGE_PREFIX];
        st.extend_from_slice(&[0u8; 52]);
        assert_eq!(parse_evm_key(&st).0, EvmKeyKind::Storage);
    }
}
