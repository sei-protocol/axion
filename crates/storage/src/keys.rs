//! Physical keys of the state tables (`specs/encoding/README.md`, "Physical keys").
//!
//! A logical key is `prefix || stripped`. The physical key is `"evm/" || prefix || stripped`.
//! Balance and code-hash lookups are served from the account row, which is keyed by the nonce
//! prefix.

pub const ADDRESS_LEN: usize = 20;
pub const SLOT_LEN: usize = 32;

pub const STORAGE_PREFIX: u8 = 0x03;
pub const CODE_PREFIX: u8 = 0x07;
pub const CODE_HASH_PREFIX: u8 = 0x08;
pub const NONCE_PREFIX: u8 = 0x0a;
pub const BALANCE_PREFIX: u8 = 0x21;

/// The namespace all state keys are filed under.
pub const EVM_MODULE: &str = "evm";

/// `_meta/version`: the snapshot height of a state table.
pub const META_VERSION_KEY: &[u8] = b"_meta/version";

/// Kinds of state key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StateKeyKind {
    Nonce,
    Code,
    CodeHash,
    Storage,
    Balance,
    Misc,
}

impl StateKeyKind {
    pub fn prefix(self) -> Option<u8> {
        Some(match self {
            StateKeyKind::Nonce => NONCE_PREFIX,
            StateKeyKind::Code => CODE_PREFIX,
            StateKeyKind::CodeHash => CODE_HASH_PREFIX,
            StateKeyKind::Storage => STORAGE_PREFIX,
            StateKeyKind::Balance => BALANCE_PREFIX,
            StateKeyKind::Misc => return None,
        })
    }
}

/// Splits a logical key into its kind and stripped key. Fixed-prefix keys of the wrong length
/// fall back to [`StateKeyKind::Misc`] with the whole key.
pub fn parse_state_key(key: &[u8]) -> (StateKeyKind, &[u8]) {
    let Some((&p, rest)) = key.split_first() else {
        return (StateKeyKind::Misc, key);
    };
    let kind = match p {
        NONCE_PREFIX if rest.len() == ADDRESS_LEN => StateKeyKind::Nonce,
        CODE_HASH_PREFIX if rest.len() == ADDRESS_LEN => StateKeyKind::CodeHash,
        CODE_PREFIX if rest.len() == ADDRESS_LEN => StateKeyKind::Code,
        STORAGE_PREFIX if rest.len() == ADDRESS_LEN + SLOT_LEN => StateKeyKind::Storage,
        BALANCE_PREFIX if rest.len() == ADDRESS_LEN => StateKeyKind::Balance,
        _ => return (StateKeyKind::Misc, key),
    };
    (kind, rest)
}

/// `module || '/' || key`.
pub fn module_physical_key(module: &str, key: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(module.len() + 1 + key.len());
    out.extend_from_slice(module.as_bytes());
    out.push(b'/');
    out.extend_from_slice(key);
    out
}

/// Physical key for a state lookup; balance and code-hash lookups map onto the account row.
pub fn physical_key(kind: StateKeyKind, stripped: &[u8]) -> Vec<u8> {
    let kind = match kind {
        StateKeyKind::CodeHash | StateKeyKind::Balance => StateKeyKind::Nonce,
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
    physical_key(StateKeyKind::Nonce, addr)
}

/// Physical code row key for `addr`.
pub fn code_key(addr: &[u8; ADDRESS_LEN]) -> Vec<u8> {
    physical_key(StateKeyKind::Code, addr)
}

/// Physical storage row key for `addr || slot`.
pub fn storage_key(addr: &[u8; ADDRESS_LEN], slot: &[u8; SLOT_LEN]) -> Vec<u8> {
    let mut stripped = [0u8; ADDRESS_LEN + SLOT_LEN];
    stripped[..ADDRESS_LEN].copy_from_slice(addr);
    stripped[ADDRESS_LEN..].copy_from_slice(slot);
    physical_key(StateKeyKind::Storage, &stripped)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn physical_keys_match_spec() {
        let addr = [0x11u8; 20];
        let k = account_key(&addr);
        assert_eq!(&k[..5], b"evm/\x0a");
        assert_eq!(&k[5..], &addr);
        assert_eq!(code_key(&addr)[4], CODE_PREFIX);
        let s = storage_key(&addr, &[0x22; 32]);
        assert_eq!(s.len(), 4 + 1 + 52);
        assert_eq!(s[4], STORAGE_PREFIX);
        // balance / codeHash canonicalise onto the account row
        assert_eq!(physical_key(StateKeyKind::Balance, &addr), k);
        assert_eq!(physical_key(StateKeyKind::CodeHash, &addr), k);
    }

    #[test]
    fn parse_falls_back_to_misc_on_bad_length() {
        let mut key = vec![NONCE_PREFIX];
        key.extend_from_slice(&[0u8; 19]);
        assert_eq!(parse_state_key(&key).0, StateKeyKind::Misc);
        key.push(0);
        assert_eq!(parse_state_key(&key), (StateKeyKind::Nonce, &key[1..]));
        let mut st = vec![STORAGE_PREFIX];
        st.extend_from_slice(&[0u8; 52]);
        assert_eq!(parse_state_key(&st).0, StateKeyKind::Storage);
    }
}
