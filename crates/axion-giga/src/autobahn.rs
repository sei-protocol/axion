//! The EVM chain ID and genesis alloc an autobahn.json sets, read as
//! sei-tendermint reads them.

use std::{collections::BTreeMap, error::Error, fmt};

use crate::autobahn_json::{self, Document};
use crate::autobahn_params::names;
use alloy_primitives::{hex, keccak256, Address, Bytes, U256};
use axion_engine::{
    Env, HookError, NativeCall, NativeOutcome, NativeState, Natives, HISTORY_STORAGE_ADDRESS,
    HISTORY_STORAGE_CODE,
};
use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, Visitor};
use serde::Deserialize;
use serde_json::Value;

/// The reason an `autobahn.json` did not yield a valid EVM chain ID.
#[derive(Debug)]
pub enum ChainIdError {
    /// The file did not decode as JSON.
    Json(serde_json::Error),
    /// The chain ID was absent or null.
    Missing,
    /// The chain ID was present but was not a positive integer.
    Invalid(Value),
}

impl fmt::Display for ChainIdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json(error) => write!(f, "{error}"),
            Self::Missing => f.write_str("evm_chain_id must be set"),
            Self::Invalid(id) => write!(f, "evm_chain_id must be a positive integer, got {id}"),
        }
    }
}

impl Error for ChainIdError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Json(error) => Some(error),
            Self::Missing | Self::Invalid(_) => None,
        }
    }
}

/// Reads the positive integer `evm_chain_id` required by every network.
pub fn evm_chain_id(autobahn: &[u8]) -> Result<u64, ChainIdError> {
    let doc = autobahn_json::read(autobahn).map_err(ChainIdError::Json)?;
    chain_id(&doc)
}

fn chain_id(doc: &Document) -> Result<u64, ChainIdError> {
    let mut file: Value = serde_json::from_str(&doc.text).map_err(ChainIdError::Json)?;
    take_chain_id(&mut file)
}

fn take_chain_id(file: &mut Value) -> Result<u64, ChainIdError> {
    match file.get_mut("evm_chain_id") {
        None | Some(Value::Null) => Err(ChainIdError::Missing),
        Some(id) => id
            .as_u64()
            .filter(|&id| id > 0)
            .ok_or_else(|| ChainIdError::Invalid(id.take())),
    }
}

/// Why an `evm_alloc` could not be read.
#[derive(Debug)]
pub enum AllocError {
    /// The file or the allocation did not decode.
    Json(serde_json::Error),
    /// No account had a balance.
    NoBalance,
    /// An allocation key was a protocol account, which every chain sets up.
    ProtocolAccount(Address),
    /// The balances in the allocation sum to `2^256` wei or more.
    BalanceOverflow,
}

impl fmt::Display for AllocError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json(error) => write!(f, "evm_alloc: {error}"),
            Self::NoBalance => f.write_str("evm_alloc funds no account"),
            Self::ProtocolAccount(address) => {
                write!(f, "evm_alloc: {address} is a protocol account")
            }
            Self::BalanceOverflow => f.write_str("evm_alloc balances sum to at least 2^256 wei"),
        }
    }
}

impl Error for AllocError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Json(error) => Some(error),
            _ => None,
        }
    }
}

/// The reason an `autobahn.json` did not yield EVM genesis settings.
#[derive(Debug)]
pub enum EvmGenesisError {
    /// The chain ID or the JSON containing it was invalid.
    ChainId(ChainIdError),
    /// The optional account allocation was invalid.
    Alloc(AllocError),
}

impl fmt::Display for EvmGenesisError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ChainId(error) => error.fmt(f),
            Self::Alloc(error) => error.fmt(f),
        }
    }
}

impl Error for EvmGenesisError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::ChainId(error) => Some(error),
            Self::Alloc(error) => Some(error),
        }
    }
}

/// Reads the required EVM chain ID and optional account allocation from the same JSON document.
pub fn evm_genesis(autobahn: &[u8], height: u64) -> Result<(u64, Option<Alloc>), EvmGenesisError> {
    let doc = autobahn_json::read(autobahn)
        .map_err(|error| EvmGenesisError::ChainId(ChainIdError::Json(error)))?;
    let chain_id = chain_id(&doc).map_err(EvmGenesisError::ChainId)?;
    let alloc = Alloc::from_document(doc, height).map_err(EvmGenesisError::Alloc)?;
    Ok((chain_id, alloc))
}

/// An `evm_alloc` account: what it holds at the chain's initial height.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Account {
    /// `None` credits nothing.
    pub balance: Option<U256>,
    pub nonce: u64,
    pub code: Bytes,
    /// In ascending slot order.
    pub storage: Vec<(U256, U256)>,
}

impl Account {
    fn balance_only(&self) -> bool {
        self.balance.is_some() && self.nonce == 0 && self.code.is_empty() && self.storage.is_empty()
    }
}

/// `evm_alloc`: the accounts set up at the chain's initial height, where
/// every other account starts with no state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alloc {
    /// The height whose block sets up the accounts, before its begin-block
    /// work runs.
    pub height: u64,
    /// In ascending address order.
    pub accounts: Vec<(Address, Account)>,
}

impl Alloc {
    /// An alloc that credits each of `balances` and sets nothing else.
    pub fn from_balances(height: u64, balances: impl IntoIterator<Item = (Address, U256)>) -> Self {
        let accounts: BTreeMap<_, _> = balances
            .into_iter()
            .map(|(a, b)| {
                (
                    a,
                    Account {
                        balance: Some(b),
                        ..Account::default()
                    },
                )
            })
            .collect();
        Self {
            height,
            accounts: accounts.into_iter().collect(),
        }
    }

    /// The `evm_alloc` of `autobahn`, set up at `height`, if it sets one.
    pub fn from_autobahn(autobahn: &[u8], height: u64) -> Result<Option<Self>, AllocError> {
        let doc = autobahn_json::read(autobahn).map_err(AllocError::Json)?;
        Self::from_document(doc, height)
    }

    /// Validates and builds an [`Alloc`] from an address-sorted account map.
    pub fn from_accounts(
        height: u64,
        accounts: BTreeMap<Address, Account>,
    ) -> Result<Self, AllocError> {
        if accounts.contains_key(&HISTORY_STORAGE_ADDRESS) {
            return Err(AllocError::ProtocolAccount(HISTORY_STORAGE_ADDRESS));
        }
        if accounts.values().all(|a| a.balance.is_none()) {
            return Err(AllocError::NoBalance);
        }
        let mut total = U256::ZERO;
        for account in accounts.values() {
            if let Some(balance) = account.balance {
                total = total
                    .checked_add(balance)
                    .ok_or(AllocError::BalanceOverflow)?;
            }
        }
        Ok(Self {
            height,
            accounts: accounts.into_iter().collect(),
        })
    }

    fn from_document(doc: Document, height: u64) -> Result<Option<Self>, AllocError> {
        let Some(accounts) = doc.alloc else {
            return Ok(None);
        };
        Self::from_accounts(height, accounts).map(Some)
    }

    /// The balance the alloc gives `address`, if it lists it with one.
    pub fn balance(&self, address: Address) -> Option<U256> {
        let i = self
            .accounts
            .binary_search_by_key(&address, |(a, _)| *a)
            .ok()?;
        self.accounts[i].1.balance
    }

    /// The value of the genesis alloc row: keccak256 of `be64(height)` and
    /// each `address || be256(balance)` when every account sets a balance
    /// alone, and of the `accounts-v1` encoding of each account otherwise.
    pub fn digest(&self) -> [u8; 32] {
        let balances_only = self.accounts.iter().all(|(_, a)| a.balance_only());
        let mut buf = Vec::new();
        if !balances_only {
            buf.extend_from_slice(b"accounts-v1");
        }
        buf.extend_from_slice(&self.height.to_be_bytes());
        for (address, a) in &self.accounts {
            buf.extend_from_slice(address.as_slice());
            if balances_only {
                buf.extend_from_slice(&a.balance.unwrap_or_default().to_be_bytes::<32>());
                continue;
            }
            match a.balance {
                Some(balance) => {
                    buf.push(1);
                    buf.extend_from_slice(&balance.to_be_bytes::<32>());
                }
                None => buf.push(0),
            }
            buf.extend_from_slice(&a.nonce.to_be_bytes());
            buf.extend_from_slice(keccak256(&a.code).as_slice());
            buf.extend_from_slice(&(a.storage.len() as u64).to_be_bytes());
            for (slot, word) in &a.storage {
                buf.extend_from_slice(&slot.to_be_bytes::<32>());
                buf.extend_from_slice(&word.to_be_bytes::<32>());
            }
        }
        keccak256(buf).0
    }
}

/// The `evm_alloc` object, read as Go's `encoding/json` reads a
/// `map[common.Address]EVMGenesisAccount`: a later member replaces an
/// earlier one for the same address.
pub(crate) struct Accounts(pub(crate) BTreeMap<Address, Account>);

impl<'de> Deserialize<'de> for Accounts {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Accounts;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("an object of accounts")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Accounts, A::Error> {
                let mut accounts = BTreeMap::new();
                while let Some(key) = map.next_key::<String>()? {
                    let address = parse_address(&key)
                        .ok_or_else(|| de::Error::custom(format!("bad address {key:?}")))?;
                    let AccountValue(account) = map.next_value()?;
                    accounts.insert(address, account);
                }
                Ok(Accounts(accounts))
            }
        }
        d.deserialize_map(V)
    }
}

/// One account: a balance string, `null` for an account that sets nothing,
/// or an object whose member names fold case and that refuses unknown ones.
struct AccountValue(Account);

impl<'de> Deserialize<'de> for AccountValue {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(AccountValue(Account::default()))
    }
}

impl<'de> Visitor<'de> for AccountValue {
    type Value = AccountValue;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a balance, an account object or null")
    }

    fn visit_str<E: de::Error>(self, s: &str) -> Result<Self, E> {
        let balance = Some(hex_u256(s).ok_or_else(|| E::custom(format!("bad balance {s:?}")))?);
        Ok(AccountValue(Account {
            balance,
            ..Account::default()
        }))
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self, A::Error> {
        let mut account = self.0;
        let mut storage = BTreeMap::new();
        while let Some(key) = map.next_key::<String>()? {
            let bad = |v: &str| de::Error::custom(format!("bad {key} {v:?}"));
            if names(&key, "balance") {
                account.balance = match map.next_value::<Option<String>>()? {
                    Some(s) => Some(hex_u256(&s).ok_or_else(|| bad(&s))?),
                    None => None,
                };
            } else if names(&key, "nonce") {
                let s = map.next_value::<String>()?;
                account.nonce = hex_u64(&s).ok_or_else(|| bad(&s))?;
            } else if names(&key, "code") {
                let s = map.next_value::<String>()?;
                account.code = hex_bytes(&s).ok_or_else(|| bad(&s))?.into();
            } else if names(&key, "storage") {
                map.next_value_seed(Storage(&mut storage))?;
            } else {
                return Err(de::Error::custom(format!("unknown field {key:?}")));
            }
        }
        account.storage = storage.into_iter().collect();
        Ok(AccountValue(account))
    }
}

/// One `storage` member, which adds its slots to those before it as Go
/// decodes into an existing map, or removes them all when `null`.
struct Storage<'a>(&'a mut BTreeMap<U256, U256>);

impl<'de> DeserializeSeed<'de> for Storage<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_option(self)
    }
}

impl<'de> Visitor<'de> for Storage<'_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("an object of storage slots or null")
    }

    fn visit_none<E: de::Error>(self) -> Result<(), E> {
        self.0.clear();
        Ok(())
    }

    fn visit_unit<E: de::Error>(self) -> Result<(), E> {
        self.visit_none()
    }

    fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_map(self)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        while let Some(key) = map.next_key::<String>()? {
            let slot =
                hex_word(&key).ok_or_else(|| de::Error::custom(format!("bad slot {key:?}")))?;
            let value = map.next_value::<String>()?;
            let word =
                hex_word(&value).ok_or_else(|| de::Error::custom(format!("bad word {value:?}")))?;
            self.0.insert(slot, word);
        }
        Ok(())
    }
}

/// The hex digits of a `0x`- or `0X`-prefixed string of hex digits.
fn hex_digits(s: &str) -> Option<&str> {
    let digits = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"))?;
    digits
        .bytes()
        .all(|b| b.is_ascii_hexdigit())
        .then_some(digits)
}

/// A `0x`-prefixed address of 40 hex digits in either case.
pub(crate) fn parse_address(s: &str) -> Option<Address> {
    let digits = hex_digits(s).filter(|d| d.len() == 40)?;
    hex::decode_to_array(digits).ok().map(Address::from)
}

/// A 32-byte word of exactly 64 hex digits, as go-ethereum's `common.Hash`
/// reads it.
fn hex_word(s: &str) -> Option<U256> {
    let digits = hex_digits(s).filter(|d| d.len() == 64)?;
    U256::from_str_radix(digits, 16).ok()
}

/// Bytes of an even number of hex digits, as `hexutil.Bytes` reads them.
fn hex_bytes(s: &str) -> Option<Vec<u8>> {
    hex::decode(hex_digits(s)?).ok()
}

/// A number of at most 16 hex digits with no leading zero, as
/// `hexutil.Uint64` reads it.
fn hex_u64(s: &str) -> Option<u64> {
    let digits = hex_digits(s).filter(|d| !d.is_empty() && d.len() <= 16)?;
    if digits.len() > 1 && digits.starts_with('0') {
        return None;
    }
    u64::from_str_radix(digits, 16).ok()
}

/// A number of at most 256 bits, as `hexutil.U256` reads it, leading zeros
/// included.
pub(crate) fn hex_u256(s: &str) -> Option<U256> {
    let digits = hex_digits(s).filter(|d| !d.is_empty())?;
    let significant = digits.trim_start_matches('0');
    if significant.len() > 64 {
        return None;
    }
    U256::from_str_radix(
        if significant.is_empty() {
            "0"
        } else {
            significant
        },
        16,
    )
    .ok()
}

/// A balance as a quoted hex number, as go-ethereum's `hexutil.U256` reads it.
pub(crate) fn parse_balance(v: &Value) -> Option<U256> {
    hex_u256(v.as_str()?)
}

/// `natives`, with the protocol accounts set up and `alloc` credited before
/// the parent hash is stored at a chain's initial height.
pub struct Genesis<'a> {
    pub protocol_accounts: bool,
    pub alloc: Option<&'a Alloc>,
    pub natives: &'a dyn Natives,
}

impl Natives for Genesis<'_> {
    fn addresses(&self) -> &[Address] {
        self.natives.addresses()
    }

    fn required_gas(&self, address: Address, input: &[u8]) -> u64 {
        self.natives.required_gas(address, input)
    }

    fn max_input(&self, address: Address) -> usize {
        self.natives.max_input(address)
    }

    fn run(&self, call: &NativeCall<'_>, state: &mut dyn NativeState) -> NativeOutcome {
        self.natives.run(call, state)
    }

    fn set_up(&self, env: &Env, state: &mut dyn NativeState) -> Result<(), HookError> {
        if self.protocol_accounts {
            state.set_nonce(HISTORY_STORAGE_ADDRESS, 1);
            state.set_code(HISTORY_STORAGE_ADDRESS, HISTORY_STORAGE_CODE.into());
        }
        for (address, account) in self.alloc.iter().flat_map(|alloc| &alloc.accounts) {
            if let Some(balance) = account.balance.filter(|b| !b.is_zero()) {
                state.add_balance(*address, balance);
            }
            if account.nonce != 0 {
                state.set_nonce(*address, account.nonce);
            }
            if !account.code.is_empty() {
                state.set_code(*address, account.code.clone());
            }
            for (slot, word) in &account.storage {
                state.put_storage(*address, *slot, *word);
            }
        }
        self.natives.set_up(env, state)
    }

    fn begin_block(&self, env: &Env, state: &mut dyn NativeState) -> Result<(), HookError> {
        self.natives.begin_block(env, state)
    }

    fn end_block(&self, env: &Env, state: &mut dyn NativeState) -> Result<(), HookError> {
        self.natives.end_block(env, state)
    }
}

#[cfg(test)]
mod tests {
    use alloy_primitives::address;
    use serde_json::json;

    use super::*;

    #[test]
    fn reads_evm_genesis_with_chain_id_validation_first() {
        let file = br#"{"evm_chain_id":713700,"evm_alloc":{"0x00000000000000000000000000000000000000a1":"0x7"}}"#;
        assert_eq!(
            evm_genesis(file, 9).unwrap(),
            (
                evm_chain_id(file).unwrap(),
                Alloc::from_autobahn(file, 9).unwrap()
            )
        );
        assert!(matches!(
            evm_genesis(br#"{"evm_chain_id":0,"evm_alloc":null}"#, 9),
            Err(EvmGenesisError::ChainId(ChainIdError::Invalid(_)))
        ));
        assert!(matches!(
            evm_genesis(br#"{"evm_chain_id":1,"evm_alloc":null}"#, 9),
            Ok((1, None))
        ));
    }

    #[test]
    fn reads_repeated_and_folded_names_as_go_does() {
        let file =
            br#"{"EVM_CHAIN_ID":7,"evm_alloc":{"0x00000000000000000000000000000000000000a3":"0x1"},
            "evm_alloc":null,"Evm_Alloc":{"0x00000000000000000000000000000000000000A1":"0x2",
            "0x00000000000000000000000000000000000000a2":"0x3"},"evm_chain_id":null}"#;
        let (chain_id, alloc) = evm_genesis(file, 1).unwrap();
        assert_eq!(chain_id, 7);
        let balances: Vec<_> = alloc
            .unwrap()
            .accounts
            .into_iter()
            .map(|(_, a)| a.balance)
            .collect();
        assert_eq!(balances, [Some(U256::from(2)), Some(U256::from(3))]);
        assert!(evm_genesis(br#"{"evm_chain_id":7,"evm_chain_id":"7"}"#, 1).is_err());
    }

    #[test]
    fn reads_evm_chain_id_as_sei_tendermint_does() {
        let read = |file: Value| evm_chain_id(file.to_string().as_bytes()).ok();
        assert_eq!(read(json!({"evm_chain_id": 713_700})), Some(713_700));
        for bad in [
            json!(null),
            json!(0),
            json!(-1),
            json!("713700"),
            json!(1.5),
        ] {
            assert_eq!(read(json!({ "evm_chain_id": bad })), None, "{bad}");
        }
        assert_eq!(read(json!({})), None);
    }

    #[test]
    fn reports_typed_evm_chain_id_errors() {
        let malformed = evm_chain_id(b"{").unwrap_err();
        assert!(malformed
            .source()
            .is_some_and(|source| source.is::<serde_json::Error>()));
        let missing = evm_chain_id(b"{}").unwrap_err();
        assert!(matches!(missing, ChainIdError::Missing));
        assert_eq!(missing.to_string(), "evm_chain_id must be set");
        let invalid = evm_chain_id(br#"{"evm_chain_id":0}"#).unwrap_err();
        assert!(matches!(&invalid, ChainIdError::Invalid(id) if *id == json!(0)));
        assert_eq!(
            invalid.to_string(),
            "evm_chain_id must be a positive integer, got 0"
        );
    }

    #[test]
    fn reads_evm_alloc_as_sei_tendermint_does() {
        let read =
            |alloc: &str| Alloc::from_autobahn(format!(r#"{{"evm_alloc":{alloc}}}"#).as_bytes(), 1);
        let a = address!("00000000000000000000000000000000000000a1");
        let b = address!("00000000000000000000000000000000000000b2");
        let alloc = read(
            r#"{"0X00000000000000000000000000000000000000B2":"0X7",
                "0x00000000000000000000000000000000000000a1":{"Balance":"0x01","nonce":"0x5",
                "code":"0x60ab","ſtorage":{"0x0000000000000000000000000000000000000000000000000000000000000002":
                "0x000000000000000000000000000000000000000000000000000000000000002a"}}}"#,
        )
        .unwrap()
        .unwrap();
        let account = Account {
            balance: Some(U256::from(1)),
            nonce: 5,
            code: vec![0x60, 0xab].into(),
            storage: vec![(U256::from(2), U256::from(42))],
        };
        assert_eq!(
            alloc.accounts,
            vec![
                (a, account),
                (
                    b,
                    Account {
                        balance: Some(U256::from(7)),
                        ..Account::default()
                    }
                )
            ]
        );
        assert_eq!(alloc.balance(b), Some(U256::from(7)));
        assert_eq!(alloc.balance(Address::ZERO), None);
        assert_eq!(Alloc::from_autobahn(b"{}", 1).unwrap(), None);
        assert_eq!(read("null").unwrap(), None);

        let a = "\"0x00000000000000000000000000000000000000a1\"";
        let slot = |n: u8| format!("\"0x{}{n:02x}\"", "00".repeat(31));
        let get = |text: String| read(&text).unwrap().unwrap().accounts[0].1.clone();
        assert_eq!(
            get(format!(
                r#"{{{a}:"0x1",{a}:{{"balance":"0x2","balance":"0x3"}}}}"#
            ))
            .balance,
            Some(U256::from(3))
        );
        let merged = get(format!(
            r#"{{{a}:{{"balance":"0x1","storage":{{{}:{}}},"storage":{{{}:{}}}}}}}"#,
            slot(1),
            slot(9),
            slot(2),
            slot(9)
        ));
        assert_eq!(
            merged.storage,
            vec![
                (U256::from(1), U256::from(9)),
                (U256::from(2), U256::from(9))
            ]
        );
        let cleared = get(format!(
            r#"{{{a}:{{"balance":"0x1","storage":{{{}:{}}},"storage":null}}}}"#,
            slot(1),
            slot(9)
        ));
        assert!(cleared.storage.is_empty());
        for account in [
            r#""0x""#,
            r#""1""#,
            r#"1"#,
            r#"[]"#,
            r#"{"balance":1}"#,
            r#"{"bal":"0x1"}"#,
            r#"{"balance":"0x1","nonce":"0x01"}"#,
            r#"{"balance":"0x1","nonce":null}"#,
            r#"{"balance":"0x1","nonce":"0x10000000000000000"}"#,
            r#"{"balance":"0x1","code":"0x600"}"#,
            r#"{"balance":"0x1","code":"6001"}"#,
            r#"{"balance":"0x1","storage":{"0x1":"0x1"}}"#,
            r#"{"balance":"0x1","storage":[]}"#,
        ] {
            assert!(read(&format!("{{{a}:{account}}}")).is_err(), "{account}");
        }
        assert!(read(&format!("{{{a}:\"0x1{}\"}}", "0".repeat(64))).is_err());
        for address in [
            "00000000000000000000000000000000000000a1",
            "0x00000000000000000000000000000000000000a",
            "0x00000000000000000000000000000000000000g1",
        ] {
            assert!(
                read(&format!(r#"{{"{address}":"0x1"}}"#)).is_err(),
                "{address}"
            );
        }
    }

    #[test]
    fn refuses_an_evm_alloc_seid_refuses() {
        let read = |alloc: &str| {
            Alloc::from_autobahn(format!(r#"{{"evm_alloc":{alloc}}}"#).as_bytes(), 1).unwrap_err()
        };
        let malformed = Alloc::from_autobahn(b"{", 1).unwrap_err();
        assert!(malformed
            .source()
            .is_some_and(|source| source.is::<serde_json::Error>()));
        assert!(matches!(read("{}"), AllocError::NoBalance));
        assert!(matches!(
            read(
                r#"{"0x1000000000000000000000000000000000000001":{"nonce":"0x1"},"0x1000000000000000000000000000000000000002":{"balance":null}}"#
            ),
            AllocError::NoBalance
        ));
        assert!(matches!(
            read(
                r#"{"0x0000F90827F1C53a10cb7A02335B175320002935":{"code":"0x60"},"0x1000000000000000000000000000000000000001":"0x1"}"#
            ),
            AllocError::ProtocolAccount(_)
        ));
        assert!(Alloc::from_autobahn(
            br#"{"evm_alloc":{"0x1000000000000000000000000000000000000001":"0x8000000000000000000000000000000000000000000000000000000000000000","0x1000000000000000000000000000000000000002":"0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"}}"#,
            1,
        )
        .is_ok());
        assert!(matches!(
            read(
                r#"{"0x1000000000000000000000000000000000000001":"0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff","0x1000000000000000000000000000000000000002":"0x1"}"#
            ),
            AllocError::BalanceOverflow
        ));
        assert!(matches!(
            read(
                r#"{"0x1000000000000000000000000000000000000001":"0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff","0x1000000000000000000000000000000000000002":"0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"}"#
            ),
            AllocError::BalanceOverflow
        ));
    }

    #[test]
    fn keeps_the_balance_digest_for_balances_alone() {
        let a = address!("1000000000000000000000000000000000000001");
        let balances = Alloc::from_balances(1, [(a, U256::from(1000))]);
        let mut buf = 1u64.to_be_bytes().to_vec();
        buf.extend_from_slice(a.as_slice());
        buf.extend_from_slice(&U256::from(1000).to_be_bytes::<32>());
        assert_eq!(balances.digest(), keccak256(buf).0);
        let mut nonce = balances.clone();
        nonce.accounts[0].1.nonce = 1;
        assert_ne!(nonce.digest(), balances.digest());
    }
}
