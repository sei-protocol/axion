//! The EVM chain ID and genesis alloc an autobahn.json sets, read as
//! sei-tendermint reads them.

use std::{error::Error, fmt};

use alloy_primitives::{hex, Address, U256};
use serde_json::Value;
use seth_engine::{
    Env, HookError, NativeCall, NativeOutcome, NativeState, Natives, HISTORY_STORAGE_ADDRESS,
    HISTORY_STORAGE_CODE,
};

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
    let mut file: Value = serde_json::from_slice(autobahn).map_err(ChainIdError::Json)?;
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
    /// The file did not decode as JSON.
    Json(serde_json::Error),
    /// The allocation was present without a nonempty account map.
    InvalidMap,
    /// An allocation key was not a hex-encoded EVM address.
    Address(String),
    /// An account balance was not a hex quantity that fits in 256 bits.
    Balance { address: String, value: Value },
    /// Two allocation keys decoded to the same address.
    Repeated(Address),
    /// An allocation key was a protocol account, which every chain sets up.
    ProtocolAccount(Address),
}

impl fmt::Display for AllocError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json(error) => write!(f, "{error}"),
            Self::InvalidMap => {
                f.write_str("evm_alloc must be an object holding at least one account")
            }
            Self::Address(address) => write!(f, "evm_alloc: bad address {address:?}"),
            Self::Balance { address, value } => {
                write!(f, "evm_alloc: bad balance {value} for {address}")
            }
            Self::Repeated(address) => write!(f, "evm_alloc: {address} is repeated"),
            Self::ProtocolAccount(address) => {
                write!(f, "evm_alloc: {address} is a protocol account")
            }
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
    let mut file: Value = serde_json::from_slice(autobahn)
        .map_err(|error| EvmGenesisError::ChainId(ChainIdError::Json(error)))?;
    let chain_id = take_chain_id(&mut file).map_err(EvmGenesisError::ChainId)?;
    let alloc = Alloc::take_from(&mut file, height).map_err(EvmGenesisError::Alloc)?;
    Ok((chain_id, alloc))
}

/// `evm_alloc`: the wei each account holds at the chain's initial height,
/// where every other account starts with no state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alloc {
    /// The height whose block credits the balances, before its begin-block
    /// work runs.
    pub height: u64,
    /// In ascending address order.
    pub balances: Vec<(Address, U256)>,
}

impl Alloc {
    /// The `evm_alloc` of `autobahn`, credited at `height`, if it sets one.
    pub fn from_autobahn(autobahn: &[u8], height: u64) -> Result<Option<Self>, AllocError> {
        let mut file: Value = serde_json::from_slice(autobahn).map_err(AllocError::Json)?;
        Self::take_from(&mut file, height)
    }

    fn take_from(file: &mut Value, height: u64) -> Result<Option<Self>, AllocError> {
        let Some(alloc) = file.get_mut("evm_alloc") else {
            return Ok(None);
        };
        let Value::Object(alloc) = alloc.take() else {
            return Err(AllocError::InvalidMap);
        };
        if alloc.is_empty() {
            return Err(AllocError::InvalidMap);
        }
        let mut balances = Vec::new();
        for (address, balance) in alloc {
            let Some(parsed) = parse_address(&address) else {
                return Err(AllocError::Address(address));
            };
            if parsed == HISTORY_STORAGE_ADDRESS {
                return Err(AllocError::ProtocolAccount(parsed));
            }
            let Some(amount) = parse_balance(&balance) else {
                return Err(AllocError::Balance {
                    address,
                    value: balance,
                });
            };
            balances.push((parsed, amount));
        }
        balances.sort_unstable_by_key(|(address, _)| *address);
        if let Some(w) = balances.windows(2).find(|w| w[0].0 == w[1].0) {
            return Err(AllocError::Repeated(w[0].0));
        }
        Ok(Some(Self { height, balances }))
    }

    /// The balance the alloc gives `address`, if it lists it.
    pub fn balance(&self, address: Address) -> Option<U256> {
        let i = self
            .balances
            .binary_search_by_key(&address, |(a, _)| *a)
            .ok()?;
        Some(self.balances[i].1)
    }

    /// The digest of the alloc: keccak256 of `be64(height)` and each
    /// `address || be256(balance)` in order.
    pub fn digest(&self) -> [u8; 32] {
        let mut buf = self.height.to_be_bytes().to_vec();
        for (address, balance) in &self.balances {
            buf.extend_from_slice(address.as_slice());
            buf.extend_from_slice(&balance.to_be_bytes::<32>());
        }
        alloy_primitives::keccak256(buf).0
    }
}

/// A `0x`-prefixed address of 40 hex digits in either case.
fn parse_address(s: &str) -> Option<Address> {
    let digits = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"))?;
    (digits.len() == 40)
        .then(|| hex::decode_to_array(digits).ok())
        .flatten()
        .map(Address::from)
}

/// A balance as a quoted `0x`-prefixed hex number of at most 256 bits, as
/// go-ethereum's `hexutil.U256` reads it, leading zeros included.
pub(crate) fn parse_balance(v: &Value) -> Option<U256> {
    let digits = v
        .as_str()?
        .strip_prefix("0x")
        .or_else(|| v.as_str()?.strip_prefix("0X"))?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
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

/// `natives`, with the protocol accounts set up and `alloc` credited before
/// their begin-block work at a chain's initial height.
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

    fn run(&self, call: &NativeCall<'_>, state: &mut dyn NativeState) -> NativeOutcome {
        self.natives.run(call, state)
    }

    fn begin_block(&self, env: &Env, state: &mut dyn NativeState) -> Result<(), HookError> {
        if self.protocol_accounts {
            state.set_nonce(HISTORY_STORAGE_ADDRESS, 1);
            state.set_code(HISTORY_STORAGE_ADDRESS, HISTORY_STORAGE_CODE.into());
        }
        for (address, balance) in self.alloc.iter().flat_map(|alloc| &alloc.balances) {
            state.add_balance(*address, *balance);
        }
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
            Err(EvmGenesisError::Alloc(AllocError::InvalidMap))
        ));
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
        let read = |alloc: Value| {
            let file = json!({ "evm_alloc": alloc }).to_string();
            Alloc::from_autobahn(file.as_bytes(), 1)
        };
        let a = address!("00000000000000000000000000000000000000a1");
        let b = address!("00000000000000000000000000000000000000b2");
        let alloc = read(json!({
            "0X00000000000000000000000000000000000000B2": "0X7",
            "0x00000000000000000000000000000000000000a1": "0xde0b6b3a7640000",
        }))
        .unwrap()
        .unwrap();
        let eth = U256::from(1_000_000_000_000_000_000u64);
        assert_eq!(alloc.balances, vec![(a, eth), (b, U256::from(7))]);
        assert_eq!(alloc.balance(b), Some(U256::from(7)));
        assert_eq!(alloc.balance(Address::ZERO), None);
        assert_eq!(Alloc::from_autobahn(b"{}", 1).unwrap(), None);

        let a = "0x00000000000000000000000000000000000000a1";
        let max = format!("0x{}", "f".repeat(64));
        assert!(read(json!({ a: max })).is_ok());
        let zero = read(json!({ a: "0x0" })).unwrap().unwrap();
        assert_eq!(zero.balance(zero.balances[0].0), Some(U256::ZERO));
        let padded = format!("0x{}1", "0".repeat(70));
        for (balance, want) in [("0x01", 1), ("0x00", 0), ("0X1F", 31), (padded.as_str(), 1)] {
            let alloc = read(json!({ a: balance })).unwrap().unwrap();
            assert_eq!(alloc.balances[0].1, U256::from(want), "{balance}");
        }
        for balance in [
            json!("-0x1"),
            json!(format!("0x1{}", "0".repeat(64))),
            json!(1),
            json!("0x"),
            json!(""),
            json!("1"),
            json!("0xg"),
        ] {
            assert!(read(json!({ a: balance })).is_err(), "{balance}");
        }
        for address in [
            "00000000000000000000000000000000000000a1",
            "0x00000000000000000000000000000000000000a",
            "0x00000000000000000000000000000000000000g1",
        ] {
            assert!(read(json!({ address: "0x1" })).is_err(), "{address}");
        }
        let repeated = json!({ a: "0x1", a.to_uppercase().replace("0X", "0x"): "0x2" });
        assert!(read(repeated).is_err());
        assert!(read(json!({})).is_err());
        assert!(read(json!(null)).is_err());
    }

    #[test]
    fn reports_typed_evm_alloc_errors() {
        let malformed = Alloc::from_autobahn(b"{", 1).unwrap_err();
        assert!(malformed
            .source()
            .is_some_and(|source| source.is::<serde_json::Error>()));

        let invalid = Alloc::from_autobahn(br#"{"evm_alloc":null}"#, 1).unwrap_err();
        assert!(matches!(invalid, AllocError::InvalidMap));
        assert_eq!(
            invalid.to_string(),
            "evm_alloc must be an object holding at least one account"
        );
    }
}
