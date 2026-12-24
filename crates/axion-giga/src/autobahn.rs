//! Genesis account allocation (`evm_alloc`) and its setup before the first
//! road runs.

use std::{collections::BTreeMap, error::Error, fmt};

use alloy_primitives::{keccak256, Address, Bytes, U256};
use axion_engine::{
    BlockFees, Env, HookError, NativeCall, NativeOutcome, NativeState, Natives,
    HISTORY_STORAGE_ADDRESS, HISTORY_STORAGE_CODE,
};

/// Why an `evm_alloc` could not be validated.
#[derive(Debug)]
pub enum AllocError {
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
            Self::NoBalance => f.write_str("evm_alloc funds no account"),
            Self::ProtocolAccount(address) => {
                write!(f, "evm_alloc: {address} is a protocol account")
            }
            Self::BalanceOverflow => f.write_str("evm_alloc balances sum to at least 2^256 wei"),
        }
    }
}

impl Error for AllocError {}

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

/// `natives`, with the protocol accounts set up and `alloc` credited before
/// the parent hash is stored at a chain's initial height.
pub struct Genesis<'a> {
    pub protocol_accounts: bool,
    /// Enabled throughout the chain's lifetime when tracking lane production.
    pub production: Option<axion_gov::distribution::Production<'a>>,
    pub participation: Option<(
        axion_gov::distribution::Participation,
        axion_gov::distribution::ParticipationRoad,
    )>,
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
        self.natives.begin_block(env, state)?;
        if let Some(production) = &self.production {
            production.record(state, env)?;
        }
        if let Some((params, road)) = &self.participation {
            road.record(state, env, *params)?;
        }
        Ok(())
    }

    fn needs_tip_total(&self) -> bool {
        self.natives.needs_tip_total()
    }

    fn end_block(
        &self,
        env: &Env,
        state: &mut dyn NativeState,
        fees: BlockFees,
    ) -> Result<(), HookError> {
        self.natives.end_block(env, state, fees)
    }
}

#[cfg(test)]
mod tests {
    use alloy_primitives::address;

    use super::*;

    #[test]
    fn validates_from_accounts() {
        let a = address!("1000000000000000000000000000000000000001");
        let b = address!("1000000000000000000000000000000000000002");

        assert!(matches!(
            Alloc::from_accounts(1, BTreeMap::new()),
            Err(AllocError::NoBalance)
        ));
        assert!(matches!(
            Alloc::from_accounts(
                1,
                BTreeMap::from([(
                    a,
                    Account {
                        nonce: 1,
                        ..Account::default()
                    }
                )])
            ),
            Err(AllocError::NoBalance)
        ));
        assert!(matches!(
            Alloc::from_accounts(
                1,
                BTreeMap::from([
                    (
                        HISTORY_STORAGE_ADDRESS,
                        Account {
                            code: vec![0x60].into(),
                            ..Account::default()
                        }
                    ),
                    (
                        a,
                        Account {
                            balance: Some(U256::from(1)),
                            ..Account::default()
                        }
                    )
                ])
            ),
            Err(AllocError::ProtocolAccount(_))
        ));
        assert!(matches!(
            Alloc::from_accounts(
                1,
                BTreeMap::from([
                    (
                        a,
                        Account {
                            balance: Some(U256::MAX),
                            ..Account::default()
                        }
                    ),
                    (
                        b,
                        Account {
                            balance: Some(U256::from(1)),
                            ..Account::default()
                        }
                    )
                ])
            ),
            Err(AllocError::BalanceOverflow)
        ));

        let ok = Alloc::from_accounts(
            1,
            BTreeMap::from([
                (
                    a,
                    Account {
                        balance: Some(U256::from(7)),
                        ..Account::default()
                    },
                ),
                (
                    b,
                    Account {
                        balance: Some(U256::from(9)),
                        ..Account::default()
                    },
                ),
            ]),
        )
        .unwrap();
        assert_eq!(ok.balance(a), Some(U256::from(7)));
        assert_eq!(ok.balance(b), Some(U256::from(9)));
        assert_eq!(ok.balance(Address::ZERO), None);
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
