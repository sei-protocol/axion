//! staking's ABI methods, as sei-chain's `staking.go` serves them.

use std::sync::LazyLock;

use alloy_primitives::{keccak256, Address, Bytes, Log, B256, U256};
use seth_engine::{NativeCall, NativeOutcome, NativeState};

use super::delegation::{
    delegate, redelegate, undelegate, validate_unbond_amount, Block, ERR_NO_VALIDATOR_FOUND,
};
use super::storage::{StakingStore, STATUS_UNBONDED};
use super::{ADDRESS, WEI_PER_USEI};
use crate::{abi, params};

const UNKNOWN_METHOD_GAS: u64 = 3_000;
const TRANSACTION_GAS: u64 = 2_000;
const TRANSACTION_BYTE_GAS: u64 = 30;
const NANOS_PER_SECOND: u64 = 1_000_000_000;

const ERR_DELEGATE_CALL: &str = "cannot delegatecall staking";
const ERR_STATIC_CALL: &str = "cannot call staking precompile from staticcall: write protection";
const ERR_NON_PAYABLE: &str = "sending funds to a non-payable function";
const ERR_UNKNOWN_METHOD: &str = "unknown staking method";
const ERR_INVALID_AMOUNT: &str = "amount must be a positive whole number of usei, in wei";
const ERR_NOT_STARTED: &str = "staking starts once an EndBlock has bonded its first validators";
const AUTHZ_UNSUPPORTED: &str = "staking authorizations are not supported";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Method {
    Delegate,
    Redelegate,
    Undelegate,
    /// A V2 method that reverts naming its replacement.
    Retired(&'static str),
}

static METHODS: LazyLock<Vec<([u8; 4], Method)>> = LazyLock::new(|| {
    [
        ("delegate(address)", Method::Delegate),
        ("redelegate(address,address,uint256)", Method::Redelegate),
        ("undelegate(address,uint256)", Method::Undelegate),
        ("delegate(string)", Method::Retired("delegate(string) is not supported; use delegate(address) with the validator's operator address")),
        ("redelegate(string,string,uint256)", Method::Retired("redelegate(string,string,uint256) is not supported; use redelegate(address,address,uint256) with the validators' operator addresses and an amount in wei")),
        ("undelegate(string,uint256)", Method::Retired("undelegate(string,uint256) is not supported; use undelegate(address,uint256) with the validator's operator address and an amount in wei")),
        ("grantStakingAuthorization(address,string[],uint256,int64)", Method::Retired(AUTHZ_UNSUPPORTED)),
        ("delegateWithAuthorization(address,string)", Method::Retired(AUTHZ_UNSUPPORTED)),
        ("redelegateWithAuthorization(address,string,string,uint256)", Method::Retired(AUTHZ_UNSUPPORTED)),
        ("undelegateWithAuthorization(address,string,uint256)", Method::Retired(AUTHZ_UNSUPPORTED)),
        ("revokeStakingAuthorization(address)", Method::Retired(AUTHZ_UNSUPPORTED)),
    ]
    .into_iter()
    .map(|(signature, method)| (abi::selector(signature), method))
    .collect()
});

fn method(input: &[u8]) -> Option<Method> {
    let selector = input.get(..4)?;
    METHODS
        .iter()
        .find(|(s, _)| s.as_slice() == selector)
        .map(|&(_, m)| m)
}

/// The gas a call costs before its storage and logs: V2's per-byte price for
/// a known method, a flat price otherwise.
pub fn required_gas(input: &[u8]) -> u64 {
    match method(input) {
        None => UNKNOWN_METHOD_GAS,
        Some(_) => TRANSACTION_GAS + TRANSACTION_BYTE_GAS * (input.len() as u64 - 4),
    }
}

enum Stop {
    /// A plain error, which fails the call using all its gas.
    Halt(String),
    /// A revert with an `Error(string)` reason.
    Revert(String),
}

fn halt(reason: impl Into<String>) -> Stop {
    Stop::Halt(reason.into())
}

/// Runs a call to the staking contract.
pub fn run(call: &NativeCall<'_>, state: &mut dyn NativeState) -> NativeOutcome {
    match dispatch(call, state) {
        Ok(()) => NativeOutcome::Return(Bytes::from(U256::from(1).to_be_bytes_vec())),
        Err(Stop::Halt(reason)) => NativeOutcome::Halt(reason),
        Err(Stop::Revert(reason)) => NativeOutcome::Revert(abi::revert(&reason).into()),
    }
}

fn dispatch(call: &NativeCall<'_>, state: &mut dyn NativeState) -> Result<(), Stop> {
    if call.delegate_call {
        return Err(halt(ERR_DELEGATE_CALL));
    }
    let method = method(call.input).ok_or_else(|| halt(ERR_UNKNOWN_METHOD))?;
    let arity = match method {
        Method::Retired(reason) => return Err(Stop::Revert(reason.into())),
        Method::Delegate => 1,
        Method::Redelegate => 3,
        Method::Undelegate => 2,
    };
    if call.read_only {
        return Err(halt(ERR_STATIC_CALL));
    }
    let args = words(&call.input[4..], arity)?;
    if method != Method::Delegate && !call.value.is_zero() {
        return Err(halt(ERR_NON_PAYABLE));
    }
    let amount = match method {
        Method::Delegate => call.value,
        _ => args[arity - 1],
    };
    check_amount(amount).map_err(Stop::Revert)?;
    if !params::has_staking(state) {
        return Err(halt(ERR_NOT_STARTED));
    }
    let mut st = StakingStore::new(state);
    if st.last_total_power().is_zero() {
        return Err(halt(ERR_NOT_STARTED));
    }
    let block = Block {
        number: call.env.number,
        now: call.env.timestamp.wrapping_mul(NANOS_PER_SECOND),
    };
    let caller = call.caller;
    match method {
        Method::Delegate => {
            let op = address(args[0]);
            let mut v = st
                .validator(op)
                .ok_or_else(|| halt(format!("{ERR_NO_VALIDATOR_FOUND}: {op}")))?;
            let params = st.params();
            let shares = delegate(
                block,
                &mut st,
                &params,
                caller,
                op,
                &mut v,
                amount,
                STATUS_UNBONDED,
                ADDRESS,
            )
            .map_err(halt)?;
            emit(
                &mut st,
                "Delegate(address,address,uint256,uint256)",
                &[caller, op],
                &[amount, shares],
            );
        }
        Method::Redelegate => {
            let (src, dst) = (address(args[0]), address(args[1]));
            let shares = validate_unbond_amount(&mut st, caller, src, amount).map_err(halt)?;
            let params = st.params();
            let (returned, completion) =
                redelegate(block, &mut st, &params, caller, src, dst, shares).map_err(halt)?;
            emit(
                &mut st,
                "Redelegate(address,address,address,uint256,uint64)",
                &[caller, src, dst],
                &[returned, U256::from(completion)],
            );
        }
        Method::Undelegate => {
            let op = address(args[0]);
            let shares = validate_unbond_amount(&mut st, caller, op, amount).map_err(halt)?;
            let params = st.params();
            let (returned, completion) =
                undelegate(block, &mut st, &params, caller, op, shares).map_err(halt)?;
            emit(
                &mut st,
                "Undelegate(address,address,uint256,uint64)",
                &[caller, op],
                &[returned, U256::from(completion)],
            );
        }
        Method::Retired(_) => unreachable!("retired methods revert above"),
    }
    Ok(())
}

/// The first `n` words of `args`, which geth's ABI decoder reads for static
/// arguments without checking their unused high bytes.
fn words(args: &[u8], n: usize) -> Result<Vec<U256>, Stop> {
    // go-ethereum's abi errors, which sei-chain's unpacking returns.
    if args.is_empty() {
        return Err(halt(
            "abi: attempting to unmarshall an empty string while arguments are expected",
        ));
    }
    if args.len() < 32 * n {
        let require = 32 * (args.len() / 32 + 1);
        return Err(halt(format!(
            "abi: cannot marshal in to go type: length insufficient {} require {require}",
            args.len()
        )));
    }
    Ok(args[..32 * n]
        .as_chunks::<32>()
        .0
        .iter()
        .map(|w| U256::from_be_bytes(*w))
        .collect())
}

fn address(word: U256) -> Address {
    Address::from_word(B256::from(word))
}

fn check_amount(amount: U256) -> Result<(), String> {
    if amount.is_zero() || !(amount % WEI_PER_USEI).is_zero() {
        return Err(format!("{ERR_INVALID_AMOUNT}: {amount}"));
    }
    Ok(())
}

fn emit(st: &mut StakingStore<'_>, event: &str, indexed: &[Address], data: &[U256]) {
    let topics = std::iter::once(keccak256(event))
        .chain(indexed.iter().map(|a| a.into_word()))
        .collect();
    let data: Vec<u8> = data.iter().flat_map(|w| w.to_be_bytes::<32>()).collect();
    st.s.state
        .log(Log::new_unchecked(ADDRESS, topics, data.into()));
}
