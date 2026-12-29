//! staking's ABI methods, as sei-chain's `staking.go` serves them.

use std::sync::LazyLock;

use alloy_primitives::{keccak256, Address, Bytes, Log, B256, I256, U256};
use axion_engine::{NativeCall, NativeOutcome, NativeState};

use super::delegation::{
    check_delegation, check_redelegation, check_redelegation_entries, check_unbonding_entries,
    transfer, validate_unbond_amount, Block, ERR_INVALID_STATUS, ERR_NO_VALIDATOR_FOUND,
    ERR_TINY_REDELEGATION_AMOUNT,
};
use super::query;
use super::staged::{stage, STAGED_DELEGATE, STAGED_REDELEGATE, STAGED_UNDELEGATE};
use super::storage::{
    Commission, Description, StagedOperation, StakingStore, Validator, STATUS_BONDED,
};
use super::validator::{
    check_commission_rates, check_description, check_edit_rate, check_min_self_delegation_raise,
    check_new_validator, create_validator, stage_commission_change, ERR_CREATE_VALIDATOR_DISABLED,
    KEEP_COMMISSION_RATE,
};
use super::{staged_escrow, ADDRESS, WEI_PER_USEI};
use crate::abi::{self, Token};
use crate::params;

const UNKNOWN_METHOD_GAS: u64 = 3_000;
const TRANSACTION_GAS: u64 = 2_000;
const TRANSACTION_BYTE_GAS: u64 = 30;
const QUERY_GAS: u64 = 1_000;
const QUERY_BYTE_GAS: u64 = 3;

const ERR_DELEGATE_CALL: &str = "cannot delegatecall staking";
const ERR_STATIC_CALL: &str = "cannot call staking precompile from staticcall: write protection";
const ERR_NON_PAYABLE: &str = "sending funds to a non-payable function";
const ERR_UNKNOWN_METHOD: &str = "unknown staking method";
const ERR_INVALID_AMOUNT: &str = "amount must be a positive whole number of usei, in wei";
const ERR_NOT_STARTED: &str = "staking starts once an EndBlock has bonded its first validators";
const ERR_BAD_UINT8: &str = "abi: improperly encoded uint8 value";
const AUTHZ_UNSUPPORTED: &str = "staking authorizations are not supported";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Method {
    Delegate,
    Redelegate,
    Undelegate,
    CreateValidator,
    EditValidator,
    Query(Query),
    /// A V2 method that reverts naming its replacement, and whether it is a
    /// view.
    Retired(&'static str, bool),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Query {
    Delegation,
    Validator,
    Validators,
    ValidatorDelegations,
    DelegatorDelegations,
    DelegatorValidator,
    DelegatorValidators,
    UnbondingDelegation,
    StagedOperations,
    Pool,
    Params,
}

/// An argument type a method takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Arg {
    Address,
    Uint8,
    Uint256,
    Bytes,
    Bytes32,
    Description,
}

/// A decoded argument.
pub(super) enum Value {
    Word(U256),
    Bytes(Vec<u8>),
    Description(Description),
}

impl Value {
    pub(super) fn address(&self) -> Address {
        match self {
            Value::Word(w) => Address::from_word(B256::from(*w)),
            _ => Address::ZERO,
        }
    }

    pub(super) fn word(&self) -> U256 {
        match self {
            Value::Word(w) => *w,
            _ => U256::ZERO,
        }
    }

    pub(super) fn bytes(&self) -> &[u8] {
        match self {
            Value::Bytes(b) => b,
            _ => &[],
        }
    }

    fn description(&self) -> Description {
        match self {
            Value::Description(d) => d.clone(),
            _ => Description::default(),
        }
    }
}

static METHODS: LazyLock<Vec<([u8; 4], Method)>> = LazyLock::new(|| {
    use Method::Retired;
    [
        ("delegate(address)", Method::Delegate),
        ("redelegate(address,address,uint256)", Method::Redelegate),
        ("undelegate(address,uint256)", Method::Undelegate),
        ("createValidator(bytes32,(string,string,string,string,string),uint256,uint256,uint256,uint256)", Method::CreateValidator),
        ("editValidator((string,string,string,string,string),uint256,uint256)", Method::EditValidator),
        ("delegation(address,address)", Method::Query(Query::Delegation)),
        ("validator(address)", Method::Query(Query::Validator)),
        ("validators(uint8,bytes)", Method::Query(Query::Validators)),
        ("validatorDelegations(address,bytes)", Method::Query(Query::ValidatorDelegations)),
        ("delegatorDelegations(address,bytes)", Method::Query(Query::DelegatorDelegations)),
        ("delegatorValidator(address,address)", Method::Query(Query::DelegatorValidator)),
        ("delegatorValidators(address,bytes)", Method::Query(Query::DelegatorValidators)),
        ("unbondingDelegation(address,address)", Method::Query(Query::UnbondingDelegation)),
        ("stagedOperations(address,bytes)", Method::Query(Query::StagedOperations)),
        ("pool()", Method::Query(Query::Pool)),
        ("params()", Method::Query(Query::Params)),
        ("delegate(string)", Retired("delegate(string) is not supported; use delegate(address) with the validator's operator address", false)),
        ("redelegate(string,string,uint256)", Retired("redelegate(string,string,uint256) is not supported; use redelegate(address,address,uint256) with the validators' operator addresses and an amount in wei", false)),
        ("undelegate(string,uint256)", Retired("undelegate(string,uint256) is not supported; use undelegate(address,uint256) with the validator's operator address and an amount in wei", false)),
        ("createValidator(string,string,string,string,string,uint256)", Retired("createValidator(string,string,string,string,string,uint256) is not supported; use createValidator(bytes32,(string,string,string,string,string),uint256,uint256,uint256,uint256) with a 32-byte ed25519 consensus key, 1e18-scaled commission rates and a minimum self-delegation in wei", false)),
        ("editValidator(string,string,uint256)", Retired("editValidator(string,string,uint256) is not supported; use editValidator((string,string,string,string,string),uint256,uint256) with a 1e18-scaled commission rate and a minimum self-delegation in wei", false)),
        ("grantStakingAuthorization(address,string[],uint256,int64)", Retired(AUTHZ_UNSUPPORTED, false)),
        ("delegateWithAuthorization(address,string)", Retired(AUTHZ_UNSUPPORTED, false)),
        ("redelegateWithAuthorization(address,string,string,uint256)", Retired(AUTHZ_UNSUPPORTED, false)),
        ("undelegateWithAuthorization(address,string,uint256)", Retired(AUTHZ_UNSUPPORTED, false)),
        ("revokeStakingAuthorization(address)", Retired(AUTHZ_UNSUPPORTED, false)),
        ("delegation(address,string)", Retired("delegation(address,string) is not supported; use delegation(address,address) with the validator's operator address", true)),
        ("validator(string)", Retired("validator(string) is not supported; use validator(address) with the validator's operator address", true)),
        ("validators(string,bytes)", Retired("validators(string,bytes) is not supported; use validators(uint8,bytes) with status 0 for any, 1 for Unbonded, 2 for Unbonding or 3 for Bonded", true)),
        ("validatorDelegations(string,bytes)", Retired("validatorDelegations(string,bytes) is not supported; use validatorDelegations(address,bytes) with the validator's operator address", true)),
        ("unbondingDelegation(address,string)", Retired("unbondingDelegation(address,string) is not supported; use unbondingDelegation(address,address) with the validator's operator address", true)),
        ("delegatorValidator(address,string)", Retired("delegatorValidator(address,string) is not supported; use delegatorValidator(address,address) with the validator's operator address", true)),
        ("historicalInfo(int64)", Retired("historicalInfo(int64) is not supported; staking keeps no historical info", true)),
    ]
    .into_iter()
    .map(|(signature, method)| (abi::selector(signature), method))
    .collect()
});

impl Method {
    fn constant(self) -> bool {
        match self {
            Method::Query(_) => true,
            Method::Retired(_, view) => view,
            _ => false,
        }
    }

    fn args(self) -> &'static [Arg] {
        use Arg::*;
        match self {
            Method::Delegate | Method::Query(Query::Validator) => &[Address],
            Method::Redelegate => &[Address, Address, Uint256],
            Method::Undelegate => &[Address, Uint256],
            Method::CreateValidator => &[Bytes32, Description, Uint256, Uint256, Uint256, Uint256],
            Method::EditValidator => &[Description, Uint256, Uint256],
            Method::Query(Query::Validators) => &[Uint8, Bytes],
            Method::Query(
                Query::Delegation | Query::DelegatorValidator | Query::UnbondingDelegation,
            ) => &[Address, Address],
            Method::Query(
                Query::ValidatorDelegations
                | Query::DelegatorDelegations
                | Query::DelegatorValidators
                | Query::StagedOperations,
            ) => &[Address, Bytes],
            Method::Query(Query::Pool | Query::Params) | Method::Retired(..) => &[],
        }
    }
}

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
    let args = input.len().saturating_sub(4) as u64;
    match method(input) {
        None => UNKNOWN_METHOD_GAS,
        Some(m) if m.constant() => QUERY_GAS + QUERY_BYTE_GAS * args,
        Some(_) => TRANSACTION_GAS + TRANSACTION_BYTE_GAS * args,
    }
}

pub(super) enum Stop {
    /// A plain error, which fails the call using all its gas.
    Halt(String),
    /// A revert with an `Error(string)` reason.
    Revert(String),
}

pub(super) fn halt(reason: impl Into<String>) -> Stop {
    Stop::Halt(reason.into())
}

/// Runs a call to the staking contract.
pub fn run(call: &NativeCall<'_>, state: &mut dyn NativeState) -> NativeOutcome {
    run_with_creation_policy(call, state, false, false, false)
}

pub(crate) fn run_with_creation_policy(
    call: &NativeCall<'_>,
    state: &mut dyn NativeState,
    validator_creation_disabled: bool,
    distribution: bool,
    gov: bool,
) -> NativeOutcome {
    match dispatch(call, state, validator_creation_disabled, distribution, gov) {
        Ok(output) => NativeOutcome::Return(Bytes::from(output)),
        Err(Stop::Halt(reason)) => NativeOutcome::Halt(reason),
        Err(Stop::Revert(reason)) => NativeOutcome::Revert(abi::revert(&reason).into()),
    }
}

fn dispatch(
    call: &NativeCall<'_>,
    state: &mut dyn NativeState,
    validator_creation_disabled: bool,
    distribution: bool,
    gov: bool,
) -> Result<Vec<u8>, Stop> {
    if call.delegate_call || call.call_code {
        return Err(halt(ERR_DELEGATE_CALL));
    }
    let method = method(call.input).ok_or_else(|| halt(ERR_UNKNOWN_METHOD))?;
    if let Method::Retired(reason, _) = method {
        return Err(Stop::Revert(reason.into()));
    }
    if call.read_only && !method.constant() {
        return Err(halt(ERR_STATIC_CALL));
    }
    let args = decode(&call.input[4..], method.args())?;
    if !matches!(method, Method::Delegate | Method::CreateValidator) && !call.value.is_zero() {
        return Err(halt(ERR_NON_PAYABLE));
    }
    check_args(method, call.caller, call.value, &args).map_err(Stop::Revert)?;
    let block = Block {
        number: call.env.number,
        now: call.env.time_nanos,
        gas_limit: call.env.gas_limit,
        epoch: None,
        closing_epoch: None,
    };
    if let Method::Query(q) = method {
        return query::run(&mut StakingStore::new(state), q, &args);
    }
    if !params::has_staking(state) {
        return Err(halt(ERR_NOT_STARTED));
    }
    let mut st = StakingStore::with_hooks(state, distribution, gov);
    if !st.started() {
        return Err(halt(ERR_NOT_STARTED));
    }
    let caller = call.caller;
    match method {
        Method::Delegate => {
            let op = args[0].address();
            let amount = call.value;
            let v = st
                .validator(op)
                .ok_or_else(|| halt(format!("{ERR_NO_VALIDATOR_FOUND}: {op}")))?;
            let epoch = stage_delegation(block, &mut st, caller, op, &v, amount)?;
            emit(
                &mut st,
                DELEGATE_EVENT,
                &[caller, op],
                &[Token::Uint(amount), Token::Uint(U256::from(epoch))],
            );
        }
        Method::CreateValidator => {
            // Read as it stands, not from the copy staking adopts at an
            // epoch's end, so that turning creation off takes effect at once.
            if validator_creation_disabled || !params::create_validator_enabled(st.s.state) {
                return Err(halt(ERR_CREATE_VALIDATOR_DISABLED));
            }
            let pubkey = B256::from(args[0].word());
            let description = args[1].description();
            let commission = Commission {
                rate: args[2].word(),
                max_rate: args[3].word(),
                max_change_rate: args[4].word(),
                update_time: block.now,
            };
            let v = create_validator(
                &mut st,
                caller,
                pubkey,
                args[5].word(),
                &description,
                &commission,
            )
            .map_err(halt)?;
            let amount = call.value;
            let epoch = stage_delegation(block, &mut st, caller, caller, &v, amount)?;
            emit(
                &mut st,
                VALIDATOR_CREATED_EVENT,
                &[caller],
                &[
                    Token::Uint(args[0].word()),
                    Token::Bytes(&description.moniker),
                    Token::Uint(amount),
                    Token::Uint(U256::from(epoch)),
                ],
            );
        }
        Method::EditValidator => {
            let (edit, rate, min_self) = (args[0].description(), args[1].word(), args[2].word());
            let mut v = st
                .validator(caller)
                .ok_or_else(|| halt(format!("{ERR_NO_VALIDATOR_FOUND}: {caller}")))?;
            let c = st.commission(caller);
            let mut pending = st.pending_commission(caller);
            if rate != KEEP_COMMISSION_RATE {
                pending =
                    Some(stage_commission_change(block, &mut st, caller, &c, rate).map_err(halt)?);
            }
            if !min_self.is_zero() {
                check_min_self_delegation_raise(&v, min_self).map_err(halt)?;
                v.min_self_delegation = min_self;
            }
            let d = st.description(caller).edited(edit);
            st.set_description(caller, &d).map_err(|e| halt(e.0))?;
            st.set_validator(caller, &v);
            let pending_rate = pending.as_ref().map_or(U256::ZERO, |p| p.rate);
            let pending_epoch = pending.as_ref().map_or(0, |p| p.epoch);
            emit(
                &mut st,
                VALIDATOR_EDITED_EVENT,
                &[caller],
                &[
                    Token::Bytes(&d.moniker),
                    Token::Uint(c.rate),
                    Token::Uint(U256::from(pending.is_some())),
                    Token::Uint(pending_rate),
                    Token::Uint(U256::from(pending_epoch)),
                    Token::Uint(v.min_self_delegation),
                ],
            );
        }
        Method::Redelegate => {
            let (src, dst, amount) = (args[0].address(), args[1].address(), args[2].word());
            let (src_validator, shares) =
                validate_unbond_amount(&mut st, caller, src, amount).map_err(halt)?;
            let params = st.params();
            let staged = st.staged_delegation(caller, src);
            let (_, dst_validator) =
                check_redelegation(&mut st, caller, src, dst, &staged).map_err(halt)?;
            check_redelegation_entries(&mut st, &params, caller, src, dst, &staged)
                .map_err(halt)?;
            let tokens = src_validator.unbonded_tokens(shares);
            if tokens.is_zero() {
                return Err(halt(ERR_TINY_REDELEGATION_AMOUNT));
            }
            let bonded_power = I256::from_raw(st.last_total_power());
            check_delegation(block, bonded_power, &params, &dst_validator, tokens).map_err(halt)?;
            let op = StagedOperation {
                kind: STAGED_REDELEGATE,
                delegator: caller,
                validator: src,
                dst_validator: dst,
                amount: shares,
                ..Default::default()
            };
            let epoch = stage(block, &mut st, op).map_err(halt)?;
            emit(
                &mut st,
                REDELEGATE_EVENT,
                &[caller, src, dst],
                &[Token::Uint(tokens), Token::Uint(U256::from(epoch))],
            );
        }
        Method::Undelegate => {
            let (op, amount) = (args[0].address(), args[1].word());
            let (v, shares) = validate_unbond_amount(&mut st, caller, op, amount).map_err(halt)?;
            let params = st.params();
            let staged = st.staged_delegation(caller, op);
            check_unbonding_entries(&mut st, &params, caller, op, &staged).map_err(halt)?;
            let staged_op = StagedOperation {
                kind: STAGED_UNDELEGATE,
                delegator: caller,
                validator: op,
                amount: shares,
                ..Default::default()
            };
            let epoch = stage(block, &mut st, staged_op).map_err(halt)?;
            emit(
                &mut st,
                UNDELEGATE_EVENT,
                &[caller, op],
                &[
                    Token::Uint(v.unbonded_tokens(shares)),
                    Token::Uint(U256::from(epoch)),
                ],
            );
        }
        Method::Query(_) | Method::Retired(..) => return Err(halt(ERR_UNKNOWN_METHOD)),
    }
    Ok(U256::from(1).to_be_bytes_vec())
}

const DELEGATE_EVENT: &str = "Delegate(address,address,uint256,uint64)";
const REDELEGATE_EVENT: &str = "Redelegate(address,address,address,uint256,uint64)";
const UNDELEGATE_EVENT: &str = "Undelegate(address,address,uint256,uint64)";
const VALIDATOR_CREATED_EVENT: &str = "ValidatorCreated(address,bytes32,string,uint256,uint64)";
const VALIDATOR_EDITED_EVENT: &str =
    "ValidatorEdited(address,string,uint256,bool,uint256,uint64,uint256)";

/// Stages `delegator`'s delegation of `amount` to `op`, whose validator is
/// `v`, moving it into the staged escrow, and returns the epoch at whose end
/// it takes effect.
fn stage_delegation(
    block: Block,
    st: &mut StakingStore<'_>,
    delegator: Address,
    op: Address,
    v: &Validator,
    amount: U256,
) -> Result<u64, Stop> {
    let params = st.params();
    let bonded_power = I256::from_raw(st.last_total_power());
    check_delegation(block, bonded_power, &params, v, amount).map_err(halt)?;
    transfer(st.s.state, ADDRESS, staged_escrow(), amount).map_err(halt)?;
    let staged = StagedOperation {
        kind: STAGED_DELEGATE,
        delegator,
        validator: op,
        amount,
        ..Default::default()
    };
    stage(block, st, staged).map_err(halt)
}

/// Decodes `args` as go-ethereum's ABI decoder does: each argument in order,
/// static words without checking the unused high bytes of an address.
fn decode(args: &[u8], types: &[Arg]) -> Result<Vec<Value>, Stop> {
    if types.is_empty() {
        return Ok(Vec::new());
    }
    if args.is_empty() {
        return Err(halt(
            "abi: attempting to unmarshal an empty string while arguments are expected",
        ));
    }
    types
        .iter()
        .enumerate()
        .map(|(i, t)| {
            match t {
                Arg::Bytes => return abi::string(args, i).map(Value::Bytes).map_err(halt),
                Arg::Description => return description(args, i).map_err(halt),
                _ => {}
            }
            let w = args.get(32 * i..32 * (i + 1)).ok_or_else(|| {
                halt(format!(
                    "abi: cannot marshal in to go type: length insufficient {} require {}",
                    args.len(),
                    32 * (i + 1)
                ))
            })?;
            let w = U256::from_be_slice(w);
            if *t == Arg::Uint8 && w > U256::from(u8::MAX) {
                return Err(halt(ERR_BAD_UINT8));
            }
            Ok(Value::Word(w))
        })
        .collect()
}

/// Decodes the `index`th argument of `args` as a dynamic tuple of five
/// strings, as go-ethereum's `toGoType` does.
fn description(args: &[u8], index: usize) -> Result<Value, String> {
    let tuple = abi::tuple_at(args, abi::word_at(args, index * 32)?)?;
    let mut fields = (0..5).map(|j| abi::length_prefixed(tuple, abi::word_at(tuple, j * 32)?));
    let mut next = || fields.next().expect("five fields");
    Ok(Value::Description(Description {
        moniker: next()?,
        identity: next()?,
        website: next()?,
        security_contact: next()?,
        details: next()?,
    }))
}

/// Range-checks a call's arguments before it reads state.
fn check_args(method: Method, caller: Address, value: U256, args: &[Value]) -> Result<(), String> {
    match method {
        Method::Delegate => check_amount(value),
        Method::CreateValidator => {
            let min_self = args[5].word();
            check_new_validator(caller, B256::from(args[0].word()), value, min_self)?;
            check_amount(min_self).map_err(|e| format!("minSelfDelegation: {e}"))?;
            check_description(&args[1].description())?;
            check_commission_rates(&Commission {
                rate: args[2].word(),
                max_rate: args[3].word(),
                max_change_rate: args[4].word(),
                update_time: 0,
            })
        }
        Method::EditValidator => {
            check_description(&args[0].description())?;
            check_edit_rate(args[1].word())?;
            let min_self = args[2].word();
            if !min_self.is_zero() {
                check_amount(min_self).map_err(|e| format!("minSelfDelegation: {e}"))?;
            }
            Ok(())
        }
        Method::Redelegate => check_amount(args[2].word()),
        Method::Undelegate => check_amount(args[1].word()),
        Method::Query(Query::Validators) => {
            let status = args[0].word();
            if status > U256::from(STATUS_BONDED) {
                return Err(format!("{ERR_INVALID_STATUS}: {status}"));
            }
            query::check_page_key(args[1].bytes())
        }
        Method::Query(
            Query::ValidatorDelegations
            | Query::DelegatorDelegations
            | Query::DelegatorValidators
            | Query::StagedOperations,
        ) => query::check_page_key(args[1].bytes()),
        _ => Ok(()),
    }
}

pub(super) fn check_amount(amount: U256) -> Result<(), String> {
    if amount.is_zero() || !(amount % WEI_PER_USEI).is_zero() {
        return Err(format!("{ERR_INVALID_AMOUNT}: {amount}"));
    }
    Ok(())
}

fn emit(st: &mut StakingStore<'_>, event: &str, indexed: &[Address], data: &[Token<'_>]) {
    let topics = std::iter::once(keccak256(event))
        .chain(indexed.iter().map(|a| a.into_word()))
        .collect();
    let data = abi::encode(data);
    st.s.state
        .log(Log::new_unchecked(ADDRESS, topics, data.into()));
}
