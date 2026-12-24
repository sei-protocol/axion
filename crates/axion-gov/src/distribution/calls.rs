//! Distribution's EVM interface, including V2 selectors retained for callers
//! that need to migrate from validator strings to operator addresses.

use std::collections::BTreeSet;
use std::sync::LazyLock;

use alloy_primitives::{keccak256, Address, Log, U256};
use axion_engine::{NativeCall, NativeOutcome, NativeState};

use super::storage::DistributionStore;
use super::{escrow, FEE_COLLECTOR};
use crate::abi::{self, Token};
use crate::{gov, params, staking};

#[derive(Clone, Copy)]
enum Method {
    SetWithdrawAddress,
    WithdrawOne,
    WithdrawMany,
    WithdrawCommission,
    Rewards,
    ExitedRewardValidators,
    DelegationRewards,
    Outstanding,
    Commission,
    WithdrawAddress,
    Params,
    // The revert reason and whether the retired method was a view.
    Retired(&'static str, bool),
}

static METHODS: LazyLock<Vec<([u8; 4], Method)>> = LazyLock::new(|| {
    use Method::*;
    [
        ("setWithdrawAddress(address)", SetWithdrawAddress),
        ("withdrawDelegationRewards(address)", WithdrawOne),
        ("withdrawMultipleDelegationRewards(address[])", WithdrawMany),
        ("withdrawValidatorCommission()", WithdrawCommission),
        ("rewards(address)", Rewards),
        ("exitedRewardValidators(address,bytes)", ExitedRewardValidators),
        ("delegationRewards(address,address)", DelegationRewards),
        ("validatorOutstandingRewards(address)", Outstanding),
        ("validatorCommission(address)", Commission),
        ("delegatorWithdrawAddress(address)", WithdrawAddress),
        ("params()", Params),
        ("withdrawDelegationRewards(string)", Retired("withdrawDelegationRewards(string) is not supported; use withdrawDelegationRewards(address) with the validator's operator address", false)),
        ("withdrawMultipleDelegationRewards(string[])", Retired("withdrawMultipleDelegationRewards(string[]) is not supported; use withdrawMultipleDelegationRewards(address[]) with the validators' operator addresses", false)),
        ("validatorOutstandingRewards(string)", Retired("validatorOutstandingRewards(string) is not supported; use validatorOutstandingRewards(address) with the validator's operator address", true)),
        ("validatorCommission(string)", Retired("validatorCommission(string) is not supported; use validatorCommission(address) with the validator's operator address", true)),
        ("validatorSlashes(string,uint64,uint64,bytes)", Retired("validatorSlashes is not supported; slash events are not served", true)),
        ("delegationRewards(address,string)", Retired("delegationRewards(address,string) is not supported; use delegationRewards(address,address) with the validator's operator address", true)),
        ("delegatorValidators(address)", Retired("delegatorValidators(address) is not supported; use the staking precompile's delegatorValidators(address,bytes)", true)),
        ("communityPool()", Retired("communityPool() is not supported; the community pool is retired, and what it would hold goes to the DAO", true)),
    ]
    .into_iter()
    .map(|(signature, m)| (abi::selector(signature), m))
    .collect()
});

fn method(input: &[u8]) -> Option<Method> {
    let selector = input.get(..4)?;
    METHODS
        .iter()
        .find(|(s, _)| s.as_slice() == selector)
        .map(|&(_, m)| m)
}

impl Method {
    fn constant(self) -> bool {
        matches!(
            self,
            Self::Rewards
                | Self::ExitedRewardValidators
                | Self::DelegationRewards
                | Self::Outstanding
                | Self::Commission
                | Self::WithdrawAddress
                | Self::Params
                | Self::Retired(_, true)
        )
    }

    // Decode the addresses. The exit query reads its page key separately.
    // As in go-ethereum, accept left padding and surplus calldata.
    fn decode(self, args: &[u8]) -> Result<Vec<Address>, String> {
        if matches!(
            self,
            Self::Params | Self::WithdrawCommission | Self::Retired(..)
        ) {
            return Ok(Vec::new());
        }
        if args.is_empty() {
            return Err(
                "abi: attempting to unmarshal an empty string while arguments are expected".into(),
            );
        }
        abi::word_at(args, 0)?;
        let words = match self {
            Self::WithdrawMany => {
                let (start, count) = abi::length_prefix(args, 0)?;
                let tail = &args[start..];
                if count > tail.len() / 32 {
                    return Err(format!("abi: cannot marshal into go array: offset {} would go over slice boundary (len={})",
                        32 * count, tail.len()));
                }
                &tail[..32 * count]
            }
            Self::DelegationRewards => {
                abi::word_at(args, 32)?;
                &args[..64]
            }
            _ => &args[..32],
        };
        Ok(words
            .as_chunks::<32>()
            .0
            .iter()
            .map(|w| Address::from_slice(&w[12..]))
            .collect())
    }

    // Argument failures revert with Error(string). State failures halt.
    fn check(self, args: &[Address]) -> Result<(), String> {
        let nonzero = |name: &str, a: Address| {
            if a.is_zero() {
                Err(format!("{name}: address must not be the zero address"))
            } else {
                Ok(())
            }
        };
        match self {
            Self::SetWithdrawAddress => nonzero("withdrawAddr", args[0]),
            Self::WithdrawOne => nonzero("validator", args[0]),
            Self::WithdrawMany => {
                if args.is_empty() {
                    return Err("validators must not be empty".into());
                }
                let mut seen = BTreeSet::new();
                for &validator in args {
                    nonzero("validators", validator)?;
                    if !seen.insert(validator) {
                        return Err(format!("validators must not repeat: {validator}"));
                    }
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }
}

/// Flat and argument-byte prices, before metering storage and logs.
pub fn required_gas(input: &[u8]) -> u64 {
    let bytes = input.len().saturating_sub(4) as u64;
    match method(input) {
        // The opt-in selector keeps its legacy unknown-method price.
        // Storage reads are metered separately.
        None | Some(Method::ExitedRewardValidators) => 3_000,
        Some(m) if m.constant() => 1_000 + 3 * bytes,
        Some(_) => 2_000 + 30 * bytes,
    }
}

/// Runs a distribution call in the caller's normal EVM snapshot.
pub fn run(call: &NativeCall<'_>, state: &mut dyn NativeState) -> NativeOutcome {
    let mut store = DistributionStore::new(state);
    let deferred = store.settlement_offset().is_some();
    let paged_exits = deferred
        && matches!(method(call.input), Some(Method::ExitedRewardValidators))
        && store.production_window().is_some();
    run_with_settlement(call, state, deferred, paged_exits)
}

pub(crate) fn run_with_settlement(
    call: &NativeCall<'_>,
    state: &mut dyn NativeState,
    deferred: bool,
    paged_exits: bool,
) -> NativeOutcome {
    use NativeOutcome::{Halt, Return, Revert};
    if call.delegate_call || call.call_code {
        return Halt("cannot delegatecall distribution".into());
    }
    if !params::has_distribution(state) {
        return Halt("distribution's params are not written".into());
    }
    let Some(m) =
        method(call.input).filter(|m| paged_exits || !matches!(m, Method::ExitedRewardValidators))
    else {
        return Halt("unknown distribution method".into());
    };
    if let Method::Retired(reason, _) = m {
        return Revert(abi::revert(reason).into());
    }
    if call.read_only && !m.constant() {
        return Halt(
            "cannot call distribution precompile from staticcall: write protection".into(),
        );
    }
    let args = match m.decode(&call.input[4..]) {
        Ok(args) => args,
        Err(e) => return Halt(e),
    };
    if !call.value.is_zero() {
        return Halt("sending funds to a non-payable function".into());
    }
    if let Err(reason) = m.check(&args) {
        return Revert(abi::revert(&reason).into());
    }
    match dispatch(m, call, &mut DistributionStore::new(state), &args, deferred) {
        Ok(output) => Return(output.into()),
        Err(e) => Halt(e),
    }
}

fn dispatch(
    method: Method,
    call: &NativeCall<'_>,
    st: &mut DistributionStore<'_>,
    args: &[Address],
    deferred: bool,
) -> Result<Vec<u8>, String> {
    let height = call.env.number;
    let caller = call.caller;
    match method {
        Method::Rewards => return rewards(st, height, args[0], deferred),
        Method::ExitedRewardValidators => {
            return exited_reward_validators(st, args[0], &call.input[4..]);
        }
        Method::DelegationRewards if deferred => {
            return Ok(st.claimable(height, args[1], args[0])?.to_be_bytes_vec());
        }
        Method::DelegationRewards => {
            return Ok(st
                .live_rewards(height, args[1], args[0], None)?
                .to_be_bytes_vec());
        }
        Method::Outstanding if deferred => {
            return Ok(st.total_outstanding(args[0])?.to_be_bytes_vec())
        }
        Method::Outstanding => return Ok(st.outstanding_rewards(args[0]).to_be_bytes_vec()),
        Method::Commission => return Ok(st.accumulated_commission(args[0]).to_be_bytes_vec()),
        Method::WithdrawAddress => return Ok(st.withdraw_address(args[0]).into_word().to_vec()),
        Method::Params => {
            let p = st.params();
            return Ok(abi::encode(&[Token::Tuple(vec![
                Token::Uint(U256::from(p.withdraw_addr_enabled)),
                Token::Uint(p.dao_address.into_word().into()),
            ])]));
        }
        Method::SetWithdrawAddress => {
            let payee = args[0];
            if [
                escrow(),
                gov::escrow(),
                staking::bonded_escrow(),
                staking::not_bonded_escrow(),
                staking::staged_escrow(),
                FEE_COLLECTOR,
            ]
            .contains(&payee)
                || (deferred && payee == super::pending_escrow())
            {
                return Err(format!("withdraw address may not receive rewards: {payee}"));
            }
            if !st.params().withdraw_addr_enabled {
                return Err("setting a withdraw address is disabled".into());
            }
            st.set_withdraw_address(caller, payee);
            emit(
                st,
                call,
                "WithdrawAddressSet(address,address)",
                None,
                payee.into_word().into(),
            );
        }
        Method::WithdrawOne | Method::WithdrawMany => {
            for &validator in args {
                let paid = if deferred {
                    st.withdraw_claim(height, validator, caller, true)?
                } else {
                    let amount = st.withdraw_delegation_rewards(height, validator, caller)?;
                    st.initialize_delegation(height, validator, caller)?;
                    amount
                };
                emit(
                    st,
                    call,
                    "DelegationRewardsWithdrawn(address,address,uint256)",
                    Some(validator),
                    paid,
                );
            }
        }
        Method::WithdrawCommission => {
            let paid = st.withdraw_validator_commission(caller)?;
            emit(
                st,
                call,
                "ValidatorCommissionWithdrawn(address,uint256)",
                None,
                paid,
            );
        }
        Method::Retired(..) => return Err("unknown distribution method".into()),
    }
    Ok(U256::from(1).to_be_bytes_vec())
}

// Match staking's page size and eight-byte, big-endian continuation key.
fn exited_reward_validators(
    st: &mut DistributionStore<'_>,
    owner: Address,
    args: &[u8],
) -> Result<Vec<u8>, String> {
    let (at, len) = abi::length_prefix(args, abi::word_at(args, 32)?)?;
    let start = match &args[at..at + len] {
        [] => 0,
        bytes => u64::from_be_bytes(bytes.try_into().map_err(|_| "invalid page key")?),
    };
    let mut operators = Vec::new();
    let next = st
        .add_exited(owner, &mut operators, start, 100)?
        .map(u64::to_be_bytes);
    let values = operators
        .into_iter()
        .map(|op| Token::Uint(op.into_word().into()))
        .collect();
    let key = next.as_ref().map_or(&[][..], |key| key.as_slice());
    Ok(abi::encode(&[Token::Array(values), Token::Bytes(key)]))
}

fn rewards(
    st: &mut DistributionStore<'_>,
    height: u64,
    delegator: Address,
    deferred: bool,
) -> Result<Vec<u8>, String> {
    let mut total = U256::ZERO;
    let mut entries = Vec::new();
    let mut validators = staking::delegator_validators(st.s.state, delegator);
    if deferred {
        st.add_exited(delegator, &mut validators, 0, u64::MAX)?;
    }
    for validator in validators {
        let owed = if deferred {
            st.claimable(height, validator, delegator)?
        } else {
            st.live_rewards(height, validator, delegator, None)?
        };
        entries.push(Token::Tuple(vec![
            Token::Uint(validator.into_word().into()),
            Token::Uint(owed),
        ]));
        total = total.wrapping_add(owed);
    }
    Ok(abi::encode(&[Token::Tuple(vec![
        Token::Array(entries),
        Token::Uint(total),
    ])]))
}

fn emit(
    st: &mut DistributionStore<'_>,
    call: &NativeCall<'_>,
    signature: &str,
    validator: Option<Address>,
    data: U256,
) {
    let mut topics = vec![keccak256(signature), call.caller.into_word()];
    if let Some(validator) = validator {
        topics.push(validator.into_word());
    }
    st.s.state.log(Log::new_unchecked(
        call.address,
        topics,
        data.to_be_bytes_vec().into(),
    ));
}
