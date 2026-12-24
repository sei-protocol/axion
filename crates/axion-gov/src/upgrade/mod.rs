//! sei-chain's upgrade contract at `0x1015`: it holds the scheduled upgrade
//! plan, and at the start of the plan's block applies it or halts the node.

mod begin;
mod plan;
#[cfg(feature = "zero-downtime-upgrades")]
pub mod protocol;

use std::collections::BTreeMap;

#[cfg(feature = "zero-downtime-upgrades")]
use alloy_primitives::B256;
use alloy_primitives::U256;
use axion_engine::{NativeCall, NativeOutcome, NativeState};

use crate::abi::{self, Token};

pub use begin::{begin_block, begin_block_with_version, Halt};
pub use plan::*;
#[cfg(feature = "zero-downtime-upgrades")]
pub use protocol::*;

/// Work an upgrade does at its block, beyond recording that it applied.
pub type Handler = fn(u64, &mut dyn NativeState) -> Result<(), String>;

pub(crate) const UNKNOWN_METHOD_GAS: u64 = 3_000;
#[cfg(feature = "zero-downtime-upgrades")]
const TRANSACTION_GAS: u64 = 2_000;
#[cfg(feature = "zero-downtime-upgrades")]
const TRANSACTION_BYTE_GAS: u64 = 30;
const QUERY_GAS: u64 = 1_000;
const QUERY_BYTE_GAS: u64 = 3;

/// The upgrades this binary knows, and the heights an operator skips.
#[derive(Debug, Clone, Default)]
pub struct Upgrades {
    /// Each known release name, with `None` for an upgrade that only records its height.
    pub handlers: BTreeMap<Box<str>, Option<Handler>>,
    pub skip_heights: Vec<u64>,
}

impl Upgrades {
    pub fn has_handler(&self, name: &str) -> bool {
        self.handlers.contains_key(name)
    }
}

#[derive(Clone, Copy)]
enum Method {
    CurrentPlan,
    AppliedPlan,
    ModuleVersions,
    #[cfg(feature = "zero-downtime-upgrades")]
    SignalSupport,
    #[cfg(feature = "zero-downtime-upgrades")]
    WithdrawSignal,
    #[cfg(feature = "zero-downtime-upgrades")]
    SupportedVersion,
    #[cfg(feature = "zero-downtime-upgrades")]
    PendingProtocolUpgrade,
}

fn method(input: &[u8]) -> Option<Method> {
    let selector: [u8; 4] = input.get(..4)?.try_into().ok()?;
    let candidates: &[(&str, Method)] = &[
        ("currentPlan()", Method::CurrentPlan),
        ("appliedPlan(string)", Method::AppliedPlan),
        ("moduleVersions(string)", Method::ModuleVersions),
        #[cfg(feature = "zero-downtime-upgrades")]
        ("signalSupport(uint64,uint64)", Method::SignalSupport),
        #[cfg(feature = "zero-downtime-upgrades")]
        ("withdrawSignal(uint64)", Method::WithdrawSignal),
        #[cfg(feature = "zero-downtime-upgrades")]
        ("supportedVersion(uint64,bytes32)", Method::SupportedVersion),
        #[cfg(feature = "zero-downtime-upgrades")]
        ("pendingProtocolUpgrade()", Method::PendingProtocolUpgrade),
    ];
    candidates
        .iter()
        .find(|(signature, _)| abi::selector(signature) == selector)
        .map(|(_, method)| *method)
}

#[cfg(feature = "zero-downtime-upgrades")]
pub(crate) fn is_zero_downtime_method(input: &[u8]) -> bool {
    matches!(
        method(input),
        Some(
            Method::SignalSupport
                | Method::WithdrawSignal
                | Method::SupportedVersion
                | Method::PendingProtocolUpgrade
        )
    )
}

pub fn required_gas(input: &[u8]) -> u64 {
    match method(input) {
        None => UNKNOWN_METHOD_GAS,
        #[cfg(feature = "zero-downtime-upgrades")]
        Some(Method::SignalSupport | Method::WithdrawSignal) => {
            TRANSACTION_GAS + TRANSACTION_BYTE_GAS * (input.len() as u64 - 4)
        }
        Some(_) => QUERY_GAS + QUERY_BYTE_GAS * (input.len() as u64 - 4),
    }
}

pub fn run(call: &NativeCall<'_>, state: &mut dyn NativeState) -> NativeOutcome {
    if call.delegate_call || call.call_code {
        return NativeOutcome::Halt("cannot delegatecall upgrade".into());
    }
    let Some(method) = method(call.input) else {
        return NativeOutcome::Halt("unknown upgrade method".into());
    };
    let args = &call.input[4..];
    if let Method::ModuleVersions = method {
        return revert("moduleVersions(string) is not supported; this chain has no Cosmos modules");
    }
    let name = match method {
        Method::AppliedPlan => match abi::string(args, 0) {
            Ok(name) => Some(name),
            Err(error) => return NativeOutcome::Halt(error),
        },
        _ => None,
    };
    if !call.value.is_zero() {
        return NativeOutcome::Halt("sending funds to a non-payable function".into());
    }
    match (method, name) {
        (Method::AppliedPlan, Some(name)) => {
            if name.len() > MAX_NAME_LENGTH {
                return revert(&format!(
                    "upgrade name is longer than {MAX_NAME_LENGTH} bytes"
                ));
            }
            let height = applied(state, &name);
            NativeOutcome::Return(abi::encode(&[Token::Uint(U256::from(height))]).into())
        }
        #[cfg(feature = "zero-downtime-upgrades")]
        (Method::SignalSupport, _) => {
            if call.read_only {
                return NativeOutcome::Halt("cannot modify state in staticcall".into());
            }
            let at0 = match abi::word_at(args, 0) {
                Ok(at) => at,
                Err(error) => return NativeOutcome::Halt(error),
            };
            let at1 = match abi::word_at(args, 32) {
                Ok(at) => at,
                Err(error) => return NativeOutcome::Halt(error),
            };
            let Ok(plan_id) = u64::try_from(U256::from_be_slice(&args[at0..at0 + 32])) else {
                return revert("plan id out of uint64 range");
            };
            let Ok(version) = u64::try_from(U256::from_be_slice(&args[at1..at1 + 32])) else {
                return revert("protocol version out of uint64 range");
            };
            match protocol::signal_support(state, call.caller, plan_id, version) {
                Ok(ok) => NativeOutcome::Return(
                    abi::encode(&[Token::Uint(U256::from(u64::from(ok)))]).into(),
                ),
                Err(reason) => revert(&reason),
            }
        }
        #[cfg(feature = "zero-downtime-upgrades")]
        (Method::WithdrawSignal, _) => {
            if call.read_only {
                return NativeOutcome::Halt("cannot modify state in staticcall".into());
            }
            let at0 = match abi::word_at(args, 0) {
                Ok(at) => at,
                Err(error) => return NativeOutcome::Halt(error),
            };
            let Ok(plan_id) = u64::try_from(U256::from_be_slice(&args[at0..at0 + 32])) else {
                return revert("plan id out of uint64 range");
            };
            match protocol::withdraw_signal(state, call.caller, plan_id) {
                Ok(ok) => NativeOutcome::Return(
                    abi::encode(&[Token::Uint(U256::from(u64::from(ok)))]).into(),
                ),
                Err(reason) => revert(&reason),
            }
        }
        #[cfg(feature = "zero-downtime-upgrades")]
        (Method::SupportedVersion, _) => {
            let at0 = match abi::word_at(args, 0) {
                Ok(at) => at,
                Err(error) => return NativeOutcome::Halt(error),
            };
            let at1 = match abi::word_at(args, 32) {
                Ok(at) => at,
                Err(error) => return NativeOutcome::Halt(error),
            };
            let Ok(plan_id) = u64::try_from(U256::from_be_slice(&args[at0..at0 + 32])) else {
                return revert("plan id out of uint64 range");
            };
            let key = B256::from_slice(&args[at1..at1 + 32]);
            let version = protocol::supported_version(state, plan_id, key);
            NativeOutcome::Return(abi::encode(&[Token::Uint(U256::from(version))]).into())
        }
        #[cfg(feature = "zero-downtime-upgrades")]
        (Method::PendingProtocolUpgrade, _) => {
            let pending = protocol::pending_protocol_upgrade(state);
            NativeOutcome::Return(
                abi::encode(&[
                    Token::Uint(U256::from(pending.plan_id)),
                    Token::Uint(U256::from(pending.version)),
                    Token::Uint(U256::from(pending.earliest_epoch)),
                    Token::Uint(U256::from(pending.expiry_epoch)),
                    Token::Uint(U256::from(pending.min_readiness_bps)),
                ])
                .into(),
            )
        }
        _ => match current_plan(state) {
            Err(error) => NativeOutcome::Halt(error),
            Ok(plan) => {
                let plan = plan.unwrap_or_default();
                let tuple = Token::Tuple(vec![
                    Token::String(&plan.name),
                    Token::Uint(U256::from(plan.height)),
                    Token::Bytes(&plan.info),
                ]);
                NativeOutcome::Return(abi::encode(&[tuple]).into())
            }
        },
    }
}

fn revert(reason: &str) -> NativeOutcome {
    NativeOutcome::Revert(abi::revert(reason).into())
}
