//! sei-chain's upgrade contract at `0x1015`: it holds the scheduled upgrade
//! plan, and at the start of the plan's block applies it or halts the node.

mod begin;
mod plan;

use std::collections::BTreeMap;

use alloy_primitives::U256;
use axion_engine::{NativeCall, NativeOutcome, NativeState};

use crate::abi::{self, Token};

pub use begin::{begin_block, Halt};
pub use plan::*;

/// Work an upgrade does at its block, beyond recording that it applied.
pub type Handler = fn(u64, &mut dyn NativeState) -> Result<(), String>;

const UNKNOWN_METHOD_GAS: u64 = 3_000;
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
}

fn method(input: &[u8]) -> Option<Method> {
    let selector: [u8; 4] = input.get(..4)?.try_into().ok()?;
    [
        ("currentPlan()", Method::CurrentPlan),
        ("appliedPlan(string)", Method::AppliedPlan),
        ("moduleVersions(string)", Method::ModuleVersions),
    ]
    .into_iter()
    .find(|(signature, _)| abi::selector(signature) == selector)
    .map(|(_, method)| method)
}

pub fn required_gas(input: &[u8]) -> u64 {
    match method(input) {
        None => UNKNOWN_METHOD_GAS,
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
