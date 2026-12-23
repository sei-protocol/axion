mod common;

use std::collections::HashMap;

use alloy_primitives::{hex, Address, B256, U256};
use axion_engine::{Env, PreState, SpecId, StateReadError};
use axion_gov::{abi, upgrade, Governance, Upgrades};
use common::MemState;
use revm::{
    context::TxEnv,
    context_interface::result::{ExecutionResult, HaltReason},
    primitives::TxKind,
    state::{AccountInfo, Bytecode},
};

const COLD_SLOAD: u64 = 2_100;
const CALLER: Address = Address::repeat_byte(0xca);

#[derive(Default)]
struct Pre {
    storage: HashMap<(Address, U256), U256>,
}

impl PreState for Pre {
    fn account(&self, address: Address) -> Result<Option<AccountInfo>, StateReadError> {
        Ok(match address {
            CALLER => Some(AccountInfo::from_balance(U256::from(10u64.pow(18)))),
            upgrade::ADDRESS => Some(AccountInfo::default().with_nonce(1)),
            _ => None,
        })
    }
    fn storage(&self, address: Address, slot: U256) -> Result<U256, StateReadError> {
        Ok(self
            .storage
            .get(&(address, slot))
            .copied()
            .unwrap_or_default())
    }
    fn code_by_hash(&self, _: B256) -> Result<Bytecode, StateReadError> {
        Ok(Bytecode::default())
    }
}

fn env() -> Env {
    Env {
        chain_id: 713_715,
        spec: SpecId::AMSTERDAM,
        number: 5,
        timestamp: 1,
        time_nanos: 1_000_000_000,
        gas_limit: 30_000_000,
        coinbase: Address::ZERO,
        base_fee: U256::ZERO,
        prevrandao: B256::ZERO,
        parent_hash: B256::ZERO,
        epoch: None,
        closing_epoch: None,
    }
}

fn call(pre: &Pre, input: Vec<u8>, value: u64) -> ExecutionResult {
    let tx = TxEnv::builder()
        .caller(CALLER)
        .kind(TxKind::Call(upgrade::ADDRESS))
        .data(input.into())
        .value(U256::from(value))
        .gas_limit(100_000)
        .chain_id(Some(713_715))
        .build()
        .unwrap();
    let governance = Governance::new(Default::default(), Default::default(), Upgrades::default());
    axion_engine::call(&env(), pre, &governance, tx).unwrap()
}

fn applied_plan(name: &str) -> Vec<u8> {
    let mut input = abi::selector("appliedPlan(string)").to_vec();
    input.extend(abi::encode(&[abi::Token::String(name)]));
    input
}

#[test]
fn applied_plan_reads_the_record_and_charges_for_its_input() {
    let mut state = Pre::default();
    let mut records = MemState::default();
    upgrade::write_genesis(&mut records, &["v6.8".into()], 3).unwrap();
    state.storage = records.storage;

    let input = applied_plan("v6.8");
    let gas = 21_000
        + 16 * input.iter().filter(|b| **b != 0).count() as u64
        + 4 * input.iter().filter(|b| **b == 0).count() as u64
        + 1_000
        + 3 * (input.len() as u64 - 4)
        + COLD_SLOAD;
    let result = call(&state, input, 0);
    let gas_used = result.tx_gas_used();
    let Some(out) = result.output() else {
        panic!("appliedPlan failed: {result:?}");
    };
    assert_eq!(U256::from_be_slice(out), U256::from(3));
    assert_eq!(gas_used, gas);

    let long = "n".repeat(upgrade::MAX_NAME_LENGTH + 1);
    assert!(matches!(
        call(&state, applied_plan(&long), 0),
        ExecutionResult::Revert { .. }
    ));
}

#[test]
fn value_and_unknown_methods_halt() {
    let current = abi::selector("currentPlan()").to_vec();
    let paid = call(&Pre::default(), current, 1);
    assert!(matches!(paid, ExecutionResult::Halt { .. }), "{paid:?}");
    assert_eq!(paid.tx_gas_used(), 100_000);
    assert!(matches!(
        call(&Pre::default(), hex!("01020304").to_vec(), 0),
        ExecutionResult::Halt {
            reason: HaltReason::PrecompileError | HaltReason::PrecompileErrorWithContext(_),
            ..
        }
    ));
}
