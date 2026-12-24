//! EVM execution backed by `evm2`: the sequential engine, and the parts
//! other engines build their own `evm2` execution from.

use std::cell::Cell;
use std::collections::BTreeMap;

use alloy_consensus::{transaction::Recovered, TxEip1559, TxEip2930, TxEip7702, TxLegacy};
use alloy_primitives::{Address, Bytes, Log, TxKind, B256, KECCAK256_EMPTY, U256};
use evm2::{
    bytecode::Bytecode as Evm2Bytecode,
    constants::{MAX_CODE_SIZE_AMSTERDAM, MAX_INITCODE_SIZE_AMSTERDAM},
    env::{BlockEnv as Evm2BlockEnv, TxEnvExt},
    ethereum::{
        access_list_counts, effective_gas_price as evm2_effective_gas_price, eip1559, eip2930,
        eip4844, eip7702, execute_initial_frame, finalize_gas, halted_initial_frame,
        initial_gas_and_reservoir, intrinsic_and_floor_gas, legacy, prepare_initial_frame,
        validate_block_gas_limit, validate_chain_id, validate_create_initcode,
        validate_execution_gas_limit_cap, validate_gas_price, validate_priority_fee,
        validate_sender_and_bump_nonce, validate_tx_gas_limit_cap, warm_access_list,
        warm_base_accounts, LazyTxEip7702, PreparedTx, TxEnvelope,
    },
    evm::{
        handler::{GasSettlement, TxHandlerHooks},
        precompile::{PrecompileOutput, PrecompileProvider},
        AccountInfo as Evm2AccountInfo, Cache, Database as Evm2Database, Db, PrewarmSet, State,
        StateCheckpoint,
    },
    interpreter::{
        gas::VERYLOW, instructions as evm2_instr, op, GasTracker, InstrStop, Message, MessageKind,
        MessageResult, Word,
    },
    precompiles::{MovePrecompileError, PrecompileId, Precompiles},
    registry::{handler, HandlerError, HandlerResult, TxRegistry, TxRequest},
    version::GasId,
    BaseEvmConfig, BaseEvmTypes, DatabaseError, Evm, EvmConfig, EvmFeatures, ExecutionConfig,
    OpcodeConfig, PrecompileError, PrecompileHalt, SpecId as Evm2SpecId, TxResult, Version,
};
use revm::{
    context::result::{
        ExecutionResult, HaltReason, InvalidTransaction, OutOfGasError, Output, ResultGas,
        SuccessReason,
    },
    primitives::hardfork::SpecId,
    state::{AccountInfo as RevmAccountInfo, Bytecode as RevmBytecode},
};

use crate::{
    check_balances_conserved,
    natives::{NativeCall, NativeOutcome, NativeState, Natives},
    AccountChange, Engine, EngineError, EngineOutput, Env, Outcome, PreState, Refusal,
    StateReadError, HISTORY_STORAGE_ADDRESS, SSTORE_SET,
};

const WARM_READ: u64 = 100;
const COLD_SLOAD: u64 = 2_100;
const SSTORE_RESET: u64 = 5_000;
const SSTORE_CLEARS_REFUND: u64 = 4_800;
const SSTORE_SENTRY: u64 = 2_300;
const LOG: u64 = 375;
const LOG_TOPIC: u64 = 375;
const LOG_DATA: u64 = 8;

/// Sequential execution engine backed by `evm2`.
pub struct Evm2Sequential;

/// Sei's Amsterdam opcode table: Osaka + EIP-8024 (`DUPN`, `SWAPN`, `EXCHANGE`),
/// keeping `SLOTNUM` undefined and Osaka static gas costs.
struct SeiAmsterdamConfig;

const fn sei_amsterdam_opcode_config() -> OpcodeConfig<BaseEvmTypes> {
    let mut cfg =
        OpcodeConfig::<BaseEvmTypes>::base::<BaseEvmConfig<{ Evm2SpecId::OSAKA as u32 }>>();
    cfg.set_instruction::<evm2_instr::dupn<BaseEvmTypes>>(op::DUPN, VERYLOW as u16);
    cfg.set_instruction::<evm2_instr::swapn<BaseEvmTypes>>(op::SWAPN, VERYLOW as u16);
    cfg.set_instruction::<evm2_instr::exchange<BaseEvmTypes>>(op::EXCHANGE, VERYLOW as u16);
    cfg
}

impl EvmConfig<BaseEvmTypes> for SeiAmsterdamConfig {
    const BASE_SPEC_ID: Evm2SpecId = Evm2SpecId::OSAKA;
    const OPCODE_CONFIG: &'static OpcodeConfig<BaseEvmTypes> = &sei_amsterdam_opcode_config();
}

fn map_spec(spec: SpecId) -> Evm2SpecId {
    match spec {
        SpecId::FRONTIER => Evm2SpecId::FRONTIER,
        SpecId::HOMESTEAD => Evm2SpecId::HOMESTEAD,
        SpecId::TANGERINE => Evm2SpecId::TANGERINE,
        SpecId::SPURIOUS_DRAGON => Evm2SpecId::SPURIOUS_DRAGON,
        SpecId::BYZANTIUM => Evm2SpecId::BYZANTIUM,
        SpecId::PETERSBURG => Evm2SpecId::PETERSBURG,
        SpecId::ISTANBUL => Evm2SpecId::ISTANBUL,
        SpecId::BERLIN => Evm2SpecId::BERLIN,
        SpecId::LONDON => Evm2SpecId::LONDON,
        SpecId::MERGE => Evm2SpecId::MERGE,
        SpecId::SHANGHAI => Evm2SpecId::SHANGHAI,
        SpecId::CANCUN => Evm2SpecId::CANCUN,
        SpecId::PRAGUE => Evm2SpecId::PRAGUE,
        SpecId::OSAKA => Evm2SpecId::OSAKA,
        SpecId::AMSTERDAM => Evm2SpecId::AMSTERDAM,
    }
}

fn execution_config(env: &Env) -> (ExecutionConfig<BaseEvmTypes>, Evm2SpecId) {
    let (base_config, spec_id, mut version) = if env.spec == SpecId::AMSTERDAM {
        let mut v = Version::new(Evm2SpecId::OSAKA);
        v.features.insert(EvmFeatures::EIP7708);
        v.features.insert(EvmFeatures::EIP8246);
        v.max_code_size = MAX_CODE_SIZE_AMSTERDAM;
        v.max_initcode_size = MAX_INITCODE_SIZE_AMSTERDAM;
        (
            ExecutionConfig::<BaseEvmTypes>::for_config::<SeiAmsterdamConfig>(),
            Evm2SpecId::OSAKA,
            v,
        )
    } else {
        let spec_id = map_spec(env.spec);
        let v = Version::new(spec_id);
        (
            ExecutionConfig::<BaseEvmTypes>::for_spec_and_version(spec_id, v),
            spec_id,
            v,
        )
    };

    version.chain_id = env.chain_id;
    version.features.remove(EvmFeatures::TX_CHAIN_ID_CHECK);

    // Sei charges SSTORE_SET (72,000) instead of Ethereum's 20,000 for 0 -> nonzero.
    let warm_base = version.gas_params.get(GasId::SstoreStatic);
    let set_without_load = (SSTORE_SET - warm_base) as u32;
    version
        .gas_params
        .set(GasId::SstoreSetWithoutLoadCost, set_without_load);
    version
        .gas_params
        .set(GasId::SstoreSetRefund, set_without_load);

    (base_config.with_version(version), spec_id)
}

fn block_env(env: &Env) -> Evm2BlockEnv<BaseEvmTypes> {
    Evm2BlockEnv::<BaseEvmTypes> {
        number: U256::from(env.number),
        beneficiary: env.coinbase,
        timestamp: U256::from(env.timestamp),
        gas_limit: U256::from(env.gas_limit),
        basefee: env.base_fee,
        prevrandao: U256::from_be_bytes(env.prevrandao.0),
        blob_basefee: U256::ZERO,
        ..Default::default()
    }
}

struct StateDb<'a> {
    state: &'a dyn PreState,
    env: &'a Env,
}

impl Evm2Database for StateDb<'_> {
    type Error = StateReadError;

    fn get_account(&mut self, address: &Address) -> Result<Option<Evm2AccountInfo>, Self::Error> {
        let Some(info) = self.state.account(*address)? else {
            return Ok(None);
        };
        let code = info.code.map(|c| Evm2Bytecode::new_raw(c.original_bytes()));
        Ok(Some(Evm2AccountInfo::new(
            info.balance,
            info.nonce,
            info.code_hash,
            code,
        )))
    }

    fn get_code_by_hash(&mut self, code_hash: &B256) -> Result<Evm2Bytecode, Self::Error> {
        let code = self.state.code_by_hash(*code_hash)?;
        Ok(Evm2Bytecode::new_raw(code.original_bytes()))
    }

    fn get_storage(&mut self, address: &Address, key: &Word) -> Result<Word, Self::Error> {
        self.state.storage(*address, *key)
    }

    fn get_block_hash(&mut self, number: &Word) -> Result<B256, Self::Error> {
        self.env.block_hash(number.to::<u64>(), |slot| {
            self.state.storage(HISTORY_STORAGE_ADDRESS, slot)
        })
    }
}

struct Evm2Provider<'a> {
    eth: Precompiles<BaseEvmTypes>,
    natives: &'a dyn Natives,
    env: &'a Env,
    balance_overflow: &'a Cell<bool>,
    registry_tx: &'a Cell<bool>,
}

impl<'a> Evm2Provider<'a> {
    fn new(
        spec: Evm2SpecId,
        natives: &'a dyn Natives,
        env: &'a Env,
        balance_overflow: &'a Cell<bool>,
        registry_tx: &'a Cell<bool>,
    ) -> Self {
        Self {
            eth: Precompiles::base(spec),
            natives,
            env,
            balance_overflow,
            registry_tx,
        }
    }

    fn is_native(&self, address: &Address) -> bool {
        !self.eth.contains(address) && self.natives.addresses().binary_search(address).is_ok()
    }
}

impl PrecompileProvider<BaseEvmTypes> for Evm2Provider<'_> {
    fn addresses(&self) -> Vec<Address> {
        let mut addrs = self.eth.addresses();
        for &a in self.natives.addresses() {
            if !self.eth.contains(&a) {
                addrs.push(a);
            }
        }
        addrs
    }

    fn warm_addresses(&self, warm: &mut PrewarmSet) {
        self.eth.warm_addresses(warm);
        for &a in self.natives.addresses() {
            warm.warm(&a);
        }
    }

    fn precompile_ids(&self) -> Vec<(Address, PrecompileId)> {
        PrecompileProvider::precompile_ids(&self.eth)
    }

    fn contains(&self, address: &Address) -> bool {
        self.eth.contains(address) || self.natives.addresses().binary_search(address).is_ok()
    }

    fn move_precompiles(
        &mut self,
        moves: &[(Address, Address)],
    ) -> Result<(), MovePrecompileError> {
        self.eth.move_precompiles(moves)
    }

    fn execute(
        &mut self,
        evm: &mut Evm<'_, BaseEvmTypes>,
        message: &Message<BaseEvmTypes>,
        gas: &mut GasTracker,
    ) -> Option<Result<PrecompileOutput, PrecompileError>> {
        // The outermost call of a transaction is the first one it makes.
        let registry_tx = self.registry_tx.take();
        let address = message.code_address;
        if !self.is_native(&address) {
            return PrecompileProvider::execute(&mut self.eth, evm, message, gas);
        }
        let raw = evm.message_input(message);
        if raw.len() > self.natives.max_input(address) {
            return Some(Err(PrecompileError::Halt(PrecompileHalt::Other(
                "native input too large".into(),
            ))));
        }
        let input = Bytes::copy_from_slice(raw);
        let required = self.natives.required_gas(address, &input);
        if gas.spend(required).is_err() {
            return Some(Err(PrecompileError::Halt(PrecompileHalt::OutOfGas)));
        }
        let read_only = message.is_static();
        let delegate_call = message.kind == MessageKind::DelegateCall;
        let call_code = message.kind == MessageKind::CallCode;
        let features = evm.version().features;
        let remaining_before = gas.remaining();

        let mut state =
            Evm2JournalState::new(evm.state_mut(), features, read_only, remaining_before);
        if !read_only {
            state.materialize(address);
        }
        let call = NativeCall {
            caller: message.caller,
            address,
            value: message.value,
            read_only,
            delegate_call,
            call_code,
            input: &input,
            registry_tx,
            env: self.env,
        };
        let outcome = self.natives.run(&call, &mut state);
        let (left, refund, failure) = state.finish();
        if let Some(failure) = failure {
            return Some(Err(match failure {
                NativeFailure::Database(err) => PrecompileError::Database(err),
                NativeFailure::BalanceOverflow => {
                    self.balance_overflow.set(true);
                    PrecompileError::Halt(PrecompileHalt::Other("balance credit overflow".into()))
                }
                NativeFailure::OutOfGas => PrecompileError::Halt(PrecompileHalt::OutOfGas),
                NativeFailure::Other => {
                    PrecompileError::Halt(PrecompileHalt::Other("native precompile error".into()))
                }
            }));
        }
        let spent = remaining_before.saturating_sub(left);
        if gas.spend(spent).is_err() {
            return Some(Err(PrecompileError::Halt(PrecompileHalt::OutOfGas)));
        }
        gas.record_refund(refund);
        Some(match outcome {
            NativeOutcome::Return(output) => Ok(PrecompileOutput::new(output)),
            NativeOutcome::Revert(output) => Err(PrecompileError::Revert(output)),
            NativeOutcome::Halt(msg) => {
                Err(PrecompileError::Halt(PrecompileHalt::Other(msg.into())))
            }
        })
    }
}

#[derive(Debug)]
enum NativeFailure {
    Database(DatabaseError),
    BalanceOverflow,
    OutOfGas,
    Other,
}

struct Evm2JournalState<'s, 'a> {
    state: &'s mut State<'a>,
    features: EvmFeatures,
    read_only: bool,
    gas: u64,
    refund: i64,
    failure: Option<NativeFailure>,
    checkpoints: Vec<(StateCheckpoint, i64)>,
}

impl<'s, 'a> Evm2JournalState<'s, 'a> {
    fn new(state: &'s mut State<'a>, features: EvmFeatures, read_only: bool, gas: u64) -> Self {
        Self {
            state,
            features,
            read_only,
            gas,
            refund: 0,
            failure: None,
            checkpoints: Vec::new(),
        }
    }

    fn finish(self) -> (u64, i64, Option<NativeFailure>) {
        (self.gas, self.refund, self.failure)
    }

    fn fail(&mut self, failure: NativeFailure) {
        self.failure.get_or_insert(failure);
    }

    fn charge(&mut self, cost: u64) -> bool {
        if self.gas >= cost {
            self.gas -= cost;
            true
        } else {
            self.fail(NativeFailure::OutOfGas);
            false
        }
    }

    fn writable(&mut self) -> bool {
        if self.read_only {
            self.fail(NativeFailure::Other);
            return false;
        }
        self.failure.is_none()
    }

    /// Runs `f` on the loaded account without warming it, matching `JournalState`.
    fn with_account<R>(
        &mut self,
        address: Address,
        f: impl FnOnce(&mut evm2::evm::AccountHandle<'_, 'a>) -> R,
    ) -> Option<R> {
        if self.failure.is_some() {
            return None;
        }
        let result = match self.state.account(&address) {
            Ok(mut handle) => {
                let was_warm = handle.is_warm();
                let result = f(&mut handle);
                Ok((was_warm, result))
            }
            Err(err) => Err(err),
        };
        match result {
            Ok((was_warm, v)) => {
                if !was_warm {
                    self.state.set_account_warm(&address, false);
                }
                Some(v)
            }
            Err(err) => {
                self.fail(NativeFailure::Database(err));
                None
            }
        }
    }

    fn materialize(&mut self, address: Address) {
        self.with_account(address, |account| {
            if account.nonce() == 0 && account.is_empty_code_hash() {
                account.set_nonce(1);
            }
        });
    }
}

impl NativeState for Evm2JournalState<'_, '_> {
    fn balance(&mut self, address: Address) -> U256 {
        self.with_account(address, |a| a.balance())
            .unwrap_or_default()
    }

    fn add_balance(&mut self, address: Address, amount: U256) {
        if !self.writable() {
            return;
        }
        let ok = self.with_account(address, |a| {
            let Some(next) = a.balance().checked_add(amount) else {
                return false;
            };
            a.set_balance(next);
            true
        });
        if ok == Some(false) {
            self.fail(NativeFailure::BalanceOverflow);
        }
    }

    fn sub_balance(&mut self, address: Address, amount: U256) -> bool {
        if !self.writable() {
            return false;
        }
        match self.with_account(address, |a| {
            let Some(next) = a.balance().checked_sub(amount) else {
                return false;
            };
            a.set_balance(next);
            true
        }) {
            Some(true) => true,
            Some(false) => {
                self.fail(NativeFailure::Other);
                false
            }
            None => false,
        }
    }

    fn nonce(&mut self, address: Address) -> u64 {
        self.with_account(address, |a| a.nonce()).unwrap_or(0)
    }

    fn set_nonce(&mut self, address: Address, nonce: u64) {
        if !self.writable() {
            return;
        }
        self.with_account(address, |a| a.set_nonce(nonce));
    }

    fn set_code(&mut self, address: Address, code: Bytes) {
        if !self.writable() {
            return;
        }
        self.with_account(address, |a| a.set_code_slow(Evm2Bytecode::new_raw(code)));
    }

    fn code(&mut self, address: Address) -> Bytes {
        if self.failure.is_some() {
            return Bytes::new();
        }
        let code = match self.state.account(&address) {
            Ok(mut handle) => {
                let was_warm = handle.is_warm();
                let code = handle.load_code();
                code.map(|c| (was_warm, c))
            }
            Err(err) => Err(err),
        };
        match code {
            Ok((was_warm, c)) => {
                if !was_warm {
                    self.state.set_account_warm(&address, false);
                }
                c.original_bytes()
            }
            Err(err) => {
                self.fail(NativeFailure::Database(err));
                Bytes::new()
            }
        }
    }

    fn storage(&mut self, address: Address, slot: U256) -> U256 {
        if self.failure.is_some() || self.with_account(address, |_| ()).is_none() {
            return U256::ZERO;
        }
        let loaded = match self.state.storage_slot(&address, slot) {
            Ok(mut slot_handle) => {
                let is_cold = slot_handle.warm();
                let value = slot_handle.current();
                Ok((is_cold, value))
            }
            Err(err) => Err(err),
        };
        let (is_cold, value) = match loaded {
            Ok(v) => v,
            Err(err) => {
                self.fail(NativeFailure::Database(err));
                return U256::ZERO;
            }
        };
        if !self.charge(if is_cold { COLD_SLOAD } else { WARM_READ }) {
            return U256::ZERO;
        }
        value
    }

    fn put_storage(&mut self, address: Address, slot: U256, value: U256) {
        if !self.writable() || self.with_account(address, |a| a.touch()).is_none() {
            return;
        }
        let res = match self.state.storage_slot(&address, slot) {
            Ok(mut s) => {
                s.warm();
                s.set(value);
                Ok(())
            }
            Err(err) => Err(err),
        };
        if let Err(err) = res {
            self.fail(NativeFailure::Database(err));
        }
    }

    fn set_storage(&mut self, address: Address, slot: U256, value: U256) {
        if !self.writable() {
            return;
        }
        if self.gas <= SSTORE_SENTRY {
            self.fail(NativeFailure::OutOfGas);
            return;
        }
        self.materialize(address);
        if self.failure.is_some() {
            return;
        }
        let stored = match self.state.storage_slot(&address, slot) {
            Ok(mut slot_handle) => {
                let is_cold = slot_handle.warm();
                let (original, current) = slot_handle.write(value);
                Ok((is_cold, original, current))
            }
            Err(err) => Err(err),
        };
        let (is_cold, original, current) = match stored {
            Ok(v) => v,
            Err(err) => {
                self.fail(NativeFailure::Database(err));
                return;
            }
        };

        let mut cost = if is_cold { COLD_SLOAD } else { 0 };
        let mut refund = 0i64;
        if current == value {
            cost += WARM_READ;
        } else if original == current && original.is_zero() {
            cost += SSTORE_SET;
        } else if original == current {
            if value.is_zero() {
                refund += SSTORE_CLEARS_REFUND as i64;
            }
            cost += SSTORE_RESET - COLD_SLOAD;
        } else {
            cost += WARM_READ;
            if !original.is_zero() {
                if current.is_zero() {
                    refund -= SSTORE_CLEARS_REFUND as i64;
                } else if value.is_zero() {
                    refund += SSTORE_CLEARS_REFUND as i64;
                }
            }
            if original == value {
                refund += if original.is_zero() {
                    (SSTORE_SET - WARM_READ) as i64
                } else {
                    (SSTORE_RESET - COLD_SLOAD - WARM_READ) as i64
                };
            }
        }
        if self.charge(cost) {
            self.refund = self.refund.saturating_add(refund);
        }
    }

    fn log(&mut self, log: Log) {
        if !self.writable() {
            return;
        }
        let cost = LOG
            .saturating_add(LOG_TOPIC.saturating_mul(log.topics().len() as u64))
            .saturating_add(LOG_DATA.saturating_mul(log.data.data.len() as u64));
        if self.charge(cost) {
            self.state.logs_mut().push(log);
        }
    }

    fn failed(&self) -> bool {
        self.failure.is_some()
    }

    fn use_gas(&mut self, gas: u64) -> Option<bool> {
        Some(self.failure.is_none() && self.charge(gas))
    }

    fn snapshot(&mut self) -> usize {
        let cp = self.state.checkpoint();
        self.checkpoints.push((cp, self.refund));
        self.checkpoints.len() - 1
    }

    fn revert_to(&mut self, snapshot: usize) {
        while self.checkpoints.len() > snapshot {
            if let Some((cp, refund)) = self.checkpoints.pop() {
                self.state.rollback(cp, self.features);
                self.refund = refund;
            }
        }
    }
}

/// The `evm2` form of `tx`.
pub fn to_envelope(tx: &axion_evm_tx::DecodedTx) -> Recovered<TxEnvelope> {
    let to = tx
        .to()
        .map(Address::from)
        .map_or(TxKind::Create, TxKind::Call);
    let input = Bytes::copy_from_slice(tx.input());
    let envelope = match tx.evm_type() {
        0 => TxEnvelope::Legacy(TxLegacy {
            chain_id: tx.chain_id(),
            nonce: tx.nonce(),
            gas_price: tx.max_fee_per_gas(),
            gas_limit: tx.gas_limit(),
            to,
            value: tx.value(),
            input,
        }),
        1 => TxEnvelope::Eip2930(TxEip2930 {
            chain_id: tx.chain_id().unwrap_or(0),
            nonce: tx.nonce(),
            gas_price: tx.max_fee_per_gas(),
            gas_limit: tx.gas_limit(),
            to,
            value: tx.value(),
            access_list: tx.access_list().cloned().unwrap_or_default(),
            input,
        }),
        2 => TxEnvelope::Eip1559(TxEip1559 {
            chain_id: tx.chain_id().unwrap_or(0),
            nonce: tx.nonce(),
            gas_limit: tx.gas_limit(),
            max_fee_per_gas: tx.max_fee_per_gas(),
            max_priority_fee_per_gas: tx.max_priority_fee_per_gas().unwrap_or(0),
            to,
            value: tx.value(),
            access_list: tx.access_list().cloned().unwrap_or_default(),
            input,
        }),
        4 => {
            let inner = TxEip7702 {
                chain_id: tx.chain_id().unwrap_or(0),
                nonce: tx.nonce(),
                gas_limit: tx.gas_limit(),
                max_fee_per_gas: tx.max_fee_per_gas(),
                max_priority_fee_per_gas: tx.max_priority_fee_per_gas().unwrap_or(0),
                to: tx.to().map(Address::from).unwrap_or(Address::ZERO),
                value: tx.value(),
                access_list: tx.access_list().cloned().unwrap_or_default(),
                authorization_list: tx
                    .authorization_list()
                    .map(|a| a.to_vec())
                    .unwrap_or_default(),
                input,
            };
            TxEnvelope::Eip7702(match tx.authorities() {
                Some(authorities) => {
                    LazyTxEip7702::from_cached_recovered_authorizations(inner, authorities)
                }
                None => LazyTxEip7702::from_recovered_authorizations(inner),
            })
        }
        _ => TxEnvelope::Legacy(TxLegacy {
            chain_id: tx.chain_id(),
            nonce: tx.nonce(),
            gas_price: tx.max_fee_per_gas(),
            gas_limit: tx.gas_limit(),
            to,
            value: tx.value(),
            input,
        }),
    };
    Recovered::new_unchecked(envelope, Address::from(tx.sender))
}

/// What `err`, from [`Evm::transact`], means to an [`Engine`].
pub fn map_handler_error(err: HandlerError) -> Result<Refusal, EngineError> {
    match err {
        HandlerError::Database(db) => Err(EngineError::State(StateReadError::new(db))),
        HandlerError::Fatal(f) => Err(EngineError::Execution(Box::new(f))),
        HandlerError::External(e) => Err(EngineError::Execution(Box::new(e))),
        HandlerError::InvalidNonce { expected, got } => {
            if got > expected {
                Ok(Refusal::Invalid(InvalidTransaction::NonceTooHigh {
                    tx: got,
                    state: expected,
                }))
            } else {
                Ok(Refusal::Invalid(InvalidTransaction::NonceTooLow {
                    tx: got,
                    state: expected,
                }))
            }
        }
        HandlerError::InvalidChainId { .. } => {
            Ok(Refusal::Invalid(InvalidTransaction::InvalidChainId))
        }
        HandlerError::MissingChainId => Ok(Refusal::Invalid(InvalidTransaction::MissingChainId)),
        HandlerError::IntrinsicGasTooLow { required, got } => Ok(Refusal::Invalid(
            InvalidTransaction::CallGasCostMoreThanGasLimit {
                initial_gas: required,
                gas_limit: got,
            },
        )),
        HandlerError::GasLimitBelowFloor { required, got } => Ok(Refusal::Invalid(
            InvalidTransaction::GasFloorMoreThanGasLimit {
                gas_floor: required,
                gas_limit: got,
            },
        )),
        HandlerError::InsufficientFunds { fee, balance } => {
            Ok(Refusal::Invalid(InvalidTransaction::LackOfFundForMaxFee {
                fee: Box::new(fee),
                balance: Box::new(balance),
            }))
        }
        HandlerError::RejectCallerWithCode => {
            Ok(Refusal::Invalid(InvalidTransaction::RejectCallerWithCode))
        }
        HandlerError::NonceOverflow => Ok(Refusal::Invalid(
            InvalidTransaction::NonceOverflowInTransaction,
        )),
        HandlerError::GasLimitMoreThanBlock { .. } => Ok(Refusal::Invalid(
            InvalidTransaction::CallerGasLimitMoreThanBlock,
        )),
        HandlerError::TxGasLimitGreaterThanCap { gas_limit, cap } => Ok(Refusal::Invalid(
            InvalidTransaction::TxGasLimitGreaterThanCap { gas_limit, cap },
        )),
        HandlerError::CreateInitCodeSizeLimit { .. } => Ok(Refusal::Invalid(
            InvalidTransaction::CreateInitCodeSizeLimit,
        )),
        HandlerError::FeeCapLessThanBaseFee { .. } => Ok(Refusal::Invalid(
            InvalidTransaction::GasPriceLessThanBasefee,
        )),
        HandlerError::EmptyAuthorizationList => {
            Ok(Refusal::Invalid(InvalidTransaction::EmptyAuthorizationList))
        }
        HandlerError::PriorityFeeGreaterThanMaxFee => Ok(Refusal::Invalid(
            InvalidTransaction::PriorityFeeGreaterThanMaxFee,
        )),
        // Unreachable: the envelope comes from a decoded non-blob transaction,
        // and EIP-8037's execution gas cap is off, so revm has no counterpart.
        err @ (HandlerError::UnsupportedTransactionType(_)
        | HandlerError::WrongTransactionType { .. }
        | HandlerError::IntrinsicGasGreaterThanCap { .. }
        | HandlerError::BlobFeeCapLessThanBlobBaseFee { .. }
        | HandlerError::EmptyBlobs
        | HandlerError::TooManyBlobs { .. }
        | HandlerError::BlobVersionNotSupported) => Err(EngineError::Execution(Box::new(err))),
    }
}

/// The revm form of `res`, the result of a transaction creating a contract
/// if `is_create`.
pub fn convert_result(
    res: TxResult<BaseEvmTypes>,
    is_create: bool,
) -> Result<ExecutionResult, EngineError> {
    let gas = ResultGas::new_with_state_gas(
        res.total_gas_spent,
        res.refunded,
        res.floor_gas,
        res.state_gas_spent,
    );
    if res.is_success() {
        let reason = if is_create {
            SuccessReason::Return
        } else {
            match res.stop {
                InstrStop::Return => SuccessReason::Return,
                InstrStop::SelfDestruct => SuccessReason::SelfDestruct,
                InstrStop::Stop => SuccessReason::Stop,
                _ => return Err(EngineError::Invariant("unmapped evm2 success stop")),
            }
        };
        let output = if is_create {
            Output::Create(res.output, res.created_address)
        } else {
            Output::Call(res.output)
        };
        Ok(ExecutionResult::Success {
            reason,
            gas,
            logs: res.logs,
            output,
        })
    } else if res.is_revert() {
        Ok(ExecutionResult::Revert {
            gas,
            logs: res.logs,
            output: res.output,
        })
    } else {
        let reason = match res.stop {
            InstrStop::OutOfGas => HaltReason::OutOfGas(OutOfGasError::Basic),
            InstrStop::MemoryOOG => HaltReason::OutOfGas(OutOfGasError::Memory),
            InstrStop::MemoryLimitOOG => HaltReason::OutOfGas(OutOfGasError::MemoryLimit),
            InstrStop::PrecompileOOG => HaltReason::OutOfGas(OutOfGasError::Precompile),
            InstrStop::InvalidOperandOOG => HaltReason::OutOfGas(OutOfGasError::InvalidOperand),
            InstrStop::ReentrancySentryOOG => HaltReason::OutOfGas(OutOfGasError::ReentrancySentry),
            InstrStop::OpcodeNotFound => HaltReason::OpcodeNotFound,
            InstrStop::InvalidFEOpcode => HaltReason::InvalidFEOpcode,
            InstrStop::InvalidJump => HaltReason::InvalidJump,
            InstrStop::NotActivated => HaltReason::NotActivated,
            InstrStop::StackUnderflow => HaltReason::StackUnderflow,
            InstrStop::StackOverflow => HaltReason::StackOverflow,
            InstrStop::OutOfOffset => HaltReason::OutOfOffset,
            InstrStop::CreateCollision => HaltReason::CreateCollision,
            InstrStop::PrecompileError => HaltReason::PrecompileError,
            InstrStop::NonceOverflow => HaltReason::NonceOverflow,
            InstrStop::CreateContractSizeLimit => HaltReason::CreateContractSizeLimit,
            InstrStop::CreateContractStartingWithEF => HaltReason::CreateContractStartingWithEF,
            InstrStop::CreateInitCodeSizeLimit => HaltReason::CreateInitCodeSizeLimit,
            InstrStop::StateChangeDuringStaticCall => HaltReason::StateChangeDuringStaticCall,
            InstrStop::CallNotAllowedInsideStatic => HaltReason::CallNotAllowedInsideStatic,
            InstrStop::CallTooDeep => HaltReason::CallTooDeep,
            InstrStop::OutOfFunds => HaltReason::OutOfFunds,
            InstrStop::InvalidImmediateEncoding => HaltReason::OpcodeNotFound,
            InstrStop::FatalExternalError
            | InstrStop::Stop
            | InstrStop::Return
            | InstrStop::SelfDestruct
            | InstrStop::Revert
            | InstrStop::Reload => {
                return Err(EngineError::Invariant("unexpected evm2 halt stop"));
            }
            _ => return Err(EngineError::Invariant("unmapped evm2 halt stop")),
        };
        Ok(ExecutionResult::Halt {
            reason,
            gas,
            logs: res.logs,
        })
    }
}

fn cache_changes(cache: &Cache) -> Result<BTreeMap<Address, AccountChange>, EngineError> {
    let mut changes = BTreeMap::new();
    for (&address, account) in &cache.accounts {
        let storage_entry = cache.storage.get(&address);
        let wiped = storage_entry.is_some_and(|s| s.wiped);
        let slots: BTreeMap<U256, U256> = storage_entry
            .map(|s| s.slots.iter().map(|(&k, &v)| (k, v)).collect())
            .unwrap_or_default();
        match account {
            None => {
                changes.insert(
                    address,
                    AccountChange {
                        info: None,
                        storage_reset: true,
                        storage: BTreeMap::new(),
                    },
                );
            }
            Some(info) => {
                let code = if info.code_hash == KECCAK256_EMPTY {
                    None
                } else {
                    info.code
                        .as_ref()
                        .or_else(|| cache.contracts.get(&info.code_hash))
                        .map(|c| RevmBytecode::new_raw(c.original_bytes()))
                };
                changes.insert(
                    address,
                    AccountChange {
                        info: Some(RevmAccountInfo {
                            balance: info.balance,
                            nonce: info.nonce,
                            code_hash: info.code_hash,
                            account_id: None,
                            code,
                        }),
                        storage_reset: wiped,
                        storage: slots,
                    },
                );
            }
        }
    }
    // Storage changes must belong to an account already loaded into `cache.accounts`.
    for (&address, storage) in &cache.storage {
        if changes.contains_key(&address) {
            continue;
        }
        if storage.wiped || !storage.slots.is_empty() {
            return Err(EngineError::Invariant(
                "storage modified for unloaded account",
            ));
        }
    }
    Ok(changes)
}

thread_local! {
    /// The [`DecodedTx::surcharge`] of the transaction [`transact`] runs.
    ///
    /// [`DecodedTx::surcharge`]: axion_evm_tx::DecodedTx::surcharge
    static SURCHARGE: Cell<u64> = const { Cell::new(0) };
    /// The 256-bit `(fee_cap, tip_cap)` of a transaction whose fee exceeds 128
    /// bits, carried past `TxEnvelope`'s 128-bit fields while [`transact`] runs.
    static WIDE_FEES: Cell<Option<(U256, Option<U256>)>> = const { Cell::new(None) };
}

/// Runs `tx` on `evm`, whose registry is [`tx_registry`]'s, with its SIP-5
/// surcharge on its intrinsic gas and its 256-bit fees when wide.
pub fn transact<'evm, 'host>(
    evm: &'evm mut Evm<'host, BaseEvmTypes>,
    tx: &axion_evm_tx::DecodedTx,
) -> HandlerResult<evm2::evm::ExecutedTx<'evm, 'host>> {
    SURCHARGE.set(tx.surcharge());
    WIDE_FEES.set(tx.wide.as_deref().map(|w| (w.fee_cap, w.tip_cap)));
    let executed = evm.transact(&to_envelope(tx));
    WIDE_FEES.set(None);
    SURCHARGE.set(0);
    executed
}

fn surcharge(intrinsic: &mut u64, floor_gas: &mut u64) {
    let surcharge = SURCHARGE.get();
    *intrinsic = intrinsic.saturating_add(surcharge);
    *floor_gas = floor_gas.saturating_add(surcharge);
}

/// Ethereum's transaction handling with the SIP-5 surcharge.
struct Surcharged;

impl TxHandlerHooks<BaseEvmTypes> for Surcharged {
    fn adjust_intrinsic_gas(
        _host: &mut Evm<'_, BaseEvmTypes>,
        _envelope: &TxEnvelope,
        intrinsic: &mut u64,
        _initial_state_gas: &mut u64,
        floor_gas: &mut u64,
    ) -> HandlerResult<()> {
        surcharge(intrinsic, floor_gas);
        Ok(())
    }
}

/// [`Surcharged`] with gas settlement without the coinbase tip.
struct DeferredFee;

impl TxHandlerHooks<BaseEvmTypes> for DeferredFee {
    fn adjust_intrinsic_gas(
        _host: &mut Evm<'_, BaseEvmTypes>,
        _envelope: &TxEnvelope,
        intrinsic: &mut u64,
        _initial_state_gas: &mut u64,
        floor_gas: &mut u64,
    ) -> HandlerResult<()> {
        surcharge(intrinsic, floor_gas);
        Ok(())
    }

    fn settle_transaction(
        host: &mut Evm<'_, BaseEvmTypes>,
        _envelope: &TxEnvelope,
        settlement: GasSettlement<BaseEvmTypes>,
    ) -> HandlerResult<TxResult<BaseEvmTypes>> {
        let (caller, gas_price, gas_limit) = (
            settlement.caller,
            settlement.gas_price,
            settlement.gas_limit,
        );
        let result = finalize_gas(host, settlement)?;
        if host.feature(EvmFeatures::FEE_CHARGE) {
            let refund = U256::from(gas_limit.saturating_sub(result.tx_gas_used())) * gas_price;
            host.state_mut().account(&caller)?.add_balance(refund);
        }
        Ok(result)
    }
}

/// Prepared state for `tx_registry`: `evm2`'s own `PreparedTx` on the fast
/// path, or our wide-fee equivalent when a fee exceeds 128 bits.
enum Prepared {
    Standard(PreparedTx),
    Wide(WidePrepared),
}

#[derive(Clone, Copy)]
struct WidePrepared {
    caller: Address,
    gas_price: U256,
    intrinsic: u64,
    initial_state_gas: u64,
    floor_gas: u64,
    sender_nonce: u64,
}

struct WideTx<'a> {
    caller: Address,
    chain_id: Option<u64>,
    allow_missing_chain_id: bool,
    nonce: u64,
    gas_limit: u64,
    to: TxKind,
    value: U256,
    input: &'a Bytes,
    access_list: Option<&'a revm::context_interface::transaction::AccessList>,
    auth_count: usize,
}

fn prepare_wide<H: TxHandlerHooks<BaseEvmTypes>>(
    host: &mut Evm<'_, BaseEvmTypes>,
    envelope: &TxEnvelope,
    tx: WideTx<'_>,
    fee_cap: U256,
    tip_cap: Option<U256>,
) -> HandlerResult<WidePrepared> {
    let version = host.version();
    validate_chain_id(version, tx.chain_id, tx.allow_missing_chain_id)?;
    let gas_price = match tip_cap {
        Some(tip) => {
            validate_priority_fee(version, fee_cap, tip)?;
            evm2_effective_gas_price(fee_cap, tip, host.block().basefee)
        }
        None => fee_cap,
    };
    validate_gas_price(version, gas_price, host.block().basefee)?;
    validate_tx_gas_limit_cap(version, tx.gas_limit)?;
    validate_block_gas_limit(version, tx.gas_limit, host.block().gas_limit)?;
    validate_create_initcode(version, tx.to, tx.input)?;
    if tx.nonce == u64::MAX {
        return Err(HandlerError::NonceOverflow);
    }
    let (al_accounts, al_slots) = tx.access_list.map_or((0, 0), access_list_counts);
    let (mut intrinsic, mut floor_gas) = intrinsic_and_floor_gas(
        version,
        tx.caller,
        tx.to,
        tx.input,
        al_accounts,
        al_slots,
        tx.value,
    );
    if tx.auth_count > 0 {
        let per_auth = version.gas_params.get(GasId::TxEip7702PerEmptyAccountCost);
        intrinsic = intrinsic.saturating_add((tx.auth_count as u64).saturating_mul(per_auth));
    }
    let mut initial_state_gas = 0;
    H::adjust_intrinsic_gas(
        host,
        envelope,
        &mut intrinsic,
        &mut initial_state_gas,
        &mut floor_gas,
    )?;
    let required = intrinsic.saturating_add(initial_state_gas);
    if tx.gas_limit < required {
        return Err(HandlerError::IntrinsicGasTooLow {
            required,
            got: tx.gas_limit,
        });
    }
    if tx.gas_limit < floor_gas {
        return Err(HandlerError::GasLimitBelowFloor {
            required: floor_gas,
            got: tx.gas_limit,
        });
    }
    validate_execution_gas_limit_cap(host.version(), tx.gas_limit, intrinsic, floor_gas)?;
    let max_upfront = U256::from(tx.gas_limit)
        .checked_mul(fee_cap)
        .and_then(|gas_cost| gas_cost.checked_add(tx.value))
        .ok_or(HandlerError::InsufficientFunds {
            fee: U256::MAX,
            balance: U256::ZERO,
        })?;
    let sender_nonce = validate_sender_and_bump_nonce(host, tx.caller, tx.nonce, max_upfront)?;
    warm_base_accounts(host, tx.to);
    if let Some(access_list) = tx.access_list {
        warm_access_list(host, access_list);
    }
    let effective_gas_cost = U256::from(tx.gas_limit) * gas_price;
    H::before_execution(host, envelope, tx.caller, effective_gas_cost)?;
    Ok(WidePrepared {
        caller: tx.caller,
        gas_price,
        intrinsic,
        initial_state_gas,
        floor_gas,
        sender_nonce,
    })
}

fn execute_wide<H: TxHandlerHooks<BaseEvmTypes>>(
    host: &mut Evm<'_, BaseEvmTypes>,
    envelope: &TxEnvelope,
    tx: WideTx<'_>,
    prepared: WidePrepared,
) -> HandlerResult<TxResult<BaseEvmTypes>> {
    let WidePrepared {
        caller,
        gas_price,
        intrinsic,
        initial_state_gas,
        floor_gas,
        sender_nonce,
    } = prepared;
    let (execution_gas_limit, reservoir) =
        initial_gas_and_reservoir(host.version(), tx.gas_limit, intrinsic, initial_state_gas);
    *host.tx_env_mut() = TxEnvExt {
        origin: caller,
        gas_price,
        chain_id: U256::from(host.version().chain_id),
        ..TxEnvExt::default()
    };
    let mut tx_gas =
        GasTracker::new_with_execution_gas_and_reservoir(execution_gas_limit, reservoir);
    let frame = prepare_initial_frame(
        host,
        caller,
        sender_nonce,
        tx.to,
        tx.input,
        tx.value,
        &mut tx_gas,
    )?;
    let result = execute_initial_frame(host, frame, &mut tx_gas, execution_gas_limit, reservoir)?;
    H::settle_transaction(
        host,
        envelope,
        GasSettlement {
            caller,
            gas_price,
            gas_limit: tx.gas_limit,
            floor_gas,
            initial_state_gas,
            result,
        },
    )
}

fn prepare_legacy<H: TxHandlerHooks<BaseEvmTypes>>(
    req: &mut TxRequest<'_, '_, BaseEvmTypes, TxLegacy>,
) -> HandlerResult<Prepared> {
    let Some((fee_cap, tip_cap)) = WIDE_FEES.get() else {
        return legacy::prepare_with_hooks::<BaseEvmTypes, H>(req).map(Prepared::Standard);
    };
    let caller = req.tx.signer();
    let tx = req.tx.inner();
    prepare_wide::<H>(
        req.host,
        req.envelope,
        WideTx {
            caller,
            chain_id: tx.chain_id,
            allow_missing_chain_id: true,
            nonce: tx.nonce,
            gas_limit: tx.gas_limit,
            to: tx.to,
            value: tx.value,
            input: &tx.input,
            access_list: None,
            auth_count: 0,
        },
        fee_cap,
        tip_cap,
    )
    .map(Prepared::Wide)
}

fn execute_legacy<H: TxHandlerHooks<BaseEvmTypes>>(
    req: TxRequest<'_, '_, BaseEvmTypes, TxLegacy>,
    prepared: Prepared,
) -> HandlerResult<TxResult<BaseEvmTypes>> {
    match prepared {
        Prepared::Standard(p) => legacy::execute_prepared::<BaseEvmTypes, H>(req, p),
        Prepared::Wide(p) => {
            let caller = req.tx.signer();
            let tx = req.tx.inner();
            execute_wide::<H>(
                req.host,
                req.envelope,
                WideTx {
                    caller,
                    chain_id: tx.chain_id,
                    allow_missing_chain_id: true,
                    nonce: tx.nonce,
                    gas_limit: tx.gas_limit,
                    to: tx.to,
                    value: tx.value,
                    input: &tx.input,
                    access_list: None,
                    auth_count: 0,
                },
                p,
            )
        }
    }
}

fn prepare_eip2930<H: TxHandlerHooks<BaseEvmTypes>>(
    req: &mut TxRequest<'_, '_, BaseEvmTypes, TxEip2930>,
) -> HandlerResult<Prepared> {
    let Some((fee_cap, tip_cap)) = WIDE_FEES.get() else {
        return eip2930::prepare_with_hooks::<BaseEvmTypes, H>(req).map(Prepared::Standard);
    };
    let caller = req.tx.signer();
    let tx = req.tx.inner();
    prepare_wide::<H>(
        req.host,
        req.envelope,
        WideTx {
            caller,
            chain_id: Some(tx.chain_id),
            allow_missing_chain_id: false,
            nonce: tx.nonce,
            gas_limit: tx.gas_limit,
            to: tx.to,
            value: tx.value,
            input: &tx.input,
            access_list: Some(&tx.access_list),
            auth_count: 0,
        },
        fee_cap,
        tip_cap,
    )
    .map(Prepared::Wide)
}

fn execute_eip2930<H: TxHandlerHooks<BaseEvmTypes>>(
    req: TxRequest<'_, '_, BaseEvmTypes, TxEip2930>,
    prepared: Prepared,
) -> HandlerResult<TxResult<BaseEvmTypes>> {
    match prepared {
        Prepared::Standard(p) => eip2930::execute_prepared::<BaseEvmTypes, H>(req, p),
        Prepared::Wide(p) => {
            let caller = req.tx.signer();
            let tx = req.tx.inner();
            execute_wide::<H>(
                req.host,
                req.envelope,
                WideTx {
                    caller,
                    chain_id: Some(tx.chain_id),
                    allow_missing_chain_id: false,
                    nonce: tx.nonce,
                    gas_limit: tx.gas_limit,
                    to: tx.to,
                    value: tx.value,
                    input: &tx.input,
                    access_list: Some(&tx.access_list),
                    auth_count: 0,
                },
                p,
            )
        }
    }
}

fn prepare_eip1559<H: TxHandlerHooks<BaseEvmTypes>>(
    req: &mut TxRequest<'_, '_, BaseEvmTypes, TxEip1559>,
) -> HandlerResult<Prepared> {
    let Some((fee_cap, tip_cap)) = WIDE_FEES.get() else {
        return eip1559::prepare_with_hooks::<BaseEvmTypes, H>(req).map(Prepared::Standard);
    };
    let caller = req.tx.signer();
    let tx = req.tx.inner();
    prepare_wide::<H>(
        req.host,
        req.envelope,
        WideTx {
            caller,
            chain_id: Some(tx.chain_id),
            allow_missing_chain_id: false,
            nonce: tx.nonce,
            gas_limit: tx.gas_limit,
            to: tx.to,
            value: tx.value,
            input: &tx.input,
            access_list: Some(&tx.access_list),
            auth_count: 0,
        },
        fee_cap,
        tip_cap,
    )
    .map(Prepared::Wide)
}

fn execute_eip1559<H: TxHandlerHooks<BaseEvmTypes>>(
    req: TxRequest<'_, '_, BaseEvmTypes, TxEip1559>,
    prepared: Prepared,
) -> HandlerResult<TxResult<BaseEvmTypes>> {
    match prepared {
        Prepared::Standard(p) => eip1559::execute_prepared::<BaseEvmTypes, H>(req, p),
        Prepared::Wide(p) => {
            let caller = req.tx.signer();
            let tx = req.tx.inner();
            execute_wide::<H>(
                req.host,
                req.envelope,
                WideTx {
                    caller,
                    chain_id: Some(tx.chain_id),
                    allow_missing_chain_id: false,
                    nonce: tx.nonce,
                    gas_limit: tx.gas_limit,
                    to: tx.to,
                    value: tx.value,
                    input: &tx.input,
                    access_list: Some(&tx.access_list),
                    auth_count: 0,
                },
                p,
            )
        }
    }
}

fn prepare_eip7702<H: TxHandlerHooks<BaseEvmTypes>>(
    req: &mut TxRequest<'_, '_, BaseEvmTypes, LazyTxEip7702>,
) -> HandlerResult<Prepared> {
    let Some((fee_cap, tip_cap)) = WIDE_FEES.get() else {
        return eip7702::prepare_with_hooks::<BaseEvmTypes, H>(req).map(Prepared::Standard);
    };
    let caller = req.tx.signer();
    let tx = req.tx.inner();
    let auth_count = tx.authorizations().len();
    if auth_count == 0 {
        return Err(HandlerError::EmptyAuthorizationList);
    }
    prepare_wide::<H>(
        req.host,
        req.envelope,
        WideTx {
            caller,
            chain_id: Some(tx.chain_id),
            allow_missing_chain_id: false,
            nonce: tx.nonce,
            gas_limit: tx.gas_limit,
            to: tx.to.into(),
            value: tx.value,
            input: &tx.input,
            access_list: Some(&tx.access_list),
            auth_count,
        },
        fee_cap,
        tip_cap,
    )
    .map(Prepared::Wide)
}

fn execute_eip7702<H: TxHandlerHooks<BaseEvmTypes>>(
    req: TxRequest<'_, '_, BaseEvmTypes, LazyTxEip7702>,
    prepared: Prepared,
) -> HandlerResult<TxResult<BaseEvmTypes>> {
    let Prepared::Wide(WidePrepared {
        caller,
        gas_price,
        intrinsic,
        initial_state_gas,
        floor_gas,
        sender_nonce,
    }) = prepared
    else {
        let Prepared::Standard(p) = prepared else {
            unreachable!()
        };
        return eip7702::execute_prepared::<BaseEvmTypes, H>(req, p);
    };
    let tx = req.tx.inner();
    let envelope = req.envelope;
    let chain_id = req.host.version().chain_id;
    *req.host.tx_env_mut() = TxEnvExt {
        origin: caller,
        gas_price,
        chain_id: U256::from(chain_id),
        ..TxEnvExt::default()
    };
    let (execution_gas_limit, reservoir) = initial_gas_and_reservoir(
        req.host.version(),
        tx.gas_limit,
        intrinsic,
        initial_state_gas,
    );
    let mut tx_gas =
        GasTracker::new_with_execution_gas_and_reservoir(execution_gas_limit, reservoir);
    let runtime_checkpoint = req.host.state_mut().checkpoint();
    let (auth_oog, execution_refund) = if req.host.feature(EvmFeatures::EIP2780) {
        let mut auth_charges = eip7702::RuntimeAuthCharges::new(
            req.host.version(),
            &mut tx_gas,
            caller,
            tx.to,
            tx.value,
        );
        let oog =
            eip7702::apply_auth_list(req.host, chain_id, tx.authorizations(), &mut auth_charges)?;
        (oog, 0)
    } else {
        let mut auth_refunds = eip7702::AuthRefunds::new(req.host.version());
        eip7702::apply_auth_list(req.host, chain_id, tx.authorizations(), &mut auth_refunds)?;
        (false, auth_refunds.execution_refund)
    };
    let frame = if auth_oog {
        halted_initial_frame(
            req.host,
            caller,
            tx.nonce,
            tx.to.into(),
            &tx.input,
            tx.value,
            &GasTracker::new_with_execution_gas_and_reservoir(execution_gas_limit, reservoir),
        )
    } else {
        prepare_initial_frame(
            req.host,
            caller,
            sender_nonce,
            tx.to.into(),
            &tx.input,
            tx.value,
            &mut tx_gas,
        )?
    };
    if frame.runtime_oog {
        let features = req.host.version().features;
        req.host.state_mut().rollback(runtime_checkpoint, features);
    }
    let mut result: MessageResult<BaseEvmTypes> =
        execute_initial_frame(req.host, frame, &mut tx_gas, execution_gas_limit, reservoir)?;
    result.gas.set_refunded(
        result
            .gas
            .refunded()
            .saturating_add(i64::try_from(execution_refund).unwrap_or(i64::MAX)),
    );
    H::settle_transaction(
        req.host,
        envelope,
        GasSettlement {
            caller,
            gas_price,
            gas_limit: tx.gas_limit,
            floor_gas,
            initial_state_gas,
            result,
        },
    )
}

/// `ethereum_tx_registry` with the hooks `H` and 256-bit fee support.
fn tx_registry<H: TxHandlerHooks<BaseEvmTypes> + 'static>(
    spec_id: Evm2SpecId,
) -> TxRegistry<BaseEvmTypes, TxResult<BaseEvmTypes>> {
    type T = BaseEvmTypes;
    let mut registry = TxRegistry::new().with_handler(
        0,
        TxEnvelope::as_legacy,
        handler(prepare_legacy::<H>, execute_legacy::<H>),
    );
    if spec_id.enables(Evm2SpecId::BERLIN) {
        registry.register(
            1,
            TxEnvelope::as_eip2930,
            handler(prepare_eip2930::<H>, execute_eip2930::<H>),
        );
    }
    if spec_id.enables(Evm2SpecId::LONDON) {
        registry.register(
            2,
            TxEnvelope::as_eip1559,
            handler(prepare_eip1559::<H>, execute_eip1559::<H>),
        );
    }
    if spec_id.enables(Evm2SpecId::CANCUN) {
        registry.register(
            3,
            TxEnvelope::as_eip4844,
            handler(
                eip4844::prepare_with_hooks::<T, H>,
                eip4844::execute_prepared::<T, H>,
            ),
        );
    }
    if spec_id.enables(Evm2SpecId::PRAGUE) {
        registry.register(
            4,
            TxEnvelope::as_eip7702,
            handler(prepare_eip7702::<H>, execute_eip7702::<H>),
        );
    }
    registry
}

/// An `evm2` instance over `db` that, unlike [`Evm2Sequential`]'s, leaves
/// the coinbase tip unpaid, for engines that credit fees themselves.
/// `balance_overflow` is set when a native call overflows a balance. Set
/// `registry_tx` to [`DecodedTx::is_registry`] before every transaction.
pub fn deferred_fee_evm<'a>(
    env: &'a Env,
    db: impl Evm2Database + 'a,
    natives: &'a dyn Natives,
    balance_overflow: &'a Cell<bool>,
    registry_tx: &'a Cell<bool>,
) -> Evm<'a, BaseEvmTypes> {
    let (exec_cfg, spec_id) = execution_config(env);
    Evm::new_with_execution_config(
        exec_cfg,
        spec_id,
        block_env(env),
        tx_registry::<DeferredFee>(spec_id),
        Db::new(db),
        Evm2Provider::new(spec_id, natives, env, balance_overflow, registry_tx),
    )
}

impl Engine for Evm2Sequential {
    fn execute(
        &self,
        env: &Env,
        txs: &[axion_evm_tx::DecodedTx],
        state: &dyn PreState,
        natives: &dyn Natives,
    ) -> Result<EngineOutput, EngineError> {
        let (exec_cfg, spec_id) = execution_config(env);
        let block = block_env(env);
        let registry = tx_registry::<Surcharged>(spec_id);
        let db = Db::new(StateDb { state, env });
        let balance_overflow = Cell::new(false);
        let registry_tx = Cell::new(false);
        let precompiles = Evm2Provider::new(spec_id, natives, env, &balance_overflow, &registry_tx);
        let mut evm =
            Evm::new_with_execution_config(exec_cfg, spec_id, block, registry, db, precompiles);

        let pq_active =
            axion_evm_tx::pq_active(|slot| state.storage(axion_evm_tx::PQ_REGISTRY, slot))
                .map_err(EngineError::State)?;
        let mut remaining = env.gas_limit;
        let mut outcomes = Vec::with_capacity(txs.len());
        let mut interrupted = crate::InterruptedBatches::default();

        for tx in txs {
            if let Some(reason) = interrupted.refusal(tx) {
                outcomes.push(Outcome::Rejected(reason));
                continue;
            }
            if tx.gas_limit() > remaining {
                interrupted.reject(tx);
                outcomes.push(Outcome::Rejected(Refusal::GasLimitReached));
                continue;
            }
            if pq_active
                && evm
                    .state()
                    .overlay_db()
                    .cache
                    .storage
                    .get(&axion_evm_tx::PQ_REGISTRY)
                    .is_some_and(|s| !s.slots.is_empty())
            {
                let cache = &evm.state().overlay_db().cache;
                let verdict = axion_evm_tx::live_authorization(
                    tx,
                    env.number,
                    |slot, need_value| {
                        let written = cache
                            .storage
                            .get(&axion_evm_tx::PQ_REGISTRY)
                            .and_then(|s| s.slots.get(&slot).copied());
                        if written.is_some() || !need_value {
                            Ok(written)
                        } else {
                            state.storage(axion_evm_tx::PQ_REGISTRY, slot).map(Some)
                        }
                    },
                    |slot| state.storage(axion_evm_tx::PQ_REGISTRY, slot),
                )
                .map_err(EngineError::State)?;
                if let Err(reason) = verdict {
                    interrupted.reject(tx);
                    outcomes.push(Outcome::Rejected(Refusal::Unauthorized(reason)));
                    continue;
                }
            }
            let is_create = tx.to().is_none();
            registry_tx.set(tx.is_registry());
            let executed = match transact(&mut evm, tx) {
                Ok(executed) => executed,
                Err(err) => {
                    if balance_overflow.get() {
                        return Err(EngineError::BalanceOverflow);
                    }
                    let refusal = map_handler_error(err)?;
                    interrupted.reject(tx);
                    outcomes.push(Outcome::Rejected(refusal));
                    continue;
                }
            };
            if balance_overflow.get() {
                return Err(EngineError::BalanceOverflow);
            }
            let gas_used = executed.result().tx_gas_used();
            let base_fee_reward = env.base_fee * U256::from(gas_used);
            check_balances_conserved(
                executed.account_changes().map(|a| {
                    (
                        a.original.map_or(U256::ZERO, |i| i.balance),
                        a.current.map_or(U256::ZERO, |i| i.balance),
                    )
                }),
                base_fee_reward,
            )?;
            let result = executed.commit();
            remaining = remaining.saturating_sub(gas_used);

            if !base_fee_reward.is_zero() {
                let db = evm.state_mut().overlay_db_mut();
                let mut info = db
                    .get_account(&env.coinbase)
                    .map_err(|err| EngineError::State(StateReadError::new(err)))?
                    .unwrap_or_default();
                info.balance = info
                    .balance
                    .checked_add(base_fee_reward)
                    .ok_or(EngineError::BalanceOverflow)?;
                db.cache.accounts.insert(env.coinbase, Some(info));
            }

            outcomes.push(Outcome::Executed(convert_result(result, is_create)?));
        }

        let changes = cache_changes(&evm.state().overlay_db().cache)?;
        Ok(EngineOutput { outcomes, changes })
    }
}
