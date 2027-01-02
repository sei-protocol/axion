//! Runs [`Natives`] inside revm, beside Ethereum's precompiles, against the
//! calling frame's journal, charged as sei-chain's `giga/evmonly` charges them.

use alloy_primitives::{Address, Bytes, Log, U256};
use revm::{
    context::{ContextError, ContextTr, JournalTr},
    context_interface::journaled_state::{account::JournaledAccountTr, JournalCheckpoint},
    handler::{EthPrecompiles, PrecompileProvider},
    interpreter::{CallInputs, CallScheme, Gas, InstructionResult, InterpreterResult},
    primitives::{hardfork::SpecId, AddressMap, AddressSet},
    state::{AccountInfo, Bytecode, EvmState},
};

use axion_evm_tx::DecodedTx;

use crate::natives::{NativeCall, NativeOutcome, NativeState, Natives};
use crate::{Env, SSTORE_SET};

const WARM_READ: u64 = 100;
const COLD_SLOAD: u64 = 2_100;
const SSTORE_RESET: u64 = 5_000;
const SSTORE_CLEARS_REFUND: u64 = 4_800;
const SSTORE_SENTRY: u64 = 2_300;
const LOG: u64 = 375;
const LOG_TOPIC: u64 = 375;
const LOG_DATA: u64 = 8;

/// Ethereum's precompiles, then `natives` at the addresses they leave free.
pub struct Provider<'a> {
    eth: EthPrecompiles,
    natives: &'a dyn Natives,
    env: &'a Env,
    warm: AddressSet,
    cold_originals: AddressMap<AccountInfo>,
    registry_tx: bool,
}

impl<'a> Provider<'a> {
    pub fn new(spec: SpecId, natives: &'a dyn Natives, env: &'a Env) -> Self {
        let mut provider = Self {
            eth: EthPrecompiles::new(spec),
            natives,
            env,
            warm: AddressSet::default(),
            cold_originals: AddressMap::default(),
            registry_tx: false,
        };
        provider.warm_all();
        provider
    }

    /// sei-chain warms its custom precompiles with Ethereum's.
    fn warm_all(&mut self) {
        self.warm = self.eth.warm_addresses().clone();
        self.warm.extend(self.natives.addresses().iter().copied());
    }

    /// Says which transaction runs next. Call it before every one.
    pub fn begin_tx(&mut self, tx: &DecodedTx) {
        self.cold_originals.clear();
        self.registry_tx = tx.is_registry();
    }

    /// Native access leaves a cold account cold. On its next load revm
    /// resets the original info to its current value, as if a new transaction
    /// had begun. Restore the transaction's actual starting point for balance
    /// conservation and Block-STM's write comparison.
    pub fn restore_originals(&mut self, state: &mut EvmState) {
        for (address, original) in self.cold_originals.drain() {
            if let Some(account) = state.get_mut(&address) {
                *account.original_info_mut() = original;
            }
        }
    }
}

impl<CTX: ContextTr> PrecompileProvider<CTX> for Provider<'_> {
    type Output = InterpreterResult;

    fn set_spec(&mut self, spec: <CTX::Cfg as revm::context::Cfg>::Spec) -> bool {
        let changed = <EthPrecompiles as PrecompileProvider<CTX>>::set_spec(&mut self.eth, spec);
        if changed {
            self.warm_all();
        }
        changed
    }

    fn run(
        &mut self,
        context: &mut CTX,
        inputs: &CallInputs,
    ) -> Result<Option<InterpreterResult>, String> {
        // The outermost call of a transaction is the first one it makes.
        let registry_tx = std::mem::take(&mut self.registry_tx);
        let address = inputs.bytecode_address;
        // Ethereum takes precedence. Its provider already returns None
        // on a miss, so do not probe the same table twice per call.
        if let Some(result) = self.eth.run(context, inputs)? {
            return Ok(Some(result));
        }
        if self.natives.addresses().binary_search(&address).is_err() {
            return Ok(None);
        }
        let input = inputs.input.bytes(context);
        let mut gas = Gas::new(inputs.gas_limit);
        let halt = |mut gas: Gas, result| {
            gas.spend_all();
            Ok(Some(InterpreterResult::new(result, Bytes::new(), gas)))
        };
        if input.len() > self.natives.max_input(address) {
            return halt(gas, InstructionResult::PrecompileError);
        }
        if !gas.record_regular_cost(self.natives.required_gas(address, &input)) {
            return halt(gas, InstructionResult::PrecompileOOG);
        }
        let delegate_call = inputs.scheme == CallScheme::DelegateCall;
        let call_code = inputs.scheme == CallScheme::CallCode;
        let mut state = JournalState::new(context, inputs.is_static, Some(gas.remaining()));
        state.cold_originals = Some(&mut self.cold_originals);
        if !inputs.is_static {
            state.materialize(address);
        }
        let call = NativeCall {
            caller: inputs.caller,
            address,
            value: inputs.value.get(),
            read_only: inputs.is_static,
            delegate_call,
            call_code,
            input: &input,
            registry_tx,
            env: self.env,
        };
        let outcome = self.natives.run(&call, &mut state);
        let (left, refund, failure) = state.finish();
        match failure {
            Some(Failure::Database) => return halt(gas, InstructionResult::FatalExternalError),
            Some(Failure::BalanceOverflow) => return Err(crate::BALANCE_OVERFLOW_ERROR.into()),
            Some(Failure::OutOfGas) => return halt(gas, InstructionResult::PrecompileOOG),
            Some(Failure::Other) => return halt(gas, InstructionResult::PrecompileError),
            None => {}
        }
        let spent = gas.remaining() - left;
        let _ = gas.record_regular_cost(spent);
        gas.record_refund(refund);
        let (result, output) = match outcome {
            NativeOutcome::Return(output) => (InstructionResult::Return, output),
            NativeOutcome::Revert(output) => (InstructionResult::Revert, output),
            NativeOutcome::Halt(_) => return halt(gas, InstructionResult::PrecompileError),
        };
        Ok(Some(InterpreterResult::new(result, output, gas)))
    }

    fn warm_addresses(&self) -> &AddressSet {
        &self.warm
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Failure {
    /// The database failed; the context holds its error.
    Database,
    /// A balance credit exceeded `2^256 - 1` wei.
    BalanceOverflow,
    OutOfGas,
    Other,
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "block hook failed: {self:?}")
    }
}

impl std::error::Error for Failure {}

/// [`NativeState`] over a revm journal. A read-only state, as in a static
/// call, refuses writes. With `gas`, access is paid
/// from it; without, as at the start or end of a block, it is free.
pub struct JournalState<'c, CTX: ContextTr> {
    context: &'c mut CTX,
    cold_originals: Option<&'c mut AddressMap<AccountInfo>>,
    read_only: bool,
    gas: Option<u64>,
    refund: i64,
    failure: Option<Failure>,
    checkpoints: Vec<(JournalCheckpoint, i64)>,
}

impl<'c, CTX: ContextTr> JournalState<'c, CTX> {
    pub fn new(context: &'c mut CTX, read_only: bool, gas: Option<u64>) -> Self {
        Self {
            context,
            cold_originals: None,
            read_only,
            gas,
            refund: 0,
            failure: None,
            checkpoints: Vec::new(),
        }
    }

    /// The gas left, the refund, and how the access failed, if it did.
    /// Checkpoints left open are committed.
    fn finish(mut self) -> (u64, i64, Option<Failure>) {
        for _ in self.checkpoints.drain(..) {
            self.context.journal_mut().checkpoint_commit();
        }
        (self.gas.unwrap_or(0), self.refund, self.failure)
    }

    /// Whether the access failed, which [`finish`] reports.
    pub(crate) fn failure(&self) -> Option<Failure> {
        self.failure
    }

    fn fail(&mut self, failure: Failure) {
        self.failure.get_or_insert(failure);
    }

    fn db<T, E>(&mut self, result: Result<T, E>) -> Option<T>
    where
        ContextError<<CTX::Db as revm::Database>::Error>: From<E>,
    {
        match result {
            Ok(value) => Some(value),
            Err(error) => {
                *self.context.error() = Err(ContextError::from(error));
                self.fail(Failure::Database);
                None
            }
        }
    }

    /// Runs `f` on the loaded account, or records the database error. As in
    /// sei-chain, reading an account through the state does not warm it.
    fn account<R>(
        &mut self,
        address: Address,
        f: impl FnOnce(&mut <CTX::Journal as JournalTr>::JournaledAccount<'_>) -> R,
    ) -> Option<R> {
        if self.failure.is_some() {
            return None;
        }
        let result = match self
            .context
            .journal_mut()
            .load_account_with_code_mut(address)
        {
            Ok(mut account) => {
                let result = f(&mut account.data);
                if account.is_cold {
                    if let Some(originals) = &mut self.cold_originals {
                        let loaded = account.data.account();
                        if loaded.is_touched() {
                            originals
                                .entry(address)
                                .or_insert_with(|| loaded.original_info());
                        }
                    }
                    account.data.unsafe_mark_cold();
                }
                Ok(result)
            }
            Err(error) => Err(error),
        };
        self.db(result)
    }

    fn charge(&mut self, cost: u64) -> bool {
        match &mut self.gas {
            None => true,
            Some(gas) if *gas >= cost => {
                *gas -= cost;
                true
            }
            Some(_) => {
                self.fail(Failure::OutOfGas);
                false
            }
        }
    }

    fn writable(&mut self) -> bool {
        if self.read_only {
            self.fail(Failure::Other);
            return false;
        }
        self.failure.is_none()
    }

    /// An account with no nonce and no code gets nonce 1, so the EVM keeps it
    /// and its storage.
    fn materialize(&mut self, address: Address) {
        self.account(address, |account| {
            let empty_code = account.code().is_none_or(|code| code.is_empty());
            if account.nonce() == 0 && empty_code {
                account.set_nonce(1);
            }
        });
    }
}

impl<CTX: ContextTr> NativeState for JournalState<'_, CTX> {
    fn balance(&mut self, address: Address) -> U256 {
        self.account(address, |account| *account.balance())
            .unwrap_or_default()
    }

    fn add_balance(&mut self, address: Address, amount: U256) {
        if !self.writable() {
            return;
        }
        if self.account(address, |account| account.incr_balance(amount)) == Some(false) {
            self.fail(Failure::BalanceOverflow);
        }
    }

    fn sub_balance(&mut self, address: Address, amount: U256) -> bool {
        if !self.writable() {
            return false;
        }
        match self.account(address, |account| account.decr_balance(amount)) {
            Some(true) => true,
            Some(false) => {
                self.fail(Failure::Other);
                false
            }
            None => false,
        }
    }

    fn nonce(&mut self, address: Address) -> u64 {
        self.account(address, |account| account.nonce())
            .unwrap_or(0)
    }

    fn set_nonce(&mut self, address: Address, nonce: u64) {
        if !self.writable() {
            return;
        }
        self.account(address, |account| account.set_nonce(nonce));
    }

    fn set_code(&mut self, address: Address, code: Bytes) {
        if !self.writable() {
            return;
        }
        self.account(address, |account| {
            account.set_code_and_hash_slow(Bytecode::new_raw(code))
        });
    }

    fn code(&mut self, address: Address) -> Bytes {
        self.account(address, |account| {
            account.code().map(|code| code.original_bytes())
        })
        .flatten()
        .unwrap_or_default()
    }

    fn storage(&mut self, address: Address, slot: U256) -> U256 {
        if self.failure.is_some() || self.account(address, |_| ()).is_none() {
            return U256::ZERO;
        }
        let loaded = self.context.journal_mut().sload(address, slot);
        let Some(load) = self.db(loaded) else {
            return U256::ZERO;
        };
        if !self.charge(if load.is_cold { COLD_SLOAD } else { WARM_READ }) {
            return U256::ZERO;
        }
        load.data
    }

    fn put_storage(&mut self, address: Address, slot: U256, value: U256) {
        if !self.writable() || self.account(address, |_| ()).is_none() {
            return;
        }
        let journal = self.context.journal_mut();
        journal.touch_account(address);
        let stored = journal.sstore(address, slot, value);
        self.db(stored);
    }

    fn set_storage(&mut self, address: Address, slot: U256, value: U256) {
        if !self.writable() {
            return;
        }
        if self.gas.is_some_and(|gas| gas <= SSTORE_SENTRY) {
            self.fail(Failure::OutOfGas);
            return;
        }
        self.materialize(address);
        if self.failure.is_some() {
            return;
        }
        let stored = self.context.journal_mut().sstore(address, slot, value);
        let Some(load) = self.db(stored) else {
            return;
        };
        let (original, current) = (load.data.original_value, load.data.present_value);
        let mut cost = if load.is_cold { COLD_SLOAD } else { 0 };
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
        if self.charge(cost) && self.gas.is_some() {
            self.refund += refund;
        }
    }

    fn log(&mut self, log: Log) {
        if !self.writable() {
            return;
        }
        let cost =
            LOG + LOG_TOPIC * log.topics().len() as u64 + LOG_DATA * log.data.data.len() as u64;
        if self.charge(cost) {
            self.context.journal_mut().log(log);
        }
    }

    fn failed(&self) -> bool {
        self.failure.is_some()
    }

    fn use_gas(&mut self, gas: u64) -> Option<bool> {
        self.gas
            .is_some()
            .then(|| self.failure.is_none() && self.charge(gas))
    }

    fn snapshot(&mut self) -> usize {
        let checkpoint = self.context.journal_mut().checkpoint();
        self.checkpoints.push((checkpoint, self.refund));
        self.checkpoints.len() - 1
    }

    fn revert_to(&mut self, snapshot: usize) {
        while self.checkpoints.len() > snapshot {
            if let Some((checkpoint, refund)) = self.checkpoints.pop() {
                self.context.journal_mut().checkpoint_revert(checkpoint);
                self.refund = refund;
            }
        }
    }
}
