//! The boundary between Seth and an EVM execution engine.
//!
//! An [`Engine`] runs the ordered, sender-recovered transactions of one block
//! against a read-only [`PreState`] and returns each transaction's
//! [`Outcome`] and the merged [`AccountChange`]s. Decoding, block validity,
//! receipts, the FlatKV apply and the lattice hash stay outside, so engines
//! are interchangeable as long as they reproduce [`Sequential`].

use std::collections::BTreeMap;
use std::{error::Error, fmt, io};

use alloy_primitives::{Address, Bytes, TxKind, B256, U256};
use revm::{
    bytecode::opcode::SLOTNUM,
    context::{
        result::{EVMError, ExecutionResult},
        BlockEnv, Cfg, CfgEnv, Context, JournalTr, TxEnv,
    },
    context_interface::{
        block::BlobExcessGasAndPrice,
        cfg::{gas_params::Eip2780TxInfo, GasParams},
    },
    database::{AccountState, CacheDB},
    handler::{
        instructions::EthInstructions, validation::validate_initial_tx_gas_with_gas_params,
        EthFrame, MainnetContext,
    },
    interpreter::{
        instructions::{gas_table_spec, instruction_table},
        interpreter::EthInterpreter,
        InitialAndFloorGas, Instruction,
    },
    primitives::{StorageKey, StorageValue},
    state::{AccountInfo, Bytecode},
    Database, DatabaseRef, ExecuteCommitEvm, ExecuteEvm, MainContext,
};
use seth_evm_tx::DecodedTx;

mod hooks;
mod natives;
mod provider;

pub use hooks::{begin_block, end_block, merge, Overlay};
pub use natives::{
    HookError, NativeCall, NativeOutcome, NativeState, Natives, NoNatives, MAX_INPUT,
};
pub use provider::{JournalState, Provider};

pub use revm::context::result::InvalidTransaction;
pub use revm::primitives::hardfork::SpecId;

/// The block an engine executes in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Env {
    pub chain_id: u64,
    /// The fork. `SpecId::AMSTERDAM` is Sei's Amsterdam, which [`Env::cfg`] narrows.
    pub spec: SpecId,
    pub number: u64,
    pub timestamp: u64,
    pub gas_limit: u64,
    pub coinbase: Address,
    pub base_fee: u64,
    pub prevrandao: B256,
    pub parent_hash: B256,
}

impl Env {
    /// `BLOCKHASH`: only the parent block is visible.
    pub fn block_hash(&self, number: u64) -> B256 {
        if number + 1 == self.number {
            self.parent_hash
        } else {
            B256::ZERO
        }
    }

    pub fn cfg(&self) -> CfgEnv {
        let mut cfg = cfg(self.spec);
        cfg.chain_id = self.chain_id;
        cfg.tx_chain_id_check = false;
        cfg
    }

    pub fn block(&self) -> BlockEnv {
        BlockEnv {
            number: U256::from(self.number),
            timestamp: U256::from(self.timestamp),
            gas_limit: self.gas_limit,
            beneficiary: self.coinbase,
            basefee: self.base_fee,
            difficulty: U256::ZERO,
            prevrandao: Some(self.prevrandao),
            blob_excess_gas_and_price: Some(BlobExcessGasAndPrice {
                excess_blob_gas: 0,
                blob_gasprice: 0,
            }),
            slot_num: 0,
        }
    }

    /// The whole fee of a transaction, credited to `COINBASE`.
    pub fn fee(&self, tx: &DecodedTx, gas_used: u64) -> U256 {
        U256::from(effective_gas_price(tx, self.base_fee)) * U256::from(gas_used)
    }
}

/// A failed read from the backing state.
#[derive(Debug)]
pub struct StateReadError(io::Error);

impl StateReadError {
    /// Preserves the backend error as the source of the read failure.
    #[cold]
    pub fn new(error: impl Into<Box<dyn Error + Send + Sync>>) -> Self {
        Self(io::Error::other(error))
    }
}

impl fmt::Display for StateReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl Error for StateReadError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.0.get_ref().map(|source| source as _)
    }
}

impl revm::database_interface::DBErrorMarker for StateReadError {}

/// Reads the state before the block. An absent account is `Ok(None)`.
pub trait PreState: Sync {
    fn account(&self, address: Address) -> Result<Option<AccountInfo>, StateReadError>;
    /// [`account`](Self::account), except that `code` may be `None` where
    /// [`code_by_hash`](Self::code_by_hash) of its `code_hash` returns it.
    /// That skips a clone of the shared code when only the rest is needed.
    fn account_without_code(
        &self,
        address: Address,
    ) -> Result<Option<AccountInfo>, StateReadError> {
        self.account(address)
    }
    fn storage(&self, address: Address, slot: U256) -> Result<U256, StateReadError>;
    fn code_by_hash(&self, hash: B256) -> Result<Bytecode, StateReadError>;
}

/// What happened to one transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// It cannot be applied: it does not fit the remaining block gas, or its
    /// nonce or balance is wrong. It uses no gas and changes no state.
    Rejected,
    Executed(ExecutionResult),
}

/// The state of one account after the block.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AccountChange {
    /// `None` when the account is absent after the block.
    pub info: Option<AccountInfo>,
    /// Storage the account had before the block is gone; only `storage` remains.
    pub storage_reset: bool,
    /// Every slot the block may have changed, with its value after the block.
    pub storage: BTreeMap<U256, U256>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineOutput {
    pub outcomes: Vec<Outcome>,
    pub changes: BTreeMap<Address, AccountChange>,
}

#[derive(Debug)]
pub enum EngineError {
    /// The backing state could not be read.
    State(StateReadError),
    /// Transaction execution failed.
    Execution(Box<dyn Error + Send + Sync>),
    /// A begin-block or end-block hook could not complete.
    Hook(HookError),
    /// The engine could not assemble a consistent block result.
    Invariant(&'static str),
}

impl fmt::Display for EngineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::State(error) => error.fmt(f),
            Self::Execution(error) => fmt::Display::fmt(error, f),
            Self::Hook(error) => error.fmt(f),
            Self::Invariant(message) => f.write_str(message),
        }
    }
}

impl Error for EngineError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::State(error) => Some(error),
            Self::Execution(error) => Some(error.as_ref()),
            Self::Hook(error) => Some(error.as_ref()),
            Self::Invariant(_) => None,
        }
    }
}

impl From<EVMError<StateReadError>> for EngineError {
    fn from(error: EVMError<StateReadError>) -> Self {
        match error {
            EVMError::Database(error) => Self::State(error),
            error => Self::Execution(Box::new(error)),
        }
    }
}

/// Executes the transactions of one block in order. Every engine MUST return
/// the outcomes and the state after the block that [`Sequential`] returns;
/// `changes` MAY also list accounts the block only read.
pub trait Engine: Sync {
    fn execute(
        &self,
        env: &Env,
        txs: &[DecodedTx],
        state: &dyn PreState,
        natives: &dyn Natives,
    ) -> Result<EngineOutput, EngineError>;
}

/// Geth's effective gas price: `min(fee_cap, base_fee + tip)`, or the gas price of a legacy tx.
pub fn effective_gas_price(tx: &DecodedTx, base_fee: u64) -> u128 {
    let fee_cap = tx.max_fee_per_gas();
    match tx.max_priority_fee_per_gas() {
        Some(tip) => u128::from(base_fee).saturating_add(tip).min(fee_cap),
        None => fee_cap,
    }
}

pub fn tx_env(tx: &DecodedTx) -> TxEnv {
    let mut env = TxEnv {
        tx_type: tx.tx_type(),
        caller: Address::from(tx.sender),
        gas_limit: tx.gas_limit(),
        gas_price: tx.max_fee_per_gas(),
        kind: tx
            .to()
            .map(Address::from)
            .map(TxKind::Call)
            .unwrap_or(TxKind::Create),
        value: tx.value(),
        data: Bytes::copy_from_slice(tx.input()),
        nonce: tx.nonce(),
        chain_id: tx.chain_id(),
        access_list: tx.access_list().cloned().unwrap_or_default(),
        gas_priority_fee: tx.max_priority_fee_per_gas(),
        blob_hashes: Vec::new(),
        max_fee_per_blob_gas: 0,
        authorization_list: Vec::new(),
    };
    if let Some(auth) = tx.authorization_list() {
        env.set_signed_authorization(auth.to_vec());
    }
    env
}

/// The spec revm gas-prices `spec` with. Sei's Amsterdam keeps Osaka's gas
/// schedule: it adopts none of Amsterdam's repricings.
fn gas_spec(spec: SpecId) -> SpecId {
    spec.min(SpecId::OSAKA)
}

/// The revm configuration of `spec`. `SpecId::AMSTERDAM` stands for Sei's
/// Amsterdam: Osaka with EIP-7708, EIP-7954, EIP-8024 and EIP-8246, without
/// EIP-8037 state gas or EIP-2780 intrinsic gas.
fn cfg(spec: SpecId) -> CfgEnv {
    let mut cfg = CfgEnv::new_with_spec_and_gas_params(spec, GasParams::new_spec(gas_spec(spec)));
    cfg.enable_amsterdam_eip8037 = false;
    cfg.enable_amsterdam_eip2780 = false;
    cfg
}

/// The opcodes of `spec` at Osaka's static gas. Sei's Amsterdam leaves
/// SLOTNUM undefined.
fn instructions<DB: Database>(spec: SpecId) -> EthInstructions<EthInterpreter, MainnetContext<DB>> {
    let mut instructions =
        EthInstructions::new(instruction_table(), gas_table_spec(gas_spec(spec)), spec);
    instructions.insert_instruction(SLOTNUM, Instruction::unknown(), 0);
    instructions
}

/// The EIP-7825 gas cap and the initcode size limit of `spec`.
pub fn tx_limits(spec: SpecId) -> (u64, usize) {
    let cfg = cfg(spec);
    (cfg.tx_gas_limit_cap(), cfg.max_initcode_size())
}

/// The gas `tx` is charged under `spec` before it runs, or why the engine
/// refuses it for want of that gas or of its EIP-7623 calldata floor.
pub fn initial_gas(tx: &DecodedTx, spec: SpecId) -> Result<InitialAndFloorGas, InvalidTransaction> {
    let cfg = cfg(spec);
    let tx = tx_env(tx);
    let eip2780 = cfg.is_amsterdam_eip2780_enabled().then(|| Eip2780TxInfo {
        value: tx.value,
        is_self_transfer: tx.kind.to() == Some(&tx.caller),
    });
    validate_initial_tx_gas_with_gas_params(
        tx,
        spec,
        cfg.gas_params(),
        cfg.is_eip7623_disabled(),
        cfg.is_amsterdam_eip8037_enabled(),
        cfg.tx_gas_limit_cap(),
        eip2780,
    )
}

/// Runs `tx` on top of `state` in `env` and discards its effects, as `eth_call` does.
pub fn call(
    env: &Env,
    state: &dyn PreState,
    natives: &dyn Natives,
    tx: TxEnv,
) -> Result<ExecutionResult, EngineError> {
    let mut evm = evm(env, CacheDB::new(StateDb { state, env }), natives);
    // A call is not a transaction, so the EIP-7825 cap does not bound its gas.
    evm.ctx.cfg.tx_gas_limit_cap = Some(u64::MAX);
    evm.transact(tx)
        .map(|outcome| outcome.result)
        .map_err(EngineError::from)
}

/// The mainnet EVM of a context, with `natives` beside Ethereum's precompiles.
pub type NativeEvm<'a, DB> = revm::context::Evm<
    MainnetContext<DB>,
    (),
    EthInstructions<EthInterpreter, MainnetContext<DB>>,
    Provider<'a>,
    EthFrame<EthInterpreter>,
>;

/// Builds the EVM every engine runs `env`'s transactions on.
pub fn evm<'a, DB: Database>(env: &'a Env, db: DB, natives: &'a dyn Natives) -> NativeEvm<'a, DB> {
    revm::context::Evm {
        ctx: Context::mainnet()
            .with_db(db)
            .with_cfg(env.cfg())
            .with_block(env.block()),
        inspector: (),
        instruction: instructions(env.spec),
        precompiles: Provider::new(env.spec, natives, env),
        frame_stack: revm::context::FrameStack::new_prealloc(8),
    }
}

/// The reference engine: one transaction after another on one thread.
#[derive(Debug, Clone, Copy, Default)]
pub struct Sequential;

impl Engine for Sequential {
    fn execute(
        &self,
        env: &Env,
        txs: &[DecodedTx],
        state: &dyn PreState,
        natives: &dyn Natives,
    ) -> Result<EngineOutput, EngineError> {
        let mut evm = evm(env, CacheDB::new(StateDb { state, env }), natives);
        let mut remaining = env.gas_limit;
        let mut outcomes = Vec::with_capacity(txs.len());
        for tx in txs {
            if tx.gas_limit() > remaining {
                outcomes.push(Outcome::Rejected);
                continue;
            }
            let outcome = match evm.transact(tx_env(tx)) {
                Ok(outcome) => outcome,
                Err(EVMError::Transaction(_)) => {
                    outcomes.push(Outcome::Rejected);
                    continue;
                }
                Err(other) => return Err(other.into()),
            };
            let gas_used = outcome.result.tx_gas_used();
            remaining = remaining.saturating_sub(gas_used);
            evm.commit(outcome.state);
            // revm pays the coinbase the tip; Giga also credits it the base fee.
            let base_fee_reward = U256::from(env.base_fee) * U256::from(gas_used);
            if !base_fee_reward.is_zero() {
                let db = evm.ctx.journaled_state.db_mut();
                let mut info = db
                    .basic(env.coinbase)
                    .map_err(EngineError::State)?
                    .unwrap_or_default();
                info.balance += base_fee_reward;
                db.insert_account_info(env.coinbase, info);
            }
            outcomes.push(Outcome::Executed(outcome.result));
        }
        let changes = cache_changes(&evm.ctx.journaled_state.db().cache);
        Ok(EngineOutput { outcomes, changes })
    }
}

/// What a [`CacheDB`] over the pre-state holds after its writes.
fn cache_changes(cache: &revm::database::Cache) -> BTreeMap<Address, AccountChange> {
    cache
        .accounts
        .iter()
        .map(|(address, account)| {
            let info = account.info().map(|mut info| {
                if info.code.is_none() {
                    info.code = cache.contracts.get(&info.code_hash).cloned();
                }
                info
            });
            let change = AccountChange {
                info,
                storage_reset: matches!(
                    account.account_state,
                    AccountState::StorageCleared | AccountState::NotExisting
                ),
                storage: account.storage.iter().map(|(k, v)| (*k, *v)).collect(),
            };
            (*address, change)
        })
        .collect()
}

struct StateDb<'a> {
    state: &'a dyn PreState,
    env: &'a Env,
}

impl DatabaseRef for StateDb<'_> {
    type Error = StateReadError;

    fn basic_ref(&self, address: Address) -> Result<Option<AccountInfo>, Self::Error> {
        self.state.account(address)
    }

    fn code_by_hash_ref(&self, code_hash: B256) -> Result<Bytecode, Self::Error> {
        self.state.code_by_hash(code_hash)
    }

    fn storage_ref(
        &self,
        address: Address,
        index: StorageKey,
    ) -> Result<StorageValue, Self::Error> {
        self.state.storage(address, index)
    }

    fn block_hash_ref(&self, number: u64) -> Result<B256, Self::Error> {
        Ok(self.env.block_hash(number))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_parent_block_hash_is_visible() {
        let env = Env {
            chain_id: 1,
            spec: SpecId::AMSTERDAM,
            number: 5,
            timestamp: 0,
            gas_limit: 1,
            coinbase: Address::ZERO,
            base_fee: 0,
            prevrandao: B256::ZERO,
            parent_hash: B256::from([9; 32]),
        };
        assert_eq!(env.block_hash(4), B256::from([9; 32]));
        assert_eq!(env.block_hash(3), B256::ZERO);
        assert_eq!(env.block_hash(5), B256::ZERO);
    }
}
