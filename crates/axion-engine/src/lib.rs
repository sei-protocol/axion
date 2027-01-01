//! The boundary between Axion and an EVM execution engine.
//!
//! An [`Engine`] runs the ordered, sender-recovered transactions of one block
//! against a read-only [`PreState`] and returns each transaction's
//! [`Outcome`] and the merged [`AccountChange`]s. Decoding, block validity,
//! receipts, the FlatKV apply and the lattice hash stay outside, so engines
//! are interchangeable as long as they reproduce [`Sequential`].

use std::collections::BTreeMap;
use std::sync::OnceLock;
use std::{error::Error, fmt, io};

use alloy_primitives::{address, hex, Address, TxKind, B256, U256};
use axion_evm_tx::DecodedTx;
use revm::{
    bytecode::opcode::SLOTNUM,
    context::{
        result::{EVMError, ExecResultAndState, ExecutionResult, HaltReason},
        transaction::{RecoveredAuthority, RecoveredAuthorization},
        BlockEnv, CfgEnv, Context, ContextSetters, ContextTr, JournalTr, TxEnv,
    },
    context_interface::{
        block::BlobExcessGasAndPrice,
        cfg::gas_params::{Eip2780TxInfo, GasId, GasParams},
    },
    database::{AccountState, CacheDB},
    handler::{
        instructions::EthInstructions,
        validation::{validate_initial_tx_gas_with_gas_params, validate_tx_env},
        EthFrame, EvmTr, EvmTrError, FrameResult, FrameTr, Handler, MainnetContext,
    },
    interpreter::{
        instructions::{gas_table_spec, instruction_table},
        interpreter::EthInterpreter,
        interpreter_action::FrameInit,
        InitialAndFloorGas, Instruction,
    },
    primitives::{StorageKey, StorageValue},
    state::{AccountInfo, Bytecode, EvmState},
    Database, DatabaseRef, ExecuteCommitEvm, ExecuteEvm, MainContext,
};

pub mod evm2;
mod hooks;
mod natives;
mod provider;

pub use evm2::Evm2Sequential;
pub use hooks::{begin_block, end_block, merge, Overlay};
pub use natives::{
    BlockFees, HookError, NativeCall, NativeOutcome, NativeState, Natives, NoNatives, MAX_INPUT,
};
pub use provider::{JournalState, Provider};

pub use revm::context::{result::InvalidTransaction, Cfg};
pub use revm::primitives::hardfork::SpecId;

/// Default call gas cap before Osaka is scheduled, matching sei-chain's
/// `defaultCallGasCap` (`evmrpc`'s `simulation_gas_limit` default).
pub const DEFAULT_CALL_GAS_CAP: u64 = 10_000_000;

/// Timestamp-gated EVM fork schedule, matching sei-chain's `OsakaTime` and
/// `SeiAmsterdamTime` activation rules.
///
/// Before `osaka_time`, blocks execute under [`SpecId::PRAGUE`]. From
/// `osaka_time` onward they execute under [`SpecId::OSAKA`], and from
/// `sei_amsterdam_time` onward under [`SpecId::AMSTERDAM`] (narrowed by
/// [`Env::cfg`] to Sei's Amsterdam subset).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForkSchedule {
    /// Unix timestamp (seconds) when Osaka activates, or `None` if unscheduled.
    pub osaka_time: Option<u64>,
    /// Unix timestamp (seconds) when Sei Amsterdam activates, or `None` if unscheduled.
    pub sei_amsterdam_time: Option<u64>,
}

impl ForkSchedule {
    /// Both Osaka and Sei Amsterdam active from genesis (timestamp 0).
    pub const AMSTERDAM_AT_GENESIS: Self = Self {
        osaka_time: Some(0),
        sei_amsterdam_time: Some(0),
    };

    /// Osaka active from genesis; Sei Amsterdam unscheduled.
    pub const OSAKA_AT_GENESIS: Self = Self {
        osaka_time: Some(0),
        sei_amsterdam_time: None,
    };

    /// Neither Osaka nor Sei Amsterdam scheduled (Prague only).
    pub const PRAGUE: Self = Self {
        osaka_time: None,
        sei_amsterdam_time: None,
    };

    /// Validates fork activation order: Sei Amsterdam requires Osaka at or
    /// before it.
    pub const fn validate(&self) -> Result<(), &'static str> {
        match (self.osaka_time, self.sei_amsterdam_time) {
            (None, Some(_)) => Err("sei_amsterdam_time requires osaka_time"),
            (Some(osaka), Some(amsterdam)) if amsterdam < osaka => {
                Err("sei_amsterdam_time must not precede osaka_time")
            }
            _ => Ok(()),
        }
    }

    /// Resolves the active EVM fork at block `timestamp` (Unix seconds).
    #[inline]
    pub const fn spec_at(&self, timestamp: u64) -> SpecId {
        if let Some(t) = self.sei_amsterdam_time {
            if timestamp >= t {
                return SpecId::AMSTERDAM;
            }
        }
        if let Some(t) = self.osaka_time {
            if timestamp >= t {
                return SpecId::OSAKA;
            }
        }
        SpecId::PRAGUE
    }

    /// Gas cap for `eth_call` and `eth_estimateGas`: the EIP-7825 transaction
    /// gas cap once Osaka is scheduled, and [`DEFAULT_CALL_GAS_CAP`] before.
    pub fn call_gas_cap(&self) -> u64 {
        if self.osaka_time.is_some() {
            tx_gas_cap(SpecId::OSAKA)
        } else {
            DEFAULT_CALL_GAS_CAP
        }
    }
}

impl Default for ForkSchedule {
    fn default() -> Self {
        Self::AMSTERDAM_AT_GENESIS
    }
}

/// The EIP-2935 history storage contract every chain holds from its initial
/// height.
pub const HISTORY_STORAGE_ADDRESS: Address = address!("0x0000F90827F1C53a10cb7A02335B175320002935");

/// The code of [`HISTORY_STORAGE_ADDRESS`].
pub const HISTORY_STORAGE_CODE: &[u8] = &hex!("3373fffffffffffffffffffffffffffffffffffffffe14604657602036036042575f35600143038111604257611fff81430311604257611fff9006545f5260205ff35b5f5ffd5b5f35611fff60014303065500");

/// The blocks [`HISTORY_STORAGE_ADDRESS`] keeps a hash for, one slot each.
const HISTORY_SERVE_WINDOW: u64 = 8191;

/// The most recent blocks `BLOCKHASH` answers for.
const BLOCKHASH_WINDOW: u64 = 256;

/// The gas an `SSTORE` costs to set a slot from zero, in place of EIP-2200's 20,000.
pub const SSTORE_SET: u64 = 72_000;

/// `spec`'s gas table with Sei's [`SSTORE_SET`].
fn gas_params(spec: SpecId) -> GasParams {
    static TABLES: [OnceLock<GasParams>; 256] = [const { OnceLock::new() }; 256];
    TABLES[spec as usize]
        .get_or_init(|| {
            let mut params = GasParams::new_spec(spec);
            let set = SSTORE_SET - params.sstore_static_gas();
            params.override_gas([
                (GasId::sstore_set_without_load_cost(), set),
                (GasId::sstore_set_refund(), set),
            ]);
            params
        })
        .clone()
}

/// The block an engine executes in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Env {
    pub chain_id: u64,
    /// The fork. `SpecId::AMSTERDAM` is Sei's Amsterdam, which [`Env::cfg`] narrows.
    pub spec: SpecId,
    pub number: u64,
    /// Unix seconds: `TIMESTAMP`.
    pub timestamp: u64,
    /// Unix nanoseconds mod 2^64, which Sei precompiles read as the time.
    pub time_nanos: u64,
    pub gas_limit: u64,
    pub coinbase: Address,
    pub base_fee: U256,
    pub prevrandao: B256,
    pub parent_hash: B256,
    /// The epoch the block is in, when the block knows it.
    pub epoch: Option<u64>,
    /// The epoch the block is the last block of, when it closes one.
    pub closing_epoch: Option<u64>,
}

impl Env {
    pub fn needs_wide_base_fee(&self) -> bool {
        self.base_fee > U256::from(u64::MAX)
    }

    /// `BLOCKHASH(number)`: the parent's hash, or the word `history` reads
    /// from the EIP-2935 slot of `number`, for the last 256 blocks.
    pub fn block_hash<E>(
        &self,
        number: u64,
        history: impl FnOnce(U256) -> Result<U256, E>,
    ) -> Result<B256, E> {
        if number >= self.number || self.number - number > BLOCKHASH_WINDOW {
            return Ok(B256::ZERO);
        }
        if number + 1 == self.number && self.parent_hash != B256::ZERO {
            return Ok(self.parent_hash);
        }
        history(U256::from(number % HISTORY_SERVE_WINDOW)).map(B256::from)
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
            basefee: self.base_fee.saturating_to(),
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
        effective_gas_price(tx, self.base_fee) * U256::from(gas_used)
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Log {
    pub address: [u8; 20],
    pub topics: Vec<[u8; 32]>,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Receipt {
    pub tx_type: u8,
    pub status: bool,
    pub gas_used: u64,
    pub cumulative_gas_used: u64,
    pub effective_gas_price: U256,
    pub logs: Vec<Log>,
    pub bloom: [u8; 256],
    pub tx_hash: [u8; 32],
    pub tx_index: u64,
    pub sender: [u8; 20],
    pub to: Option<[u8; 20]>,
    pub contract_address: Option<[u8; 20]>,
}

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
    Rejected(Refusal),
    Executed(ExecutionResult),
}

/// Why a block rejects a transaction without running it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Rejection {
    GasLimitReached,
    NonceTooHigh,
    NonceTooLow,
    InsufficientFunds,
    Other,
}

impl Rejection {
    pub const ALL: [Self; 5] = [
        Self::GasLimitReached,
        Self::NonceTooHigh,
        Self::NonceTooLow,
        Self::InsufficientFunds,
        Self::Other,
    ];

    /// The reason the engine gives for refusing a transaction with `error`.
    pub fn of(error: &InvalidTransaction) -> Self {
        match error {
            InvalidTransaction::NonceTooHigh { .. } => Self::NonceTooHigh,
            InvalidTransaction::NonceTooLow { .. } => Self::NonceTooLow,
            InvalidTransaction::LackOfFundForMaxFee { .. } => Self::InsufficientFunds,
            _ => Self::Other,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::GasLimitReached => "gas_limit_reached",
            Self::NonceTooHigh => "nonce_too_high",
            Self::NonceTooLow => "nonce_too_low",
            Self::InsufficientFunds => "insufficient_funds",
            Self::Other => "other",
        }
    }
}

/// The error a block rejects a transaction with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// It does not fit the gas the block has left.
    GasLimitReached,
    /// Execution refuses it before charging gas.
    Invalid(InvalidTransaction),
    /// SIP-5 refuses its authorization, for this reason.
    Unauthorized(&'static str),
}

impl Refusal {
    /// The metric reason of the refusal.
    pub fn reason(&self) -> Rejection {
        match self {
            Self::GasLimitReached => Rejection::GasLimitReached,
            Self::Invalid(error) => Rejection::of(error),
            Self::Unauthorized(_) => Rejection::Other,
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::GasLimitReached => f.write_str("gas limit reached"),
            Self::Invalid(error) => fmt::Display::fmt(error, f),
            Self::Unauthorized(why) => write!(f, "unauthorized: {why}"),
        }
    }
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
    /// A balance credit exceeded `2^256 - 1` wei.
    BalanceOverflow,
    /// The engine could not assemble a consistent block result.
    Invariant(&'static str),
}

/// Sentinel error string used to propagate a native balance overflow through revm.
pub(crate) const BALANCE_OVERFLOW_ERROR: &str = "balance credit overflow";

impl fmt::Display for EngineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::State(error) => error.fmt(f),
            Self::Execution(error) => fmt::Display::fmt(error, f),
            Self::Hook(error) => error.fmt(f),
            Self::BalanceOverflow => f.write_str("balance credit exceeds 2^256 - 1 wei"),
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
            Self::BalanceOverflow | Self::Invariant(_) => None,
        }
    }
}

impl From<EVMError<StateReadError>> for EngineError {
    fn from(error: EVMError<StateReadError>) -> Self {
        match error {
            EVMError::Database(error) => Self::State(error),
            EVMError::Custom(ref msg) if msg == BALANCE_OVERFLOW_ERROR => Self::BalanceOverflow,
            error => Self::Execution(Box::new(error)),
        }
    }
}

/// Checks that the balances of a transaction's accounts were conserved, given
/// `uncredited_fee` deducted from the sender and not yet credited to `COINBASE`.
/// Any discrepancy indicates a balance-credit overflow in the VM.
pub fn check_balances_conserved(
    accounts: impl IntoIterator<Item = (U256, U256)>,
    uncredited_fee: U256,
) -> Result<(), EngineError> {
    let mut before_lo = U256::ZERO;
    let mut before_hi: u128 = 0;
    let mut after_lo = uncredited_fee;
    let mut after_hi: u128 = 0;
    for (before, after) in accounts {
        let (sum, carry) = before_lo.overflowing_add(before);
        before_lo = sum;
        before_hi += u128::from(carry);
        let (sum, carry) = after_lo.overflowing_add(after);
        after_lo = sum;
        after_hi += u128::from(carry);
    }
    if (before_lo, before_hi) != (after_lo, after_hi) {
        return Err(EngineError::BalanceOverflow);
    }
    Ok(())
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
pub fn effective_gas_price(tx: &DecodedTx, base_fee: U256) -> U256 {
    let fee_cap = tx.fee_cap();
    match tx.tip_cap() {
        Some(tip) => base_fee.saturating_add(tip).min(fee_cap),
        None => fee_cap,
    }
}

fn unsigned_env(tx: &DecodedTx) -> TxEnv {
    use alloy_consensus::Transaction;

    let mut env = TxEnv {
        tx_type: tx.evm_type(),
        caller: Address::from(tx.sender),
        gas_limit: tx.gas_limit(),
        gas_price: tx.max_fee_per_gas(),
        kind: tx
            .to()
            .map(Address::from)
            .map(TxKind::Call)
            .unwrap_or(TxKind::Create),
        value: tx.value(),
        // Both the transaction and revm keep immutable calldata.
        data: tx.tx.input().clone(),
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

pub fn tx_env(tx: &DecodedTx) -> TxEnv {
    let mut env = unsigned_env(tx);
    // What authorized a SIP-5 transaction names each authority of its
    // list: none is recovered again.
    if let (Some(list), Some(authorities)) = (tx.authorization_list(), tx.authorities()) {
        let recovered = list.iter().zip(authorities).map(|(tuple, authority)| {
            let authority =
                authority.map_or(RecoveredAuthority::Invalid, RecoveredAuthority::Valid);
            RecoveredAuthorization::new_unchecked(tuple.inner().clone(), authority)
        });
        env.set_recovered_authorization(recovered.collect());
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
    let mut cfg = CfgEnv::new_with_spec_and_gas_params(spec, gas_params(gas_spec(spec)));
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

/// The gas `tx` is charged under `spec` before it runs, or why the engine
/// refuses it for want of that gas or of its EIP-7623 calldata floor.
pub fn initial_gas(tx: &DecodedTx, spec: SpecId) -> Result<InitialAndFloorGas, InvalidTransaction> {
    let cfg = cfg(spec);
    let env = unsigned_env(tx);
    let eip2780 = cfg.is_amsterdam_eip2780_enabled().then(|| Eip2780TxInfo {
        value: env.value,
        is_self_transfer: env.kind.to() == Some(&env.caller),
    });
    let gas = validate_initial_tx_gas_with_gas_params(
        env,
        spec,
        cfg.gas_params(),
        cfg.is_eip7623_disabled(),
        cfg.is_amsterdam_eip8037_enabled(),
        cfg.tx_gas_limit_cap(),
        eip2780,
    )?;
    surcharged(gas, tx.surcharge(), tx.gas_limit())
}

/// `gas` with a SIP-5 `surcharge` on its intrinsic gas and on its floor, or
/// why a transaction that declares `gas_limit` cannot pay them.
fn surcharged(
    mut gas: InitialAndFloorGas,
    surcharge: u64,
    gas_limit: u64,
) -> Result<InitialAndFloorGas, InvalidTransaction> {
    gas.set_initial_regular_gas(gas.initial_regular_gas().saturating_add(surcharge));
    gas.set_floor_gas(gas.floor_gas().saturating_add(surcharge));
    if gas.initial_total_gas() > gas_limit {
        return Err(InvalidTransaction::CallGasCostMoreThanGasLimit {
            gas_limit,
            initial_gas: gas.initial_total_gas(),
        });
    }
    if gas.floor_gas() > gas_limit {
        return Err(InvalidTransaction::GasFloorMoreThanGasLimit {
            gas_floor: gas.floor_gas(),
            gas_limit,
        });
    }
    Ok(gas)
}

/// The mainnet handler of the transaction of [`DecodedTx::surcharge`]
/// `surcharge`, which pays the coinbase its tip only if `reward`.
pub struct TxHandler<EVM, ERROR, FRAME> {
    surcharge: u64,
    reward: bool,
    types: std::marker::PhantomData<(EVM, ERROR, FRAME)>,
}

impl<EVM, ERROR, FRAME> TxHandler<EVM, ERROR, FRAME> {
    pub fn new(surcharge: u64, reward: bool) -> Self {
        Self {
            surcharge,
            reward,
            types: std::marker::PhantomData,
        }
    }
}

impl<EVM, ERROR, FRAME> Handler for TxHandler<EVM, ERROR, FRAME>
where
    EVM: EvmTr<Context: ContextTr<Journal: JournalTr<State = EvmState>>, Frame = FRAME>,
    ERROR: EvmTrError<EVM>,
    FRAME: FrameTr<FrameResult = FrameResult, FrameInit = FrameInit>,
{
    type Evm = EVM;
    type Error = ERROR;
    type HaltReason = HaltReason;

    fn validate_initial_tx_gas(
        &self,
        evm: &mut Self::Evm,
    ) -> Result<InitialAndFloorGas, Self::Error> {
        use revm::context::Transaction;
        let ctx = evm.ctx_ref();
        let (cfg, tx) = (ctx.cfg(), ctx.tx());
        let eip2780 = cfg.is_amsterdam_eip2780_enabled().then(|| Eip2780TxInfo {
            value: tx.value(),
            is_self_transfer: tx.kind().to() == Some(&tx.caller()),
        });
        let gas = validate_initial_tx_gas_with_gas_params(
            tx,
            cfg.spec().into(),
            cfg.gas_params(),
            cfg.is_eip7623_disabled(),
            cfg.is_amsterdam_eip8037_enabled(),
            cfg.tx_gas_limit_cap(),
            eip2780,
        )?;
        Ok(surcharged(gas, self.surcharge, tx.gas_limit())?)
    }

    fn reward_beneficiary(
        &self,
        evm: &mut Self::Evm,
        exec_result: &mut FrameResult,
    ) -> Result<(), Self::Error> {
        if self.reward {
            revm::handler::post_execution::reward_beneficiary(evm.ctx(), exec_result.gas())?;
        }
        Ok(())
    }
}

/// The EIP-7825 cap on the gas a transaction under `spec` may declare.
pub fn tx_gas_cap(spec: SpecId) -> u64 {
    cfg(spec).tx_gas_limit_cap()
}

/// Why a block at `env` rejects `tx` before charging it gas, apart from its
/// nonce, its sender's code and the gas earlier transactions use.
pub fn check_tx(env: &Env, tx: &DecodedTx) -> Result<(), InvalidTransaction> {
    if env.spec.is_enabled_in(SpecId::LONDON) {
        let fee_cap = tx.fee_cap();
        if tx.tip_cap().is_some_and(|tip| tip > fee_cap) {
            return Err(InvalidTransaction::PriorityFeeGreaterThanMaxFee);
        }
        if fee_cap < env.base_fee {
            return Err(InvalidTransaction::GasPriceLessThanBasefee);
        }
    }
    let context = Context::mainnet()
        .with_cfg(env.cfg())
        .with_block(env.block())
        .with_tx(unsigned_env(tx));
    validate_tx_env(context, env.spec)?;
    initial_gas(tx, env.spec).map(|_| ())
}

/// Whether executing `txs` at `env` needs 256-bit fee arithmetic, which
/// `revm` (64-bit base fee, 128-bit gas fee product) cannot represent.
pub fn needs_wide_engine(env: &Env, txs: &[DecodedTx]) -> bool {
    env.needs_wide_base_fee() || txs.iter().any(DecodedTx::needs_wide_fees)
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
        // Keep the capacity for nested calls, but allocate interpreter stacks
        // only for depths we visit. revm retains them across transactions.
        frame_stack: revm::context::FrameStack::new(),
    }
}

/// An EIP-7702 authorization can advance another sender's nonce during
/// execution. After a rejected member, a matching nonce alone is not
/// enough to resume its batch.
#[derive(Default)]
pub struct InterruptedBatches(std::collections::BTreeSet<([u8; 20], u64)>);

impl InterruptedBatches {
    pub fn reject(&mut self, tx: &DecodedTx) {
        if let Some(first) = axion_evm_tx::batch_of(tx) {
            self.0.insert((tx.sender, first));
        }
    }

    pub fn refusal(&self, tx: &DecodedTx) -> Option<Refusal> {
        if self.0.is_empty() {
            return None;
        }
        self.0
            .contains(&(tx.sender, axion_evm_tx::batch_of(tx)?))
            .then_some(Refusal::Unauthorized("earlier batch member rejected"))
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
        // An empty prefix can only decline for wide fees.
        match self.try_prefix(env, txs, state, natives, 0, |_, _| true)? {
            Some(output) => Ok(output),
            None => Evm2Sequential.execute(env, txs, state, natives),
        }
    }
}

/// How to proceed after inspecting a transaction's write set.
pub enum PrefixAction {
    Continue,
    StopAfter,
    Discard,
}

/// The outcome of inspecting the start of a sequential run. A stopped
/// prefix is private to the caller and never a complete block result.
pub enum PrefixRun {
    Complete(EngineOutput),
    Stopped(EngineOutput),
    Unavailable,
}

impl Sequential {
    /// Start a sequential run and inspect the first `prefix` transactions.
    /// Declining any of their write sets or rejecting a transaction in the
    /// prefix drops the private cache and returns no output. On acceptance
    /// the same VM finishes the block, including its gas and batch checks.
    /// A prefix longer than the block or a wide-fee block also returns
    /// `None`, since the required revm write sets are unavailable.
    pub fn try_prefix(
        &self,
        env: &Env,
        txs: &[DecodedTx],
        state: &dyn PreState,
        natives: &dyn Natives,
        prefix: usize,
        mut accept: impl FnMut(usize, &EvmState) -> bool,
    ) -> Result<Option<EngineOutput>, EngineError> {
        let run = self.run_until(env, txs, state, natives, prefix, |index, writes| {
            if accept(index, writes) {
                PrefixAction::Continue
            } else {
                PrefixAction::Discard
            }
        })?;
        Ok(match run {
            PrefixRun::Complete(output) => Some(output),
            _ => None,
        })
    }

    /// Like [Self::try_prefix], but [PrefixAction::StopAfter] returns the
    /// completed output through this call. No rejected member can occur
    /// in a stopped prefix. A caller resuming execution must still account
    /// for gas already used and all state changes, including miner credits.
    pub fn run_until(
        &self,
        env: &Env,
        txs: &[DecodedTx],
        state: &dyn PreState,
        natives: &dyn Natives,
        prefix: usize,
        mut inspect: impl FnMut(usize, &EvmState) -> PrefixAction,
    ) -> Result<PrefixRun, EngineError> {
        // Revm stores the base fee as u64 and multiplies gas_limit * gas_price in u128.
        if prefix > txs.len() || needs_wide_engine(env, txs) {
            return Ok(PrefixRun::Unavailable);
        }
        let pq_active =
            axion_evm_tx::pq_active(|slot| state.storage(axion_evm_tx::PQ_REGISTRY, slot))
                .map_err(EngineError::State)?;
        let mut evm = evm(env, CacheDB::new(StateDb { state, env }), natives);
        let mut remaining = env.gas_limit;
        let mut outcomes = Vec::with_capacity(txs.len());
        let mut interrupted = InterruptedBatches::default();
        for (index, tx) in txs.iter().enumerate() {
            if let Some(reason) = interrupted.refusal(tx) {
                if index < prefix {
                    return Ok(PrefixRun::Unavailable);
                }
                outcomes.push(Outcome::Rejected(reason));
                continue;
            }
            if tx.gas_limit() > remaining {
                interrupted.reject(tx);
                if index < prefix {
                    return Ok(PrefixRun::Unavailable);
                }
                outcomes.push(Outcome::Rejected(Refusal::GasLimitReached));
                continue;
            }
            if pq_active
                && evm
                    .ctx
                    .journaled_state
                    .db()
                    .cache
                    .accounts
                    .get(&axion_evm_tx::PQ_REGISTRY)
                    .is_some_and(|a| !a.storage.is_empty())
            {
                let db = evm.ctx.journaled_state.db();
                let verdict = axion_evm_tx::live_authorization(
                    tx,
                    env.number,
                    |slot, need_value| {
                        let written = db
                            .cache
                            .accounts
                            .get(&axion_evm_tx::PQ_REGISTRY)
                            .and_then(|a| a.storage.get(&slot).copied());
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
                    if index < prefix {
                        return Ok(PrefixRun::Unavailable);
                    }
                    outcomes.push(Outcome::Rejected(Refusal::Unauthorized(reason)));
                    continue;
                }
            }
            evm.precompiles.begin_tx(tx);
            evm.ctx.set_tx(tx_env(tx));
            let result = TxHandler::new(tx.surcharge(), true).run(&mut evm);
            let mut state = evm.finalize();
            evm.precompiles.restore_originals(&mut state);
            let outcome = match result {
                Ok(result) => ExecResultAndState::new(result, state),
                Err(EVMError::Transaction(error)) => {
                    interrupted.reject(tx);
                    if index < prefix {
                        return Ok(PrefixRun::Unavailable);
                    }
                    outcomes.push(Outcome::Rejected(Refusal::Invalid(error)));
                    continue;
                }
                Err(other) => return Err(other.into()),
            };
            if matches!(
                outcome.result,
                ExecutionResult::Halt {
                    reason: revm::context::result::HaltReason::OverflowPayment,
                    ..
                }
            ) {
                return Err(EngineError::BalanceOverflow);
            }
            let gas_used = outcome.result.tx_gas_used();
            let base_fee_reward = env.base_fee * U256::from(gas_used);
            check_balances_conserved(
                outcome.state.values().filter(|a| a.is_touched()).map(|a| {
                    let after = if a.is_selfdestructed() {
                        U256::ZERO
                    } else {
                        a.info.balance
                    };
                    (a.original_info().balance, after)
                }),
                base_fee_reward,
            )?;
            let stop = index < prefix
                && match inspect(index, &outcome.state) {
                    PrefixAction::Continue => false,
                    PrefixAction::StopAfter => true,
                    PrefixAction::Discard => return Ok(PrefixRun::Unavailable),
                };
            remaining = remaining.saturating_sub(gas_used);
            evm.commit(outcome.state);
            // revm pays the coinbase the tip; Giga also credits it the base fee.
            if !base_fee_reward.is_zero() {
                let db = evm.ctx.journaled_state.db_mut();
                let mut info = db
                    .basic(env.coinbase)
                    .map_err(EngineError::State)?
                    .unwrap_or_default();
                info.balance = info
                    .balance
                    .checked_add(base_fee_reward)
                    .ok_or(EngineError::BalanceOverflow)?;
                db.insert_account_info(env.coinbase, info);
            }
            outcomes.push(Outcome::Executed(outcome.result));
            if stop {
                let changes = cache_changes(&evm.ctx.journaled_state.db().cache);
                return Ok(PrefixRun::Stopped(EngineOutput { outcomes, changes }));
            }
        }
        let changes = cache_changes(&evm.ctx.journaled_state.db().cache);
        Ok(PrefixRun::Complete(EngineOutput { outcomes, changes }))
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
        self.env.block_hash(number, |slot| {
            self.state.storage(HISTORY_STORAGE_ADDRESS, slot)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::Bytes;

    #[test]
    fn a_refusal_gives_its_reason_and_error() {
        let gas = Refusal::GasLimitReached;
        assert_eq!(
            (gas.reason(), gas.to_string()),
            (Rejection::GasLimitReached, "gas limit reached".into())
        );
        let stale = Refusal::Invalid(InvalidTransaction::NonceTooLow { tx: 3, state: 5 });
        assert_eq!(
            (stale.reason(), stale.to_string()),
            (Rejection::NonceTooLow, "nonce 3 too low, expected 5".into())
        );
    }

    #[test]
    fn block_hash_reads_the_parent_then_history_for_256_blocks() {
        let env = Env {
            chain_id: 1,
            spec: SpecId::AMSTERDAM,
            number: 300,
            timestamp: 0,
            time_nanos: 0,
            gas_limit: 1,
            coinbase: Address::ZERO,
            base_fee: U256::ZERO,
            prevrandao: B256::ZERO,
            parent_hash: B256::from([9; 32]),
            epoch: None,
            closing_epoch: None,
        };
        let history = |slot: U256| Ok::<_, ()>(slot + U256::from(1));
        let hash = |number| env.block_hash(number, history).unwrap();
        assert_eq!(hash(299), B256::from([9; 32]));
        assert_eq!(hash(298), B256::from(U256::from(299)));
        assert_eq!(hash(44), B256::from(U256::from(45)));
        assert_eq!(hash(43), B256::ZERO);
        assert_eq!(hash(300), B256::ZERO);
        let first = Env {
            parent_hash: B256::ZERO,
            ..env
        };
        assert_eq!(
            first.block_hash(299, history),
            Ok(B256::from(U256::from(300)))
        );
    }

    fn test_env() -> Env {
        Env {
            chain_id: 1,
            spec: SpecId::AMSTERDAM,
            number: 1,
            timestamp: 0,
            time_nanos: 0,
            gas_limit: 30_000_000,
            coinbase: Address::ZERO,
            base_fee: U256::ZERO,
            prevrandao: B256::ZERO,
            parent_hash: B256::ZERO,
            epoch: None,
            closing_epoch: None,
        }
    }

    #[test]
    fn lazy_frames_match_preallocated_frames_across_transactions() {
        let env = test_env();
        let mut db = revm::database::InMemoryDB::default();
        let address = |i| Address::with_last_byte(i);
        // Ten frames exceed the initial capacity. Each caller forwards the
        // child's first output word. The leaf reverts on nonempty calldata.
        for i in 0x80..0x89 {
            let mut code = hex!("60205f5f5f5f60005af15060205ff3");
            code[7] = i + 1;
            db.insert_account_info(
                address(i),
                AccountInfo::default().with_code(Bytecode::new_legacy(code.into())),
            );
        }
        let leaf = Bytecode::new_legacy(hex!("36156008575f5ffd5b602a5f5260205ff3").into());
        db.insert_account_info(address(0x89), AccountInfo::default().with_code(leaf));
        let mut lazy = evm(&env, db.clone(), &NoNatives);
        let mut eager = evm(&env, db, &NoNatives);
        eager.frame_stack = revm::context::FrameStack::new_prealloc(8);
        let deep = TxKind::Call(address(0x80));
        for (kind, data, success) in [
            (TxKind::Call(address(0x90)), Bytes::new(), true),
            (deep, Bytes::new(), true),
            (TxKind::Call(address(0x89)), Bytes::from_static(&[1]), false),
            (TxKind::Create, hex!("602a5f5360015ff3").into(), true),
            (deep, Bytes::new(), true),
        ] {
            let tx = TxEnv {
                kind,
                data,
                gas_limit: 1_000_000,
                gas_price: 0,
                ..TxEnv::default()
            };
            let got = lazy.transact(tx.clone()).unwrap();
            assert_eq!(got, eager.transact(tx).unwrap());
            assert_eq!(got.result.is_success(), success);
            if kind == deep {
                assert_eq!(
                    got.result.output().unwrap().as_ref(),
                    U256::from(42).to_be_bytes::<32>()
                );
            }
        }
    }

    #[test]
    fn ethereum_identity_has_priority_over_a_native_at_the_same_address() {
        struct Shadow([Address; 1]);
        impl Natives for Shadow {
            fn addresses(&self) -> &[Address] {
                &self.0
            }
            fn required_gas(&self, _: Address, _: &[u8]) -> u64 {
                unreachable!()
            }
            fn run(&self, _: &NativeCall<'_>, _: &mut dyn NativeState) -> NativeOutcome {
                unreachable!()
            }
        }

        let env = test_env();
        let identity = Address::with_last_byte(4);
        let natives = Shadow([identity]);
        let mut vm = evm(&env, revm::database::InMemoryDB::default(), &natives);
        let input = Bytes::from_static(&[1, 2, 3]);
        let tx = TxEnv {
            kind: TxKind::Call(identity),
            gas_limit: 100_000,
            gas_price: 0,
            data: input.clone(),
            ..TxEnv::default()
        };
        let result = vm.transact(tx).unwrap().result;
        assert!(result.is_success());
        assert_eq!(result.output(), Some(&input));
    }

    #[test]
    fn ecrecover_accepts_high_s() {
        struct Empty;
        impl PreState for Empty {
            fn account(&self, _: Address) -> Result<Option<AccountInfo>, StateReadError> {
                Ok(None)
            }
            fn storage(&self, _: Address, _: U256) -> Result<U256, StateReadError> {
                Ok(U256::ZERO)
            }
            fn code_by_hash(&self, _: B256) -> Result<Bytecode, StateReadError> {
                Ok(Bytecode::default())
            }
        }
        let env = test_env();
        // Private key, signing nonce and message hash are all 1.
        let r = U256::from_be_bytes(hex!(
            "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
        ));
        let order = U256::from_be_bytes(hex!(
            "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141"
        ));
        let low = r + U256::ONE;
        for (parity, s) in [(27, low), (28, order - low)] {
            let mut input = [0; 128];
            input[31] = 1;
            input[63] = parity;
            input[64..96].copy_from_slice(&r.to_be_bytes::<32>());
            input[96..].copy_from_slice(&s.to_be_bytes::<32>());
            let result = call(
                &env,
                &Empty,
                &NoNatives,
                TxEnv {
                    kind: TxKind::Call(address!("0000000000000000000000000000000000000001")),
                    gas_limit: 100_000,
                    data: Bytes::copy_from_slice(&input),
                    ..TxEnv::default()
                },
            )
            .unwrap();
            let expected = address!("7e5f4552091a69125d5dfcb7b8c2659029395bdf").into_word();
            assert_eq!(
                result.output().map(Bytes::as_ref),
                Some(expected.as_slice())
            );
        }
    }

    #[test]
    fn sei_amsterdam_prices_and_defines_opcodes_as_osaka() {
        struct Code(Bytecode);
        impl PreState for Code {
            fn account(&self, address: Address) -> Result<Option<AccountInfo>, StateReadError> {
                Ok((address == Address::repeat_byte(0xc0))
                    .then(|| AccountInfo::default().with_code(self.0.clone())))
            }
            fn storage(&self, _: Address, _: U256) -> Result<U256, StateReadError> {
                Ok(U256::ZERO)
            }
            fn code_by_hash(&self, _: B256) -> Result<Bytecode, StateReadError> {
                Ok(self.0.clone())
            }
        }
        let env = test_env();
        // SLOTNUM; a cold EXTCODESIZE; an SSTORE that sets a cold slot.
        for (code, gas) in [
            ("4b00", None),
            ("61dead3b00", Some(21_000 + 3 + 2_600)),
            ("600160005500", Some(21_000 + 6 + 2_100 + SSTORE_SET)),
        ] {
            let state = Code(Bytecode::new_raw(hex::decode(code).unwrap().into()));
            let tx = TxEnv {
                kind: TxKind::Call(Address::repeat_byte(0xc0)),
                gas_limit: 1_000_000,
                gas_price: 0,
                ..TxEnv::default()
            };
            let result = call(&env, &state, &NoNatives, tx).unwrap();
            let used = result.is_success().then(|| result.tx_gas_used());
            assert_eq!(used, gas, "code {code}");
        }
    }

    #[test]
    fn fork_schedule_selects_spec_from_timestamp_and_validates_ordering() {
        assert_eq!(
            ForkSchedule::AMSTERDAM_AT_GENESIS.spec_at(0),
            SpecId::AMSTERDAM
        );
        assert_eq!(ForkSchedule::OSAKA_AT_GENESIS.spec_at(0), SpecId::OSAKA);
        assert_eq!(ForkSchedule::PRAGUE.spec_at(u64::MAX), SpecId::PRAGUE);

        let staged = ForkSchedule {
            osaka_time: Some(1_000),
            sei_amsterdam_time: Some(2_000),
        };
        assert_eq!(staged.validate(), Ok(()));
        assert_eq!(staged.spec_at(0), SpecId::PRAGUE);
        assert_eq!(staged.spec_at(999), SpecId::PRAGUE);
        assert_eq!(staged.spec_at(1_000), SpecId::OSAKA);
        assert_eq!(staged.spec_at(1_999), SpecId::OSAKA);
        assert_eq!(staged.spec_at(2_000), SpecId::AMSTERDAM);

        // Simultaneous activation matches sei-chain's default ChainConfig where
        // OsakaTime == SeiAmsterdamTime.
        let simultaneous = ForkSchedule {
            osaka_time: Some(1_500),
            sei_amsterdam_time: Some(1_500),
        };
        assert_eq!(simultaneous.validate(), Ok(()));
        assert_eq!(simultaneous.spec_at(1_499), SpecId::PRAGUE);
        assert_eq!(simultaneous.spec_at(1_500), SpecId::AMSTERDAM);

        assert!(ForkSchedule {
            osaka_time: None,
            sei_amsterdam_time: Some(1_000),
        }
        .validate()
        .is_err());
        assert!(ForkSchedule {
            osaka_time: Some(2_000),
            sei_amsterdam_time: Some(1_000),
        }
        .validate()
        .is_err());

        // RPC call gas cap matches sei-chain's config.OsakaTime != nil check.
        assert_eq!(ForkSchedule::PRAGUE.call_gas_cap(), DEFAULT_CALL_GAS_CAP);
        assert_eq!(staged.call_gas_cap(), tx_gas_cap(SpecId::OSAKA));
        assert_eq!(
            ForkSchedule::AMSTERDAM_AT_GENESIS.call_gas_cap(),
            tx_gas_cap(SpecId::OSAKA)
        );
    }
}
