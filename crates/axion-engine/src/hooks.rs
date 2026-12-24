//! The work [`Natives`] do around a block's transactions.

use std::collections::BTreeMap;

use alloy_primitives::{Address, B256, U256};
use revm::{
    context::{ContextTr, JournalTr},
    context_interface::context::take_error,
    database::CacheDB,
    handler::SystemCallCommitEvm,
    primitives::hardfork::SpecId,
    state::{AccountInfo, Bytecode},
    DatabaseCommit,
};

use crate::natives::{BlockFees, NativeState, Natives};
use crate::provider::{Failure, JournalState};
use crate::{
    cache_changes, evm, AccountChange, EngineError, Env, HookError, NativeEvm, PreState, StateDb,
    StateReadError, HISTORY_STORAGE_ADDRESS,
};

type Changes = BTreeMap<Address, AccountChange>;

/// Runs `natives`' begin-block work over `state` and returns what it changed.
pub fn begin_block(
    env: &Env,
    state: &dyn PreState,
    natives: &dyn Natives,
) -> Result<Changes, EngineError> {
    hook(env, state, natives, true, |natives, state| {
        natives.begin_block(env, state)
    })
}

/// Runs `natives`' end-block work over `state` and returns what it changed.
/// Before that work, each of `charges` moves its amount, or what balance its
/// account has left, to the coinbase, as a fee does.
pub fn end_block(
    env: &Env,
    state: &dyn PreState,
    natives: &dyn Natives,
    charges: &[(Address, U256)],
    fees: BlockFees,
) -> Result<Changes, EngineError> {
    hook(env, state, natives, false, |natives, state| {
        for &(payer, charge) in charges {
            let paid = charge.min(state.balance(payer));
            if !paid.is_zero() && state.sub_balance(payer, paid) {
                state.add_balance(env.coinbase, paid);
            }
        }
        natives.end_block(env, state, fees)
    })
}

fn hook(
    env: &Env,
    state: &dyn PreState,
    natives: &dyn Natives,
    begin: bool,
    run: impl FnOnce(&dyn Natives, &mut dyn NativeState) -> Result<(), HookError>,
) -> Result<Changes, EngineError> {
    let mut evm = evm(env, CacheDB::new(StateDb { state, env }), natives);
    if begin {
        // The genesis accounts are set up before the parent hash is stored,
        // as in sei-chain's runBlockStart.
        commit_native(&mut evm, |state| natives.set_up(env, state))?;
        if env.spec.is_enabled_in(SpecId::PRAGUE) && env.parent_hash != B256::ZERO {
            // EIP-2935: only a failed state read fails the block, as in go-ethereum.
            evm.system_call_commit(HISTORY_STORAGE_ADDRESS, env.parent_hash.0.into())?;
        }
    }
    commit_native(&mut evm, |state| run(natives, state))?;
    Ok(cache_changes(&evm.ctx.journaled_state.db_mut().cache))
}

/// Runs `run` over `evm`'s state and commits what it wrote.
fn commit_native(
    evm: &mut NativeEvm<'_, CacheDB<StateDb<'_>>>,
    run: impl FnOnce(&mut dyn NativeState) -> Result<(), HookError>,
) -> Result<(), EngineError> {
    let mut journal = JournalState::new(&mut evm.ctx, false, None);
    let result = run(&mut journal);
    let failure = journal.failure();
    take_error::<revm::context::result::EVMError<StateReadError>, _>(evm.ctx.error())?;
    result.map_err(EngineError::Hook)?;
    if let Some(failure) = failure {
        return Err(match failure {
            Failure::BalanceOverflow => EngineError::BalanceOverflow,
            other => EngineError::Hook(Box::new(other)),
        });
    }
    let written = evm.ctx.journaled_state.finalize();
    evm.ctx.journaled_state.db_mut().commit(written);
    Ok(())
}

/// `later`'s changes applied over `earlier`'s.
pub fn merge(mut earlier: Changes, mut later: Changes) -> Changes {
    if earlier.is_empty() {
        return later;
    }
    if earlier.len() < later.len() {
        for (address, before) in earlier {
            match later.get_mut(&address) {
                Some(after) if !after.storage_reset => {
                    for (slot, value) in before.storage {
                        after.storage.entry(slot).or_insert(value);
                    }
                    after.storage_reset |= before.storage_reset;
                }
                Some(_) => {}
                None => {
                    later.insert(address, before);
                }
            }
        }
        return later;
    }
    for (address, change) in later {
        match earlier.get_mut(&address) {
            Some(before) if !change.storage_reset => {
                before.info = change.info;
                before.storage.extend(change.storage);
            }
            _ => {
                let reset = earlier
                    .get(&address)
                    .is_some_and(|before| before.storage_reset);
                let mut change = change;
                change.storage_reset |= reset;
                earlier.insert(address, change);
            }
        }
    }
    earlier
}

/// `base` with `changes` written over it.
pub struct Overlay<'a, B: ?Sized = dyn PreState> {
    pub base: &'a B,
    pub changes: &'a Changes,
}

impl<B: PreState + ?Sized> PreState for Overlay<'_, B> {
    fn account(&self, address: Address) -> Result<Option<AccountInfo>, StateReadError> {
        match self.changes.get(&address) {
            Some(change) => Ok(change.info.clone()),
            None => self.base.account(address),
        }
    }

    fn account_without_code(
        &self,
        address: Address,
    ) -> Result<Option<AccountInfo>, StateReadError> {
        match self.changes.get(&address) {
            Some(change) => Ok(change.info.clone()),
            None => self.base.account_without_code(address),
        }
    }

    fn storage(&self, address: Address, slot: U256) -> Result<U256, StateReadError> {
        match self.changes.get(&address) {
            Some(change) => match change.storage.get(&slot) {
                Some(value) => Ok(*value),
                None if change.storage_reset => Ok(U256::ZERO),
                None => self.base.storage(address, slot),
            },
            None => self.base.storage(address, slot),
        }
    }

    fn code_by_hash(&self, hash: B256) -> Result<Bytecode, StateReadError> {
        self.changes
            .values()
            .filter_map(|change| change.info.as_ref())
            .find(|info| info.code_hash == hash)
            .and_then(|info| info.code.clone())
            .map_or_else(|| self.base.code_by_hash(hash), Ok)
    }
}
