//! The work [`Natives`] do around a block's transactions.

use std::collections::BTreeMap;

use alloy_primitives::{Address, B256, U256};
use revm::{
    context::JournalTr, database::CacheDB, state::AccountInfo, state::Bytecode, DatabaseCommit,
};

use crate::natives::{NativeState, Natives};
use crate::provider::JournalState;
use crate::{cache_changes, evm, AccountChange, EngineError, Env, PreState, StateDb};

type Changes = BTreeMap<Address, AccountChange>;

/// Runs `natives`' begin-block work over `state` and returns what it changed.
pub fn begin_block(
    env: &Env,
    state: &dyn PreState,
    natives: &dyn Natives,
) -> Result<Changes, EngineError> {
    hook(env, state, natives, |natives, state| {
        natives.begin_block(env, state)
    })
}

/// Runs `natives`' end-block work over `state` and returns what it changed.
pub fn end_block(
    env: &Env,
    state: &dyn PreState,
    natives: &dyn Natives,
) -> Result<Changes, EngineError> {
    hook(env, state, natives, |natives, state| {
        natives.end_block(env, state)
    })
}

fn hook(
    env: &Env,
    state: &dyn PreState,
    natives: &dyn Natives,
    run: impl FnOnce(&dyn Natives, &mut dyn NativeState) -> Result<(), String>,
) -> Result<Changes, EngineError> {
    if natives.addresses().is_empty() {
        return Ok(Changes::new());
    }
    let mut evm = evm(env, CacheDB::new(StateDb { state, env }), natives);
    let mut journal = JournalState::new(&mut evm.ctx, false, None);
    run(natives, &mut journal).map_err(EngineError)?;
    if let Some(failure) = journal.failure() {
        return Err(EngineError(format!("block hook failed: {failure}")));
    }
    drop(journal);
    let written = evm.ctx.journaled_state.finalize();
    let db = evm.ctx.journaled_state.db_mut();
    db.commit(written);
    Ok(cache_changes(&db.cache))
}

/// `later`'s changes applied over `earlier`'s.
pub fn merge(mut earlier: Changes, later: Changes) -> Changes {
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
pub struct Overlay<'a> {
    pub base: &'a dyn PreState,
    pub changes: &'a Changes,
}

impl PreState for Overlay<'_> {
    fn account(&self, address: Address) -> Option<AccountInfo> {
        match self.changes.get(&address) {
            Some(change) => change.info.clone(),
            None => self.base.account(address),
        }
    }

    fn storage(&self, address: Address, slot: U256) -> U256 {
        match self.changes.get(&address) {
            Some(change) => match change.storage.get(&slot) {
                Some(value) => *value,
                None if change.storage_reset => U256::ZERO,
                None => self.base.storage(address, slot),
            },
            None => self.base.storage(address, slot),
        }
    }

    fn code_by_hash(&self, hash: B256) -> Bytecode {
        self.changes
            .values()
            .filter_map(|change| change.info.as_ref())
            .find(|info| info.code_hash == hash)
            .and_then(|info| info.code.clone())
            .unwrap_or_else(|| self.base.code_by_hash(hash))
    }
}
